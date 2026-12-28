//! cgroup v2 limits, memory sampling and whole-group kill.
//!
//! The worker must run inside a cgroup subtree delegated to its user, for example a
//! systemd unit with `Delegate=yes` or `systemd-run --user --scope -p Delegate=yes`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crate::limits::{HostMemory, Limits};
use crate::outcome::SandboxError;

const MOUNT: &str = "/sys/fs/cgroup";
const SUPERVISOR: &str = "pmev-supervisor";
const JOBS: &str = "pmev-jobs";
const JOB_PREFIX: &str = "pmev-job-";
// Both the packaged unit and the home installer set MemoryMax=50%. This
// particular ceiling already covers the supervisor and all of its jobs.
const HOME_SERVICE: &str = "pmev-worker.service";
const SUPERVISOR_RESERVE: u64 = 256 << 20;
const CONTROLLERS: [&str; 2] = ["memory", "pids"];
const MAX_JOB_DIR_ATTEMPTS: u32 = 1024;

/// Aggregate hard memory ceiling for the shared `pmev-jobs` cgroup: half of total host RAM.
/// Kept independent of momentary `MemAvailable` so starting a second job never lowers the
/// ceiling underneath an already running job; cumulative 60%-available admission is enforced
/// per reservation by [`crate::limits::reserve_memory_cap`].
pub(crate) fn aggregate_jobs_memory_cap(host: HostMemory) -> u64 {
    host.total_bytes / 2
}

/// Physical memory and the budget shared by the worker and its sandbox children.
/// A systemd unit or container can be much smaller than `/proc/meminfo` suggests.
pub fn host_memory() -> Result<HostMemory, SandboxError> {
    let text = fs::read_to_string("/proc/meminfo").map_err(SandboxError::io("read meminfo"))?;
    let host = parse_meminfo(&text).ok_or_else(|| {
        SandboxError::unsupported("host memory probe", "unexpected /proc/meminfo")
    })?;
    effective_memory(Path::new(MOUNT), &own_cgroup()?, host)
        .map_err(SandboxError::io("read cgroup memory budget"))
}

fn own_cgroup() -> Result<PathBuf, SandboxError> {
    let text =
        fs::read_to_string("/proc/self/cgroup").map_err(SandboxError::io("read own cgroup"))?;
    parse_own_cgroup(&text).map(PathBuf::from).ok_or_else(|| {
        SandboxError::unsupported("cgroup v2", "a pure unified hierarchy is required")
    })
}

/// Inspect every visible ancestor, including the mount point in a cgroup namespace.
/// `pmev-supervisor` and `pmev-jobs` are siblings. A leaf's private limit does not
/// describe their shared budget. Each parent's current usage already includes its
/// descendants, so take the smallest headroom instead of adding usages together.
fn effective_memory(mount: &Path, relative: &Path, mut host: HostMemory) -> io::Result<HostMemory> {
    let mut dir = mount.join(relative);
    if dir.file_name().is_some_and(|name| name == SUPERVISOR) {
        dir.pop();
    }
    host.available_bytes = host.available_bytes.min(host.total_bytes);
    let mut service = None;
    for group in dir.ancestors().take_while(|path| path.starts_with(mount)) {
        let max = memory_limit(group, "memory.max")?;
        let high = memory_limit(group, "memory.high")?;
        if max.is_none() && high.is_none() {
            continue;
        }
        let current = fs::read_to_string(group.join("memory.current"))?
            .trim()
            .parse::<u64>()
            .map_err(io::Error::other)?;
        // Crossing memory.high forces direct reclaim, even with clean cache.
        if let Some(high) = high {
            host.available_bytes = host.available_bytes.min(high.saturating_sub(current));
        }
        let Some(limit) = max else { continue };
        let stats = fs::read_to_string(group.join("memory.stat")).ok();
        let reclaimable = stats
            .as_deref()
            .and_then(|stats| clean_inactive_file(stats, current))
            .unwrap_or(0);
        let used = current.saturating_sub(reclaimable);
        if group == dir && group.file_name().is_some_and(|s| s == HOME_SERVICE) {
            // Wait until all enclosing VM/container limits have been applied.
            let cold = stats
                .as_deref()
                .and_then(|stats| clean_unmapped_file(stats, current))
                .unwrap_or(0);
            service = Some((limit, used, current.saturating_sub(cold)));
        } else {
            host.total_bytes = host.total_bytes.min(limit);
            host.available_bytes = host.available_bytes.min(limit.saturating_sub(used));
        }
    }
    if let Some((limit, used, without_cache)) = service {
        if is_home_ceiling(host.total_bytes, limit) {
            // This is an extra, already discounted service budget. Express its
            // remaining space in the units used by HostMemory::sandbox_cap:
            // floor(60% of available) must be <= remaining. Never increase
            // MemAvailable or any ancestor's headroom. Keep room for the daemon.
            let room = limit.saturating_sub(used.min(without_cache).max(SUPERVISOR_RESERVE));
            let bound = room / 3 * 5 + room % 3 * 5 / 3;
            host.available_bytes = host.available_bytes.min(bound);
        } else {
            // An operator's custom limit is a normal cgroup boundary.
            host.total_bytes = host.total_bytes.min(limit);
            host.available_bytes = host.available_bytes.min(limit.saturating_sub(used));
        }
    }
    Ok(host)
}

fn is_home_ceiling(total: u64, limit: u64) -> bool {
    // systemd rounds its percentage down to a whole page. A half page can
    // be missing when the machine has an odd number of physical pages.
    [4096, 16384, 65536]
        .into_iter()
        .any(|page| total.is_multiple_of(page) && limit == total / page / 2 * page)
}

fn memory_limit(group: &Path, file: &str) -> io::Result<Option<u64>> {
    match fs::read_to_string(group.join(file)) {
        // The physical root and groups without the memory controller lack these
        // files. A missing group or a malformed limit must not inflate the budget.
        Err(e) if e.kind() == io::ErrorKind::NotFound && group.is_dir() => Ok(None),
        Err(e) => Err(e),
        Ok(text) if text.trim() == "max" => Ok(None),
        Ok(text) => text.trim().parse().map(Some).map_err(io::Error::other),
    }
}

/// Cached Lean files may occupy most of an otherwise idle unit. Only credit
/// inactive file pages, conservatively excluding dirty pages and writeback.
/// The kernel samples current and stat separately, so disregard skewed readings.
fn clean_inactive_file(stats: &str, current: u64) -> Option<u64> {
    let inactive = stat_value(stats, "inactive_file")?;
    if inactive > current {
        return None;
    }
    Some(
        inactive
            .saturating_sub(stat_value(stats, "file_dirty")?)
            .saturating_sub(stat_value(stats, "file_writeback")?),
    )
}

/// Even after the last Lean process exits, a dedicated worker unit can retain
/// several GiB of active file pages indefinitely. Treat its clean, unmapped
/// disk cache as reusable *within the same service*. Never add this estimate
/// to inactive_file (they overlap), or apply it to the enclosing desktop.
fn clean_unmapped_file(stats: &str, current: u64) -> Option<u64> {
    let file = stat_value(stats, "file")?;
    if file > current {
        return None;
    }
    [
        "shmem",
        "file_mapped",
        "file_dirty",
        "file_writeback",
        "unevictable",
    ]
    .into_iter()
    .try_fold(file, |bytes, name| {
        Some(bytes.saturating_sub(stat_value(stats, name)?))
    })
}

fn parse_meminfo(text: &str) -> Option<HostMemory> {
    let field = |name: &str| {
        let rest = text.lines().find_map(|line| line.strip_prefix(name))?;
        let kib: u64 = rest.trim().strip_suffix("kB")?.trim().parse().ok()?;
        kib.checked_mul(1024)
    };
    Some(HostMemory {
        total_bytes: field("MemTotal:")?,
        available_bytes: field("MemAvailable:")?,
    })
}

/// Active swap, split by whether it is backed by compressed RAM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwapDevices {
    pub zram_bytes: u64,
    pub other_bytes: u64,
}

impl SwapDevices {
    /// Part of the requested swap that a job may use. A cgroup cannot choose the device,
    /// so any disk-backed swap rules it out, and without zram there is nothing to give.
    pub fn allowance(self, requested: u64) -> u64 {
        if self.other_bytes > 0 {
            0
        } else {
            requested.min(self.zram_bytes)
        }
    }
}

pub fn swap_devices() -> Result<SwapDevices, SandboxError> {
    let text = fs::read_to_string("/proc/swaps").map_err(SandboxError::io("read swaps"))?;
    parse_swaps(&text)
        .ok_or_else(|| SandboxError::unsupported("swap probe", "unexpected /proc/swaps"))
}

fn parse_swaps(text: &str) -> Option<SwapDevices> {
    let mut devices = SwapDevices::default();
    for line in text.lines().skip(1).filter(|l| !l.trim().is_empty()) {
        let mut fields = line.split_whitespace();
        let name = fields.next()?;
        let bytes = fields.nth(1)?.parse::<u64>().ok()?.checked_mul(1024)?;
        let slot = if name.starts_with("/dev/zram") {
            &mut devices.zram_bytes
        } else {
            &mut devices.other_bytes
        };
        *slot = slot.checked_add(bytes)?;
    }
    Some(devices)
}

/// A delegated subtree. Jobs are created under its `pmev-jobs` child so an
/// aggregate `memory.max` caps all concurrent sandboxes without starving the
/// supervisor leaf.
#[derive(Debug)]
pub struct CgroupRoot {
    dir: PathBuf,
    jobs_dir: PathBuf,
}

impl CgroupRoot {
    /// Takes over the current cgroup: its processes move to a leaf so that the
    /// controllers can be enabled for sibling job groups.
    pub fn from_current() -> Result<Self, SandboxError> {
        let own = Path::new(MOUNT).join(own_cgroup()?);
        if own.file_name().is_some_and(|name| name == SUPERVISOR) {
            let dir = own.parent().unwrap_or(Path::new(MOUNT)).to_path_buf();
            let root = Self {
                jobs_dir: dir.join(JOBS),
                dir,
            };
            root.require_controllers()?;
            root.enable_controllers()?;
            root.setup_jobs_group()?;
            return Ok(root);
        }
        let root = Self {
            jobs_dir: own.join(JOBS),
            dir: own,
        };
        root.require_controllers()?;
        let leaf = root.dir.join(SUPERVISOR);
        match fs::create_dir(&leaf) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(not_delegated(e)),
            _ => {}
        }
        // Processes may fork while they are being moved, so retry a few times.
        let mut attempt = 0;
        loop {
            root.move_processes(&leaf)?;
            match root.enable_controllers() {
                Ok(()) => break,
                Err(e) if attempt == 9 => return Err(e),
                Err(_) => attempt += 1,
            }
        }
        root.setup_jobs_group()?;
        Ok(root)
    }

    fn require_controllers(&self) -> Result<(), SandboxError> {
        let available = fs::read_to_string(self.dir.join("cgroup.controllers"))
            .map_err(|e| SandboxError::unsupported("cgroup v2", e))?;
        for name in CONTROLLERS {
            if !available.split_whitespace().any(|c| c == name) {
                return Err(SandboxError::unsupported(
                    "cgroup controllers",
                    format!("`{name}` is not available in {}", self.dir.display()),
                ));
            }
        }
        Ok(())
    }

    fn move_processes(&self, leaf: &Path) -> Result<(), SandboxError> {
        let pids = fs::read_to_string(self.dir.join("cgroup.procs")).map_err(not_delegated)?;
        for pid in pids.lines() {
            match write_control(&leaf.join("cgroup.procs"), pid) {
                Err(e) if e.raw_os_error() != Some(libc::ESRCH) => return Err(not_delegated(e)),
                _ => {}
            }
        }
        Ok(())
    }

    fn enable_controllers(&self) -> Result<(), SandboxError> {
        write_control(&self.dir.join("cgroup.subtree_control"), "+memory +pids")
            .map_err(not_delegated)
    }

    /// Creates `pmev-jobs`, cleans stale job cgroups from previous dead workers
    /// (both under `pmev-jobs` and legacy direct children of `self.dir`), enables
    /// `+memory +pids` for job leaves, and enforces an aggregate `memory.max`.
    fn setup_jobs_group(&self) -> Result<(), SandboxError> {
        match fs::create_dir(&self.jobs_dir) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(not_delegated(e)),
            _ => {}
        }
        self.remove_stale_jobs();
        write_control(
            &self.jobs_dir.join("cgroup.subtree_control"),
            "+memory +pids",
        )
        .map_err(not_delegated)?;
        let host = host_memory()?;
        let mut cap = aggregate_jobs_memory_cap(host);
        if self
            .dir
            .file_name()
            .is_some_and(|name| name == HOME_SERVICE)
        {
            if let Some(max) = memory_limit(&self.dir, "memory.max")
                .map_err(SandboxError::io("read service limit"))?
                .filter(|max| is_home_ceiling(host.total_bytes, *max))
            {
                cap = cap.min(max.saturating_sub(SUPERVISOR_RESERVE));
            }
        }
        write_control(&self.jobs_dir.join("memory.max"), &cap.to_string()).map_err(|e| {
            SandboxError::unsupported("cgroup aggregate limit", format!("memory.max: {e}"))
        })?;
        Ok(())
    }

    /// Best effort: groups left behind by a worker that was killed.
    fn remove_stale_jobs(&self) {
        remove_stale_jobs_in(&self.jobs_dir);
        remove_stale_jobs_in(&self.dir);
    }
}

fn remove_stale_jobs_in(parent: &Path) {
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let owner = name
            .to_str()
            .and_then(|n| n.strip_prefix(JOB_PREFIX))
            .and_then(|n| n.split('-').next())
            .and_then(|n| n.parse::<u32>().ok());
        if owner.is_some_and(|pid| !Path::new(&format!("/proc/{pid}")).exists()) {
            let _ = write_control(&entry.path().join("cgroup.kill"), "1");
            remove_group(&entry.path());
        }
    }
}

fn not_delegated(e: io::Error) -> SandboxError {
    SandboxError::unsupported(
        "cgroup delegation",
        format!("{e}; run the worker in a unit or user scope with Delegate=yes"),
    )
}

fn parse_own_cgroup(text: &str) -> Option<&str> {
    // A second line means a v1 hierarchy is mounted as well.
    let mut lines = text.lines();
    let path = lines.next()?.strip_prefix("0::/")?;
    let relative = path.is_empty() || path.split('/').all(|c| !matches!(c, "" | "." | ".."));
    (lines.next().is_none() && relative).then_some(path)
}

/// Control files are never created, so a missing feature surfaces as an error.
fn write_control(path: &Path, value: &str) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .open(path)?
        .write_all(value.as_bytes())
}

fn remove_group(dir: &Path) {
    // Killed members leave the group asynchronously.
    for _ in 0..100 {
        match fs::remove_dir(dir) {
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => {
                thread::sleep(Duration::from_millis(10));
            }
            _ => return,
        }
    }
}

/// One run. Dropping it kills every member and removes the group.
#[derive(Debug)]
pub(crate) struct JobCgroup {
    dir: PathBuf,
    handle: File,
}

impl JobCgroup {
    pub(crate) fn create(
        root: &CgroupRoot,
        limits: &Limits,
        memory_bytes: u64,
    ) -> Result<Self, SandboxError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let swap_bytes = match limits.swap_bytes {
            0 => 0,
            requested => swap_devices()?.allowance(requested),
        };
        let mut dir = None;
        for _ in 0..MAX_JOB_DIR_ATTEMPTS {
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let candidate = root
                .jobs_dir
                .join(format!("{JOB_PREFIX}{}-{id}", std::process::id()));
            match fs::create_dir(&candidate) {
                Ok(()) => {
                    dir = Some(candidate);
                    break;
                }
                // After an in-place exec the PID stays the same while NEXT resets to 0.
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(not_delegated(e)),
            }
        }
        let dir = dir.ok_or_else(|| {
            not_delegated(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "could not allocate a unique job cgroup name",
            ))
        })?;
        let handle = match File::open(&dir) {
            Ok(handle) => handle,
            Err(e) => {
                remove_group(&dir);
                return Err(not_delegated(e));
            }
        };
        // From here on `Drop` cleans up.
        let job = Self { dir, handle };
        // One extra slot for the sandbox init process.
        let processes = u64::from(limits.max_processes) + 1;
        for (file, value) in [
            ("memory.max", memory_bytes),
            ("memory.swap.max", swap_bytes),
            ("memory.oom.group", 1),
            ("pids.max", processes),
        ] {
            write_control(&job.dir.join(file), &value.to_string())
                .map_err(|e| SandboxError::unsupported("cgroup limit", format!("{file}: {e}")))?;
        }
        if !job.dir.join("cgroup.kill").exists() {
            return Err(SandboxError::unsupported(
                "cgroup.kill",
                "Linux 5.14 or newer is required",
            ));
        }
        if limits.watchdog.pressure.is_some() {
            job.pressure_percent()
                .map_err(|e| SandboxError::unsupported("memory pressure (PSI)", e))?;
        }
        job.private_bytes()
            .map_err(|e| SandboxError::unsupported("cgroup memory statistics", e))?;
        Ok(job)
    }

    /// Directory handle for `CLONE_INTO_CGROUP`.
    pub(crate) fn handle(&self) -> &File {
        &self.handle
    }

    pub(crate) fn kill(&self) -> io::Result<()> {
        write_control(&self.dir.join("cgroup.kill"), "1")
    }

    /// Anonymous plus shared memory. File-backed library pages are left out.
    pub(crate) fn private_bytes(&self) -> io::Result<u64> {
        let text = self.read("memory.stat")?;
        match (stat_value(&text, "anon"), stat_value(&text, "shmem")) {
            (Some(anon), Some(shmem)) => Ok(anon.saturating_add(shmem)),
            _ => Err(io::Error::other("memory.stat lacks anon or shmem")),
        }
    }

    pub(crate) fn pressure_percent(&self) -> io::Result<f64> {
        parse_pressure(&self.read("memory.pressure")?)
            .ok_or_else(|| io::Error::other("unexpected memory.pressure"))
    }

    pub(crate) fn current_bytes(&self) -> io::Result<u64> {
        self.number("memory.current")
    }

    /// Kernel-tracked peak. Missing before Linux 5.19.
    pub(crate) fn peak_bytes(&self) -> Option<u64> {
        self.number("memory.peak").ok()
    }

    pub(crate) fn oom_kills(&self) -> io::Result<u64> {
        self.event("memory.events", "oom_kill")
    }

    pub(crate) fn process_limit_hits(&self) -> io::Result<u64> {
        self.event("pids.events", "max")
    }

    fn read(&self, file: &str) -> io::Result<String> {
        fs::read_to_string(self.dir.join(file))
    }

    fn number(&self, file: &str) -> io::Result<u64> {
        self.read(file)?.trim().parse().map_err(io::Error::other)
    }

    fn event(&self, file: &str, key: &str) -> io::Result<u64> {
        stat_value(&self.read(file)?, key)
            .ok_or_else(|| io::Error::other(format!("{file} lacks {key}")))
    }
}

impl Drop for JobCgroup {
    fn drop(&mut self) {
        let _ = self.kill();
        remove_group(&self.dir);
    }
}

/// Value of an exact key in a `key value` file.
fn stat_value(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let (name, value) = line.split_once(' ')?;
        (name == key).then(|| value.trim().parse().ok())?
    })
}

/// `avg10` of the `some` line.
fn parse_pressure(text: &str) -> Option<f64> {
    let line = text.lines().find_map(|l| l.strip_prefix("some "))?;
    let value: f64 = line
        .split_whitespace()
        .find_map(|f| f.strip_prefix("avg10="))?
        .parse()
        .ok()?;
    value.is_finite().then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_text() {
        let host =
            parse_meminfo("MemTotal:  16 kB\nMemFree: 1 kB\nMemAvailable:   8 kB\n").unwrap();
        assert_eq!((host.total_bytes, host.available_bytes), (16384, 8192));
        assert_eq!(parse_meminfo("MemTotal: 16 kB\n"), None);
        assert_eq!(
            parse_meminfo("MemTotal: 99999999999999999999 kB\nMemAvailable: 1 kB"),
            None
        );

        let stat = "anon 10\nanon_thp 99\nshmem 5\n";
        assert_eq!(stat_value(stat, "anon"), Some(10));
        assert_eq!(stat_value(stat, "anon_"), None);
        assert_eq!(stat_value("max 3\noom_kill x\n", "oom_kill"), None);

        let psi = "some avg10=20.50 avg60=1.00 avg300=0.00 total=9\nfull avg10=7.00 total=1\n";
        assert_eq!(parse_pressure(psi), Some(20.5));
        assert_eq!(parse_pressure("full avg10=7.00"), None);
        assert_eq!(parse_pressure("some avg10=NaN"), None);
    }

    #[test]
    fn only_zram_counts_as_compressed_swap() {
        let header = "Filename Type Size Used Priority\n";
        assert_eq!(parse_swaps(header), Some(SwapDevices::default()));
        let text = format!("{header}/dev/zram0 partition 4 0 100\n/swap.img file 8 0 -2\n");
        assert_eq!(
            parse_swaps(&text),
            Some(SwapDevices {
                zram_bytes: 4096,
                other_bytes: 8192
            })
        );
        assert_eq!(
            parse_swaps(&format!("{header}/dev/zram0 partition x")),
            None
        );

        let devices = |zram_bytes, other_bytes| SwapDevices {
            zram_bytes,
            other_bytes,
        };
        assert_eq!(devices(0, 0).allowance(100), 0);
        assert_eq!(devices(0, 500).allowance(100), 0);
        assert_eq!(devices(500, 1).allowance(100), 0);
        assert_eq!(devices(500, 0).allowance(100), 100);
        assert_eq!(devices(50, 0).allowance(100), 50);
    }

    #[test]
    fn hybrid_or_foreign_hierarchies_are_refused() {
        assert_eq!(
            parse_own_cgroup("0::/user.slice/a.scope\n"),
            Some("user.slice/a.scope")
        );
        assert_eq!(parse_own_cgroup("0::/\n"), Some(""));
        assert_eq!(parse_own_cgroup("12:pids:/x\n0::/x\n"), None);
        assert_eq!(parse_own_cgroup("0::/x\n1:name=systemd:/x\n"), None);
        assert_eq!(parse_own_cgroup("0::/../x\n"), None);
        assert_eq!(parse_own_cgroup("0:://outside\n"), None);
        assert_eq!(parse_own_cgroup("0::/x/./y\n"), None);
    }

    /// Model a cgroup mount with ordinary files. These tests need no delegation.
    fn sample(host: HostMemory, relative: &str, files: &[(&str, &str)]) -> io::Result<HostMemory> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let mount = std::env::temp_dir().join(format!(
            "pmev-memory-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&mount).unwrap();
        fs::create_dir_all(mount.join(relative)).unwrap();
        for (name, value) in files {
            fs::write(mount.join(name), value).unwrap();
        }
        let result = effective_memory(&mount, Path::new(relative), host);
        fs::remove_dir_all(mount).unwrap();
        result
    }

    const BIG_HOST: HostMemory = HostMemory {
        total_bytes: 256 << 30,
        available_bytes: 128 << 30,
    };

    #[test]
    fn delegated_limit_survives_supervisor_move_and_warm_cache() {
        let controls = [
            ("user/memory.max", "max\n"),
            ("user/unit/memory.max", "8589934592\n"), // 8 GiB
            ("user/unit/memory.current", "7516192768\n"), // 7 GiB
            (
                "user/unit/memory.stat",
                "inactive_file 6442450944\nfile_dirty 536870912\nfile_writeback 536870912\n",
            ),
        ];
        let before = sample(BIG_HOST, "user/unit", &controls).unwrap();
        let mut moved = controls.to_vec();
        moved.push(("user/unit/pmev-supervisor/memory.max", "1024"));
        let after = sample(BIG_HOST, "user/unit/pmev-supervisor", &moved).unwrap();
        assert_eq!(before, after);
        assert_eq!(after.total_bytes, 8 << 30);
        assert_eq!(after.available_bytes, 6 << 30);
        assert_eq!(aggregate_jobs_memory_cap(after), 4 << 30);
        assert_eq!(after.sandbox_cap(), (6 << 30) * 3 / 5);
    }

    #[test]
    fn home_unit_is_already_half_the_machine_and_stays_a_hard_limit() {
        let config = [
            ("vm/memory.max", "8589934592"),
            ("vm/memory.current", "1342177280"),
            ("vm/pmev-worker.service/memory.max", "4294967296"),
            ("vm/pmev-worker.service/memory.current", "134217728"),
        ];
        for relative in [
            "vm/pmev-worker.service",
            "vm/pmev-worker.service/pmev-supervisor",
        ] {
            let host = sample(BIG_HOST, relative, &config).unwrap();
            assert_eq!(host.total_bytes, 8 << 30);
            assert_eq!(host.sandbox_cap(), (4 << 30) - SUPERVISOR_RESERVE);
            let mut busy = config;
            busy[3].1 = "3221225472";
            let host = sample(BIG_HOST, relative, &busy).unwrap();
            assert!((1 << 30) - host.sandbox_cap() <= 1);
            // If the outer host has less than this, the 60% rule still binds.
            let low = HostMemory {
                available_bytes: 1 << 30,
                ..BIG_HOST
            };
            assert_eq!(
                sample(low, relative, &busy).unwrap().sandbox_cap(),
                low.sandbox_cap()
            );
        }
        // The percentage may have been rounded down by half a page.
        assert!(is_home_ceiling((8 << 30) + 4096, 4 << 30));
        assert!(!is_home_ceiling(8 << 30, 3 << 30));
        let mut smaller = config;
        smaller[2].1 = "3221225472";
        let host = sample(BIG_HOST, "vm/pmev-worker.service", &smaller).unwrap();
        assert_eq!(host.total_bytes, 3 << 30);
        assert_eq!(host.sandbox_cap(), 3 << 29);
        // An identically sized generic cgroup is still a 4 GiB container.
        let other = sample(
            HostMemory {
                total_bytes: 8 << 30,
                available_bytes: 7 << 30,
            },
            "other.service",
            &[
                ("other.service/memory.max", "4294967296"),
                ("other.service/memory.current", "0"),
            ],
        )
        .unwrap();
        assert_eq!(other.total_bytes, 4 << 30);
    }

    #[test]
    fn idle_home_service_can_reuse_active_unmapped_cache_without_overcounting() {
        let stats = "file 6442450944\ninactive_file 2147483648\nfile_dirty 0\nfile_writeback 0\nshmem 0\nfile_mapped 1073741824\nunevictable 0\n";
        let mut config = vec![
            ("vm/memory.max", "17179869184"),
            ("vm/memory.current", "9663676416"),
            ("vm/pmev-worker.service/memory.max", "8589934592"),
            ("vm/pmev-worker.service/memory.current", "7516192768"),
            ("vm/pmev-worker.service/memory.stat", stats),
        ];
        let sample_cap = |files: &[(&str, &str)]| {
            sample(BIG_HOST, "vm/pmev-worker.service", files)
                .unwrap()
                .sandbox_cap()
        };
        // Parent has 7 GiB available. Its 60% rule binds even on a warm cache.
        assert_eq!(sample_cap(&config), (7u64 << 30) * 3 / 5);
        config[1].1 = "7516192768";
        config.push((
            "vm/memory.stat",
            "inactive_file 6442450944\nfile_dirty 0\nfile_writeback 0\n",
        ));
        let cap = sample_cap(&config);
        // 8 GiB service - 7 GiB current + 5 GiB clean and unmapped.
        assert!(((6 << 30) - 1..=(6 << 30)).contains(&cap));
        config.push(("vm/pmev-worker.service/memory.high", "8053063680"));
        assert_eq!(sample_cap(&config), (1u64 << 29) * 3 / 5);
        assert_eq!(clean_unmapped_file(stats, 1), None);
        assert_eq!(clean_unmapped_file("file 1\nshmem 0", 1), None);
        assert_eq!(
            clean_unmapped_file(
                "file 100\nfile_dirty 1\nfile_writeback 2\nshmem 4\nfile_mapped 8\nunevictable 16",
                100
            ),
            Some(69)
        );
    }

    #[test]
    fn high_does_not_count_inactive_pages_as_immediately_free() {
        let host = sample(
            BIG_HOST,
            "unit",
            &[
                ("unit/memory.max", "8589934592"),
                ("unit/memory.high", "6442450944"),
                ("unit/memory.current", "5368709120"),
                (
                    "unit/memory.stat",
                    "inactive_file 4294967296\nfile_dirty 0\nfile_writeback 0\n",
                ),
            ],
        )
        .unwrap();
        assert_eq!(host.total_bytes, 8 << 30);
        assert_eq!(host.available_bytes, 1 << 30);
    }

    #[test]
    fn ancestor_pressure_can_bind_more_tightly_than_the_leaf() {
        let controls = [
            ("memory.max", "16000"),
            ("memory.high", "14000"),
            ("memory.current", "12000"),
            ("unit/memory.max", "8000"),
            ("unit/memory.high", "max"),
            ("unit/memory.current", "1000"),
        ];
        let host = sample(BIG_HOST, "unit", &controls).unwrap();
        assert_eq!(host.total_bytes, 8000);
        assert_eq!(host.available_bytes, 2000);
        let physical = HostMemory {
            total_bytes: 4000,
            available_bytes: 750,
        };
        assert_eq!(sample(physical, "unit", &controls).unwrap(), physical);
        assert_eq!(sample(physical, "", &[]).unwrap(), physical);
    }

    #[test]
    fn malformed_limits_and_stale_stats_never_raise_the_budget() {
        assert!(sample(BIG_HOST, "", &[("memory.max", "not a number")]).is_err());
        assert!(sample(BIG_HOST, "", &[("memory.max", "1")]).is_err());
        let host = sample(
            BIG_HOST,
            "",
            &[
                ("memory.max", "2048"),
                ("memory.current", "2049"),
                (
                    "memory.stat",
                    "inactive_file 9999\nfile_dirty 0\nfile_writeback 0\n",
                ),
            ],
        )
        .unwrap();
        assert_eq!(host.total_bytes, 2048);
        assert_eq!(host.available_bytes, 0);
        assert_eq!(clean_inactive_file("inactive_file invalid", 42), None);
        assert_eq!(
            clean_inactive_file(
                "inactive_file 100\nfile_dirty 18446744073709551615\nfile_writeback 1\n",
                100
            ),
            Some(0)
        );
    }

    #[test]
    fn aggregate_cap_is_half_of_host_total_memory() {
        assert_eq!(
            aggregate_jobs_memory_cap(HostMemory {
                total_bytes: 32 << 30,
                available_bytes: 20 << 30,
            }),
            16 << 30
        );
        assert_eq!(
            aggregate_jobs_memory_cap(HostMemory {
                total_bytes: 0,
                available_bytes: 0,
            }),
            0
        );
    }

    #[test]
    fn stale_jobs_are_removed_from_both_jobs_subdir_and_legacy_root() {
        let nonce = std::time::UNIX_EPOCH
            .elapsed()
            .unwrap_or_default()
            .as_nanos();
        let base =
            std::env::temp_dir().join(format!("pmev-cgroup-stale-{}-{nonce}", std::process::id()));
        let jobs = base.join(JOBS);
        fs::create_dir_all(&jobs).unwrap();

        // Pick a PID that does not exist on this host.
        let dead_pid = (999_000_000u32..999_001_000u32)
            .find(|pid| !Path::new(&format!("/proc/{pid}")).exists())
            .expect("unused pid");
        let self_pid = std::process::id();

        let stale_new = jobs.join(format!("{JOB_PREFIX}{dead_pid}-0"));
        let stale_legacy = base.join(format!("{JOB_PREFIX}{dead_pid}-1"));
        let live_job = jobs.join(format!("{JOB_PREFIX}{self_pid}-0"));
        let supervisor = base.join(SUPERVISOR);
        for d in [&stale_new, &stale_legacy, &live_job, &supervisor] {
            fs::create_dir(d).unwrap();
        }

        let root = CgroupRoot {
            dir: base.clone(),
            jobs_dir: jobs.clone(),
        };
        root.remove_stale_jobs();

        assert!(!stale_new.exists());
        assert!(!stale_legacy.exists());
        assert!(live_job.exists());
        assert!(supervisor.exists());

        let _ = fs::remove_dir_all(&base);
    }
}

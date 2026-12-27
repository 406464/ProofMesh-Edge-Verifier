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
const CONTROLLERS: [&str; 2] = ["memory", "pids"];
const MAX_JOB_DIR_ATTEMPTS: u32 = 1024;

/// Aggregate hard memory ceiling for the shared `pmev-jobs` cgroup: half of total host RAM.
/// Kept independent of momentary `MemAvailable` so starting a second job never lowers the
/// ceiling underneath an already running job; cumulative 60%-available admission is enforced
/// per reservation by [`crate::limits::reserve_memory_cap`].
pub(crate) fn aggregate_jobs_memory_cap(host: HostMemory) -> u64 {
    host.total_bytes / 2
}

/// Reads `MemTotal` and `MemAvailable`.
pub fn host_memory() -> Result<HostMemory, SandboxError> {
    let text = fs::read_to_string("/proc/meminfo").map_err(SandboxError::io("read meminfo"))?;
    parse_meminfo(&text)
        .ok_or_else(|| SandboxError::unsupported("host memory probe", "unexpected /proc/meminfo"))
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
        let text =
            fs::read_to_string("/proc/self/cgroup").map_err(SandboxError::io("read own cgroup"))?;
        let relative = parse_own_cgroup(&text).ok_or_else(|| {
            SandboxError::unsupported("cgroup v2", "a pure unified hierarchy is required")
        })?;
        let own = Path::new(MOUNT).join(relative);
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
        let cap = aggregate_jobs_memory_cap(host_memory()?);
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
    (lines.next().is_none() && !path.split('/').any(|c| c == "..")).then_some(path)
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

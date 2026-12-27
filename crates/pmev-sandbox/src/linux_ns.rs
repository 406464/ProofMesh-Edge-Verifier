//! Unprivileged Linux sandbox: namespaces, a private root, Landlock, seccomp, rlimits.
//!
//! `clone3` creates the init process directly inside its cgroup and all namespaces. Init
//! builds the root, forks the program, reaps orphans and copies the requested outputs.
//! The worker may be multi-threaded, so code after `clone3` uses only system calls and
//! memory prepared in advance: no allocation, no locks, no panics.

use std::collections::BTreeSet;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use libc::{c_char, c_int, c_long, c_ulong, c_void};

use crate::limits::{process_memory_budget, ExecSpec, Limits, Watchdog, MIN_MEMORY_BYTES};
use crate::linux_cgroup::{host_memory, CgroupRoot, JobCgroup};
use crate::outcome::{Captured, ExecReport, KillReason, SandboxError, Termination};

/// Upper bound on how long a cancellation or an exit goes unnoticed.
const TICK: Duration = Duration::from_millis(50);
const SCRATCH_INODES: u64 = 65_536;
const MAX_OPEN_FILES: u64 = 4096;
const INNER_ID: u32 = 1000;
/// Error context for a program that could not be started.
const EXECUTE: &str = "execute program";
/// The dynamic loader and system libraries. Nothing else of the host is visible.
const SYSTEM_LIBRARIES: [&str; 4] = ["/usr/lib", "/usr/lib64", "/lib", "/lib64"];
const DEVICES: [&str; 5] = [
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/random",
    "/dev/urandom",
];

/// Protect a standalone worker and its descendants. Call once at process startup.
/// Sandbox users do not have to change their own process limits.
pub fn suppress_core_dumps() -> io::Result<()> {
    limit_core_dumps().map_err(io::Error::from_raw_os_error)
}

/// Runs one program at a time per call. Calls may overlap.
#[derive(Debug)]
pub struct Sandbox {
    cgroups: CgroupRoot,
}

impl Sandbox {
    /// Moves this process into a supervisor leaf of its delegated cgroup, then builds one
    /// complete sandbox to prove that this host allows it.
    pub fn new() -> Result<Self, SandboxError> {
        // SAFETY: no arguments, cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            return Err(SandboxError::unsupported(
                "unprivileged worker",
                "the sandbox must not be started as root",
            ));
        }
        landlock::abi()?;
        let this = Self {
            cgroups: CgroupRoot::from_current()?,
        };
        this.probe()?;
        Ok(this)
    }

    /// Kernel versions and sysctls do not tell whether every layer works: AppArmor, for
    /// one, lets the user namespace be created and then refuses the first mount. So run
    /// a program that does not exist. Failing to start it is the last possible step.
    fn probe(&self) -> Result<(), SandboxError> {
        let nonce = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
        let name = format!("pmev-probe-{}-{}", std::process::id(), nonce.as_nanos());
        let scratch = std::env::temp_dir().join(name);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&scratch)
            .map_err(SandboxError::io("create probe directory"))?;
        let spec = ExecSpec {
            program: "/usr/lib/pmev-probe-missing".into(),
            read_only: vec!["/usr/lib".into()],
            scratch: scratch.clone(),
            ..ExecSpec::default()
        };
        let mut limits = Limits::new(MIN_MEMORY_BYTES, Duration::from_secs(10));
        // Each run checks for PSI by itself, if it asks for it.
        limits.watchdog.pressure = None;
        let result = self.run(&spec, &limits, &AtomicBool::new(false));
        let _ = fs::remove_dir(&scratch);
        match result {
            Err(SandboxError::Io { context, source })
                if context == EXECUTE && source.kind() == io::ErrorKind::NotFound =>
            {
                Ok(())
            }
            Err(e) => Err(e),
            Ok(_) => Err(SandboxError::unsupported(
                "sandbox probe",
                "a missing program was reported as started",
            )),
        }
    }

    /// Blocks until every process of the run is gone. `cancel` may be set at any time.
    ///
    /// The program gets `/usr/lib` and `/lib*`, the `read_only` paths, a minimal `/dev`,
    /// its own `/proc`, and `scratch` as a size-limited tmpfs that counts as memory.
    /// Parent directories of `outputs` exist in scratch when the program starts.
    pub fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        spec.validate()?;
        limits.validate()?;
        // Reserve cumulatively before creating the job cgroup so concurrent callers
        // respect both 60%-available and 50%-total ceilings (O3). Declared before `job`
        // so the job cgroup is torn down before the budget lease is returned.
        let memory_lease =
            process_memory_budget().try_reserve(host_memory()?, limits.memory_bytes)?;
        let memory_bytes = memory_lease.bytes();
        require_empty_directory(&spec.scratch)?;
        let layout = Layout::new(spec)?;
        let abi = landlock::abi()?;

        let job = JobCgroup::create(&self.cgroups, limits, memory_bytes)?;
        let (stdin_read, stdin_write) = pipe()?;
        let (stdout_read, stdout_write) = pipe()?;
        let (stderr_read, stderr_write) = pipe()?;
        let (report_read, report_write) = pipe()?;
        let mut outputs = OutputFiles::create(&spec.scratch, &spec.outputs)?;
        let plan = Plan::new(
            spec,
            limits,
            &layout,
            abi,
            [&stdin_read, &stdout_write, &stderr_write, &report_write],
            &outputs.files,
        )?;

        let started = Instant::now();
        let pidfd = spawn_init(&plan, job.handle())?;
        drop((stdin_read, stdout_write, stderr_write, report_write));

        let (supervised, stdout, stderr) = thread::scope(|scope| {
            scope.spawn(move || {
                // The program may exit without reading everything.
                let _ = File::from(stdin_write).write_all(&spec.stdin);
            });
            let max = limits.max_stream_bytes;
            let stdout = scope.spawn(move || capture(stdout_read, max));
            let stderr = scope.spawn(move || capture(stderr_read, max));
            // Returns only after init is dead, which closes every pipe end above.
            let supervised = supervise(&pidfd, &job, limits, cancel, started);
            (supervised, stdout.join(), stderr.join())
        });
        let wall_time = started.elapsed();
        let (killed, sampled_peak) = supervised?;
        let (Ok(stdout), Ok(stderr)) = (stdout, stderr) else {
            return Err(SandboxError::Io {
                context: "capture program output",
                source: io::Error::other("reader thread panicked"),
            });
        };

        let message = InitReport::read(report_read)?;
        if let Some((step, errno)) = message.failure {
            return Err(setup_error(step, errno));
        }
        let oom = job
            .oom_kills()
            .map_err(SandboxError::io("read memory events"))?
            > 0;
        let termination = match (oom, killed, message.done) {
            (true, ..) => Termination::Killed(KillReason::MemoryLimit),
            (_, Some(reason), _) => Termination::Killed(reason),
            (_, None, Some(done)) => decode_status(done.status),
            (_, None, None) => {
                return Err(SandboxError::Io {
                    context: "supervise sandbox",
                    source: io::Error::other("sandbox init was killed from outside"),
                })
            }
        };
        let done = message.done.unwrap_or_default();
        Ok(ExecReport {
            termination,
            stdout: stdout.map_err(SandboxError::io("read stdout"))?,
            stderr: stderr.map_err(SandboxError::io("read stderr"))?,
            outputs: outputs.keep(done.collected),
            wall_time,
            memory_limit_bytes: memory_bytes,
            peak_memory_bytes: job.peak_bytes().unwrap_or(sampled_peak),
            process_limit_hits: job
                .process_limit_hits()
                .map_err(SandboxError::io("read process events"))?,
            scratch_exhausted: done.scratch_exhausted,
        })
    }
}

fn decode_status(status: c_int) -> Termination {
    if libc::WIFSIGNALED(status) {
        match libc::WTERMSIG(status) {
            libc::SIGXFSZ => Termination::Killed(KillReason::FileSizeLimit),
            signal => Termination::Signaled(signal),
        }
    } else {
        Termination::Exited(libc::WEXITSTATUS(status))
    }
}

fn setup_error(step: Step, errno: i32) -> SandboxError {
    let source = io::Error::from_raw_os_error(errno);
    match step {
        Step::Exec => SandboxError::Io {
            context: EXECUTE,
            source,
        },
        Step::IdMapping | Step::MountNamespace => namespace_error(step.name(), source),
        _ => SandboxError::unsupported(step.name(), source),
    }
}

/// Adds what the operator can do about refused user namespaces.
fn namespace_error(capability: &'static str, source: io::Error) -> SandboxError {
    let refused = [libc::EPERM, libc::EACCES, libc::ENOSPC, libc::EUSERS];
    if !source.raw_os_error().is_some_and(|e| refused.contains(&e)) {
        return SandboxError::unsupported(capability, source);
    }
    let hint = namespace_hint(|name| fs::read_to_string(Path::new("/proc/sys").join(name)).ok());
    SandboxError::unsupported(capability, format!("{source}; {hint}"))
}

fn namespace_hint(sysctl: impl Fn(&str) -> Option<String>) -> &'static str {
    let is = |name, value| sysctl(name).is_some_and(|v| v.trim() == value);
    // A nested user namespace can have a zero quota even when AppArmor allows
    // this executable. Check explicit prohibitions before a host-wide policy flag.
    if is("user/max_user_namespaces", "0") {
        "set the sysctl user.max_user_namespaces to a positive number"
    } else if is("kernel/unprivileged_userns_clone", "0") {
        "set the sysctl kernel.unprivileged_userns_clone=1"
    } else if is("kernel/apparmor_restrict_unprivileged_userns", "1") {
        "AppArmor restricts unprivileged user namespaces: install an AppArmor profile with \
         a `userns,` rule for the worker binary, or set the sysctl \
         kernel.apparmor_restrict_unprivileged_userns=0"
    } else {
        "allow unprivileged user namespaces for the worker (kernel, container or LSM policy)"
    }
}

fn require_empty_directory(path: &Path) -> Result<(), SandboxError> {
    let meta = fs::symlink_metadata(path).map_err(SandboxError::io("inspect scratch"))?;
    if !meta.is_dir() {
        return Err(SandboxError::invalid("scratch is not a directory"));
    }
    let mut entries = fs::read_dir(path).map_err(SandboxError::io("inspect scratch"))?;
    if entries.next().is_some() {
        return Err(SandboxError::invalid("scratch is not empty"));
    }
    Ok(())
}

/// Reads to the end but keeps at most `max` bytes, so the writer never blocks on us.
fn capture(fd: OwnedFd, max: usize) -> io::Result<Captured> {
    let mut file = File::from(fd);
    let mut out = Captured::default();
    let mut buffer = [0u8; 16 * 1024];
    loop {
        let n = match file.read(&mut buffer) {
            Ok(0) => return Ok(out),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let keep = n.min(max - out.bytes.len());
        out.bytes.extend_from_slice(&buffer[..keep]);
        out.truncated |= keep < n;
    }
}

/// Watches the run and reaps init. Returns the reason if it had to kill.
fn supervise(
    pidfd: &OwnedFd,
    job: &JobCgroup,
    limits: &Limits,
    cancel: &AtomicBool,
    started: Instant,
) -> Result<(Option<KillReason>, u64), SandboxError> {
    let mut watchdog = Watchdog::new(limits.watchdog.clone());
    let mut next_sample = Duration::ZERO;
    let mut peak = 0;
    let mut watch = || -> io::Result<Option<KillReason>> {
        loop {
            let elapsed = started.elapsed();
            if cancel.load(Ordering::Relaxed) {
                return Ok(Some(KillReason::Cancelled));
            }
            if elapsed >= limits.wall_time {
                return Ok(Some(KillReason::WallTimeout));
            }
            if elapsed >= next_sample {
                next_sample = elapsed + limits.watchdog.interval;
                peak = peak.max(job.current_bytes()?);
                let pressure = match limits.watchdog.pressure {
                    Some(_) => Some(job.pressure_percent()?),
                    None => None,
                };
                let reason = watchdog.observe(elapsed, job.private_bytes()?, pressure);
                if reason.is_some() {
                    return Ok(reason);
                }
            }
            let wait = TICK
                .min(limits.wall_time - elapsed)
                .min(next_sample.saturating_sub(elapsed));
            if wait_readable(pidfd, wait)? {
                return Ok(None);
            }
        }
    };
    let outcome = watch();
    if !matches!(outcome, Ok(None)) {
        // Losing sight of the run is as bad as a violation: stop everything.
        if job.kill().is_err() {
            kill_init(pidfd);
        }
    }
    reap(pidfd).map_err(SandboxError::io("reap sandbox init"))?;
    let reason = outcome.map_err(SandboxError::io("watch sandbox"))?;
    Ok((reason, peak))
}

fn wait_readable(fd: &OwnedFd, timeout: Duration) -> io::Result<bool> {
    let mut poll = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // Round up so that a sub-millisecond remainder does not spin.
    let ms = timeout.as_millis().min(1000) as c_int + 1;
    // SAFETY: `poll` points to one valid pollfd.
    match unsafe { libc::poll(&mut poll, 1, ms) } {
        -1 => match io::Error::last_os_error() {
            e if e.kind() == io::ErrorKind::Interrupted => Ok(false),
            e => Err(e),
        },
        n => Ok(n > 0),
    }
}

/// Killing init makes the kernel kill its whole PID namespace.
fn kill_init(pidfd: &OwnedFd) {
    // SAFETY: a null siginfo is allowed; the pidfd cannot refer to a recycled process.
    unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            libc::SIGKILL,
            ptr::null::<libc::siginfo_t>(),
            0,
        );
    }
}

fn reap(pidfd: &OwnedFd) -> io::Result<()> {
    loop {
        // SAFETY: siginfo_t is plain data and waitid fills it in. `__WALL` is needed
        // because init was created without an exit signal.
        let result = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(
                libc::P_PIDFD,
                pidfd.as_raw_fd() as libc::id_t,
                &mut info,
                libc::WEXITED | libc::__WALL,
            )
        };
        if result == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

fn pipe() -> Result<(OwnedFd, OwnedFd), SandboxError> {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for two descriptors.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(SandboxError::io("create pipe")(io::Error::last_os_error()));
    }
    // SAFETY: both descriptors were just created and are owned by nobody else.
    let pair = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    if fds.iter().any(|&fd| fd <= 2) {
        // Init rearranges 0, 1 and 2, so these must already be taken.
        return Err(SandboxError::invalid(
            "standard descriptors of the worker are closed",
        ));
    }
    Ok(pair)
}

/// Host-side files that init fills after the program has ended.
struct OutputFiles {
    scratch: PathBuf,
    names: Vec<PathBuf>,
    files: Vec<File>,
    kept: u64,
}

impl OutputFiles {
    fn create(scratch: &Path, names: &[PathBuf]) -> Result<Self, SandboxError> {
        let mut this = Self {
            scratch: scratch.to_path_buf(),
            names: Vec::new(),
            files: Vec::new(),
            kept: 0,
        };
        for name in names {
            let path = scratch.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(SandboxError::io("create output"))?;
            }
            this.names.push(name.clone());
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .map_err(SandboxError::io("create output"))?;
            this.files.push(file);
        }
        Ok(this)
    }

    fn keep(&mut self, collected: u64) -> Vec<PathBuf> {
        self.kept = collected;
        let names = self.names.iter().enumerate();
        names
            .filter(|(i, _)| collected >> i & 1 == 1)
            .map(|(_, name)| name.clone())
            .collect()
    }
}

impl Drop for OutputFiles {
    fn drop(&mut self) {
        for (i, name) in self.names.iter().enumerate() {
            if self.kept >> i & 1 == 0 {
                let _ = fs::remove_file(self.scratch.join(name));
            }
            for parent in name.ancestors().skip(1) {
                // Fails while the directory still holds a kept output.
                if parent.as_os_str().is_empty()
                    || fs::remove_dir(self.scratch.join(parent)).is_err()
                {
                    break;
                }
            }
        }
    }
}

struct Entry {
    path: PathBuf,
    is_dir: bool,
}

/// What the new root contains.
struct Layout {
    read_only: Vec<Entry>,
    links: Vec<(PathBuf, PathBuf)>,
}

impl Layout {
    fn new(spec: &ExecSpec) -> Result<Self, SandboxError> {
        for path in spec.read_only.iter().chain([&spec.scratch]) {
            if ["/proc", "/dev", "/sys"]
                .iter()
                .any(|r| path.starts_with(r))
            {
                return Err(SandboxError::invalid(
                    "kernel file systems cannot be exposed",
                ));
            }
        }
        let mut wanted: BTreeSet<PathBuf> = spec.read_only.iter().cloned().collect();
        let mut links = Vec::new();
        for library in SYSTEM_LIBRARIES.map(PathBuf::from) {
            let Ok(meta) = fs::symlink_metadata(&library) else {
                continue;
            };
            if wanted.contains(&library) {
                continue;
            }
            if !meta.is_symlink() {
                wanted.insert(library);
                continue;
            }
            if wanted
                .iter()
                .chain([&spec.scratch])
                .any(|p| p.starts_with(&library))
            {
                return Err(SandboxError::invalid(format!(
                    "{} is a symbolic link here; pass the resolved path",
                    library.display()
                )));
            }
            let target = fs::read_link(&library).map_err(SandboxError::io("read library link"))?;
            links.push((target, library));
        }
        let mut read_only: Vec<Entry> = Vec::new();
        // Sorted order puts a directory before everything below it.
        for path in wanted {
            if read_only.iter().any(|e| path.starts_with(&e.path)) {
                continue;
            }
            let meta = fs::metadata(&path).map_err(|source| SandboxError::Io {
                context: "inspect read-only path",
                source,
            })?;
            if !meta.is_dir() && !meta.is_file() {
                return Err(SandboxError::invalid(
                    "read-only paths must be files or directories",
                ));
            }
            read_only.push(Entry {
                is_dir: meta.is_dir(),
                path,
            });
        }
        // A library directory pulled in above must not swallow the scratch directory.
        if read_only.iter().any(|e| spec.scratch.starts_with(&e.path)) {
            return Err(SandboxError::invalid(
                "scratch lies inside a system directory",
            ));
        }
        Ok(Self { read_only, links })
    }
}

fn c_string(value: &OsStr) -> Result<CString, SandboxError> {
    CString::new(value.as_bytes())
        .map_err(|_| SandboxError::invalid("path, argument or variable contains a NUL byte"))
}

struct Bind {
    source: CString,
    target: CString,
    device: bool,
}

/// Everything the child needs, laid out before `clone3`.
struct Plan {
    stdio: [RawFd; 3],
    report: RawFd,
    outputs: Vec<RawFd>,
    /// Sorted descriptors above 2 that init keeps.
    keep: Vec<RawFd>,

    uid_map: CString,
    gid_map: CString,

    root: CString,
    root_options: CString,
    directories: Vec<CString>,
    files: Vec<CString>,
    links: Vec<(CString, CString)>,
    binds: Vec<Bind>,
    proc_target: CString,
    scratch_target: CString,
    scratch_options: CString,

    /// Paths below are as seen inside the new root.
    scratch: CString,
    output_parents: Vec<CString>,
    output_names: Vec<CString>,
    max_file_bytes: u64,
    scratch_bytes: u64,

    landlock: landlock::Rules,
    filter: Vec<libc::sock_filter>,
    program: CString,
    argv: Vec<*const c_char>,
    envp: Vec<*const c_char>,
    /// Owns what `argv` and `envp` point to.
    _strings: Vec<CString>,
}

impl Plan {
    fn new(
        spec: &ExecSpec,
        limits: &Limits,
        layout: &Layout,
        abi: u32,
        [stdin, stdout, stderr, report]: [&OwnedFd; 4],
        outputs: &[File],
    ) -> Result<Self, SandboxError> {
        // The new root is staged on top of the scratch directory.
        let staged = |path: &Path| {
            let below = path.strip_prefix("/").unwrap_or(path);
            c_string(spec.scratch.join(below).as_os_str())
        };
        let mut directories = BTreeSet::new();
        let mut files = Vec::new();
        let mut binds = Vec::new();
        let mut add_parents = |path: &Path| {
            directories.extend(path.ancestors().skip(1).map(Path::to_path_buf));
        };
        let mut own = vec![PathBuf::from("/proc"), spec.scratch.clone()];
        for entry in &layout.read_only {
            add_parents(&entry.path);
            if entry.is_dir {
                own.push(entry.path.clone());
            } else {
                files.push(staged(&entry.path)?);
            }
            binds.push(Bind {
                source: c_string(entry.path.as_os_str())?,
                target: staged(&entry.path)?,
                device: false,
            });
        }
        for device in DEVICES.map(Path::new) {
            add_parents(device);
            files.push(staged(device)?);
            binds.push(Bind {
                source: c_string(device.as_os_str())?,
                target: staged(device)?,
                device: true,
            });
        }
        let mut links = Vec::new();
        for (target, link) in &layout.links {
            add_parents(link);
            links.push((c_string(target.as_os_str())?, staged(link)?));
        }
        for path in &own {
            add_parents(path);
        }
        directories.extend(own);
        directories.remove(Path::new("/"));
        let directories = directories
            .iter()
            .map(|d| staged(d))
            .collect::<Result<Vec<_>, _>>()?;
        let root_inodes = directories.len() + files.len() + links.len() + 16;

        let mut output_parents = BTreeSet::new();
        for name in &spec.outputs {
            let parents = name.ancestors().skip(1);
            output_parents.extend(
                parents
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(|p| spec.scratch.join(p)),
            );
        }

        let mut strings = vec![c_string(spec.program.as_os_str())?];
        for arg in &spec.args {
            strings.push(c_string(arg)?);
        }
        let argc = strings.len();
        for (key, value) in &spec.env {
            let mut pair = key.clone();
            pair.push("=");
            pair.push(value);
            strings.push(c_string(&pair)?);
        }
        // Moving the `CString`s later does not move their heap buffers.
        let pointers = |part: &[CString]| {
            let list = part.iter().map(|s| s.as_ptr());
            list.chain([ptr::null()]).collect::<Vec<_>>()
        };

        let outputs: Vec<RawFd> = outputs.iter().map(AsRawFd::as_raw_fd).collect();
        let mut keep = outputs.clone();
        keep.push(report.as_raw_fd());
        keep.sort_unstable();
        // SAFETY: neither call takes arguments or can fail.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let text = |s: String| c_string(OsStr::new(&s));
        Ok(Self {
            stdio: [stdin, stdout, stderr].map(|fd| fd.as_raw_fd()),
            report: report.as_raw_fd(),
            outputs,
            keep,
            uid_map: text(format!("{INNER_ID} {uid} 1\n"))?,
            gid_map: text(format!("{INNER_ID} {gid} 1\n"))?,
            root: c_string(spec.scratch.as_os_str())?,
            root_options: text(format!("mode=0755,size=1m,nr_inodes={root_inodes}"))?,
            directories,
            files,
            links,
            binds,
            proc_target: staged(Path::new("/proc"))?,
            scratch_target: staged(&spec.scratch)?,
            scratch_options: text(format!(
                "mode=0700,size={},nr_inodes={SCRATCH_INODES}",
                limits.scratch_bytes
            ))?,
            scratch: c_string(spec.scratch.as_os_str())?,
            output_parents: output_parents
                .iter()
                .map(|p| c_string(p.as_os_str()))
                .collect::<Result<_, _>>()?,
            output_names: spec
                .outputs
                .iter()
                .map(|p| c_string(p.as_os_str()))
                .collect::<Result<_, _>>()?,
            max_file_bytes: limits.max_file_bytes,
            scratch_bytes: limits.scratch_bytes,
            landlock: landlock::Rules::new(
                abi,
                layout
                    .read_only
                    .iter()
                    .map(|e| (e.path.as_path(), e.is_dir)),
                &spec.scratch,
            )?,
            filter: seccomp::filter(),
            program: c_string(spec.program.as_os_str())?,
            argv: pointers(&strings[..argc]),
            envp: pointers(&strings[argc..]),
            _strings: strings,
        })
    }
}

fn spawn_init(plan: &Plan, cgroup: &File) -> Result<OwnedFd, SandboxError> {
    #[cfg(target_env = "gnu")]
    use libc::CLONE_INTO_CGROUP;
    // Linux UAPI <linux/sched.h>. libc 0.2.192 omits this clone3 flag on musl.
    #[cfg(not(target_env = "gnu"))]
    const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

    let mut pidfd: RawFd = -1;
    let namespaces = libc::CLONE_NEWUSER
        | libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWCGROUP;
    // SAFETY: `clone_args` is plain integers. Without CLONE_VM and with a null stack the
    // call behaves like fork: the child gets a copy of this stack and only runs
    // `init_main`, which restricts itself to system calls and never returns. Signals are
    // blocked across the call so that no handler of the worker can run in the child.
    let result = unsafe {
        let mut args: libc::clone_args = std::mem::zeroed();
        args.flags = (namespaces | libc::CLONE_PIDFD) as u32 as u64 | CLONE_INTO_CGROUP;
        args.pidfd = ptr::from_mut(&mut pidfd) as u64;
        args.cgroup = cgroup.as_raw_fd() as u64;
        let mut all: libc::sigset_t = std::mem::zeroed();
        let mut old: libc::sigset_t = std::mem::zeroed();
        libc::sigfillset(&mut all);
        libc::pthread_sigmask(libc::SIG_SETMASK, &all, &mut old);
        let result = libc::syscall(
            libc::SYS_clone3,
            &mut args as *mut libc::clone_args,
            size_of::<libc::clone_args>(),
        );
        if result == 0 {
            init_main(plan);
        }
        let error = io::Error::last_os_error();
        libc::pthread_sigmask(libc::SIG_SETMASK, &old, ptr::null_mut());
        if result < 0 {
            Err(error)
        } else {
            Ok(OwnedFd::from_raw_fd(pidfd))
        }
    };
    result.map_err(|e| namespace_error("namespaces and cgroup placement (clone3)", e))
}

/// Setup steps, reported by number from the child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
enum Step {
    Descriptors = 1,
    IdMapping,
    MountNamespace,
    ReadOnlyMounts,
    ScratchMount,
    ProcMount,
    RootSwitch,
    Privileges,
    Fork,
    ResourceLimits,
    Landlock,
    Seccomp,
    Exec,
}

impl Step {
    const ALL: [Self; 13] = [
        Self::Descriptors,
        Self::IdMapping,
        Self::MountNamespace,
        Self::ReadOnlyMounts,
        Self::ScratchMount,
        Self::ProcMount,
        Self::RootSwitch,
        Self::Privileges,
        Self::Fork,
        Self::ResourceLimits,
        Self::Landlock,
        Self::Seccomp,
        Self::Exec,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Descriptors => "descriptor cleanup",
            Self::IdMapping => "user namespace mapping",
            Self::MountNamespace => "mount namespace",
            Self::ReadOnlyMounts => "read-only mounts",
            Self::ScratchMount => "scratch tmpfs",
            Self::ProcMount => "private /proc",
            Self::RootSwitch => "pivot_root",
            Self::Privileges => "privilege drop",
            Self::Fork => "program process",
            Self::ResourceLimits => "resource limits",
            Self::Landlock => "Landlock",
            Self::Seccomp => "seccomp",
            Self::Exec => "program start",
        }
    }
}

const RECORD_FAILURE: i64 = 1;
const RECORD_DONE: i64 = 2;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Done {
    status: c_int,
    scratch_exhausted: bool,
    /// Bit `i` stands for output `i`.
    collected: u64,
}

/// Records of four `i64` each. Only trusted setup code ever holds the write end.
#[derive(Debug, Default)]
struct InitReport {
    failure: Option<(Step, i32)>,
    done: Option<Done>,
}

impl InitReport {
    fn read(fd: OwnedFd) -> Result<Self, SandboxError> {
        let mut bytes = Vec::new();
        File::from(fd)
            .take(4096)
            .read_to_end(&mut bytes)
            .map_err(SandboxError::io("read sandbox report"))?;
        Self::parse(&bytes).ok_or_else(|| SandboxError::Io {
            context: "read sandbox report",
            source: io::Error::from(io::ErrorKind::InvalidData),
        })
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut report = Self::default();
        let (records, rest) = bytes.as_chunks::<32>();
        if !rest.is_empty() {
            return None;
        }
        for record in records {
            let mut words = [0i64; 4];
            for (word, raw) in words.iter_mut().zip(record.as_chunks::<8>().0) {
                *word = i64::from_ne_bytes(*raw);
            }
            let [kind, a, b, c] = words;
            match kind {
                RECORD_FAILURE => {
                    let step = Step::ALL.into_iter().find(|s| *s as i64 == a)?;
                    report.failure.get_or_insert((step, i32::try_from(b).ok()?));
                }
                RECORD_DONE => {
                    report.done = Some(Done {
                        status: i32::try_from(a).ok()?,
                        scratch_exhausted: b != 0,
                        collected: c as u64,
                    });
                }
                _ => return None,
            }
        }
        Some(report)
    }
}

// ---------------------------------------------------------------------------
// Child side. System calls only from here to the end of `execute_program`.
// ---------------------------------------------------------------------------

type Sys<T = ()> = Result<T, c_int>;

fn errno() -> c_int {
    // SAFETY: always a valid pointer for the calling thread.
    unsafe { *libc::__errno_location() }
}

fn check(result: c_long) -> Sys<c_long> {
    if result < 0 {
        Err(errno())
    } else {
        Ok(result)
    }
}

fn send(report: RawFd, record: [i64; 4]) {
    // SAFETY: the buffer is 32 readable bytes. Pipe writes this small are atomic.
    unsafe { libc::write(report, record.as_ptr().cast(), size_of_val(&record)) };
}

fn fail(report: RawFd, step: Step, errno: c_int) -> ! {
    send(report, [RECORD_FAILURE, step as i64, errno.into(), 0]);
    // SAFETY: `_exit` runs no destructors or atexit handlers.
    unsafe { libc::_exit(127) }
}

fn mount(source: &CStr, target: &CStr, kind: &CStr, flags: c_ulong, data: &CStr) -> Sys {
    // SAFETY: all arguments are NUL-terminated strings that outlive the call.
    check(unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            kind.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    } as c_long)?;
    Ok(())
}

const ATTR_RDONLY: u64 = 0x1;
const ATTR_NOSUID: u64 = 0x2;
const ATTR_NODEV: u64 = 0x4;
const ATTR_NOEXEC: u64 = 0x8;

fn set_mount_attributes(target: &CStr, attributes: u64, recursive: bool) -> Sys {
    #[repr(C)]
    struct MountAttr {
        attr_set: u64,
        attr_clr: u64,
        propagation: u64,
        userns_fd: u64,
    }
    let attr = MountAttr {
        attr_set: attributes,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    let flags = if recursive { libc::AT_RECURSIVE } else { 0 };
    // SAFETY: `attr` matches the first version of the kernel structure and its size.
    check(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            libc::AT_FDCWD,
            target.as_ptr(),
            flags,
            &attr as *const MountAttr,
            size_of::<MountAttr>(),
        )
    })?;
    Ok(())
}

fn make_directory(path: &CStr) -> Sys {
    // SAFETY: valid string.
    check(unsafe { libc::mkdir(path.as_ptr(), 0o755) } as c_long)?;
    Ok(())
}

fn change_directory(path: &CStr) -> Sys {
    // SAFETY: valid string.
    check(unsafe { libc::chdir(path.as_ptr()) } as c_long)?;
    Ok(())
}

fn write_file(path: &CStr, content: &CStr) -> Sys {
    let bytes = content.to_bytes();
    // SAFETY: valid string and buffer; the descriptor is closed exactly once.
    unsafe {
        let fd = check(libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) as c_long)?;
        let written = check(libc::write(fd as c_int, bytes.as_ptr().cast(), bytes.len()) as c_long);
        libc::close(fd as c_int);
        if written? != bytes.len() as c_long {
            return Err(libc::EIO);
        }
    }
    Ok(())
}

// A piped core_pattern (notably WSL's /wsl-capture-crash) ignores RLIMIT_CORE=0.
// Linux fs/coredump.c skips the pipe for exactly one byte, its recursion guard.
// This is also below the ELF minimum for a regular core file. Both the limit
// and the VMA filter survive exec, unlike PR_SET_DUMPABLE.
fn limit_core_dumps() -> Sys {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: the limit is local, and the hard limit is never increased.
    unsafe {
        check(libc::getrlimit(libc::RLIMIT_CORE, &mut limit) as c_long)?;
        if limit.rlim_max != 0 {
            limit.rlim_cur = 1;
            limit.rlim_max = 1;
            check(libc::setrlimit(libc::RLIMIT_CORE, &limit) as c_long)?;
        }
    }
    // With an inherited hard zero we cannot select the pipe guard. Require the
    // filter in that case to exclude memory pages, even if headers are collected.
    let mask = write_file(c"/proc/self/coredump_filter", c"0x0");
    if limit.rlim_max == 0 {
        mask?;
    }
    Ok(())
}

fn prctl(option: c_int, value: c_ulong) -> Sys {
    // SAFETY: only used with options that take plain integers.
    check(
        unsafe { libc::prctl(option, value, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong) } as c_long,
    )?;
    Ok(())
}

/// First process of the PID namespace. It still holds a copy of the worker's memory, so
/// it is made non-dumpable, hidden from `/proc`, and outside the program's Landlock domain.
fn init_main(plan: &Plan) -> ! {
    if let Err((step, errno)) = build_root(plan) {
        fail(plan.report, step, errno);
    }
    // SAFETY: a raw fork-like clone avoids the atfork handlers and locks of libc. The
    // child only runs `execute_program`, which never returns.
    let child = unsafe { libc::syscall(libc::SYS_clone, libc::SIGCHLD as c_long, 0, 0, 0, 0) };
    match check(child) {
        Err(errno) => fail(plan.report, Step::Fork, errno),
        Ok(0) => execute_program(plan),
        Ok(pid) => finish(plan, pid as libc::pid_t),
    }
}

fn build_root(plan: &Plan) -> Result<(), (Step, c_int)> {
    let at = |step: Step| move |errno: c_int| (step, errno);

    prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as c_ulong).map_err(at(Step::Descriptors))?;
    arrange_descriptors(plan).map_err(at(Step::Descriptors))?;
    limit_core_dumps().map_err(at(Step::ResourceLimits))?;

    // A worker that made itself non-dumpable could not write its own id maps.
    prctl(libc::PR_SET_DUMPABLE, 1)
        .and_then(|()| write_file(c"/proc/self/setgroups", c"deny"))
        .and_then(|()| write_file(c"/proc/self/uid_map", &plan.uid_map))
        .and_then(|()| write_file(c"/proc/self/gid_map", &plan.gid_map))
        .and_then(|()| prctl(libc::PR_SET_DUMPABLE, 0))
        .map_err(at(Step::IdMapping))?;

    mount(c"none", c"/", c"", libc::MS_REC | libc::MS_PRIVATE, c"")
        .map_err(at(Step::MountNamespace))?;
    let quiet = libc::MS_NOSUID | libc::MS_NODEV;
    mount(c"tmpfs", &plan.root, c"tmpfs", quiet, &plan.root_options)
        .map_err(at(Step::MountNamespace))?;
    for directory in &plan.directories {
        make_directory(directory).map_err(at(Step::MountNamespace))?;
    }
    for file in &plan.files {
        // SAFETY: valid string; the descriptor is closed at once.
        unsafe {
            let flags = libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC;
            let fd = check(libc::open(file.as_ptr(), flags, 0o444) as c_long)
                .map_err(at(Step::MountNamespace))?;
            libc::close(fd as c_int);
        }
    }
    for (target, link) in &plan.links {
        // SAFETY: valid strings.
        check(unsafe { libc::symlink(target.as_ptr(), link.as_ptr()) } as c_long)
            .map_err(at(Step::MountNamespace))?;
    }
    for bind in &plan.binds {
        let attributes = if bind.device {
            ATTR_NOSUID | ATTR_NOEXEC
        } else {
            ATTR_RDONLY | ATTR_NOSUID | ATTR_NODEV
        };
        let flags = libc::MS_BIND | libc::MS_REC;
        mount(&bind.source, &bind.target, c"", flags, c"")
            .and_then(|()| set_mount_attributes(&bind.target, attributes, true))
            .map_err(at(Step::ReadOnlyMounts))?;
    }
    let inert = quiet | libc::MS_NOEXEC;
    let options = &plan.scratch_options;
    mount(c"tmpfs", &plan.scratch_target, c"tmpfs", inert, options)
        .map_err(at(Step::ScratchMount))?;
    let options = c"hidepid=2,subset=pid";
    mount(c"proc", &plan.proc_target, c"proc", inert, options).map_err(at(Step::ProcMount))?;

    change_directory(&plan.root)
        .and_then(|()| {
            // Stacks the old root on top of the new one, then detaches it.
            // SAFETY: valid strings.
            unsafe {
                check(libc::syscall(
                    libc::SYS_pivot_root,
                    c".".as_ptr(),
                    c".".as_ptr(),
                ))?;
                check(libc::umount2(c".".as_ptr(), libc::MNT_DETACH) as c_long)
            }
        })
        .and_then(|_| change_directory(c"/"))
        .and_then(|()| set_mount_attributes(c"/", ATTR_RDONLY | ATTR_NOSUID | ATTR_NODEV, false))
        .map_err(at(Step::RootSwitch))?;
    for directory in &plan.output_parents {
        make_directory(directory).map_err(at(Step::ScratchMount))?;
    }
    let name = b"sandbox";
    // SAFETY: valid buffer of the given length.
    check(unsafe { libc::sethostname(name.as_ptr().cast(), name.len()) } as c_long)
        .map_err(at(Step::RootSwitch))?;

    drop_privileges().map_err(at(Step::Privileges))
}

/// Installs the pipes as stdio and closes everything the worker had open.
fn arrange_descriptors(plan: &Plan) -> Sys {
    for (target, &fd) in plan.stdio.iter().enumerate() {
        // SAFETY: plain descriptor numbers.
        check(unsafe { libc::dup2(fd, target as c_int) } as c_long)?;
    }
    let mut first = 3;
    for &fd in &plan.keep {
        close_range(first, fd as u32 - 1, 0)?;
        first = fd as u32 + 1;
    }
    close_range(first, u32::MAX, 0)
}

fn close_range(first: u32, last: u32, flags: u32) -> Sys {
    if first <= last {
        // SAFETY: no Rust object that owns a closed descriptor is used in the child.
        check(unsafe { libc::syscall(libc::SYS_close_range, first, last, flags) })?;
    }
    Ok(())
}

/// Gives up every capability in the new user namespace for this process and its children.
fn drop_privileges() -> Sys {
    for capability in 0..64 {
        match prctl(libc::PR_CAPBSET_DROP, capability) {
            // Past the last capability this kernel knows.
            Err(libc::EINVAL) => break,
            other => other?,
        }
    }
    #[repr(C)]
    struct Header {
        version: u32,
        pid: c_int,
    }
    let header = Header {
        version: 0x2008_0522,
        pid: 0,
    };
    let empty = [0u32; 6];
    // SAFETY: version 3 takes two sets of three 32-bit words.
    check(unsafe { libc::syscall(libc::SYS_capset, &header as *const Header, empty.as_ptr()) })?;
    prctl(libc::PR_SET_NO_NEW_PRIVS, 1)
}

/// Waits for the program, ends its leftovers, saves the outputs and reports.
fn finish(plan: &Plan, program: libc::pid_t) -> ! {
    let mut status: c_int = 0;
    // SAFETY: `status` is valid; the descriptors belong to this process. The first loop
    // reaps orphans too. `kill(-1)` never signals the caller.
    let scratch = unsafe {
        for fd in 0..3 {
            libc::close(fd);
        }
        loop {
            let pid = libc::waitpid(-1, &mut status, libc::__WALL);
            if pid == program {
                break;
            }
            if pid < 0 && errno() != libc::EINTR {
                libc::_exit(1);
            }
        }
        libc::kill(-1, libc::SIGKILL);
        let mut ignored: c_int = 0;
        while libc::waitpid(-1, &mut ignored, libc::__WALL) > 0 || errno() == libc::EINTR {}
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        libc::open(plan.scratch.as_ptr(), flags)
    };
    let mut collected = 0u64;
    let mut budget = plan.scratch_bytes;
    for (i, (name, &target)) in plan.output_names.iter().zip(&plan.outputs).enumerate() {
        let limit = budget.min(plan.max_file_bytes);
        if let Ok(size) = copy_output(scratch, name, target, limit) {
            collected |= 1 << i;
            budget -= size;
        }
    }
    send(
        plan.report,
        [
            RECORD_DONE,
            status.into(),
            is_exhausted(scratch).into(),
            collected as i64,
        ],
    );
    // SAFETY: ends the namespace without running destructors.
    unsafe { libc::_exit(0) }
}

fn is_exhausted(scratch: RawFd) -> bool {
    // SAFETY: statfs is plain data filled in by the kernel.
    unsafe {
        let mut info: libc::statfs = std::mem::zeroed();
        libc::fstatfs(scratch, &mut info) == 0 && (info.f_bavail == 0 || info.f_ffree == 0)
    }
}

/// The program chose what `name` refers to, so links and special files are refused.
fn copy_output(scratch: RawFd, name: &CStr, target: RawFd, limit: u64) -> Sys<u64> {
    // SAFETY: plain system calls on valid buffers; `source` is closed on every path.
    unsafe {
        let mut how: libc::open_how = std::mem::zeroed();
        how.flags = (libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) as u64;
        how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
        let source = check(libc::syscall(
            libc::SYS_openat2,
            scratch,
            name.as_ptr(),
            &how as *const libc::open_how,
            size_of::<libc::open_how>(),
        ))? as c_int;
        let mut info: libc::stat = std::mem::zeroed();
        let mut result = check(libc::fstat(source, &mut info) as c_long).map(|_| 0u64);
        let regular = info.st_mode & libc::S_IFMT == libc::S_IFREG;
        let size = info.st_size as u64;
        if result.is_ok() && (!regular || size > limit) {
            result = Err(libc::EFBIG);
        }
        while let Ok(done) = result {
            if done == size {
                break;
            }
            let chunk = (size - done).min(1 << 20) as usize;
            result = match check(libc::sendfile(target, source, ptr::null_mut(), chunk) as c_long) {
                Ok(0) => Err(libc::EIO),
                Ok(n) => Ok(done + n as u64),
                Err(e) => Err(e),
            };
        }
        libc::close(source);
        result
    }
}

fn execute_program(plan: &Plan) -> ! {
    let ready = reset_process(plan)
        .map_err(|e| (Step::ResourceLimits, e))
        .and_then(|()| plan.landlock.enforce().map_err(|e| (Step::Landlock, e)))
        .and_then(|()| seccomp::enforce(&plan.filter).map_err(|e| (Step::Seccomp, e)));
    if let Err((step, errno)) = ready {
        fail(plan.report, step, errno);
    }
    // SAFETY: both arrays are null-terminated and point into `plan`.
    unsafe {
        libc::execve(
            plan.program.as_ptr(),
            plan.argv.as_ptr(),
            plan.envp.as_ptr(),
        )
    };
    fail(plan.report, Step::Exec, errno())
}

fn reset_process(plan: &Plan) -> Sys {
    // SAFETY: plain system calls on local data. Restoring default dispositions matters
    // because ignored signals survive exec.
    unsafe {
        for signal in 1..=64 {
            libc::signal(signal, libc::SIG_DFL);
        }
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        libc::sigprocmask(libc::SIG_SETMASK, &none, ptr::null_mut());
        check(libc::setsid() as c_long)?;
        let mut open_files: libc::rlimit = std::mem::zeroed();
        check(libc::getrlimit(libc::RLIMIT_NOFILE, &mut open_files) as c_long)?;
        for (resource, value) in [
            (libc::RLIMIT_FSIZE, plan.max_file_bytes),
            (libc::RLIMIT_MSGQUEUE, 0),
            (libc::RLIMIT_NOFILE, MAX_OPEN_FILES.min(open_files.rlim_max)),
        ] {
            let limit = libc::rlimit {
                rlim_cur: value,
                rlim_max: value,
            };
            check(libc::setrlimit(resource, &limit) as c_long)?;
        }
    }
    change_directory(&plan.scratch)?;
    close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC)
}

/// Second barrier behind the mount namespace, also covering TCP, signals and ptrace.
mod landlock {
    use super::*;

    const EXECUTE: u64 = 1 << 0;
    const WRITE_FILE: u64 = 1 << 1;
    const READ_FILE: u64 = 1 << 2;
    const READ_DIR: u64 = 1 << 3;
    const REMOVE_DIR: u64 = 1 << 4;
    const REMOVE_FILE: u64 = 1 << 5;
    const MAKE_DIR: u64 = 1 << 7;
    const MAKE_REG: u64 = 1 << 8;
    const MAKE_SYM: u64 = 1 << 12;
    const REFER: u64 = 1 << 13;
    const TRUNCATE: u64 = 1 << 14;

    #[repr(C)]
    struct RulesetAttr {
        access_fs: u64,
        access_net: u64,
        scoped: u64,
    }

    #[repr(C, packed)]
    struct PathBeneath {
        allowed_access: u64,
        parent_fd: i32,
    }

    /// Asks the kernel, so a disabled Landlock is caught before anything runs.
    pub(super) fn abi() -> Result<u32, SandboxError> {
        const VERSION: u32 = 1;
        // SAFETY: the documented version query: null attribute, zero size.
        let version = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                ptr::null::<c_void>(),
                0usize,
                VERSION,
            )
        };
        if version < 1 {
            return Err(SandboxError::unsupported(
                "Landlock",
                io::Error::last_os_error(),
            ));
        }
        Ok(version as u32)
    }

    pub(super) struct Rules {
        handled: RulesetAttr,
        paths: Vec<(CString, u64)>,
    }

    impl Rules {
        pub(super) fn new<'a>(
            abi: u32,
            read_only: impl Iterator<Item = (&'a Path, bool)>,
            scratch: &Path,
        ) -> Result<Self, SandboxError> {
            // Every file system right known to this ABI is handled, hence denied by default.
            let bits = match abi {
                1 => 13,
                2 => 14,
                3 | 4 => 15,
                _ => 16,
            };
            let known = (1u64 << bits) - 1;
            let handled = RulesetAttr {
                access_fs: known,
                access_net: if abi >= 4 { 0b11 } else { 0 },
                scoped: if abi >= 6 { 0b11 } else { 0 },
            };
            let mut paths = Vec::new();
            let mut allow = |path: &Path, access: u64| -> Result<(), SandboxError> {
                paths.push((c_string(path.as_os_str())?, access & known));
                Ok(())
            };
            for (path, is_dir) in read_only {
                let directory = if is_dir { READ_DIR } else { 0 };
                allow(path, READ_FILE | EXECUTE | directory)?;
            }
            let write = READ_FILE | WRITE_FILE | TRUNCATE;
            let edit = REMOVE_DIR | REMOVE_FILE | MAKE_DIR | MAKE_REG | MAKE_SYM | REFER;
            allow(scratch, write | READ_DIR | edit)?;
            allow(Path::new("/dev"), write | READ_DIR)?;
            allow(Path::new("/proc"), READ_FILE | READ_DIR)?;
            Ok(Self { handled, paths })
        }

        /// Child side.
        pub(super) fn enforce(&self) -> Sys {
            const PATH_BENEATH: c_int = 1;
            // SAFETY: the structures match the kernel ABI. Unknown trailing fields are
            // zero on older kernels, which they accept. Descriptors are close-on-exec.
            unsafe {
                let ruleset = check(libc::syscall(
                    libc::SYS_landlock_create_ruleset,
                    &self.handled as *const RulesetAttr,
                    size_of::<RulesetAttr>(),
                    0,
                ))?;
                for (path, access) in &self.paths {
                    let flags = libc::O_PATH | libc::O_CLOEXEC;
                    let fd = check(libc::open(path.as_ptr(), flags) as c_long)?;
                    let rule = PathBeneath {
                        allowed_access: *access,
                        parent_fd: fd as i32,
                    };
                    let added = check(libc::syscall(
                        libc::SYS_landlock_add_rule,
                        ruleset,
                        PATH_BENEATH,
                        &rule as *const PathBeneath,
                        0,
                    ));
                    libc::close(fd as c_int);
                    added?;
                }
                check(libc::syscall(libc::SYS_landlock_restrict_self, ruleset, 0))?;
                libc::close(ruleset as c_int);
            }
            Ok(())
        }
    }
}

/// Allow list. Anything else, including sockets, `clone3`, `ptrace`, `mount`, `bpf`,
/// `io_uring` and `memfd_create`, fails with ENOSYS so that libraries fall back cleanly.
mod seccomp {
    use super::*;

    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xC000_003E;
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xC000_00B7;
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    compile_error!("the seccomp filter supports x86_64 and aarch64 only");

    #[rustfmt::skip]
    const ALLOWED: &[c_long] = &[
        // Files.
        libc::SYS_read, libc::SYS_write, libc::SYS_readv, libc::SYS_writev,
        libc::SYS_pread64, libc::SYS_pwrite64, libc::SYS_preadv, libc::SYS_pwritev,
        libc::SYS_preadv2, libc::SYS_pwritev2, libc::SYS_openat, libc::SYS_openat2,
        libc::SYS_close, libc::SYS_close_range, libc::SYS_lseek, libc::SYS_fstat,
        libc::SYS_newfstatat, libc::SYS_statx, libc::SYS_statfs, libc::SYS_fstatfs,
        libc::SYS_faccessat, libc::SYS_faccessat2, libc::SYS_readlinkat, libc::SYS_getdents64,
        libc::SYS_mkdirat, libc::SYS_unlinkat, libc::SYS_renameat, libc::SYS_renameat2,
        libc::SYS_linkat, libc::SYS_symlinkat, libc::SYS_fchmod, libc::SYS_fchmodat,
        libc::SYS_utimensat, libc::SYS_umask, libc::SYS_truncate, libc::SYS_ftruncate,
        libc::SYS_fallocate, libc::SYS_fadvise64, libc::SYS_fsync, libc::SYS_fdatasync,
        libc::SYS_flock, libc::SYS_fcntl, libc::SYS_dup, libc::SYS_dup3, libc::SYS_pipe2,
        libc::SYS_sendfile, libc::SYS_copy_file_range, libc::SYS_getcwd, libc::SYS_chdir,
        libc::SYS_fchdir, libc::SYS_ppoll, libc::SYS_pselect6, libc::SYS_epoll_create1,
        libc::SYS_epoll_ctl, libc::SYS_epoll_pwait, libc::SYS_epoll_pwait2, libc::SYS_eventfd2,
        libc::SYS_timerfd_create, libc::SYS_timerfd_settime, libc::SYS_timerfd_gettime,
        // Memory.
        libc::SYS_mmap, libc::SYS_munmap, libc::SYS_mremap, libc::SYS_mprotect, libc::SYS_madvise,
        libc::SYS_msync, libc::SYS_mincore, libc::SYS_brk, libc::SYS_membarrier,
        // Processes and threads. `clone` has an extra argument check.
        libc::SYS_execve, libc::SYS_execveat, libc::SYS_exit, libc::SYS_exit_group,
        libc::SYS_wait4, libc::SYS_waitid, libc::SYS_set_tid_address, libc::SYS_futex,
        libc::SYS_set_robust_list, libc::SYS_get_robust_list, libc::SYS_rseq,
        libc::SYS_sched_yield, libc::SYS_sched_getaffinity, libc::SYS_sched_setaffinity,
        libc::SYS_sched_getscheduler, libc::SYS_sched_getparam,
        libc::SYS_sched_get_priority_max, libc::SYS_sched_get_priority_min, libc::SYS_getcpu,
        libc::SYS_getpid, libc::SYS_getppid, libc::SYS_gettid, libc::SYS_getuid,
        libc::SYS_geteuid, libc::SYS_getgid, libc::SYS_getegid, libc::SYS_getpgid,
        libc::SYS_getsid, libc::SYS_setpgid, libc::SYS_setsid, libc::SYS_prctl,
        libc::SYS_getrlimit, libc::SYS_getrusage, libc::SYS_times,
        libc::SYS_uname, libc::SYS_sysinfo, libc::SYS_getrandom, libc::SYS_restart_syscall,
        // Signals.
        libc::SYS_rt_sigaction, libc::SYS_rt_sigprocmask, libc::SYS_rt_sigreturn,
        libc::SYS_rt_sigpending, libc::SYS_rt_sigsuspend, libc::SYS_rt_sigtimedwait,
        libc::SYS_sigaltstack, libc::SYS_kill, libc::SYS_tkill, libc::SYS_tgkill,
        // Time.
        libc::SYS_clock_gettime, libc::SYS_clock_getres, libc::SYS_clock_nanosleep,
        libc::SYS_nanosleep, libc::SYS_gettimeofday, libc::SYS_getitimer, libc::SYS_setitimer,
    ];

    #[cfg(target_arch = "x86_64")]
    #[rustfmt::skip]
    const LEGACY: &[c_long] = &[
        libc::SYS_open, libc::SYS_creat, libc::SYS_stat, libc::SYS_lstat, libc::SYS_access,
        libc::SYS_readlink, libc::SYS_mkdir, libc::SYS_rmdir, libc::SYS_unlink, libc::SYS_rename,
        libc::SYS_link, libc::SYS_symlink, libc::SYS_chmod, libc::SYS_utime, libc::SYS_utimes,
        libc::SYS_getdents, libc::SYS_dup2, libc::SYS_pipe, libc::SYS_poll, libc::SYS_select,
        libc::SYS_epoll_create, libc::SYS_epoll_wait, libc::SYS_eventfd, libc::SYS_fork,
        libc::SYS_vfork, libc::SYS_getpgrp, libc::SYS_arch_prctl, libc::SYS_time,
        libc::SYS_alarm, libc::SYS_pause,
    ];
    #[cfg(target_arch = "aarch64")]
    const LEGACY: &[c_long] = &[];

    const NAMESPACES: u32 = (libc::CLONE_NEWNS
        | libc::CLONE_NEWCGROUP
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUSER
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWNET) as u32;

    // Offsets into `seccomp_data`. Both supported targets are little-endian.
    const NR: u32 = 0;
    const ARCHITECTURE: u32 = 4;
    const fn argument_low(index: u32) -> u32 {
        16 + 8 * index
    }

    fn statement(code: u32, k: u32) -> libc::sock_filter {
        jump(code, k, 0, 0)
    }

    fn jump(code: u32, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
        libc::sock_filter {
            code: code as u16,
            jt,
            jf,
            k,
        }
    }

    pub(super) fn filter() -> Vec<libc::sock_filter> {
        let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
        let equal = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
        let any_bit = libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K;
        let ret = libc::BPF_RET | libc::BPF_K;
        let refuse = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
        let missing = libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32;

        let mut code = vec![
            statement(load, ARCHITECTURE),
            jump(equal, ARCH, 1, 0),
            statement(ret, libc::SECCOMP_RET_KILL_PROCESS),
            statement(load, NR),
            // clone: no new namespaces.
            jump(equal, libc::SYS_clone as u32, 0, 4),
            statement(load, argument_low(0)),
            jump(any_bit, NAMESPACES, 0, 1),
            statement(ret, refuse),
            statement(ret, libc::SECCOMP_RET_ALLOW),
            // ioctl: no typing into a terminal.
            jump(equal, libc::SYS_ioctl as u32, 0, 5),
            statement(load, argument_low(1)),
            jump(equal, libc::TIOCSTI as u32, 1, 0),
            jump(equal, libc::TIOCLINUX as u32, 0, 1),
            statement(ret, refuse),
            statement(ret, libc::SECCOMP_RET_ALLOW),
            // prlimit64(pid, resource, new, old): allow queries and unrelated
            // limits. Lowering CORE to zero would re-enable piped core dumps.
            jump(equal, libc::SYS_prlimit64 as u32, 0, 8),
            statement(load, argument_low(1)),
            // Resource IDs are c_int on musl and c_uint on glibc.
            jump(equal, libc::RLIMIT_CORE as _, 0, 5),
            statement(load, argument_low(2)),
            jump(equal, 0, 0, 2),
            statement(load, argument_low(2) + 4),
            jump(equal, 0, 1, 0),
            statement(ret, refuse),
            statement(ret, libc::SECCOMP_RET_ALLOW),
        ];
        for &number in ALLOWED.iter().chain(LEGACY) {
            code.push(jump(equal, number as u32, 0, 1));
            code.push(statement(ret, libc::SECCOMP_RET_ALLOW));
        }
        code.push(statement(ret, missing));
        code
    }

    /// Child side.
    pub(super) fn enforce(filter: &[libc::sock_filter]) -> Sys {
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_ptr().cast_mut(),
        };
        // SAFETY: the kernel only reads `len` instructions from `filter`.
        check(unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                0,
                &program as *const libc::sock_fprog,
            )
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Interprets the few instructions the filter uses.
    fn evaluate(nr: c_long, arch: u32, arguments: [u32; 4]) -> u32 {
        let filter = seccomp::filter();
        let (mut pc, mut acc) = (0, 0);
        loop {
            let i = &filter[pc];
            pc += 1;
            let code = u32::from(i.code);
            let taken = match code & 0x07 {
                libc::BPF_LD => {
                    acc = match i.k {
                        0 => nr as u32,
                        4 => arch,
                        16 => arguments[0],
                        24 => arguments[1],
                        32 => arguments[2],
                        36 => arguments[3],
                        other => panic!("unexpected offset {other}"),
                    };
                    continue;
                }
                libc::BPF_RET => return i.k,
                _ if code & 0xf0 == libc::BPF_JEQ => acc == i.k,
                _ => acc & i.k != 0,
            };
            pc += usize::from(if taken { i.jt } else { i.jf });
        }
    }

    #[test]
    fn seccomp_filter_decisions() {
        #[cfg(target_arch = "x86_64")]
        let arch = 0xC000_003E;
        #[cfg(target_arch = "aarch64")]
        let arch = 0xC000_00B7;
        let allow = libc::SECCOMP_RET_ALLOW;
        let eperm = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
        let enosys = libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32;
        let ask = |nr, a, b| evaluate(nr, arch, [a, b, 0, 0]);

        assert_eq!(ask(libc::SYS_read, 0, 0), allow);
        assert_eq!(ask(libc::SYS_setitimer, 0, 0), allow);
        let thread = (libc::CLONE_VM | libc::CLONE_THREAD) as u32;
        assert_eq!(ask(libc::SYS_clone, thread, 0), allow);
        for flag in [libc::CLONE_NEWUSER, libc::CLONE_NEWNS, libc::CLONE_NEWNET] {
            assert_eq!(ask(libc::SYS_clone, flag as u32 | thread, 0), eperm);
        }
        assert_eq!(ask(libc::SYS_ioctl, 0, libc::TCGETS as u32), allow);
        assert_eq!(ask(libc::SYS_ioctl, 0, libc::TIOCSTI as u32), eperm);
        assert_eq!(ask(libc::SYS_ioctl, 0, libc::TIOCLINUX as u32), eperm);
        let limit =
            |resource, low, high| evaluate(libc::SYS_prlimit64, arch, [0, resource, low, high]);
        let core = libc::RLIMIT_CORE as _;
        assert_eq!(limit(core, 0, 0), allow);
        assert_eq!(limit(core, 1, 0), eperm);
        assert_eq!(limit(core, 0, 1), eperm);
        assert_eq!(limit(libc::RLIMIT_NOFILE as _, 1, 1), allow);
        assert_eq!(ask(libc::SYS_setrlimit, core, 0), enosys);
        for nr in [
            libc::SYS_socket,
            libc::SYS_clone3,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_mount,
            libc::SYS_ptrace,
            libc::SYS_process_vm_readv,
            libc::SYS_bpf,
            libc::SYS_io_uring_setup,
            libc::SYS_memfd_create,
            libc::SYS_keyctl,
            // x32 numbers must not alias native ones.
            0x4000_0000 + libc::SYS_read,
        ] {
            assert_eq!(ask(nr, 0, 0), enosys, "syscall {nr}");
        }
        assert_eq!(
            evaluate(libc::SYS_read, 0x4000_0003, [0, 0, 0, 0]),
            libc::SECCOMP_RET_KILL_PROCESS
        );
    }

    fn records(list: &[[i64; 4]]) -> Vec<u8> {
        list.iter()
            .flatten()
            .flat_map(|w| w.to_ne_bytes())
            .collect()
    }

    #[test]
    fn refused_namespaces_name_the_setting_to_change() {
        let hint = |name: &'static str, value: &'static str| {
            namespace_hint(move |asked| (asked == name).then(|| format!("{value}\n")))
        };
        let apparmor = "kernel/apparmor_restrict_unprivileged_userns";
        assert!(hint(apparmor, "1").contains("`userns,`"));
        assert!(!hint(apparmor, "0").contains("AppArmor"));
        assert!(hint("kernel/unprivileged_userns_clone", "0").contains("userns_clone=1"));
        assert!(hint("user/max_user_namespaces", "0").contains("max_user_namespaces"));
        // Other failures are passed on without a guess.
        let error = setup_error(Step::MountNamespace, libc::ENOMEM).to_string();
        assert!(!error.contains("sysctl"), "{error}");
    }

    #[test]
    fn explicit_namespace_limits_take_priority_over_the_apparmor_flag() {
        for (quota, clone, expected) in [
            ("0", "1", "user.max_user_namespaces"),
            ("0", "0", "user.max_user_namespaces"),
            ("65536", "0", "kernel.unprivileged_userns_clone"),
            ("65536", "1", "AppArmor"),
        ] {
            let hint = namespace_hint(|name| match name {
                "user/max_user_namespaces" => Some(format!("{quota}\n")),
                "kernel/unprivileged_userns_clone" => Some(format!("{clone}\n")),
                "kernel/apparmor_restrict_unprivileged_userns" => Some("1\n".into()),
                _ => None,
            });
            assert!(hint.contains(expected), "{quota} {clone}: {hint}");
        }
    }

    #[test]
    fn init_report_is_strict() {
        for (i, step) in Step::ALL.into_iter().enumerate() {
            assert_eq!(step as usize, i + 1);
        }
        let report = InitReport::parse(&records(&[[1, 11, 38, 0], [2, 9, 1, 5]])).unwrap();
        assert_eq!(report.failure, Some((Step::Landlock, 38)));
        let done = report.done.unwrap();
        assert_eq!(
            (done.status, done.scratch_exhausted, done.collected),
            (9, true, 5)
        );
        assert!(InitReport::parse(&[]).unwrap().done.is_none());
        assert!(InitReport::parse(&records(&[[1, 99, 1, 0]])).is_none());
        assert!(InitReport::parse(&records(&[[3, 0, 0, 0]])).is_none());
        assert!(InitReport::parse(&records(&[[2, 0, 0, 0]])[..31]).is_none());
    }

    #[test]
    fn capture_keeps_a_bounded_prefix() {
        for (max, kept, truncated) in [(0, 0, true), (5, 5, true), (6, 6, false), (9, 6, false)] {
            let (read, write) = pipe().unwrap();
            File::from(write).write_all(b"abcdef").unwrap();
            let out = capture(read, max).unwrap();
            assert_eq!((out.bytes.len(), out.truncated), (kept, truncated));
        }
    }
}

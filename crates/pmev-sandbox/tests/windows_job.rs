//! Hostile programs against the real Windows sandbox.
//!
//! The probe is this test binary itself: it is copied to a granted directory and re-entered
//! through `probe_entry`. Checks of a denial also run outside the sandbox where they must
//! succeed, so a broken probe cannot look like working isolation.
#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pmev_sandbox::limits::{ExecSpec, Limits, PressureLimit, GIB, MIB};
use pmev_sandbox::outcome::{ExecReport, KillReason, SandboxError, Termination};
use pmev_sandbox::windows_job::{base_environment, grant_cas_read, grant_read_only, Sandbox};
use pmev_sandbox::workspace_asm::{CrossVolume, JobWorkspace, WorkspaceEntry};

const MODE: &str = "PMEV_PROBE";
const ARG: &str = "PMEV_PROBE_ARG";
/// Exit code when the loader could not start the probe at all.
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;

// ----------------------------------------------------------------------------- probe side

#[test]
fn probe_entry() {
    let Ok(mode) = std::env::var(MODE) else {
        return;
    };
    let arg = std::env::var(ARG).unwrap_or_default();
    let code = probe(&mode, &arg);
    std::io::stdout().flush().unwrap();
    std::process::exit(code);
}

fn say(name: &str, value: impl std::fmt::Display) {
    println!("\nP:{name}={value}");
}

fn attempt<T>(name: &str, result: std::io::Result<T>) {
    match result {
        Ok(_) => say(name, "ok"),
        Err(e) => say(name, format!("err {:?}", e.raw_os_error())),
    }
}

fn respawn(mode: &str, arg: &str) -> std::io::Result<std::process::Child> {
    Command::new(std::env::current_exe()?)
        .args(["--exact", "probe_entry", "--nocapture"])
        .env(MODE, mode)
        .env(ARG, arg)
        .spawn()
}

fn probe(mode: &str, arg: &str) -> i32 {
    match mode {
        "echo" => {
            let mut input = String::new();
            std::io::stdin().read_to_string(&mut input).unwrap();
            say("stdin", input);
            for (i, a) in std::env::args().skip(4).enumerate() {
                say(&format!("arg{i}"), a);
            }
            say("cwd", std::env::current_dir().unwrap().display());
            for (k, v) in std::env::vars() {
                say(&format!("env.{k}"), v);
            }
            eprintln!("on stderr");
            7
        }
        "net" => {
            let quick = Duration::from_secs(3);
            attempt(
                "loopback",
                TcpStream::connect_timeout(&arg.parse().unwrap(), quick),
            );
            let public = "1.1.1.1:443".parse().unwrap();
            attempt("public", TcpStream::connect_timeout(&public, quick));
            attempt("dns", "example.com:443".to_socket_addrs());
            let udp = UdpSocket::bind("0.0.0.0:0").and_then(|s| {
                s.set_read_timeout(Some(quick))?;
                // A minimal DNS query for the root name servers.
                s.send_to(
                    b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\0\0\x02\0\x01",
                    "1.1.1.1:53",
                )?;
                s.recv_from(&mut [0u8; 1500])
            });
            attempt("udp", udp);
            0
        }
        "read" => {
            attempt("read", fs::read(arg));
            attempt("list", fs::read_dir(Path::new(arg).parent().unwrap()));
            0
        }
        "tamper" => {
            let path = Path::new(arg);
            attempt("read", fs::read(path));
            attempt("write", fs::OpenOptions::new().write(true).open(path));
            attempt("append", fs::OpenOptions::new().append(true).open(path));
            attempt("truncate", fs::File::create(path));
            attempt("rename", fs::rename(path, "stolen"));
            attempt(
                "rename_in_place",
                fs::rename(path, path.with_extension("x")),
            );
            attempt("delete", fs::remove_file(path));
            let writable = fs::metadata(path).and_then(|m| {
                let mut p = m.permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                p.set_readonly(false);
                fs::set_permissions(path, p)
            });
            attempt("clear_readonly", writable);
            attempt("sibling", fs::write(path.with_extension("new"), "x"));
            attempt("stream", fs::write(format!("{arg}:evil"), "x"));
            attempt(
                "link",
                fs::hard_link(path, "alias").and_then(|()| fs::write("alias", "x")),
            );
            // WRITE_DAC, WRITE_OWNER, DELETE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_EA
            for right in [0x4_0000, 0x8_0000, 0x1_0000, 0x100, 0x10] {
                use std::os::windows::fs::OpenOptionsExt;
                let open = fs::OpenOptions::new().access_mode(right).open(path);
                attempt(&format!("right_{right:x}"), open);
            }
            0
        }
        "memory" => {
            let mut blocks = Vec::new();
            for _ in 0..4096 {
                blocks.push(vec![1u8; MIB as usize]);
                if arg == "slow" {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            blocks.len() as i32
        }
        "memory_tree" => {
            // Every child stays small. Only the sum is over the limit.
            let children: Vec<_> = (0..8).filter_map(|_| respawn("hold", "").ok()).collect();
            for mut child in children {
                let _ = child.wait();
            }
            0
        }
        "hold" => {
            let block = vec![1u8; 100 * MIB as usize];
            std::thread::sleep(Duration::from_secs(30));
            i32::from(block[5])
        }
        "forks" => {
            let mut started = 0;
            let mut children = Vec::new();
            for _ in 0..20 {
                if let Ok(child) = respawn("sleep", "") {
                    started += 1;
                    children.push(child);
                }
            }
            say("started", started);
            0
        }
        "sleep" => {
            std::thread::sleep(Duration::from_secs(60));
            0
        }
        "burn" => {
            // One busy thread per processor for a fixed time. Reports work done and the
            // longest time any thread was kept from running.
            let time = Duration::from_millis(arg.parse().unwrap());
            let threads = std::thread::available_parallelism().unwrap().get();
            let results: Vec<_> = std::thread::scope(|s| {
                let handles: Vec<_> = (0..threads).map(|_| s.spawn(|| burn(time))).collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            say("work", results.iter().map(|r| r.0).sum::<u64>());
            say("least", results.iter().map(|r| r.0).min().unwrap());
            say(
                "gap_ms",
                results.iter().map(|r| r.1).max().unwrap().as_millis(),
            );
            0
        }
        "latency" => {
            // An interactive program: short waits, a little work.
            let end = Instant::now() + Duration::from_millis(arg.parse().unwrap());
            let mut late = Vec::new();
            while Instant::now() < end {
                let due = Instant::now() + Duration::from_millis(5);
                std::thread::sleep(Duration::from_millis(5));
                late.push(due.elapsed().as_micros() as u64);
                let work = Instant::now();
                while work.elapsed() < Duration::from_micros(200) {}
            }
            late.sort_unstable();
            say("n", late.len());
            say("p50", late[late.len() / 2]);
            say("p99", late[late.len() * 99 / 100]);
            say("max", late[late.len() - 1]);
            0
        }
        "affinity" => {
            use windows_sys::Win32::System::Threading::{
                GetCurrentProcess, GetCurrentThread, GetProcessAffinityMask,
                SetProcessAffinityMask, SetThreadAffinityMask,
            };
            let mask = || {
                let (mut own, mut system) = (0usize, 0usize);
                // SAFETY: both pointers refer to live integers.
                unsafe { GetProcessAffinityMask(GetCurrentProcess(), &mut own, &mut system) };
                (own, system)
            };
            let (before, system) = mask();
            say("before", before);
            // SAFETY: the pseudo handles are always valid.
            unsafe {
                SetProcessAffinityMask(GetCurrentProcess(), system);
                SetThreadAffinityMask(GetCurrentThread(), system);
            }
            say("after", mask().0);
            // SAFETY: as above. Returns the previous mask, which is what the thread really had.
            say("thread", unsafe {
                SetThreadAffinityMask(GetCurrentThread(), before)
            });
            0
        }
        "sleep_tree" => {
            let _child = respawn("sleep", "");
            std::thread::sleep(Duration::from_secs(60));
            0
        }
        "heartbeat" => loop {
            let _ = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open("beat")
                .and_then(|mut f| f.write_all(b"."));
            std::thread::sleep(Duration::from_millis(20));
        },
        "supervise" => {
            // Runs outside the sandbox and is killed by its test.
            let (program, scratch) = arg.split_once('|').unwrap();
            let program = PathBuf::from(program);
            let mut spec = spec_for(&program, Path::new(scratch), "heartbeat", "");
            spec.scratch = scratch.into();
            let _ = Sandbox::new()
                .unwrap()
                .run(&spec, &limits(), &AtomicBool::new(false));
            0
        }
        "spew" => {
            let chunk = vec![b'x'; 1 << 16];
            for _ in 0..256 {
                std::io::stdout().write_all(&chunk).unwrap();
                std::io::stderr().write_all(&chunk).unwrap();
            }
            0
        }
        "fill" => {
            // Many small files, one large file, or one large named stream.
            let chunk = vec![0u8; MIB as usize];
            if arg == "many" {
                for i in 0..512 {
                    let _ = fs::write(format!("f{i}"), &chunk);
                }
            } else if let Ok(mut file) = fs::File::create(arg) {
                for _ in 0..512 {
                    let _ = file.write_all(&chunk);
                }
                std::thread::sleep(Duration::from_secs(30));
            }
            0
        }
        "outputs" => {
            fs::create_dir_all("out/deep").unwrap();
            fs::write("out/good.txt", "good").unwrap();
            fs::write("out/extra.txt", "extra").unwrap();
            fs::write("out/deep/x", "x").unwrap();
            fs::write("linked", "l").unwrap();
            attempt("hard_link", fs::hard_link("linked", "alias"));
            fs::create_dir("directory").unwrap();
            fs::write(
                "\\\\?\\".to_owned() + &format!("{}\\trailing. ", cwd()),
                "x",
            )
            .unwrap();
            0
        }
        "junction" => {
            let status = Command::new("C:\\Windows\\System32\\cmd.exe")
                .args(["/c", "mklink", "/J", "jump", arg])
                .status();
            say("mklink", status.map_or(-1, |s| s.code().unwrap_or(-1)));
            0
        }
        "hide" => {
            // Full access for everyone in every container first, nobody at all afterwards.
            create_dir_with("hidden", "D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;AC)");
            fs::write("hidden/data", vec![0u8; 4 * MIB as usize]).unwrap();
            say("closed", close_dir("hidden"));
            attempt("list", fs::read_dir("hidden"));
            std::thread::sleep(Duration::from_secs(3));
            0
        }
        "handle" => {
            use std::os::windows::io::{FromRawHandle, OwnedHandle};
            let value: usize = arg.parse().unwrap();
            // SAFETY: the point is to test a number that should not be a file here. The
            // process exits right after.
            let file = fs::File::from(unsafe { OwnedHandle::from_raw_handle(value as *mut _) });
            let mut text = String::new();
            let mut file = std::mem::ManuallyDrop::new(file);
            let read = file.read_to_string(&mut text);
            say("handle", if read.is_ok() { text } else { "denied".into() });
            0
        }
        "abort" => std::process::abort(),
        other => panic!("unknown probe {other}"),
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn create_dir_with(path: &str, sddl: &str) {
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: NUL-terminated strings and valid pointers. The descriptor is leaked.
    unsafe {
        let ok = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(sddl).as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        );
        assert_ne!(ok, 0);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        assert_ne!(CreateDirectoryW(wide(path).as_ptr(), &attributes), 0);
    }
}

/// Gives a directory an empty access list and returns the error code.
fn close_dir(path: &str) -> u32 {
    use windows_sys::Win32::Security::Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        InitializeAcl, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };
    let mut acl = [0u32; 2];
    // SAFETY: eight aligned bytes are exactly an empty access list.
    unsafe {
        assert_ne!(InitializeAcl(acl.as_mut_ptr().cast::<ACL>(), 8, 2), 0);
        SetNamedSecurityInfoW(
            wide(path).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            acl.as_ptr().cast(),
            std::ptr::null(),
        )
    }
}

fn burn(time: Duration) -> (u64, Duration) {
    let start = Instant::now();
    let (mut rounds, mut last, mut gap) = (0, start, Duration::ZERO);
    while last - start < time {
        for i in 0..2000u64 {
            std::hint::black_box(i);
        }
        rounds += 1;
        let now = Instant::now();
        gap = gap.max(now - last);
        last = now;
    }
    (rounds, gap)
}

fn cwd() -> String {
    std::env::current_dir().unwrap().display().to_string()
}

// ------------------------------------------------------------------------------ host side

fn fresh_dir(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    static RUN: OnceLock<u128> = OnceLock::new();
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    // Process ids are reused, so they do not identify a run.
    let run = RUN.get_or_init(|| {
        remove_old_runs(root);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        now.as_nanos()
    });
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = root.join(format!("wj-{name}-{run}-{next}"));
    fs::create_dir(&dir).unwrap();
    dir
}

/// Directories are kept after a run for inspection. Runs in progress are younger.
fn remove_old_runs(root: &Path) {
    for entry in fs::read_dir(root).unwrap().flatten() {
        let old = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .is_ok_and(|at| at.elapsed().is_ok_and(|age| age.as_secs() > 3600));
        if old && entry.file_name().to_string_lossy().starts_with("wj-") {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// The probe binary in a directory the sandbox may read.
fn probe_program() -> &'static Path {
    static PROGRAM: OnceLock<PathBuf> = OnceLock::new();
    PROGRAM.get_or_init(|| {
        let dir = fresh_dir("bin");
        let program = dir.join("probe.exe");
        fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
        // Installed by the redistributable package without access for AppContainers, so a
        // sandboxed program has to bring its own copy.
        let runtime = "vcruntime140.dll";
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        fs::copy(system.join(runtime), dir.join(runtime)).unwrap();
        grant_read_only(&dir).unwrap();
        program
    })
}

fn limits() -> Limits {
    let mut limits = Limits::new(512 * MIB, Duration::from_secs(20));
    limits.watchdog.pressure = None;
    limits.watchdog.interval = Duration::from_millis(50);
    limits
}

fn spec_for(program: &Path, scratch: &Path, mode: &str, arg: &str) -> ExecSpec {
    let mut env = base_environment(scratch).unwrap();
    env.insert(MODE.into(), mode.into());
    env.insert(ARG.into(), arg.into());
    ExecSpec {
        program: program.into(),
        args: ["--exact", "probe_entry", "--nocapture"]
            .map(OsString::from)
            .into(),
        env,
        read_only: vec![program.parent().unwrap().into()],
        scratch: scratch.into(),
        ..ExecSpec::default()
    }
}

struct Run {
    report: ExecReport,
    scratch: PathBuf,
}

impl Run {
    fn said(&self) -> BTreeMap<String, String> {
        parse(&self.report.stdout.bytes)
    }
}

fn parse(stdout: &[u8]) -> BTreeMap<String, String> {
    String::from_utf8_lossy(stdout)
        .lines()
        .filter_map(|line| line.strip_prefix("P:")?.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

fn run_with(
    mode: &str,
    arg: &str,
    change: impl FnOnce(&mut ExecSpec, &mut Limits),
) -> Result<Run, SandboxError> {
    let scratch = fresh_dir("scratch");
    let mut spec = spec_for(probe_program(), &scratch, mode, arg);
    let mut limits = limits();
    change(&mut spec, &mut limits);
    let report = Sandbox::new()?.run(&spec, &limits, &AtomicBool::new(false))?;
    Ok(Run { report, scratch })
}

fn run(mode: &str, arg: &str) -> Run {
    run_with(mode, arg, |_, _| {}).unwrap()
}

/// The same probe without a sandbox.
fn outside(mode: &str, arg: &str) -> BTreeMap<String, String> {
    let output = Command::new(probe_program())
        .args(["--exact", "probe_entry", "--nocapture"])
        .env(MODE, mode)
        .env(ARG, arg)
        .output()
        .unwrap();
    parse(&output.stdout)
}

fn is_denied(value: &str) -> bool {
    value.starts_with("err")
}

#[test]
fn passes_streams_arguments_and_exit_code_but_no_host_environment() {
    std::env::set_var("PMEV_TEST_SECRET", "pmt_do_not_leak");
    let tricky = [
        "a b",
        "q\"uote",
        "back\\",
        "both\\\"x\\\\",
        "",
        "%PATH%",
        "\u{4f60}\u{597d}",
    ];
    let run = run_with("echo", "", |spec, _| {
        spec.args.extend(tricky.map(OsString::from));
        spec.stdin = b"fed".to_vec();
    })
    .unwrap();
    assert_eq!(run.report.termination, Termination::Exited(7));
    let said = run.said();
    assert_eq!(said["stdin"], "fed");
    for (i, arg) in tricky.iter().enumerate() {
        assert_eq!(said[&format!("arg{i}")], *arg);
    }
    assert!(String::from_utf8_lossy(&run.report.stderr.bytes).contains("on stderr"));
    assert_eq!(Path::new(&said["cwd"]), run.scratch);
    let names: Vec<_> = said.keys().filter(|k| k.starts_with("env.")).collect();
    println!("child environment: {names:?}");
    assert!(!said.values().any(|v| v.contains("pmt_do_not_leak")));
    for host_only in ["USERNAME", "PATH", "APPDATA", "CARGO_TARGET_DIR"] {
        assert!(
            !said.contains_key(&format!("env.{host_only}")),
            "{host_only}"
        );
    }
}

#[test]
fn network_is_unreachable() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let control = outside("net", &address);
    println!("outside: {control:?}");
    assert_eq!(control["loopback"], "ok");

    let run = run("net", &address);
    let said = run.said();
    println!("inside: {said:?}");
    assert_eq!(run.report.termination, Termination::Exited(0));
    for kind in ["loopback", "public", "dns", "udp"] {
        assert!(is_denied(&said[kind]), "{kind}: {}", said[kind]);
    }
}

#[test]
fn user_files_are_unreadable() {
    let home = PathBuf::from(std::env::var_os("USERPROFILE").unwrap());
    let secret = home.join(format!("pmev-sandbox-test-{}.txt", std::process::id()));
    fs::write(&secret, "secret").unwrap();
    let control = outside("read", secret.to_str().unwrap());
    let run = run("read", secret.to_str().unwrap());
    fs::remove_file(&secret).unwrap();
    assert_eq!(control["read"], "ok");
    assert_eq!(control["list"], "ok");
    assert!(is_denied(&run.said()["read"]));
    assert!(is_denied(&run.said()["list"]));
}

fn acl(path: &Path) -> String {
    let output = Command::new("icacls").arg(path).output().unwrap();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn cas_originals_survive_a_hostile_program() {
    let base = fresh_dir("cas");
    let (cas, jobs) = (base.join("cas"), base.join("jobs"));
    fs::create_dir_all(cas.join("ab")).unwrap();
    fs::create_dir(&jobs).unwrap();
    grant_cas_read(&cas).unwrap();
    let object = cas.join("ab/object");
    fs::write(&object, "original").unwrap();
    let mut permissions = fs::metadata(&object).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&object, permissions).unwrap();
    let acl_before = acl(&object);

    let job = JobWorkspace::assemble(
        &cas,
        &jobs,
        "tamper",
        &[WorkspaceEntry {
            target: "Lib/A.olean".into(),
            source: "ab/object".into(),
        }],
        CrossVolume::Reject,
    )
    .unwrap();
    let source = job.write_source("Main.lean", b"theorem").unwrap();
    for (path, readable) in [
        (job.lib_dir().join("Lib").join("A.olean"), true),
        (source.clone(), true),
        (object.clone(), true),
    ] {
        let run = run_with("tamper", path.to_str().unwrap(), |spec, _| {
            spec.scratch = job.scratch_dir();
            spec.read_only.extend([job.lib_dir(), job.src_dir()]);
        })
        .unwrap();
        let said = run.said();
        println!("{}: {said:?}", path.display());
        assert_eq!(run.report.termination, Termination::Exited(0));
        assert_eq!(said["read"] == "ok", readable);
        for (what, result) in said.iter().filter(|(k, _)| *k != "read") {
            assert!(is_denied(result), "{what}: {result}");
        }
    }
    // The CAS cannot be enumerated even though its objects are readable.
    let listing = run("read", object.to_str().unwrap()).said();
    assert_eq!(listing["read"], "ok");
    assert!(is_denied(&listing["list"]));

    job.remove().unwrap();
    assert_eq!(fs::read(&object).unwrap(), b"original");
    assert!(fs::metadata(&object).unwrap().permissions().readonly());
    assert_eq!(acl(&object), acl_before);
}

#[test]
fn one_job_cannot_read_another() {
    let base = fresh_dir("pair");
    let assemble =
        |name| JobWorkspace::assemble(&base, &base, name, &[], CrossVolume::Reject).unwrap();
    let (mine, other) = (assemble("mine"), assemble("other"));
    let theirs = other.write_source("Secret.lean", b"theirs").unwrap();
    let ours = mine.write_source("Main.lean", b"ours").unwrap();
    for (path, ok) in [(ours, true), (theirs, false)] {
        let run = run_with("read", path.to_str().unwrap(), |spec, _| {
            spec.read_only.push(mine.src_dir());
        })
        .unwrap();
        assert_eq!(run.said()["read"] == "ok", ok, "{}", path.display());
    }
}

#[test]
fn memory_ceiling_covers_the_whole_tree() {
    for (mode, arg) in [("memory", ""), ("memory", "slow"), ("memory_tree", "")] {
        let started = Instant::now();
        let run = run(mode, arg);
        println!(
            "{mode} {arg}: {:?} {:?} of {:?}",
            run.report.termination,
            run.report.wall_time,
            started.elapsed()
        );
        assert_eq!(
            run.report.termination,
            Termination::Killed(KillReason::MemoryLimit)
        );
        assert!(run.report.peak_memory_bytes > run.report.memory_limit_bytes / 10 * 8);
        assert!(run.report.memory_limit_bytes <= 512 * MIB);
        // See `timeout_and_cancel_end_the_whole_tree` about the total.
        assert!(
            run.report.wall_time < Duration::from_secs(10),
            "{:?} of {:?}",
            run.report.wall_time,
            started.elapsed()
        );
    }
}

#[test]
fn fast_growth_is_stopped_before_the_ceiling() {
    let run = run_with("memory", "slow", |_, limits| {
        limits.memory_bytes = GIB;
        limits.watchdog.max_growth_bytes_per_sec = Some(50 * MIB);
    })
    .unwrap();
    assert_eq!(
        run.report.termination,
        Termination::Killed(KillReason::MemoryGrowth)
    );
    assert!(run.report.peak_memory_bytes < 512 * MIB);
}

#[test]
fn process_count_is_bounded() {
    let run = run_with("forks", "", |_, limits| limits.max_processes = 5).unwrap();
    let started: u32 = run.said()["started"].parse().unwrap();
    println!(
        "started {started}, refused {}",
        run.report.process_limit_hits
    );
    assert!((1..=4).contains(&started), "{started}");
    assert!(run.report.process_limit_hits > 0);
    assert_eq!(run.report.termination, Termination::Exited(0));
}

#[test]
fn timeout_and_cancel_end_the_whole_tree() {
    let program = probe_program();
    let started = Instant::now();
    let run = run_with("sleep_tree", "", |_, limits| {
        limits.wall_time = Duration::from_millis(700);
    })
    .unwrap();
    assert_eq!(
        run.report.termination,
        Termination::Killed(KillReason::WallTimeout)
    );
    // Preparation and cleanup touch the disk, which can stall for seconds on a busy machine.
    assert!(
        run.report.wall_time < Duration::from_secs(3),
        "{:?}",
        run.report.wall_time
    );
    assert!(started.elapsed() < Duration::from_secs(60));

    let scratch = fresh_dir("cancel");
    let spec = spec_for(program, &scratch, "sleep", "");
    let cancel = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            cancel.store(true, Ordering::Relaxed);
        });
        let report = Sandbox::new()
            .unwrap()
            .run(&spec, &limits(), &cancel)
            .unwrap();
        assert_eq!(
            report.termination,
            Termination::Killed(KillReason::Cancelled)
        );
        assert!(report.wall_time < Duration::from_secs(3));
    });
}

#[test]
fn program_dies_with_its_supervisor() {
    let scratch = fresh_dir("supervised");
    let program = probe_program();
    let mut supervisor = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "probe_entry", "--nocapture"])
        .env(MODE, "supervise")
        .env(ARG, format!("{}|{}", program.display(), scratch.display()))
        .spawn()
        .unwrap();
    let beat = scratch.join("beat");
    let size = || fs::metadata(&beat).map_or(0, |m| m.len());
    let deadline = Instant::now() + Duration::from_secs(60);
    while size() < 5 {
        assert!(Instant::now() < deadline, "sandboxed program never started");
        std::thread::sleep(Duration::from_millis(20));
    }
    supervisor.kill().unwrap();
    supervisor.wait().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let after_kill = size();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(size(), after_kill);
}

#[test]
fn output_is_drained_but_bounded() {
    let run = run_with("spew", "", |_, limits| limits.max_stream_bytes = 1000).unwrap();
    assert_eq!(run.report.termination, Termination::Exited(0));
    for stream in [&run.report.stdout, &run.report.stderr] {
        assert_eq!(stream.bytes.len(), 1000);
        assert!(stream.truncated);
    }
}

#[test]
fn disk_use_is_bounded() {
    // (probe argument, whether the total rather than the single file is over the limit)
    for (arg, total) in [("big", false), ("carrier:stream", false), ("many", true)] {
        let run = run_with("fill", arg, |_, limits| {
            limits.max_file_bytes = 16 * MIB;
            limits.scratch_bytes = if total { 32 * MIB } else { 4 * GIB };
        })
        .unwrap();
        println!(
            "{arg}: {:?} {:?}",
            run.report.termination, run.report.wall_time
        );
        assert_eq!(
            run.report.termination,
            Termination::Killed(KillReason::FileSizeLimit),
            "{arg}"
        );
        assert_eq!(run.report.scratch_exhausted, total, "{arg}");
        assert_eq!(fs::read_dir(&run.scratch).unwrap().count(), 0);
    }
}

#[test]
fn only_requested_plain_files_are_kept() {
    let run = run_with("outputs", "", |spec, _| {
        spec.outputs = ["out/good.txt", "linked", "directory", "missing"]
            .map(PathBuf::from)
            .into();
    })
    .unwrap();
    println!("{:?} {:?}", run.said(), run.report.outputs);
    assert_eq!(run.report.termination, Termination::Exited(0));
    assert!(run.report.outputs.contains(&"out/good.txt".into()));
    assert!(!run.report.outputs.contains(&"directory".into()));
    assert!(!run.report.outputs.contains(&"missing".into()));
    assert_eq!(fs::read(run.scratch.join("out/good.txt")).unwrap(), b"good");
    let top: Vec<_> = fs::read_dir(&run.scratch)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(top.iter().all(|n| n == "out" || n == "linked"), "{top:?}");
    assert_eq!(fs::read_dir(run.scratch.join("out")).unwrap().count(), 1);
}

#[test]
fn cleanup_does_not_follow_a_junction() {
    let victim = fresh_dir("victim");
    fs::write(victim.join("keep"), "keep").unwrap();
    let run = run("junction", victim.to_str().unwrap());
    println!("{:?}", run.said());
    assert_eq!(run.report.termination, Termination::Exited(0));
    // Windows itself may refuse to create it. The unit tests cover an existing junction.
    assert_ne!(run.said()["mklink"], "-1");
    assert_eq!(fs::read(victim.join("keep")).unwrap(), b"keep");
    assert_eq!(fs::read_dir(&run.scratch).unwrap().count(), 0);
}

#[test]
fn hiding_a_directory_does_not_defeat_the_disk_check_or_cleanup() {
    let run = run_with("hide", "", |_, limits| limits.scratch_bytes = MIB).unwrap();
    println!("{:?} {:?}", run.said(), run.report.termination);
    assert_eq!(
        run.report.termination,
        Termination::Killed(KillReason::FileSizeLimit)
    );
    assert!(run.report.scratch_exhausted);
    assert_eq!(fs::read_dir(&run.scratch).unwrap().count(), 0);

    // The data alone is within the limit: only the closed directory gives it away.
    let run = run_with("hide", "", |_, limits| limits.scratch_bytes = GIB).unwrap();
    println!("{:?} {:?}", run.said(), run.report.termination);
    assert_eq!(run.said()["closed"], "0");
    assert!(is_denied(&run.said()["list"]));
    assert_eq!(
        run.report.termination,
        Termination::Killed(KillReason::FileSizeLimit)
    );
    assert_eq!(fs::read_dir(&run.scratch).unwrap().count(), 0);
}

#[test]
fn inheritable_host_handles_do_not_reach_the_program() {
    use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};
    let dir = fresh_dir("handle");
    fs::write(dir.join("secret"), "leaked").unwrap();
    let file = fs::File::open(dir.join("secret")).unwrap();
    // SAFETY: the handle is open.
    let ok = unsafe {
        SetHandleInformation(
            file.as_raw_handle(),
            HANDLE_FLAG_INHERIT,
            HANDLE_FLAG_INHERIT,
        )
    };
    assert_ne!(ok, 0);
    let number = (file.as_raw_handle() as usize).to_string();
    assert_eq!(outside("handle", &number)["handle"], "leaked");
    let run = run("handle", &number);
    // Closing or reading a foreign number may also end the program; it must have started.
    println!("{:?} {:?}", run.said(), run.report.termination);
    assert_ne!(run.said().get("handle").map(String::as_str), Some("leaked"));
    assert_ne!(
        run.report.termination,
        Termination::Exited(STATUS_ACCESS_DENIED)
    );
}

#[test]
fn a_crash_is_an_ordinary_exit() {
    let run = run("abort", "");
    println!("{:?}", run.report.termination);
    assert!(matches!(
        run.report.termination,
        Termination::Exited(code) if code != 0 && code != STATUS_ACCESS_DENIED
    ));
}

#[test]
fn unenforceable_or_invalid_requests_are_refused() {
    type Change = fn(&mut ExecSpec, &mut Limits);
    let error = run_with("echo", "", |_, l| {
        l.watchdog.pressure = Some(PressureLimit {
            percent: 20.0,
            sustained: Duration::from_secs(60),
        })
    })
    .err()
    .unwrap();
    assert!(matches!(error, SandboxError::Unsupported { .. }), "{error}");
    let invalid: [Change; 6] = [
        // Exists but was never granted.
        |s, _| s.read_only.push(fresh_dir("ungranted")),
        |s, _| fs::write(s.scratch.join("x"), "x").unwrap(),
        |s, _| s.program.set_extension("cmd").then_some(()).unwrap(),
        |s, _| s.args.push("nul\0".into()),
        |s, _| s.args.push("x".repeat(40_000).into()),
        |s, _| {
            s.env.insert("temp".into(), "x".into());
        },
    ];
    for (i, change) in invalid.into_iter().enumerate() {
        let error = run_with("echo", "", change).err().unwrap();
        assert!(
            matches!(error, SandboxError::InvalidRequest(_)),
            "{i}: {error}"
        );
    }
    let small = run_with("echo", "", |_, l| l.memory_bytes = MIB)
        .err()
        .unwrap();
    assert!(matches!(small, SandboxError::InsufficientMemory { .. }));
}

#[test]
fn programs_stay_on_their_share_of_the_processors() {
    let share = |percent| {
        let scratch = fresh_dir("scratch");
        let spec = spec_for(probe_program(), &scratch, "affinity", "");
        let report = Sandbox::with_cpu_percent(percent)
            .and_then(|s| s.run(&spec, &limits(), &AtomicBool::new(false)))
            .unwrap();
        assert_eq!(report.termination, Termination::Exited(0));
        let said = parse(&report.stdout.bytes);
        println!("{percent}%: {said:?}");
        let before: usize = said["before"].parse().unwrap();
        for later in ["after", "thread"] {
            let mask: usize = said[later].parse().unwrap();
            assert_eq!(mask & !before, 0, "{later}: {said:?}");
        }
        before
    };
    let host: usize = outside("affinity", "")["after"].parse().unwrap();
    let (one, half, all) = (share(1), share(50), share(100));
    assert_eq!(one.count_ones(), 1);
    assert_eq!(half.count_ones(), (all.count_ones() / 2).max(1));
    assert_eq!((one & !half, half & !all, all & !host), (0, 0, 0));
    for percent in [0, 101, u32::MAX] {
        assert!(matches!(
            Sandbox::with_cpu_percent(percent),
            Err(SandboxError::InvalidRequest(_))
        ));
    }
}

/// Measures how much a busy sandbox delays an interactive program outside of it.
/// Run alone: `cargo test -p pmev-sandbox --test windows_job -- --ignored --nocapture`.
#[test]
#[ignore = "takes minutes and loads every processor"]
fn foreground_latency_under_load() {
    let rounds: u32 = std::env::var("PMEV_ROUNDS").map_or(3, |v| v.parse().unwrap());
    let modes = [
        ("idle", None),
        ("unlimited", None),
        ("share 25%", Some(25)),
        ("share 50%", Some(50)),
        ("share 100%", Some(100)),
    ];
    for round in 1..=rounds {
        for (name, percent) in modes {
            let load = std::thread::spawn(move || match (name, percent) {
                ("idle", _) => BTreeMap::new(),
                // The same program at normal priority without a job limit.
                (_, None) => outside("burn", "5000"),
                (_, Some(percent)) => {
                    let scratch = fresh_dir("scratch");
                    let spec = spec_for(probe_program(), &scratch, "burn", "5000");
                    let report = Sandbox::with_cpu_percent(percent)
                        .and_then(|s| s.run(&spec, &limits(), &AtomicBool::new(false)))
                        .unwrap();
                    assert_eq!(report.termination, Termination::Exited(0), "{name}");
                    parse(&report.stdout.bytes)
                }
            });
            std::thread::sleep(Duration::from_millis(800));
            let seen = outside("latency", "3500");
            let load = load.join().unwrap();
            println!("ROUND {round} {name}: late us {seen:?} load {load:?}");
        }
    }
}

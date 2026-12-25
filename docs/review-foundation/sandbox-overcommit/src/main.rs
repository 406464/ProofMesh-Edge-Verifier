use pmev_sandbox::{limits::*, linux_cgroup::host_memory, linux_ns::Sandbox};
use std::{
    path::PathBuf,
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};
fn scratch(n: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("sbx-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir(&p).unwrap();
    p
}
fn spec(n: &str, script: &str) -> ExecSpec {
    ExecSpec {
        program: "/usr/bin/bash".into(),
        args: vec!["-c".into(), script.into()],
        read_only: vec!["/usr/bin".into()],
        scratch: scratch(n),
        ..ExecSpec::default()
    }
}
fn main() {
    let sb = Sandbox::new().unwrap();
    let mode = std::env::args().nth(1).unwrap();
    let limits = Limits::new(u64::MAX, Duration::from_secs(60));
    match mode.as_str() {
        "two" => {
            let host = host_memory().unwrap();
            println!(
                "total={} avail={} cap={}",
                host.total_bytes >> 20,
                host.available_bytes >> 20,
                host.sandbox_cap() >> 20
            );
            let sum: u64 = std::thread::scope(|s| {
                let hs: Vec<_> = (0..3)
                    .map(|i| {
                        let (sb, limits) = (&sb, &limits);
                        s.spawn(move || {
                            let r = sb
                                .run(
                                    &spec(&i.to_string(), "sleep 3"),
                                    limits,
                                    &AtomicBool::new(false),
                                )
                                .unwrap();
                            println!(
                                "run {i} {:?} limit={}MiB",
                                r.termination,
                                r.memory_limit_bytes >> 20
                            );
                            r.memory_limit_bytes
                        })
                    })
                    .collect();
                hs.into_iter().map(|h| h.join().unwrap()).sum()
            });
            println!("sum={}MiB", sum >> 20);
        }
        "hold" => {
            println!("start");
            let t = Instant::now();
            let r = sb.run(
                &spec("hold", "sleep 7771 & sleep 7772 & wait"),
                &limits,
                &AtomicBool::new(false),
            );
            println!("{:?} {:?}", t.elapsed(), r.map(|r| r.termination));
        }
        _ => println!("init ok"),
    }
}

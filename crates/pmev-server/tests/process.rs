//! The real binary: start, crash, restart, shutdown and refusal to start.

mod common;

use common::*;
use std::io::{BufRead, BufReader, Read};
use std::net::SocketAddr;
use std::process::{Child, ChildStderr, Command, Stdio};

struct Process {
    child: Child,
    log: BufReader<ChildStderr>,
    text: String,
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Process {
    fn start(vars: &Vars) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_pmev-server"))
            .envs(vars)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let log = BufReader::new(child.stderr.take().unwrap());
        Self {
            child,
            log,
            text: String::new(),
        }
    }

    /// Address of a listener, from the log.
    fn address(&mut self, listener: &str) -> SocketAddr {
        loop {
            let mut line = String::new();
            assert_ne!(
                self.log.read_line(&mut line).unwrap(),
                0,
                "exited: {}",
                self.text
            );
            self.text += &line;
            if line.contains(&format!("listener=\"{listener}\"")) {
                let address = line.split("address=").nth(1).unwrap();
                return address.trim().parse().unwrap();
            }
        }
    }

    fn rest(&mut self) -> String {
        self.log.read_to_string(&mut self.text).unwrap();
        assert!(SECRETS.iter().all(|secret| !self.text.contains(secret)));
        self.text.clone()
    }
}

#[tokio::test]
async fn accepted_jobs_survive_a_killed_process() {
    let dir = tempfile::tempdir().unwrap();
    let vars = vars(dir.path());
    let mut process = Process::start(&vars);
    let host = Host::new(process.address("L1"), SUBMIT);
    assert_eq!(
        host.enqueue(&payload("req-1")).await.1["status"],
        "enqueued"
    );
    process.child.kill().unwrap();
    process.child.wait().unwrap();
    process.rest();

    let mut process = Process::start(&vars);
    let host = Host::new(process.address("L1"), SUBMIT);
    let (status, view) = host.status("req-1").await;
    assert_eq!(
        (status, &view["request"]),
        (200, &payload("req-1")["request"])
    );
    assert_eq!(
        host.enqueue(&payload("req-1")).await.1["status"],
        "replayed"
    );

    #[cfg(unix)]
    {
        let pid = process.child.id().to_string();
        assert!(Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success());
        assert!(
            process.child.wait().unwrap().success(),
            "SIGTERM is a normal end"
        );
        assert!(process.rest().contains("shutting down"));
    }
}

#[test]
fn bad_configuration_stops_the_start_without_quoting_secrets() {
    let dir = tempfile::tempdir().unwrap();
    for (name, value) in [
        ("PM_VERIFY_SUBMIT_TOKEN", RECEIPT),
        ("PM_VERIFY_AXIOMS_RECEIPT_KEY", "short"),
        ("PM_VERIFY_BIND", "0.0.0.0:0"),
        ("PM_VERIFY_STATE", "relative"),
    ] {
        let mut vars = vars(dir.path());
        vars.insert(name.into(), value.into());
        let mut process = Process::start(&vars);
        assert!(!process.child.wait().unwrap().success(), "{name}");
        let log = process.rest();
        assert!(log.contains("pmev-server stopped error="), "{log}");
        assert!(!log.contains("listening"), "{log}");
    }
}

#[test]
fn a_second_server_cannot_open_the_same_state() {
    let dir = tempfile::tempdir().unwrap();
    let mut first = Process::start(&vars(dir.path()));
    first.address("L1");
    let mut second = Process::start(&vars(dir.path()));
    assert!(!second.child.wait().unwrap().success());
    assert!(second.rest().contains("store: "));
}

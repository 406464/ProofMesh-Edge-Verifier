//! The real binary: start, crash, restart, shutdown and refusal to start.

mod common;

use common::*;
#[cfg(unix)]
use std::process::Command;

#[tokio::test]
async fn accepted_jobs_survive_a_killed_process() {
    let dir = tempfile::tempdir().unwrap();
    let vars = vars(dir.path());
    let mut process = Process::server(&vars);
    let host = Host::new(process.address("L1"), SUBMIT);
    assert_eq!(
        host.enqueue(&payload("req-1")).await.1["status"],
        "enqueued"
    );
    process.child.kill().unwrap();
    process.child.wait().unwrap();
    process.rest();

    let process = Process::server(&vars);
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
        let mut process = process;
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
        let mut process = Process::server(&vars);
        assert!(!process.child.wait().unwrap().success(), "{name}");
        let log = process.rest();
        assert!(log.contains("pmev-server stopped error="), "{log}");
        assert!(!log.contains("listening"), "{log}");
    }
}

/// Page damage that only shows when the page is read: nothing may be ended, and the
/// process must stay up and say so (D33).
#[tokio::test]
async fn a_damaged_database_stops_all_work_but_not_the_process() {
    let dir = tempfile::tempdir().unwrap();
    let vars = vars(dir.path());
    let running = Running::start(config(&vars)).await;
    let host = running.host("L1");
    register(running.store(), "edge-1");
    assert_eq!(host.enqueue(&payload("req-1")).await.0, 200);
    running.stop().await;

    let path = dir.path().join("store").join("pmev.sqlite3");
    let database = rusqlite::Connection::open(&path).unwrap();
    let (root, size): (i64, i64) = database
        .query_row(
            "SELECT rootpage, (SELECT page_size FROM pragma_page_size)
             FROM sqlite_schema WHERE type = 'table' AND name = 'workers'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    database.close().unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    let start = ((root - 1) * size) as usize;
    bytes[start..start + size as usize].fill(0xff);
    std::fs::write(&path, bytes).unwrap();

    let mut process = Process::server(&vars);
    let host = Host::new(process.address("L1"), SUBMIT);
    let admin = Host::new(process.address("admin"), ADMIN);
    // Reads the damaged table.
    assert_eq!(host.get("/v1/stats").await.0, 503);
    assert_eq!(host.status("req-1").await.0, 503);
    assert_eq!(host.enqueue(&payload("req-2")).await.0, 503);
    assert_eq!(host.get("/healthz").await.0, 503);
    let (status, text) = admin.get("/metrics").await;
    assert_eq!(status, 200);
    assert!(text.contains("\npmev_database_damaged 1\n"), "{text}");
    tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    assert!(process.child.try_wait().unwrap().is_none());
    assert_eq!(process.log().matches("database is damaged").count(), 1);
}

#[test]
fn a_second_server_cannot_open_the_same_state() {
    let dir = tempfile::tempdir().unwrap();
    let first = Process::server(&vars(dir.path()));
    first.address("L1");
    let mut second = Process::server(&vars(dir.path()));
    assert!(!second.child.wait().unwrap().success());
    assert!(second.rest().contains("store: "));
}

use crate::common::*;
use pmev_contract::pm_v1::{is_valid_lease_id, Outcome};
use pmev_store::*;
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Command, Stdio},
};

const CRASH_DIR: &str = "PMEV_STORE_CRASH_DIR";

/// Body of the child process of the test below; does nothing in a normal run.
#[test]
fn crash_child() {
    let Some(dir) = std::env::var_os(CRASH_DIR) else {
        return;
    };
    let store = Store::open(Path::new(&dir), StoreOptions::default()).unwrap();
    let f = Fixture {
        store,
        dir: tempfile::tempdir().unwrap(),
    };
    f.store
        .register_worker(profile("a", pmev_contract::tier::MemoryTier::T1_16G), T0)
        .unwrap();
    for n in 0.. {
        let id = format!("r{n}");
        f.enqueue(&id);
        println!("ACK enqueued {id}");
        let lease = f.run("a", T0);
        println!("ACK lease {}", lease.lease_id);
        if n % 2 == 0 {
            f.submit(&lease, kproof(), T0).unwrap();
            f.settle(&lease, Outcome::Passed, None, T0).unwrap();
            println!("ACK completed {id}");
        }
    }
}

#[test]
fn acknowledged_work_survives_a_killed_process() {
    let dir = tempfile::tempdir().unwrap();
    let mut last_lease = String::new();
    for round in 1..=3_usize {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "durability::crash_child", "--nocapture"])
            .env(CRASH_DIR, dir.path().join(round.to_string()))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut acks = Vec::new();
        while acks.len() < 40 * round {
            let line = lines.next().expect("child ended early").unwrap();
            if let Some(at) = line.find("ACK ") {
                acks.push(line[at + 4..].to_owned());
            }
        }
        child.kill().unwrap();
        child.wait().unwrap();
        // The pipe may hold further acknowledgements.
        for line in lines.map_while(|l| l.ok()) {
            if let Some(ack) = line.strip_prefix("ACK ") {
                acks.push(ack.to_owned());
            }
        }

        let store =
            Store::open(&dir.path().join(round.to_string()), StoreOptions::default()).unwrap();
        store.integrity_check().unwrap();
        last_lease.clear();
        for ack in &acks {
            let (kind, id) = ack.split_once(' ').unwrap();
            match kind {
                "enqueued" => assert!(store.job_status(LANE, id).unwrap().is_some(), "{id}"),
                "completed" => {
                    let view = store.job_status(LANE, id).unwrap().unwrap().view;
                    view.validate().unwrap();
                    assert!(view.signed.is_some(), "{id}");
                }
                "lease" => last_lease = id.to_owned(),
                // The line cut off by the kill.
                _ => {}
            }
        }
        // Work continues with fresh numbers.
        store.reap_expired(T0 + TTL, 1_000).unwrap();
        let mut wants = filter("a");
        wants.request_id = None;
        let next = store.claim(wants, T0 + 10 * TTL).unwrap().unwrap().lease;
        assert!(is_valid_lease_id(&next.lease_id));
        assert!(next.lease_id > last_lease);
        store.sweep_payloads().unwrap();
    }
}

#[test]
fn leases_and_central_work_survive_a_restart() {
    let f = Fixture::new();
    f.enqueue("running");
    f.enqueue("central");
    let running = f.run("a", T0);
    let central = f.run("b", T0);
    f.submit(&central, kproof(), T0).unwrap();
    let f = f.reopen();
    let pending = f.store.pending_verifications(10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].lease.lease_ref(), central.lease_ref());
    assert_eq!(
        pending[0].kproof_sha256.as_deref(),
        Some(sha("kproof").as_str())
    );
    // The center may finish late as long as the lease was not reaped.
    let late = T0 + 5 * TTL;
    f.store
        .extend_verification(&central.lease_ref(), "b", TTL, late)
        .unwrap();
    f.settle(&central, Outcome::Passed, None, late).unwrap();
    f.store
        .renew(&running.lease_ref(), "a", TTL, T0 + 1)
        .unwrap();
    f.submit(&running, kproof(), T0 + 2).unwrap();
}

#[test]
fn damaged_or_missing_payloads_are_detected_and_repaired() {
    let f = Fixture::new();
    f.enqueue("r");
    let dir = f.dir.path().join("blobs/payloads");
    let file = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
    let original = fs::read(&file).unwrap();
    let bomb = zstd::bulk::compress(&vec![0; 64 * 1024 * 1024], 3).unwrap();
    for bad in [
        b"junk".to_vec(),
        original[..original.len() / 2].to_vec(),
        Vec::new(),
        bomb,
    ] {
        fs::write(&file, bad).unwrap();
        assert!(matches!(
            f.store.load_payload(LANE, "r"),
            Err(StoreError::Corrupt(_))
        ));
    }
    // Another job with the same content writes the file again.
    let mut twin = job("r", FORMAL);
    twin.lane_id = "l2".into();
    f.store.enqueue(twin, T0).unwrap();
    f.store.load_payload(LANE, "r").unwrap();
    fs::remove_file(&file).unwrap();
    assert!(matches!(
        f.store.load_payload(LANE, "r"),
        Err(StoreError::Io(_))
    ));
}

#[test]
fn pruning_is_explicit_and_keeps_shared_payloads() {
    let f = Fixture::new();
    f.enqueue("r");
    let mut twin = job("r", FORMAL);
    twin.lane_id = "l2".into();
    f.store.enqueue(twin, T0).unwrap();
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    f.settle(&lease, Outcome::Passed, None, T0).unwrap();
    assert_eq!(f.store.prune_settled(T0, 10).unwrap(), []);
    let pruned = f.store.prune_settled(T0 + 1, 10).unwrap();
    assert_eq!(pruned, [(LANE.to_owned(), "r".to_owned())]);
    assert_eq!(f.store.job_status(LANE, "r").unwrap(), None);
    f.store.load_payload("l2", "r").unwrap();
    f.store.integrity_check().unwrap();

    fs::write(
        f.dir
            .path()
            .join("blobs/payloads")
            .join(format!("{}.zst", sha("x"))),
        b"x",
    )
    .unwrap();
    assert_eq!(f.store.sweep_payloads().unwrap(), 1);
    f.store.load_payload("l2", "r").unwrap();
}

#[test]
fn payloads_of_another_encoding_are_compared_by_content() {
    let f = Fixture::new();
    f.enqueue("r");
    // As if an older version had stored the same payload in another encoding.
    let old = serde_json::to_vec_pretty(&payload("r", FORMAL)).unwrap();
    let digest = sha(std::str::from_utf8(&old).unwrap());
    let path = f
        .dir
        .path()
        .join("blobs/payloads")
        .join(format!("{digest}.zst"));
    fs::write(path, zstd::bulk::compress(&old, 3).unwrap()).unwrap();
    let sql = f.sql();
    sql.execute_batch("DROP TRIGGER jobs_binding_is_immutable")
        .unwrap();
    sql.execute(
        "UPDATE jobs SET payload_format = 0, payload_sha256 = ?1",
        [digest],
    )
    .unwrap();
    f.store.enqueue(job("r", FORMAL), T0).unwrap();
    let mut other = job("r", FORMAL);
    other.payload.submitter_member_id = None;
    assert_eq!(f.store.enqueue(other, T0), Err(StoreError::RequestConflict));
}

#[test]
fn canonical_payload_encoding_is_pinned() {
    // If this fails, equal requests stored by released versions no longer match by
    // digest: raise PAYLOAD_FORMAT together with the new value.
    let f = Fixture::new();
    f.enqueue("pinned");
    assert_eq!(PAYLOAD_FORMAT, 1);
    assert_eq!(
        f.store.job(LANE, "pinned").unwrap().unwrap().payload_sha256,
        "a77bd953b8a26c281cdc39bbd5ee8fdae8a218dffe16c0c4281bf9606c2e2e86"
    );
}

#[test]
fn refuses_shared_foreign_and_newer_databases() {
    let open = |dir: &Path| Store::open(dir, StoreOptions::default()).map(drop);
    let f = Fixture::new();
    assert_eq!(open(f.dir.path()), Err(StoreError::AlreadyOpen));
    let Fixture { store, dir } = f;
    drop(store);
    open(dir.path()).unwrap();
    let sql = rusqlite::Connection::open(dir.path().join("pmev.sqlite3")).unwrap();
    sql.pragma_update(None, "user_version", 99).unwrap();
    drop(sql);
    assert_eq!(
        open(dir.path()),
        Err(StoreError::SchemaTooNew {
            found: 99,
            supported: 1
        })
    );

    let foreign = tempfile::tempdir().unwrap();
    let sql = rusqlite::Connection::open(foreign.path().join("pmev.sqlite3")).unwrap();
    sql.execute_batch("CREATE TABLE t (x)").unwrap();
    drop(sql);
    assert!(matches!(open(foreign.path()), Err(StoreError::Corrupt(_))));
    fs::write(foreign.path().join("pmev.sqlite3"), vec![7; 8_192]).unwrap();
    assert!(matches!(open(foreign.path()), Err(StoreError::Corrupt(_))));
}

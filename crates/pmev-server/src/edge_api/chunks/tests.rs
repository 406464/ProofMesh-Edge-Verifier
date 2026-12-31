use super::*;
use crate::edge_api::upload::StoredPart;
use pmev_contract::edge_v2::{BlobEncoding, KPROOF_CHUNK_BYTES, MAX_DIRECT_KPROOF_BYTES};
use pmev_store::StoreError;
use std::io::Write;
use std::path::Path;

const STALL: Duration = Duration::from_millis(100);

/// Two full chunks and one of a single byte.
fn report(fill: char) -> KproofReport {
    KproofReport {
        kproof_sha256: fill.to_string().repeat(64),
        kproof_size_bytes: MAX_DIRECT_KPROOF_BYTES + 1,
        encoding: BlobEncoding::Identity,
        encoded_size_bytes: MAX_DIRECT_KPROOF_BYTES + 1,
    }
}

/// Workers of different members.
fn sender(worker_id: &str) -> Sender {
    Sender {
        worker_id: worker_id.into(),
        member_id: format!("member of {worker_id}"),
    }
}

fn part(dir: &Path, bytes: &[u8]) -> StoredPart {
    let mut file = tempfile::NamedTempFile::new_in(dir).unwrap();
    file.write_all(bytes).unwrap();
    StoredPart {
        file,
        head: Vec::new(),
    }
}

fn is_busy(result: Result<Vec<u32>, EdgeError>) -> bool {
    result.is_err_and(|error| error.status == axum::http::StatusCode::SERVICE_UNAVAILABLE)
}

#[test]
fn unfinished_uploads_are_limited_per_node_and_together() {
    let dir = tempfile::tempdir().unwrap();
    let budget = 2 * (MAX_DIRECT_KPROOF_BYTES + 1);
    let chunks = Chunks::open(dir.path().join("c"), budget, STALL, 0).unwrap();
    let all = [0, 1, 2];
    assert_eq!(
        chunks
            .begin("a", sender("w1"), &report('a'), 0, |_| true)
            .unwrap(),
        all
    );
    assert!(is_busy(chunks.begin(
        "b",
        sender("w1"),
        &report('b'),
        0,
        |_| true
    )));
    assert_eq!(
        chunks
            .begin("b", sender("w2"), &report('b'), 0, |_| true)
            .unwrap(),
        all
    );
    assert!(is_busy(chunks.begin(
        "c",
        sender("w3"),
        &report('c'),
        0,
        |_| true
    )));
    // The lease of the first is over, which makes room.
    let alive = |id: &str| id != "a";
    assert_eq!(
        chunks
            .begin("c", sender("w3"), &report('c'), 0, alive)
            .unwrap(),
        all
    );
    assert!(!dir.path().join("c").join("a").exists());
    chunks.sweep(|_| false);
    assert_eq!(fs::read_dir(dir.path().join("c")).unwrap().count(), 0);
}

#[test]
fn a_member_with_many_nodes_leaves_room_for_others() {
    let dir = tempfile::tempdir().unwrap();
    let chunks = Chunks::open(dir.path().join("c"), u64::MAX, STALL, 0).unwrap();
    let begin = |lease_id: &str, worker_id: &str, member_id: &str| {
        let sender = Sender {
            worker_id: worker_id.into(),
            member_id: member_id.into(),
        };
        chunks.begin(lease_id, sender, &report('a'), 0, |_| true)
    };
    for n in 0..MAX_MEMBER_UPLOADS {
        begin(&format!("l{n}"), &format!("w{n}"), "m1").unwrap();
    }
    assert!(is_busy(begin("more", "more", "m1")));
    begin("other", "other", "m2").unwrap();
    // An upload that has its place goes on.
    begin("l0", "w0", "m1").unwrap();
}

#[test]
fn waiting_for_the_server_is_no_stall() {
    let dir = tempfile::tempdir().unwrap();
    let chunks = Chunks::open(dir.path().join("c"), u64::MAX, STALL, 0).unwrap();
    chunks.excuse("a", 0);
    assert_eq!(chunks.time_left_ms("a", 0), None);
    chunks
        .begin("a", sender("w1"), &report('a'), 0, |_| true)
        .unwrap();
    chunks.excuse("a", 90);
    assert_eq!(chunks.time_left_ms("a", 120), Some(70));
    chunks.excuse("a", 50);
    assert_eq!(chunks.time_left_ms("a", 120), Some(70));
}

#[test]
fn only_new_chunks_give_an_upload_more_time() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("c");
    let chunks = Chunks::open(root.clone(), u64::MAX, STALL, 0).unwrap();
    let kproof = report('a');
    let block = vec![1; KPROOF_CHUNK_BYTES as usize];
    let begin = |kproof: &KproofReport, now| chunks.begin("a", sender("w1"), kproof, now, |_| true);
    let put = |index: u32, now| {
        let bytes = if index == 2 { &block[..1] } else { &block[..] };
        let chunk = part(dir.path(), bytes);
        chunks.put("a", &kproof, index, chunk, now).unwrap();
        chunks.time_left_ms("a", now)
    };
    assert_eq!(chunks.time_left_ms("a", 0), None);
    begin(&kproof, 1_000).unwrap();
    begin(&kproof, 1_050).unwrap();
    assert_eq!(chunks.time_left_ms("a", 1_050), Some(50));
    assert_eq!(put(2, 1_060), Some(100));
    assert_eq!(put(2, 1_090), Some(70));
    // Starting over with something else is no progress before it gets further.
    begin(&report('b'), 1_100).unwrap();
    assert_eq!(begin(&kproof, 1_110).unwrap(), [0, 1, 2]);
    assert_eq!(put(2, 1_120), Some(40));
    assert_eq!(put(0, 1_130), Some(100));
    assert_eq!(put(1, 1_140), Some(100));
    // Neither is a complete upload of something else than announced.
    assert!(chunks.assemble("a", &kproof, dir.path()).is_err());
    begin(&kproof, 1_150).unwrap();
    for index in 0..3 {
        assert_eq!(put(index, 1_150), Some(90));
    }
    assert_eq!(chunks.time_left_ms("a", 1_240), Some(0));
    assert_eq!(chunks.time_left_ms("a", u64::MAX), Some(0));

    // The time without a server does not count, what was received does.
    let again = Chunks::open(root, u64::MAX, STALL, 5_000).unwrap();
    assert_eq!(again.time_left_ms("a", 5_000), Some(100));
    let chunk = part(dir.path(), &block);
    again.put("a", &kproof, 0, chunk, 5_010).unwrap();
    assert_eq!(again.time_left_ms("a", 5_010), Some(90));
    again.forget("a");
    assert_eq!(again.time_left_ms("a", 5_010), None);
}

#[test]
fn a_reopened_directory_continues_and_drops_what_makes_no_sense() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("c");
    let chunks = Chunks::open(root.clone(), u64::MAX, STALL, 0).unwrap();
    let kproof = report('a');
    chunks
        .begin("a", sender("w1"), &kproof, 0, |_| true)
        .unwrap();
    let last = part(dir.path(), b"x");
    assert_eq!(chunks.put("a", &kproof, 2, last, 0).unwrap(), [0, 1]);
    // Replaced by another announcement while this chunk was on its way.
    assert!(is_busy(chunks.put(
        "a",
        &report('b'),
        2,
        part(dir.path(), b"x"),
        0
    )));
    assert!(is_busy(chunks.put(
        "b",
        &kproof,
        2,
        part(dir.path(), b"x"),
        0
    )));
    drop(chunks);
    // A process that ended in the middle of starting an upload, or of writing.
    fs::create_dir(root.join("b")).unwrap();
    fs::create_dir(root.join("c")).unwrap();
    fs::write(root.join("c").join(ANNOUNCED), b"{").unwrap();
    fs::write(root.join("a").join("0"), b"too short").unwrap();

    let chunks = Chunks::open(root.clone(), u64::MAX, STALL, 0).unwrap();
    assert!(!root.join("b").exists() && !root.join("c").exists());
    assert_eq!(
        chunks
            .begin("a", sender("w1"), &kproof, 0, |_| true)
            .unwrap(),
        [0, 1]
    );
    let early = chunks.assemble("a", &kproof, dir.path());
    assert_eq!(early.err(), Some(EdgeError::INCOMPLETE));

    // Complete by size, but not what was announced: everything is dropped.
    let block = vec![1; KPROOF_CHUNK_BYTES as usize];
    for index in 0..2 {
        chunks
            .put("a", &kproof, index, part(dir.path(), &block), 0)
            .unwrap();
    }
    assert!(chunks.assemble("a", &kproof, dir.path()).is_err());
    assert!(!root.join("a").exists());
    assert_eq!(
        chunks
            .begin("a", sender("w1"), &kproof, 0, |_| true)
            .unwrap(),
        [0, 1, 2]
    );
}

#[test]
fn queued_upload_reserves_only_metadata_and_keeps_its_original_stall_clock() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("c");
    let budget = 2 * (MAX_DIRECT_KPROOF_BYTES + 1);
    let chunks = Chunks::open(root.clone(), budget, STALL, 0).unwrap();
    let a = report('a');
    let b = report('b');
    let reserve = |lease, at| {
        chunks
            .reserve_next(lease, sender("w"), &b, at, |_| Ok(true))
            .unwrap()
    };
    assert!(!reserve("b", 0));
    chunks.begin("a", sender("w"), &a, 1, |_| true).unwrap();
    assert!(!chunks
        .reserve_next("b", sender("w"), &b, 2, |_| Ok(false))
        .unwrap());
    assert!(!chunks
        .reserve_next("b", sender("x"), &b, 2, |_| Ok(true))
        .unwrap());
    assert!(reserve("b", 10));
    assert!(reserve("b", 40));
    assert!(!reserve("c", 40));
    assert_eq!(chunks.time_left_ms("b", 60), Some(50));
    assert!(is_busy(chunks.begin("b", sender("w"), &b, 60, |_| true)));
    assert!(is_busy(chunks.begin("x", sender("x"), &a, 60, |_| true)));
    assert_eq!(chunks.lock().held.len(), 1);
    assert_eq!(chunks.lock().queued.len(), 1);
    drop(chunks);

    let restored = Chunks::open(root.clone(), budget, STALL, 1000).unwrap();
    assert!(is_busy(
        restored.begin("b", sender("w"), &b, 1010, |_| true)
    ));
    restored.forget("a");
    assert!(is_busy(
        restored.begin("c", sender("w"), &a, 1020, |_| true)
    ));
    assert!(restored
        .begin("b", sender("w"), &a, 1030, |_| true)
        .is_err());
    assert_eq!(
        restored
            .begin("b", sender("w"), &b, 1040, |_| true)
            .unwrap(),
        [0, 1, 2]
    );
    assert_eq!(restored.time_left_ms("b", 1050), Some(50));
    assert!(restored.lock().queued.is_empty());
    assert!(root.join("b").join(ANNOUNCED).is_file());
    assert!(!root.join("b").join(QUEUED).exists());
    assert_eq!(restored.time_left_ms("b", 1101), Some(0));
}

#[test]
fn queued_upload_reserves_space_and_starts_its_clock_only_after_a_successful_check() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("c");
    let b = report('b');
    let chunks = Chunks::open(root.clone(), 2 * b.encoded_size_bytes, STALL, 0).unwrap();
    let reserve = |at, predecessor| {
        chunks.reserve_next("b", sender("w"), &b, at, |id| match id {
            "a" => predecessor,
            "b" => Ok(true),
            _ => panic!("unexpected lease"),
        })
    };
    assert_eq!(reserve(0, Err(StoreError::Busy.into())), Ok(false));
    chunks
        .begin("a", sender("w"), &report('a'), 0, |_| true)
        .unwrap();
    for error in [StoreError::Busy, StoreError::ReadTimeout] {
        assert_eq!(reserve(5, Err(error.into())), Err(EdgeError::busy(2)));
        assert!(chunks.lock().queued.is_empty());
        assert!(!root.join("b").exists());
        assert_eq!(chunks.time_left_ms("b", 5), None);
        assert_eq!(chunks.time_left_ms("a", 5), Some(95));
    }
    assert_eq!(reserve(6, Ok(false)), Ok(false));
    assert_eq!(reserve(10, Ok(true)), Ok(true));
    assert_eq!(chunks.time_left_ms("b", 10), Some(100));

    // A matching retry needs no lookup here. Neither retry nor promotion resets the clock.
    chunks.forget("a");
    assert_eq!(
        chunks.reserve_next("b", sender("w"), &b, 40, |_| panic!("already reserved")),
        Ok(true)
    );
    chunks.begin("b", sender("w"), &b, 60, |_| true).unwrap();
    assert_eq!(chunks.time_left_ms("b", 109), Some(1));
    assert_eq!(chunks.time_left_ms("b", 110), Some(0));
    assert_eq!(chunks.time_left_ms("b", 111), Some(0));
}

#[test]
fn queued_upload_rechecks_the_waiting_lease_after_its_predecessor() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("c");
    let b = report('b');
    let chunks = Chunks::open(root.clone(), 2 * b.encoded_size_bytes, STALL, 0).unwrap();
    chunks
        .begin("a", sender("w"), &report('a'), 0, |_| true)
        .unwrap();
    let reserve = |at, waiting| {
        let checked = std::cell::RefCell::new(Vec::new());
        let result = chunks.reserve_next("b", sender("w"), &b, at, |id| {
            assert!(chunks.state.try_lock().is_err());
            checked.borrow_mut().push(id.to_owned());
            if id == "a" {
                Ok(true)
            } else {
                waiting
            }
        });
        assert_eq!(checked.into_inner(), ["a", "b"]);
        result
    };
    for (waiting, expected) in [
        (Ok(false), EdgeError::STALE),
        (Err(StoreError::Busy.into()), EdgeError::busy(2)),
        (Err(StoreError::ReadTimeout.into()), EdgeError::busy(2)),
    ] {
        assert_eq!(reserve(5, waiting), Err(expected));
        assert!(chunks.lock().queued.is_empty());
        assert!(!root.join("b").try_exists().unwrap());
        assert_eq!(chunks.time_left_ms("b", 5), None);
        assert_eq!(chunks.time_left_ms("a", 5), Some(95));
    }
    assert_eq!(reserve(10, Ok(true)), Ok(true));
    assert!(root.join("b").join(QUEUED).is_file());
    assert_eq!(chunks.time_left_ms("b", 10), Some(100));
}

#[test]
fn queued_upload_obeys_member_and_disk_limits_and_sweeps_expired_reservations() {
    let dir = tempfile::tempdir().unwrap();
    let report = report('a');
    let sender = |worker: &str| Sender {
        worker_id: worker.into(),
        member_id: "m".into(),
    };
    let full = Chunks::open(dir.path().join("full"), report.encoded_size_bytes, STALL, 0).unwrap();
    full.begin("a", sender("w"), &report, 0, |_| true).unwrap();
    assert!(!full
        .reserve_next("b", sender("w"), &report, 1, |_| Ok(true))
        .unwrap());
    assert_eq!(full.time_left_ms("b", 1), None);
    let chunks = Chunks::open(dir.path().join("c"), u64::MAX, STALL, 0).unwrap();
    for i in 0..MAX_MEMBER_UPLOADS {
        let id = format!("w{i}");
        chunks
            .begin(&id, sender(&id), &report, 0, |_| true)
            .unwrap();
    }
    let reserve = |id| {
        chunks
            .reserve_next(id, sender("w0"), &report, 1, |_| Ok(true))
            .unwrap()
    };
    assert!(!reserve("b"));
    chunks.forget("w1");
    assert!(reserve("b"));
    assert!(is_busy(chunks.begin(
        "w1",
        sender("w1"),
        &report,
        1,
        |_| true
    )));
    chunks.sweep(|id| id != "b");
    assert_eq!(chunks.time_left_ms("b", 2), None);
    assert!(reserve("c"));
}

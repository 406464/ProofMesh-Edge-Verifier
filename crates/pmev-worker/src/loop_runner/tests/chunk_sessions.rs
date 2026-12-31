use super::*;

#[test]
fn two_slots_queue_large_certificates_through_repair_and_final_submit() {
    let center = Center::new();
    let first = Arc::new(AtomicBool::new(false));
    let submit = Arc::new(AtomicBool::new(false));
    center.with(|s| {
        s.hold_first_chunk = Some(Arc::clone(&first));
        s.advertise_queued = true;
        s.hold_chunk_submit = Some(Arc::clone(&submit));
        s.lose_at_submit = 1;
        s.jobs.push_back(upload_job(1));
    });
    let second = job(2).lease.lease_id;
    let mut engine = FakeEngine::new(move |job, _| {
        let tag = u8::from(job.lease.lease_id == second);
        tagged_submission(LARGE + usize::from(tag), tag)
    });
    engine.capabilities.insert("lean4:l1".into());
    let settings = Settings {
        slots: 2,
        ..quick()
    };
    let host = FakeHost::default();
    let repaired = [Some(0), Some(1), Some(2), None, Some(0)];
    drive_with_client(&center, &engine, &host, settings, |_, client| {
        let (release_first, release_submit) = (Done(&first), Done(&submit));
        center.wait("first chunk", |s| !s.chunk_requests.is_empty());
        center.with(|s| s.jobs.push_back(upload_job(2)));
        wait_until("second session queued", PATIENCE, || {
            client.chunk_session_depth() == 2
        });

        center.wait("size on a waiting renewal", |s| {
            !s.queued_reports.is_empty()
        });

        // 首块回包前和补块后的最终确认前，第二单都只能在本地等。
        let check = |expected: &[Option<u32>]| {
            assert_eq!(client.chunk_session_depth(), 2);
            center.with(|s| {
                assert_eq!(s.chunk_owner.as_ref(), Some(&job(1).lease.lease_id));
                assert_eq!(s.chunk_conflicts, 0, "same-worker HTTP 503");
                assert_eq!(s.chunk_requests, expected);
                assert_eq!(s.chunks.len(), 1);
                assert!(s.submissions.is_empty());
            });
        };
        check(&[Some(0)]);
        drop(release_first);
        center.wait("final submit after repair", |s| s.chunk_finalizing);
        check(&repaired);
        drop(release_submit);
        center.wait("both certificates", |s| s.submissions.len() == 2);
        wait_until("both sessions released", PATIENCE, || {
            client.chunk_session_depth() == 0
        });
    });

    assert_eq!(engine.executed(), 2);
    center.with(|s| {
        assert_eq!(s.chunk_conflicts, 0, "same-worker HTTP 503");
        assert_eq!(
            s.chunk_requests[repaired.len()..],
            [Some(0), Some(1), Some(2)]
        );
        assert_eq!(s.submissions.len(), 2);
        for (index, (_, meta)) in s.submissions.iter().enumerate() {
            assert_eq!(meta.lease, job(index as u64 + 1).lease.lease_ref());
            let EdgeResult::KproofUploaded(report) = &meta.result else {
                panic!("expected a certificate for {:?}", meta.lease);
            };
            assert_eq!(report.kproof_size_bytes, (LARGE + index) as u64);
            if index == 1 {
                assert!(s
                    .queued_reports
                    .iter()
                    .all(|(lease, hint)| { lease == &meta.lease && hint == report }));
            }
            let stored = &s.chunks[&meta.lease.lease_id];
            assert_eq!(stored[&2].len(), index + 1);
            let mut digest = sha2::Sha256::new();
            for part in 0..report.chunk_count() {
                digest.update(&stored[&part]);
            }
            assert_eq!(hex::encode(digest.finalize()), report.kproof_sha256);
        }
    });
}

// Hold the first reply until the other upload is definitely waiting. A slow
// direct request must not consume a live certificate's progress window, but
// a rejected chunk must release the slot before waiting for its retry.
#[test]
fn mixed_upload_yields_after_contiguous_chunks_or_before_backoff() {
    for rejected in [false, true] {
        let center = Center::new();
        let first = Arc::new(AtomicBool::new(false));
        let direct = Arc::new(AtomicBool::new(false));
        center.with(|s| {
            s.hold_first_chunk = Some(Arc::clone(&first));
            s.drop_chunks = rejected;
            s.upload_probe = Some(UploadProbe {
                release: Arc::clone(&direct),
                ..Default::default()
            });
            s.jobs.push_back(upload_job(1));
        });
        let owner = job(1).lease.lease_id;
        let mut engine = FakeEngine::new(move |j, _| {
            certificate_submission(if j.lease.lease_id == owner {
                LARGE
            } else {
                4096
            })
        });
        engine.capabilities.insert("lean4:l1".into());
        let host = FakeHost::default();
        let settings = Settings {
            slots: 2,
            ..quick()
        };
        drive_with_client(&center, &engine, &host, settings, |_, client| {
            let (release_first, release_direct) = (Done(&first), Done(&direct));
            center.wait("first chunk", |s| !s.chunk_requests.is_empty());
            center.with(|s| {
                s.drop_chunks = false;
                s.jobs.push_back(upload_job(2));
            });
            wait_until("direct attachment queued", PATIENCE, || {
                client.upload_depth() == 2
            });
            drop(release_first);
            center.wait("direct attachment", |s| {
                s.upload_probe.as_ref().unwrap().busy
            });
            let observed = center.with(|s| s.chunk_requests.clone());
            drop(release_direct);
            center.wait("both submitted", |s| s.submissions.len() >= 2);
            if rejected {
                assert_eq!(observed, [Some(0)]);
            } else {
                assert_eq!(observed, [Some(0), Some(1), Some(2)]);
            }
        });
        assert_eq!(engine.executed(), 2);
        center.with(|s| {
            assert_eq!(s.submissions.len(), 2);
            assert_ne!(s.submissions[0].1.lease, s.submissions[1].1.lease);
            assert_eq!(s.chunk_conflicts, 0);
            assert_eq!(s.upload_probe.as_ref().unwrap().requests, 1);
        });
    }
}

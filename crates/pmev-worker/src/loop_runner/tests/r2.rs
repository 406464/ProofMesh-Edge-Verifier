//! Real loopback HTTP for both origins. The fake store never receives the edge token.

use super::*;

#[derive(Default)]
pub(super) struct Scenario {
    pub pin: Option<String>,
    pub advertise: bool,
    origin: String,
    expire: usize,
    incomplete: usize,
    pub(super) tickets: Vec<KproofUploadTicketRequest>,
    completions: Vec<Vec<u8>>,
}

impl Scenario {
    pub(super) fn ticket(
        &mut self,
        ticket: KproofUploadTicketRequest,
        expires_at_ms: u64,
    ) -> KproofUploadTicketResponse {
        self.tickets.push(ticket);
        let number = self.tickets.len();
        let upload_id = format!("{number:064x}");
        KproofUploadTicketResponse {
            protocol_version: EDGE_PROTOCOL_VERSION,
            put_url: format!(
                "{}/bucket/certs/{upload_id}?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=test%2F20261227%2Fauto%2Fs3%2Faws4_request&X-Amz-Date=20261227T123000Z&X-Amz-Expires=300&X-Amz-SignedHeaders=content-length%3Bhost%3Bx-amz-meta-sha256&X-Amz-Signature={}",
                self.origin, "b".repeat(64)
            ),
            upload_id,
            expires_at_ms: if number <= self.expire { 1 } else { expires_at_ms },
        }
    }

    pub(super) fn complete(
        &mut self,
        message: KproofUploadCompleteRequest,
        body: &[u8],
    ) -> Result<SubmitResultResponse, EdgeErrorCode> {
        let ticket = self.tickets.last().unwrap();
        assert_eq!(message.upload_id, format!("{:064x}", self.tickets.len()));
        assert_eq!(message.encoded_sha256, ticket.encoded_sha256);
        assert_eq!(message.submit.worker_id, ticket.worker_id);
        assert_eq!(message.submit.lease, ticket.lease);
        assert_eq!(
            message.submit.result,
            EdgeResult::KproofUploaded(ticket.kproof.clone())
        );
        self.completions.push(body.to_vec());
        if self.completions.len() <= self.incomplete {
            return Err(EdgeErrorCode::IncompleteUpload);
        }
        Ok(SubmitResultResponse {
            protocol_version: EDGE_PROTOCOL_VERSION,
            disposition: SubmitDisposition::VerifyingCentral,
            retain_kproof_until_ms: None,
        })
    }
}

struct Put {
    path: String,
    digest: String,
    body: Vec<u8>,
}

fn exercise(statuses: &[u16], run: impl FnOnce(&Center)) -> Vec<Put> {
    let center = Center::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    center.with(|inner| {
        inner.r2.advertise = true;
        inner.r2.pin = Some(origin.clone());
        inner.r2.origin = origin.clone();
    });
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        let server = scope.spawn(|| {
            let mut received = Vec::new();
            while !stop.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(3));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                let (path, headers, body) = read_request(&mut stream).unwrap();
                assert!(headers.starts_with("PUT "));
                assert!(!headers.contains(TOKEN));
                for name in ["Authorization", "Proxy-Authorization", "Cookie", "Transfer-Encoding"] {
                    assert!(header(&headers, name).is_none());
                }
                assert_eq!(header(&headers, "content-type"), Some("application/octet-stream"));
                let digest = hex::encode(sha2::Sha256::digest(&body));
                assert_eq!(header(&headers, KPROOF_UPLOAD_SHA256_HEADER), Some(digest.as_str()));
                let status = statuses.get(received.len()).copied().unwrap_or(400);
                received.push(Put { path, digest, body });
                let _ = write!(stream, "HTTP/1.1 {status} X\r\nLocation: {origin}/redirect-target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
            received
        });
        let done = Done(&stop);
        run(&center);
        drop(done);
        server.join().unwrap()
    })
}

#[test]
fn r2_put_once_then_replay_identical_completion_on_lost_reply() {
    let puts = exercise(&[200], |center| {
        center.with(|s| {
            s.lost_replies.insert(PATH_KPROOF_UPLOAD_COMPLETE, 1);
        });
        upload(center, 96_000, |_| {
            center.wait("replayed completion", |s| s.r2.completions.len() == 2);
        });
        center.with(|s| {
            assert_eq!(s.r2.tickets.len(), 1);
            assert!(s.submissions.is_empty() && s.chunk_requests.is_empty());
            assert_eq!(s.r2.completions[0], s.r2.completions[1]);
            assert!(s.r2.completions[0].len() < 1_024);
            assert!(!String::from_utf8_lossy(&s.r2.completions[0]).contains("X-Amz"));
        });
    });
    assert_eq!(puts.len(), 1);
    assert!(puts[0].body == certificate(96_000));
    assert!(puts[0]
        .path
        .contains("X-Amz-SignedHeaders=content-length%3Bhost%3Bx-amz-meta-sha256"));
}

#[test]
fn expired_denied_and_incomplete_grants_reacquire_under_the_same_lease() {
    for (expire, incomplete, statuses) in
        [(1, 0, &[204][..]), (0, 0, &[403, 200]), (0, 1, &[200, 200])]
    {
        let puts = exercise(statuses, |center| {
            center.with(|s| {
                s.r2.expire = expire;
                s.r2.incomplete = incomplete;
            });
            upload(center, 8192, |_| {
                center.wait("accepted completion", |s| {
                    s.r2.completions.len() > incomplete
                });
            });
            center.with(|s| {
                assert_eq!(s.r2.tickets.len(), 2);
                assert_eq!(s.r2.tickets[0], s.r2.tickets[1]);
                assert!(s.submissions.is_empty());
            });
        });
        assert_eq!(puts.len(), statuses.len());
        assert!(puts
            .last()
            .unwrap()
            .path
            .starts_with(&format!("/bucket/certs/{:064x}?", 2)));
        assert!(puts.iter().all(|put| put.body == certificate(8192)));
    }
}

#[test]
fn refused_put_never_redirects_or_falls_back_to_an_inline_certificate() {
    for statuses in [&[307][..], &[403, 403, 403]] {
        let puts = exercise(statuses, |center| {
            upload(center, 8192, |_| {
                center.wait("infrastructure fault", |s| !s.submissions.is_empty());
            });
            center.with(|s| {
                assert!(s.r2.completions.is_empty());
                assert_eq!(s.r2.tickets.len(), statuses.len());
                assert_eq!(s.submissions.len(), 1);
                assert!(s.submissions[0].0.len() < 2_048);
                let detail = fault_detail(&s.submissions[0].1.result);
                assert!(
                    !detail.contains("X-Amz")
                        && !detail.contains(&s.r2.origin)
                        && !detail.contains(TOKEN)
                );
            });
        });
        assert_eq!(puts.len(), statuses.len());
    }
}

#[test]
fn r2_requires_both_local_opt_in_and_a_claim_offer() {
    for opt_in in [false, true] {
        let puts = exercise(&[], |center| {
            center.with(|s| {
                s.r2.advertise = !opt_in;
                if !opt_in {
                    s.r2.pin = None;
                }
            });
            upload(center, 4096, |_| {
                center.wait("legacy submission", |s| !s.submissions.is_empty());
            });
            center.with(|s| {
                assert!(s.submissions[0].0.len() > 4096);
                assert!(s.r2.tickets.is_empty());
            });
        });
        assert!(puts.is_empty());
    }
}

#[test]
fn stale_ticket_request_never_puts_or_reports_a_result() {
    let puts = exercise(&[], |center| {
        center.with(|s| {
            s.refuse
                .insert(PATH_KPROOF_UPLOAD_TICKET, EdgeErrorCode::StaleLease);
        });
        upload(center, 8192, |_| {
            center.wait("next claim", |s| s.claims.len() >= 2);
        });
        center.with(|s| {
            assert!(s.submissions.is_empty() && s.r2.completions.is_empty());
        });
    });
    assert!(puts.is_empty());
}

#[test]
fn r2_checksums_the_encoded_bytes_while_preserving_the_decoded_report() {
    let raw = certificate(90_000);
    let encoded = zstd::bulk::compress(&raw, 1).unwrap();
    let puts = exercise(&[200], |center| {
        let client = center.client();
        let lease = job(2).lease.lease_ref();
        client.start(&lease).unwrap();
        let meta = SubmitResultRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: client.worker_id().to_owned(),
            lease,
            elapsed_ms: 7,
            result: EdgeResult::KproofUploaded(KproofReport {
                kproof_sha256: hex::encode(sha2::Sha256::digest(&raw)),
                kproof_size_bytes: raw.len() as u64,
                encoding: BlobEncoding::Zstd,
                encoded_size_bytes: encoded.len() as u64,
            }),
        };
        let digest = hex::encode(sha2::Sha256::digest(&encoded));
        let complete = client
            .upload_r2(&meta, &Arc::new(encoded.clone()), &digest, &|| false)
            .unwrap();
        let answer = client.submit(&complete, &|| false).unwrap();
        assert_eq!(answer.disposition, SubmitDisposition::VerifyingCentral);
    });
    assert_eq!(puts.len(), 1);
    assert_eq!(puts[0].body, encoded);
    assert_ne!(puts[0].digest, hex::encode(sha2::Sha256::digest(&raw)));
}

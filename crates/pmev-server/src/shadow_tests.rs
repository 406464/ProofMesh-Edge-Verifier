use super::*;

fn reply(status: u16, code: &str) -> Reply {
    Reply {
        status,
        code: code.into(),
        accepted: status == 200,
    }
}

#[test]
fn only_a_changed_decision_is_a_divergence() {
    use Class::*;
    for (primary, candidate, finding) in [
        ("passed", "passed", (Match, "verdict")),
        ("rejected", "rejected", (Match, "verdict")),
        ("fault:timeout", "fault:timeout", (Match, "verdict")),
        ("rejected", "passed", (Divergence, "candidate_accepts")),
        ("passed", "rejected", (Divergence, "candidate_rejects")),
        (
            "passed",
            "fault:timeout",
            (Divergence, "candidate_undecided"),
        ),
        ("rejected", "exhausted", (Divergence, "candidate_undecided")),
        ("passed", "not_run", (Divergence, "candidate_undecided")),
        (
            "fault:resource_limit",
            "passed",
            (Expected, "primary_undecided"),
        ),
        ("not_run", "rejected", (Expected, "primary_undecided")),
        ("fault:timeout", "exhausted", (Expected, "fault_kind")),
    ] {
        assert_eq!(
            compare_verdicts(primary, candidate),
            finding,
            "{primary} {candidate}"
        );
    }
}

#[test]
fn submissions_are_compared_by_what_the_host_does_with_them() {
    use Class::*;
    let ok = reply(200, "enqueued");
    let conflict = reply(409, "request_conflict");
    let compare = |primary: &Reply, candidate: &Reply| {
        compare_replies(Endpoint::EnqueueLean, primary, Some(candidate), true)
    };
    assert_eq!(compare(&ok, &ok).0, Match);
    assert_eq!(compare(&ok, &reply(200, "replayed")).0, Expected);
    assert_eq!(
        compare(&ok, &reply(422, "bad")),
        (Divergence, "candidate_refuses_request")
    );
    assert_eq!(
        compare(&conflict, &ok),
        (Divergence, "candidate_takes_request")
    );
    assert_eq!(compare(&conflict, &conflict).0, Match);
    assert_eq!(compare(&reply(400, "a"), &reply(422, "b")).0, Expected);
    assert_eq!(
        compare(&conflict, &reply(400, "b")),
        (Divergence, "error_status")
    );
    for status in [401, 403, 500, 503] {
        assert_eq!(compare(&ok, &reply(status, "")).0, Inconclusive, "{status}");
    }
    let lean = Endpoint::EnqueueLean;
    assert_eq!(compare_replies(lean, &ok, None, true).0, Inconclusive);
    // A conflict with something submitted before the shadow run.
    assert_eq!(
        compare_replies(lean, &conflict, Some(&ok), false).0,
        Inconclusive
    );
    // The Host deletes plan files. That excuse holds for plans only.
    let gone = reply(422, "plan_rejected");
    assert_eq!(
        compare_replies(Endpoint::Enqueue, &ok, Some(&gone), true).0,
        Inconclusive
    );
    assert_eq!(compare(&ok, &gone).0, Divergence);
}

#[test]
fn an_acknowledgement_must_name_the_request() {
    let ack = br#"{"status":"enqueued","request_id":"a"}"#;
    assert!(Reply::read(200, ack, Some("a")).accepted);
    for (status, body, id) in [
        (200, &ack[..], Some("b")),
        (200, &ack[..], None),
        (200, b"{}", Some("a")),
        (204, &ack[..], Some("a")),
    ] {
        assert!(!Reply::read(status, body, id).accepted);
    }
    // Free text of an error never reaches the journal.
    let text = br#"{"error":"bad token hunter2 given"}"#;
    assert_eq!(Reply::read(400, text, None).code, "");
    assert_eq!(
        Reply::read(409, br#"{"error":"conflict"}"#, None).code,
        "conflict"
    );
}

#[test]
fn macs_are_64_hex_digits() {
    assert_eq!(decode_mac(&"0f".repeat(32)), Some([15; 32]));
    for bad in [
        "",
        "0f",
        &"zz".repeat(32),
        &"0f".repeat(33),
        &"+1".repeat(32),
        &"é".repeat(32),
    ] {
        assert_eq!(decode_mac(bad), None, "{bad}");
    }
}

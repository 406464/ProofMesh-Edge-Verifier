use super::*;
use serde_json::{json, Value};

fn sha(text: &str) -> String {
    hex::encode(Sha256::digest(text.as_bytes()))
}

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

fn payload() -> LeanPayload {
    let source = "import Mathlib.Data.Nat.Prime.Basic\ntheorem goal : True := trivial\n";
    LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: "pmjob-0123456789abcdef0123456789abcdef".into(),
            project_id: "goldbach".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "0.1.0".into(),
            work_id: "n42".into(),
            work_version: 3,
            delivery_id: "vj_0123456789abcdef0123456789abcdef".into(),
            capability: "lean4:l1".into(),
            environment_id: "lean436-mathlib".into(),
            content_sha256: sha(source),
        },
        source: source.into(),
        signatures: vec!["theorem goal : True".into()],
        allowed_imports: Some(set(&["Mathlib.Data.Nat.Prime.Basic"])),
        required_modules: BTreeSet::new(),
        target_module: None,
        allow_sorry: false,
        submitter_member_id: Some("mem_9981".into()),
    }
}

fn set_source(p: &mut LeanPayload, source: String) {
    p.request.content_sha256 = sha(&source);
    p.source = source;
}

fn accepts(change: impl FnOnce(&mut LeanPayload)) -> bool {
    let mut p = payload();
    change(&mut p);
    p.validate().is_ok()
}

#[test]
fn payload_accepts_the_blueprint_example() {
    let mut value = serde_json::to_value(payload()).unwrap();
    value["target_module"] = Value::Null;
    value["allow_sorry"] = json!(false);
    value["required_modules"] = json!(["Mathlib.Data.Nat.Prime.Basic"]);
    let parsed: LeanPayload = serde_json::from_value(value).unwrap();
    parsed.validate().unwrap();
    assert_eq!(parsed.required_modules.len(), 1);
}

#[test]
fn missing_imports_differ_from_empty_imports() {
    let mut value = serde_json::to_value(payload()).unwrap();
    value.as_object_mut().unwrap().remove("allowed_imports");
    let unknown: LeanPayload = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(unknown.allowed_imports, None);
    unknown.validate().unwrap();
    assert!(unknown.requires_mathlib());
    assert!(serde_json::to_value(&unknown)
        .unwrap()
        .get("allowed_imports")
        .is_none());

    value["allowed_imports"] = json!([]);
    let empty: LeanPayload = serde_json::from_value(value).unwrap();
    assert_eq!(empty.allowed_imports, Some(BTreeSet::new()));
    assert!(!empty.requires_mathlib());
    assert_ne!(unknown, empty);
    assert!(payload().requires_mathlib());
    assert!(!LeanPayload {
        allowed_imports: Some(set(&["MathlibExtra", "Init"])),
        ..payload()
    }
    .requires_mathlib());
}

#[test]
fn payload_text_limits() {
    assert!(accepts(|p| set_source(p, "x".repeat(MAX_SOURCE_BYTES))));
    assert!(!accepts(|p| set_source(
        p,
        "x".repeat(MAX_SOURCE_BYTES + 1)
    )));
    assert!(!accepts(|p| set_source(p, String::new())));
    assert!(!accepts(|p| set_source(p, "a\0b".into())));
    assert!(!accepts(|p| p.source.push(' ')));

    assert!(!accepts(|p| p.signatures.clear()));
    assert!(accepts(
        |p| p.signatures = vec!["theorem a : True".into(); MAX_SIGNATURES]
    ));
    assert!(!accepts(
        |p| p.signatures = vec!["theorem a : True".into(); MAX_SIGNATURES + 1]
    ));
    assert!(accepts(
        |p| p.signatures[0] = "s".repeat(MAX_SIGNATURE_BYTES)
    ));
    assert!(!accepts(
        |p| p.signatures[0] = "s".repeat(MAX_SIGNATURE_BYTES + 1)
    ));
    assert!(!accepts(|p| p.signatures[0] = " \n".into()));
    assert!(!accepts(|p| p.signatures[0].push('\0')));
}

#[test]
fn payload_scope_rules() {
    assert!(!accepts(|p| p.allow_sorry = true));
    assert!(accepts(|p| {
        p.allow_sorry = true;
        p.request.capability = DRAFT_CAPABILITY.into();
    }));
    for bad in [
        "lab725:holdout-check",
        "lean4:unknown",
        "lean4:module-build",
    ] {
        assert!(!accepts(|p| p.request.capability = bad.into()), "{bad}");
    }
    assert!(accepts(|p| p.submitter_member_id = None));
    assert!(accepts(|p| p.submitter_member_id = Some("m".repeat(64))));
    for bad in ["", " ", " a", "a b", "成员", &"m".repeat(65)] {
        assert!(
            !accepts(|p| p.submitter_member_id = Some(bad.into())),
            "{bad:?}"
        );
    }
    assert!(accepts(|p| p.target_module = Some("A.B".into())));
    assert!(!accepts(|p| p.target_module = Some("../B".into())));

    let build = |imports: &[&str], signatures: Vec<String>| {
        accepts(|p| {
            p.request.capability = "lean4:module-build".into();
            p.request.environment_id = "lean436:build-l1".into();
            p.target_module = Some("Example.Module".into());
            p.signatures = signatures;
            p.allowed_imports = Some(set(imports));
        })
    };
    assert!(build(&[], vec![]));
    assert!(!build(&["Mathlib"], vec![]));
    assert!(!build(&[], vec!["theorem goal : True".into()]));
}

#[test]
fn payload_import_rules() {
    let names = |n: usize| -> BTreeSet<String> { (0..n).map(|i| format!("A{i}")).collect() };
    assert!(accepts(
        |p| p.allowed_imports = Some(names(MAX_ALLOWED_IMPORTS))
    ));
    assert!(!accepts(
        |p| p.allowed_imports = Some(names(MAX_ALLOWED_IMPORTS + 1))
    ));
    assert!(!accepts(|p| p.allowed_imports = Some(set(&["A..B"]))));

    let required = |allowed: Option<BTreeSet<String>>, required: BTreeSet<String>| {
        accepts(|p| {
            p.allowed_imports = allowed;
            p.required_modules = required;
        })
    };
    assert!(required(Some(names(128)), names(128)));
    assert!(!required(Some(names(129)), names(129)));
    assert!(!required(Some(names(1)), names(2)));
    assert!(!required(None, names(1)));
    let long: BTreeSet<String> = (0..40).map(|i| format!("A{i:0250}")).collect();
    assert!(!required(Some(long.clone()), long));
    assert!(!accepts(|p| {
        p.request.capability = "lean4:l1-glue".into();
        p.required_modules = p.allowed_imports.clone().unwrap();
    }));
}

#[test]
fn payload_refuses_executable_fields() {
    for field in ["lean", "lake", "directory", "command"] {
        let mut value = serde_json::to_value(payload()).unwrap();
        value[field] = json!("/bin/sh");
        assert!(serde_json::from_value::<LeanPayload>(value).is_err());
    }
}

/// A plan with exactly the fields the Host writes.
fn host_plan() -> Value {
    let p = payload();
    json!({
        "request": p.request,
        "source": p.source,
        "signatures": p.signatures,
        "allowed_imports": p.allowed_imports,
        "lean": "/opt/lean/bin/lean",
        "directory": "/srv/workspace",
        "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0",
        "manifest_sha256": "b".repeat(64),
        "timeout_secs": 180,
        "memory_mb": 8192,
    })
}

fn parse_plan(value: &Value) -> Result<LeanPlan, ProtocolError> {
    LeanPlan::parse(format!("{value}\n").as_bytes(), &payload().request)
}

#[test]
fn plan_reads_what_the_host_writes() {
    let plan = parse_plan(&host_plan()).unwrap();
    let mut expected = payload();
    expected.submitter_member_id = None;
    assert_eq!(plan.to_payload(), expected);
    assert_eq!(plan.effective_memory_mb(), 8_192);

    let mut optional = host_plan();
    optional["lake"] = json!("/opt/lean/bin/lake");
    optional["target_module"] = json!("Conjectures.Demo.Test");
    optional["threads"] = json!(4);
    parse_plan(&optional).unwrap();

    let mut minimal = host_plan();
    for field in ["allowed_imports", "timeout_secs", "memory_mb"] {
        minimal.as_object_mut().unwrap().remove(field);
    }
    let plan = parse_plan(&minimal).unwrap();
    assert_eq!((plan.timeout_secs, plan.memory_mb), (180, None));
    assert_eq!(plan.effective_memory_mb(), 8_192);

    let mut small = host_plan();
    small["allowed_imports"] = json!(["Init"]);
    small["memory_mb"] = json!(512);
    assert_eq!(parse_plan(&small).unwrap().effective_memory_mb(), 512);
}

#[test]
fn plan_rejects_bad_content() {
    for (field, bad) in [
        ("lean", json!("lean")),
        ("lean", json!("/opt/../bin/sh")),
        ("directory", json!("/srv/\u{0}")),
        ("lake", json!("..\\lake")),
        ("revision", json!("A".repeat(40))),
        ("revision", json!("main")),
        ("toolchain", json!("leanprover/lean4:v4.36")),
        ("manifest_sha256", json!("0")),
        ("timeout_secs", json!(0)),
        ("timeout_secs", json!(601)),
        ("memory_mb", json!(255)),
        ("memory_mb", json!(32_769)),
        ("threads", json!(0)),
        ("threads", json!(65)),
        ("allow_sorry", json!(true)),
        ("source", json!("theorem goal : False := sorry")),
        ("extra", json!(1)),
    ] {
        let mut value = host_plan();
        value[field] = bad.clone();
        assert!(parse_plan(&value).is_err(), "{field} = {bad}");
    }
    let mut other = payload().request;
    other.work_version += 1;
    assert!(LeanPlan::parse(host_plan().to_string().as_bytes(), &other).is_err());

    let mut padded = host_plan().to_string().into_bytes();
    padded.resize(MAX_PLAN_BYTES, b' ');
    LeanPlan::parse(&padded, &payload().request).unwrap();
    padded.push(b' ');
    assert!(LeanPlan::parse(&padded, &payload().request).is_err());
}

#[test]
fn plan_file_name_hides_the_request_id() {
    assert_eq!(
        plan_file_name("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.json"
    );
    assert_eq!(plan_file_name("../../etc").len(), 69);
}

#[test]
fn toolchain_format_matches_the_host() {
    for good in ["v4.36.0", "v4.36.0-rc1", "v000004.0.0"] {
        assert!(is_valid_lean_toolchain(&format!("leanprover/lean4:{good}")));
    }
    for bad in [
        "v4.36",
        "v4.36.0.1",
        "v4.36.x",
        "v4.36.0-rc",
        "v4.36.0-rcx",
        "v4..0",
        "v1234567.0.0",
        "nightly",
    ] {
        assert!(
            !is_valid_lean_toolchain(&format!("leanprover/lean4:{bad}")),
            "{bad}"
        );
    }
}

#[test]
fn detail_is_cut_at_a_character_boundary() {
    assert_eq!(truncate_detail("short"), "short");
    let exact = "x".repeat(MAX_DETAIL_LEN);
    assert_eq!(truncate_detail(&exact), exact);
    // Multi-byte characters straddling the limit at every possible phase.
    for ch in ["é", "证", "𝔽"] {
        for lead in 0..4 {
            let text = "x".repeat(lead) + &ch.repeat(MAX_DETAIL_LEN);
            let cut = truncate_detail(&text);
            assert!(text.starts_with(cut));
            assert!(cut.len() <= MAX_DETAIL_LEN && cut.len() > MAX_DETAIL_LEN - ch.len());
        }
    }
}

#[test]
fn detail_masks_whole_and_cut_tokens() {
    assert_eq!(sanitize_detail("  \n "), None);
    assert_eq!(
        sanitize_detail(" a pmt_Abc-1_2, pmt_ b ").as_deref(),
        Some("a pmt_[REDACTED], pmt_[REDACTED] b")
    );
    // A token across the limit must not survive in part.
    for lead in MAX_DETAIL_LEN - 24..MAX_DETAIL_LEN + 2 {
        let raw = format!("{} pmt_SECRETSECRETSECRET tail", "x".repeat(lead));
        let clean = sanitize_detail(&raw).unwrap();
        assert!(clean.len() <= MAX_DETAIL_LEN);
        assert!(!clean.contains("SECRET"), "{lead}");
    }
    let many = "pmt_a ".repeat(100_000);
    assert!(sanitize_detail(&many).unwrap().len() <= MAX_DETAIL_LEN);
}

#[test]
fn secrets_must_be_long_printable_and_not_a_pat() {
    assert!(is_valid_secret(&"k".repeat(32)));
    for bad in [
        "k".repeat(31),
        format!("{} ", "k".repeat(32)),
        "密".repeat(20),
        format!("pmt_{}", "k".repeat(40)),
    ] {
        assert!(!is_valid_secret(&bad));
    }
}

#[test]
fn internal_states_map_to_the_four_public_ones() {
    use InternalJobState as I;
    for (internal, public) in [
        (I::Queued, "queued"),
        (I::Leased, "leased"),
        (I::VerifyingCentral, "leased"),
        (I::AwaitingQuorum, "leased"),
        (I::Completed, "completed"),
        (I::Exhausted, "exhausted"),
    ] {
        assert_eq!(
            serde_json::to_value(JobState::from(internal)).unwrap(),
            public
        );
    }
}

#[test]
fn enqueue_ack_shape() {
    let ack = |status, enqueue_seq| {
        serde_json::to_value(EnqueueAck {
            status,
            request_id: "r".into(),
            enqueue_seq,
        })
        .unwrap()
    };
    assert_eq!(
        ack(EnqueueStatus::Enqueued, Some(7)),
        json!({"status": "enqueued", "request_id": "r", "enqueue_seq": 7})
    );
    assert_eq!(
        ack(EnqueueStatus::Replayed, None),
        json!({"status": "replayed", "request_id": "r"})
    );
}

#[test]
fn status_view_rejects_impossible_answers() {
    let request = payload().request;
    let draft_request = Request {
        capability: DRAFT_CAPABILITY.into(),
        ..request.clone()
    };
    let result = DraftResult {
        outcome: Outcome::Passed,
        failure_class: None,
        detail: None,
        worker_id: "draft-a1b2c3d4e5f6".into(),
    };
    let signed = SignedReceipt {
        payload: "{}".into(),
        mac: "0".repeat(64),
        kid: None,
    };
    StatusView::draft(draft_request.clone(), 1, result.clone())
        .validate()
        .unwrap();
    for view in [
        StatusView::draft(request.clone(), 1, result.clone()),
        StatusView::signed(draft_request.clone(), 1, signed.clone()),
        StatusView::signed(request.clone(), 1, signed.clone()),
        StatusView::unsettled(request.clone(), JobState::Completed, 1),
        StatusView {
            signed: Some(signed),
            ..StatusView::unsettled(request.clone(), JobState::Exhausted, 3)
        },
        StatusView {
            draft_result: Some(result.clone()),
            ..StatusView::unsettled(draft_request.clone(), JobState::Leased, 1)
        },
    ] {
        assert!(view.encode().is_err(), "{view:?}");
    }
    for bad in [
        DraftResult {
            outcome: Outcome::NotRun,
            ..result.clone()
        },
        DraftResult {
            outcome: Outcome::Failed,
            ..result.clone()
        },
        DraftResult {
            failure_class: Some(FailureClass::Timeout),
            ..result.clone()
        },
        DraftResult {
            detail: Some("x".repeat(MAX_DETAIL_LEN + 1)),
            ..result.clone()
        },
        DraftResult {
            worker_id: "..".into(),
            ..result.clone()
        },
    ] {
        assert!(StatusView::draft(draft_request.clone(), 1, bad)
            .validate()
            .is_err());
    }
}

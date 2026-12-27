//! Two formal jobs on one real worker with the real server, Lean and official replay.
//! Only host identity and a private path-style S3 bucket are loopback fixtures.
//! Build pmev-worker alongside the server (or set PMEV_TEST_WORKER), then run
//! cargo test -p pmev-server --test r2_worker_chain -- --ignored --nocapture
//! as a non-root Linux user with delegated cgroups. Set PMEV_TEST_LEAN to the
//! Lean 4.36.0 root and PMEV_KPROOF_EXPORT / PMEV_REPLAY to the paired binaries.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

#[allow(dead_code)]
mod central_files;
mod common;
#[allow(dead_code)]
#[path = "../../../tests/pm_host_judge.rs"]
mod pm_host_judge;

// Same shims as full_chain for the unchanged Host judge.
mod pm_domain {
    #[derive(Debug, PartialEq)]
    pub enum DomainError {
        Internal(String),
    }
}

fn is_lean_l1_capability(capability: &str) -> bool {
    matches!(capability, "lean4:l1" | "lean4:l1-glue")
}

#[path = "common/r2_origin.rs"]
mod r2_origin;

use central_files::{install_official_only, setting, sha256};
use common::{edge_vars, identity_host, payload_for, Host, ADMIN, RECEIPT, SUBMIT};
use ed25519_dalek::SigningKey;
use pm_host_judge::{verify_signed_status, TrustedJobStatus, VerifierRequestEnvelope};
use pmev_cas::packfile::{
    build_pack, sign_manifest, FileInput, FileKind, ModuleInput, ModuleLayout, PackSpec,
    BASE_WINDOW,
};
use pmev_cas::relocator::relocate_group;
use r2_origin::{check_redacted, Origin};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";

fn dependency() -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("Chain/Base.lean");
    fs::create_dir(source.parent().unwrap()).unwrap();
    // Force at least two Bao blocks, so the outboard is needed for verification.
    let mut padding = vec![0; 32_768];
    blake3::Hasher::new().finalize_xof().fill(&mut padding);
    fs::write(
        &source,
        format!(
            "def Chain.two : Nat := 2\ndef Chain.padding : String := \"{}\"\n",
            hex::encode(padding)
        ),
    )
    .unwrap();
    let output = dir.path().join("out.olean");
    let status = Command::new(setting("PMEV_TEST_LEAN").join("bin/lean"))
        .current_dir(dir.path())
        .arg("-R")
        .arg(dir.path())
        .arg("-o")
        .arg(&output)
        .arg(source)
        .status()
        .unwrap();
    assert!(status.success());
    let (mut moved, _) = relocate_group(&[&fs::read(output).unwrap()], BASE_WINDOW.start).unwrap();
    moved.pop().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Lean 4.36, paired exporter/replay, pmev-worker, Linux sandbox and user scopes"]
async fn private_pack_to_signed_certificate_to_host_receipt() {
    let object = dependency();
    let key = SigningKey::from_bytes(&[1; 32]);
    let spec = PackSpec {
        pack_id: "chain-base",
        toolchain: TOOLCHAIN,
        epoch: 1,
        zstd_level: 3,
    };
    let module = ModuleInput {
        name: "Chain.Base",
        layout: ModuleLayout::Plain,
        files: vec![FileInput {
            kind: FileKind::Olean,
            data: &object,
        }],
    };
    let built = build_pack(&spec, &[module], None).unwrap();
    let manifest = sign_manifest(&built.manifest, std::slice::from_ref(&key)).unwrap();
    let root = json!({
        "version": 1,
        "base_keys": [hex::encode(key.verifying_key().to_bytes())], "base_threshold": 1,
        "extension_keys": [hex::encode(SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes())],
        "extension_threshold": 1,
    });
    let size = built.lcas.len();
    let manifest_size = manifest.len();
    assert!(size > 16_384);
    let packs = tempfile::tempdir().unwrap();
    fs::write(packs.path().join("base.lcas"), built.lcas).unwrap();
    fs::write(packs.path().join("base.ltoc"), manifest).unwrap();
    fs::write(packs.path().join("base.obao"), built.outboard.encode()).unwrap();
    let origin = Origin::serve(packs.path()).await;
    let base = origin.packs_url();
    let pack = json!({
        "pack_id": spec.pack_id, "bao_root": built.outboard.root().to_hex().to_string(),
        "size": size, "manifest_size": manifest_size, "p2p_peers": [],
        "r2_url": format!("{base}/base.lcas"),
        "manifest_url": format!("{base}/base.ltoc"),
        "outboard_url": format!("{base}/base.obao"),
    });

    let state = tempfile::tempdir().unwrap();
    let central = tempfile::tempdir().unwrap();
    let review = install_official_only(
        central.path(),
        "env-v1",
        TOOLCHAIN,
        &[("Chain.Base", &object)],
        &key,
    );
    let trust = state.path().join("trust.json");
    fs::write(&trust, root.to_string()).unwrap();
    let mut vars = edge_vars(state.path(), &identity_host().await, &pack);
    vars.insert(
        "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
        trust.to_str().unwrap().into(),
    );
    vars.insert(
        "PM_VERIFY_CENTRAL_REVIEW".into(),
        review.to_str().unwrap().into(),
    );
    let mut server = origin.start_server(state.path(), vars, &[spec.pack_id]);
    let host = Host::new(server.address("L1"), SUBMIT);
    let admin = Host::new(server.address("admin"), ADMIN);

    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("worker.json");
    let exporter = setting("PMEV_KPROOF_EXPORT");
    let text = json!({
        "server_url": format!("http://{}", server.address("edge")),
        "toolchains": { TOOLCHAIN: setting("PMEV_TEST_LEAN") },
        "pack_trust_root": root,
        "disk_reserve_gb": 1, "lean_threads": 2,
        "yield": { "when_active": false, "pause_on_battery": false, "min_battery_percent": 0 },
        "kproof_export": {
            "program": exporter, "sha256": sha256(&exporter), "lean_version": "4.36.0",
        },
    });
    fs::write(&config, text.to_string()).unwrap();
    let program = Path::new(env!("CARGO_BIN_EXE_pmev-server"));
    let worker_binary = std::env::var_os("PMEV_TEST_WORKER")
        .map_or_else(|| program.with_file_name("pmev-worker"), PathBuf::from);
    let mut worker = origin.start_worker(
        &worker_binary,
        home.path(),
        &config,
        "pmt_r2loopback0123456789abcdef",
    );

    let mut first = None;
    for (index, (id, statement)) in [
        ("r2-cold", "theorem Demo.ok : Chain.two + Chain.two = 4"),
        ("r2-warm", "theorem Demo.next : Chain.two + 3 = 5"),
    ]
    .into_iter()
    .enumerate()
    {
        let source = format!("import Chain.Base\n{statement} := rfl\n");
        let mut job = payload_for(id, "lean4:l1", "env-v1", &source);
        job["signatures"] = json!([statement]);
        job["allowed_imports"] = json!(["Chain.Base"]);
        let request: VerifierRequestEnvelope =
            serde_json::from_value(job["request"].clone()).unwrap();
        assert_eq!(host.enqueue(&job).await.0, 200);

        let deadline = Instant::now() + Duration::from_secs(240);
        let receipt = loop {
            let (code, view) = host.status(id).await;
            assert_eq!(code, 200);
            check_redacted(&view.to_string());
            match verify_signed_status(&view, &request, &[RECEIPT], "*").unwrap() {
                TrustedJobStatus::Pending { .. } => {}
                TrustedJobStatus::Completed {
                    verified: true,
                    outcome,
                    receipt_json,
                    ..
                } if outcome == "passed" => break receipt_json,
                _ => panic!(
                    "{id} expected a verified formal pass, {:?}",
                    origin.counts()
                ),
            }
            for process in [&mut worker, &mut server] {
                check_redacted(&process.log());
                assert!(
                    process.child.try_wait().unwrap().is_none(),
                    "process exited before formal verdict"
                );
            }
            assert!(
                Instant::now() < deadline,
                "{id} formal review timed out, {:?}",
                origin.counts()
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        check_redacted(&worker.log());
        check_redacted(&server.log());
        let jobs = index + 1;
        let counts = origin.expect_transfers(&admin, jobs, 1).await;
        if let Some((worker_id, lease_id, ranges)) = first.take() {
            assert!(receipt["worker_id"] == worker_id);
            assert!(receipt["lease_id"] != lease_id);
            assert_eq!(
                counts.ranges, ranges,
                "warm worker downloaded the pack again"
            );
        } else {
            first = Some((
                receipt["worker_id"].clone(),
                receipt["lease_id"].clone(),
                counts.ranges,
            ));
        }
        eprintln!("{id} host verified official central pass, private pack {size} bytes, cumulative {counts:?}");
    }
}

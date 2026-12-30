// @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
//! End-to-end registration at the HTTP claim boundary with two concurrent leases.
use super::*;
use ed25519_dalek::SigningKey;
use pmev_cas::packfile::{
    build_pack, sign_manifest, FileInput, FileKind, ModuleInput, ModuleLayout, PackSpec, TrustRoot,
    TrustRootSpec, TrustStore, BASE_NAMESPACES, BASE_WINDOW,
};

fn release(epoch: u64, key: &SigningKey) -> Value {
    let mut data = b"olean\x02\x01".to_vec();
    data.resize(80, 0);
    data.extend_from_slice(&BASE_WINDOW.start.to_le_bytes());
    data.resize(2048, epoch as u8);
    let module = ModuleInput {
        name: "Project.Base",
        layout: ModuleLayout::Plain,
        files: vec![FileInput {
            kind: FileKind::Olean,
            data: &data,
        }],
    };
    let spec = PackSpec {
        pack_id: "extra",
        toolchain: TOOLCHAIN,
        epoch,
        zstd_level: 3,
    };
    let pack = build_pack(&spec, &[module], None).unwrap();
    let signed = sign_manifest(&pack.manifest, std::slice::from_ref(key)).unwrap();
    json!({
        "environment": ENVIRONMENT, "signed_ltoc_b64":STANDARD.encode(&signed),
        "pack":{
            "pack_id":"extra","bao_root":pack.manifest.lcas_root.to_hex().to_string(),
            "size":pack.manifest.lcas_len,"manifest_size":signed.len(),
            "manifest_url":format!("https://packs.example.org/{epoch}.ltoc"),
            "r2_url":format!("https://packs.example.org/{epoch}.lcas"),
            "outboard_url":format!("https://packs.example.org/{epoch}.obao")
        }
    })
}

#[tokio::test]
async fn hot_registration_between_claims_preserves_first_lease() {
    let key = SigningKey::from_bytes(&[61; 32]);
    let trust = TrustStore::new(
        TrustRoot::new(TrustRootSpec {
            version: 1,
            base_keys: vec![SigningKey::from_bytes(&[62; 32]).verifying_key().to_bytes()],
            extension_keys: vec![key.verifying_key().to_bytes()],
            base_threshold: 1,
            extension_threshold: 1,
            reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
        })
        .unwrap(),
    );
    let rig = rig_with(EdgeHooks::default(), |config| {
        config.pack_trust = Some(trust);
        // Init is native to this test toolchain. No network fetches.
        config
            .environments
            .get_mut(ENVIRONMENT)
            .unwrap()
            .base_packs
            .clear();
    })
    .await;
    let folder = rig
        .dir
        .path()
        .join("edge/extensions")
        .join(hex::encode(ENVIRONMENT));
    std::fs::create_dir_all(&folder).unwrap();
    let publish = |id: &str, release: &Value| {
        std::fs::write(
            folder.join("next.json"),
            serde_json::to_vec(release).unwrap(),
        )
        .unwrap();
        let mut payload = lean_payload(id, "lean4:l1", GOOD);
        payload.required_modules = ["Project.Base".to_owned()].into();
        payload.allowed_imports = Some(payload.required_modules.clone());
        rig.enqueue_as(payload, JobSchedule::default());
    };
    let one = rig.node(1).await;
    let two = rig.node(2).await;
    let first = release(1, &key);
    let second = release(2, &key);
    publish("first", &first);
    let a = one.claim().await;
    let lease = lease_of(&a);
    assert_eq!(one.start(&lease).await.0, 200);
    publish("second", &second);
    let b = two.claim().await;
    let lease_b = lease_of(&b);
    assert_eq!(two.start(&lease_b).await.0, 200);
    let active = folder.join("active.json");
    let committed = std::fs::read(&active).unwrap();

    // A complete but untrusted candidate must not replace the active release.
    let three = rig.node(3).await;
    publish(
        "bad-signature",
        &release(3, &SigningKey::from_bytes(&[63; 32])),
    );
    let c = three.claim().await;
    assert_eq!(std::fs::read(&active).unwrap(), committed);
    assert_eq!(one.renew(&lease).await.0, 200);

    let four = rig.node(4).await;
    publish(
        "rollback",
        &json!({
            "rollback_from": second["pack"]["bao_root"],
            "rollback_to": first["pack"]["bao_root"]
        }),
    );
    let d = four.claim().await;
    assert_eq!(two.renew(&lease_b).await.0, 200);
    assert_eq!(one.renew(&lease).await.0, 200);
    let rolled: Value = serde_json::from_slice(&std::fs::read(&active).unwrap()).unwrap();
    assert_eq!(rolled["highest"], 2);
    assert_eq!(
        rolled["current"]["pack"]["bao_root"],
        first["pack"]["bao_root"]
    );
    for (assignment, expected) in [(a, &first), (b, &second), (c, &second), (d, &first)] {
        assert!(assignment.dependency_plan.base_packs.is_empty());
        let modules = assignment.dependency_plan.precompiled_modules;
        assert_eq!(modules.len(), 1);
        assert_eq!(modules[0].module, "Project.Base");
        assert_eq!(modules[0].pack.bao_root, expected["pack"]["bao_root"]);
    }
}

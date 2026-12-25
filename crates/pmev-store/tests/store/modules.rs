use crate::common::*;
use pmev_store::*;
use std::collections::BTreeMap;

fn sample_module(env: &str, name: &str, key_seed: &str, url: &str) -> ModuleArtifact {
    ModuleArtifact {
        module_key: sha(key_seed),
        module_name: name.into(),
        environment_id: env.into(),
        source_zst_bytes: 1_200,
        public_olean_bytes: 24_000,
        bao_root_hash: sha(&format!("bao-{env}-{name}")),
        packfile: Some(("base-e1-0000".into(), 4_096)),
        r2_object_url: url.into(),
        median_compile_ms: 850,
        median_peak_rss_mb: 512,
    }
}

fn sidecar_digests(seed: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (".olean".into(), sha(&format!("{seed}-olean"))),
        (".olean.server".into(), sha(&format!("{seed}-server"))),
        (".olean.private".into(), sha(&format!("{seed}-private"))),
        (".ir".into(), sha(&format!("{seed}-ir"))),
        (".ir.sig".into(), sha(&format!("{seed}-irsig"))),
    ])
}

#[test]
fn module_artifact_validation_enforces_url_and_module_name_rules() {
    let f = Fixture::new();

    for good_url in [
        "https://r2.example.org/packs/base-0000.lcas",
        "https://cdn.example.org:8443/packs/a.lcas",
        "http://127.0.0.1/packs/a.lcas",
        "http://127.0.0.1:8080/packs/a.lcas",
        "http://[::1]:9000/packs/a.lcas",
    ] {
        let m = sample_module("lean436", "Mathlib.Algebra.Group", good_url, good_url);
        f.store.put_modules(vec![m]).expect(good_url);
    }

    for bad_url in [
        "",
        "http://r2.example.org/pack.lcas",
        "http://localhost:8080/pack.lcas",
        "https://user:pass@r2.example.org/pack.lcas",
        "https://r2.example.org\\evil/pack.lcas",
        "https://r2.example.org/has space",
        "https://r2.example.org/ctrl\nchar",
        "ftp://r2.example.org/pack.lcas",
        "http://127.0.0.1:notaport/pack.lcas",
        "https://r2.example.org:99999/pack.lcas",
        &format!("https://r2.example.org/{}", "a".repeat(2_048)),
    ] {
        let m = sample_module("lean436", "Mathlib.BadUrl", "k-bad-url", bad_url);
        assert!(
            matches!(f.store.put_modules(vec![m]), Err(StoreError::Invalid(_))),
            "expected rejection for URL: {bad_url}"
        );
    }

    for bad_name in [
        "",
        "../Escape",
        "123.Numeric",
        "Mathlib..DoubleDot",
        "Mathlib.Has Space",
        "Mathlib.Bad-Dash",
        &"A".repeat(257),
    ] {
        let m = sample_module("lean436", bad_name, "k-bad-name", "https://r2.example/p");
        assert!(
            matches!(f.store.put_modules(vec![m]), Err(StoreError::Invalid(_))),
            "expected rejection for module name: {bad_name}"
        );
    }

    let mut bad_pack = sample_module(
        "lean436",
        "Mathlib.Ok",
        "k-bad-pack",
        "https://r2.example/p",
    );
    bad_pack.packfile = Some(("../bad-pack".into(), 0));
    assert!(matches!(
        f.store.put_modules(vec![bad_pack]),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn batch_lookup_list_and_delete_are_deterministic_and_environment_scoped() {
    let f = Fixture::new();

    // Insert two keys for the same module name in env1; lowest module_key must win.
    let mut low = sample_module("env1", "Mathlib.Order.Basic", "low", "https://r2.example/p");
    low.module_key = "0".repeat(64);
    low.median_compile_ms = 100;
    let mut high = sample_module(
        "env1",
        "Mathlib.Order.Basic",
        "high",
        "https://r2.example/p",
    );
    high.module_key = "f".repeat(64);
    high.median_compile_ms = 999;

    let other_mod = sample_module("env1", "Mathlib.Data.Nat", "nat", "https://r2.example/p");
    let other_env = sample_module(
        "env2",
        "Mathlib.Order.Basic",
        "env2-ord",
        "https://r2.example/p",
    );

    f.store
        .put_modules(vec![
            high.clone(),
            low.clone(),
            other_mod.clone(),
            other_env.clone(),
        ])
        .unwrap();

    // Empty lookup returns empty map.
    assert!(f.store.modules_for_names("env1", &[]).unwrap().is_empty());

    // Batch lookup deduplicates names, ignores missing ones, and picks deterministic lowest key.
    let found = f
        .store
        .modules_for_names(
            "env1",
            &[
                "Mathlib.Order.Basic".into(),
                "Mathlib.Data.Nat".into(),
                "Mathlib.Order.Basic".into(),
                "Mathlib.NotIndexed".into(),
            ],
        )
        .unwrap();
    assert_eq!(found.len(), 2);
    assert_eq!(found["Mathlib.Order.Basic"], low);
    assert_eq!(found["Mathlib.Data.Nat"], other_mod);

    // Invalid name or environment_id in batch lookup is rejected.
    assert!(matches!(
        f.store.modules_for_names("env1", &["../Bad".into()]),
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        f.store.modules_for_names("../env", &["Init".into()]),
        Err(StoreError::Invalid(_))
    ));

    // Listing is ordered by (module_name, module_key) and respects limit.
    let listed = f.store.list_environment_modules("env1", 10).unwrap();
    assert_eq!(listed, vec![other_mod.clone(), low.clone(), high.clone()]);
    assert_eq!(
        f.store.list_environment_modules("env1", 2).unwrap(),
        vec![other_mod, low]
    );
    assert!(f
        .store
        .list_environment_modules("env1", 0)
        .unwrap()
        .is_empty());

    // Deleting env1 removes only env1 rows and leaves env2 intact.
    assert_eq!(f.store.delete_environment_modules("env1").unwrap(), 3);
    assert_eq!(f.store.delete_environment_modules("env1").unwrap(), 0);
    assert!(f
        .store
        .list_environment_modules("env1", 10)
        .unwrap()
        .is_empty());
    assert_eq!(
        f.store.list_environment_modules("env2", 10).unwrap(),
        vec![other_env]
    );
}

#[test]
fn d38_manifest_verification_rejects_mismatches_and_supports_atomic_reimport() {
    let f = Fixture::new();

    let m1 = sample_module("env1", "Mathlib.A", "m1", "https://r2.example/p0.lcas");
    let m2 = sample_module("env1", "Mathlib.B", "m2", "https://r2.example/p0.lcas");
    let e1 = ModuleIndexEntry {
        artifact: m1.clone(),
        expected_file_digests: sidecar_digests("m1"),
    };
    let e2 = ModuleIndexEntry {
        artifact: m2.clone(),
        expected_file_digests: BTreeMap::from([(".olean".into(), sha("m2-olean"))]),
    };

    let manifests = BTreeMap::from([
        (
            "Mathlib.A".into(),
            ManifestModuleDigests {
                bao_root_hash: m1.bao_root_hash.clone(),
                file_digests: sidecar_digests("m1"),
            },
        ),
        (
            "Mathlib.B".into(),
            ManifestModuleDigests {
                bao_root_hash: m2.bao_root_hash.clone(),
                file_digests: BTreeMap::from([(".olean".into(), sha("m2-olean"))]),
            },
        ),
    ]);

    // Clean verification and import succeed.
    let verified = verify_against_manifest_hashes(&[e1.clone(), e2.clone()], &manifests).unwrap();
    assert_eq!(verified, vec![m1.clone(), m2.clone()]);
    assert_eq!(
        f.store
            .import_verified_modules("env1", &[e1.clone(), e2.clone()], &manifests, true)
            .unwrap(),
        2
    );

    // Seed another environment to verify re-import isolation.
    let other_env = sample_module("env2", "Mathlib.A", "env2-m1", "https://r2.example/p1.lcas");
    f.store.put_modules(vec![other_env.clone()]).unwrap();

    // 1. D7/D38: omitting `.olean.private` sidecar fails even when `.olean` matches.
    let mut missing_private = e1.clone();
    missing_private
        .expected_file_digests
        .remove(".olean.private");
    assert!(matches!(
        verify_against_manifest_hashes(&[missing_private], &manifests),
        Err(StoreError::Invalid(_))
    ));

    // 2. Tampered `.olean.private` digest fails.
    let mut bad_private = e1.clone();
    bad_private
        .expected_file_digests
        .insert(".olean.private".into(), sha("forged"));
    assert!(matches!(
        verify_against_manifest_hashes(&[bad_private], &manifests),
        Err(StoreError::Invalid(_))
    ));

    // 3. Mismatched `bao_root_hash` fails.
    let mut bad_bao = e1.clone();
    bad_bao.artifact.bao_root_hash = sha("wrong-bao");
    assert!(matches!(
        verify_against_manifest_hashes(&[bad_bao], &manifests),
        Err(StoreError::Invalid(_))
    ));

    // 4. Module absent from signed manifest fails.
    let unknown = ModuleIndexEntry {
        artifact: sample_module("env1", "Mathlib.Unknown", "unk", "https://r2.example/p0"),
        expected_file_digests: BTreeMap::from([(".olean".into(), sha("u"))]),
    };
    assert!(matches!(
        verify_against_manifest_hashes(&[unknown], &manifests),
        Err(StoreError::Invalid(_))
    ));

    // 5. Duplicate module name in batch fails.
    let mut dup_name = e1.clone();
    dup_name.artifact.module_key = sha("m1-second-key");
    assert!(matches!(
        verify_against_manifest_hashes(&[e1.clone(), dup_name], &manifests),
        Err(StoreError::Invalid(_))
    ));

    // 6. Failed re-import with `replace_environment = true` leaves previous index intact.
    let mut bad_reimport = e1.clone();
    bad_reimport
        .expected_file_digests
        .insert(".olean".into(), sha("corrupt"));
    assert!(f
        .store
        .import_verified_modules("env1", &[bad_reimport], &manifests, true)
        .is_err());
    assert_eq!(
        f.store.list_environment_modules("env1", 10).unwrap(),
        vec![m1, m2]
    );

    // 7. Valid re-import atomically replaces env1 while keeping env2 untouched.
    let m3 = sample_module("env1", "Mathlib.C", "m3", "https://r2.example/p2.lcas");
    let e3 = ModuleIndexEntry {
        artifact: m3.clone(),
        expected_file_digests: sidecar_digests("m3"),
    };
    let manifests_v2 = BTreeMap::from([(
        "Mathlib.C".into(),
        ManifestModuleDigests {
            bao_root_hash: m3.bao_root_hash.clone(),
            file_digests: sidecar_digests("m3"),
        },
    )]);
    assert_eq!(
        f.store
            .import_verified_modules("env1", &[e3], &manifests_v2, true)
            .unwrap(),
        1
    );
    assert_eq!(
        f.store.list_environment_modules("env1", 10).unwrap(),
        vec![m3]
    );
    assert_eq!(
        f.store.list_environment_modules("env2", 10).unwrap(),
        vec![other_env]
    );
}

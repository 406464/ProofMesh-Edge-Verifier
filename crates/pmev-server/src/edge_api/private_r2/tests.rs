use super::*;
use pmev_contract::edge_v2::{P2pPeer, PrecompiledModule};

const ENDPOINT: &str = "http://127.0.0.1:12345";
const PREFIX: &str = "http://127.0.0.1:12345/pilot/packs";

fn pack() -> PackRef {
    PackRef {
        pack_id: "base-v1".into(),
        bao_root: "1".repeat(64),
        size: 256,
        manifest_size: 48,
        manifest_url: format!("{PREFIX}/epoch/base.ltoc"),
        outboard_url: format!("{PREFIX}/epoch/base.obao"),
        r2_url: format!("{PREFIX}/epoch/base.lcas"),
        dictionary_url: Some(format!("{PREFIX}/epoch/dict")),
        p2p_peers: vec![],
    }
}

fn environment(base: PackRef) -> EdgeEnvironment {
    EdgeEnvironment {
        toolchain: "leanprover/lean4:v4.36.0".into(),
        base_packs: vec![base],
        extension_packs: vec![],
    }
}

fn load(
    data: &[EdgeEnvironment],
    ids: &str,
    uploads: bool,
    trust: bool,
    ttl: u64,
) -> Result<PrivateR2, ConfigError> {
    let env = Env {
        lookup: &|key| {
            Ok(Some(match key {
                "PM_VERIFY_R2_ENDPOINT" => ENDPOINT.into(),
                "PM_VERIFY_R2_BUCKET" => "pilot".into(),
                "PM_VERIFY_R2_ACCESS_KEY_ID" => "A".repeat(32),
                "PM_VERIFY_R2_SECRET_ACCESS_KEY" => "s".repeat(64),
                "PM_VERIFY_R2_PACK_IDS" => ids.into(),
                "PM_VERIFY_R2_UPLOADS_ENABLED" => u8::from(uploads).to_string(),
                "PM_VERIFY_R2_TTL_SECS" => ttl.to_string(),
                _ => return Ok(None),
            }))
        },
    };
    let environments = data
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, e)| (i.to_string(), e))
        .collect();
    PrivateR2::load(&env, &environments, trust, Duration::from_secs(600)).map(Option::unwrap)
}

#[test]
fn no_enabled_transport_without_credentials_or_explicit_purpose() {
    let empty = BTreeMap::new();
    for key in [
        None,
        Some("PM_VERIFY_R2_PACK_IDS"),
        Some("PM_VERIFY_R2_UPLOADS_ENABLED"),
    ] {
        let env = Env {
            lookup: &|name| Ok((key == Some(name)).then(|| "1".to_owned())),
        };
        let result = PrivateR2::load(&env, &empty, false, Duration::from_secs(60));
        if key.is_some() {
            assert!(result.is_err());
        } else {
            assert!(result.unwrap().is_none());
        }
    }
    assert!(load(&[], "", false, false, 900).is_err());
    assert!(load(&[], "", true, false, 3).is_err());
    let put = load(&[], "", true, false, 4).unwrap();
    assert!(put.uploads && !put.serves_packs());
}

#[test]
fn private_packs_need_exact_ids_a_trust_root_and_sufficient_lifetime() {
    let data = [environment(pack())];
    for ids in [
        "missing",
        "base-v1,missing",
        "base-v1,base-v1",
        "base-v1,",
        "",
    ] {
        assert!(load(&data, ids, true, true, 900).is_err());
    }
    assert!(load(&data, "base-v1", false, false, 900).is_err());
    assert!(load(&data, "base-v1", false, true, 629).is_err());
    let get = load(&data, "base-v1", false, true, 630).unwrap();
    assert!(!get.uploads && get.serves_packs());
    let private = format!("{get:?}");
    assert!(!private.contains(&"A".repeat(32)) && !private.contains(&"s".repeat(64)));
}

#[test]
fn every_artifact_including_dictionary_belongs_to_the_same_private_namespace() {
    for invalid in [
        format!("{PREFIX}-old/epoch/dict"),
        format!("{PREFIX}/epoch/dict?temporary"),
        format!("{ENDPOINT}/pilot/certificates/staging/file"),
        format!("{PREFIX}/../epoch/alias"),
        "https://cdn.example.org/epoch/dict".into(),
    ] {
        let mut changed = pack();
        changed.dictionary_url = Some(invalid);
        assert!(load(&[environment(changed)], "base-v1", true, true, 900).is_err());
    }
    let mut changed = pack();
    changed.outboard_url.push_str("#shadow");
    assert!(load(&[environment(changed)], "base-v1", true, true, 900).is_err());
}

#[test]
fn a_private_root_cannot_gain_public_aliases_or_different_metadata() {
    let fixture = environment(pack());
    assert!(load(
        &[fixture.clone(), fixture.clone()],
        "base-v1",
        true,
        true,
        900
    )
    .is_ok());
    let mut changed = fixture.clone();
    changed.base_packs[0].bao_root = "3".repeat(64);
    assert!(load(&[fixture.clone(), changed], "base-v1", true, true, 900).is_err());
    let mut changed = fixture.clone();
    changed.toolchain.push_str("-mismatch");
    assert!(load(&[fixture.clone(), changed], "base-v1", true, true, 900).is_err());
    let mut alias = pack();
    alias.pack_id = "public".into();
    alias.manifest_url = "https://cdn.example.org/public.ltoc".into();
    alias.outboard_url = "https://cdn.example.org/public.obao".into();
    alias.r2_url = "https://cdn.example.org/public.lcas".into();
    alias.dictionary_url = None;
    let mut mixed = fixture;
    mixed.extension_packs.push(alias);
    assert!(load(&[mixed], "base-v1", true, true, 900).is_err());
}

#[test]
fn grant_deduplicates_shared_packs_and_never_changes_the_environment_or_public_refs() {
    let original = pack();
    let data = [environment(original.clone())];
    let private = load(&data, "base-v1", true, true, 900).unwrap();
    let mut public = original.clone();
    public.pack_id = "public".into();
    public.bao_root = "2".repeat(64);
    public.manifest_url = "https://cdn.example.org/public.ltoc".into();
    public.outboard_url = "https://cdn.example.org/public.obao".into();
    public.r2_url = "https://cdn.example.org/public.lcas".into();
    public.dictionary_url = None;
    let mut copy = original.clone();
    copy.p2p_peers.push(P2pPeer {
        node_id: "a".repeat(64),
        addrs: vec!["192.0.2.1:80".into()],
    });
    let mut plan = DependencyPlan {
        base_packs: vec![copy, public.clone()],
        precompiled_modules: vec![PrecompiledModule {
            module: "Demo".into(),
            pack: original.clone(),
        }],
        ..Default::default()
    };
    assert_eq!(private.grant(&mut plan).unwrap(), 1);
    let granted = &plan.base_packs[0];
    assert_eq!(granted, &plan.precompiled_modules[0].pack);
    assert!(granted.p2p_peers.is_empty());
    for url in [
        &granted.manifest_url,
        &granted.r2_url,
        &granted.outboard_url,
        granted.dictionary_url.as_ref().unwrap(),
    ] {
        assert!(url.starts_with(PREFIX) && url.contains("X-Amz-Signature="));
    }
    assert!(!format!("{plan:?}").contains("X-Amz"));
    assert_eq!(plan.base_packs[1], public);
    assert_eq!(data[0].base_packs[0], original);
}

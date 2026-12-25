//! 密钥都在测试里临时生成。

use super::*;
use tempfile::TempDir;

const NOW: u64 = 1_800_000_000_000;
const URL: &str = "https://example.org/pmev-worker";
const LINUX: &str = "x86_64-unknown-linux-musl";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn public(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

fn root_doc(version: u64, root: &[u8], release: &[u8]) -> RootDoc {
    let keys = |seeds: &[u8]| seeds.iter().map(|s| public(&key(*s))).collect();
    RootDoc {
        schema: ROOT_SCHEMA.into(),
        version,
        expires_at_ms: NOW + 365 * DAY_MS,
        root_keys: keys(root),
        root_threshold: 2,
        release_keys: keys(release),
        release_threshold: 1,
    }
}

fn signed(envelope: Envelope, seeds: &[u8]) -> Envelope {
    seeds
        .iter()
        .fold(envelope, |doc, seed| sign(doc, &key(*seed)).unwrap())
}

/// 根密钥 1、2、3 门限 2；发布密钥 10。
fn embedded() -> Embedded {
    let envelope = signed(
        draft_root(&root_doc(1, &[1, 2, 3], &[10])).unwrap(),
        &[1, 3],
    );
    Embedded {
        root: self_signed(&envelope).unwrap(),
        payload: envelope.payload,
    }
}

/// 根 v2：发布密钥换成 11，根密钥 3 换成 4。
fn second_root(signers: &[u8]) -> Envelope {
    signed(
        draft_root(&root_doc(2, &[1, 2, 4], &[11])).unwrap(),
        signers,
    )
}

fn artifact(target: &str, extra: &str) -> ArtifactDoc {
    let root = embedded().payload;
    let bytes = [ELF, root.as_bytes(), extra.as_bytes()].concat();
    describe(target, &bytes, URL, &[root]).unwrap()
}

const ELF: &[u8] = b"\x7fELF";

fn with_export(mut artifact: ArtifactDoc, extra: &str) -> Vec<ArtifactDoc> {
    let target = artifact.target.clone();
    let bytes = [ELF, extra.as_bytes()].concat();
    let artifacts = std::slice::from_mut(&mut artifact);
    let url = "https://example.org/export";
    add_component(artifacts, &target, "kproof-export", "4.36.0", &bytes, url).unwrap();
    vec![artifact]
}

fn first_feed() -> Feed {
    let history = extend(embedded(), None, vec![]).unwrap();
    let draft = draft_manifest(&history, "0.2.0", vec![artifact(LINUX, "a")], NOW, 30).unwrap();
    assemble(history, signed(draft, &[10]), NOW).unwrap()
}

#[track_caller]
fn refused<T>(result: Result<T>, why: &str) {
    match result {
        Ok(_) => panic!("应当拒绝：{why}"),
        Err(message) => assert!(message.contains(why), "{message}"),
    }
}

#[test]
fn a_release_is_published_and_renewed() {
    let feed = first_feed();
    let checked = check(&embedded(), &feed, NOW).unwrap();
    assert_eq!(checked.manifest.sequence, 1);

    // 旧清单已过期也能续期，序号加一，制品不变。
    let later = NOW + 40 * DAY_MS;
    refused(check(&embedded(), &feed, later), "expired");
    let history = extend(embedded(), Some(feed), vec![]).unwrap();
    let last = history.manifest.clone().unwrap();
    let draft = draft_manifest(&history, &last.version, last.artifacts, later, 30).unwrap();
    let feed = assemble(history, signed(draft, &[10]), later).unwrap();
    let checked = check(&embedded(), &feed, later).unwrap();
    assert_eq!(checked.manifest.sequence, 2);
    assert_eq!(checked.manifest.expires_at_ms, later + 30 * DAY_MS);
}

#[test]
fn signatures_must_reach_the_threshold_with_the_right_keys() {
    let draft = || draft_root(&root_doc(1, &[1, 2, 3], &[10])).unwrap();
    refused(self_signed(&signed(draft(), &[1])), "signatures");
    refused(self_signed(&signed(draft(), &[1, 9])), "signatures");
    // 同一把密钥签两次只保留一份。
    let twice = signed(draft(), &[1, 1]);
    assert_eq!(twice.signatures.len(), 1);
    refused(sign(draft(), &key(10)), "发布密钥");

    let history = extend(embedded(), None, vec![]).unwrap();
    let manifest = draft_manifest(&history, "0.2.0", vec![artifact(LINUX, "a")], NOW, 30).unwrap();
    refused(
        assemble(history, signed(manifest, &[1, 2]), NOW),
        "signatures",
    );
}

#[test]
fn separate_signatures_merge_only_over_the_same_content() {
    let draft = draft_root(&root_doc(1, &[1, 2, 3], &[10])).unwrap();
    let one = signed(draft.clone(), &[1]);
    let two = signed(draft, &[2]);
    let merged = merge(vec![one.clone(), two.clone(), two]).unwrap();
    assert_eq!(merged.signatures.len(), 2);
    self_signed(&merged).unwrap();
    refused(merge(vec![one, second_root(&[2])]), "内容不同");
    refused(merge(vec![]), "--in");
}

#[test]
fn weak_roots_are_refused() {
    let mut doc = root_doc(1, &[1, 2, 3], &[10]);
    doc.root_threshold = 1;
    refused(draft_root(&doc), "门限");
    refused(draft_root(&root_doc(1, &[1, 2, 3], &[3])), "分开");
    refused(draft_root(&root_doc(1, &[1, 1], &[10])), "duplicate");
    refused(draft_root(&root_doc(1, &[1], &[10])), "threshold");
}

#[test]
fn root_rotation_needs_old_and_new_keys_and_keeps_the_chain() {
    // 旧根认 1、2、3，新根认 1、2、4。
    for signers in [&[1, 3][..], &[1, 4], &[2]] {
        refused(
            extend(embedded(), None, vec![second_root(signers)]),
            "signatures",
        );
    }
    let history = extend(embedded(), Some(first_feed()), vec![second_root(&[1, 2])]).unwrap();
    let draft = draft_manifest(&history, "0.3.0", vec![artifact(LINUX, "b")], NOW, 30).unwrap();
    let old_key = signed(draft.clone(), &[10]);
    let new_key = signed(draft, &[11]);
    let again = || extend(embedded(), Some(first_feed()), vec![second_root(&[1, 2])]).unwrap();
    refused(assemble(again(), old_key, NOW), "signatures");
    let feed = assemble(again(), new_key, NOW).unwrap();
    assert_eq!(check(&embedded(), &feed, NOW).unwrap().root.version, 2);

    // 之后的发布自动带上旧链；重复给出同一版根会报错。
    let next = extend(embedded(), Some(feed.clone()), vec![]).unwrap();
    assert_eq!((next.roots.len(), next.payloads.len()), (1, 2));
    refused(
        extend(embedded(), Some(feed), vec![second_root(&[1, 2])]),
        "不比现有的新",
    );
}

#[test]
fn a_manifest_that_workers_would_refuse_is_never_drafted() {
    let history = || extend(embedded(), Some(first_feed()), vec![]).unwrap();
    let draft = |version: &str, artifacts, now, days| {
        draft_manifest(&history(), version, artifacts, now, days)
    };
    let good = || vec![artifact(LINUX, "b")];
    draft("0.3.0", good(), NOW, 90).unwrap();
    refused(draft("0.1.9", good(), NOW, 30), "降到");
    refused(draft("0.2.0-rc.1", good(), NOW, 30), "降到");
    refused(draft("0.2.0", good(), NOW, 30), "已发布");
    refused(draft("0.3", good(), NOW, 30), "版本号");
    refused(draft("0.3.0", good(), NOW, 91), "90 天");
    refused(draft("0.3.0", good(), NOW - 1, 30), "时钟");
    refused(draft("0.3.0", vec![], NOW, 30), "制品");
    refused(
        draft("0.3.0", [good(), good()].concat(), NOW, 30),
        "duplicate",
    );
    refused(
        draft("0.3.0", vec![artifact("linux", "b")], NOW, 30),
        "未知目标",
    );
    let mut plain = good();
    plain[0].files[0].url = "http://127.0.0.1/x".into();
    refused(draft("0.3.0", plain, NOW, 30), "HTTPS");
}

#[test]
fn components_are_signed_and_kept_with_their_worker() {
    let history = || extend(embedded(), None, vec![]).unwrap();
    let first = with_export(artifact(LINUX, "a"), "one");
    let draft = draft_manifest(&history(), "0.2.0", first, NOW, 30).unwrap();
    let text = summary(&draft).unwrap();
    assert!(text.contains("kproof-export（Lean 4.36.0）"), "{text}");
    let feed = assemble(history(), signed(draft, &[10]), NOW).unwrap();
    let next = |version: &str, artifacts| {
        let history = extend(embedded(), Some(feed.clone()), vec![]).unwrap();
        draft_manifest(&history, version, artifacts, NOW, 30)
    };
    // 同一版本不能只换附件，后续版本不能丢掉附件。
    let changed = || with_export(artifact(LINUX, "a"), "two");
    refused(next("0.2.0", changed()), "已发布");
    refused(next("0.3.0", vec![artifact(LINUX, "b")]), "缺少");
    next("0.2.0", with_export(artifact(LINUX, "a"), "one")).unwrap();
    next("0.3.0", changed()).unwrap();
}

#[test]
fn unusable_components_are_refused() {
    let add = |target: &str, role: &str, bytes: &[u8]| {
        let mut artifacts = [artifact(LINUX, "a")];
        add_component(&mut artifacts, target, role, "4.36.0", bytes, URL)
    };
    refused(add(LINUX, "kproof-exprot", ELF), "未知附件");
    refused(
        add("x86_64-pc-windows-msvc", "kproof-export", b"MZ"),
        "--artifact",
    );
    refused(add(LINUX, "kproof-export", b"MZ"), "平台");
    let twice = with_export(with_export(artifact(LINUX, "a"), "1").remove(0), "2");
    let history = extend(embedded(), None, vec![]).unwrap();
    refused(
        draft_manifest(&history, "0.2.0", twice, NOW, 30),
        "duplicate",
    );
}

#[test]
fn a_replayed_sequence_is_refused_at_assembly() {
    let stale = first_feed().manifest;
    let history = extend(embedded(), Some(first_feed()), vec![]).unwrap();
    refused(assemble(history, stale, NOW), "递增");
}

#[test]
fn an_altered_feed_is_refused() {
    let mut feed = first_feed();
    feed.manifest.payload = feed.manifest.payload.replace("0.2.0", "0.2.1");
    refused(check(&embedded(), &feed, NOW), "signatures");
    refused(extend(embedded(), Some(feed), vec![]), "signatures");
}

#[test]
fn programs_without_the_trust_root_are_refused() {
    let roots = [embedded().payload];
    refused(
        describe(LINUX, b"\x7fELF no root here", URL, &roots),
        "PMEV_UPDATE_ROOT_JSON",
    );
    refused(describe(LINUX, b"", URL, &roots), "PMEV_UPDATE_ROOT_JSON");
}

#[test]
fn installer_is_filled_from_the_manifest() {
    let template = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../deploy/scripts/install_home_worker.sh"
    ))
    .unwrap()
    .replace('\r', "");
    let mut manifest = check(&embedded(), &first_feed(), NOW).unwrap().manifest;
    let gnu = artifact("x86_64-unknown-linux-gnu", "gnu");
    manifest.artifacts = with_export(manifest.artifacts.remove(0), "export");
    manifest.artifacts.insert(0, gnu);
    let text = installer(&template, &manifest).unwrap();
    let files = &manifest.artifacts[1].files;
    let hash = &files[0].sha256;
    let line = format!(
        "\nRELEASE_COMPONENTS_X86_64=\"kproof-export,4.36.0,{},https://example.org/export\"\n",
        files[1].sha256
    );
    assert!(text.contains(&line), "{text}");
    let bytes = files[0].size + files[1].size;
    assert!(text.contains(&format!("\nRELEASE_BYTES_X86_64=\"{bytes}\"\n")));
    assert!(text.contains("\nRELEASE_COMPONENTS_AARCH64=\"\"\n"));
    assert!(text.contains(&format!("\nRELEASE_SHA256_X86_64=\"{hash}\"\n")));
    assert!(text.contains("\nRELEASE_VERSION=\"0.2.0\"\n"));
    assert!(text.contains(&format!("\nRELEASE_URL_X86_64=\"{URL}\"\n")));
    assert!(text.contains("\nRELEASE_URL_AARCH64=\"\"\n"));
    // 已填过的脚本不能再填。
    refused(installer(&text, &manifest), "RELEASE_VERSION");
    for bad in [
        "https://e.org/$(id)",
        "https://e.org/`id`",
        "https://e.org/\"",
        "https://e.org/\n",
        "https://e.org/a b",
    ] {
        for index in 0..2 {
            let mut manifest = manifest.clone();
            manifest.artifacts[1].files[index].url = bad.into();
            refused(installer(&template, &manifest), "字符");
        }
    }
    manifest.artifacts.clear();
    refused(installer(&template, &manifest), "Linux");
}

#[test]
fn private_keys_stay_out_of_the_repository_and_are_never_overwritten() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("a.key");
    let public_key = keygen(&path).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    let read = read_key(path.to_str().unwrap()).unwrap();
    assert_eq!(public(&read), public_key);
    assert!(!text.contains(&public_key));
    assert!(keygen(&path).is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    std::fs::create_dir_all(dir.path().join("repo/.git")).unwrap();
    std::fs::create_dir_all(dir.path().join("repo/sub")).unwrap();
    let inside = dir.path().join("repo/sub/b.key");
    refused(keygen(&inside), "Git");
    assert!(!inside.exists());

    // 报错不带私钥。
    let broken = dir.path().join("broken.key");
    let seed = text.lines().nth(1).unwrap();
    std::fs::write(&broken, format!("{KEY_HEADER}\n{seed}00\n")).unwrap();
    let message = read_key(broken.to_str().unwrap()).unwrap_err();
    assert!(!message.contains(&seed[..8]));
}

#[test]
fn the_summary_cannot_be_forged_with_control_characters() {
    let mut history = extend(embedded(), None, vec![]).unwrap();
    history.manifest = None;
    let mut draft = draft_manifest(&history, "0.2.0", vec![artifact(LINUX, "a")], NOW, 30).unwrap();
    draft.payload = draft
        .payload
        .replace("pmev-worker\"", "pmev-worker\\u001b[2J\"");
    let text = summary(&draft).unwrap();
    assert!(!text.contains('\u{1b}'));
    assert!(text.contains(&payload_hash(&draft)));
}

#[test]
fn options_reject_typos_and_repeats() {
    let parse = |args: &[&str]| Options::parse(args.iter().map(|a| (*a).to_owned()));
    let mut options = parse(&["--in", "a", "--in", "b", "--yes"]).unwrap();
    assert!(options.flag("yes").unwrap());
    assert_eq!(options.many("in"), ["a", "b"]);
    options.finish().unwrap();
    refused(parse(&["--typo", "1"]).unwrap().finish(), "--typo");
    refused(
        parse(&["--out", "a", "--out", "b"]).unwrap().one("out"),
        "一个值",
    );
    refused(parse(&["--out"]).unwrap().one("out"), "一个值");
    refused(parse(&["stray"]).map(|_| ()), "多余");
    for bad in ["0", "x", "99999999999999999999", "36501"] {
        refused(parse(&["--n", bad]).unwrap().number("n", None), "正整数");
    }
}

#[test]
fn dates_are_readable() {
    assert_eq!(date(0), "1970-01-01");
    assert_eq!(date(951_782_400_000), "2000-02-29");
    assert_eq!(date(NOW), "2027-01-15");
    assert!(!date(u64::MAX).is_empty());
}

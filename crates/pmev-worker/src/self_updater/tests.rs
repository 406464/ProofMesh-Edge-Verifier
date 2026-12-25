use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::net::{TcpListener, TcpStream};
use std::sync::{Mutex, OnceLock};

use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use tempfile::TempDir;

use super::signed::*;
use super::*;

const TARGET: &str = "test-target";
const DAY: u64 = 24 * 60 * 60 * 1000;
const TRAILER: &[u8] = b"\nPMEV-FIXTURE:";

// ---------------------------------------------------------------- 候选程序

/// 候选程序。Linux 的调试版测试程序含调试信息，体积接近制品上限，所以 Unix 上用脚本。
#[cfg(unix)]
fn fixture(version: &str, mode: &str) -> Vec<u8> {
    let line = self_check_line(&Version::parse(version).unwrap());
    let body = match mode {
        "ok" => format!("echo '{line}'"),
        "silent" => String::new(),
        "fail" => format!("echo '{line}'\nexit 3"),
        "hang" => "exec sleep 120".into(),
        other => panic!("unknown fixture mode {other}"),
    };
    format!("#!/bin/sh\n{body}\n").into_bytes()
}

#[cfg(not(unix))]
fn fixture(version: &str, mode: &str) -> Vec<u8> {
    self_copy(version, mode)
}

/// 测试程序自身的副本，尾部附加版本和行为；PE 与 ELF 都忽略尾部数据。
fn self_copy(version: &str, mode: &str) -> Vec<u8> {
    static SELF: OnceLock<Vec<u8>> = OnceLock::new();
    let mut bytes = SELF
        .get_or_init(|| fs::read(std::env::current_exe().unwrap()).unwrap())
        .clone();
    bytes.extend_from_slice(TRAILER);
    bytes.extend_from_slice(format!("{version:>16}:{mode:>8}").as_bytes());
    bytes
}

fn fixture_args() -> Vec<OsString> {
    [
        "--exact",
        "self_updater::tests::fixture_entry",
        "--nocapture",
        "--test-threads=1",
    ]
    .map(OsString::from)
    .to_vec()
}

/// 正常测试时没有尾部标记，直接返回；作为候选程序运行时按标记行事。
#[test]
fn fixture_entry() {
    let bytes = fs::read(std::env::current_exe().unwrap()).unwrap();
    let tail = &bytes[bytes.len() - (TRAILER.len() + 25)..];
    let Some(tag) = tail.strip_prefix(TRAILER) else {
        return;
    };
    let tag = std::str::from_utf8(tag).unwrap();
    let (version, mode) = tag.split_once(':').unwrap();
    let version = Version::parse(version.trim()).unwrap();
    match mode.trim() {
        "ok" => {
            println!("\n{}", self_check_line(&version));
            std::process::exit(0);
        }
        "silent" => std::process::exit(0),
        "fail" => {
            println!("\n{}", self_check_line(&version));
            std::process::exit(3);
        }
        "hang" => {
            println!("\nholding");
            std::thread::sleep(Duration::from_secs(120));
        }
        other => panic!("unknown fixture mode {other}"),
    }
}

// ---------------------------------------------------------------- 回环发布服务器

#[derive(Clone)]
struct Reply {
    status: u16,
    headers: String,
    body: Vec<u8>,
    /// 为真时不发 Content-Length，只靠断开连接结束。
    unsized_body: bool,
}

#[derive(Clone)]
struct Server {
    base: String,
    routes: Arc<Mutex<HashMap<String, Reply>>>,
    hits: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            routes: Arc::default(),
            hits: Arc::default(),
        };
        let handle = server.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let handle = handle.clone();
                std::thread::spawn(move || handle.serve(stream));
            }
        });
        server
    }

    fn serve(&self, mut stream: TcpStream) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let path = line.split(' ').nth(1).unwrap_or_default().to_owned();
        while reader.read_line(&mut line).unwrap_or(0) > 2 {}
        self.hits.lock().unwrap().push(path.clone());
        let reply = self.routes.lock().unwrap().get(&path).cloned();
        let reply = reply.unwrap_or(Reply {
            status: 404,
            headers: String::new(),
            body: Vec::new(),
            unsized_body: false,
        });
        let mut head = format!("HTTP/1.1 {} X\r\nConnection: close\r\n", reply.status);
        head += &reply.headers;
        if !reply.unsized_body {
            head += &format!("Content-Length: {}\r\n", reply.body.len());
        }
        // 客户端可能因超限提前断开，写失败是预期情况。
        let _ = stream.write_all(format!("{head}\r\n").as_bytes());
        let _ = stream.write_all(&reply.body);
    }

    fn put(&self, path: &str, body: Vec<u8>) {
        self.reply(path, 200, "", body, false);
    }

    fn reply(&self, path: &str, status: u16, headers: &str, body: Vec<u8>, unsized_body: bool) {
        self.routes.lock().unwrap().insert(
            path.into(),
            Reply {
                status,
                headers: headers.into(),
                body,
                unsized_body,
            },
        );
    }

    fn hits(&self, path: &str) -> usize {
        self.hits
            .lock()
            .unwrap()
            .iter()
            .filter(|hit| *hit == path)
            .count()
    }
}

// ---------------------------------------------------------------- 签名工具

/// 密钥只在测试进程内随机生成。
fn new_key() -> SigningKey {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    SigningKey::from_bytes(&seed)
}

fn public(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

fn seal(domain: &[u8], payload: String, keys: &[&SigningKey]) -> Envelope {
    let message = [domain, payload.as_bytes()].concat();
    let signatures = keys
        .iter()
        .map(|key| KeySignature {
            key: public(key),
            sig: hex::encode(key.sign(&message).to_bytes()),
        })
        .collect();
    Envelope {
        payload,
        signatures,
    }
}

fn root_json(
    version: u64,
    roots: &[&SigningKey],
    threshold: usize,
    release: &SigningKey,
) -> String {
    json!({
        "schema": ROOT_SCHEMA,
        "version": version,
        "expires_at_ms": now_ms().unwrap() + 365 * DAY,
        "root_keys": roots.iter().map(|key| public(key)).collect::<Vec<_>>(),
        "root_threshold": threshold,
        "release_keys": [public(release)],
        "release_threshold": 1,
    })
    .to_string()
}

struct Lab {
    dir: TempDir,
    server: Server,
    root_key: SigningKey,
    release_key: SigningKey,
    root: String,
    running: &'static str,
}

impl Lab {
    /// 安装好的程序是任意字节 `old`，运行版本 1.0.0。
    fn new() -> Self {
        let (root_key, release_key) = (new_key(), new_key());
        let root = root_json(1, &[&root_key], 1, &release_key);
        let lab = Self {
            dir: TempDir::new().unwrap(),
            server: Server::start(),
            root_key,
            release_key,
            root,
            running: "1.0.0",
        };
        fs::create_dir(lab.dir.path().join("bin")).unwrap();
        fs::write(lab.exe(), b"old").unwrap();
        lab
    }

    fn exe(&self) -> PathBuf {
        self.dir
            .path()
            .join("bin")
            .join(format!("pmev-worker{}", std::env::consts::EXE_SUFFIX))
    }

    fn updater(&self) -> Updater {
        let config = UpdaterConfig {
            feed_url: format!("{}/feed", self.server.base),
            state_dir: self.dir.path().join("state"),
            executable: self.exe(),
            running_version: Version::parse(self.running).unwrap(),
            target: TARGET.into(),
            allow_loopback_http: true,
        };
        let mut updater = Updater::new(config, &self.root).unwrap();
        updater.self_check_args = fixture_args();
        updater
    }

    fn manifest(&self, sequence: u64, version: &str, artifact: &[u8]) -> serde_json::Value {
        let now = now_ms().unwrap();
        json!({
            "schema": MANIFEST_SCHEMA,
            "product": PRODUCT,
            "sequence": sequence,
            "version": version,
            "issued_at_ms": now - 1000,
            "expires_at_ms": now + 7 * DAY,
            "artifacts": [
                {"target": "other-target", "url": "https://example.invalid/other", "size": 1, "sha256": "00".repeat(32)},
                {
                    "target": TARGET,
                    "url": format!("{}/artifact", self.server.base),
                    "size": artifact.len(),
                    "sha256": hex::encode(Sha256::digest(artifact)),
                },
            ],
        })
    }

    fn serve_signed(&self, roots: Vec<Envelope>, payload: serde_json::Value, keys: &[&SigningKey]) {
        let manifest = seal(MANIFEST_DOMAIN, payload.to_string(), keys);
        let feed = json!({"roots": roots, "manifest": manifest});
        self.server.put("/feed", feed.to_string().into_bytes());
    }

    fn serve(&self, payload: serde_json::Value) {
        self.serve_signed(vec![], payload, &[&self.release_key]);
    }

    fn publish(&self, sequence: u64, version: &str, artifact: Vec<u8>) {
        self.serve(self.manifest(sequence, version, &artifact));
        self.server.put("/artifact", artifact);
    }

    fn check_payload(&self, edit: impl FnOnce(&mut serde_json::Value)) -> Result<Check> {
        let mut payload = self.manifest(1, "1.1.0", b"artifact");
        edit(&mut payload);
        self.serve(payload);
        self.updater().check()
    }

    fn siblings(&self) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(self.dir.path().join("bin"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    fn only_exe(&self) -> Vec<String> {
        vec![self.exe().file_name().unwrap().to_str().unwrap().to_owned()]
    }
}

fn available(check: Result<Check>) -> Release {
    match check {
        Ok(Check::Available(release)) => release,
        other => panic!("expected an available release, got {other:?}"),
    }
}

fn install(updater: &Updater) -> Result<Activated> {
    let release = available(updater.check());
    updater.activate(&updater.download(&release)?)
}

macro_rules! assert_err {
    ($result:expr, $pattern:pat) => {
        match $result {
            Err($pattern) => {}
            other => panic!("expected {}, got {other:?}", stringify!($pattern)),
        }
    };
}

// ---------------------------------------------------------------- 清单校验

#[test]
fn accepts_signed_release_for_this_target() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", b"artifact".to_vec());
    let updater = lab.updater();
    let release = available(updater.check());
    assert_eq!(release.version(), &Version::new(1, 1, 0));
    assert_eq!(release.size(), 8);
    assert_eq!(updater.download(&release).unwrap().bytes, b"artifact");
    // 同一清单可以重复读取。
    available(updater.check());
}

/// 核对 `xtask release` 的真实产物。`PMEV_RELEASE_E2E` 目录里要有 `root.json`（embed 的输出）、
/// `feed.json` 和各目标的制品（文件名为目标名）。
#[test]
#[ignore = "needs PMEV_RELEASE_E2E with files made by the release tool"]
fn release_tool_output_is_accepted() {
    let dir = PathBuf::from(std::env::var_os("PMEV_RELEASE_E2E").unwrap());
    let mut lab = Lab::new();
    lab.root = fs::read_to_string(dir.join("root.json")).unwrap();
    lab.running = "0.0.1";
    lab.server
        .put("/feed", fs::read(dir.join("feed.json")).unwrap());
    for target in ["x86_64-unknown-linux-musl", "x86_64-pc-windows-msvc"] {
        let mut updater = lab.updater();
        updater.config.target = target.into();
        let release = available(updater.check());
        let artifact = fs::read(dir.join(target)).unwrap();
        assert_eq!(release.size, artifact.len() as u64);
        assert_eq!(release.sha256, Sha256::digest(&artifact)[..]);
    }
}

#[test]
fn rejects_bad_signatures() {
    let lab = Lab::new();
    let payload = lab.manifest(1, "1.1.0", b"artifact");
    let check = |envelope: &Envelope| {
        let feed = json!({"manifest": envelope}).to_string();
        lab.server.put("/feed", feed.into_bytes());
        lab.updater().check()
    };
    let good = seal(MANIFEST_DOMAIN, payload.to_string(), &[&lab.release_key]);
    available(check(&good));

    let mut tampered = good.clone();
    tampered.payload = tampered.payload.replace("1.1.0", "9.9.9");
    assert_err!(check(&tampered), UpdateError::BadSignature("manifest"));

    let mut unsigned = good.clone();
    unsigned.signatures.clear();
    assert_err!(check(&unsigned), UpdateError::BadSignature(_));

    let stranger = seal(MANIFEST_DOMAIN, payload.to_string(), &[&new_key()]);
    assert_err!(check(&stranger), UpdateError::BadSignature(_));

    // 根密钥不能代替发布密钥，根文档的签名域也不能用于清单。
    let by_root = seal(MANIFEST_DOMAIN, payload.to_string(), &[&lab.root_key]);
    assert_err!(check(&by_root), UpdateError::BadSignature(_));
    let wrong_domain = seal(ROOT_DOMAIN, payload.to_string(), &[&lab.release_key]);
    assert_err!(check(&wrong_domain), UpdateError::BadSignature(_));

    let mut garbage = good.clone();
    garbage.signatures[0].sig = "zz".into();
    assert_err!(check(&garbage), UpdateError::BadSignature(_));

    let mut flood = good;
    flood.signatures = vec![flood.signatures[0].clone(); MAX_SIGNATURES + 1];
    assert_err!(check(&flood), UpdateError::Malformed { .. });
}

#[test]
fn threshold_counts_distinct_keys() {
    let (a, b, c) = (new_key(), new_key(), new_key());
    let keys = KeySet::parse(&[public(&a), public(&b), public(&c)], 2).unwrap();
    let verify = |signers: &[&SigningKey]| {
        keys.verify(
            "manifest",
            MANIFEST_DOMAIN,
            &seal(MANIFEST_DOMAIN, "x".into(), signers),
        )
    };
    assert_err!(verify(&[&a]), DocError::BadSignature(_));
    assert_err!(verify(&[&a, &a, &a]), DocError::BadSignature(_));
    assert_err!(verify(&[&a, &new_key()]), DocError::BadSignature(_));
    verify(&[&a, &c]).unwrap();
}

#[test]
fn root_document_bounds_are_enforced() {
    let key = public(&new_key());
    assert!(KeySet::parse(std::slice::from_ref(&key), 1).is_ok());
    assert!(KeySet::parse(&[], 0).is_err());
    assert!(KeySet::parse(std::slice::from_ref(&key), 0).is_err());
    assert!(KeySet::parse(std::slice::from_ref(&key), 2).is_err());
    assert!(KeySet::parse(&[key.clone(), key.to_uppercase()], 1).is_err());
    assert!(KeySet::parse(&["not hex".into()], 1).is_err());
    // 单位元是低阶点，任何消息都可能对它“验签通过”。
    let weak = format!("01{}", "00".repeat(31));
    assert!(KeySet::parse(&[weak], 1).is_err());
    let many: Vec<_> = (0..=MAX_KEYS).map(|_| public(&new_key())).collect();
    assert!(KeySet::parse(&many, 1).is_err());
}

#[test]
fn rejects_expired_future_and_overlong_manifests() {
    let lab = Lab::new();
    let now = now_ms().unwrap();
    assert_err!(
        lab.check_payload(|m| m["expires_at_ms"] = json!(now - 1)),
        UpdateError::Expired
    );
    assert_err!(
        lab.check_payload(|m| m["issued_at_ms"] = json!(now + 2 * DAY)),
        UpdateError::NotYetValid
    );
    assert_err!(
        lab.check_payload(|m| m["expires_at_ms"] = json!(now + 91 * DAY)),
        UpdateError::Malformed { .. }
    );
    assert_err!(
        lab.check_payload(|m| m["expires_at_ms"] = json!(u64::MAX)),
        UpdateError::Malformed { .. }
    );
}

#[test]
fn clock_rollback_does_not_revive_expired_manifest() {
    let lab = Lab::new();
    let updater = lab.updater();
    let now = now_ms().unwrap();
    let feed = |sequence: u64, issued: u64, expires: u64| {
        let mut payload = lab.manifest(sequence, "1.1.0", b"artifact");
        payload["issued_at_ms"] = json!(issued);
        payload["expires_at_ms"] = json!(expires);
        let manifest = seal(MANIFEST_DOMAIN, payload.to_string(), &[&lab.release_key]);
        json!({"manifest": manifest}).to_string().into_bytes()
    };
    let mut state = State::default();
    available(updater.evaluate(&feed(1, now, now + 5 * DAY), &mut state, now));
    // 时钟被拨回 10 天，另一份在真实时间已过期的清单仍要被拒绝。
    assert_err!(
        updater.evaluate(
            &feed(2, now - 12 * DAY, now - DAY),
            &mut state,
            now - 10 * DAY
        ),
        UpdateError::Expired
    );
}

#[test]
fn rejects_replay_equivocation_and_downgrade() {
    let lab = Lab::new();
    lab.publish(5, "1.1.0", b"artifact".to_vec());
    available(lab.updater().check());
    lab.publish(4, "1.2.0", b"artifact".to_vec());
    assert_err!(lab.updater().check(), UpdateError::Replayed);
    // 同一序号的另一份内容。
    lab.publish(5, "1.2.0", b"artifact".to_vec());
    assert_err!(lab.updater().check(), UpdateError::Replayed);
    lab.publish(6, "0.9.9", b"artifact".to_vec());
    assert_err!(lab.updater().check(), UpdateError::Downgrade { .. });
    lab.publish(7, "1.0.0-rc.1", b"artifact".to_vec());
    assert_err!(lab.updater().check(), UpdateError::Downgrade { .. });
    lab.publish(8, "1.0.0", b"artifact".to_vec());
    assert_eq!(lab.updater().check().unwrap(), Check::UpToDate);
}

#[test]
fn rejects_malformed_manifests() {
    let lab = Lab::new();
    let edits: &[fn(&mut serde_json::Value)] = &[
        |m| m["schema"] = json!("pmev-update-manifest-v2"),
        |m| m["product"] = json!("pmev-server"),
        |m| m["version"] = json!("latest"),
        |m| m["sequence"] = json!(-1),
        |m| m["artifacts"][1]["size"] = json!(0),
        |m| m["artifacts"][1]["sha256"] = json!("abc"),
        |m| m["artifacts"] = json!(vec![m["artifacts"][1].clone(); 2]),
        |m| m["artifacts"] = json!(vec![m["artifacts"][0].clone(); MAX_ARTIFACTS + 1]),
    ];
    for (index, edit) in edits.iter().enumerate() {
        let result = lab.check_payload(|m| {
            m["sequence"] = json!(index + 1);
            edit(m);
        });
        assert!(
            matches!(result, Err(UpdateError::Malformed { .. })),
            "case {index}: {result:?}"
        );
    }
    assert_err!(
        lab.check_payload(|m| {
            m["sequence"] = json!(100);
            m["artifacts"][1]["target"] = json!("elsewhere");
        }),
        UpdateError::NoArtifact(_)
    );
    assert_err!(
        lab.check_payload(|m| {
            m["sequence"] = json!(101);
            m["artifacts"][1]["size"] = json!(MAX_ARTIFACT_BYTES + 1);
        }),
        UpdateError::TooLarge(_)
    );
    for body in [&b""[..], b"[]", b"{", b"\xff\xfe", b"{\"manifest\":null}"] {
        lab.server.put("/feed", body.to_vec());
        assert_err!(lab.updater().check(), UpdateError::Malformed { .. });
    }
    let nested = [vec![b'['; 100_000], vec![b']'; 100_000]].concat();
    lab.server.put("/feed", nested);
    assert_err!(lab.updater().check(), UpdateError::Malformed { .. });
}

// ---------------------------------------------------------------- 信任根轮转

#[test]
fn rotation_revokes_old_release_key_even_if_later_feeds_omit_it() {
    let lab = Lab::new();
    lab.publish(u64::MAX, "1.1.0", b"artifact".to_vec());
    available(lab.updater().check());

    let (new_root, new_release) = (new_key(), new_key());
    let rotated = seal(
        ROOT_DOMAIN,
        root_json(2, &[&new_root], 1, &new_release),
        &[&lab.root_key, &new_root],
    );
    // 即便旧发布密钥签过最大序号，换钥后仍能继续发布。
    let payload = lab.manifest(1, "1.2.0", b"artifact");
    lab.serve_signed(vec![rotated], payload, &[&new_release]);
    assert_eq!(
        available(lab.updater().check()).version().to_string(),
        "1.2.0"
    );

    // 攻击者持有旧密钥，并隐瞒轮转记录。
    lab.publish(2, "1.3.0", b"artifact".to_vec());
    assert_err!(lab.updater().check(), UpdateError::BadSignature("manifest"));
}

#[test]
fn rotation_is_kept_when_the_accompanying_manifest_is_bad() {
    let lab = Lab::new();
    let new_release = new_key();
    let rotated = seal(
        ROOT_DOMAIN,
        root_json(2, &[&lab.root_key], 1, &new_release),
        &[&lab.root_key],
    );
    let payload = lab.manifest(1, "1.1.0", b"artifact");
    lab.serve_signed(vec![rotated], payload, &[&lab.release_key]);
    assert_err!(lab.updater().check(), UpdateError::BadSignature(_));
    lab.publish(2, "1.1.0", b"artifact".to_vec());
    assert_err!(lab.updater().check(), UpdateError::BadSignature(_));
}

#[test]
fn rotation_needs_both_generations_and_consecutive_versions() {
    let lab = Lab::new();
    let (new_root, release) = (new_key(), new_key());
    let check = |version: u64, signers: &[&SigningKey]| {
        let root = seal(
            ROOT_DOMAIN,
            root_json(version, &[&new_root], 1, &release),
            signers,
        );
        lab.serve_signed(
            vec![root],
            lab.manifest(1, "1.1.0", b"artifact"),
            &[&release],
        );
        lab.updater().check()
    };
    assert_err!(check(2, &[&new_root]), UpdateError::BadSignature("root"));
    assert_err!(
        check(2, &[&lab.root_key]),
        UpdateError::BadSignature("root")
    );
    assert_err!(
        check(2, &[&lab.release_key, &new_root]),
        UpdateError::BadSignature("root")
    );
    assert_err!(
        check(3, &[&lab.root_key, &new_root]),
        UpdateError::RootGap { have: 1, got: 3 }
    );
    // 与当前同版本的另一份根被忽略，因此新发布密钥不受信任。
    assert_err!(
        check(1, &[&lab.root_key, &new_root]),
        UpdateError::BadSignature("manifest")
    );
    available(check(2, &[&lab.root_key, &new_root]));
}

#[test]
fn follows_multi_step_chain_and_rejects_expired_root() {
    let lab = Lab::new();
    let (second, third, release) = (new_key(), new_key(), new_key());
    let two = seal(
        ROOT_DOMAIN,
        root_json(2, &[&second], 1, &lab.release_key),
        &[&lab.root_key, &second],
    );
    let three = seal(
        ROOT_DOMAIN,
        root_json(3, &[&third], 1, &release),
        &[&second, &third],
    );
    let payload = lab.manifest(1, "1.1.0", b"artifact");
    lab.serve_signed(vec![two, three], payload.clone(), &[&release]);
    available(lab.updater().check());

    let mut expired: serde_json::Value =
        serde_json::from_str(&root_json(4, &[&third], 1, &release)).unwrap();
    expired["expires_at_ms"] = json!(now_ms().unwrap() - 1);
    let four = seal(ROOT_DOMAIN, expired.to_string(), &[&third]);
    lab.serve_signed(vec![four], payload, &[&release]);
    assert_err!(lab.updater().check(), UpdateError::RootExpired);
}

#[test]
fn build_without_embedded_root_refuses_to_update() {
    if EMBEDDED_ROOT_JSON.is_none() {
        let config = lab_config("https://example.invalid/feed");
        assert_err!(
            Updater::with_embedded_root(config.1).map(|_| ()),
            UpdateError::NoTrustRoot
        );
    }
}

// ---------------------------------------------------------------- 传输

fn lab_config(feed_url: &str) -> (TempDir, UpdaterConfig) {
    let dir = TempDir::new().unwrap();
    let config = UpdaterConfig {
        feed_url: feed_url.into(),
        state_dir: dir.path().join("state"),
        executable: dir.path().join("pmev-worker"),
        running_version: Version::new(1, 0, 0),
        target: TARGET.into(),
        allow_loopback_http: false,
    };
    (dir, config)
}

#[test]
fn only_https_or_opted_in_loopback_urls_are_allowed() {
    let root = root_json(1, &[&new_key()], 1, &new_key());
    let allowed = |url: &str, loopback: bool| {
        let (_dir, mut config) = lab_config(url);
        config.allow_loopback_http = loopback;
        match Updater::new(config, &root) {
            Ok(_) => true,
            Err(UpdateError::InsecureUrl(_)) => false,
            Err(e) => panic!("{e}"),
        }
    };
    assert!(allowed("https://example.com/feed", false));
    assert!(!allowed("http://127.0.0.1:1/feed", false));
    assert!(allowed("http://127.0.0.1:1/feed", true));
    assert!(allowed("http://[::1]:1/feed", true));
    for url in [
        "http://example.com/feed",
        "http://localhost/feed",
        "http://127.0.0.1.example.com/feed",
        "http://127.0.0.1@example.com/feed",
        "http://192.168.1.1/feed",
        "https://user:secret@example.com/feed",
        "file:///etc/passwd",
        "ftp://127.0.0.1/feed",
        "/feed",
        "",
    ] {
        assert!(!allowed(url, true), "{url}");
    }
    let long = format!("https://example.com/{}", "a".repeat(MAX_URL_BYTES));
    assert!(!allowed(&long, true));
}

#[test]
fn signed_manifest_cannot_point_at_plain_http() {
    let lab = Lab::new();
    assert_err!(
        lab.check_payload(|m| m["artifacts"][1]["url"] = json!("http://example.com/a")),
        UpdateError::InsecureUrl(_)
    );
}

#[test]
fn redirects_are_checked_and_bounded() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", b"artifact".to_vec());
    let updater = lab.updater();
    let release = available(updater.check());
    let redirect = |to: &str| {
        let header = format!("Location: {to}\r\n");
        lab.server.reply("/artifact", 302, &header, vec![], false);
        updater.download(&release)
    };
    lab.server.put("/real", b"artifact".to_vec());
    assert_eq!(redirect("/real").unwrap().bytes, b"artifact");
    assert_err!(
        redirect("http://example.com/real"),
        UpdateError::InsecureUrl(_)
    );
    assert_err!(redirect("file:///etc/passwd"), UpdateError::InsecureUrl(_));
    assert_err!(redirect("/artifact"), UpdateError::TooManyRedirects);
    lab.server.reply("/artifact", 302, "", vec![], false);
    assert_err!(updater.download(&release), UpdateError::InsecureUrl(_));
    lab.server.reply("/artifact", 500, "", vec![], false);
    assert_err!(updater.download(&release), UpdateError::HttpStatus(500));
}

#[test]
fn oversized_responses_are_cut_off() {
    let lab = Lab::new();
    for unsized_body in [false, true] {
        let body = vec![b' '; MAX_FEED_BYTES as usize + 1];
        lab.server.reply("/feed", 200, "", body, unsized_body);
        assert_err!(lab.updater().check(), UpdateError::TooLarge(_));
    }
    lab.publish(1, "1.1.0", b"artifact".to_vec());
    let updater = lab.updater();
    let release = available(updater.check());
    for unsized_body in [false, true] {
        lab.server
            .reply("/artifact", 200, "", vec![0; 1 << 20], unsized_body);
        assert_err!(updater.download(&release), UpdateError::TooLarge(8));
    }
}

#[test]
fn wrong_artifacts_never_reach_disk() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", b"artifact".to_vec());
    let updater = lab.updater();
    let release = available(updater.check());
    lab.server.put("/artifact", b"artifacT".to_vec());
    assert_err!(updater.download(&release), UpdateError::HashMismatch);
    lab.server.put("/artifact", b"arti".to_vec());
    assert_err!(updater.download(&release), UpdateError::SizeMismatch);
    assert_eq!(lab.siblings(), lab.only_exe());
}

/// 对端不是 TLS 服务时要得到错误，而不是因为缺少加密后端而 panic。
#[test]
fn https_performs_a_real_tls_handshake() {
    let server = Server::start();
    let url = server.base.replace("http://", "https://") + "/feed";
    let (_dir, config) = lab_config(&url);
    let root = root_json(1, &[&new_key()], 1, &new_key());
    assert_err!(
        Updater::new(config, &root).unwrap().check(),
        UpdateError::Http(_)
    );
}

// ---------------------------------------------------------------- 替换与回滚

#[test]
fn installs_confirms_and_cleans_up() {
    let mut lab = Lab::new();
    let new = fixture("1.1.0", "ok");
    lab.publish(1, "1.1.0", new.clone());
    let old = lab.updater();
    let activated = install(&old).unwrap();
    assert_eq!(activated.version, Version::new(1, 1, 0));
    assert!(fs::read(lab.exe()).unwrap() == new);
    assert_eq!(fs::read(old.sibling("previous")).unwrap(), b"old");

    // 换版后到重启前：不接新任务，不重复升级，旧进程也不能替新版确认。
    let gate = ActivityGate::new(&old.config.state_dir).unwrap();
    assert!(gate.begin_task().unwrap().is_none());
    assert_eq!(old.check().unwrap(), Check::RestartPending);
    drop(activated);
    old.confirm_startup().unwrap();
    assert_eq!(old.check().unwrap(), Check::RestartPending);

    lab.running = "1.1.0";
    let new = lab.updater();
    let expected = Startup::Probation {
        version: Version::new(1, 1, 0),
        starts: 1,
    };
    assert_eq!(new.on_startup().unwrap(), expected);
    new.confirm_startup().unwrap();
    new.confirm_startup().unwrap();
    assert_eq!(lab.siblings(), lab.only_exe());
    assert_eq!(new.on_startup().unwrap(), Startup::Normal);
    assert_eq!(new.check().unwrap(), Check::UpToDate);
    assert!(gate.begin_task().unwrap().is_some());
}

/// 复制的描述符相当于另一线程 fork 出、尚未 exec 的子进程所继承的那一份。
#[test]
fn released_locks_do_not_linger_in_inherited_descriptors() {
    let dir = tempfile::tempdir().unwrap();
    let gate = ActivityGate::new(dir.path()).unwrap();
    let task = gate.begin_task().unwrap().unwrap();
    let _inherited = task._lock.0.try_clone().unwrap();
    drop(task);
    let exclusive = gate.exclusive().unwrap();
    let _inherited = exclusive.0.try_clone().unwrap();
    assert!(gate.begin_task().unwrap().is_none());
    drop(exclusive);
    assert!(gate.begin_task().unwrap().is_some());
}

#[test]
fn release_that_expired_while_waiting_is_not_activated() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", fixture("1.1.0", "ok"));
    let updater = lab.updater();
    let mut artifact = updater.download(&available(updater.check())).unwrap();
    artifact.release.expires_at_ms = now_ms().unwrap();
    assert_err!(updater.activate(&artifact), UpdateError::Expired);
    assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
}

#[test]
fn running_task_blocks_activation() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", fixture("1.1.0", "ok"));
    let updater = lab.updater();
    let artifact = updater.download(&available(updater.check())).unwrap();
    let gate = ActivityGate::new(&updater.config.state_dir).unwrap();
    let first = gate.begin_task().unwrap().unwrap();
    let second = gate.begin_task().unwrap().unwrap();
    assert_err!(updater.activate(&artifact), UpdateError::Busy);
    drop(first);
    assert_err!(updater.activate(&artifact), UpdateError::Busy);
    assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
    assert_eq!(lab.siblings(), lab.only_exe());
    drop(second);
    let _activated = updater.activate(&artifact).unwrap();
    assert_eq!(lab.server.hits("/artifact"), 1);
}

#[test]
fn failing_candidates_are_never_activated() {
    let lab = Lab::new();
    let cases = [
        fixture("1.1.0", "fail"),
        fixture("1.1.0", "silent"),
        fixture("1.1.0", "hang"),
        // 清单说 1.1.0，程序自称 1.0.5。
        fixture("1.0.5", "ok"),
        b"not an executable".to_vec(),
    ];
    for (index, artifact) in cases.into_iter().enumerate() {
        lab.publish(index as u64 + 1, "1.1.0", artifact);
        let mut updater = lab.updater();
        updater.self_check_timeout = Duration::from_secs(if index == 2 { 2 } else { 60 });
        let result = install(&updater);
        assert!(
            matches!(result, Err(UpdateError::SelfCheckFailed(_))),
            "case {index}: {result:?}"
        );
        assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
        assert_eq!(lab.siblings(), lab.only_exe());
        assert_eq!(updater.on_startup().unwrap(), Startup::Normal);
    }
}

#[test]
fn unconfirmed_version_rolls_back_and_is_not_retried() {
    let mut lab = Lab::new();
    lab.publish(1, "1.1.0", fixture("1.1.0", "ok"));
    drop(install(&lab.updater()).unwrap());
    lab.running = "1.1.0";
    for starts in 1..=MAX_PROBATION_STARTS {
        let startup = lab.updater().on_startup().unwrap();
        assert!(matches!(startup, Startup::Probation { starts: s, .. } if s == starts));
    }
    let expected = Startup::RolledBack {
        failed: Version::new(1, 1, 0),
        restored: Version::new(1, 0, 0),
    };
    assert_eq!(lab.updater().on_startup().unwrap(), expected);
    assert_eq!(fs::read(lab.exe()).unwrap(), b"old");

    lab.running = "1.0.0";
    assert_eq!(lab.updater().on_startup().unwrap(), Startup::Normal);
    let failed = Check::PreviouslyFailed(Version::new(1, 1, 0));
    assert_eq!(lab.updater().check().unwrap(), failed);
    lab.publish(2, "1.1.1", fixture("1.1.1", "ok"));
    available(lab.updater().check());
}

#[test]
fn explicit_rollback_needs_an_intact_backup() {
    let lab = Lab::new();
    assert_err!(lab.updater().rollback(), UpdateError::NothingToRollBack);
    let new = fixture("1.1.0", "ok");
    lab.publish(1, "1.1.0", new.clone());
    let updater = lab.updater();
    drop(install(&updater).unwrap());
    updater.on_startup().unwrap();

    fs::write(updater.sibling("previous"), b"evil").unwrap();
    assert_err!(updater.rollback(), UpdateError::BackupDamaged);
    assert!(fs::read(lab.exe()).unwrap() == new);

    fs::write(updater.sibling("previous"), b"old").unwrap();
    assert!(matches!(
        updater.rollback().unwrap(),
        Startup::RolledBack { .. }
    ));
    assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
}

#[test]
fn interrupted_activation_and_rollback_are_reconciled() {
    let lab = Lab::new();
    let updater = lab.updater();
    let old_hash = hash_file(&lab.exe()).unwrap();
    let journal = |starts: u32| State {
        pending: Some(Pending {
            from_version: Version::new(1, 0, 0),
            to_version: Version::new(1, 1, 0),
            from_sha256: old_hash.clone(),
            to_sha256: "ab".repeat(32),
            starts,
        }),
        ..State::default()
    };
    // 记账后、替换前断电：新版从未运行，不算失败。
    updater.save_state(&journal(0)).unwrap();
    assert_eq!(updater.on_startup().unwrap(), Startup::Normal);
    assert!(updater.load_state().unwrap().rejected.is_empty());
    // 已换回旧程序、记账前断电：仍要记住失败的版本。
    updater.save_state(&journal(2)).unwrap();
    assert_eq!(updater.on_startup().unwrap(), Startup::Normal);
    let state = updater.load_state().unwrap();
    assert_eq!(state.rejected, ["ab".repeat(32)]);
    assert!(state.pending.is_none());
}

#[test]
fn newer_manifest_or_other_updater_blocks_stale_activation() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", fixture("1.1.0", "ok"));
    let updater = lab.updater();
    let artifact = updater.download(&available(updater.check())).unwrap();
    let lock = updater.lock_operation().unwrap();
    assert_err!(updater.activate(&artifact), UpdateError::UpdateInProgress);
    assert_err!(updater.check(), UpdateError::UpdateInProgress);
    drop(lock);
    lab.publish(2, "1.2.0", b"artifact".to_vec());
    available(updater.check());
    assert_err!(updater.activate(&artifact), UpdateError::Replayed);
    assert_eq!(fs::read(lab.exe()).unwrap(), b"old");
}

/// 被替换的程序此刻正在运行；Windows 上走两步改名的路径。
#[test]
fn replaces_and_rolls_back_a_running_executable() {
    let lab = Lab::new();
    let (old, new) = (self_copy("1.0.0", "hang"), fixture("1.1.0", "ok"));
    let updater = lab.updater();
    fs::remove_file(lab.exe()).unwrap();
    write_new_executable(&lab.exe(), &old).unwrap();
    let mut running = hold(&lab.exe());

    lab.publish(1, "1.1.0", new.clone());
    drop(install(&updater).unwrap());
    assert!(running.try_wait().unwrap().is_none());
    assert!(fs::read(lab.exe()).unwrap() == new);

    updater.on_startup().unwrap();
    updater.rollback().unwrap();
    assert!(running.try_wait().unwrap().is_none());
    assert!(fs::read(lab.exe()).unwrap() == old);
    running.kill().unwrap();
    running.wait().unwrap();
    assert_eq!(updater.on_startup().unwrap(), Startup::Normal);
    assert_eq!(lab.siblings(), lab.only_exe());
}

fn hold(program: &Path) -> std::process::Child {
    let mut command = Command::new(program);
    command.args(fixture_args()).stdout(Stdio::piped());
    let mut attempts = 0;
    let mut child = loop {
        match command.spawn() {
            // 其他测试线程 fork 出的子进程可能短暂继承了写句柄。
            Err(e) if e.kind() == io::ErrorKind::ExecutableFileBusy && attempts < 100 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            result => break result.unwrap(),
        }
    };
    let stdout = BufReader::new(child.stdout.take().unwrap());
    assert!(stdout
        .lines()
        .map_while(io::Result::ok)
        .any(|line| line == "holding"));
    child
}

#[test]
fn corrupt_state_is_reported_not_ignored() {
    let lab = Lab::new();
    let updater = lab.updater();
    fs::write(updater.state_path(), b"{\"sequence\":").unwrap();
    assert_err!(updater.check(), UpdateError::Malformed { .. });
    fs::write(
        updater.state_path(),
        vec![b' '; MAX_STATE_BYTES as usize + 1],
    )
    .unwrap();
    assert_err!(updater.on_startup(), UpdateError::TooLarge(_));
}

#[cfg(unix)]
#[test]
fn installed_files_have_safe_modes() {
    use std::os::unix::fs::PermissionsExt;
    let lab = Lab::new();
    lab.publish(1, "1.1.0", fixture("1.1.0", "ok"));
    let updater = lab.updater();
    drop(install(&updater).unwrap());
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&updater.config.state_dir), 0o700);
    assert_eq!(mode(&lab.exe()) & 0o722, 0o700);
}

/// 安装脚本单独下载时没有仓库可读，因此内嵌一份服务单元；两份必须一致。
#[test]
fn install_script_embeds_the_service_unit() {
    let deploy = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy");
    let read = |path: &str| {
        let text = fs::read_to_string(deploy.join(path)).unwrap();
        text.replace("\r\n", "\n")
    };
    let unit = read("systemd/pmev-worker.service");
    let script = read("scripts/install_home_worker.sh");
    assert!(script.contains(&format!("<<'UNIT'\n{unit}UNIT\n")));
}

/// 用临时 HOME 和假的 systemctl 跑真实脚本，不接触系统服务。
#[cfg(target_os = "linux")]
mod install_script {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Output;

    struct Home {
        dir: tempfile::TempDir,
    }

    impl Home {
        fn new() -> Self {
            let home = Self {
                dir: tempfile::tempdir().unwrap(),
            };
            home.executable(
                "stub/systemctl",
                "#!/bin/sh\necho \"$*\" >>\"$HOME/systemctl.log\"\n",
            );
            home
        }

        fn path(&self, relative: &str) -> PathBuf {
            self.dir.path().join(relative)
        }

        fn executable(&self, relative: &str, text: &str) -> PathBuf {
            let path = self.path(relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path
        }

        /// 一运行就留下痕迹的候选程序，用来证明未通过校验的内容没有被执行。
        fn candidate(&self, version: &str) -> (String, String) {
            let path = self.executable(
                &format!("candidate-{version}"),
                &format!(
                    "#!/bin/sh\ntouch \"$HOME/ran\"\necho 'pmev-worker {version} self-check ok'\n"
                ),
            );
            let hash = hash_file(&path).unwrap();
            (path.to_str().unwrap().to_owned(), hash)
        }

        /// 结果不受测试机本身的内核和策略影响。
        fn run(&self, args: &[&str]) -> Output {
            self.run_checked(&[args, &["--skip-capability-check"]].concat())
        }

        fn run_checked(&self, args: &[&str]) -> Output {
            let script = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../deploy/scripts/install_home_worker.sh");
            // 用副本运行，顺带去掉 Windows 检出可能带来的回车。
            let text = fs::read_to_string(script).unwrap().replace("\r\n", "\n");
            let copy = self.path("install.sh");
            fs::write(&copy, text).unwrap();
            std::process::Command::new("bash")
                .arg(copy)
                .args(args)
                .env_clear()
                .env("HOME", self.dir.path())
                .env(
                    "PATH",
                    format!("{}:/usr/bin:/bin", self.path("stub").display()),
                )
                .output()
                .unwrap()
        }

        fn program(&self) -> PathBuf {
            self.path(".local/share/pmev-worker/bin/pmev-worker")
        }

        fn assert_no_staging(&self) {
            let app = self.path(".local/share/pmev-worker");
            for entry in fs::read_dir(app).into_iter().flatten() {
                let name = entry.unwrap().file_name();
                assert!(!name.to_string_lossy().starts_with(".staging"), "{name:?}");
            }
        }
    }

    fn is_root() -> bool {
        let output = std::process::Command::new("id").arg("-u").output().unwrap();
        output.stdout == b"0\n"
    }

    #[test]
    fn installs_upgrades_and_uninstalls() {
        let home = Home::new();
        let (first, first_hash) = home.candidate("1.0.0");
        let output = home.run(&["--file", &first, "--sha256", &first_hash]);
        if is_root() {
            assert!(!output.status.success() && !home.program().exists());
            return;
        }
        assert!(output.status.success(), "{output:?}");
        assert_eq!(hash_file(&home.program()).unwrap(), first_hash);
        let link = home.path(".local/bin/pmev-worker");
        assert_eq!(fs::read_link(&link).unwrap(), home.program());
        let unit = home.path(".config/systemd/user/pmev-worker.service");
        let shipped =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/systemd/pmev-worker.service");
        assert_eq!(
            fs::read_to_string(&unit).unwrap(),
            fs::read_to_string(shipped).unwrap().replace("\r\n", "\n")
        );
        // 首次安装还没登记，不能直接启动。
        let log = fs::read_to_string(home.path("systemctl.log")).unwrap();
        assert!(log.contains("--user enable pmev-worker.service"), "{log}");
        assert!(
            !log.contains("--user start") && !log.contains("--now"),
            "{log}"
        );

        let (second, second_hash) = home.candidate("1.1.0");
        let gate = ActivityGate::new(&home.path(".local/state/pmev-worker")).unwrap();
        let task = gate.begin_task().unwrap().unwrap();
        let args = ["--file", &second, "--sha256", &second_hash, "--no-service"];
        assert!(!home.run(&args).status.success());
        assert_eq!(hash_file(&home.program()).unwrap(), first_hash);
        home.assert_no_staging();
        drop(task);
        let output = home.run(&args);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(hash_file(&home.program()).unwrap(), second_hash);
        home.assert_no_staging();

        let secret = home.path(".config/pmev-worker/credential");
        fs::create_dir_all(secret.parent().unwrap()).unwrap();
        fs::write(&secret, "x").unwrap();
        assert!(home.run(&["--uninstall"]).status.success());
        assert!(!home.program().exists() && !unit.exists() && fs::read_link(&link).is_err());
        assert!(secret.exists());
        assert!(home.run(&["--uninstall", "--purge"]).status.success());
        assert!(!secret.exists() && !home.path(".local/state/pmev-worker").exists());
    }

    #[test]
    fn missing_capabilities_are_explained_and_block_installation() {
        if is_root() {
            return;
        }
        let home = Home::new();
        let (file, hash) = home.candidate("1.0.0");
        let args = ["--file", &file, "--sha256", &hash];
        home.executable("stub/unshare", "#!/bin/sh\nexit 1\n");
        for (release, too_old) in [("5.13.9", true), ("4.19.0", true), ("5.14.0-x", false)] {
            home.executable(
                "stub/uname",
                &format!(
                    "#!/bin/sh\n[ \"$1\" = -r ] && echo {release} && exit\nexec /usr/bin/uname \"$@\"\n"
                ),
            );
            let output = home.run_checked(&args);
            let text = String::from_utf8(output.stderr).unwrap();
            assert!(!output.status.success(), "{text}");
            assert_eq!(text.contains("5.14 或更高"), too_old, "{text}");
            assert!(text.contains("user namespace"), "{text}");
            assert!(!home.path("ran").exists() && !home.program().exists());
        }
        let output = home.run(&args);
        assert!(output.status.success(), "{output:?}");
        assert!(home.program().exists());
    }

    #[test]
    fn refuses_unverified_or_unsuitable_programs() {
        let home = Home::new();
        let (file, hash) = home.candidate("1.0.0");
        let wrong = "0".repeat(64);
        let rejected: &[&[&str]] = &[
            &[],
            &["--file", &file],
            &["--file", &file, "--sha256", "abc"],
            &["--file", &file, "--sha256", &wrong],
            &["--file", "/nonexistent", "--sha256", &hash],
            &["--url", "http://127.0.0.1/x", "--sha256", &hash],
            &["--url", "file:///etc/hostname", "--sha256", &hash],
            &[
                "--file",
                &file,
                "--url",
                "https://127.0.0.1/x",
                "--sha256",
                &hash,
            ],
            &["--file", &file, "--sha256", &hash, "--purge"],
            &["--sha256"],
            &["--frobnicate"],
        ];
        for args in rejected {
            let output = home.run(args);
            assert!(!output.status.success(), "{args:?}");
            assert!(!home.path("ran").exists(), "{args:?}");
            assert!(!home.program().exists(), "{args:?}");
            home.assert_no_staging();
        }

        // 哈希正确但版本不符、自检失败或输出异常，也不能安装。
        let args = ["--file", &file, "--sha256", &hash, "--version", "9.9.9"];
        assert!(!home.run(&args).status.success());
        for body in ["exit 1", "echo hello"] {
            let bad = home.executable("bad", &format!("#!/bin/sh\n{body}\n"));
            let hash = hash_file(&bad).unwrap();
            let output = home.run(&["--file", bad.to_str().unwrap(), "--sha256", &hash]);
            assert!(!output.status.success(), "{body}");
        }
        assert!(!home.program().exists());
        home.assert_no_staging();
    }
}

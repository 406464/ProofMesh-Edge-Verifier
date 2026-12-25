//! 发布签名工具：`cargo run -p xtask -- release <命令>`。
//!
//! 只读写本地文件，不联网，可以整个拿到离线机器上用。流程见 `deploy/release/README.md`。
//! 格式和检查直接取自 worker 的 `self_updater/signed.rs`，签出来的东西 worker 一定认。

#[path = "../../crates/pmev-worker/src/self_updater/signed.rs"]
#[allow(dead_code)]
mod signed;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use semver::Version;
use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::{Digest, Sha256};
use signed::{
    decode_hex, open_manifest, ArtifactDoc, DocError, Envelope, Feed, FileDoc, KeySignature,
    ManifestDoc, RootDoc, TrustRoot, MANIFEST_DOMAIN, MANIFEST_SCHEMA, MAX_COMPONENT_BYTES,
    MAX_FEED_BYTES, MAX_ROOT_CHAIN, MAX_VALIDITY_MS, MAX_WORKER_BYTES, PRODUCT, ROOT_DOMAIN,
    ROOT_SCHEMA, WORKER_ROLE,
};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const KEY_HEADER: &str = "pmev-release-key-v1";
/// 即将到期。与普通失败分开，方便定时任务区分。
const EXIT_EXPIRING: u8 = 3;
/// worker 会查找的目标名，写错的目标永远不会被下载。
const TARGETS: [&str; 8] = [
    "x86_64-unknown-linux-gnu",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-gnu",
    "aarch64-unknown-linux-musl",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
];
/// worker 会使用的附件。角色名写错的附件会被装上却没有人用。
const COMPONENT_ROLES: [&str; 1] = ["kproof-export"];

const USAGE: &str = "\
用法：xtask release <命令> [选项]

  keygen     --out 私钥文件
  root       --root-key 公钥(可重复) --root-threshold N --release-key 公钥(可重复)
             --release-threshold N --valid-days N [--previous 上一版根] --out 文件
  manifest   --embedded 首版根 --version X.Y.Z --artifact 目标=本地文件=下载地址(可重复)
             [--component 目标=角色=Lean版本=本地文件=下载地址(可重复)]
             (--previous 当前更新源 | --first) [--root 新根(可重复)] [--valid-days 30] --out 文件
  renew      --embedded 首版根 --previous 当前更新源 [--valid-days 30] --out 文件
  sign       --key 私钥文件 --in 文件 --out 文件 [--yes]
  merge      --in 文件(可重复) --out 文件
  embed      --root 已签名的根
  assemble   --embedded 首版根 --manifest 已签名的清单 (--previous 当前更新源 | --first)
             [--root 新根(可重复)] --out 文件
  check      --embedded 首版根 --feed 更新源 [--warn-days 14] [--root-warn-days 60]
  installer  --embedded 首版根 --feed 更新源 --template 安装脚本 --out 文件

输出文件必须不存在。check 在即将到期时返回 3，已失效或不合格时返回 1。";

type Result<T> = std::result::Result<T, String>;

pub fn main(args: Vec<String>) -> ExitCode {
    match run(args) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("release: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<ExitCode> {
    let mut args = args.into_iter();
    let command = args.next().unwrap_or_default();
    let mut options = Options::parse(args)?;
    let now = now_ms()?;
    match command.as_str() {
        "keygen" => {
            let out = options.one("out")?;
            options.finish()?;
            println!("{}", keygen(Path::new(&out))?);
        }
        "root" => {
            let previous = options.maybe("previous")?;
            let previous = previous.map(|path| read_root(&path)).transpose()?;
            let doc = RootDoc {
                schema: ROOT_SCHEMA.into(),
                version: match &previous {
                    Some(root) => root.version.checked_add(1).ok_or("版本号溢出")?,
                    None => 1,
                },
                expires_at_ms: after_days(now, options.number("valid-days", None)?)?,
                root_keys: options.many("root-key"),
                root_threshold: options.number("root-threshold", None)? as usize,
                release_keys: options.many("release-key"),
                release_threshold: options.number("release-threshold", None)? as usize,
            };
            let out = options.one("out")?;
            options.finish()?;
            write_draft(&out, draft_root(&doc)?)?;
        }
        "manifest" => {
            let history = history(&mut options)?;
            let version = options.one("version")?;
            let days = options.number("valid-days", Some(30))?;
            let mut artifacts = Vec::new();
            for spec in options.many("artifact") {
                let mut parts = spec.splitn(3, '=');
                let (Some(target), Some(path), Some(url)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    return Err("--artifact 的格式是 目标=本地文件=下载地址".into());
                };
                let bytes = read_file(path, MAX_WORKER_BYTES)?;
                artifacts.push(describe(target, &bytes, url, &history.payloads)?);
            }
            for spec in options.many("component") {
                let parts: Vec<_> = spec.splitn(5, '=').collect();
                let [target, role, lean, path, url] = parts[..] else {
                    return Err("--component 的格式是 目标=角色=Lean版本=本地文件=下载地址".into());
                };
                let bytes = read_file(path, MAX_COMPONENT_BYTES)?;
                add_component(&mut artifacts, target, role, lean, &bytes, url)?;
            }
            let out = options.one("out")?;
            options.finish()?;
            write_draft(
                &out,
                draft_manifest(&history, &version, artifacts, now, days)?,
            )?;
        }
        "renew" => {
            let history = history(&mut options)?;
            let days = options.number("valid-days", Some(30))?;
            let out = options.one("out")?;
            options.finish()?;
            let last = history.manifest.as_ref().ok_or("续期需要 --previous")?;
            let (version, artifacts) = (last.version.clone(), last.artifacts.clone());
            write_draft(
                &out,
                draft_manifest(&history, &version, artifacts, now, days)?,
            )?;
        }
        "sign" => {
            let key = read_key(&options.one("key")?)?;
            let envelope: Envelope = read_json(&options.one("in")?)?;
            let out = options.one("out")?;
            let confirmed = options.flag("yes")?;
            options.finish()?;
            eprintln!("{}", summary(&envelope)?);
            if !confirmed {
                eprint!("核对无误后输入 yes 签名：");
                let mut answer = String::new();
                std::io::stdin()
                    .read_line(&mut answer)
                    .map_err(|e| e.to_string())?;
                if answer.trim() != "yes" {
                    return Err("已取消".into());
                }
            }
            write_json(&out, &sign(envelope, &key)?)?;
        }
        "merge" => {
            let mut parts = Vec::new();
            for path in options.many("in") {
                parts.push(read_json(&path)?);
            }
            let out = options.one("out")?;
            options.finish()?;
            write_json(&out, &merge(parts)?)?;
        }
        "embed" => {
            let path = options.one("root")?;
            options.finish()?;
            let envelope: Envelope = read_json(&path)?;
            self_signed(&envelope)?;
            eprintln!("{}", summary(&envelope)?);
            println!("{}", envelope.payload);
        }
        "assemble" => {
            let history = history(&mut options)?;
            let manifest = read_json(&options.one("manifest")?)?;
            let out = options.one("out")?;
            options.finish()?;
            write_json(&out, &assemble(history, manifest, now)?)?;
        }
        "check" => {
            let embedded = embedded_root(&options.one("embedded")?)?;
            let feed: Feed = read_json(&options.one("feed")?)?;
            let warn = options.number("warn-days", Some(14))?;
            let root_warn = options.number("root-warn-days", Some(60))?;
            options.finish()?;
            let checked = check(&embedded, &feed, now)?;
            let days = |at: u64| at.saturating_sub(now) / DAY_MS;
            println!(
                "版本 {}，序号 {}；清单还有 {} 天到期，信任根 v{} 还有 {} 天到期",
                checked.manifest.version,
                checked.manifest.sequence,
                days(checked.manifest.expires_at_ms),
                checked.root.version,
                days(checked.root.expires_at_ms),
            );
            if days(checked.manifest.expires_at_ms) < warn {
                eprintln!("清单即将到期，请用 renew 续签");
                return Ok(ExitCode::from(EXIT_EXPIRING));
            }
            if days(checked.root.expires_at_ms) < root_warn {
                eprintln!("信任根即将到期，请用 root --previous 轮换");
                return Ok(ExitCode::from(EXIT_EXPIRING));
            }
        }
        "installer" => {
            let embedded = embedded_root(&options.one("embedded")?)?;
            let feed: Feed = read_json(&options.one("feed")?)?;
            let template = read_file(&options.one("template")?, 1024 * 1024)?;
            let template = String::from_utf8(template).map_err(|_| "安装脚本不是 UTF-8")?;
            let out = options.one("out")?;
            options.finish()?;
            let manifest = check(&embedded, &feed, now)?.manifest;
            create(&out, installer(&template, &manifest)?.as_bytes(), 0o755)?;
        }
        _ => return Err(format!("未知命令\n\n{USAGE}")),
    }
    Ok(ExitCode::SUCCESS)
}

// ---------------------------------------------------------------- 选项与文件

struct Options(BTreeMap<String, Vec<String>>);

impl Options {
    fn parse(args: impl Iterator<Item = String>) -> Result<Self> {
        let mut options: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            let name = arg
                .strip_prefix("--")
                .ok_or_else(|| format!("多余的参数\n\n{USAGE}"))?;
            let values = options.entry(name.to_owned()).or_default();
            if let Some(value) = args.next_if(|next| !next.starts_with("--")) {
                values.push(value);
            }
        }
        Ok(Self(options))
    }

    fn many(&mut self, name: &str) -> Vec<String> {
        self.0.remove(name).unwrap_or_default()
    }

    fn maybe(&mut self, name: &str) -> Result<Option<String>> {
        match self.0.remove(name) {
            None => Ok(None),
            Some(values) => match <[String; 1]>::try_from(values) {
                Ok([value]) => Ok(Some(value)),
                Err(_) => Err(format!("--{name} 需要且只需要一个值")),
            },
        }
    }

    fn one(&mut self, name: &str) -> Result<String> {
        self.maybe(name)?
            .ok_or_else(|| format!("缺少 --{name}\n\n{USAGE}"))
    }

    fn flag(&mut self, name: &str) -> Result<bool> {
        match self.0.remove(name) {
            None => Ok(false),
            Some(values) if values.is_empty() => Ok(true),
            Some(_) => Err(format!("--{name} 不带值")),
        }
    }

    fn number(&mut self, name: &str, default: Option<u64>) -> Result<u64> {
        match (self.maybe(name)?, default) {
            (Some(value), _) => value
                .parse()
                .ok()
                .filter(|n| (1..=36_500).contains(n))
                .ok_or_else(|| format!("--{name} 不是合理的正整数")),
            (None, Some(default)) => Ok(default),
            (None, None) => Err(format!("缺少 --{name}")),
        }
    }

    /// 拼错的选项不能被悄悄忽略。
    fn finish(&self) -> Result<()> {
        match self.0.keys().next() {
            None => Ok(()),
            Some(name) => Err(format!("不认识的选项 --{name}")),
        }
    }
}

fn now_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .ok_or_else(|| "系统时钟不正确".into())
}

fn after_days(now: u64, days: u64) -> Result<u64> {
    days.checked_mul(DAY_MS)
        .and_then(|span| now.checked_add(span))
        .ok_or_else(|| "有效期过长".into())
}

fn read_file(path: &str, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("{path}: {e}"))?;
    if bytes.len() as u64 > limit {
        return Err(format!("{path}: 超过 {limit} 字节"));
    }
    Ok(bytes)
}

fn read_json<T: DeserializeOwned>(path: &str) -> Result<T> {
    serde_json::from_slice(&read_file(path, MAX_FEED_BYTES)?).map_err(|e| format!("{path}: {e}"))
}

/// 只新建，不覆盖：签过名的文件和私钥都不能被误写掉。
fn create(path: &str, bytes: &[u8], mode: u32) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
    #[cfg(not(unix))]
    let _ = mode;
    options
        .open(path)
        .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()))
        .map_err(|e| format!("{path}: {e}"))
}

fn write_json(path: &str, value: &impl Serialize) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_FEED_BYTES {
        return Err(format!("结果超过 worker 接受的 {MAX_FEED_BYTES} 字节"));
    }
    create(path, &bytes, 0o644)
}

fn write_draft(path: &str, envelope: Envelope) -> Result<()> {
    println!("{}", summary(&envelope)?);
    write_json(path, &envelope)
}

// ---------------------------------------------------------------- 密钥与签名

/// 返回公钥。私钥只写进 `path`。
fn keygen(path: &Path) -> Result<String> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let parent = std::fs::canonicalize(parent).map_err(|e| format!("输出目录：{e}"))?;
    if parent.ancestors().any(|dir| dir.join(".git").exists()) {
        return Err("拒绝把私钥写进 Git 工作区".into());
    }
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
    let key = SigningKey::from_bytes(&seed);
    let text = format!("{KEY_HEADER}\n{}\n", hex::encode(seed));
    create(
        path.to_str().ok_or("路径不是 UTF-8")?,
        text.as_bytes(),
        0o600,
    )?;
    Ok(hex::encode(key.verifying_key().to_bytes()))
}

/// 报错不带文件内容。
fn read_key(path: &str) -> Result<SigningKey> {
    let bytes = read_file(path, 4096)?;
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.trim_end().strip_prefix(KEY_HEADER))
        .and_then(|seed| decode_hex::<32>(seed.trim()))
        .map(|seed| SigningKey::from_bytes(&seed))
        .ok_or_else(|| format!("{path}: 不是 {KEY_HEADER} 私钥文件"))
}

enum Doc {
    Root(RootDoc),
    Manifest(ManifestDoc),
}

fn parse_doc(envelope: &Envelope) -> Result<Doc> {
    #[derive(serde::Deserialize)]
    struct Tag {
        schema: String,
    }
    let text = &envelope.payload;
    let bad = |e: serde_json::Error| format!("文档无法解析：{e}");
    let tag: Tag = serde_json::from_str(text).map_err(bad)?;
    match tag.schema.as_str() {
        ROOT_SCHEMA => {
            TrustRoot::parse(text).map_err(|e| e.to_string())?;
            Ok(Doc::Root(serde_json::from_str(text).map_err(bad)?))
        }
        MANIFEST_SCHEMA => Ok(Doc::Manifest(serde_json::from_str(text).map_err(bad)?)),
        _ => Err("不认识的文档类型".into()),
    }
}

fn payload_hash(envelope: &Envelope) -> String {
    hex::encode(Sha256::digest(envelope.payload.as_bytes()))
}

/// 签名人核对用。摘要应通过另一条渠道互相比对。
fn summary(envelope: &Envelope) -> Result<String> {
    let mut lines = Vec::new();
    match parse_doc(envelope)? {
        Doc::Root(doc) => {
            lines.push(format!(
                "信任根 v{}，到期 {}",
                doc.version,
                date(doc.expires_at_ms)
            ));
            for (name, keys, threshold) in [
                ("根密钥", &doc.root_keys, doc.root_threshold),
                ("发布密钥", &doc.release_keys, doc.release_threshold),
            ] {
                lines.push(format!("{name}：{} 把中需 {threshold} 把", keys.len()));
                lines.extend(keys.iter().map(|key| format!("  {key}")));
            }
        }
        Doc::Manifest(doc) => {
            lines.push(format!(
                "{} {}，序号 {}，签发 {}，到期 {}",
                doc.product,
                doc.version,
                doc.sequence,
                date(doc.issued_at_ms),
                date(doc.expires_at_ms)
            ));
            for artifact in &doc.artifacts {
                lines.push(format!("  {}", artifact.target));
                for file in &artifact.files {
                    let lean = match &file.lean_version {
                        Some(version) => format!("（Lean {version}）"),
                        None => String::new(),
                    };
                    lines.push(format!(
                        "    {}{lean} {} 字节 {}\n      {}",
                        file.role, file.size, file.sha256, file.url
                    ));
                }
            }
        }
    }
    lines.push(format!("内容 SHA-256：{}", payload_hash(envelope)));
    lines.push(format!("已有签名：{} 个", envelope.signatures.len()));
    // 文档由别人提供，不让控制字符改写签名人看到的内容。
    let text = lines.join("\n");
    Ok(text
        .chars()
        .map(|c| if c.is_control() && c != '\n' { '?' } else { c })
        .collect())
}

/// UTC 日期。
fn date(ms: u64) -> String {
    // Howard Hinnant 的 civil_from_days。
    let z = ms / DAY_MS + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

fn sign(mut envelope: Envelope, key: &SigningKey) -> Result<Envelope> {
    let public = hex::encode(key.verifying_key().to_bytes());
    let domain = match parse_doc(&envelope)? {
        Doc::Root(doc) => {
            if doc.release_keys.contains(&public) {
                return Err("发布密钥不能签信任根".into());
            }
            ROOT_DOMAIN
        }
        Doc::Manifest(_) => MANIFEST_DOMAIN,
    };
    let message = [domain, envelope.payload.as_bytes()].concat();
    envelope.signatures.retain(|entry| entry.key != public);
    envelope.signatures.push(KeySignature {
        key: public,
        sig: hex::encode(key.sign(&message).to_bytes()),
    });
    Ok(envelope)
}

/// 合并各签名人分别签好的同一份文档。
fn merge(parts: Vec<Envelope>) -> Result<Envelope> {
    let mut parts = parts.into_iter();
    let mut merged = parts.next().ok_or("缺少 --in")?;
    for part in parts {
        if part.payload != merged.payload {
            return Err("各文件的内容不同，不能合并签名".into());
        }
        for entry in part.signatures {
            if !merged.signatures.iter().any(|known| known.key == entry.key) {
                merged.signatures.push(entry);
            }
        }
    }
    Ok(merged)
}

// ---------------------------------------------------------------- 信任根

fn draft_root(doc: &RootDoc) -> Result<Envelope> {
    if doc.root_threshold < 2 {
        return Err("根密钥门限至少为 2，单独一把密钥丢失或泄露不应影响信任根".into());
    }
    let root: BTreeSet<_> = doc.root_keys.iter().collect();
    if doc.release_keys.iter().any(|key| root.contains(key)) {
        return Err("根密钥与发布密钥必须分开".into());
    }
    let payload = serde_json::to_string(doc).map_err(|e| e.to_string())?;
    TrustRoot::parse(&payload).map_err(|e| e.to_string())?;
    Ok(Envelope {
        payload,
        signatures: Vec::new(),
    })
}

/// 内置根没有上一版可以验证，但至少要证明根密钥确实可用。
fn self_signed(envelope: &Envelope) -> Result<TrustRoot> {
    let root = TrustRoot::parse(&envelope.payload).map_err(|e| e.to_string())?;
    root.root
        .verify("root", ROOT_DOMAIN, envelope)
        .map_err(|e| e.to_string())?;
    Ok(root)
}

fn read_root(path: &str) -> Result<TrustRoot> {
    self_signed(&read_json(path)?).map_err(|e| format!("{path}: {e}"))
}

/// 仍在使用的最老版本内置的根。
struct Embedded {
    payload: String,
    root: TrustRoot,
}

fn embedded_root(path: &str) -> Result<Embedded> {
    let envelope: Envelope = read_json(path)?;
    Ok(Embedded {
        root: self_signed(&envelope).map_err(|e| format!("{path}: {e}"))?,
        payload: envelope.payload,
    })
}

// ---------------------------------------------------------------- 清单与更新源

/// 发布新清单时需要延续的内容。
struct History {
    root: TrustRoot,
    roots: Vec<Envelope>,
    /// 链上每一版根的原文，新程序必须内置其中之一。
    payloads: Vec<String>,
    manifest: Option<ManifestDoc>,
}

fn history(options: &mut Options) -> Result<History> {
    let embedded = embedded_root(&options.one("embedded")?)?;
    let previous = match (options.maybe("previous")?, options.flag("first")?) {
        (Some(path), false) => Some(read_json(&path)?),
        (None, true) => None,
        _ => return Err("--previous 与 --first 必须且只能给一个".into()),
    };
    let mut added = Vec::new();
    for path in options.many("root") {
        added.push(read_json(&path)?);
    }
    extend(embedded, previous, added)
}

/// 核对上一份更新源（允许已过期），并接上新的信任根。
fn extend(embedded: Embedded, previous: Option<Feed>, added: Vec<Envelope>) -> Result<History> {
    let mut history = History {
        root: embedded.root,
        roots: Vec::new(),
        payloads: vec![embedded.payload],
        manifest: None,
    };
    let feed_text = |e: DocError| format!("当前更新源：{e}");
    if let Some(feed) = previous {
        history.push_roots(feed.roots)?;
        history
            .root
            .release
            .verify("manifest", MANIFEST_DOMAIN, &feed.manifest)
            .map_err(feed_text)?;
        match parse_doc(&feed.manifest)? {
            Doc::Manifest(doc) => history.manifest = Some(doc),
            Doc::Root(_) => return Err("当前更新源里没有清单".into()),
        }
    }
    history.push_roots(added)?;
    Ok(history)
}

impl History {
    /// 旧版 worker 要靠完整的链走到最新的根，所以每一版都必须接得上，也不得省略。
    fn push_roots(&mut self, roots: Vec<Envelope>) -> Result<()> {
        let (root, accepted) = self
            .root
            .advance(&roots)
            .map_err(|e| format!("信任根轮换：{e}"))?;
        if accepted.len() != roots.len() {
            return Err("信任根轮换：给出的根不比现有的新".into());
        }
        self.payloads
            .extend(roots.iter().map(|root| root.payload.clone()));
        self.root = root;
        self.roots.extend(roots);
        if self.roots.len() > MAX_ROOT_CHAIN {
            return Err("信任根链过长，worker 会拒绝".into());
        }
        Ok(())
    }
}

/// 由本地文件算出清单条目。文件里必须带有链上的信任根，否则装上后再也无法升级。
fn describe(target: &str, bytes: &[u8], url: &str, roots: &[String]) -> Result<ArtifactDoc> {
    let embeds = |root: &String| {
        let root = root.as_bytes();
        bytes.windows(root.len()).any(|window| window == root)
    };
    if !roots.iter().any(embeds) {
        return Err(format!(
            "{target}: 程序没有内置这条链上的信任根，构建时要设置 PMEV_UPDATE_ROOT_JSON"
        ));
    }
    Ok(ArtifactDoc {
        target: target.into(),
        files: vec![describe_file(target, WORKER_ROLE, bytes, url)?],
    })
}

fn describe_file(target: &str, role: &str, bytes: &[u8], url: &str) -> Result<FileDoc> {
    // 拿错平台的文件只有到了用户机器上才会发现。
    let magic: &[u8] = match target {
        _ if target.contains("linux") => b"\x7fELF",
        _ if target.contains("windows") => b"MZ",
        _ => b"",
    };
    if !bytes.starts_with(magic) {
        return Err(format!("{target}: {role} 不是这个平台的程序"));
    }
    Ok(FileDoc {
        role: role.into(),
        url: url.into(),
        size: bytes.len() as u64,
        sha256: hex::encode(Sha256::digest(bytes)),
        lean_version: None,
    })
}

fn add_component(
    artifacts: &mut [ArtifactDoc],
    target: &str,
    role: &str,
    lean: &str,
    bytes: &[u8],
    url: &str,
) -> Result<()> {
    if !COMPONENT_ROLES.contains(&role) {
        return Err(format!("未知附件 {role}"));
    }
    let artifact = artifacts
        .iter_mut()
        .find(|artifact| artifact.target == target)
        .ok_or_else(|| format!("{target}: 附件要与同目标的 --artifact 一起给出"))?;
    let mut file = describe_file(target, role, bytes, url)?;
    file.lean_version = Some(lean.into());
    artifact.files.push(file);
    Ok(())
}

fn check_artifacts(doc: &ManifestDoc) -> Result<()> {
    if doc.artifacts.is_empty() {
        return Err("清单没有任何制品".into());
    }
    for artifact in &doc.artifacts {
        if !TARGETS.contains(&artifact.target.as_str()) {
            return Err(format!("未知目标 {}", artifact.target));
        }
        doc.files(&artifact.target, false)
            .map_err(|e| format!("{}: {e}", artifact.target))?;
    }
    Ok(())
}

/// worker 拒绝序号变小、版本降低的清单；同一版本换制品会让各机器装上不同的程序。
fn check_succession(last: Option<&ManifestDoc>, next: &ManifestDoc) -> Result<()> {
    let parse = |text: &str| Version::parse(text).map_err(|e| format!("版本号 {text}：{e}"));
    let version = parse(&next.version)?;
    let Some(last) = last else {
        return Ok(());
    };
    if next.sequence <= last.sequence {
        return Err(format!(
            "序号必须递增：当前 {}，新清单 {}",
            last.sequence, next.sequence
        ));
    }
    if next.issued_at_ms < last.issued_at_ms {
        return Err("签发时间早于当前清单，请检查本机时钟".into());
    }
    let order = version.cmp_precedence(&parse(&last.version)?);
    let same = |a: &ManifestDoc, b: &ManifestDoc| contents(a) == contents(b);
    if order.is_lt() {
        return Err(format!(
            "不能从 {} 降到 {}；要撤回版本请发布更高的版本号",
            last.version, next.version
        ));
    }
    if order.is_eq() && !same(last, next) {
        return Err(format!("{} 已发布，不能再换制品", next.version));
    }
    // 少了附件，已有的节点会因为做不了正式档而退回旧版。
    let files = contents(next);
    for (target, role) in contents(last).into_keys() {
        let target_kept = next.artifacts.iter().any(|a| a.target == target);
        if target_kept && !files.contains_key(&(target.clone(), role.clone())) {
            return Err(format!("{target}: 上一版带有 {role}，这一版缺少"));
        }
    }
    Ok(())
}

/// 按目标和角色列出哈希与 Lean 版本。
fn contents(doc: &ManifestDoc) -> BTreeMap<(String, String), (String, Option<String>)> {
    let mut contents = BTreeMap::new();
    for artifact in &doc.artifacts {
        for file in &artifact.files {
            let hash = file.sha256.to_ascii_lowercase();
            contents.insert(
                (artifact.target.clone(), file.role.clone()),
                (hash, file.lean_version.clone()),
            );
        }
    }
    contents
}

fn draft_manifest(
    history: &History,
    version: &str,
    artifacts: Vec<ArtifactDoc>,
    now: u64,
    days: u64,
) -> Result<Envelope> {
    let last = history.manifest.as_ref();
    let doc = ManifestDoc {
        schema: MANIFEST_SCHEMA.into(),
        product: PRODUCT.into(),
        sequence: match last {
            Some(last) => last.sequence.checked_add(1).ok_or("序号溢出")?,
            None => 1,
        },
        version: version.into(),
        issued_at_ms: now,
        expires_at_ms: after_days(now, days)?,
        artifacts,
    };
    if doc.expires_at_ms - now > MAX_VALIDITY_MS {
        return Err(format!("清单有效期最长 {} 天", MAX_VALIDITY_MS / DAY_MS));
    }
    check_artifacts(&doc)?;
    check_succession(last, &doc)?;
    Ok(Envelope {
        payload: serde_json::to_string(&doc).map_err(|e| e.to_string())?,
        signatures: Vec::new(),
    })
}

fn assemble(history: History, manifest: Envelope, now: u64) -> Result<Feed> {
    let (doc, _) = open_manifest(&history.root, &manifest, now, now).map_err(|e| e.to_string())?;
    check_artifacts(&doc)?;
    check_succession(history.manifest.as_ref(), &doc)?;
    Ok(Feed {
        roots: history.roots,
        manifest,
    })
}

#[derive(Debug)]
struct Checked {
    root: TrustRoot,
    manifest: ManifestDoc,
}

/// 像刚装好的最老版本那样检查一遍。
fn check(embedded: &Embedded, feed: &Feed, now: u64) -> Result<Checked> {
    let (root, _) = embedded
        .root
        .advance(&feed.roots)
        .map_err(|e| e.to_string())?;
    let (manifest, _) =
        open_manifest(&root, &feed.manifest, now, now).map_err(|e| e.to_string())?;
    check_artifacts(&manifest)?;
    Ok(Checked { root, manifest })
}

/// 把已签名清单里的版本、地址和哈希填进安装脚本。
fn installer(template: &str, manifest: &ManifestDoc) -> Result<String> {
    let mut text = template.to_owned();
    let mut set = |name: &str, value: &str| -> Result<()> {
        // 值会进入 shell 双引号字符串。
        let safe = |c: char| c.is_ascii_alphanumeric() || "-._~:/?#[]@&'()*+,;=% ".contains(c);
        if !value.chars().all(safe) {
            return Err(format!("{name} 含有不能写进脚本的字符"));
        }
        let line = format!("\n{name}=\"\"\n");
        if text.matches(&line).count() != 1 {
            return Err(format!("安装脚本里没有唯一的空变量 {name}"));
        }
        text = text.replace(&line, &format!("\n{name}=\"{value}\"\n"));
        Ok(())
    };
    set("RELEASE_VERSION", &manifest.version)?;
    let mut found = false;
    for (arch, suffix) in [("x86_64", "X86_64"), ("aarch64", "AARCH64")] {
        // musl 静态链接，不挑发行版。
        let artifact = ["musl", "gnu"].iter().find_map(|libc| {
            let target = format!("{arch}-unknown-linux-{libc}");
            manifest.artifacts.iter().find(|a| a.target == target)
        });
        if let Some(artifact) = artifact {
            found = true;
            let mut total = 0u64;
            let mut components = Vec::new();
            for file in &artifact.files {
                total = total.saturating_add(file.size);
                // 空格用来分隔各附件。
                if file.url.contains(' ') {
                    return Err("下载地址含有不能写进脚本的字符".into());
                }
                if file.role == WORKER_ROLE {
                    set(&format!("RELEASE_URL_{suffix}"), &file.url)?;
                    set(&format!("RELEASE_SHA256_{suffix}"), &file.sha256)?;
                    continue;
                }
                let lean = file.lean_version.as_deref().unwrap_or_default();
                components.push(format!("{},{lean},{},{}", file.role, file.sha256, file.url));
            }
            set(&format!("RELEASE_BYTES_{suffix}"), &total.to_string())?;
            set(
                &format!("RELEASE_COMPONENTS_{suffix}"),
                &components.join(" "),
            )?;
        }
    }
    if !found {
        return Err("清单没有 Linux 制品".into());
    }
    Ok(text)
}

#[cfg(test)]
#[path = "release_tests.rs"]
mod tests;

//! `pm-verifier-v1` receipt signatures and their durable sidecar files.
//!
//! `mac = HMAC-SHA256(key, "pm-verifier-v1\n" || payload)`, where `payload` is
//! compact JSON with sorted keys. The Host authenticates the payload bytes, so a
//! stored receipt is returned as it was signed and never serialized again.
use hmac::{Hmac, Mac};
use pmev_contract::pm_v1::{
    is_formal_l1, is_valid_identifier, is_valid_secret, is_valid_sha256_hex, ProtocolError,
    Receipt, SignedReceipt, DRAFT_CAPABILITY,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

pub const SIGNING_DOMAIN: &[u8] = b"pm-verifier-v1\n";
const MAX_SIDECAR_BYTES: u64 = 65_536;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum SignerError {
    InvalidKey,
    InvalidKeyId,
    DuplicateKeyId,
    InvalidReceipt(ProtocolError),
    /// Draft verdicts never carry a signature.
    DraftNotSignable,
    /// A sidecar exists but cannot be trusted.
    Corrupt(&'static str),
    Io(&'static str, io::Error),
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey => f.write_str("receipt key must be at least 32 printable characters"),
            Self::InvalidKeyId => f.write_str("invalid receipt key id"),
            Self::DuplicateKeyId => f.write_str("receipt key ids must be distinct"),
            Self::InvalidReceipt(err) => write!(f, "refusing to sign: {err}"),
            Self::DraftNotSignable => f.write_str("draft verdicts are never signed"),
            Self::Corrupt(what) => write!(f, "corrupt signed receipt: {what}"),
            Self::Io(what, err) => write!(f, "{what}: {err}"),
        }
    }
}

impl std::error::Error for SignerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidReceipt(err) => Some(err),
            Self::Io(_, err) => Some(err),
            _ => None,
        }
    }
}

/// One HMAC key. The Host uses the bytes of the configured string, not a decoded
/// form of it.
#[derive(Clone)]
pub struct ReceiptKey {
    mac: Hmac<Sha256>,
    kid: Option<String>,
}

impl ReceiptKey {
    pub fn new(secret: &str, kid: Option<String>) -> Result<Self, SignerError> {
        if !is_valid_secret(secret) {
            return Err(SignerError::InvalidKey);
        }
        if !kid.as_deref().is_none_or(is_valid_identifier) {
            return Err(SignerError::InvalidKeyId);
        }
        let mac = Hmac::new_from_slice(secret.as_bytes()).map_err(|_| SignerError::InvalidKey)?;
        Ok(Self { mac, kid })
    }

    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    fn tag(&self, payload: &str) -> Hmac<Sha256> {
        let mut mac = self.mac.clone();
        mac.update(SIGNING_DOMAIN);
        mac.update(payload.as_bytes());
        mac
    }

    fn verifies(&self, payload: &str, tag: &[u8]) -> bool {
        self.tag(payload).verify_slice(tag).is_ok()
    }
}

impl fmt::Debug for ReceiptKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiptKey")
            .field("secret", &"[REDACTED]")
            .field("kid", &self.kid)
            .finish()
    }
}

/// Signs with one active key and still recognizes receipts signed with retired
/// ones. Lanes have separate keys, so each needs its own signer and state
/// directory.
#[derive(Debug)]
pub struct ReceiptSigner {
    dir: PathBuf,
    active: ReceiptKey,
    retired: Vec<ReceiptKey>,
}

impl ReceiptSigner {
    pub fn new(
        state_dir: &Path,
        active: ReceiptKey,
        retired: Vec<ReceiptKey>,
    ) -> Result<Self, SignerError> {
        for (index, key) in retired.iter().enumerate() {
            let mut others = retired[..index].iter().chain([&active]);
            if key.kid.is_some() && others.any(|other| other.kid == key.kid) {
                return Err(SignerError::DuplicateKeyId);
            }
        }
        Ok(Self {
            dir: state_dir.join("signed_receipts"),
            active,
            retired,
        })
    }

    /// Sign a receipt with the active key without storing it.
    pub fn sign(&self, receipt: &Receipt) -> Result<SignedReceipt, SignerError> {
        if receipt.capability == DRAFT_CAPABILITY {
            return Err(SignerError::DraftNotSignable);
        }
        receipt.validate().map_err(SignerError::InvalidReceipt)?;
        let payload = canonical_json(receipt)?;
        let mac = hex::encode(self.active.tag(&payload).finalize().into_bytes());
        Ok(SignedReceipt {
            payload,
            mac,
            kid: self.active.kid.clone(),
        })
    }

    /// Whether any known key signed exactly these payload bytes.
    pub fn verify(&self, signed: &SignedReceipt) -> bool {
        let Ok(tag) = hex::decode(&signed.mac) else {
            return false;
        };
        is_valid_sha256_hex(&signed.mac)
            && std::iter::once(&self.active)
                .chain(&self.retired)
                .any(|key| key.kid == signed.kid && key.verifies(&signed.payload, &tag))
    }

    /// Return the stored receipt for this verdict, or sign and store it. Call this
    /// inside the transaction that settles the job: a sidecar left behind by a
    /// transaction that was rolled back is replaced by the next verdict.
    pub fn issue(&self, receipt: &Receipt) -> Result<SignedReceipt, SignerError> {
        if let Ok(Some(existing)) = self.load(receipt) {
            return Ok(existing);
        }
        let signed = self.sign(receipt)?;
        self.persist(&signed)?;
        Ok(signed)
    }

    /// Store a receipt atomically and read it back. Replaces an earlier sidecar of
    /// the same request.
    pub fn persist(&self, signed: &SignedReceipt) -> Result<(), SignerError> {
        if !self.verify(signed) {
            return Err(SignerError::Corrupt("mac does not verify"));
        }
        let receipt = parse_payload(signed)?;
        let mut bytes = serde_json::to_vec(signed)
            .map_err(|err| SignerError::Io("serialize signed receipt", err.into()))?;
        bytes.push(b'\n');
        if bytes.len() as u64 > MAX_SIDECAR_BYTES {
            return Err(SignerError::Corrupt("sidecar exceeds the size limit"));
        }
        self.create_dir()?;
        let path = self.sidecar_path(&receipt.request_id);
        write_atomically(&path, &bytes)?;
        if read_sidecar(&path)?.as_deref() != Some(&bytes[..]) {
            return Err(SignerError::Corrupt(
                "read back differs from what was written",
            ));
        }
        Ok(())
    }

    /// Load the stored receipt of a settled job. The MAC is checked over the stored
    /// payload bytes and the content must equal the verdict on record.
    pub fn load(&self, expected: &Receipt) -> Result<Option<SignedReceipt>, SignerError> {
        let Some(bytes) = read_sidecar(&self.sidecar_path(&expected.request_id))? else {
            return Ok(None);
        };
        let signed: SignedReceipt =
            serde_json::from_slice(&bytes).map_err(|_| SignerError::Corrupt("not valid JSON"))?;
        if !self.verify(&signed) {
            return Err(SignerError::Corrupt("mac does not verify"));
        }
        if parse_payload(&signed)? != *expected {
            return Err(SignerError::Corrupt("differs from the recorded verdict"));
        }
        Ok(Some(signed))
    }

    /// Delete the sidecar of a pruned job. A missing file is not an error.
    pub fn remove(&self, request_id: &str) -> Result<(), SignerError> {
        match fs::remove_file(self.sidecar_path(request_id)) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => {
                Err(SignerError::Io("remove signed receipt", err))
            }
            _ => Ok(()),
        }
    }

    fn sidecar_path(&self, request_id: &str) -> PathBuf {
        let name = hex::encode(Sha256::digest(request_id.as_bytes()));
        self.dir.join(format!("{name}.json"))
    }

    fn create_dir(&self) -> Result<(), SignerError> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&self.dir)
            .map_err(|err| SignerError::Io("create receipt directory", err))?;
        let meta = fs::symlink_metadata(&self.dir)
            .map_err(|err| SignerError::Io("inspect receipt directory", err))?;
        if !meta.is_dir() {
            return Err(SignerError::Corrupt("receipt directory is a link"));
        }
        Ok(())
    }
}

/// Worker identity to put on a receipt. The Host accepts any worker for formal L1
/// jobs and only the configured one for every other lane.
pub fn receipt_worker_id<'a>(
    capability: &str,
    executing_worker: &'a str,
    canonical_worker: &'a str,
) -> &'a str {
    if is_formal_l1(capability) {
        executing_worker
    } else {
        canonical_worker
    }
}

/// Compact JSON with sorted keys. Going through a `BTreeMap` keeps the order even
/// if some dependency enables the `preserve_order` feature of `serde_json`.
fn canonical_json(receipt: &Receipt) -> Result<String, SignerError> {
    let to_io = |err: serde_json::Error| SignerError::Io("serialize receipt", err.into());
    let value = serde_json::to_value(receipt).map_err(to_io)?;
    let fields: BTreeMap<String, Value> = serde_json::from_value(value).map_err(to_io)?;
    serde_json::to_string(&fields).map_err(to_io)
}

fn parse_payload(signed: &SignedReceipt) -> Result<Receipt, SignerError> {
    let receipt: Receipt = serde_json::from_str(&signed.payload)
        .map_err(|_| SignerError::Corrupt("payload is not a receipt"))?;
    receipt.validate().map_err(SignerError::InvalidReceipt)?;
    Ok(receipt)
}

fn read_sidecar(path: &Path) -> Result<Option<Vec<u8>>, SignerError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    // Elsewhere there is no O_NOFOLLOW, so look at the entry itself first.
    #[cfg(not(unix))]
    if fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_file()) {
        return Err(SignerError::Corrupt("sidecar is not a regular file"));
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(err) if err.raw_os_error() == Some(libc::ELOOP) => {
            return Err(SignerError::Corrupt("sidecar is a symbolic link"));
        }
        Err(err) => return Err(SignerError::Io("open signed receipt", err)),
    };
    let meta = file
        .metadata()
        .map_err(|err| SignerError::Io("inspect signed receipt", err))?;
    if !meta.is_file() {
        return Err(SignerError::Corrupt("sidecar is not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_SIDECAR_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| SignerError::Io("read signed receipt", err))?;
    if bytes.len() as u64 > MAX_SIDECAR_BYTES {
        return Err(SignerError::Corrupt("sidecar exceeds the size limit"));
    }
    Ok(Some(bytes))
}

fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), SignerError> {
    let (temp, mut file) = create_temp(path)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = written.and_then(|()| fs::rename(&temp, path)) {
        let _ = fs::remove_file(&temp);
        return Err(SignerError::Io("write signed receipt", err));
    }
    // The rename is durable only once the directory is.
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        File::open(dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|err| SignerError::Io("sync receipt directory", err))?;
    }
    Ok(())
}

fn create_temp(path: &Path) -> Result<(PathBuf, File), SignerError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("receipt");
    let pid = std::process::id();
    let mut retries = 32u32;
    loop {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let temp = path.with_file_name(format!(".{name}.tmp-{pid}-{nanos}-{seq}"));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        match options.open(&temp) {
            Ok(file) => return Ok((temp, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && retries > 0 => retries -= 1,
            Err(err) => return Err(SignerError::Io("create temporary receipt", err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pmev_contract::pm_v1::{FailureClass, Outcome};

    const KEY: &str = "receipt-key-0123456789abcdef01234567";
    const OLD_KEY: &str = "retired-key-0123456789abcdef01234567";

    fn key(secret: &str, kid: &str) -> ReceiptKey {
        ReceiptKey::new(secret, Some(kid.into())).unwrap()
    }

    fn signer(dir: &Path) -> ReceiptSigner {
        ReceiptSigner::new(dir, key(KEY, "k1"), Vec::new()).unwrap()
    }

    fn receipt() -> Receipt {
        Receipt {
            schema_version: 1,
            request_id: "pmjob-0123456789abcdef0123456789abcdef".into(),
            project_id: "goldbach".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "0.1.0".into(),
            work_id: "n42".into(),
            work_version: 3,
            delivery_id: "vj_1".into(),
            capability: "lean4:l1".into(),
            environment_id: "lean436-mathlib".into(),
            content_sha256: "a".repeat(64),
            lease_id: "lease-000000000001a4f2".into(),
            worker_id: "draft-0123456789ab".into(),
            epoch: 1,
            attempt: 1,
            outcome: Outcome::Passed,
            failure_class: None,
            trusted: true,
            detail: None,
        }
    }

    #[test]
    fn payload_is_canonical_and_the_mac_matches_a_fixed_vector() {
        let dir = tempfile::tempdir().unwrap();
        let signed = signer(dir.path()).sign(&receipt()).unwrap();
        let expected = concat!(
            r#"{"attempt":1,"bench_id":"lean4-proof","capability":"lean4:l1","#,
            r#""content_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","#,
            r#""delivery_id":"vj_1","detail":null,"environment_id":"lean436-mathlib","epoch":1,"#,
            r#""failure_class":null,"lease_id":"lease-000000000001a4f2","manifest_version":"0.1.0","#,
            r#""outcome":"passed","project_id":"goldbach","#,
            r#""request_id":"pmjob-0123456789abcdef0123456789abcdef","schema_version":1,"#,
            r#""trusted":true,"work_id":"n42","work_version":3,"worker_id":"draft-0123456789ab"}"#,
        );
        assert_eq!(signed.payload, expected);
        assert_eq!(
            signed.mac,
            "da6c0ef7a2608267ae14163991ea6277b586ee82d130a5637493fc38958fa6e5"
        );
        assert_eq!(signed.kid.as_deref(), Some("k1"));
    }

    #[test]
    fn refuses_drafts_and_inconsistent_receipts() {
        let dir = tempfile::tempdir().unwrap();
        let signer = signer(dir.path());
        let mut draft = receipt();
        draft.capability = DRAFT_CAPABILITY.into();
        assert!(matches!(
            signer.sign(&draft),
            Err(SignerError::DraftNotSignable)
        ));
        let mut bad = receipt();
        bad.failure_class = Some(FailureClass::Timeout);
        assert!(matches!(
            signer.issue(&bad),
            Err(SignerError::InvalidReceipt(_))
        ));
        assert!(!dir.path().join("signed_receipts").exists());
    }

    #[test]
    fn rejects_weak_keys_and_ambiguous_key_ids() {
        for weak in [
            "",
            "short",
            &"x".repeat(31),
            &" ".repeat(40),
            &format!("pmt_{KEY}"),
        ] {
            assert!(matches!(
                ReceiptKey::new(weak, None),
                Err(SignerError::InvalidKey)
            ));
        }
        assert!(matches!(
            ReceiptKey::new(KEY, Some("a b".into())),
            Err(SignerError::InvalidKeyId)
        ));
        let dir = Path::new("unused");
        for retired in [
            vec![key(OLD_KEY, "k1")],
            vec![key(KEY, "k0"), key(OLD_KEY, "k0")],
        ] {
            assert!(matches!(
                ReceiptSigner::new(dir, key(KEY, "k1"), retired),
                Err(SignerError::DuplicateKeyId)
            ));
        }
    }

    #[test]
    fn debug_output_never_contains_a_key() {
        let signer =
            ReceiptSigner::new(Path::new("state"), key(KEY, "k1"), vec![key(OLD_KEY, "k0")])
                .unwrap();
        for text in [format!("{signer:?}"), format!("{signer:#?}")] {
            assert!(text.contains("[REDACTED]") && text.contains("k0"));
            assert!(!text.contains(KEY) && !text.contains(OLD_KEY));
            assert!(!text.contains("0123456789abcdef"));
        }
    }

    #[test]
    fn issue_is_idempotent_and_survives_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let old = ReceiptSigner::new(dir.path(), key(OLD_KEY, "k0"), Vec::new()).unwrap();
        let first = old.issue(&receipt()).unwrap();
        assert_eq!(old.issue(&receipt()).unwrap(), first);

        let rotated =
            ReceiptSigner::new(dir.path(), key(KEY, "k1"), vec![key(OLD_KEY, "k0")]).unwrap();
        assert_eq!(rotated.issue(&receipt()).unwrap(), first);
        assert_eq!(rotated.sign(&receipt()).unwrap().kid.as_deref(), Some("k1"));

        // Without the retired key the old receipt is unusable and gets replaced.
        let forgetful = signer(dir.path());
        assert!(matches!(
            forgetful.load(&receipt()),
            Err(SignerError::Corrupt(_))
        ));
        let replaced = forgetful.issue(&receipt()).unwrap();
        assert_eq!(replaced.kid.as_deref(), Some("k1"));
        assert_eq!(forgetful.load(&receipt()).unwrap(), Some(replaced));
    }

    #[test]
    fn load_detects_changed_files_and_changed_verdicts() {
        let dir = tempfile::tempdir().unwrap();
        let signer = signer(dir.path());
        let receipt = receipt();
        assert_eq!(signer.load(&receipt).unwrap(), None);
        let signed = signer.issue(&receipt).unwrap();
        let path = signer.sidecar_path(&receipt.request_id);

        let mut other = receipt.clone();
        other.attempt = 2;
        assert!(matches!(
            signer.load(&other),
            Err(SignerError::Corrupt("differs from the recorded verdict"))
        ));

        let mut forged = signed.clone();
        forged.payload = forged.payload.replace("\"attempt\":1", "\"attempt\":2");
        let mut unlabeled = signed.clone();
        unlabeled.kid = None;
        let mut upper = signed.clone();
        upper.mac = upper.mac.to_uppercase();
        for bad in [&forged, &unlabeled, &upper] {
            assert!(!signer.verify(bad));
            assert!(signer.persist(bad).is_err());
            fs::write(&path, serde_json::to_vec(bad).unwrap()).unwrap();
            assert!(matches!(
                signer.load(&receipt),
                Err(SignerError::Corrupt(_))
            ));
        }
        for bytes in [&b""[..], b"{}", b"null", &vec![b' '; 70_000]] {
            fs::write(&path, bytes).unwrap();
            assert!(matches!(
                signer.load(&receipt),
                Err(SignerError::Corrupt(_))
            ));
        }

        // Reformatting the payload keeps its meaning but not its MAC.
        let mut spaced = signed.clone();
        spaced.payload = spaced.payload.replace(",", ", ");
        assert!(!signer.verify(&spaced));

        signer.remove(&receipt.request_id).unwrap();
        signer.remove(&receipt.request_id).unwrap();
        assert_eq!(signer.load(&receipt).unwrap(), None);
    }

    #[test]
    fn leaves_no_temporary_files_and_hides_request_ids() {
        let dir = tempfile::tempdir().unwrap();
        let signer = signer(dir.path());
        let mut hostile = receipt();
        hostile.request_id = "..".into();
        signer.issue(&hostile).unwrap();
        signer.issue(&receipt()).unwrap();
        let names: Vec<_> = fs::read_dir(dir.path().join("signed_receipts"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names.len(), 2);
        assert!(names.iter().all(|n| n.len() == 69 && n.ends_with(".json")));
    }

    #[test]
    fn other_lanes_name_the_canonical_worker() {
        for (capability, expected) in [
            ("lean4:l1", "edge"),
            ("lean4:l1-glue", "edge"),
            ("lean4:l2", "center"),
            ("lean4:axioms", "center"),
            ("lean4:certificate", "center"),
            ("lean4:module-build", "center"),
        ] {
            assert_eq!(receipt_worker_id(capability, "edge", "center"), expected);
        }
    }

    #[cfg(unix)]
    #[test]
    fn unix_modes_links_and_fifos() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let dir = tempfile::tempdir().unwrap();
        let signer = signer(dir.path());
        let receipt = receipt();
        signer.issue(&receipt).unwrap();
        let path = signer.sidecar_path(&receipt.request_id);
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().unwrap()), 0o700);

        let copy = dir.path().join("copy.json");
        fs::rename(&path, &copy).unwrap();
        symlink(&copy, &path).unwrap();
        assert!(matches!(
            signer.load(&receipt),
            Err(SignerError::Corrupt("sidecar is a symbolic link"))
        ));
        fs::remove_file(&path).unwrap();
        // Must return at once instead of waiting for a writer.
        let status = std::process::Command::new("mkfifo").arg(&path).status();
        assert!(status.unwrap().success());
        assert!(matches!(
            signer.load(&receipt),
            Err(SignerError::Corrupt("sidecar is not a regular file"))
        ));
    }
}

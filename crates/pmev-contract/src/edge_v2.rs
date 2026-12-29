//! Edge protocol `pmev-edge-v2`: every JSON message exchanged between the
//! center (`pmev-server`) and volunteer nodes (`pmev-worker`).
//!
//! Transport conventions:
//!
//! - The bearer token travels in the `Authorization` header only and is checked
//!   before any body is parsed. `worker_id` in a body is a claim; the server must
//!   match it against the authenticated identity.
//! - `claim` answers `200` with a [`ClaimAssignment`], or `204` without a body
//!   when the long poll ends without work. `decline` answers `204`.
//! - `request_id` in every edge message is an opaque handle made by the server, the
//!   same way for real jobs and canaries. It is not the Host's `request_id` and
//!   cannot be looked up there, see decision D19 and [`is_valid_job_handle`].
//! - A lease is `claimed` until `start` succeeds and `started` afterwards. While it
//!   is only claimed, the node may fetch dependencies, renew and decline, and losing
//!   the lease costs no attempt. `start` must succeed before the first sandbox runs
//!   for the job. It charges `EdgeLease::attempt` once, and repeating it for the same
//!   lease succeeds again without charging twice.
//! - Before `start`, `submit-result` is refused with `not_started` and recorded
//!   nowhere. After it, `decline` is refused with `already_started`; a node that has
//!   to give up then submits an `infra_fault`.
//! - `submit-result` is `multipart/form-data`. The part [`PART_META`] holds a
//!   [`SubmitResultRequest`]; the parts it announces follow it.
//! - A certificate whose encoded form exceeds [`MAX_DIRECT_KPROOF_BYTES`] is sent
//!   beforehand through `kproof-chunk`, also multipart: [`PART_META`] holds a
//!   [`KproofChunkRequest`], followed by [`PART_CHUNK`] when it names a chunk. Then
//!   `submit-result` carries the metadata only. It is refused with
//!   `incomplete_upload` while chunks are missing.
//! - Every error answer carries an [`EdgeErrorBody`].
//!
//! Receivers must use [`EdgeMessage::decode`], which bounds the size, checks the
//! version and validates the content before returning a value.
use crate::{
    kproof_meta::MAX_KPROOF_BYTES,
    lane::valid_module_name,
    pm_v1::{
        is_valid_identifier, is_valid_lean_toolchain, is_valid_lease_id, FailureClass,
        ProtocolError, DRAFT_CAPABILITY, MAX_DETAIL_LEN, MAX_SIGNATURES, MAX_SIGNATURE_BYTES,
    },
    tier::MemoryTier,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fmt};

pub const EDGE_PROTOCOL_VERSION: u16 = 2;

pub const PATH_HEARTBEAT: &str = "/edge/v2/heartbeat";
pub const PATH_CLAIM: &str = "/edge/v2/claim";
pub const PATH_START: &str = "/edge/v2/start";
pub const PATH_RENEW: &str = "/edge/v2/renew";
pub const PATH_DECLINE: &str = "/edge/v2/decline";
pub const PATH_SUBMIT_RESULT: &str = "/edge/v2/submit-result";
pub const PATH_KPROOF_CHUNK: &str = "/edge/v2/kproof-chunk";
/// Optional transport, advertised on claims only. Older clients can always
/// continue using the ordinary multipart and chunk routes.
pub const PATH_KPROOF_UPLOAD_TICKET: &str = "/edge/v2/kproof-upload-ticket";
pub const PATH_KPROOF_UPLOAD_COMPLETE: &str = "/edge/v2/kproof-upload-complete";
pub const HEADER_KPROOF_UPLOAD: &str = "x-pmev-kproof-upload";
pub const KPROOF_UPLOAD_R2_PUT_V1: &str = "r2-put-v1";
pub const KPROOF_UPLOAD_SHA256_HEADER: &str = "x-amz-meta-sha256";
/// Claim transport capability, independent of upload support. Old workers do
/// not know how to keep private pack URLs and cached roots out of P2P.
pub const HEADER_PRIVATE_PACKS: &str = "x-pmev-private-packs";
pub const PRIVATE_PACKS_R2_GET_V1: &str = "r2-get-v1";

/// Optional claim filter. With no header both classes are eligible (legacy or single slot).
/// The offer still determines the lease and sandbox cap in either class.
pub const HEADER_MEMORY_CLASS: &str = "x-pmev-memory-class";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryClass {
    Split,
    Whole,
}

impl MemoryClass {
    pub const fn header(self) -> &'static str {
        match self {
            Self::Split => "split",
            Self::Whole => "whole",
        }
    }
}

/// Zero-breakage HTTP response header advertising accepted `.kproof` blob encodings
/// (avoids adding new JSON fields to `HeartbeatResponse`, which uses `deny_unknown_fields`).
pub const HEADER_ACCEPT_KPROOF_ENCODING: &str = "x-pmev-accept-kproof-encoding";
pub const ACCEPT_KPROOF_ENCODINGS_VALUE: &str = "identity, zstd, kproof_z2";
/// Heartbeat capacity reports are sent in an HTTP header after this opt-in is
/// advertised. The JSON heartbeat body stays compatible with older nodes.
pub const HEADER_ACCEPT_CAPACITY_REPORT: &str = "x-pmev-accept-capacity-report";
pub const ACCEPT_CAPACITY_REPORT_VALUE: &str = "v1";
pub const HEADER_CAPACITY_REPORT: &str = "x-pmev-capacity-report";
pub const MAX_CAPACITY_REPORT_BYTES: usize = 4 * 1024;
/// Minimum raw `.kproof` size (TCP IW10 crossing point) at which `KproofZ2` is enabled on WAN.
pub const KPROOF_Z2_MIN_BYTES: u64 = 32 * 1024;

/// Token-safe parser for `X-PMEV-Accept-Kproof-Encoding` CSV header values.
pub fn header_accepts_kproof_z2(value: &str) -> bool {
    value
        .split(',')
        .any(|tok| tok.trim().eq_ignore_ascii_case("kproof_z2"))
}

/// Multipart part names of `submit-result` and `kproof-chunk`.
pub const PART_META: &str = "meta";
pub const PART_KPROOF: &str = "kproof";
pub const PART_PUBLIC_OLEAN: &str = "public_olean";
pub const PART_CHUNK: &str = "chunk";

pub const HEARTBEAT_INTERVAL_SECS: u16 = 15;
pub const RENEW_INTERVAL_SECS: u16 = 30;
pub const MAX_CLAIM_WAIT_SECS: u8 = 25;
pub const MAX_CLAIM_TOOLCHAINS: usize = 8;

/// Added and evicted keys of one heartbeat together.
pub const MAX_DELTA_KEYS: usize = 4_096;
pub const MAX_BASELINE_FILTER_BYTES: usize = 768 * 1024;
pub const MAX_PACKS: usize = 1_024;
/// Ceiling enforced by `0.1.0` / `0.2.0` workers on `HeartbeatResponse.prewarm_packs`.
/// Servers must stay at or below this bound for workers older than `0.2.1`.
pub const LEGACY_MAX_PREWARM_PACKS: usize = 32;
pub const MAX_PREWARM_PACKS: usize = 64;
pub const MAX_PRECOMPILED_MODULES: usize = 4_096;
pub const MAX_SOURCE_MODULES: usize = 1_024;
pub const MAX_P2P_PEERS: usize = 16;
pub const MAX_P2P_PEER_ADDRS: usize = 8;
pub const MAX_PACK_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_PACK_MANIFEST_BYTES: u32 = 8 * 1024 * 1024;
/// Ceiling for one compressed source, and for its decompressed form. Receivers
/// must stop decompressing at this size. Leaves room for the largest payload
/// source, all of its signatures and the text wrapped around them.
pub const MAX_EDGE_SOURCE_BYTES: usize = 8 * 1024 * 1024;
/// A payload may name one constant per signature.
pub const MAX_TARGET_CONSTANTS: usize = MAX_SIGNATURES;
/// Twice the text of the largest legal set of signatures.
pub const MAX_FROZEN_SNIPPET_BYTES: usize = 2 * MAX_SIGNATURES * MAX_SIGNATURE_BYTES;
pub const MAX_MEMORY_SAMPLES: usize = 256;
pub const MAX_EDGE_TIMEOUT_SECS: u32 = 86_400;
/// `RLIMIT_FSIZE` ceiling of the sandbox.
pub const MAX_FSIZE_CAP_MB: u32 = 2_048;
/// Largest encoded `.kproof` sent within `submit-result`. Larger ones are sent in
/// chunks, up to [`MAX_KPROOF_BYTES`]. This is a transport limit only: the center
/// checks every certificate it receives in full, see decision D28.
pub const MAX_DIRECT_KPROOF_BYTES: u64 = 16 * 1024 * 1024;
/// Size of every chunk of the encoded certificate except the last.
pub const KPROOF_CHUNK_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_KPROOF_CHUNKS: u32 = (MAX_KPROOF_BYTES / KPROOF_CHUNK_BYTES) as u32;
pub const MAX_PUBLIC_OLEAN_BYTES: u64 = 16 * 1024 * 1024;
/// Size the kernel itself allows for a receipt. The file is not uploaded.
pub const MAX_LOCAL_RECEIPT_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_SUMMARY_NAMES: usize = 16;

/// Length of the byte range hashed for a cache custody proof.
pub const CUSTODY_SLICE_BYTES: u64 = 4_096;

const MAX_MEMORY_MB: u32 = 4 * 1024 * 1024;
const MAX_URL_BYTES: usize = 2_048;
const MODULE_BUILD_CAPABILITY: &str = "lean4:module-build";

fn check(ok: bool, message: &'static str) -> Result<(), ProtocolError> {
    if ok {
        Ok(())
    } else {
        Err(ProtocolError::new(message))
    }
}

/// `draft-` followed by 12 lowercase hexadecimal characters. The Host demotes
/// quarantined nodes by this exact form, see decision D8.
pub fn is_valid_edge_worker_id(value: &str) -> bool {
    value
        .strip_prefix("draft-")
        .is_some_and(|id| is_hex(id, 12))
}

pub const JOB_HANDLE_PREFIX: &str = "job-";
pub const JOB_HANDLE_HEX_LEN: usize = 48;

/// Form of the `request_id` in edge messages: `job-` and 48 lowercase hex.
pub fn is_valid_job_handle(value: &str) -> bool {
    value
        .strip_prefix(JOB_HANDLE_PREFIX)
        .is_some_and(|tag| is_hex(tag, JOB_HANDLE_HEX_LEN))
}

/// Worker identity of an access token: `draft-` plus the first 12 hex digits of
/// its SHA-256.
pub fn edge_worker_id(token: &str) -> String {
    let mut id = hex::encode(Sha256::digest(token.as_bytes()));
    id.truncate(12);
    format!("draft-{id}")
}

fn is_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Canonical padded base64, non-empty, decoding to at most `max` bytes.
fn is_base64(value: &str, max: usize) -> bool {
    if value.is_empty() || !value.len().is_multiple_of(4) {
        return false;
    }
    let body = value.trim_end_matches('=');
    let padding = value.len() - body.len();
    padding <= 2
        && value.len() / 4 * 3 - padding <= max
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// HTTPS, or plain HTTP to a literal loopback address. No user info.
fn is_valid_artifact_url(value: &str) -> bool {
    if value.len() > MAX_URL_BYTES || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    let (rest, needs_loopback) = match (
        value.strip_prefix("https://"),
        value.strip_prefix("http://"),
    ) {
        (Some(rest), _) => (rest, false),
        (_, Some(rest)) => (rest, true),
        _ => return false,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return false;
    }
    let loopback = ["127.0.0.1", "[::1]"].into_iter().any(|host| {
        authority
            .strip_prefix(host)
            .is_some_and(|port| port.is_empty() || port.starts_with(':'))
    });
    loopback || !needs_loopback
}

/// Quoted Lean names such as `«a b»` may contain spaces.
fn is_valid_constant_name(name: &str) -> bool {
    name.len() <= MAX_SIGNATURE_BYTES
        && !name.trim().is_empty()
        && !name.chars().any(char::is_control)
}

fn all_unique<'a>(names: impl IntoIterator<Item = &'a str>) -> bool {
    let mut seen = BTreeSet::new();
    names.into_iter().all(|name| seen.insert(name))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeCodecError {
    TooLarge {
        limit: usize,
    },
    UnsupportedVersion,
    /// Not JSON of the expected shape. The text never quotes the input.
    Malformed {
        line: usize,
        column: usize,
    },
    Invalid(ProtocolError),
}

const KPROOF_TOO_LARGE: &str = "kproof exceeds the size limit";

impl EdgeCodecError {
    /// The message is well formed but announces a certificate over
    /// [`MAX_KPROOF_BYTES`]. Answered with `payload_too_large`.
    pub fn is_kproof_too_large(&self) -> bool {
        matches!(self, Self::Invalid(err) if err.message == KPROOF_TOO_LARGE)
    }
}

impl fmt::Display for EdgeCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { limit } => write!(f, "edge message exceeds {limit} bytes"),
            Self::UnsupportedVersion => write!(f, "unsupported edge protocol version"),
            Self::Malformed { line, column } => {
                write!(f, "malformed edge message at line {line} column {column}")
            }
            Self::Invalid(err) => write!(f, "invalid edge message: {err}"),
        }
    }
}

impl std::error::Error for EdgeCodecError {}

pub trait EdgeMessage: Serialize + DeserializeOwned {
    /// Limit of the encoded JSON, enforced on both sides.
    const MAX_BYTES: usize;

    fn protocol_version(&self) -> u16;

    /// Check everything except the protocol version.
    fn validate(&self) -> Result<(), ProtocolError>;

    fn decode(bytes: &[u8]) -> Result<Self, EdgeCodecError> {
        if bytes.len() > Self::MAX_BYTES {
            return Err(EdgeCodecError::TooLarge {
                limit: Self::MAX_BYTES,
            });
        }
        #[derive(Deserialize)]
        struct Probe {
            protocol_version: u16,
        }
        let message: Self = serde_json::from_slice(bytes).map_err(|err| {
            // Another version may have other fields; report that as such.
            match serde_json::from_slice::<Probe>(bytes) {
                Ok(probe) if probe.protocol_version != EDGE_PROTOCOL_VERSION => {
                    EdgeCodecError::UnsupportedVersion
                }
                _ => EdgeCodecError::Malformed {
                    line: err.line(),
                    column: err.column(),
                },
            }
        })?;
        if message.protocol_version() != EDGE_PROTOCOL_VERSION {
            return Err(EdgeCodecError::UnsupportedVersion);
        }
        message.validate().map_err(EdgeCodecError::Invalid)?;
        Ok(message)
    }

    /// Validate and serialize, so a peer never receives what it would reject.
    fn encode(&self) -> Result<Vec<u8>, EdgeCodecError> {
        if self.protocol_version() != EDGE_PROTOCOL_VERSION {
            return Err(EdgeCodecError::UnsupportedVersion);
        }
        self.validate().map_err(EdgeCodecError::Invalid)?;
        let bytes = serde_json::to_vec(self).map_err(|_| {
            EdgeCodecError::Invalid(ProtocolError::new("message is not serializable"))
        })?;
        if bytes.len() > Self::MAX_BYTES {
            return Err(EdgeCodecError::TooLarge {
                limit: Self::MAX_BYTES,
            });
        }
        Ok(bytes)
    }
}

macro_rules! edge_message {
    ($name:ident, $max:expr, |$this:ident| $body:block) => {
        impl EdgeMessage for $name {
            const MAX_BYTES: usize = $max;

            fn protocol_version(&self) -> u16 {
                self.protocol_version
            }

            fn validate(&self) -> Result<(), ProtocolError> {
                let $this = self;
                $body
            }
        }
    };
}

// ---------------------------------------------------------------- heartbeat

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NatType {
    PublicV6,
    PublicV4,
    Cone,
    Symmetric,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustState {
    Probation,
    Active,
    HighTrust,
    Quarantined,
}

/// Slowly changing facts about a node. Sent with the first heartbeat, after a
/// change, and whenever the server sets `need_profile`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeProfile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub client_version: String,
    pub memory_tier: MemoryTier,
    pub total_ram_mb: u32,
    pub sandbox_cap_ram_mb: u32,
    pub zram_cap_mb: u32,
    pub cpu_logical_cores: u16,
    /// For example `CN-East-CT`; used to prefer nearby peers.
    pub isp_region_tag: String,
}

impl NodeProfile {
    fn validate(&self) -> Result<(), ProtocolError> {
        check(
            self.display_name.as_ref().is_none_or(|name| {
                (1..=64).contains(&name.len()) && !name.chars().any(char::is_control)
            }),
            "invalid display_name",
        )?;
        check(
            (1..=64).contains(&self.client_version.len())
                && self
                    .client_version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b)),
            "invalid client_version",
        )?;
        check(
            self.total_ram_mb <= MAX_MEMORY_MB
                && MemoryTier::from_total_ram_mb(self.total_ram_mb)
                    .is_some_and(|tier| self.memory_tier <= tier),
            "memory_tier exceeds installed memory",
        )?;
        // Volunteer machines keep half of their memory. The top tier is
        // dedicated hardware and only has to stay below the installed size.
        let cap = if self.memory_tier == MemoryTier::T4_128G {
            self.total_ram_mb
        } else {
            self.total_ram_mb / 2
        };
        check(
            (1..=cap).contains(&self.sandbox_cap_ram_mb),
            "sandbox_cap_ram_mb exceeds the host limit",
        )?;
        check(self.zram_cap_mb <= MAX_MEMORY_MB, "invalid zram_cap_mb")?;
        check(
            (1..=4_096).contains(&self.cpu_logical_cores),
            "invalid cpu_logical_cores",
        )?;
        check(
            self.isp_region_tag.len() <= 64 && is_valid_identifier(&self.isp_region_tag),
            "invalid isp_region_tag",
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P2pStatus {
    /// Ed25519 endpoint identifier, 64 lowercase hex. `None` disables P2P.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iroh_node_id: Option<String>,
    /// UDP port the opted-in node listens on for P2P uploads (D37).
    /// Must be `None` when P2P is disabled or download-only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    pub nat_type: NatType,
    pub uplink_kbps: u32,
    /// Self-imposed upload limit; at most a fifth of the uplink. Zero means the
    /// node only downloads.
    pub upload_limit_kbps: u32,
}

impl P2pStatus {
    fn validate(&self) -> Result<(), ProtocolError> {
        check(
            self.iroh_node_id.as_ref().is_none_or(|id| is_hex(id, 64)),
            "invalid iroh_node_id",
        )?;
        check(
            self.listen_port.is_none_or(|port| port != 0),
            "invalid listen_port",
        )?;
        check(
            self.iroh_node_id.is_some() || self.listen_port.is_none(),
            "listen_port requires iroh_node_id",
        )?;
        check(
            self.upload_limit_kbps > 0 || self.listen_port.is_none(),
            "listen_port requires upload_limit_kbps > 0",
        )?;
        check(
            self.upload_limit_kbps <= self.uplink_kbps / 5,
            "upload limit exceeds 20% of the uplink",
        )
    }
}

/// Whether `address` is a globally routable public unicast IP (RFC 6890 / D37 §3).
///
/// Rejects unspecified, loopback, private, link-local, CGNAT (`100.64.0.0/10`),
/// multicast, broadcast, documentation, benchmarking, reserved IPv4 blocks, and
/// non-global IPv6 ranges (ULA `fc00::/7`, link-local `fe80::/10`, multicast, etc.).
pub fn is_public_unicast_ip(address: std::net::IpAddr) -> bool {
    match address.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            let this_network = a == 0;
            let cgnat = a == 100 && (b & 0b1100_0000) == 64;
            let ietf_protocol = a == 192 && b == 0 && c == 0;
            let benchmarking = a == 198 && (b == 18 || b == 19);
            let reserved_or_broadcast = a >= 240;
            !(this_network
                || v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || cgnat
                || ietf_protocol
                || benchmarking
                || reserved_or_broadcast)
        }
        std::net::IpAddr::V6(v6) => {
            let [s0, s1, s2, ..] = v6.segments();
            let global_unicast_range = (s0 & 0xe000) == 0x2000;
            let documentation = s0 == 0x2001 && s1 == 0x0db8;
            let benchmarking = s0 == 0x2001 && s1 == 0x0002 && s2 == 0;
            let orchid = s0 == 0x2001 && ((s1 & 0xfff0) == 0x0010 || (s1 & 0xfff0) == 0x0020);
            global_unicast_range && !(documentation || benchmarking || orchid)
        }
    }
}

/// Full cache snapshot. The filter bytes are opaque here; the scheduler's digest
/// module defines and checks them. Fingerprints do not compress, so they are sent
/// uncompressed and the receiver has no decompression to bound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineDigest {
    /// Grows with every snapshot of the same incarnation.
    pub generation: u64,
    /// Last delta already folded into the filter.
    pub covers_seq: u64,
    pub filter_b64: String,
}

/// Cache changes since the previous heartbeat. A heartbeat with a baseline is
/// applied baseline first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheReport {
    /// Grows whenever the node restarts its delta sequence.
    pub incarnation: u64,
    /// Sequence number of the delta in this message, without gaps. Zero means the
    /// message carries no delta.
    pub delta_seq: u64,
    /// Pack and file keys as produced by [`module_key64`].
    #[serde(default)]
    pub delta_added: Vec<u64>,
    #[serde(default)]
    pub delta_evicted: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<BaselineDigest>,
}

impl CacheReport {
    fn validate(&self) -> Result<(), ProtocolError> {
        check(
            self.delta_added
                .len()
                .saturating_add(self.delta_evicted.len())
                <= MAX_DELTA_KEYS,
            "too many cache delta keys; send a baseline",
        )?;
        check(
            self.delta_seq != 0 || (self.delta_added.is_empty() && self.delta_evicted.is_empty()),
            "cache delta without a sequence number",
        )?;
        let added: BTreeSet<u64> = self.delta_added.iter().copied().collect();
        check(
            !self.delta_evicted.iter().any(|key| added.contains(key)),
            "cache key both added and evicted",
        )?;
        check(
            self.baseline
                .as_ref()
                .is_none_or(|b| is_base64(&b.filter_b64, MAX_BASELINE_FILTER_BYTES)),
            "invalid baseline filter",
        )
    }
}

/// Compact cache key: the first eight bytes of a 64 digit hex hash, little endian.
///
/// Two kinds of hashes are reported. A completely held pack is reported once by its
/// `bao_root` and its files are not listed; any other file is reported by its own
/// BLAKE3.
pub fn module_key64(hash: &str) -> Option<u64> {
    if !is_hex(hash, 64) {
        return None;
    }
    let high = u64::from_str_radix(hash.get(..16)?, 16).ok()?;
    Some(high.swap_bytes())
}

/// Asks a node to prove it holds one cached file. The expected digest is
/// `BLAKE3(nonce || file[byte_offset .. min(byte_offset + 4096, len)])`, with
/// `nonce` being the 32 decoded bytes. The issuer keeps `byte_offset < len`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyChallenge {
    /// BLAKE3 of the uncompressed file, which is its key in the local store. A
    /// module consists of several files, so a module key would be ambiguous.
    pub file_blake3: String,
    pub byte_offset: u64,
    /// 64 lowercase hex characters, never reused. Also identifies the challenge.
    pub nonce: String,
}

impl CustodyChallenge {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        check(is_hex(&self.file_blake3, 64), "invalid custody file_blake3")?;
        check(is_hex(&self.nonce, 64), "invalid custody nonce")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyResponse {
    /// Nonce of the challenge being answered.
    pub nonce: String,
    /// `None` states that the file is no longer cached.
    pub digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub free_ram_mb: u32,
    pub sandbox_slots_free: u16,
    pub p2p: P2pStatus,
    pub cache: CacheReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<NodeProfile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_response: Option<CustodyResponse>,
    /// Current pack trust root version held by the node, when configured (O1 / D42).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_root_version: Option<u64>,
}

edge_message!(HeartbeatRequest, 2 * 1024 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    check(m.free_ram_mb <= MAX_MEMORY_MB, "invalid free_ram_mb")?;
    check(m.sandbox_slots_free <= 1_024, "invalid sandbox_slots_free")?;
    m.p2p.validate()?;
    m.cache.validate()?;
    if let Some(profile) = &m.profile {
        profile.validate()?;
    }
    check(
        m.custody_response.as_ref().is_none_or(|r| {
            is_hex(&r.nonce, 64) && r.digest.as_ref().is_none_or(|d| is_hex(d, 64))
        }),
        "invalid custody_response",
    )?;
    check(
        m.trust_root_version.is_none_or(|v| v >= 1),
        "trust_root_version must be >= 1",
    )
});

/// Optional, negotiated capacity extension carried on the heartbeat request
/// header so older strict JSON decoders continue to accept the base message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityReport {
    /// The worker's configured slot ceiling before CPU and runtime limits.
    pub configured_slots: u16,
    /// Slots the running worker can actually schedule concurrently.
    pub effective_slots: u16,
    /// Locally running tasks at the same snapshot as `available_slots`.
    pub active_slots: u16,
    /// Slots currently free under the same local admission and memory budget.
    pub available_slots: u16,
    /// Capabilities the engine can execute now.
    pub capabilities: BTreeSet<String>,
    /// Ready Lean toolchains, in the same format as [`ClaimRequest::toolchains`].
    pub toolchains: BTreeSet<String>,
    /// Whether the worker can use negotiated private-pack grants.
    pub private_packs: bool,
    /// Why local capacity is zero or available (`ok` when available).
    pub capacity_reason: String,
}

impl CapacityReport {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        check(
            (1..=1_024).contains(&self.configured_slots)
                && (1..=1_024).contains(&self.effective_slots)
                && self.effective_slots <= self.configured_slots
                && self.active_slots <= self.effective_slots
                && self.available_slots <= self.effective_slots - self.active_slots,
            "invalid capacity slots",
        )?;
        check(
            self.capabilities.len() <= 16
                && self.capabilities.iter().all(|c| is_valid_identifier(c)),
            "invalid capacity capabilities",
        )?;
        check(
            self.toolchains.len() <= MAX_CLAIM_TOOLCHAINS
                && self.toolchains.iter().all(|t| is_valid_lean_toolchain(t)),
            "invalid capacity toolchains",
        )?;
        check(
            !self.capacity_reason.is_empty()
                && self.capacity_reason.len() <= 64
                && is_valid_identifier(&self.capacity_reason),
            "invalid capacity reason",
        )
    }
}

/// Canonical URL for the signed trust root rotation document of `version`.
pub fn trust_root_rotation_url(base_url: &str, version: u64) -> String {
    format!("{}/v{version}.pmroot", base_url.trim_end_matches('/'))
}

fn is_valid_trust_root_base_url(value: &str) -> bool {
    is_valid_artifact_url(value) && !value.contains(['?', '#'])
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Carries no reputation: a change would reveal afterwards which job was a canary.
pub struct HeartbeatResponse {
    pub protocol_version: u16,
    /// Finish running work and claim nothing new.
    pub drain: bool,
    pub next_heartbeat_secs: u16,
    pub need_profile: bool,
    pub need_baseline: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody_challenge: Option<CustodyChallenge>,
    /// Packs worth fetching while idle.
    #[serde(default)]
    pub prewarm_packs: Vec<PackRef>,
    /// Minimum pack trust root version required by the center (O1 / D42).
    /// A node holding a lower version must rotate or stop accepting pack jobs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_trust_root_version: Option<u64>,
    /// Base URL where signed rotation documents (`v<N>.pmroot`) can be fetched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_root_base_url: Option<String>,
}

edge_message!(HeartbeatResponse, 1024 * 1024, |m| {
    check(
        (1..=300).contains(&m.next_heartbeat_secs),
        "invalid next_heartbeat_secs",
    )?;
    if let Some(challenge) = &m.custody_challenge {
        challenge.validate()?;
    }
    check(
        m.prewarm_packs.len() <= MAX_PREWARM_PACKS,
        "too many prewarm packs",
    )?;
    validate_packs(&m.prewarm_packs)?;
    check(
        m.min_trust_root_version.is_none_or(|v| v >= 1),
        "min_trust_root_version must be >= 1",
    )?;
    check(
        m.trust_root_base_url
            .as_deref()
            .is_none_or(is_valid_trust_root_base_url),
        "invalid trust_root_base_url",
    )?;
    check(
        m.trust_root_base_url.is_none() || m.min_trust_root_version.is_some(),
        "trust_root_base_url requires min_trust_root_version",
    )
});

// -------------------------------------------------------------------- claim

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub wait_secs: u8,
    pub memory_tier: MemoryTier,
    pub free_ram_mb: u32,
    pub capabilities: BTreeSet<String>,
    /// Lean toolchains installed and ready to run, in the form of
    /// [`ExecutionSpec::toolchain`]. The node is given no job that needs another.
    pub toolchains: BTreeSet<String>,
}

edge_message!(ClaimRequest, 16 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    check(m.wait_secs <= MAX_CLAIM_WAIT_SECS, "invalid wait_secs")?;
    check(m.free_ram_mb <= MAX_MEMORY_MB, "invalid free_ram_mb")?;
    check(
        (1..=16).contains(&m.capabilities.len())
            && m.capabilities.iter().all(|c| is_valid_identifier(c)),
        "invalid capabilities",
    )?;
    check(
        (1..=MAX_CLAIM_TOOLCHAINS).contains(&m.toolchains.len())
            && m.toolchains.iter().all(|t| is_valid_lean_toolchain(t)),
        "invalid toolchains",
    )
});

/// Identifies one execution of one job. All four fields must match the lease on
/// record, otherwise the message is stale.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRef {
    pub lease_id: String,
    /// Opaque handle, not the Host's identifier.
    pub request_id: String,
    pub epoch: u64,
    pub attempt: u32,
}

impl LeaseRef {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        check(is_valid_lease_id(&self.lease_id), "invalid lease_id")?;
        check(is_valid_job_handle(&self.request_id), "invalid request_id")?;
        check(self.epoch >= 1, "epoch must be >= 1")?;
        check(self.attempt >= 1, "attempt must be >= 1")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeLease {
    pub lease_id: String,
    /// Opaque handle, not the Host's identifier.
    pub request_id: String,
    /// Always 1 on the wire, like `attempt`. The real numbers would tell a node
    /// whether a job ran before and so help to spot canaries, see decision D29. The
    /// server finds them by `lease_id`.
    pub epoch: u64,
    pub attempt: u32,
    pub expires_at_ms: u64,
}

impl EdgeLease {
    pub fn lease_ref(&self) -> LeaseRef {
        LeaseRef {
            lease_id: self.lease_id.clone(),
            request_id: self.request_id.clone(),
            epoch: self.epoch,
            attempt: self.attempt,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryMode {
    /// Diagnostics only; no certificate is exported.
    DraftDiagnostics,
    /// Upload the certificate, in chunks above [`MAX_DIRECT_KPROOF_BYTES`]. The name
    /// predates decision D28.
    #[serde(rename = "kproof_upload_under_16mb")]
    KproofUploadUnder16Mb,
    /// Verify locally and send only a receipt, whatever the certificate size.
    QuorumReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionSpec {
    pub capability: String,
    /// Environment of the request, for reporting. The center has already mapped it to
    /// exact packs; manifests do not mention it, so there is nothing to compare.
    pub environment_id: String,
    /// Must equal the toolchain of every pack manifest used for the job.
    pub toolchain: String,
    pub allow_sorry: bool,
    pub memory_cap_mb: u32,
    pub zram_cap_mb: u32,
    pub fsize_cap_mb: u32,
    pub timeout_secs: u32,
    pub max_heartbeats: u64,
    pub delivery_mode: DeliveryMode,
}

impl ExecutionSpec {
    fn validate(&self) -> Result<(), ProtocolError> {
        let draft = self.capability == DRAFT_CAPABILITY;
        check(is_valid_identifier(&self.capability), "invalid capability")?;
        check(
            is_valid_identifier(&self.environment_id),
            "invalid environment_id",
        )?;
        check(
            is_valid_lean_toolchain(&self.toolchain),
            "invalid toolchain",
        )?;
        check(draft || !self.allow_sorry, "allow_sorry outside a draft")?;
        check(
            draft == (self.delivery_mode == DeliveryMode::DraftDiagnostics),
            "delivery_mode does not fit the capability",
        )?;
        check(
            (256..=MAX_MEMORY_MB).contains(&self.memory_cap_mb)
                && self.zram_cap_mb <= MAX_MEMORY_MB,
            "invalid memory cap",
        )?;
        check(
            (1..=MAX_FSIZE_CAP_MB).contains(&self.fsize_cap_mb),
            "invalid fsize_cap_mb",
        )?;
        check(
            (1..=MAX_EDGE_TIMEOUT_SECS).contains(&self.timeout_secs),
            "invalid timeout_secs",
        )?;
        // Lean reads zero as unlimited.
        check(self.max_heartbeats >= 1, "max_heartbeats must be >= 1")
    }
}

/// Where to fetch a pack. Nothing here is a trust decision: the signed manifest
/// (`.ltoc`) names the pack, its Bao root, its toolchain, and every file
/// of every module together with the module layout.
///
/// A node checks in this order and reports an environment fault at the first
/// mismatch, see decision D13:
///
/// 1. download the manifest, stopping at `manifest_size` bytes;
/// 2. verify its signatures against the trust root;
/// 3. compare `pack_id`, `bao_root` and `size` with this reference and the
///    toolchain with [`ExecutionSpec::toolchain`], and find the needed modules;
/// 4. only then download the pack, verifying each 16 KiB group.
///
/// A correctly signed pack other than the one named here is refused as well.
/// Candidate P2P peer for a pack, handed out only to opted-in authenticated nodes (D37).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P2pPeer {
    /// Ed25519 endpoint identifier, 64 lowercase hex.
    pub node_id: String,
    /// Direct UDP socket addresses (`ip:port` or `[ipv6]:port`), derived by the server
    /// from the authenticated connection and the peer's reported `listen_port`.
    pub addrs: Vec<String>,
}

impl P2pPeer {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        check(is_hex(&self.node_id, 64), "invalid p2p_peers")?;
        check(
            (1..=MAX_P2P_PEER_ADDRS).contains(&self.addrs.len()),
            "invalid p2p_peers",
        )?;
        let mut seen = BTreeSet::new();
        for addr in &self.addrs {
            check(
                addr.len() <= 64 && seen.insert(addr.as_str()),
                "invalid p2p_peers",
            )?;
            let parsed = addr
                .parse::<std::net::SocketAddr>()
                .map_err(|_| ProtocolError::new("invalid p2p_peers"))?;
            check(parsed.port() != 0, "invalid p2p_peers")?;
        }
        Ok(())
    }

    pub fn socket_addrs(&self) -> Vec<std::net::SocketAddr> {
        self.addrs
            .iter()
            .filter_map(|addr| addr.parse::<std::net::SocketAddr>().ok())
            .filter(|addr| addr.port() != 0)
            .collect()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackRef {
    pub pack_id: String,
    pub bao_root: String,
    pub size: u64,
    pub r2_url: String,
    pub manifest_url: String,
    pub manifest_size: u32,
    /// Bao hash tree of the pack.
    pub outboard_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dictionary_url: Option<String>,
    #[serde(default)]
    pub p2p_peers: Vec<P2pPeer>,
}

// Presigned URLs are temporary bearer credentials. Even a malformed URL may
// carry a credential. Do not try to redact it by parsing it.
impl fmt::Debug for PackRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackRef")
            .field("pack_id", &self.pack_id)
            .field("bao_root", &self.bao_root)
            .field("size", &self.size)
            .field("manifest_size", &self.manifest_size)
            .finish_non_exhaustive()
    }
}

impl PackRef {
    fn validate(&self) -> Result<(), ProtocolError> {
        check(is_valid_identifier(&self.pack_id), "invalid pack_id")?;
        check(is_hex(&self.bao_root, 64), "invalid pack bao_root")?;
        check(
            (1..=MAX_PACK_BYTES).contains(&self.size)
                && (1..=MAX_PACK_MANIFEST_BYTES).contains(&self.manifest_size),
            "invalid pack size",
        )?;
        check(
            [&self.r2_url, &self.manifest_url, &self.outboard_url]
                .into_iter()
                .chain(&self.dictionary_url)
                .all(|url| is_valid_artifact_url(url)),
            "invalid pack url",
        )?;
        validate_peers(&self.p2p_peers)
    }
}

fn validate_peers(peers: &[P2pPeer]) -> Result<(), ProtocolError> {
    check(peers.len() <= MAX_P2P_PEERS, "invalid p2p_peers")?;
    let mut seen_ids = BTreeSet::new();
    for peer in peers {
        peer.validate()?;
        check(seen_ids.insert(peer.node_id.as_str()), "invalid p2p_peers")?;
    }
    Ok(())
}

fn validate_packs(packs: &[PackRef]) -> Result<(), ProtocolError> {
    check(packs.len() <= MAX_PACKS, "too many packs")?;
    check(
        all_unique(packs.iter().map(|p| p.pack_id.as_str())),
        "duplicate pack_id",
    )?;
    packs.iter().try_for_each(PackRef::validate)
}

/// A dependency delivered compiled. Which files it consists of, and whether it has
/// `.olean.server` and `.olean.private` sidecars, comes only from the signed pack
/// manifest. A node that cannot obtain all listed files reports an environment
/// fault, see decision D7.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrecompiledModule {
    pub module: String,
    /// Pack containing the module. Several modules may name the same pack.
    pub pack: PackRef,
}

impl PrecompiledModule {
    fn validate(&self) -> Result<(), ProtocolError> {
        check(valid_module_name(&self.module), "invalid module name")?;
        self.pack.validate()
    }
}

/// A dependency cheaper to compile than to download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceModule {
    pub module: String,
    pub source_zst_b64: String,
    pub expected_public_olean_blake3: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyPlan {
    #[serde(default)]
    pub base_packs: Vec<PackRef>,
    #[serde(default)]
    pub precompiled_modules: Vec<PrecompiledModule>,
    /// Ordered so that each module only imports earlier ones.
    #[serde(default)]
    pub compile_from_source_modules: Vec<SourceModule>,
}

impl DependencyPlan {
    fn validate(&self) -> Result<(), ProtocolError> {
        validate_packs(&self.base_packs)?;
        check(
            self.precompiled_modules.len() <= MAX_PRECOMPILED_MODULES
                && self.compile_from_source_modules.len() <= MAX_SOURCE_MODULES,
            "too many dependency modules",
        )?;
        self.precompiled_modules
            .iter()
            .try_for_each(PrecompiledModule::validate)?;
        for module in &self.compile_from_source_modules {
            check(valid_module_name(&module.module), "invalid module name")?;
            check(
                is_base64(&module.source_zst_b64, MAX_EDGE_SOURCE_BYTES),
                "invalid module source",
            )?;
            check(
                is_hex(&module.expected_public_olean_blake3, 64),
                "invalid expected_public_olean_blake3",
            )?;
        }
        let precompiled = self.precompiled_modules.iter().map(|m| m.module.as_str());
        let sources = self
            .compile_from_source_modules
            .iter()
            .map(|m| m.module.as_str());
        check(
            all_unique(precompiled.chain(sources)),
            "duplicate dependency module",
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetPayload {
    pub assembled_lean_source_zst_b64: String,
    /// Module name to compile the source under, when the job fixes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_module: Option<String>,
    /// Distinct names to check, one per signature. Empty for module builds.
    pub target_constants: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen_type_check_snippet: Option<String>,
}

impl TargetPayload {
    fn validate(&self, capability: &str) -> Result<(), ProtocolError> {
        check(
            is_base64(&self.assembled_lean_source_zst_b64, MAX_EDGE_SOURCE_BYTES),
            "invalid target source",
        )?;
        check(
            self.target_module.as_deref().is_none_or(valid_module_name),
            "invalid target_module",
        )?;
        check(
            self.target_constants.len() <= MAX_TARGET_CONSTANTS
                && self
                    .target_constants
                    .iter()
                    .all(|c| is_valid_constant_name(c))
                && all_unique(self.target_constants.iter().map(String::as_str)),
            "invalid target_constants",
        )?;
        // A module build proves no theorem, and a draft may lack a named one.
        // Everything else must say what it proves.
        let targets_ok = match capability {
            DRAFT_CAPABILITY => true,
            MODULE_BUILD_CAPABILITY => {
                self.target_constants.is_empty() && self.target_module.is_some()
            }
            _ => !self.target_constants.is_empty(),
        };
        check(targets_ok, "target_constants do not fit the capability")?;
        check(
            self.frozen_type_check_snippet
                .as_ref()
                .is_none_or(|s| s.len() <= MAX_FROZEN_SNIPPET_BYTES && !s.contains('\0')),
            "invalid frozen_type_check_snippet",
        )
    }
}

/// Successful answer to a claim. Canary jobs use exactly this shape; nothing in it
/// may tell them apart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimAssignment {
    pub protocol_version: u16,
    pub lease: EdgeLease,
    pub execution_spec: ExecutionSpec,
    pub dependency_plan: DependencyPlan,
    pub target_payload: TargetPayload,
}

// Text fields can grow sixfold through JSON escapes.
edge_message!(ClaimAssignment, 64 * 1024 * 1024, |m| {
    m.lease.lease_ref().validate()?;
    check(
        m.lease.epoch == 1 && m.lease.attempt == 1,
        "epoch and attempt sent to a node must be 1",
    )?;
    check(m.lease.expires_at_ms >= 1, "invalid expires_at_ms")?;
    m.execution_spec.validate()?;
    m.dependency_plan.validate()?;
    m.target_payload.validate(&m.execution_spec.capability)
});

// -------------------------------------------------- start, renew and decline

/// Sent right before the first sandbox of the job runs. Safe to repeat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub lease: LeaseRef,
}

edge_message!(StartRequest, 16 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    m.lease.validate()
});

/// Permission to run. Any other answer, or none, means the node must not start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartResponse {
    pub protocol_version: u16,
    pub expires_at_ms: u64,
}

edge_message!(StartResponse, 16 * 1024, |m| {
    check(m.expires_at_ms >= 1, "invalid expires_at_ms")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionPhase {
    /// The only phase allowed before `start`.
    FetchingDeps,
    CompilingLocalDeps,
    ElaboratingTarget,
    ExportingKproof,
    /// Local streaming check of a certificate too large to upload.
    VerifyingKproof,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub lease: LeaseRef,
    pub phase: ExecutionPhase,
    pub rss_mb: u32,
    pub zram_used_mb: u32,
    /// Percentage from `/proc/pressure/memory`; zero where unavailable.
    pub psi_some_avg10: f64,
}

edge_message!(RenewRequest, 16 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    m.lease.validate()?;
    check(
        m.rss_mb <= MAX_MEMORY_MB && m.zram_used_mb <= MAX_MEMORY_MB,
        "invalid memory telemetry",
    )?;
    check(
        (0.0..=100.0).contains(&m.psi_some_avg10),
        "invalid psi_some_avg10",
    )
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewResponse {
    pub protocol_version: u16,
    pub expires_at_ms: u64,
    /// Stop the job; its result is no longer wanted.
    pub cancel: bool,
}

edge_message!(RenewResponse, 16 * 1024, |m| {
    check(m.expires_at_ms >= 1, "invalid expires_at_ms")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclineReason {
    InsufficientMemory,
    InsufficientDisk,
    DependencyUnavailable,
    UnsupportedEnvironment,
    /// The owner started using the machine.
    HostBusy,
    ShuttingDown,
}

/// Gives a lease back before `start`. It consumes no attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclineRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub lease: LeaseRef,
    pub reason: DeclineReason,
}

edge_message!(DeclineRequest, 16 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    m.lease.validate()
});

// ------------------------------------------------------------ submit-result

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailedReport {
    /// Redacted compiler output, see [`crate::pm_v1::sanitize_detail`].
    pub diagnostics: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OomTrigger {
    MemoryMax,
    PsiThrash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemorySample {
    /// Milliseconds since the sandbox started.
    pub at_ms: u64,
    pub rss_mb: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OomReport {
    pub trigger: OomTrigger,
    pub peak_rss_mb: u32,
    pub peak_zram_mb: u32,
    pub samples: Vec<MemorySample>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InfraFaultReport {
    /// Never `proof_rejected`. Runaway memory growth and oversized output are
    /// `resource_limit`, see decision D12.
    pub failure_class: FailureClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftPassedReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlobEncoding {
    Identity,
    Zstd,
    /// Blocked streaming columnar `KPZ2\x02` wrapped inside one `zstd -1` stream.
    KproofZ2,
}

/// Announces the multipart part [`PART_KPROOF`], or an upload in chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KproofReport {
    /// Digest and size of the uncompressed certificate. The receiver must stop
    /// decompressing at `kproof_size_bytes`.
    pub kproof_sha256: String,
    pub kproof_size_bytes: u64,
    pub encoding: BlobEncoding,
    pub encoded_size_bytes: u64,
}

impl KproofReport {
    /// Whether the certificate goes through `kproof-chunk` instead of being a part
    /// of `submit-result`.
    pub fn is_chunked(&self) -> bool {
        self.encoded_size_bytes > MAX_DIRECT_KPROOF_BYTES
    }

    /// Number of chunks of the encoded certificate, at most [`MAX_KPROOF_CHUNKS`]
    /// for a valid report.
    pub fn chunk_count(&self) -> u32 {
        u32::try_from(self.encoded_size_bytes.div_ceil(KPROOF_CHUNK_BYTES)).unwrap_or(u32::MAX)
    }

    /// Length of one chunk, `None` past the end. It starts at
    /// `index * KPROOF_CHUNK_BYTES`.
    pub fn chunk_len(&self, index: u32) -> Option<u64> {
        let start = u64::from(index) * KPROOF_CHUNK_BYTES;
        let rest = self.encoded_size_bytes.checked_sub(start)?;
        (rest > 0).then(|| rest.min(KPROOF_CHUNK_BYTES))
    }

    fn validate(&self) -> Result<(), ProtocolError> {
        check(is_hex(&self.kproof_sha256, 64), "invalid kproof_sha256")?;
        check(
            self.kproof_size_bytes >= 1 && self.encoded_size_bytes >= 1,
            "empty kproof",
        )?;
        check(
            self.encoding != BlobEncoding::Identity
                || self.encoded_size_bytes == self.kproof_size_bytes,
            "identity encoding changes no size",
        )?;
        // Last, so that nothing else is wrong when this is reported.
        check(
            self.kproof_size_bytes <= MAX_KPROOF_BYTES
                && self.encoded_size_bytes <= MAX_KPROOF_BYTES,
            KPROOF_TOO_LARGE,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalVerdict {
    Verified,
    /// Always the case on an `.olean` base.
    TaintedVerified,
}

/// The parts of the kernel's local receipt that do not depend on the machine, so
/// that votes of different nodes can be compared. The receipt digest cannot serve
/// for that because the receipt lists input paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptSummary {
    /// Kernel revision, 40 lowercase hex.
    pub kernel_git_rev: String,
    pub verdict: LocalVerdict,
    /// Type digests in the order of `TargetPayload::target_constants`.
    pub target_type_sha256: Vec<String>,
    pub axioms: BTreeSet<String>,
    pub taint_reasons: BTreeSet<String>,
}

impl ReceiptSummary {
    fn validate(&self) -> Result<(), ProtocolError> {
        check(is_hex(&self.kernel_git_rev, 40), "invalid kernel_git_rev")?;
        check(
            (1..=MAX_TARGET_CONSTANTS).contains(&self.target_type_sha256.len())
                && self.target_type_sha256.iter().all(|h| is_hex(h, 64)),
            "invalid target_type_sha256",
        )?;
        check(
            [&self.axioms, &self.taint_reasons]
                .into_iter()
                .all(|names| {
                    names.len() <= MAX_SUMMARY_NAMES && names.iter().all(|n| is_valid_identifier(n))
                }),
            "invalid receipt summary names",
        )?;
        check(
            (self.verdict == LocalVerdict::Verified) == self.taint_reasons.is_empty(),
            "verdict does not fit the taint reasons",
        )
    }
}

/// Announces [`PART_PUBLIC_OLEAN`]. The certificate and the full local receipt stay
/// on the node. The receipt is unsigned and never evidence for a verdict, see
/// decision D17.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumReport {
    pub kproof_sha256: String,
    pub kproof_size_bytes: u64,
    pub bao_root_hash: String,
    pub public_olean_sha256: String,
    pub public_olean_size_bytes: u64,
    pub local_receipt_sha256: String,
    pub local_receipt_size_bytes: u64,
    pub receipt_summary: ReceiptSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EdgeResult {
    /// The source does not compile. For a formal job this is only a claim until a
    /// second node or the center confirms it.
    Failed(FailedReport),
    /// Escalates the memory tier without consuming an attempt.
    OomExceededTier(OomReport),
    InfraFault(InfraFaultReport),
    DraftPassed(DraftPassedReport),
    KproofUploaded(KproofReport),
    QuorumReceipt(QuorumReport),
}

impl EdgeResult {
    /// Whether this result may be reported for a job of the given capability.
    pub fn fits_capability(&self, capability: &str) -> bool {
        let draft = capability == DRAFT_CAPABILITY;
        match self {
            Self::Failed(_) | Self::OomExceededTier(_) | Self::InfraFault(_) => true,
            Self::DraftPassed(_) => draft,
            Self::KproofUploaded(_) | Self::QuorumReceipt(_) => !draft,
        }
    }

    fn validate(&self) -> Result<(), ProtocolError> {
        let detail_ok =
            |detail: Option<&String>| detail.is_none_or(|text| text.len() <= MAX_DETAIL_LEN);
        match self {
            Self::Failed(r) => check(detail_ok(Some(&r.diagnostics)), "diagnostics too long"),
            Self::DraftPassed(r) => {
                check(detail_ok(r.diagnostics.as_ref()), "diagnostics too long")
            }
            Self::OomExceededTier(r) => {
                check(
                    (1..=MAX_MEMORY_MB).contains(&r.peak_rss_mb) && r.peak_zram_mb <= MAX_MEMORY_MB,
                    "invalid peak memory",
                )?;
                check(
                    (1..=MAX_MEMORY_SAMPLES).contains(&r.samples.len())
                        && r.samples.windows(2).all(|w| w[0].at_ms < w[1].at_ms)
                        && r.samples.iter().all(|s| s.rss_mb <= r.peak_rss_mb),
                    "invalid memory samples",
                )
            }
            Self::InfraFault(r) => {
                check(
                    r.failure_class != FailureClass::ProofRejected,
                    "infra_fault cannot be proof_rejected",
                )?;
                check(detail_ok(r.detail.as_ref()), "detail too long")
            }
            Self::KproofUploaded(r) => r.validate(),
            Self::QuorumReceipt(r) => {
                check(
                    [
                        &r.kproof_sha256,
                        &r.bao_root_hash,
                        &r.public_olean_sha256,
                        &r.local_receipt_sha256,
                    ]
                    .into_iter()
                    .all(|h| is_hex(h, 64)),
                    "invalid quorum digest",
                )?;
                check(r.kproof_size_bytes >= 1, "invalid kproof_size_bytes")?;
                check(
                    (1..=MAX_PUBLIC_OLEAN_BYTES).contains(&r.public_olean_size_bytes)
                        && (1..=MAX_LOCAL_RECEIPT_BYTES).contains(&r.local_receipt_size_bytes),
                    "invalid quorum attachment size",
                )?;
                r.receipt_summary.validate()
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitResultRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub lease: LeaseRef,
    pub elapsed_ms: u64,
    pub result: EdgeResult,
}

edge_message!(SubmitResultRequest, 64 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    m.lease.validate()?;
    m.result.validate()
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmitDisposition {
    /// Recorded; nothing further is expected from this node.
    Accepted,
    VerifyingCentral,
    AwaitingQuorum,
    /// Requeued for a larger memory tier.
    Escalated,
    Requeued,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitResultResponse {
    pub protocol_version: u16,
    pub disposition: SubmitDisposition,
    /// Keep the local certificate available for spot audits until then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain_kproof_until_ms: Option<u64>,
}

edge_message!(SubmitResultResponse, 16 * 1024, |m| {
    check(
        m.retain_kproof_until_ms.is_none() || m.disposition == SubmitDisposition::AwaitingQuorum,
        "retention only applies to quorum results",
    )
});

// ---------------------------------------------------------- private uploads

/// The digest of the wire representation is independent of the digest of
/// the decoded KProof. The server derives the object key, never the worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KproofUploadTicketRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub lease: LeaseRef,
    pub kproof: KproofReport,
    pub encoded_sha256: String,
}

fn validate_direct_upload(report: &KproofReport, digest: &str) -> Result<(), ProtocolError> {
    report.validate()?;
    check(!report.is_chunked(), "large certificate requires chunking")?;
    check(
        is_hex(digest, 64)
            && (report.encoding != BlobEncoding::Identity || report.kproof_sha256 == digest),
        "invalid encoded_sha256",
    )
}

edge_message!(KproofUploadTicketRequest, 16 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    m.lease.validate()?;
    validate_direct_upload(&m.kproof, &m.encoded_sha256)
});

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KproofUploadTicketResponse {
    pub protocol_version: u16,
    pub upload_id: String,
    /// PUT exactly the declared encoded bytes with Content-Length and
    /// KPROOF_UPLOAD_SHA256_HEADER. No edge token is ever sent to this URL.
    pub put_url: String,
    pub expires_at_ms: u64,
}

impl fmt::Debug for KproofUploadTicketResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KproofUploadTicketResponse")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

edge_message!(KproofUploadTicketResponse, 16 * 1024, |m| {
    check(is_hex(&m.upload_id, 64), "invalid upload_id")?;
    check(m.expires_at_ms > 0, "invalid upload expiry")?;
    check(
        is_valid_artifact_url(&m.put_url) && !m.put_url.contains('#'),
        "invalid upload URL",
    )
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KproofUploadCompleteRequest {
    pub protocol_version: u16,
    pub submit: SubmitResultRequest,
    pub upload_id: String,
    pub encoded_sha256: String,
}

edge_message!(KproofUploadCompleteRequest, 16 * 1024, |m| {
    check(
        m.submit.protocol_version == EDGE_PROTOCOL_VERSION,
        "invalid submit version",
    )?;
    m.submit.validate()?;
    check(is_hex(&m.upload_id, 64), "invalid upload_id")?;
    let EdgeResult::KproofUploaded(report) = &m.submit.result else {
        return Err(ProtocolError::new("expected a kproof result"));
    };
    validate_direct_upload(report, &m.encoded_sha256)
});

// ------------------------------------------------------------- kproof-chunk

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkRef {
    /// Counted from zero.
    pub index: u32,
    /// Digest of the chunk as sent.
    pub sha256: String,
}

/// Uploads one chunk of a certificate too large for `submit-result`, or asks which
/// chunks are missing. Only valid after `start`. Safe to repeat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KproofChunkRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub lease: LeaseRef,
    /// The same in every request of an upload and in the final result.
    pub kproof: KproofReport,
    /// `None` only asks for the progress, for example to resume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk: Option<ChunkRef>,
}

edge_message!(KproofChunkRequest, 16 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    m.lease.validate()?;
    m.kproof.validate()?;
    check(m.kproof.is_chunked(), "kproof belongs into submit-result")?;
    check(
        m.chunk
            .as_ref()
            .is_none_or(|c| c.index < m.kproof.chunk_count() && is_hex(&c.sha256, 64)),
        "invalid chunk",
    )
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KproofChunkResponse {
    pub protocol_version: u16,
    /// Chunks still to be sent, ascending. Empty once the upload is complete.
    pub missing: Vec<u32>,
}

edge_message!(KproofChunkResponse, 16 * 1024, |m| {
    check(
        m.missing.windows(2).all(|w| w[0] < w[1])
            && m.missing
                .last()
                .is_none_or(|last| *last < MAX_KPROOF_CHUNKS),
        "invalid missing chunks",
    )
});

// ------------------------------------------------------------------- errors

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeErrorCode {
    /// 400
    InvalidRequest,
    /// 401
    Unauthorized,
    /// 403
    WorkerQuarantined,
    /// 409; stop the job and discard its result.
    StaleLease,
    /// 409; the lease is valid but `start` has not succeeded.
    NotStarted,
    /// 409; too late to decline.
    AlreadyStarted,
    /// 409; chunks of the certificate are missing. Ask which, send them and submit
    /// again.
    IncompleteUpload,
    /// 413
    PayloadTooLarge,
    /// 426; the client must upgrade.
    UnsupportedVersion,
    /// 503; retry with backoff.
    ServerBusy,
    /// 500
    InternalError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeErrorBody {
    pub error: EdgeErrorCode,
}

#[cfg(test)]
#[path = "edge_v2_tests.rs"]
mod tests;

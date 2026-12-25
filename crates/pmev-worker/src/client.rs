//! `pmev-edge-v2` 的阻塞式客户端。
//!
//! 令牌只放在 `Authorization` 头里。客户端不跟随重定向，避免把令牌带到别的主机。
//! 错误类型只保存类别，不含地址、请求头或响应正文。

use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pmev_contract::edge_v2::*;
use sha2::{Digest, Sha256};
use ureq::http::{header, HeaderMap};
use url::{Host, Url};

use crate::config::Token;

const CALL_TIMEOUT: Duration = Duration::from_secs(15);
const RENEW_TIMEOUT: Duration = Duration::from_secs(10);
/// 长轮询之外留给网络和服务端的时间。
const CLAIM_GRACE: Duration = Duration::from_secs(20);
const CLAIM_BODY_TIMEOUT: Duration = Duration::from_secs(180);
const MIN_UPLOAD_BYTES_PER_SEC: u64 = 32 * 1024;
/// 上传期间多久看一次要不要中断。
const ABORT_POLL: Duration = Duration::from_millis(100);
const MAX_ERROR_BODY: u64 = 4 * 1024;
const MAX_RETRY_AFTER: Duration = Duration::from_secs(600);
/// `Date` 头只有秒级精度，再给传输留一点余量。
const LEASE_MARGIN: Duration = Duration::from_secs(2);
const MAX_LEASE: Duration = Duration::from_secs(7 * 86_400);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// 断网、超时或服务繁忙，稍后可以原样重试。
    Transient {
        reason: String,
        retry_after: Option<Duration>,
    },
    /// 服务端给出的明确拒绝。
    Edge(EdgeErrorCode),
    /// 对端没有遵守协议。
    Protocol(String),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transient { reason, .. } => write!(f, "{reason}"),
            Self::Edge(code) => write!(f, "server refused: {code:?}"),
            Self::Protocol(reason) => write!(f, "protocol error: {reason}"),
        }
    }
}

impl std::error::Error for CallError {}

impl CallError {
    fn transient(reason: impl Into<String>) -> Self {
        Self::Transient {
            reason: reason.into(),
            retry_after: None,
        }
    }

    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Transient { .. })
    }
}

/// 指数退避，每次在 [d/2, d] 内随机取值，避免大量节点同时重连。
#[derive(Debug)]
pub struct Backoff {
    base: Duration,
    max: Duration,
    failures: u32,
}

impl Backoff {
    pub fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max,
            failures: 0,
        }
    }

    pub fn reset(&mut self) {
        self.failures = 0;
    }

    pub fn next(&mut self) -> Duration {
        let full = self
            .base
            .saturating_mul(1 << self.failures.min(20))
            .min(self.max);
        self.failures = self.failures.saturating_add(1);
        let half = full / 2;
        half + half.mul_f64((random_u64() % 1_000) as f64 / 1_000.0)
    }

    /// 服务端要求等得更久时听它的。
    pub fn after(&mut self, error: &CallError) -> Duration {
        let own = self.next();
        match error {
            CallError::Transient {
                retry_after: Some(wait),
                ..
            } => own.max(*wait),
            _ => own,
        }
    }
}

/// 由随机密钥的 SipHash 得到，只用于抖动和 multipart 分隔符。
fn random_u64() -> u64 {
    std::hash::RandomState::new().build_hasher().finish()
}

/// 领到的任务，以及按服务端时钟换算到本机单调时钟的租约期限。
#[derive(Debug, Clone)]
pub struct Assigned {
    pub assignment: ClaimAssignment,
    pub deadline: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Renewed {
    pub deadline: Instant,
    pub cancel: bool,
}

/// 编码好的提交。重发时必须逐字节相同，服务端据此返回原来的处置。
#[derive(Debug, Clone)]
pub struct EncodedSubmission {
    content_type: String,
    body: Arc<Vec<u8>>,
}

impl EncodedSubmission {
    pub fn new(
        meta: &SubmitResultRequest,
        attachments: &[(&'static str, Vec<u8>)],
    ) -> Result<Self, EdgeCodecError> {
        let blobs: Vec<_> = attachments
            .iter()
            .map(|(name, bytes)| (*name, bytes.as_slice()))
            .collect();
        Ok(Self::multipart(&meta.encode()?, &blobs))
    }

    fn multipart(meta: &[u8], blobs: &[(&str, &[u8])]) -> Self {
        let mut parts: Vec<(&str, &str, &[u8])> = vec![(PART_META, "application/json", meta)];
        for (name, bytes) in blobs {
            parts.push((name, "application/octet-stream", bytes));
        }
        let boundary = loop {
            let candidate = format!("pmev-{:016x}{:016x}", random_u64(), random_u64());
            let taken = |bytes: &[u8]| {
                bytes
                    .windows(candidate.len())
                    .any(|window| window == candidate.as_bytes())
            };
            if !parts.iter().any(|(_, _, bytes)| taken(bytes)) {
                break candidate;
            }
        };
        let mut body = Vec::new();
        for (name, content_type, bytes) in parts {
            body.extend_from_slice(
                format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\nContent-Type: {content_type}\r\n\r\n"
                )
                .as_bytes(),
            );
            body.extend_from_slice(bytes);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        Self {
            content_type: format!("multipart/form-data; boundary={boundary}"),
            body: Arc::new(body),
        }
    }
}

/// 发送途中可以中断的请求体。
struct Abortable<'a> {
    bytes: &'a [u8],
    abort: &'a AtomicBool,
}

impl Read for Abortable<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.abort.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("upload aborted"));
        }
        self.bytes.read(buffer)
    }
}

struct Reply {
    body: Vec<u8>,
    status: u16,
    server_ms: Option<u64>,
    at: Instant,
}

impl Reply {
    /// 把服务端的绝对到期时间换算成本机的单调时刻，不受本机时钟误差影响。
    fn deadline(&self, expires_at_ms: u64) -> Instant {
        let now = self.server_ms.unwrap_or_else(system_now_ms);
        let left = Duration::from_millis(expires_at_ms.saturating_sub(now)).min(MAX_LEASE);
        self.at + left.saturating_sub(LEASE_MARGIN)
    }
}

pub fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

#[derive(Clone)]
pub struct EdgeClient {
    agent: ureq::Agent,
    base: String,
    authorization: String,
    worker_id: String,
}

impl fmt::Debug for EdgeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgeClient")
            .field("worker_id", &self.worker_id)
            .finish_non_exhaustive()
    }
}

impl EdgeClient {
    pub fn new(server_url: &str, token: &Token) -> Result<Self, String> {
        let url = Url::parse(server_url).map_err(|_| "server_url is not an absolute URL")?;
        let loopback = match url.host() {
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
            return Err("server_url must use https".into());
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("server_url must be a plain origin or path prefix".into());
        }
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .build();
        let mut builder = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(!loopback)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .timeout_connect(Some(Duration::from_secs(10)))
            .user_agent(concat!("pmev-worker/", env!("CARGO_PKG_VERSION")));
        if loopback {
            builder = builder.proxy(None);
        }
        Ok(Self {
            agent: builder.build().new_agent(),
            base: url.as_str().trim_end_matches('/').to_owned(),
            authorization: format!("Bearer {}", token.expose()),
            worker_id: edge_worker_id(token.expose()),
        })
    }

    /// 中心是否为本机明文 HTTP 服务，只见于开发和测试。
    pub fn is_plain_loopback(&self) -> bool {
        // `new` 只放行回环地址的 HTTP，`Url` 已把协议名转成小写。
        self.base.starts_with("http://")
    }

    pub fn worker_id(&self) -> &str {
        &self.worker_id
    }

    pub fn heartbeat(&self, request: &HeartbeatRequest) -> Result<HeartbeatResponse, CallError> {
        let reply = self.message(
            PATH_HEARTBEAT,
            request,
            CALL_TIMEOUT,
            HeartbeatResponse::MAX_BYTES,
        )?;
        decode(&reply)
    }

    /// 长轮询。没有任务时返回 `None`。
    pub fn claim(&self, request: &ClaimRequest) -> Result<Option<Assigned>, CallError> {
        let wait = Duration::from_secs(request.wait_secs.into()) + CLAIM_GRACE;
        let body = encode(request)?;
        let reply = self.post(
            PATH_CLAIM,
            "application/json",
            &body,
            wait,
            CLAIM_BODY_TIMEOUT,
            ClaimAssignment::MAX_BYTES,
            &AtomicBool::new(false),
        )?;
        if reply.status == 204 {
            return Ok(None);
        }
        let assignment: ClaimAssignment = decode(&reply)?;
        let deadline = reply.deadline(assignment.lease.expires_at_ms);
        Ok(Some(Assigned {
            assignment,
            deadline,
        }))
    }

    pub fn start(&self, lease: &LeaseRef) -> Result<Instant, CallError> {
        let request = StartRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
        };
        let reply = self.message(PATH_START, &request, CALL_TIMEOUT, StartResponse::MAX_BYTES)?;
        let response: StartResponse = decode(&reply)?;
        Ok(reply.deadline(response.expires_at_ms))
    }

    pub fn renew(
        &self,
        lease: &LeaseRef,
        phase: ExecutionPhase,
        psi_some_avg10: f64,
    ) -> Result<Renewed, CallError> {
        let request = RenewRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
            phase,
            // 沙箱只在结束时报告峰值，运行中没有实时读数；零表示未测。
            rss_mb: 0,
            zram_used_mb: 0,
            psi_some_avg10,
        };
        let reply = self.message(
            PATH_RENEW,
            &request,
            RENEW_TIMEOUT,
            RenewResponse::MAX_BYTES,
        )?;
        let response: RenewResponse = decode(&reply)?;
        Ok(Renewed {
            deadline: reply.deadline(response.expires_at_ms),
            cancel: response.cancel,
        })
    }

    pub fn decline(&self, lease: &LeaseRef, reason: DeclineReason) -> Result<(), CallError> {
        let request = DeclineRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
            reason,
        };
        self.message(
            PATH_DECLINE,
            &request,
            RENEW_TIMEOUT,
            MAX_ERROR_BODY as usize,
        )?;
        Ok(())
    }

    /// `abort` 的含义同 [`Self::kproof_chunk`]。
    pub fn submit(
        &self,
        submission: &EncodedSubmission,
        abort: &dyn Fn() -> bool,
    ) -> Result<SubmitResultResponse, CallError> {
        let reply = self.upload(
            PATH_SUBMIT_RESULT,
            submission,
            SubmitResultResponse::MAX_BYTES,
            abort,
        )?;
        decode(&reply)
    }

    /// 发送凭证的一块，或只询问进度；返回服务端还缺的块，升序。
    /// `abort` 变为真时中断正在发送的请求，此时返回可重试的错误。
    pub fn kproof_chunk(
        &self,
        lease: &LeaseRef,
        kproof: &KproofReport,
        chunk: Option<(u32, &[u8])>,
        abort: &dyn Fn() -> bool,
    ) -> Result<Vec<u32>, CallError> {
        let request = KproofChunkRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
            kproof: kproof.clone(),
            chunk: chunk.map(|(index, bytes)| ChunkRef {
                index,
                sha256: hex::encode(Sha256::digest(bytes)),
            }),
        };
        let blobs: Vec<_> = chunk
            .iter()
            .map(|(_, bytes)| (PART_CHUNK, *bytes))
            .collect();
        let encoded = EncodedSubmission::multipart(&encode(&request)?, &blobs);
        let reply = self.upload(
            PATH_KPROOF_CHUNK,
            &encoded,
            KproofChunkResponse::MAX_BYTES,
            abort,
        )?;
        let missing = decode::<KproofChunkResponse>(&reply)?.missing;
        // 升序已由契约检查。
        if missing
            .last()
            .is_some_and(|last| *last >= kproof.chunk_count())
        {
            return Err(CallError::Protocol(
                "the server wants a chunk past the end".into(),
            ));
        }
        Ok(missing)
    }

    fn upload(
        &self,
        path: &str,
        encoded: &EncodedSubmission,
        max_reply: usize,
        abort: &dyn Fn() -> bool,
    ) -> Result<Reply, CallError> {
        let sending = Duration::from_secs(encoded.body.len() as u64 / MIN_UPLOAD_BYTES_PER_SEC);
        // 链路停住时发送会一直阻塞到超时，长达几分钟，所以放到单独的线程里。
        // 中断后不等它：它在下一次读请求体或超时的时候自行结束。
        let aborted = Arc::new(AtomicBool::new(false));
        let (answer, answered) = mpsc::channel();
        let (client, path, encoded) = (self.clone(), path.to_owned(), encoded.clone());
        let flag = Arc::clone(&aborted);
        thread::Builder::new()
            .name("upload".into())
            .spawn(move || {
                let _ = answer.send(client.post(
                    &path,
                    &encoded.content_type,
                    &encoded.body,
                    Duration::from_secs(60) + sending,
                    CALL_TIMEOUT,
                    max_reply,
                    &flag,
                ));
            })
            .map_err(|error| CallError::transient(format!("upload thread: {}", error.kind())))?;
        loop {
            match answered.recv_timeout(ABORT_POLL) {
                Ok(reply) => return reply,
                Err(mpsc::RecvTimeoutError::Timeout) if abort() => {
                    aborted.store(true, Ordering::SeqCst);
                    return Err(CallError::transient("upload aborted"));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(CallError::transient("the upload thread failed"));
                }
            }
        }
    }

    fn message<M: EdgeMessage>(
        &self,
        path: &str,
        request: &M,
        timeout: Duration,
        max_reply: usize,
    ) -> Result<Reply, CallError> {
        let body = encode(request)?;
        self.post(
            path,
            "application/json",
            &body,
            timeout,
            timeout,
            max_reply,
            &AtomicBool::new(false),
        )
    }

    /// `respond` 覆盖发送请求和等到响应头，`receive` 覆盖读响应体。
    #[allow(clippy::too_many_arguments)]
    fn post(
        &self,
        path: &str,
        content_type: &str,
        body: &[u8],
        respond: Duration,
        receive: Duration,
        max_reply: usize,
        abort: &AtomicBool,
    ) -> Result<Reply, CallError> {
        let mut source = Abortable { bytes: body, abort };
        let response = self
            .agent
            .post(format!("{}{path}", self.base))
            .header(header::AUTHORIZATION, &self.authorization)
            .header(header::CONTENT_TYPE, content_type)
            // 从 `Read` 发送时 ureq 不知道长度，不写明就会改用分块传输编码。
            .header(header::CONTENT_LENGTH, body.len())
            .header(header::ACCEPT_ENCODING, "identity")
            .config()
            .timeout_send_request(Some(respond))
            .timeout_send_body(Some(respond))
            .timeout_recv_response(Some(respond))
            .timeout_recv_body(Some(receive))
            .timeout_global(Some(respond + receive))
            .build()
            .send(ureq::SendBody::from_reader(&mut source))
            .map_err(|error| CallError::transient(describe(&error)))?;
        let at = Instant::now();
        let status = response.status().as_u16();
        let server_ms = date_ms(response.headers());
        let retry_after = retry_after(response.headers());
        let limit = if matches!(status, 200 | 204) {
            max_reply as u64
        } else {
            MAX_ERROR_BODY
        };
        let mut bytes = Vec::new();
        let read = response
            .into_body()
            .into_reader()
            .take(limit + 1)
            .read_to_end(&mut bytes);
        if matches!(status, 200 | 204) {
            read.map_err(|error| CallError::transient(format!("reading reply: {}", error.kind())))?;
            if bytes.len() as u64 > limit {
                return Err(CallError::Protocol("reply is too large".into()));
            }
            return Ok(Reply {
                body: bytes,
                status,
                server_ms,
                at,
            });
        }
        Err(refusal(status, &bytes, retry_after))
    }
}

fn encode(request: &impl EdgeMessage) -> Result<Vec<u8>, CallError> {
    request
        .encode()
        .map_err(|error| CallError::Protocol(format!("cannot encode request: {error}")))
}

fn decode<M: EdgeMessage>(reply: &Reply) -> Result<M, CallError> {
    if reply.status != 200 {
        return Err(CallError::Protocol(format!(
            "unexpected status {}",
            reply.status
        )));
    }
    M::decode(&reply.body).map_err(|error| match error {
        EdgeCodecError::UnsupportedVersion => CallError::Edge(EdgeErrorCode::UnsupportedVersion),
        other => CallError::Protocol(other.to_string()),
    })
}

/// 错误码与状态码必须相符，否则可能是中间代理的页面，不能据此丢弃任务。
fn refusal(status: u16, body: &[u8], retry_after: Option<Duration>) -> CallError {
    use EdgeErrorCode::*;
    let code = serde_json::from_slice::<EdgeErrorBody>(body)
        .ok()
        .map(|body| body.error)
        .filter(|code| {
            let expected = match code {
                InvalidRequest => 400,
                Unauthorized => 401,
                WorkerQuarantined => 403,
                StaleLease | NotStarted | AlreadyStarted | IncompleteUpload => 409,
                PayloadTooLarge => 413,
                UnsupportedVersion => 426,
                ServerBusy => 503,
                InternalError => 500,
            };
            status == expected
        });
    match code {
        Some(ServerBusy | InternalError) | None
            if matches!(status, 408 | 425 | 429 | 500..=599) =>
        {
            CallError::Transient {
                reason: format!("server answered {status}"),
                retry_after,
            }
        }
        Some(code) => CallError::Edge(code),
        None if status == 401 => CallError::Edge(Unauthorized),
        None => CallError::Protocol(format!("unexpected status {status}")),
    }
}

fn date_ms(headers: &HeaderMap) -> Option<u64> {
    let text = headers.get(header::DATE)?.to_str().ok()?;
    let time = httpdate::parse_http_date(text).ok()?;
    u64::try_from(time.duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()
}

fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let seconds: u64 = headers
        .get(header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some(Duration::from_secs(seconds).min(MAX_RETRY_AFTER))
}

/// ureq 的错误文本可能带地址，只保留类别。
fn describe(error: &ureq::Error) -> String {
    match error {
        ureq::Error::Timeout(_) => "timed out".into(),
        ureq::Error::HostNotFound => "host not found".into(),
        ureq::Error::Io(error) => format!("network error: {}", error.kind()),
        _ => "connection or protocol error".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> Token {
        Token::parse("pmt_unit_test_token").unwrap()
    }

    #[test]
    fn only_https_or_loopback_servers_are_accepted() {
        for good in [
            "https://edge.example.org",
            "https://e.org/prefix/",
            "http://127.0.0.1:8792",
            "http://[::1]:1",
        ] {
            assert!(EdgeClient::new(good, &token()).is_ok(), "{good}");
        }
        for bad in [
            "http://edge.example.org",
            "http://localhost:8792",
            "http://127.0.0.1.example.org",
            "https://user:pw@e.org",
            "https://e.org/?token=x",
            "ftp://e.org",
            "e.org",
        ] {
            assert!(EdgeClient::new(bad, &token()).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_token_does_not_leak_through_debug() {
        let client = EdgeClient::new("https://e.org", &token()).unwrap();
        assert!(!format!("{client:?}").contains("pmt_"));
        assert!(client.worker_id().starts_with("draft-"));
    }

    #[test]
    fn backoff_grows_jitters_and_stays_bounded() {
        let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
        for step in 0..100u32 {
            let full = Duration::from_secs(1u64 << step.min(6)).min(Duration::from_secs(60));
            let wait = backoff.next();
            assert!(wait >= full / 2 && wait <= full, "{step}: {wait:?}");
        }
        backoff.reset();
        assert!(backoff.next() <= Duration::from_secs(1));
        let samples: std::collections::BTreeSet<_> = (0..50)
            .map(|_| {
                backoff.reset();
                backoff.next()
            })
            .collect();
        assert!(samples.len() > 5, "no jitter");
        let asked = CallError::Transient {
            reason: String::new(),
            retry_after: Some(Duration::from_secs(90)),
        };
        assert_eq!(backoff.after(&asked), Duration::from_secs(90));
    }

    #[test]
    fn refusals_need_a_matching_status() {
        let body = |code: &str| format!(r#"{{"error":"{code}"}}"#).into_bytes();
        assert_eq!(
            refusal(409, &body("stale_lease"), None),
            CallError::Edge(EdgeErrorCode::StaleLease)
        );
        // 代理的 502 页面不能冒充“租约已失效”。
        assert!(refusal(502, &body("stale_lease"), None).is_transient());
        assert!(refusal(503, &body("server_busy"), None).is_transient());
        assert!(refusal(500, b"<html>", None).is_transient());
        assert!(matches!(refusal(404, b"", None), CallError::Protocol(_)));
        assert!(matches!(refusal(302, b"", None), CallError::Protocol(_)));
        assert_eq!(
            refusal(401, b"", None),
            CallError::Edge(EdgeErrorCode::Unauthorized)
        );
    }

    #[test]
    fn lease_deadline_uses_the_server_clock() {
        let at = Instant::now();
        let reply = |server_ms| Reply {
            body: Vec::new(),
            status: 200,
            server_ms,
            at,
        };
        // 本机时钟与服务端差了几十年也不影响剩余时间。
        assert_eq!(
            reply(Some(1_000)).deadline(61_000),
            at + Duration::from_secs(58)
        );
        assert_eq!(reply(Some(61_000)).deadline(1_000), at);
        assert_eq!(
            reply(Some(0)).deadline(u64::MAX),
            at + MAX_LEASE - LEASE_MARGIN
        );
    }

    #[test]
    fn a_stalled_upload_can_be_abandoned() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let client = EdgeClient::new(&url, &Token::parse("pmt_abort_test").unwrap()).unwrap();
        let lease = LeaseRef {
            lease_id: "lease-0000000000000001".into(),
            request_id: format!("job-{:048x}", 1),
            epoch: 1,
            attempt: 1,
        };
        let size = MAX_DIRECT_KPROOF_BYTES + 1;
        let report = KproofReport {
            kproof_sha256: "0".repeat(64),
            kproof_size_bytes: size,
            encoding: BlobEncoding::Identity,
            encoded_size_bytes: size,
        };
        let chunk = vec![7; KPROOF_CHUNK_BYTES as usize];
        // 对端收下连接却从不读取，发送会一直卡在缓冲区里。
        let began = Instant::now();
        let abort = || began.elapsed() > Duration::from_millis(500);
        let error = client
            .kproof_chunk(&lease, &report, Some((0, &chunk)), &abort)
            .unwrap_err();
        assert!(error.is_transient(), "{error}");
        assert!(began.elapsed() > Duration::from_millis(500), "{error}");
        assert!(began.elapsed() < Duration::from_secs(10));
        drop(listener);
    }

    #[test]
    fn multipart_puts_meta_first_and_never_splits_content() {
        let meta = SubmitResultRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: "draft-0123456789ab".into(),
            lease: LeaseRef {
                lease_id: "lease-0000000000000001".into(),
                request_id: format!("job-{:048x}", 1),
                epoch: 1,
                attempt: 1,
            },
            elapsed_ms: 1,
            result: EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None }),
        };
        let blob = b"--pmev-\r\n--\0\xff".to_vec();
        let encoded = EncodedSubmission::new(&meta, &[(PART_KPROOF, blob.clone())]).unwrap();
        let boundary = encoded.content_type.split_once("boundary=").unwrap().1;
        let mut parts = Vec::new();
        let marker = format!("--{boundary}");
        let mut rest = &encoded.body[..];
        while let Some(at) = rest
            .windows(marker.len())
            .position(|w| w == marker.as_bytes())
        {
            parts.push(&rest[..at]);
            rest = &rest[at + marker.len()..];
        }
        assert_eq!(rest, b"--\r\n");
        assert_eq!(parts.len(), 3);
        assert!(String::from_utf8_lossy(parts[1]).contains("name=\"meta\""));
        assert!(parts[2].ends_with(&[&b"\r\n\r\n"[..], &blob[..], b"\r\n"].concat()));
    }
}

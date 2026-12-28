//! Center-only presigning for a private R2 bucket. The signer does no I/O
//! after configuration and accepts no caller-selected host, bucket or method.
//! Stable pack URLs may be stored. Presigned URLs are short-lived bearer tokens
//! and belong only in the authorized response or the outgoing request.

use crate::config::{err, ConfigError, Secret};
use jiff::Timestamp;
use pmev_contract::kproof_meta::MAX_KPROOF_BYTES;
use rusty_s3::{Bucket, Credentials, S3Action, UrlStyle};
use std::{fmt, sync::Arc, time::Duration};
use subtle::ConstantTimeEq;
use url::Url;

mod config;
#[cfg(test)]
mod tests;

const MAX_KEY_BYTES: usize = 1024;
const MAX_TTL_SECS: u64 = 3600;
const MAX_CREDENTIAL_BYTES: usize = 256;

/// One opaque staging object per lease, including retries.
pub(crate) fn staging_object(tag: &str) -> String {
    format!("staging/{tag}.bin")
}

/// Lowercase hex digest of the uploaded bytes. Signed metadata binds the
/// declaration. The center must still hash and count the actual bytes on GET.
pub use pmev_contract::edge_v2::KPROOF_UPLOAD_SHA256_HEADER as CERT_SHA256_HEADER;

/// No URL, path, header or provider error is retained by an error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum R2Error {
    InvalidObject,
    InvalidUpload,
}

impl fmt::Display for R2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidObject => "invalid R2 object reference",
            Self::InvalidUpload => "invalid R2 upload metadata",
        })
    }
}

impl std::error::Error for R2Error {}

/// Expose only to the transport layer. No implicit serialization or Display.
pub struct SignedUrl(String);

impl SignedUrl {
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Debug for SignedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignedUrl(<redacted>)")
    }
}

#[derive(Clone)]
pub struct R2Signer {
    bucket: Bucket,
    credentials: Arc<Credentials>,
    // Include the boundary slash so "packs-other/" cannot match "packs/".
    pack_prefix: String,
    cert_prefix: String,
    ttl: Duration,
}

#[derive(Clone, Copy)]
enum Request<'a> {
    PackGet,
    CertGet,
    CertPut { length: u64, digest: &'a str },
}

impl fmt::Debug for R2Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("R2Signer(<redacted>)")
    }
}

impl R2Signer {
    pub fn new(
        endpoint: &str,
        bucket: &str,
        pack_prefix: &str,
        cert_prefix: &str,
        access_key_id: Secret,
        secret_access_key: Secret,
        ttl_secs: u64,
    ) -> Result<Self, ConfigError> {
        let endpoint = validate_endpoint(endpoint).ok_or_else(|| {
            ConfigError::new("PM_VERIFY_R2_ENDPOINT must be an R2 HTTPS origin or HTTP loopback")
        })?;
        if !(3..=63).contains(&bucket.len())
            || bucket.starts_with('-')
            || bucket.ends_with('-')
            || !bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return err("PM_VERIFY_R2_BUCKET is invalid");
        }
        let bucket = Bucket::new(endpoint, UrlStyle::Path, bucket.to_owned(), "auto")
            .map_err(|_| ConfigError::new("invalid R2 bucket endpoint"))?;
        for (name, prefix) in [
            ("PM_VERIFY_R2_PACK_PREFIX", pack_prefix),
            ("PM_VERIFY_R2_CERT_PREFIX", cert_prefix),
        ] {
            if prefix.len() > MAX_KEY_BYTES - 2 || !safe_relative_path(prefix) {
                return err(format!("{name} must be a relative object prefix"));
            }
        }
        let pack_prefix = format!("{pack_prefix}/");
        let cert_prefix = format!("{cert_prefix}/");
        if pack_prefix.starts_with(&cert_prefix) || cert_prefix.starts_with(&pack_prefix) {
            return err("PM_VERIFY_R2_PACK_PREFIX and PM_VERIFY_R2_CERT_PREFIX overlap");
        }
        if !(1..=MAX_TTL_SECS).contains(&ttl_secs) {
            return err(format!(
                "PM_VERIFY_R2_TTL_SECS must be between 1 and {MAX_TTL_SECS}"
            ));
        }
        let id = access_key_id.expose();
        let secret = secret_access_key.expose();
        if id.len() > MAX_CREDENTIAL_BYTES
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return err("PM_VERIFY_R2_ACCESS_KEY_ID is invalid");
        }
        if secret.len() > MAX_CREDENTIAL_BYTES || bool::from(id.as_bytes().ct_eq(secret.as_bytes()))
        {
            return err("PM_VERIFY_R2_SECRET_ACCESS_KEY must be a distinct S3 secret key");
        }
        Ok(Self {
            bucket,
            credentials: Arc::new(Credentials::new(id, secret)),
            pack_prefix,
            cert_prefix,
            ttl: Duration::from_secs(ttl_secs),
        })
    }

    pub fn ttl_secs(&self) -> u64 {
        self.ttl.as_secs()
    }

    /// Check the full key before dispatch, including the 64 hex digits of the tag.
    pub(crate) fn validate_staging_key(&self) -> Result<(), ConfigError> {
        if object_key(&self.cert_prefix, &staging_object(&"0".repeat(64))).is_err() {
            return err("PM_VERIFY_R2_CERT_PREFIX leaves no room for the staging object");
        }
        Ok(())
    }

    /// The only HTTP origins accepted by the constructor are literal loopback
    /// fixture addresses. The listener must also be local in that mode.
    pub fn is_loopback(&self) -> bool {
        self.bucket.base_url().scheme() == "http"
    }

    /// Reject reuse of another server credential as an S3 key. The access
    /// key ID is particularly sensitive here because it appears on the wire.
    pub fn uses_credential(&self, secret: &Secret) -> bool {
        let candidate = secret.expose().as_bytes();
        bool::from(
            self.credentials.key().as_bytes().ct_eq(candidate)
                | self.credentials.secret().as_bytes().ct_eq(candidate),
        )
    }

    /// Extract an object only from the exact canonical URL under our pack root.
    /// Check the original bytes before URL parsing can normalize dot segments,
    /// backslashes, control characters, userinfo or default ports.
    pub fn pack_relative_path(&self, url: &str) -> Result<String, R2Error> {
        let path = url
            .strip_prefix(self.bucket.base_url().as_str())
            .and_then(|key| key.strip_prefix(&self.pack_prefix))
            .ok_or(R2Error::InvalidObject)?;
        let key = object_key(&self.pack_prefix, path)?;
        let canonical = self
            .bucket
            .object_url(&key)
            .map_err(|_| R2Error::InvalidObject)?;
        if canonical.as_str() != url {
            return Err(R2Error::InvalidObject);
        }
        Ok(path.to_owned())
    }

    /// GET always signs just the host so a consumer can issue Range requests.
    pub fn pack_get(&self, relative_path: &str) -> Result<SignedUrl, R2Error> {
        self.sign_at(Request::PackGet, relative_path, Timestamp::now())
    }

    pub fn cert_get(&self, relative_path: &str) -> Result<SignedUrl, R2Error> {
        self.sign_at(Request::CertGet, relative_path, Timestamp::now())
    }

    /// The uploader must send the exact Content-Length and x-amz-meta-sha256.
    /// Use a server-assigned, lease-scoped path. PUT can be retried until expiry.
    pub fn cert_put(
        &self,
        relative_path: &str,
        length: u64,
        sha256_hex: &str,
    ) -> Result<SignedUrl, R2Error> {
        self.cert_put_with_expiry(relative_path, length, sha256_hex)
            .map(|(url, _)| url)
    }

    /// Return the exact expiry of this PUT in Unix milliseconds. SigV4
    /// serializes X-Amz-Date at whole-second precision, even near rollover.
    pub fn cert_put_with_expiry(
        &self,
        relative_path: &str,
        length: u64,
        sha256_hex: &str,
    ) -> Result<(SignedUrl, u64), R2Error> {
        let timestamp = Timestamp::now();
        let signed_at_secs =
            u64::try_from(timestamp.as_second()).map_err(|_| R2Error::InvalidUpload)?;
        let url = self.sign_at(
            Request::CertPut {
                length,
                digest: sha256_hex,
            },
            relative_path,
            timestamp,
        )?;
        Ok((url, (signed_at_secs + self.ttl_secs()) * 1000))
    }

    fn sign_at(
        &self,
        request: Request<'_>,
        path: &str,
        timestamp: Timestamp,
    ) -> Result<SignedUrl, R2Error> {
        let prefix = match request {
            Request::PackGet => &self.pack_prefix,
            Request::CertGet | Request::CertPut { .. } => &self.cert_prefix,
        };
        let key = object_key(prefix, path)?;
        let credentials = Some(self.credentials.as_ref());
        let url = match request {
            Request::CertPut { length, digest } => {
                if !(1..=MAX_KPROOF_BYTES).contains(&length) || !lower_hex(digest, 64) {
                    return Err(R2Error::InvalidUpload);
                }
                let mut put = self.bucket.put_object(credentials, &key);
                put.headers_mut()
                    .insert("content-length", length.to_string());
                put.headers_mut().insert(CERT_SHA256_HEADER, digest);
                put.sign_with_time(self.ttl, &timestamp)
            }
            Request::PackGet | Request::CertGet => self
                .bucket
                .get_object(credentials, &key)
                .sign_with_time(self.ttl, &timestamp),
        };
        Ok(SignedUrl(url.into()))
    }
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_endpoint(value: &str) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    // Compare against the serialized origin. A normalized URL alone would
    // allow disguised hosts, empty userinfo and paths such as /foo/../.
    if value.strip_suffix('/').unwrap_or(value) != url.origin().ascii_serialization() {
        return None;
    }
    match (url.scheme(), url.host_str()?) {
        ("http", "127.0.0.1" | "[::1]") if url.port() != Some(0) => Some(url),
        ("https", host) if url.port().is_none() => {
            let account = host.strip_suffix(".r2.cloudflarestorage.com")?;
            let account = match account.split_once('.') {
                None => account,
                Some((account, "eu" | "us" | "fedramp")) => account,
                _ => return None,
            };
            lower_hex(account, 32).then_some(url)
        }
        _ => None,
    }
}

fn safe_relative_path(value: &str) -> bool {
    value.split('/').all(|part| {
        !matches!(part, "" | "." | "..")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    })
}

fn object_key(prefix: &str, path: &str) -> Result<String, R2Error> {
    if path.len() > MAX_KEY_BYTES - prefix.len() || !safe_relative_path(path) {
        return Err(R2Error::InvalidObject);
    }
    Ok(format!("{prefix}{path}"))
}

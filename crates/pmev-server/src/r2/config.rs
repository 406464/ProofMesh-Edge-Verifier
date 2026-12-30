//! One configuration source, injected by ServerConfig. In particular, there
//! is no AWS profile, instance metadata, or ambient credential fallback.

use super::{R2Signer, MAX_CREDENTIAL_BYTES};
use crate::config::{err, ConfigError, Env, Secret};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Component, Path};

const ENDPOINT: &str = "PM_VERIFY_R2_ENDPOINT";
const BUCKET: &str = "PM_VERIFY_R2_BUCKET";
const PACK_PREFIX: &str = "PM_VERIFY_R2_PACK_PREFIX";
const CERT_PREFIX: &str = "PM_VERIFY_R2_CERT_PREFIX";
const TTL: &str = "PM_VERIFY_R2_TTL_SECS";
const ACCESS: &str = "PM_VERIFY_R2_ACCESS_KEY_ID";
const SECRET: &str = "PM_VERIFY_R2_SECRET_ACCESS_KEY";

impl R2Signer {
    /// An absent configuration disables R2. Partial, blank, or ambiguous
    /// configuration must fail at startup instead of silently serving public URLs.
    pub(crate) fn load(env: &Env<'_>) -> Result<Option<Self>, ConfigError> {
        let endpoint = (env.lookup)(ENDPOINT)?;
        let bucket = (env.lookup)(BUCKET)?;
        let packs = (env.lookup)(PACK_PREFIX)?;
        let certs = (env.lookup)(CERT_PREFIX)?;
        let ttl = (env.lookup)(TTL)?;
        let access = credential(env, ACCESS)?;
        let secret = credential(env, SECRET)?;
        if endpoint.is_none()
            && bucket.is_none()
            && packs.is_none()
            && certs.is_none()
            && ttl.is_none()
            && access.is_none()
            && secret.is_none()
        {
            return Ok(None);
        }
        let required = |name| ConfigError::new(format!("{name} is required for R2"));
        let ttl = ttl.as_deref().unwrap_or("900");
        let ttl = ttl
            .parse::<u64>()
            .ok()
            .filter(|_| ttl.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(|| ConfigError::new(format!("{TTL} must be a number of seconds")))?;
        Self::new(
            &endpoint.ok_or_else(|| required(ENDPOINT))?,
            &bucket.ok_or_else(|| required(BUCKET))?,
            packs.as_deref().unwrap_or("packs"),
            certs.as_deref().unwrap_or("certificates"),
            access.ok_or_else(|| required(ACCESS))?,
            secret.ok_or_else(|| required(SECRET))?,
            ttl,
        )
        .map(Some)
    }
}

fn credential(env: &Env<'_>, name: &str) -> Result<Option<Secret>, ConfigError> {
    let file_var = format!("{name}_FILE");
    let raw = match ((env.lookup)(name)?, (env.lookup)(&file_var)?) {
        (None, None) => return Ok(None),
        (Some(_), Some(_)) => return err(format!("set only one of {name} and {file_var}")),
        (Some(value), None) => value,
        (None, Some(path)) => read_credential(Path::new(&path)).map_err(|_| {
            ConfigError::new(format!(
                "{file_var} must name a private regular file by absolute path"
            ))
        })?,
    };
    Secret::new(raw)
        .map(Some)
        .ok_or_else(|| ConfigError::new(format!("{name} must be a valid S3 credential")))
}

fn read_credential(path: &Path) -> io::Result<String> {
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let file = open_private_file(path)?;
    let mut raw = String::new();
    // Allow one optional LF or CRLF, never whitespace normalization or a
    // second credential. Bound the read even if the file grows after opening.
    file.take((MAX_CREDENTIAL_BYTES + 3) as u64)
        .read_to_string(&mut raw)?;
    if raw.ends_with('\n') {
        raw.pop();
        if raw.ends_with('\r') {
            raw.pop();
        }
    }
    if raw.len() > MAX_CREDENTIAL_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(raw)
}

#[cfg(unix)]
fn open_private_file(path: &Path) -> io::Result<File> {
    use rustix::fs::{open, openat, Mode, OFlags};
    use std::os::unix::fs::MetadataExt;

    // Walk by descriptor. Reject symlinks in parent components too, without
    // checking a pathname and then reopening it. O_NONBLOCK rejects a FIFO
    // without waiting for a writer during server startup.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let dir_flags = flags | OFlags::DIRECTORY;
    let mut dir = open("/", dir_flags, Mode::empty())?;
    let mut parts = path.components().skip(1).peekable();
    while let Some(Component::Normal(part)) = parts.next() {
        if parts.peek().is_some() {
            dir = openat(&dir, part, dir_flags, Mode::empty())?;
            continue;
        }
        let file = File::from(openat(&dir, part, flags | OFlags::NOCTTY, Mode::empty())?);
        let meta = file.metadata()?;
        if !meta.is_file()
            || meta.nlink() != 1
            || !matches!(meta.mode() & 0o7777, 0o400 | 0o600)
            || (meta.uid() != 0 && meta.uid() != rustix::process::geteuid().as_raw())
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        return Ok(file);
    }
    Err(io::ErrorKind::InvalidInput.into())
}

#[cfg(windows)]
fn open_private_file(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Prefix;

    // Allow local drive paths only. The service account's ACL controls access.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    if !matches!(path.components().next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let file = File::options()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_private_file(_: &Path) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
}

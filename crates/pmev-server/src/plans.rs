//! Same-host plan files written by the Host for `POST /v1/enqueue`.
//!
//! The file name is derived from the hash of a validated request id, so no part of
//! a request reaches the path. Files are only read: the Host writes them before it
//! submits and removes them after the verdict.

use crate::config::PlansConfig;
use pmev_contract::pm_v1::{plan_file_name, MAX_PLAN_BYTES};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    /// No such file. The Host may already have removed it.
    Missing,
    /// The file exists but is not one the Host would have written.
    Unsafe(&'static str),
    /// Reading failed for a local reason and may work later.
    Io,
}

#[cfg(unix)]
pub fn read_plan(config: &PlansConfig, request_id: &str) -> Result<Vec<u8>, PlanError> {
    use std::io::{ErrorKind, Read};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let directory = std::fs::symlink_metadata(&config.directory).map_err(|_| PlanError::Io)?;
    if !directory.is_dir() || directory.mode() & 0o002 != 0 {
        return Err(PlanError::Unsafe(
            "plan directory is replaced or world-writable",
        ));
    }
    let path = config.directory.join(plan_file_name(request_id));
    // O_NOFOLLOW refuses a planted link, O_NONBLOCK a FIFO that would never open.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|error| match error.kind() {
            ErrorKind::NotFound => PlanError::Missing,
            _ if error.raw_os_error() == Some(libc::ELOOP) => {
                PlanError::Unsafe("plan is a symbolic link")
            }
            _ => PlanError::Io,
        })?;
    // Every check below is on the open descriptor, not on the path.
    let meta = file.metadata().map_err(|_| PlanError::Io)?;
    if !meta.is_file() {
        return Err(PlanError::Unsafe("plan is not a regular file"));
    }
    if meta.uid() != config.owner_uid.unwrap_or(directory.uid()) {
        return Err(PlanError::Unsafe("plan has an unexpected owner"));
    }
    // The Host writes 0640: nobody but the owner may write, others may not read.
    if meta.mode() & 0o027 != 0 {
        return Err(PlanError::Unsafe("plan permissions are too open"));
    }
    if meta.nlink() != 1 {
        return Err(PlanError::Unsafe("plan has extra hard links"));
    }
    if meta.len() > MAX_PLAN_BYTES as u64 {
        return Err(PlanError::Unsafe("plan is too large"));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_PLAN_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| PlanError::Io)?;
    if bytes.len() > MAX_PLAN_BYTES {
        return Err(PlanError::Unsafe("plan is too large"));
    }
    Ok(bytes)
}

/// The configuration refuses plan directories here, so this is never reached with a
/// valid configuration.
#[cfg(not(unix))]
pub fn read_plan(config: &PlansConfig, request_id: &str) -> Result<Vec<u8>, PlanError> {
    let _ = (config, plan_file_name(request_id), MAX_PLAN_BYTES);
    Err(PlanError::Unsafe(
        "same-host plans are not supported on this platform",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    fn setup() -> (tempfile::TempDir, PlansConfig, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let config = PlansConfig {
            directory: dir.path().to_owned(),
            owner_uid: None,
        };
        let path = dir.path().join(plan_file_name("req-1"));
        (dir, config, path)
    }

    fn put(path: &PathBuf, bytes: &[u8], mode: u32) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn reads_what_the_host_writes() {
        let (_dir, config, path) = setup();
        assert_eq!(read_plan(&config, "req-1"), Err(PlanError::Missing));
        put(&path, b"{}", 0o640);
        assert_eq!(read_plan(&config, "req-1").unwrap(), b"{}");
        assert_eq!(read_plan(&config, "req-2"), Err(PlanError::Missing));
    }

    #[test]
    fn refuses_links_and_special_files() {
        let (dir, config, path) = setup();
        let target = dir.path().join("target");
        put(&target, b"{}", 0o640);
        symlink(&target, &path).unwrap();
        assert!(matches!(
            read_plan(&config, "req-1"),
            Err(PlanError::Unsafe(_))
        ));
        fs::remove_file(&path).unwrap();

        fs::hard_link(&target, &path).unwrap();
        assert!(matches!(
            read_plan(&config, "req-1"),
            Err(PlanError::Unsafe(_))
        ));
        fs::remove_file(&path).unwrap();

        fs::create_dir(&path).unwrap();
        assert!(matches!(
            read_plan(&config, "req-1"),
            Err(PlanError::Unsafe(_))
        ));
        fs::remove_dir(&path).unwrap();

        // Opening a FIFO without a writer would block forever.
        let made = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(made.success());
        assert!(matches!(
            read_plan(&config, "req-1"),
            Err(PlanError::Unsafe(_))
        ));
    }

    #[test]
    fn refuses_wrong_mode_owner_and_size() {
        let (dir, mut config, path) = setup();
        for mode in [0o644, 0o660, 0o642] {
            put(&path, b"{}", mode);
            assert!(matches!(
                read_plan(&config, "req-1"),
                Err(PlanError::Unsafe(_))
            ));
        }
        put(&path, &vec![b' '; MAX_PLAN_BYTES], 0o640);
        assert_eq!(read_plan(&config, "req-1").unwrap().len(), MAX_PLAN_BYTES);
        put(&path, &vec![b' '; MAX_PLAN_BYTES + 1], 0o640);
        assert!(matches!(
            read_plan(&config, "req-1"),
            Err(PlanError::Unsafe(_))
        ));

        put(&path, b"{}", 0o640);
        config.owner_uid = Some(fs::metadata(&path).unwrap().uid() + 1);
        assert!(matches!(
            read_plan(&config, "req-1"),
            Err(PlanError::Unsafe(_))
        ));

        config.owner_uid = None;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            read_plan(&config, "req-1"),
            Err(PlanError::Unsafe(_))
        ));
    }
}

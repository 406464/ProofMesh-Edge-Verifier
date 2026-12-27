//! Builds the `LEAN_PATH` view of one job from the read-only CAS with hard links.
//!
//! A hard link is another name for the same file: contents, attributes and permissions are
//! shared with the CAS original. So nothing here may change them through the new name, and
//! the platform sandbox must never make `lib` writable.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::outcome::SandboxError;

type Result<T> = std::result::Result<T, SandboxError>;

const MAX_ENTRIES: usize = 262_144;
const MAX_DEPTH: usize = 64;
const MAX_RELATIVE_BYTES: usize = 1024;
const MAX_COMPONENT_UTF16: usize = 200;
const MAX_JOB_NAME: usize = 64;

/// One file of the view. Both paths are relative, `/`-separated and untrusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceEntry {
    /// Location below `lib`, for example `Mathlib/Data/Nat/Basic.olean`.
    pub target: String,
    /// Location of the verified object below the CAS root.
    pub source: String,
}

/// What to do when the CAS and the job directory are on different volumes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrossVolume {
    /// Fail with `io::ErrorKind::CrossesDevices`.
    Reject,
    /// Copy instead, up to this many bytes for the whole workspace.
    Copy { max_total_bytes: u64 },
}

/// The directories of one job. Dropping it removes them on a best effort basis.
#[derive(Debug)]
pub struct JobWorkspace {
    root: PathBuf,
    identity: DirIdentity,
    names: Option<Names>,
    removed: bool,
}

impl JobWorkspace {
    /// Creates `<jobs_root>/pmev-job-<job_name>/{lib,src,scratch}` and fills `lib`.
    ///
    /// The list must name every file a module needs. If any listed file is missing or
    /// unacceptable the whole call fails and the partial directory is removed.
    /// CAS objects must be marked read-only.
    pub fn assemble(
        cas_root: &Path,
        jobs_root: &Path,
        job_name: &str,
        entries: &[WorkspaceEntry],
        cross_volume: CrossVolume,
    ) -> Result<Self> {
        check_job_name(job_name)?;
        let mut names = Names::default();
        let dirs = names.reserve(entries)?;
        let cas_root = checked_root(cas_root)?;
        let jobs_root = checked_root(jobs_root)?;

        let root = jobs_root.join(format!("pmev-job-{job_name}"));
        create_dir(&root, Audience::HostOnly).map_err(SandboxError::io("create job directory"))?;
        // From here on every early return drops `workspace`, which removes the directory.
        let workspace = Self {
            identity: dir_identity(&root).map_err(SandboxError::io("identify job directory"))?,
            root,
            names: Some(names),
            removed: false,
        };
        let lib = workspace.lib_dir();
        // Permissions are set when the directories are created. Setting them later could be
        // propagated through the hard links into the CAS.
        for dir in [&lib, &workspace.src_dir()] {
            create_dir(dir, Audience::ReadableBySandbox)
                .map_err(SandboxError::io("create job directory"))?;
        }
        create_dir(&workspace.scratch_dir(), Audience::Inherit)
            .map_err(SandboxError::io("create job directory"))?;

        workspace.fill(&cas_root, &dirs, entries, cross_volume)?;
        Ok(workspace)
    }

    /// A complete shared base never needs another insertion. Release the
    /// case-folded path index and permanently disable additions to this view.
    pub fn seal_library(&mut self) {
        self.names = None;
    }

    /// Adds more CAS objects to `lib`, for example modules compiled by an earlier run.
    ///
    /// Do not call it while a program is running on this workspace. The same rules as for
    /// `assemble` apply, also against the files already present: on any error the whole job
    /// directory is removed and the workspace is unusable. `max_total_bytes` counts per call.
    pub fn add_library_files(
        &mut self,
        cas_root: &Path,
        entries: &[WorkspaceEntry],
        cross_volume: CrossVolume,
    ) -> Result<()> {
        if self.removed {
            return Err(SandboxError::invalid("job directory was already removed"));
        }
        let Some(names) = self.names.as_mut() else {
            return Err(SandboxError::invalid("the library is sealed"));
        };
        let added = checked_root(cas_root)
            .and_then(|root| names.reserve(entries).map(|dirs| (root, dirs)))
            .and_then(|(root, dirs)| self.fill(&root, &dirs, entries, cross_volume));
        if added.is_err() {
            // The first error matters more. `Drop` tries again if this fails.
            let _ = self.remove_once();
        }
        added
    }

    fn fill(
        &self,
        cas_root: &Path,
        dirs: &[String],
        entries: &[WorkspaceEntry],
        cross_volume: CrossVolume,
    ) -> Result<()> {
        let lib = self.lib_dir();
        for dir in dirs {
            // `create_dir` fails on any existing name, including a short-name alias.
            create_dir(&join(&lib, dir), Audience::Inherit)
                .map_err(SandboxError::io("create library directory"))?;
        }
        let mut checked_dirs = HashSet::new();
        let mut copy_budget = match cross_volume {
            CrossVolume::Reject => None,
            CrossVolume::Copy { max_total_bytes } => Some(max_total_bytes),
        };
        for entry in entries {
            let source = checked_source(cas_root, &entry.source, &mut checked_dirs)?;
            let target = join(&lib, &entry.target);
            match (fs::hard_link(&source, &target), &mut copy_budget) {
                (Ok(()), _) => {}
                (Err(e), Some(budget)) if e.kind() == io::ErrorKind::CrossesDevices => {
                    copy_bounded(&source, &target, budget)
                        .map_err(SandboxError::io("copy CAS object across volumes"))?;
                }
                (Err(e), _) => {
                    return Err(SandboxError::Io {
                        context: "hard link CAS object",
                        source: e,
                    })
                }
            }
        }
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The `LEAN_PATH` entry. List it in `ExecSpec::read_only`.
    pub fn lib_dir(&self) -> PathBuf {
        self.root.join("lib")
    }

    /// Input sources. List it in `ExecSpec::read_only`.
    pub fn src_dir(&self) -> PathBuf {
        self.root.join("src")
    }

    /// Empty directory for `ExecSpec::scratch`.
    pub fn scratch_dir(&self) -> PathBuf {
        self.root.join("scratch")
    }

    /// Writes one new input file below `src` and returns its path.
    pub fn write_source(&self, target: &str, contents: &[u8]) -> Result<PathBuf> {
        check_relative(target)?;
        let mut path = self.src_dir();
        let mut parts = target.split('/').peekable();
        while let Some(part) = parts.next() {
            path.push(part);
            if parts.peek().is_some() {
                match create_dir(&path, Audience::Inherit) {
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => {}
                    other => other.map_err(SandboxError::io("create source directory"))?,
                }
            }
        }
        fs::File::create_new(&path)
            .and_then(|mut file| file.write_all(contents))
            .map_err(SandboxError::io("write source file"))?;
        Ok(path)
    }

    /// Removes the job directory and reports failures, unlike `Drop`.
    pub fn remove(mut self) -> Result<()> {
        self.remove_once()
            .map_err(SandboxError::io("remove job directory"))
    }

    fn remove_once(&mut self) -> io::Result<()> {
        if self.removed {
            return Ok(());
        }
        // Whatever sits at this path now must still be the directory created above.
        if dir_identity(&self.root)? != self.identity {
            return Err(io::Error::other("job directory was replaced"));
        }
        // Does not follow links and unlinks read-only files without clearing the attribute,
        // which would otherwise be cleared on the CAS original as well.
        fs::remove_dir_all(&self.root)?;
        self.removed = true;
        Ok(())
    }
}

impl Drop for JobWorkspace {
    fn drop(&mut self) {
        let _ = self.remove_once();
    }
}

/// Every name in `lib`: case-folded path to (exact spelling, is a directory).
#[derive(Debug, Default)]
struct Names {
    seen: HashMap<String, (String, bool)>,
    files: usize,
}

impl Names {
    /// Validates new entries and returns the directories to create, parents first.
    fn reserve(&mut self, entries: &[WorkspaceEntry]) -> Result<Vec<String>> {
        if entries.len() > MAX_ENTRIES - self.files {
            return Err(SandboxError::invalid("too many workspace entries"));
        }
        self.files += entries.len();
        let mut dirs = Vec::new();
        for entry in entries {
            check_relative(&entry.source)?;
            check_relative(&entry.target)?;
            let target = entry.target.as_str();
            let ends = target.match_indices('/').map(|(at, _)| (at, true));
            for (end, is_dir) in ends.chain([(target.len(), false)]) {
                let path = &target[..end];
                match self.seen.insert(fold_case(path), (path.to_owned(), is_dir)) {
                    None if is_dir => dirs.push(path.to_owned()),
                    None => {}
                    Some((old, true)) if is_dir && old == path => {}
                    Some((old, _)) => {
                        return Err(SandboxError::invalid(format!(
                            "workspace paths collide: {old:?} and {path:?}"
                        )))
                    }
                }
            }
        }
        Ok(dirs)
    }
}

/// Slightly coarser than what NTFS does, so it can only reject more.
fn fold_case(path: &str) -> String {
    path.chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

fn check_job_name(name: &str) -> Result<()> {
    let ok = (1..=MAX_JOB_NAME).contains(&name.len())
        && !name.ends_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(SandboxError::invalid("invalid job name"))
    }
}

/// The same strict rules on every platform, so a manifest is portable or refused.
fn check_relative(path: &str) -> Result<()> {
    let ok = path.len() <= MAX_RELATIVE_BYTES
        && path.split('/').count() <= MAX_DEPTH
        && path.split('/').all(is_safe_component);
    if ok {
        Ok(())
    } else {
        // Truncated: the text is untrusted and may be huge.
        let shown: String = path.chars().take(120).collect();
        Err(SandboxError::invalid(format!(
            "unsafe workspace path {shown:?}"
        )))
    }
}

fn is_safe_component(name: &str) -> bool {
    !name.is_empty()
        && name.encode_utf16().count() <= MAX_COMPONENT_UTF16
        && !name.ends_with(['.', ' '])
        && !name.starts_with(' ')
        && !name
            .chars()
            .any(|c| c.is_control() || "<>:\"|?*\\/".contains(c))
        && !is_device_name(name)
}

/// Windows resolves these to devices with any extension, in any directory.
fn is_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    let stem = stem.to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$" | "CLOCK$"
    ) {
        return true;
    }
    let digit = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    digit.is_some_and(|rest| {
        let mut chars = rest.chars();
        matches!(
            chars.next(),
            Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}')
        ) && chars.next().is_none()
    })
}

fn join(root: &Path, relative: &str) -> PathBuf {
    let mut path = root.to_path_buf();
    path.extend(relative.split('/'));
    path
}

fn checked_root(path: &Path) -> Result<PathBuf> {
    let path = std::path::absolute(path).map_err(SandboxError::io("resolve directory"))?;
    let meta = fs::symlink_metadata(&path).map_err(SandboxError::io("inspect directory"))?;
    if is_link(&meta) || !meta.is_dir() {
        return Err(SandboxError::invalid(
            "CAS and job roots must be real directories",
        ));
    }
    Ok(path)
}

fn checked_source(
    cas_root: &Path,
    relative: &str,
    checked_dirs: &mut HashSet<PathBuf>,
) -> Result<PathBuf> {
    let inspect =
        |path: &Path| fs::symlink_metadata(path).map_err(SandboxError::io("inspect CAS object"));
    let path = join(cas_root, relative);
    for dir in path.ancestors().skip(1).take_while(|dir| *dir != cas_root) {
        if checked_dirs.contains(dir) {
            break;
        }
        let meta = inspect(dir)?;
        if is_link(&meta) || !meta.is_dir() {
            return Err(SandboxError::invalid(
                "CAS object is behind a link or not in a directory",
            ));
        }
        checked_dirs.insert(dir.to_path_buf());
    }
    let meta = inspect(&path)?;
    if is_link(&meta) || !meta.is_file() {
        return Err(SandboxError::invalid("CAS object is not a regular file"));
    }
    if !meta.permissions().readonly() {
        return Err(SandboxError::invalid("CAS object is not read-only"));
    }
    Ok(path)
}

fn copy_bounded(source: &Path, target: &Path, budget: &mut u64) -> io::Result<()> {
    let input = fs::File::open(source)?;
    let mut output = fs::File::create_new(target)?;
    let copied = io::copy(&mut input.take(budget.saturating_add(1)), &mut output)?;
    *budget = budget.checked_sub(copied).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::QuotaExceeded,
            "cross-volume copy exceeds its byte limit",
        )
    })?;
    let mut permissions = output.metadata()?.permissions();
    permissions.set_readonly(true);
    fs::set_permissions(target, permissions)
}

/// Who besides the host user may open a new directory.
#[derive(Clone, Copy)]
enum Audience {
    HostOnly,
    ReadableBySandbox,
    Inherit,
}

#[cfg(windows)]
use windows_impl::{create_dir, dir_identity, is_link, DirIdentity};

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use crate::windows_job;
    use std::os::windows::fs::MetadataExt;

    pub(super) type DirIdentity = (u32, u64);

    pub(super) fn is_link(meta: &fs::Metadata) -> bool {
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        // Covers junctions and every other reparse point, not only symbolic links.
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    pub(super) fn dir_identity(path: &Path) -> io::Result<DirIdentity> {
        let info = windows_job::file_identity(path)?;
        Ok((info.volume, info.index))
    }

    pub(super) fn create_dir(path: &Path, audience: Audience) -> io::Result<()> {
        match audience {
            Audience::HostOnly => windows_job::create_protected_dir(path, false),
            Audience::ReadableBySandbox => windows_job::create_protected_dir(path, true),
            Audience::Inherit => fs::create_dir(path),
        }
    }
}

#[cfg(unix)]
use unix_impl::{create_dir, dir_identity, is_link, DirIdentity};

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    pub(super) type DirIdentity = (u64, u64);

    pub(super) fn is_link(meta: &fs::Metadata) -> bool {
        meta.file_type().is_symlink()
    }

    pub(super) fn dir_identity(path: &Path) -> io::Result<DirIdentity> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_dir() {
            return Err(io::Error::other("job directory was replaced"));
        }
        Ok((meta.dev(), meta.ino()))
    }

    pub(super) fn create_dir(path: &Path, _: Audience) -> io::Result<()> {
        fs::DirBuilder::new().mode(0o700).create(path)
    }
}

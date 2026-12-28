//! Linux checks for a cached, signed base. The view already owns the file
//! names and pins, so only directory identities and entry counts live here.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::{JobControl, JobWorkspace, LocalStore, ResolvedFile};

type Identity = (u64, u64);

pub(super) struct Snapshot {
    jobs: Identity,
    root: Identity,
    lib: Identity,
    dirs: Box<[(Box<str>, Identity)]>,
    members: usize,
    cas: Option<Identity>,
    shards: Box<[(u8, Identity)]>,
}

fn changed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "base view changed")
}

fn parent(path: &Path) -> io::Result<&Path> {
    path.parent().ok_or_else(changed)
}

fn directory(path: &Path) -> io::Result<Identity> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return Err(changed());
    }
    Ok((meta.dev(), meta.ino()))
}

fn check_cancel(control: &JobControl) -> io::Result<()> {
    if control.cancelled() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(())
}

/// Every expected child is checked separately. Counting also rules out
/// unexpected modules without storing another set of all file names.
fn count_children(path: &Path, left: &mut usize, control: Option<&JobControl>) -> io::Result<()> {
    for child in fs::read_dir(path)? {
        if let Some(control) = control {
            check_cancel(control)?;
        }
        child?;
        *left = left.checked_sub(1).ok_or_else(changed)?;
    }
    Ok(())
}

/// The old hard link may still be usable after replacement of the CAS name.
/// Check both names against the pin, reusing one path buffer for the tree.
fn check_files(lib: &Path, files: &[ResolvedFile], control: Option<&JobControl>) -> io::Result<()> {
    let mut path = PathBuf::new();
    for file in files {
        if let Some(control) = control {
            check_cancel(control)?;
        }
        path.clear();
        path.push(lib);
        path.push(&file.target);
        if !file.file.is_current() || !file.file.matches_link(&fs::symlink_metadata(&path)?) {
            return Err(changed());
        }
    }
    Ok(())
}

impl Snapshot {
    pub(super) fn capture(workspace: &JobWorkspace, files: &[ResolvedFile]) -> io::Result<Self> {
        let jobs = directory(parent(workspace.root())?)?;
        let root = directory(workspace.root())?;
        let lib_path = workspace.lib_dir();
        let lib = directory(&lib_path)?;

        // Count each target once, including when different packs supplied the
        // same file. The temporary references are discarded before publication.
        let mut targets = Vec::with_capacity(files.len());
        let mut parents = BTreeSet::new();
        for file in files {
            let target = file.target.as_str();
            if target
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
            {
                return Err(changed());
            }
            targets.push(target);
            for (end, _) in target.rmatch_indices('/') {
                if !parents.insert(&target[..end]) {
                    break;
                }
            }
        }
        targets.sort_unstable();
        targets.dedup();
        let members = targets.len() + parents.len();
        drop(targets);

        let mut left = members;
        count_children(&lib_path, &mut left, None)?;
        let mut dirs = Vec::with_capacity(parents.len());
        // Lexical order checks each ancestor before walking its children.
        for name in parents {
            let path = lib_path.join(name);
            let id = directory(&path)?;
            count_children(&path, &mut left, None)?;
            dirs.push((Box::<str>::from(name), id));
        }
        if left != 0 {
            return Err(changed());
        }

        let mut cas = None;
        let mut seen = [false; 256];
        let mut shards = Vec::new();
        for file in files {
            let prefix = file.file.hash().as_bytes()[0];
            if !seen[usize::from(prefix)] {
                let path = file.file.path();
                let shard = parent(&path)?;
                if cas.is_none() {
                    cas = Some(directory(parent(shard)?)?);
                }
                shards.push((prefix, directory(shard)?));
                seen[usize::from(prefix)] = true;
            }
        }
        check_files(&lib_path, files, None)?;
        Ok(Self {
            jobs,
            root,
            lib,
            dirs: dirs.into_boxed_slice(),
            members,
            cas,
            shards: shards.into_boxed_slice(),
        })
    }

    /// `files` is the immutable pin list stored alongside this snapshot.
    pub(super) fn intact(
        &self,
        workspace: &JobWorkspace,
        files: &[ResolvedFile],
        store: &LocalStore,
        control: &JobControl,
    ) -> io::Result<bool> {
        match self.check(workspace, files, store, control) {
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::InvalidData
                        | io::ErrorKind::NotFound
                        | io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(false)
            }
            result => result,
        }
    }

    fn check(
        &self,
        workspace: &JobWorkspace,
        files: &[ResolvedFile],
        store: &LocalStore,
        control: &JobControl,
    ) -> io::Result<bool> {
        check_cancel(control)?;
        let lib = workspace.lib_dir();
        if files.len() < self.members - self.dirs.len()
            || directory(parent(workspace.root())?)? != self.jobs
            || directory(workspace.root())? != self.root
            || directory(&lib)? != self.lib
        {
            return Ok(false);
        }
        let mut left = self.members;
        count_children(&lib, &mut left, Some(control))?;
        for (name, id) in &self.dirs {
            check_cancel(control)?;
            let path = lib.join(name.as_ref());
            if directory(&path)? != *id {
                return Ok(false);
            }
            count_children(&path, &mut left, Some(control))?;
        }
        if left != 0 {
            return Ok(false);
        }

        let cas = directory(store.root())?;
        if self.cas.is_some_and(|expected| expected != cas) {
            return Ok(false);
        }
        for (prefix, id) in &self.shards {
            check_cancel(control)?;
            if directory(&store.root().join(format!("{prefix:02x}")))? != *id {
                return Ok(false);
            }
        }
        check_files(&lib, files, Some(control))?;
        check_cancel(control)?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::loop_runner::Stop;
    use pmev_cas::packfile::FileKind;
    use pmev_sandbox::workspace_asm::{CrossVolume, WorkspaceEntry};

    const TARGET: &str = "Dep/Inner/A.olean";

    fn fixture() -> (
        tempfile::TempDir,
        LocalStore,
        JobWorkspace,
        Vec<ResolvedFile>,
        JobControl,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let jobs = dir.path().join("jobs");
        fs::create_dir(&jobs).unwrap();
        let store = LocalStore::open(dir.path().join("cas"), 1 << 20).unwrap();
        let file = store.put_bytes(blake3::hash(b"data"), b"data").unwrap();
        let entry = WorkspaceEntry {
            target: TARGET.into(),
            source: file.relative_path(),
        };
        let workspace =
            JobWorkspace::assemble(store.root(), &jobs, "base", &[entry], CrossVolume::Reject)
                .unwrap();
        let files = vec![ResolvedFile {
            target: TARGET.into(),
            kind: FileKind::Olean,
            file,
        }];
        let control = JobControl::new(Instant::now() + Duration::from_secs(60));
        (dir, store, workspace, files, control)
    }

    #[test]
    fn repeated_targets_do_not_hide_extra_files_and_cancellation_is_distinct() {
        let (_dir, store, workspace, mut files, control) = fixture();
        files.push(ResolvedFile {
            target: TARGET.into(),
            kind: FileKind::Olean,
            file: store.get(&files[0].file.hash()).unwrap(),
        });
        let snapshot = Snapshot::capture(&workspace, &files).unwrap();
        let check = || snapshot.intact(&workspace, &files, &store, &control);
        assert!(check().unwrap());
        let extra = workspace.lib_dir().join("Dep/Extra.olean");
        fs::write(&extra, b"extra").unwrap();
        assert!(!check().unwrap());
        assert!(Snapshot::capture(&workspace, &files).is_err());
        fs::remove_file(extra).unwrap();
        assert!(check().unwrap());
        control.stop(Stop::Cancelled);
        assert_eq!(check().unwrap_err().kind(), io::ErrorKind::Interrupted);
    }

    #[test]
    fn rejects_replaced_directories_and_same_length_lookalikes() {
        let (dir, store, workspace, files, control) = fixture();
        let snapshot = Snapshot::capture(&workspace, &files).unwrap();
        let intact = || {
            snapshot
                .intact(&workspace, &files, &store, &control)
                .unwrap()
        };
        let inner = workspace.lib_dir().join("Dep/Inner");
        let moved = dir.path().join("moved");
        fs::rename(&inner, &moved).unwrap();
        symlink(&moved, &inner).unwrap();
        assert!(!intact());
        fs::remove_file(&inner).unwrap();
        fs::create_dir(&inner).unwrap();
        let target = workspace.lib_dir().join(TARGET);
        fs::hard_link(files[0].file.path(), &target).unwrap();
        assert!(!intact());
        fs::remove_file(&target).unwrap();
        fs::remove_dir(&inner).unwrap();
        fs::rename(&moved, &inner).unwrap();
        assert!(intact());
        fs::remove_file(&target).unwrap();
        fs::copy(files[0].file.path(), &target).unwrap();
        assert!(!intact());
    }

    #[test]
    fn rejects_linked_shards_and_detects_a_missing_cas_name_despite_the_live_link() {
        let (dir, store, workspace, files, control) = fixture();
        let snapshot = Snapshot::capture(&workspace, &files).unwrap();
        let intact = || {
            snapshot
                .intact(&workspace, &files, &store, &control)
                .unwrap()
        };
        let path = files[0].file.path();
        let shard = path.parent().unwrap();
        let moved = dir.path().join("moved");
        fs::rename(shard, &moved).unwrap();
        symlink(&moved, shard).unwrap();
        assert!(!intact());
        fs::remove_file(shard).unwrap();
        fs::rename(&moved, shard).unwrap();
        assert!(intact());
        fs::remove_file(path).unwrap();
        assert!(workspace.lib_dir().join(TARGET).is_file());
        assert!(!intact());
        assert!(!store.contains(&files[0].file.hash()));
    }
}

//! Assembling and removing job workspaces, including hostile manifests.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use pmev_sandbox::outcome::SandboxError;
use pmev_sandbox::workspace_asm::{CrossVolume, JobWorkspace, WorkspaceEntry};

struct Fixture {
    base: PathBuf,
    cas: PathBuf,
    jobs: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        Self::below(Path::new(env!("CARGO_TARGET_TMPDIR")))
    }

    fn below(root: &Path) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let base = root.join(format!(
            "pmev-asm-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let (cas, jobs) = (base.join("cas"), base.join("jobs"));
        fs::create_dir_all(&cas).unwrap();
        fs::create_dir(&jobs).unwrap();
        Self { base, cas, jobs }
    }

    fn object(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.cas.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();
        set_readonly(&path, true);
        path
    }

    fn assemble(&self, entries: &[(&str, &str)]) -> Result<JobWorkspace, SandboxError> {
        self.assemble_with(entries, CrossVolume::Reject)
    }

    fn assemble_with(
        &self,
        entries: &[(&str, &str)],
        cross_volume: CrossVolume,
    ) -> Result<JobWorkspace, SandboxError> {
        let entries: Vec<_> = entries
            .iter()
            .map(|(target, source)| WorkspaceEntry {
                target: (*target).into(),
                source: (*source).into(),
            })
            .collect();
        JobWorkspace::assemble(&self.cas, &self.jobs, "t", &entries, cross_volume)
    }

    fn no_jobs_left(&self) -> bool {
        fs::read_dir(&self.jobs).unwrap().next().is_none()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn set_readonly(path: &Path, readonly: bool) {
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_readonly(readonly);
    fs::set_permissions(path, permissions).unwrap();
}

#[test]
fn links_the_listed_files_and_leaves_the_cas_untouched() {
    let f = Fixture::new();
    let a = f.object("aa/1", "olean");
    f.object("bb/2", "private");
    let job = f
        .assemble(&[
            ("Mathlib/Data/A.olean", "aa/1"),
            ("Mathlib/Data/A.olean.private", "bb/2"),
            ("Mathlib.olean", "aa/1"),
        ])
        .unwrap();
    let linked = job.lib_dir().join("Mathlib").join("Data").join("A.olean");
    assert_eq!(fs::read(&linked).unwrap(), b"olean");
    assert_eq!(
        fs::read(linked.with_extension("olean.private")).unwrap(),
        b"private"
    );
    assert!(fs::metadata(&linked).unwrap().permissions().readonly());
    // Same file, not a copy: a change of the original shows up through the link.
    set_readonly(&a, false);
    fs::write(&a, "changed").unwrap();
    set_readonly(&a, true);
    assert_eq!(fs::read(&linked).unwrap(), b"changed");

    let root = job.root().to_path_buf();
    job.remove().unwrap();
    assert!(!root.exists());
    assert_eq!(fs::read(&a).unwrap(), b"changed");
    assert!(fs::metadata(&a).unwrap().permissions().readonly());
}

#[test]
fn drop_removes_only_the_own_directory() {
    let f = Fixture::new();
    f.object("a", "x");
    fs::create_dir(f.jobs.join("pmev-job-other")).unwrap();
    let job = f.assemble(&[("A.olean", "a")]).unwrap();
    job.write_source("Deep/Main.lean", b"x").unwrap();
    // The directory exists already.
    let entries = [];
    assert!(JobWorkspace::assemble(&f.cas, &f.jobs, "t", &entries, CrossVolume::Reject).is_err());
    assert!(job.lib_dir().join("A.olean").exists());
    drop(job);
    let left: Vec<_> = fs::read_dir(&f.jobs)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(left, ["pmev-job-other"]);
}

#[test]
fn a_replaced_directory_is_not_removed() {
    let f = Fixture::new();
    let job = f.assemble(&[]).unwrap();
    let root = job.root().to_path_buf();
    fs::rename(&root, f.jobs.join("moved")).unwrap();
    fs::create_dir(&root).unwrap();
    fs::write(root.join("foreign"), "x").unwrap();
    assert!(job.remove().is_err());
    assert!(root.join("foreign").exists());
}

#[test]
fn a_missing_or_unacceptable_object_leaves_nothing_behind() {
    let f = Fixture::new();
    f.object("good", "x");
    let writable = f.object("writable", "x");
    set_readonly(&writable, false);
    fs::create_dir(f.cas.join("dir")).unwrap();
    for source in ["missing", "missing/deeper", "writable", "dir", "good/below"] {
        let result = f.assemble(&[("A.olean", "good"), ("A.olean.server", source)]);
        assert!(result.is_err(), "{source}");
        assert!(f.no_jobs_left(), "{source}");
    }
}

#[test]
fn unsafe_names_are_refused_before_anything_is_created() {
    let f = Fixture::new();
    f.object("a", "x");
    let long = "x".repeat(201);
    let deep = "d/".repeat(64) + "f";
    let bad = [
        "",
        "/",
        "/abs",
        "a//b",
        "a/",
        ".",
        "..",
        "../x",
        "a/../b",
        "a/./b",
        "a\\b",
        "..\\x",
        "C:x",
        "C:/x",
        "a:stream",
        "\\\\server\\x",
        "a\0b",
        "a\nb",
        "a*",
        "a?",
        "a|b",
        "a<b",
        "a\"",
        "a.",
        "a ",
        " a",
        "dir./x",
        "CON",
        "con",
        "nul.olean",
        "NUL .txt",
        "a/Aux.x/b",
        "COM1",
        "com0.x",
        "LPT9.olean",
        "COM\u{b9}",
        "CONIN$",
        &long,
        &deep,
    ];
    for name in bad {
        for entry in [(name, "a"), ("A.olean", name)] {
            let error = f.assemble(&[entry]).err();
            assert!(
                matches!(error, Some(SandboxError::InvalidRequest(_))),
                "{entry:?}: {error:?}"
            );
        }
        let job = f.assemble(&[]).unwrap();
        assert!(job.write_source(name, b"x").is_err(), "{name:?}");
    }
    assert!(f.no_jobs_left());
    // Similar but harmless names stay usable.
    let good = [
        "CONs.olean",
        "COM10",
        "Nullary.olean",
        ".hidden",
        "\u{4f60}.olean",
    ];
    f.assemble(&good.map(|name| (name, "a"))).unwrap();
}

#[test]
fn colliding_targets_are_refused() {
    let f = Fixture::new();
    f.object("a", "x");
    let cases: [&[(&str, &str)]; 6] = [
        &[("A.olean", "a"), ("A.olean", "a")],
        &[("A.olean", "a"), ("a.OLEAN", "a")],
        &[("Dir/A", "a"), ("dir/B", "a")],
        &[("A", "a"), ("A/B", "a")],
        &[("A/B", "a"), ("a", "a")],
        &[("\u{c9}.x", "a"), ("\u{e9}.x", "a")],
    ];
    for entries in cases {
        let error = f.assemble(entries).err();
        assert!(
            matches!(error, Some(SandboxError::InvalidRequest(_))),
            "{entries:?}: {error:?}"
        );
        assert!(f.no_jobs_left());
    }
}

#[test]
fn job_names_cannot_escape() {
    let f = Fixture::new();
    let long = "x".repeat(65);
    for name in [
        "", "../x", "a/b", "a\\b", "a:b", "a.", "a b", "\u{e9}", &long,
    ] {
        let result = JobWorkspace::assemble(&f.cas, &f.jobs, name, &[], CrossVolume::Reject);
        assert!(result.is_err(), "{name:?}");
    }
    assert!(f.no_jobs_left());
}

/// A directory link that needs no special privilege.
fn link_dir(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([link, target])
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }
}

#[test]
fn links_inside_the_cas_and_linked_roots_are_refused() {
    let f = Fixture::new();
    f.object("real/a", "x");
    let outside = f.base.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("a"), "secret").unwrap();
    set_readonly(&outside.join("a"), true);
    link_dir(&outside, &f.cas.join("link"));
    link_dir(&f.cas, &f.base.join("cas-link"));
    link_dir(&f.jobs, &f.base.join("jobs-link"));

    let error = f.assemble(&[("A", "real/a"), ("B", "link/a")]).err();
    assert!(
        matches!(error, Some(SandboxError::InvalidRequest(_))),
        "{error:?}"
    );
    for (cas, jobs) in [("cas-link", "jobs"), ("cas", "jobs-link")] {
        let (cas, jobs) = (f.base.join(cas), f.base.join(jobs));
        assert!(JobWorkspace::assemble(&cas, &jobs, "t", &[], CrossVolume::Reject).is_err());
    }
    assert!(f.no_jobs_left());
}

#[test]
fn removing_a_workspace_does_not_follow_links() {
    let f = Fixture::new();
    let outside = f.base.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("keep"), "x").unwrap();
    let job = f.assemble(&[]).unwrap();
    link_dir(&outside, &job.scratch_dir().join("jump"));
    job.remove().unwrap();
    assert!(outside.join("keep").exists());
}

/// Runs only where the temporary directory and the target directory are on two volumes.
#[test]
fn crossing_volumes_is_an_error_or_a_bounded_copy() {
    let here = Fixture::new();
    let there = Fixture::below(&std::env::temp_dir());
    let object = here.object("a", "0123456789");
    if fs::hard_link(&object, there.base.join("probe")).is_ok() {
        println!("SKIPPED: only one volume available");
        return;
    }
    let assemble = |mode| {
        let entries = ["A", "B"].map(|target| WorkspaceEntry {
            target: target.into(),
            source: "a".into(),
        });
        JobWorkspace::assemble(&here.cas, &there.jobs, "t", &entries, mode)
    };
    match assemble(CrossVolume::Reject) {
        Err(SandboxError::Io { source, .. }) => {
            assert_eq!(source.kind(), io::ErrorKind::CrossesDevices)
        }
        other => panic!("{other:?}"),
    }
    let max_total_bytes = 19;
    assert!(assemble(CrossVolume::Copy { max_total_bytes }).is_err());
    assert!(there.no_jobs_left());

    let max_total_bytes = 20;
    let job = assemble(CrossVolume::Copy { max_total_bytes }).unwrap();
    let copy = job.lib_dir().join("B");
    assert_eq!(fs::read(&copy).unwrap(), b"0123456789");
    assert!(fs::metadata(&copy).unwrap().permissions().readonly());
    job.remove().unwrap();
    assert!(there.no_jobs_left());
}

#[test]
fn assembles_a_large_tree() {
    let f = Fixture::new();
    f.object("a", "x");
    let targets: Vec<_> = (0..1000)
        .map(|i| format!("Lib/D{}/M{i}.olean", i % 40))
        .collect();
    let entries: Vec<_> = targets.iter().map(|t| (t.as_str(), "a")).collect();
    let started = std::time::Instant::now();
    let job = f.assemble(&entries).unwrap();
    println!("1000 links, 41 directories: {:?}", started.elapsed());
    assert_eq!(fs::read_dir(job.lib_dir().join("Lib")).unwrap().count(), 40);
    let started = std::time::Instant::now();
    job.remove().unwrap();
    println!("removed in {:?}", started.elapsed());
}

#[test]
fn sealed_library_rejects_further_additions_without_losing_its_files() {
    let f = Fixture::new();
    f.object("a", "data");
    let mut job = f.assemble(&[("M/A.olean", "a")]).unwrap();
    job.seal_library();
    assert!(job
        .add_library_files(&f.cas, &[], CrossVolume::Reject)
        .is_err());
    assert_eq!(fs::read(job.lib_dir().join("M/A.olean")).unwrap(), b"data");
    job.remove().unwrap();
}

#[test]
fn files_can_be_added_later_under_the_same_rules() {
    let entry = |target: &str, source: &str| WorkspaceEntry {
        target: target.into(),
        source: source.into(),
    };
    let f = Fixture::new();
    let a = f.object("a", "a");
    f.object("b", "b");
    let start = || f.assemble(&[("M/A.olean", "a")]).unwrap();

    let mut job = start();
    let more = [entry("M/B.olean", "b"), entry("N/Deep/C.olean", "b")];
    job.add_library_files(&f.cas, &more, CrossVolume::Reject)
        .unwrap();
    for (name, contents) in [("M/A", "a"), ("M/B", "b"), ("N/Deep/C", "b")] {
        let path = job.lib_dir().join(format!("{name}.olean"));
        assert_eq!(fs::read_to_string(path).unwrap(), contents);
    }
    job.remove().unwrap();

    // Collisions with files that are already there count, in any letter case.
    for (target, source) in [
        ("M/A.olean", "b"),
        ("m/B.olean", "b"),
        ("M/a.olean", "b"),
        ("M", "b"),
        ("M/A.olean/x", "b"),
        ("../x", "b"),
        ("M/C.olean", "missing"),
    ] {
        let mut job = start();
        let entries = [entry("M/Good.olean", "b"), entry(target, source)];
        let result = job.add_library_files(&f.cas, &entries, CrossVolume::Reject);
        assert!(result.is_err(), "{target}");
        assert!(f.no_jobs_left(), "{target}");
        // Unusable from now on, even for a good request.
        let good = [entry("M/Good.olean", "b")];
        assert!(job
            .add_library_files(&f.cas, &good, CrossVolume::Reject)
            .is_err());
    }
    assert_eq!(fs::read_to_string(&a).unwrap(), "a");
    assert!(fs::metadata(&a).unwrap().permissions().readonly());
}

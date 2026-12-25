//! One-way layering between the workspace crates.
//!
//! Normal and build dependencies count, including optional, renamed and
//! platform-specific ones. Dev-dependencies do not, see decision D2.
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::Command,
};

/// Every workspace crate and all internal crates it may reach, directly or not.
/// The worker must never reach the store, the scheduler or the receipt signer.
const LAYERS: [(&str, &[&str]); 9] = [
    ("pmev-contract", &[]),
    ("pmev-store", &["pmev-contract"]),
    ("pmev-cas", &["pmev-contract"]),
    ("pmev-sandbox", &["pmev-contract"]),
    (
        "pmev-scheduler",
        &["pmev-contract", "pmev-store", "pmev-cas"],
    ),
    ("pmev-arbiter", &["pmev-contract", "pmev-store", "pmev-cas"]),
    (
        "pmev-server",
        &[
            "pmev-contract",
            "pmev-store",
            "pmev-cas",
            "pmev-sandbox",
            "pmev-scheduler",
            "pmev-arbiter",
        ],
    ),
    (
        "pmev-worker",
        &["pmev-contract", "pmev-cas", "pmev-sandbox"],
    ),
    ("xtask", &[]),
];

pub fn cargo_metadata(manifest: &Path) -> Result<Value, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args(["metadata", "--format-version=1", "--all-features"])
        .arg("--manifest-path")
        .arg(manifest)
        .output()
        .map_err(|err| format!("cannot run cargo metadata: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    serde_json::from_slice(&output.stdout).map_err(|err| format!("cargo metadata output: {err}"))
}

fn array<'a>(value: &'a Value, key: &str) -> Result<&'a Vec<Value>, String> {
    value[key]
        .as_array()
        .ok_or_else(|| format!("cargo metadata has no array `{key}`"))
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value[key]
        .as_str()
        .ok_or_else(|| format!("cargo metadata has no string `{key}`"))
}

/// List all layering violations, sorted and without duplicates.
pub fn violations(metadata: &Value) -> Result<Vec<String>, String> {
    let layers: BTreeMap<&str, &[&str]> = LAYERS.into_iter().collect();
    let mut names = BTreeMap::new();
    for package in array(metadata, "packages")? {
        names.insert(text(package, "id")?, text(package, "name")?);
    }
    let members: BTreeSet<&str> = array(metadata, "workspace_members")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let member_names: BTreeSet<&str> = members
        .iter()
        .filter_map(|id| names.get(id).copied())
        .collect();
    let internal = |name: &str| member_names.contains(name) || layers.contains_key(name);

    let mut found = BTreeSet::new();
    for name in &member_names {
        if !layers.contains_key(name) {
            found.insert(format!(
                "{name} has no layer; add it to xtask/src/layers.rs"
            ));
        }
    }

    // Declared dependencies, whether or not the current features enable them.
    for package in array(metadata, "packages")? {
        let name = text(package, "name")?;
        let Some(allowed) = layers.get(name) else {
            continue;
        };
        for dependency in array(package, "dependencies")? {
            let target = text(dependency, "name")?;
            if dependency["kind"] != "dev" && internal(target) && !allowed.contains(&target) {
                found.insert(format!("{name} must not depend on {target}"));
            }
        }
    }

    // The resolved graph, which also sees paths through other crates.
    let mut edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for node in array(&metadata["resolve"], "nodes")? {
        let targets = edges.entry(text(node, "id")?).or_default();
        for dependency in array(node, "deps")? {
            let kinds = array(dependency, "dep_kinds")?;
            if kinds.iter().any(|kind| kind["kind"] != "dev") {
                targets.push(text(dependency, "pkg")?);
            }
        }
    }
    for root in &members {
        let Some((name, allowed)) = names
            .get(root)
            .and_then(|name| Some((*name, *layers.get(name)?)))
        else {
            continue;
        };
        let mut seen = BTreeSet::from([*root]);
        let mut pending = vec![(*root, name.to_owned())];
        while let Some((id, path)) = pending.pop() {
            for next in edges.get(id).into_iter().flatten().copied() {
                if !seen.insert(next) {
                    continue;
                }
                let target = names.get(next).copied().unwrap_or(next);
                let path = format!("{path} -> {target}");
                // Direct edges were reported above.
                if id != *root && internal(target) && !allowed.contains(&target) {
                    found.insert(format!("{name} must not reach {target}: {path}"));
                }
                pending.push((next, path));
            }
        }
    }
    Ok(found.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU32, Ordering},
    };

    /// A throwaway workspace with the real crate names, resolved by real cargo.
    struct Workspace(PathBuf);

    impl Workspace {
        fn new() -> Self {
            static SEQ: AtomicU32 = AtomicU32::new(0);
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let root =
                std::env::temp_dir().join(format!("pmev-layers-{}-{seq}", std::process::id()));
            let this = Self(root);
            for (name, allowed) in LAYERS {
                let lines: Vec<String> = allowed.iter().map(|d| path_dependency(d)).collect();
                this.write(name, &format!("[dependencies]\n{}", lines.concat()));
            }
            fs::write(
                this.0.join("Cargo.toml"),
                "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\n",
            )
            .unwrap();
            this
        }

        fn write(&self, name: &str, tables: &str) {
            let dir = self.0.join("crates").join(name);
            fs::create_dir_all(dir.join("src")).unwrap();
            fs::write(dir.join("src/lib.rs"), "").unwrap();
            fs::write(
                dir.join("Cargo.toml"),
                format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{tables}"),
            )
            .unwrap();
        }

        /// Append to a manifest that already ends in its `[dependencies]` table.
        fn append(&self, name: &str, text: &str) {
            let path = self.0.join("crates").join(name).join("Cargo.toml");
            let old = fs::read_to_string(&path).unwrap();
            fs::write(path, old + text).unwrap();
        }

        fn violations(&self) -> Vec<String> {
            violations(&cargo_metadata(&self.0.join("Cargo.toml")).unwrap()).unwrap()
        }
    }

    impl Drop for Workspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn path_dependency(name: &str) -> String {
        format!("{name} = {{ path = \"../{name}\" }}\n")
    }

    #[test]
    fn this_repository_is_layered() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../Cargo.toml");
        let metadata = cargo_metadata(&manifest).unwrap();
        assert_eq!(violations(&metadata).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn the_intended_graph_passes_and_dev_dependencies_are_free() {
        let ws = Workspace::new();
        ws.append(
            "pmev-contract",
            &format!("[dev-dependencies]\n{}", path_dependency("pmev-arbiter")),
        );
        assert_eq!(ws.violations(), Vec::<String>::new());
    }

    #[test]
    fn direct_violations_are_found_in_every_form() {
        for (text, target) in [
            (path_dependency("pmev-arbiter"), "pmev-arbiter"),
            (path_dependency("pmev-store"), "pmev-store"),
            (path_dependency("pmev-scheduler"), "pmev-scheduler"),
            (
                format!("[build-dependencies]\n{}", path_dependency("pmev-store")),
                "pmev-store",
            ),
            (
                format!(
                    "[target.'cfg(windows)'.dependencies]\n{}",
                    path_dependency("pmev-arbiter")
                ),
                "pmev-arbiter",
            ),
            (
                format!(
                    "[target.'cfg(unix)'.dependencies]\n{}",
                    path_dependency("pmev-arbiter")
                ),
                "pmev-arbiter",
            ),
            (
                "signer = { package = \"pmev-arbiter\", path = \"../pmev-arbiter\" }\n".into(),
                "pmev-arbiter",
            ),
            (
                "pmev-arbiter = { path = \"../pmev-arbiter\", optional = true }\n".into(),
                "pmev-arbiter",
            ),
        ] {
            let ws = Workspace::new();
            ws.append("pmev-worker", &text);
            let expected = format!("pmev-worker must not depend on {target}");
            assert!(ws.violations().contains(&expected), "{text}");
        }
    }

    #[test]
    fn a_detour_through_another_crate_is_found() {
        let ws = Workspace::new();
        // Outside the workspace, so only the resolved graph can reveal it.
        let helper = ws.0.join("helper");
        fs::create_dir_all(helper.join("src")).unwrap();
        fs::write(helper.join("src/lib.rs"), "").unwrap();
        fs::write(
            helper.join("Cargo.toml"),
            "[package]\nname = \"helper\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
             [dependencies]\npmev-arbiter = { path = \"../crates/pmev-arbiter\" }\n",
        )
        .unwrap();
        fs::write(
            ws.0.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/*\"]\nexclude = [\"helper\"]\n",
        )
        .unwrap();
        ws.append("pmev-worker", "helper = { path = \"../../helper\" }\n");
        let found = ws.violations();
        for target in ["pmev-arbiter", "pmev-store"] {
            let start = format!("pmev-worker must not reach {target}: pmev-worker -> helper -> ");
            assert!(found.iter().any(|v| v.starts_with(&start)), "{found:?}");
        }
    }

    #[test]
    fn lower_layers_and_unknown_crates_are_checked() {
        let ws = Workspace::new();
        ws.write(
            "pmev-cas",
            &format!("[dependencies]\n{}", path_dependency("pmev-sandbox")),
        );
        ws.write("pmev-extra", "");
        let found = ws.violations();
        assert!(found.contains(&"pmev-cas must not depend on pmev-sandbox".into()));
        assert!(found
            .iter()
            .any(|v| v.starts_with("pmev-extra has no layer")));
        // Reached through pmev-cas as well.
        assert!(found
            .iter()
            .any(|v| v.starts_with("pmev-scheduler must not reach pmev-sandbox")));
    }

    #[test]
    fn unexpected_metadata_is_an_error_not_a_pass() {
        assert!(violations(&serde_json::json!({})).is_err());
        assert!(violations(&serde_json::json!({
            "packages": [], "workspace_members": [], "resolve": null
        }))
        .is_err());
    }
}

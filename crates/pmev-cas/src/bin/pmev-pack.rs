//! Builds, signs and checks base packs. Driven by `deploy/scripts/cook_base_pack.py`.
//!
//! ```text
//! pmev-pack build OUT PREFIX TOOLCHAIN EPOCH LEVEL RAW_LIMIT JOBS KEY_FILE... < modules
//! pmev-pack unpack PACKS OUT THRESHOLD PUBLIC_KEY...
//! pmev-pack public KEY_FILE
//! ```
//!
//! Each input line of `build` is tab separated: a module name, then the paths of all its relocated
//! files. Modules are packed in import order, up to RAW_LIMIT uncompressed bytes per pack. Every
//! pack becomes `ID.lcas`, `ID.obao` and `ID.ltoc`; `packs.tsv` lists them.
//!
//! `unpack` repeats offline what a worker does after downloading: it checks signatures, the bao
//! tree and every content hash. PACKS/packs.tsv stands in for the values sent by the server.
//!
//! A key file holds the 32-byte Ed25519 seed as 64 hex digits.
#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use blake3::Hash;
use ed25519_dalek::SigningKey;
use pmev_cas::bao_verify::Outboard;
use pmev_cas::packfile::{
    build_pack, plan_packs, sign_manifest, ExpectedPack, FileInput, FileKind, ModuleInput,
    ModuleLayout, PackSpec, TrustRoot, TrustRootSpec, TrustStore, Unpacker, BASE_NAMESPACES,
    MAX_FILE_LEN, MAX_LCAS_LEN, MAX_TOC_LEN,
};
use pmev_cas::relocator::{check_module_parts, module_imports, verify_group};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const INDEX: &str = "packs.tsv";

struct Module {
    name: String,
    files: Vec<(FileKind, PathBuf)>,
    layout: ModuleLayout,
    imports: Vec<String>,
    raw_len: u64,
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    let name = path.display();
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(max + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("{name}: {e}"))?;
    if bytes.len() as u64 > max {
        return Err(format!("{name}: larger than {max} bytes").into());
    }
    Ok(bytes)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|e| format!("{}: {e}", path.display()).into())
}

fn key_bytes(hex: &str) -> Result<[u8; 32]> {
    // Never echo the input: it may be a private key.
    Ok(*Hash::from_hex(hex.trim())
        .map_err(|_| "a key must be 64 hex digits")?
        .as_bytes())
}

fn signing_key(path: &str) -> Result<SigningKey> {
    let text = String::from_utf8(read_bounded(Path::new(path), 256)?);
    let text = text.map_err(|_| "a key must be 64 hex digits")?;
    Ok(SigningKey::from_bytes(&key_bytes(&text)?))
}

/// Runs `work` for every index on up to `jobs` threads and returns the results in order.
fn parallel<T: Send>(
    count: usize,
    jobs: usize,
    work: impl Fn(usize) -> Result<T> + Sync,
) -> Result<Vec<T>> {
    let next = AtomicUsize::new(0);
    let mut done: Vec<(usize, T)> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..jobs.clamp(1, 256))
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Relaxed);
                        if index >= count {
                            return Ok(done);
                        }
                        match work(index) {
                            Ok(value) => done.push((index, value)),
                            Err(error) => {
                                next.store(count, Relaxed);
                                return Err(error);
                            }
                        }
                    }
                })
            })
            .collect();
        let results: Vec<Result<Vec<_>>> = threads
            .into_iter()
            .map(|thread| {
                thread
                    .join()
                    .unwrap_or_else(|_| Err("worker panicked".into()))
            })
            .collect();
        let parts = results.into_iter().collect::<Result<Vec<_>>>()?;
        Ok::<_, Box<dyn Error + Send + Sync>>(parts.into_iter().flatten().collect())
    })?;
    done.sort_by_key(|(index, _)| *index);
    Ok(done.into_iter().map(|(_, value)| value).collect())
}

fn load(line: &str) -> Result<Module> {
    let mut fields = line.split('\t');
    let name = fields.next().unwrap_or_default().to_owned();
    let mut files = Vec::new();
    for path in fields {
        // Longest extension first: `.olean.private` is not `.private` of an unknown kind.
        let mut kinds = FileKind::ALL;
        kinds.sort_by_key(|kind| std::cmp::Reverse(kind.extension().len()));
        let kind = kinds
            .into_iter()
            .find(|kind| path.ends_with(kind.extension()))
            .ok_or_else(|| format!("{path}: unknown file kind"))?;
        files.push((kind, PathBuf::from(path)));
    }
    files.sort_by_key(|(kind, _)| *kind);
    let data = files
        .iter()
        .filter(|(kind, _)| *kind <= FileKind::OleanPrivate)
        .map(|(_, path)| read_bounded(path, MAX_FILE_LEN))
        .collect::<Result<Vec<_>>>()?;
    let parts: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let is_module = verify_group(&parts)
        .and_then(|_| check_module_parts(&parts))
        .map_err(|e| format!("{name}: {e}"))?;
    let mut raw_len = 0;
    for (_, path) in &files {
        raw_len += fs::metadata(path)?.len();
    }
    Ok(Module {
        imports: module_imports(parts[0]).map_err(|e| format!("{name}: {e}"))?,
        name,
        files,
        layout: if is_module {
            ModuleLayout::WithSidecars
        } else {
            ModuleLayout::Plain
        },
        raw_len,
    })
}

/// Depth-first import order. Imports outside `modules` belong to other packs and are skipped.
fn import_order(mut modules: Vec<Module>) -> Result<Vec<Module>> {
    modules.sort_by(|a, b| a.name.cmp(&b.name));
    let index: HashMap<&str, usize> = modules
        .iter()
        .enumerate()
        .map(|(i, module)| (module.name.as_str(), i))
        .collect();
    if index.len() != modules.len() {
        return Err("duplicate module name".into());
    }
    let mut order = Vec::with_capacity(modules.len());
    let mut entered = vec![false; modules.len()];
    let mut finished = vec![false; modules.len()];
    for root in 0..modules.len() {
        let mut stack = vec![(root, 0)];
        while let Some((module, next)) = stack.pop() {
            if next == 0 {
                if finished[module] {
                    continue;
                }
                if std::mem::replace(&mut entered[module], true) {
                    return Err(format!("import cycle through {}", modules[module].name).into());
                }
            }
            match modules[module].imports.get(next) {
                Some(import) => {
                    stack.push((module, next + 1));
                    if let Some(import) = index.get(import.as_str()) {
                        stack.push((*import, 0));
                    }
                }
                None => {
                    finished[module] = true;
                    order.push(module);
                }
            }
        }
    }
    let mut slots: Vec<Option<Module>> = modules.into_iter().map(Some).collect();
    Ok(order.into_iter().filter_map(|i| slots[i].take()).collect())
}

fn build(args: &[String]) -> Result<()> {
    let [out, prefix, toolchain, epoch, level, raw_limit, jobs, keys @ ..] = args else {
        return Err(USAGE.into());
    };
    let out = Path::new(out);
    let epoch: u64 = epoch.parse()?;
    let zstd_level: i32 = level.parse()?;
    let raw_limit: u64 = raw_limit.parse()?;
    let jobs: usize = jobs.parse()?;
    let keys = keys
        .iter()
        .map(|k| signing_key(k))
        .collect::<Result<Vec<_>>>()?;
    if keys.is_empty() {
        return Err(USAGE.into());
    }
    let input = io::read_to_string(io::stdin())?;
    let lines: Vec<&str> = input.lines().collect();
    let modules = import_order(parallel(lines.len(), jobs, |i| load(lines[i]))?)?;
    let lens: Vec<u64> = modules.iter().map(|module| module.raw_len).collect();
    let ranges = plan_packs(&lens, raw_limit);
    let rows = parallel(ranges.len(), jobs, |i| {
        let modules = &modules[ranges[i].clone()];
        let data = modules
            .iter()
            .map(|module| {
                let read =
                    |(kind, path): &(_, PathBuf)| Ok((*kind, read_bounded(path, MAX_FILE_LEN)?));
                module.files.iter().map(read).collect::<Result<Vec<_>>>()
            })
            .collect::<Result<Vec<_>>>()?;
        let inputs: Vec<_> = modules
            .iter()
            .zip(&data)
            .map(|(module, files)| ModuleInput {
                name: &module.name,
                layout: module.layout,
                files: files
                    .iter()
                    .map(|(kind, data)| FileInput { kind: *kind, data })
                    .collect(),
            })
            .collect();
        let pack_id = format!("{prefix}-{i:04}");
        let spec = PackSpec {
            pack_id: &pack_id,
            toolchain,
            epoch,
            zstd_level,
        };
        let pack = build_pack(&spec, &inputs, None).map_err(|e| format!("{pack_id}: {e}"))?;
        let toc = sign_manifest(&pack.manifest, &keys)?;
        write_new(&out.join(format!("{pack_id}.lcas")), &pack.lcas)?;
        write_new(
            &out.join(format!("{pack_id}.obao")),
            &pack.outboard.encode(),
        )?;
        write_new(&out.join(format!("{pack_id}.ltoc")), &toc)?;
        let raw: u64 = modules.iter().map(|module| module.raw_len).sum();
        Ok(format!(
            "{pack_id}\t{}\t{}\t{toolchain}\t{}\t{raw}\n",
            pack.manifest.lcas_root,
            pack.manifest.lcas_len,
            modules.len(),
        ))
    })?;
    write_new(&out.join(INDEX), rows.concat().as_bytes())?;
    println!("{} modules in {} packs", modules.len(), rows.len());
    Ok(())
}

fn unpack(args: &[String]) -> Result<()> {
    let [packs, out, threshold, keys @ ..] = args else {
        return Err(USAGE.into());
    };
    let (packs, out) = (Path::new(packs), Path::new(out));
    let threshold: u8 = threshold.parse()?;
    let trust = TrustStore::new(TrustRoot::new(TrustRootSpec {
        version: 1,
        base_keys: keys.iter().map(|k| key_bytes(k)).collect::<Result<_>>()?,
        base_threshold: threshold,
        extension_keys: Vec::new(),
        extension_threshold: threshold,
        reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
    })?);
    let index = String::from_utf8(read_bounded(&packs.join(INDEX), 1 << 24)?)?;
    let mut seen = HashSet::new();
    let mut count = 0;
    for row in index.lines() {
        let [pack_id, root, len, toolchain, ..] = row.split('\t').collect::<Vec<_>>()[..] else {
            return Err(format!("{INDEX}: bad row").into());
        };
        let expected = ExpectedPack {
            pack_id,
            bao_root: Hash::from_hex(root)?,
            lcas_len: len.parse()?,
            toolchain,
            modules: &[],
        };
        let context = |e: &dyn std::fmt::Display| format!("{pack_id}: {e}");
        let toc = read_bounded(&packs.join(format!("{pack_id}.ltoc")), MAX_TOC_LEN as u64)?;
        let manifest = trust
            .verify_manifest(&toc, &expected)
            .map_err(|e| context(&e))?;
        let obao_len = Outboard::encoded_len(manifest.lcas_len)?;
        let obao = read_bounded(&packs.join(format!("{pack_id}.obao")), obao_len)?;
        let outboard = Outboard::parse(manifest.lcas_root, manifest.lcas_len, &obao)
            .map_err(|e| context(&e))?;
        let lcas = read_bounded(&packs.join(format!("{pack_id}.lcas")), MAX_LCAS_LEN)?;
        let data = outboard.verify_range(0, lcas).map_err(|e| context(&e))?;
        let mut unpacker = Unpacker::new(&manifest, None)?;
        for module in &manifest.modules {
            if !seen.insert(module.name.clone()) {
                return Err(format!("{} is in two packs", module.name).into());
            }
            for file in &module.files {
                let bytes = unpacker.extract(file, &data).map_err(|e| context(&e))?;
                let path = out.join(module.relative_path(file.kind));
                if let Some(dir) = path.parent() {
                    fs::create_dir_all(dir)?;
                }
                write_new(&path, &bytes)?;
                count += 1;
            }
        }
    }
    println!("{} modules, {count} files", seen.len());
    Ok(())
}

const USAGE: &str = "usage:
  pmev-pack build OUT PREFIX TOOLCHAIN EPOCH LEVEL RAW_LIMIT JOBS KEY_FILE... < modules
  pmev-pack unpack PACKS OUT THRESHOLD PUBLIC_KEY...
  pmev-pack public KEY_FILE";

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.split_first() {
        Some((command, rest)) if command == "build" => build(rest),
        Some((command, rest)) if command == "unpack" => unpack(rest),
        Some((command, [key])) if command == "public" => {
            let public = signing_key(key)?.verifying_key().to_bytes();
            println!("{}", Hash::from_bytes(public));
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

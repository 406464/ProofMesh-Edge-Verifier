//! Relocates `.olean` groups into their address slots. Driven by `deploy/scripts/cook_base_pack.py`.
//!
//! `pmev-relocate JOBS SLOTS_OUT [SLOTS_IN] < groups`
//!
//! Each input line is tab separated: `olean|ir`, slot name, then an input and an output path for
//! every part. Output files must not exist. Every group is relocated back and compared with its
//! input before it is written.
#![forbid(unsafe_code)]

use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::Mutex;

use pmev_cas::relocator::{
    check_module_parts, parse_header, relocate_group, Slot, SlotTable, MAX_PARTS, MAX_PART_BYTES,
    REGION_ALIGN,
};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

struct Group {
    olean: bool,
    name: String,
    paths: Vec<(PathBuf, PathBuf)>,
}

fn parse_groups(input: &str) -> Result<Vec<Group>> {
    input
        .lines()
        .enumerate()
        .map(|(index, line)| {
            let fields: Vec<&str> = line.split('\t').collect();
            let valid = fields.len() >= 4
                && fields.len().is_multiple_of(2)
                && fields.len() <= 2 + 2 * MAX_PARTS;
            if !valid || !matches!(fields[0], "olean" | "ir") {
                return Err(format!("invalid input line {}", index + 1).into());
            }
            Ok(Group {
                olean: fields[0] == "olean",
                name: fields[1].to_owned(),
                paths: fields[2..]
                    .as_chunks()
                    .0
                    .iter()
                    .map(|[input, output]| (input.into(), output.into()))
                    .collect(),
            })
        })
        .collect()
}

fn span(group: &Group) -> Result<u64> {
    let mut total = 0;
    for (input, _) in &group.paths {
        let len = fs::metadata(input)
            .map_err(|e| format!("{}: {e}", input.display()))?
            .len();
        if len > MAX_PART_BYTES as u64 {
            return Err(format!("{}: too large", input.display()).into());
        }
        total += len.next_multiple_of(REGION_ALIGN);
    }
    Ok(total)
}

fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_PART_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn cook(group: &Group, slot: Slot) -> Result<u64> {
    let inputs = group
        .paths
        .iter()
        .map(|(input, _)| read_bounded(input))
        .collect::<io::Result<Vec<_>>>()?;
    let parts: Vec<&[u8]> = inputs.iter().map(Vec::as_slice).collect();
    let (moved, info) = relocate_group(&parts, slot.base)?;
    if group.olean {
        check_module_parts(&parts)?;
    }
    if info.span > slot.size {
        return Err("input changed while cooking".into());
    }
    let views: Vec<&[u8]> = moved.iter().map(Vec::as_slice).collect();
    let (back, _) = relocate_group(&views, parse_header(parts[0], 0)?.base_addr)?;
    if back != inputs {
        return Err("round trip differs from the input".into());
    }
    for (bytes, (_, output)) in moved.iter().zip(&group.paths) {
        if let Some(dir) = output.parent() {
            fs::create_dir_all(dir)?;
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output)?
            .write_all(bytes)?;
    }
    Ok(info.pointers)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (jobs, slots_out, slots_in) = match args.as_slice() {
        [jobs, out] => (jobs, out, None),
        [jobs, out, previous] => (jobs, out, Some(previous)),
        _ => return Err("usage: pmev-relocate JOBS SLOTS_OUT [SLOTS_IN] < groups".into()),
    };
    let jobs = jobs.parse::<usize>()?.clamp(1, 256);
    let groups = parse_groups(&io::read_to_string(io::stdin())?)?;
    let previous = match slots_in {
        Some(path) => SlotTable::from_text(&fs::read_to_string(path)?)?,
        None => SlotTable::default(),
    };
    let spans = groups
        .iter()
        .map(|group| Ok((group.name.clone(), span(group)?)))
        .collect::<Result<Vec<_>>>()?;
    let table = SlotTable::plan(&previous, spans)?;

    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let pointers = AtomicU64::new(0);
    let errors = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..jobs {
            scope.spawn(|| {
                while let Some(group) = groups.get(next.fetch_add(1, Relaxed)) {
                    if failed.load(Relaxed) {
                        return;
                    }
                    let slot = table.get(&group.name).ok_or("group has no slot".into());
                    match slot.and_then(|slot| cook(group, slot)) {
                        Ok(count) => {
                            pointers.fetch_add(count, Relaxed);
                        }
                        Err(error) => {
                            failed.store(true, Relaxed);
                            if let Ok(mut errors) = errors.lock() {
                                errors.push(format!("{}: {error}", group.name));
                            }
                        }
                    }
                }
            });
        }
    });
    let errors = errors.into_inner().unwrap_or_default();
    if failed.load(Relaxed) {
        return Err(errors.join("\n").into());
    }
    fs::write(slots_out, table.to_text())?;
    println!(
        "{} groups, {} pointers",
        groups.len(),
        pointers.load(Relaxed)
    );
    Ok(())
}

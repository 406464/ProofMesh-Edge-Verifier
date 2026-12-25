#![forbid(unsafe_code)]
//! Repository checks. Run with `cargo run -p xtask -- check-layers [Cargo.toml]`.

mod layers;

use std::{path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next(), args.next()) {
        (Some("check-layers"), manifest, None) => {
            let manifest = manifest.map_or_else(
                || PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.toml")),
                PathBuf::from,
            );
            match layers::cargo_metadata(&manifest).and_then(|m| layers::violations(&m)) {
                Ok(found) if found.is_empty() => {
                    println!("check-layers: ok");
                    ExitCode::SUCCESS
                }
                Ok(found) => {
                    for violation in &found {
                        eprintln!("check-layers: {violation}");
                    }
                    ExitCode::FAILURE
                }
                Err(err) => {
                    eprintln!("check-layers: {err}");
                    ExitCode::from(2)
                }
            }
        }
        _ => {
            eprintln!("usage: cargo run -p xtask -- check-layers [path/to/Cargo.toml]");
            ExitCode::from(2)
        }
    }
}

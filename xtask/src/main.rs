#![forbid(unsafe_code)]
//! Repository checks: `cargo run -p xtask -- check-layers [Cargo.toml]`.
//! Release signing: `cargo run -p xtask -- release <command>`, see `deploy/release/README.md`.
//! Operator configs: `cargo run -p xtask -- gen-config <environments|central> ...`.
//! Strategy-B module index: `cargo run -p xtask -- index-modules ...`.

mod gen_config;
mod index_modules;
mod layers;
mod release;

use std::{path::PathBuf, process::ExitCode};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1).peekable();
    if args.next_if(|command| command == "release").is_some() {
        return release::main(args.collect());
    }
    if args.next_if(|command| command == "gen-config").is_some() {
        return gen_config::main(args.collect());
    }
    if args.next_if(|command| command == "index-modules").is_some() {
        return index_modules::main(args.collect());
    }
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
            eprintln!(
                "usage: cargo run -p xtask -- <check-layers [path/to/Cargo.toml] | release <cmd> | gen-config <environments|central> ... | index-modules ...>"
            );
            ExitCode::from(2)
        }
    }
}

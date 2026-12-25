//! Stand-in for both kernels. The tests compile it with `rustc`, so it has no dependencies.
//!
//! What it does with a request depends on the first target constant. Files next to the
//! executable control the start: `refuse_start` makes it exit, `starts` counts.

use std::io::{BufRead, Write};
use std::time::Duration;

fn field<'a>(line: &'a str, start: &str) -> &'a str {
    let rest = line.split_once(start).map_or("", |(_, rest)| rest);
    rest.split_once('"').map_or("", |(value, _)| value)
}

fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}").unwrap();
    out.flush().unwrap();
}

/// Misbehaves in the way `root` names, or returns the last part of it.
fn act(root: &str) -> &str {
    match root.rsplit('.').next().unwrap_or_default() {
        "hang" => std::thread::sleep(Duration::from_secs(600)),
        "crash" => std::process::exit(9),
        "huge" => say(&"x".repeat(9 << 20)),
        "garbage" => say("not json"),
        "memory" => {
            let block = vec![1u8; 400 << 20];
            std::thread::sleep(Duration::from_secs(600));
            std::hint::black_box(&block);
        }
        "slow" => std::thread::sleep(Duration::from_millis(700)),
        other => return other,
    }
    "goal"
}

fn verdict(root: &str) -> (&'static str, i32, String) {
    let (outcome, code, error) = match act(root) {
        "bad" => ("rejected", 1, "\"[TYPE_MISMATCH] bad\""),
        "sorry" => ("rejected", 1, "\"[DISALLOWED_AXIOM] sorryAx\""),
        "missing" => ("rejected", 1, "\"[UNKNOWN_CONST] Extra.x\""),
        "poison" => ("error", 2, "\"[SESSION_FAILED] poisoned\""),
        "novel" => ("fine", 0, "null"),
        _ => ("accepted", 0, "null"),
    };
    let body = format!(
        "\"ok\":{},\"outcome\":\"{outcome}\",\"exit_code\":{code},\"used_axioms\":[],\"disallowed_axioms\":[],\"tainted\":false,\"error\":{error}",
        code == 0
    );
    (outcome, code, body)
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let dir = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_owned();
    if dir.join("refuse_start").exists() {
        std::process::exit(3);
    }
    let mut starts = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("starts"))
        .unwrap();
    writeln!(starts, "{}", arguments[1..].join(" ")).unwrap();
    drop(starts);

    if let Some(at) = arguments.iter().position(|a| a == "--check-axioms-of") {
        // One-shot: the constant is there once the module that has it is loaded.
        let root = arguments[at + 1].replace("missing", "goal");
        let (_, code, body) = verdict(&root);
        say(&format!("{{\"runs\":[{{{body}}}]}}"));
        std::process::exit(code);
    }
    let daemon = arguments.iter().any(|a| a == "--serve-kproof");
    if !daemon {
        say(&format!(
            "{{\"ready\":true,\"lean\":\"4.36.0\",\"githash\":\"{}\",\"modules\":1}}",
            if dir.join("other_lean").exists() {
                "0"
            } else {
                "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"
            }
        ));
    }
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let id = field(&line, "\"id\":\"");
        if line.contains("\"cmd\":\"ping\"") {
            say(&format!(
                "{{\"ok\":true,\"cmd\":\"ping\",\"version\":\"kproof-daemon-v1\",\"id\":\"{id}\"}}"
            ));
            continue;
        }
        let root = field(&line, "\"roots\":[\"");
        if daemon {
            let id = if root.ends_with(".other_id") { "x" } else { id };
            say(&format!("{{{},\"id\":\"{id}\"}}", verdict(root).2));
            if root.ends_with(".swollen") {
                std::mem::forget(std::hint::black_box(vec![1u8; 400 << 20]));
            }
            if root.ends_with(".twice") {
                say(&format!("{{{},\"id\":\"{id}\"}}", verdict(root).2));
            }
            continue;
        }
        // The replay tool checks itself on samples, told apart here by their size. An
        // approver would accept every one of them.
        let len = std::fs::metadata(field(&line, "\"kproof\":\"").replace("\\\\", "\\"))
            .map_or(0, |file| file.len());
        let approver = dir.join("approve_all").exists();
        let (outcome, kind) = match len {
            847 | 306 | 94 | 242 | 135 if !approver => ("rejected", "\"invalid\""),
            _ => match act(root) {
                "bad" => ("rejected", "\"invalid\""),
                "sorry" => ("rejected", "\"not_allowed\""),
                "missing" => ("rejected", "\"missing\""),
                "novel" => ("rejected", "\"novel\""),
                "limit" => ("rejected", "\"limit\""),
                _ => ("accepted", "null"),
            },
        };
        let error = if outcome == "accepted" {
            "null"
        } else {
            "\"x\""
        };
        say(&format!(
            "{{\"id\":\"{id}\",\"outcome\":\"{outcome}\",\"kind\":{kind},\"declarations\":1,\"axioms\":[],\"error\":{error}}}"
        ));
    }
}

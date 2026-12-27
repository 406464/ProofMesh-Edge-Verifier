//! Stand-in for both kernels, compiled with `rustc` by the tests. A file
//! `refuse` or `missing` next to it decides the answers, and `checks` gets a line for each.

use std::io::{BufRead, Write};

fn field<'a>(line: &'a str, start: &str) -> &'a str {
    let rest = line.split_once(start).map_or("", |(_, rest)| rest);
    rest.split_once('"').map_or("", |(value, _)| value)
}

fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}").unwrap();
    out.flush().unwrap();
}

fn main() {
    let program = std::env::current_exe().unwrap();
    let dir = program.parent().unwrap();
    let daemon = std::env::args().any(|a| a == "--serve-kproof");
    if !daemon {
        say("{\"ready\":true,\"lean\":\"4.36.0\",\"githash\":\"611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9\",\"modules\":1}");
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
        // The replay pool first tries its own samples, told apart by their size. What a test
        // sets is only for proofs of its own statement.
        let ours = line.contains("\"roots\":[\"ProofMesh.");
        if ours {
            let mut checks = std::fs::OpenOptions::new();
            let mut checks = checks
                .create(true)
                .append(true)
                .open(dir.join("checks"))
                .unwrap();
            writeln!(checks, "{id}").unwrap();
            while dir.join("hold").exists() {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        if ours && dir.join("missing").exists() {
            say(&format!("{{\"ok\":false,\"outcome\":\"rejected\",\"exit_code\":1,\"used_axioms\":[],\"disallowed_axioms\":[],\"tainted\":false,\"error\":\"[UNKNOWN_CONST] Extra.x\",\"id\":\"{id}\"}}"));
            continue;
        }
        let path = field(&line, "\"kproof\":\"").replace("\\\\", "\\");
        let len = std::fs::metadata(path).map_or(0, |file| file.len());
        let sample = !daemon && matches!(len, 847 | 306 | 94 | 242 | 135);
        let ok = if ours {
            !dir.join("refuse").exists()
        } else {
            !sample
        };
        let outcome = if ok { "accepted" } else { "rejected" };
        if daemon {
            let error = if ok {
                "null"
            } else {
                "\"[TYPE_MISMATCH] bad\""
            };
            let code = i32::from(!ok);
            say(&format!("{{\"ok\":{ok},\"outcome\":\"{outcome}\",\"exit_code\":{code},\"used_axioms\":[],\"disallowed_axioms\":[],\"tainted\":false,\"error\":{error},\"id\":\"{id}\"}}"));
        } else {
            let (kind, error) = if ok {
                ("null", "null")
            } else {
                ("\"invalid\"", "\"x\"")
            };
            say(&format!("{{\"id\":\"{id}\",\"outcome\":\"{outcome}\",\"kind\":{kind},\"declarations\":1,\"axioms\":[],\"error\":{error}}}"));
        }
    }
}

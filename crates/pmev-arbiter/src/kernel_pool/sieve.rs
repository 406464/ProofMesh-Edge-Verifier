//! What fast-lean-kernel (commit 07954486) prints, read so that only a complete and
//! consistent acceptance counts as one.

use serde_json::{json, Value};

use super::process::Fault;
use super::{KernelFailure, KernelFailureKind};
use crate::guard_v2::ALLOWED_AXIOMS;

pub const PROTOCOL_VERSION: &str = "kproof-daemon-v1";
/// Set on every run over a base loaded under the library policy, which does not re-check
/// unsafe base declarations. The delta is still checked strictly. All other taints refuse.
const TOLERATED_TAINT: &str = "olean_library_unsafe_skipped";

/// Codes that mean a declaration was checked and is wrong. A code that is not listed, also
/// one a later kernel adds, says nothing about the proof: calling it rejected would end the
/// author's delivery for good (docs/DECISIONS.md D15).
const REJECTED_CODES: [&str; 15] = [
    "TYPE_MISMATCH",
    "LAM_DOM_MISMATCH",
    "FUNCTION_EXPECTED",
    "NOT_A_SORT",
    "NON_PROP_THEOREM",
    "LEVEL_ARITY",
    "NEG_OCCURRENCE",
    "CTOR_UNIVERSE_TOO_HIGH",
    "CTOR_WRONG_RETURN",
    "IND_NOT_SORT",
    "PROJ_DATA_FROM_PROP",
    "PROJ_DEP_DATA_FROM_PROP",
    "PROJ_OOB",
    "PROJ_NOT_STRUCT",
    "PROJ_NON_IND",
];
const MISSING_CODES: [&str; 2] = ["UNKNOWN_CONST", "UNKNOWN_CTOR"];
/// After these the session refuses everything, so the process is replaced.
const POISONED_CODES: [&str; 4] = [
    "SESSION_FAILED",
    "PENDING_DELTA",
    "ARENA_MISMATCH",
    "ARENA_MUTATED",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    pub used_axioms: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub result: Result<Accepted, KernelFailure>,
    pub poisoned: bool,
}

pub fn ping_request(id: &str) -> String {
    json!({"cmd": "ping", "id": id}).to_string()
}

pub fn check_request(id: &str, file: &str, roots: &[String]) -> String {
    json!({
        "cmd": "check",
        "id": id,
        "kproof": file,
        "allowed_axioms": ALLOWED_AXIOMS,
        "roots": roots,
    })
    .to_string()
}

fn parse(line: &[u8]) -> Result<Value, Fault> {
    match serde_json::from_slice(line) {
        Ok(value @ Value::Object(_)) => Ok(value),
        _ => Err(Fault::Protocol("response is not a JSON object".into())),
    }
}

fn parse_for(line: &[u8], id: &str) -> Result<Value, Fault> {
    let value = parse(line)?;
    if value["id"] != id {
        return Err(Fault::Protocol(
            "response belongs to another request".into(),
        ));
    }
    Ok(value)
}

pub fn read_ping(line: &[u8], id: &str) -> Result<(), Fault> {
    let value = parse_for(line, id)?;
    if value["ok"] != true || value["cmd"] != "ping" || value["version"] != PROTOCOL_VERSION {
        return Err(Fault::Protocol("unexpected answer to ping".into()));
    }
    Ok(())
}

pub fn read_check(line: &[u8], id: &str) -> Result<Reply, Fault> {
    read_verdict(&parse_for(line, id)?)
}

/// The `--json` report of a one-shot run. `exit_code` is what the process returned.
pub fn read_oneshot(line: &[u8], exit_code: Option<i32>) -> Result<Reply, Fault> {
    let report = parse(line)?;
    let run = match report["runs"].as_array().map(Vec::as_slice) {
        Some([run]) => run,
        _ => return Err(Fault::Protocol("report does not contain one run".into())),
    };
    if run["exit_code"].as_i64() != exit_code.map(i64::from) {
        return Err(Fault::Protocol("report contradicts the exit code".into()));
    }
    read_verdict(run)
}

fn read_verdict(value: &Value) -> Result<Reply, Fault> {
    let protocol = |why: &str| Err(Fault::Protocol(why.to_owned()));
    let failure = |kind, detail: String| {
        Ok(Reply {
            poisoned: POISONED_CODES
                .iter()
                .any(|poison| code(&detail) == Some(poison)),
            result: Err(KernelFailure { kind, detail }),
        })
    };
    let error = value["error"].as_str().unwrap_or_default().to_owned();
    let Some(outcome) = value["outcome"].as_str() else {
        return protocol("response has no outcome");
    };
    match outcome {
        "accepted" => {}
        "rejected" => {
            let kind = match code(&error) {
                Some("DISALLOWED_AXIOM") => KernelFailureKind::NotAllowed,
                Some(code) if REJECTED_CODES.contains(&code) => KernelFailureKind::ProofRejected,
                Some(code) if MISSING_CODES.contains(&code) => KernelFailureKind::MissingDependency,
                _ => KernelFailureKind::NotChecked,
            };
            return failure(kind, error);
        }
        "declined" | "error" => return failure(KernelFailureKind::NotChecked, error),
        other => {
            let shown: String = other.chars().take(64).collect();
            return failure(
                KernelFailureKind::NotChecked,
                format!("unknown outcome {shown:?}"),
            );
        }
    }
    if value["ok"] != true || value["exit_code"] != 0 || !value["error"].is_null() {
        return protocol("acceptance contradicts itself");
    }
    let (Some(used), Some(disallowed)) = (
        strings(&value["used_axioms"]),
        strings(&value["disallowed_axioms"]),
    ) else {
        return protocol("acceptance does not list its axioms");
    };
    if !disallowed.is_empty() || used.iter().any(|a| !ALLOWED_AXIOMS.contains(&a.as_str())) {
        return protocol("accepted with axioms outside the allowed set");
    }
    let taints = match &value["taint_reasons"] {
        Value::Null => Some(Vec::new()),
        reasons => strings(reasons),
    };
    let tainted = match &value["tainted"] {
        Value::Null => Some(false),
        flag => flag.as_bool(),
    };
    let (Some(taints), Some(tainted)) = (taints, tainted) else {
        return protocol("taint fields are malformed");
    };
    if let Some(taint) = taints.iter().find(|taint| *taint != TOLERATED_TAINT) {
        return failure(
            KernelFailureKind::NotChecked,
            format!("accepted with taint {taint}"),
        );
    }
    if tainted && taints.is_empty() {
        return failure(
            KernelFailureKind::NotChecked,
            "accepted with an unnamed taint".into(),
        );
    }
    Ok(Reply {
        result: Ok(Accepted { used_axioms: used }),
        poisoned: false,
    })
}

/// `CODE` in `[CODE] text`.
fn code(error: &str) -> Option<&str> {
    error
        .strip_prefix('[')?
        .split_once(']')
        .map(|(code, _)| code)
}

fn strings(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Printed by the pinned binary over the Init base.
    const ACCEPTED: &str = r#"{"ok":true,"outcome":"accepted","exit_code":0,"decls":1,"elapsed_ms":1.2,"parse_ms":0.1,"used_axioms":["propext"],"disallowed_axioms":[],"tainted":true,"taint_reasons":["olean_library_unsafe_skipped"],"error":null,"id":"a"}"#;

    fn read(value: &Value) -> Result<Reply, Fault> {
        read_check(value.to_string().as_bytes(), "a")
    }

    fn accepted() -> Value {
        serde_json::from_str(ACCEPTED).unwrap()
    }

    fn kind(value: &Value) -> KernelFailureKind {
        read(value).unwrap().result.unwrap_err().kind
    }

    #[test]
    fn accepts_the_real_response() {
        let reply = read(&accepted()).unwrap();
        assert_eq!(reply.result.unwrap().used_axioms, ["propext"]);
        assert!(!reply.poisoned);
    }

    #[test]
    fn inconsistent_acceptances_are_faults() {
        for (field, bad) in [
            ("ok", json!(false)),
            ("ok", Value::Null),
            ("exit_code", json!(1)),
            ("exit_code", json!("0")),
            ("error", json!("[TYPE_MISMATCH] x")),
            ("used_axioms", json!(["sorryAx"])),
            ("used_axioms", json!(["propext", 1])),
            ("used_axioms", Value::Null),
            ("disallowed_axioms", json!(["cheat"])),
            ("disallowed_axioms", Value::Null),
            ("tainted", json!("yes")),
            ("taint_reasons", json!("none")),
            ("outcome", Value::Null),
            ("id", json!("b")),
            ("id", Value::Null),
        ] {
            let mut value = accepted();
            value[field] = bad.clone();
            assert!(
                matches!(read(&value), Err(Fault::Protocol(_))),
                "{field} = {bad}"
            );
        }
        for line in [&b""[..], b"{", b"[]", b"null", b"\xff", b"\"accepted\""] {
            assert!(matches!(read_check(line, "a"), Err(Fault::Protocol(_))));
        }
    }

    #[test]
    fn only_the_known_taint_is_tolerated() {
        for taints in [
            json!(["sorry_axioms_present"]),
            json!(["olean_library_unsafe_skipped", "lazy_proofs_partial"]),
            json!(["something_new"]),
            json!([]),
        ] {
            let mut value = accepted();
            value["taint_reasons"] = taints.clone();
            assert_eq!(kind(&value), KernelFailureKind::NotChecked, "{taints}");
        }
        let mut clean = accepted();
        clean.as_object_mut().unwrap().remove("taint_reasons");
        clean.as_object_mut().unwrap().remove("tainted");
        assert!(read(&clean).unwrap().result.is_ok());
    }

    #[test]
    fn unknown_outcomes_never_pass() {
        for outcome in ["Accepted", "accepted ", "verified", "ok", ""] {
            let mut value = accepted();
            value["outcome"] = json!(outcome);
            assert_eq!(kind(&value), KernelFailureKind::NotChecked, "{outcome}");
        }
    }

    #[test]
    fn only_listed_codes_blame_the_proof() {
        use KernelFailureKind::*;
        for (outcome, error, expected) in [
            ("rejected", "[TYPE_MISMATCH] T", ProofRejected),
            ("rejected", "[DISALLOWED_AXIOM] sorryAx", NotAllowed),
            ("rejected", "[UNKNOWN_CONST] Foo", MissingDependency),
            ("rejected", "[UNSAFE_DEF] f._unsafe_rec", NotChecked),
            ("rejected", "[kproof_magic] bad", NotChecked),
            ("rejected", "[BRAND_NEW] x", NotChecked),
            ("rejected", "TYPE_MISMATCH", NotChecked),
            ("rejected", "x [TYPE_MISMATCH]", NotChecked),
            ("rejected", "", NotChecked),
            ("declined", "[TYPE_MISMATCH] T", NotChecked),
            ("error", "[TYPE_MISMATCH] T", NotChecked),
        ] {
            let value = json!({"ok": false, "outcome": outcome, "error": error, "id": "a"});
            assert_eq!(kind(&value), expected, "{outcome} {error}");
        }
    }

    #[test]
    fn poisoned_sessions_are_recognised() {
        let value =
            json!({"ok": false, "outcome": "rejected", "error": "[SESSION_FAILED] x", "id": "a"});
        assert!(read(&value).unwrap().poisoned);
        let value =
            json!({"ok": false, "outcome": "rejected", "error": "[TYPE_MISMATCH] x", "id": "a"});
        assert!(!read(&value).unwrap().poisoned);
    }

    #[test]
    fn oneshot_reports_must_match_the_exit_code() {
        let report = json!({"runs": [accepted()]}).to_string();
        assert!(read_oneshot(report.as_bytes(), Some(0))
            .unwrap()
            .result
            .is_ok());
        for exit in [Some(1), None] {
            assert!(read_oneshot(report.as_bytes(), exit).is_err());
        }
        for report in [
            json!({"runs": []}),
            json!({"runs": [accepted(), accepted()]}),
            accepted(),
        ] {
            assert!(read_oneshot(report.to_string().as_bytes(), Some(0)).is_err());
        }
    }

    #[test]
    fn ping_checks_version_and_id() {
        let good = json!({"ok": true, "cmd": "ping", "version": PROTOCOL_VERSION, "id": "p"});
        assert!(read_ping(good.to_string().as_bytes(), "p").is_ok());
        assert!(read_ping(good.to_string().as_bytes(), "q").is_err());
        let mut other = good;
        other["version"] = json!("kproof-daemon-v2");
        assert!(read_ping(other.to_string().as_bytes(), "p").is_err());
    }
}

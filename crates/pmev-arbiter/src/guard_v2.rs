//! Text guard in front of the compiler: import header, token rules, frozen
//! signature match, expected-type injection and axiom report parsing.
//!
//! **This is a pre-filter and never evidence of soundness.** It reads text, not
//! kernel terms. The compile it prepares runs on an edge machine that may be
//! compromised, so its diagnostics, axiom reports included, can be forged, and an
//! imported module can hold a declaration the kernel never checked. A formal
//! `passed` must come from the central kernel and the statement lock. Passing the
//! guard means only that the job is worth compiling. [`GuardedSource::frozen_statement`]
//! gives the statement lock its input: a file the center compiles itself.
//!
//! Accept and reject decisions, failure classes, the assembled source and the
//! detail text follow ProofMesh-Verifier `8326f0f` (`pm-domain/src/lean_guard.rs`,
//! `pm-executor/src/{guard,scope,probe,verification}.rs`), with the axiom report
//! parser of `42d4ff0`. The intentional differences, which a shadow run reports as
//! diverging verdicts:
//!
//! 1. Comments that Lean and the old text mask delimit differently are
//!    `proof_rejected`. The old mask starts a comment inside the tokens of
//!    [`ABSORBING_TOKENS`] when `-` follows, reads the character after `/-` that Lean skips, and
//!    treats `/--/` as closed. Code hidden that way escaped every scope check.
//! 2. The reserved name `proofMeshExecutorExpectedType` is refused anywhere in the
//!    source, comments included. The old guard searched only the masked text.
//! 3. Axiom audits refuse diagnostics above [`MAX_DIAGNOSTIC_BYTES`].
//!
//! Known false rejections are kept for parity: theorem names containing `'` or
//! starting with `_`, and signatures using `Type _`.
use pmev_contract::pm_v1::{
    FailureClass, LeanPayload, MAX_DETAIL_LEN, MAX_SIGNATURES, MAX_SIGNATURE_BYTES,
    MAX_SOURCE_BYTES,
};
use std::{
    collections::{BTreeSet, HashMap},
    fmt,
};

pub const MAX_COMMUNITY_IMPORTS: usize = 32;
/// The old executor stopped at 64 KiB of output; anything near this is not a report.
pub const MAX_DIAGNOSTIC_BYTES: usize = 1024 * 1024;
pub const ALLOWED_AXIOMS: [&str; 3] = ["propext", "Classical.choice", "Quot.sound"];
/// Options the assembled source must be compiled with, next to `-M`, `-j` and `--stdin`.
pub const LEAN_OPTIONS: [&str; 2] = ["-DmaxHeartbeats=400000", "-DautoImplicit=false"];

const EXPECTED_TYPE: &str = "proofMeshExecutorExpectedType";
const VERSION_MARKER: &str = "ProofMeshSelfcheckLean:";
const TEMPLATE_MARKER: &str = "ProofMeshBenchmarkLeanStarted";
const QUIET_SECTION: &str =
    "section\nset_option linter.unusedVariables false\nset_option linter.deprecated false\n";

/// `class` is `ProofRejected` when the submission is at fault and `Environment`
/// when the job cannot be judged. `detail` fits the receipt field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardRejection {
    pub class: FailureClass,
    pub detail: String,
}

impl GuardRejection {
    fn new(class: FailureClass, message: &str) -> Self {
        Self {
            class,
            detail: bounded_detail(message),
        }
    }
    fn proof(message: &str) -> Self {
        Self::new(FailureClass::ProofRejected, message)
    }
    fn environment(message: &str) -> Self {
        Self::new(FailureClass::Environment, message)
    }
}

impl fmt::Display for GuardRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for GuardRejection {}

#[derive(Debug, Clone, Copy)]
pub struct GuardInput<'a> {
    pub source: &'a str,
    /// Frozen declarations from the Host, without the assignment.
    pub signatures: &'a [String],
    /// Baseline modules are importable even when this is empty.
    pub allowed_imports: &'a BTreeSet<String>,
    pub target_module: Option<&'a str>,
    /// Draft jobs may keep `sorry`; their axioms are not audited.
    pub allow_sorry: bool,
}

impl<'a> GuardInput<'a> {
    /// An absent allowlist grants nothing beyond the baseline, as before.
    pub fn from_payload(payload: &'a LeanPayload) -> Self {
        static EMPTY: BTreeSet<String> = BTreeSet::new();
        Self {
            source: &payload.source,
            signatures: &payload.signatures,
            allowed_imports: payload.allowed_imports.as_ref().unwrap_or(&EMPTY),
            target_module: payload.target_module.as_deref(),
            allow_sorry: payload.allow_sorry,
        }
    }

    /// Actual header imports for placement hints. Invalid or ambiguous headers
    /// yield no hint. The full [`guard`] still runs before assignment.
    pub fn checked_imports(&self) -> Option<Vec<String>> {
        let header = check_import_header(self.source, self.allowed_imports, self.target_module);
        if !header.errors.0.is_empty() {
            return None;
        }
        let masked = header.masked?;
        // Only a source with masked comments needs the second lexer's opinion.
        if masked != self.source && mask_comments_like_lean(self.source)? != masked {
            return None;
        }
        Some(header.imports)
    }
}

/// A source that passed the text rules, with the checks to compile next to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedSource {
    /// Complete input for `lean --stdin`.
    pub assembled: String,
    /// Qualified constant of each signature, in the same order. Not always
    /// `ProofMesh.Node_<id>.goal`: named leaves and merged roots keep their own name.
    pub target_constants: Vec<String>,
    /// Header imports in source order.
    pub imports: Vec<String>,
    /// The part of `assembled` that compares every target with its expected type. It
    /// refers to names bound earlier in `assembled` and is meaningless without it.
    pub frozen_type_check_snippet: String,
    frozen: Result<FrozenStatement, GuardRejection>,
    allow_sorry: bool,
    insert_after_line: usize,
    injected_lines: usize,
}

/// The statements without anything the submitter wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenStatement {
    /// Complete Lean file and an exact byte prefix of [`GuardedSource::assembled`]:
    /// imports, the Host's `ProofMesh.Shared` block and one expected type per
    /// signature. Under one module name both files define the same constants here.
    pub source: String,
    /// In the order of the signatures.
    pub targets: Vec<FrozenTarget>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrozenTarget {
    /// Qualified name of the theorem.
    pub constant: String,
    /// Short name of the `private abbrev` whose *value* is the expected type. The
    /// kernel has to decide whether the theorem's type is definitionally equal: the
    /// terms can differ, because Lean abstracts nested proofs in one of them only.
    pub expected_type: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxiomReport<'a> {
    pub name: &'a str,
    pub axioms: Vec<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AxiomParseError {
    Malformed,
    Ambiguous,
}

/// Run every text rule and assemble the source to compile.
pub fn guard(input: &GuardInput<'_>) -> Result<GuardedSource, GuardRejection> {
    if input.signatures.is_empty()
        || input.signatures.len() > MAX_SIGNATURES
        || input
            .signatures
            .iter()
            .any(|s| s.len() > MAX_SIGNATURE_BYTES)
    {
        return Err(GuardRejection::environment(
            "invalid frozen declaration set",
        ));
    }
    let source = input.source;
    let header = check_import_header(source, input.allowed_imports, input.target_module);
    let masked = match header.masked {
        Some(masked) if header.errors.0.is_empty() => masked,
        _ => return Err(GuardRejection::proof(&header.errors.0.join("\n"))),
    };
    if source.contains("@[simp]") {
        return Err(GuardRejection::environment(
            "global simp normalization requires the legacy executor",
        ));
    }
    let issues = if input.allow_sorry {
        strict_lean_tokens(&mask_placeholders(source))
    } else {
        strict_lean_tokens(source)
    };
    if !issues.is_empty() {
        return Err(GuardRejection::proof(&issues.join("\n")));
    }
    if mask_comments_like_lean(source).as_ref() != Some(&masked) {
        return Err(GuardRejection::proof(
            "comment delimiters are ambiguous: put spaces around \"--\", \"/-\" and \"-/\"",
        ));
    }
    let visible = masked.replace("\r\n", "\n");
    let (names, types) = match_frozen_signatures(&visible, input.signatures)?;
    let targets = if source.contains(EXPECTED_TYPE) {
        None
    } else {
        resolve_scope(&visible, &names)
    }
    .ok_or_else(|| GuardRejection::environment("unsupported or ambiguous declaration scope"))?;

    let (insert, insert_after_line) = binding_position(source, &masked);
    let mut bindings = String::new();
    if insert > 0 && !source[..insert].ends_with('\n') {
        bindings.push('\n');
    }
    bindings.push_str(QUIET_SECTION);
    for (idx, ty) in types.iter().enumerate() {
        bindings.push_str(&format!(
            "private abbrev {EXPECTED_TYPE}_{idx} : Prop := {ty}\n"
        ));
    }
    bindings.push_str("end\n");
    let mut checks = String::from(QUIET_SECTION);
    for (idx, target) in targets.iter().enumerate() {
        checks.push_str(&format!("example : {EXPECTED_TYPE}_{idx} := @{target}\n"));
    }
    checks.push_str("end\n");

    let mut assembled = format!(
        "{}{bindings}{}\n{checks}",
        &source[..insert],
        &source[insert..]
    );
    if input.allow_sorry {
        assembled.push_str(&format!("#check \"{TEMPLATE_MARKER}\"\n"));
    } else {
        for name in &targets {
            assembled.push_str(&format!("#print axioms {name}\n"));
        }
    }
    // Ties the version evidence to the compiler run that printed the report.
    assembled.push_str(&format!(
        "#eval IO.println (\"{VERSION_MARKER}\" ++ Lean.versionString)\n"
    ));
    let frozen = if let Some(name) = header
        .imports
        .iter()
        .find(|name| !is_mathlib(name) && !is_listed(name, input.allowed_imports))
    {
        // The submitter picks imports, and these pass the header rule unlisted.
        Err(GuardRejection::environment(&format!(
            "cannot freeze the statement: import {name} was not approved by the Host"
        )))
    } else if masked
        .split('\n')
        .skip(insert_after_line)
        .any(opens_shared_block)
    {
        Err(GuardRejection::environment(
            "cannot freeze the statement: ProofMesh.Shared is not a leading block",
        ))
    } else {
        Ok(FrozenStatement {
            source: format!("{}{bindings}", &source[..insert]),
            targets: targets
                .iter()
                .enumerate()
                .map(|(idx, target)| FrozenTarget {
                    constant: target.clone(),
                    expected_type: format!("{EXPECTED_TYPE}_{idx}"),
                })
                .collect(),
        })
    };
    Ok(GuardedSource {
        assembled,
        target_constants: targets,
        imports: header.imports,
        frozen,
        frozen_type_check_snippet: checks,
        allow_sorry: input.allow_sorry,
        insert_after_line,
        injected_lines: bindings.matches('\n').count(),
    })
}

impl GuardedSource {
    /// Input for the statement lock. Fails when frozen content cannot be told apart
    /// from the submitter's; such a job must not be signed as passed.
    pub fn frozen_statement(&self) -> Result<&FrozenStatement, &GuardRejection> {
        self.frozen.as_ref()
    }

    /// Map `<stdin>:line:` positions back to the submitted source.
    pub fn remap_diagnostic(&self, diagnostic: &str) -> String {
        let mut out = String::with_capacity(diagnostic.len());
        for chunk in diagnostic.split_inclusive('\n') {
            let shifted = chunk
                .strip_prefix("<stdin>:")
                .and_then(|rest| rest.split_once(':'))
                .and_then(|(line, tail)| Some((line.parse::<usize>().ok()?, tail)))
                .filter(|(line, _)| {
                    line.saturating_sub(self.injected_lines) > self.insert_after_line
                });
            match shifted {
                Some((line, tail)) => {
                    out.push_str(&format!("<stdin>:{}:{tail}", line - self.injected_lines));
                }
                None => out.push_str(chunk),
            }
        }
        out
    }

    /// Judge the output of a compile that exited with code 0. An `Ok` from an edge
    /// node is a claim, not evidence; see the module documentation.
    pub fn audit_success(
        &self,
        diagnostic: &str,
        lean_version: &str,
    ) -> Result<(), GuardRejection> {
        if diagnostic.len() > MAX_DIAGNOSTIC_BYTES {
            return Err(GuardRejection::environment(
                "compiler diagnostics exceed the audit limit",
            ));
        }
        let diagnostic = self.remap_diagnostic(diagnostic);
        let mut versions = diagnostic
            .lines()
            .filter_map(|line| line.strip_prefix(VERSION_MARKER));
        if versions.next() != Some(lean_version) || versions.next().is_some() {
            return Err(GuardRejection::environment(
                "resolved Lean version does not match the pinned verifier baseline",
            ));
        }
        if has_source_error(&diagnostic) {
            return Err(GuardRejection::environment(
                "compiler returned success with source errors",
            ));
        }
        if self.allow_sorry {
            let evidence = format!("\"{TEMPLATE_MARKER}\" : String");
            return if diagnostic.lines().filter(|line| *line == evidence).count() == 1 {
                Ok(())
            } else {
                Err(GuardRejection::environment(
                    "missing or ambiguous Lean template evidence",
                ))
            };
        }
        if diagnostic.lines().any(|line| {
            line.contains("declaration uses 'sorry'") || line.contains("declaration uses `sorry`")
        }) {
            return Err(GuardRejection::proof(&diagnostic));
        }
        let targets: Vec<&str> = self.target_constants.iter().map(String::as_str).collect();
        audit_axiom_reports(&diagnostic, &targets)
    }
}

/// Messages up to the detail limit. The rest could never be reported.
#[derive(Default)]
struct Issues(Vec<String>, usize);

impl Issues {
    fn push(&mut self, message: String) {
        if self.1 <= MAX_DETAIL_LEN {
            self.1 += message.len();
            self.0.push(message);
        }
    }
    fn full(&self) -> bool {
        self.1 > MAX_DETAIL_LEN
    }
}

fn bounded_detail(message: &str) -> String {
    let mut kept = String::new();
    for (idx, line) in message
        .lines()
        .filter(|line| !line.starts_with(VERSION_MARKER))
        .enumerate()
    {
        if kept.len() > 4 * MAX_DETAIL_LEN {
            break;
        }
        if idx > 0 {
            kept.push('\n');
        }
        kept.extend(line.chars().take(MAX_DETAIL_LEN));
    }
    let kept: String = kept.chars().take(MAX_DETAIL_LEN).collect();
    let mut kept = kept.trim();
    while kept.len() > MAX_DETAIL_LEN {
        let mut end = MAX_DETAIL_LEN;
        while !kept.is_char_boundary(end) {
            end -= 1;
        }
        kept = &kept[..end];
    }
    kept.to_owned()
}

fn space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}

fn ascii_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn valid_declaration(name: &str) -> bool {
    name.split('.').all(|part| {
        let mut chars = part.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_alphanumeric() || c == '_')
    })
}

// --- Comments ---------------------------------------------------------------

/// Blank out comments, keeping line breaks and character positions.
/// `None` when the delimiters are unbalanced.
fn mask_comments(source: &str) -> Option<String> {
    let mut visible = String::with_capacity(source.len());
    let mut chars = source.chars().peekable();
    let mut depth = 0usize;
    let mut line_comment = false;
    while let Some(c) = chars.next() {
        if c == '\n' {
            visible.push('\n');
            line_comment = false;
        } else if line_comment {
            visible.push(' ');
        } else if c == '/' && chars.peek() == Some(&'-') {
            chars.next();
            depth += 1;
            visible.push_str("  ");
        } else if c == '-' && chars.peek() == Some(&'/') {
            depth = depth.checked_sub(1)?;
            chars.next();
            visible.push_str("  ");
        } else if depth != 0 {
            visible.push(' ');
        } else if c == '-' && chars.peek() == Some(&'-') {
            chars.next();
            line_comment = true;
            visible.push_str("  ");
        } else {
            visible.push(c);
        }
    }
    (depth == 0).then_some(visible)
}

/// Tokens that can swallow the first character of a comment delimiter: all of Lean
/// 4.36.0 and Mathlib v4.36.0 (`fc4f59e5`), scoped notation included. A test in
/// `lean_tests` compares the list with these libraries; run it for every upgrade.
/// Other libraries of a base may add more, which only the kernels make up for.
const ABSORBING_TOKENS: [&str; 6] = ["//", "\\/", "<-", "</", "D-", "D/"];

/// Length of the ASCII identifier at the start of `text`, 0 if there is none.
fn ascii_identifier(text: &str) -> usize {
    let first = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    if !first(text.chars().next()) {
        return 0;
    }
    text.char_indices()
        .find(|&(at, c)| match c {
            '.' => !first(text[at + 1..].chars().next()),
            _ => !ascii_word(c) && !matches!(c, '\'' | '!' | '?'),
        })
        .map_or(text.len(), |(at, _)| at)
}

/// The same mask with the delimiters found the way Lean 4.36's lexer finds them.
fn mask_comments_like_lean(source: &str) -> Option<String> {
    fn blank(visible: &mut String, text: &str) {
        visible.extend(text.chars().map(|c| if c == '\n' { c } else { ' ' }));
    }
    let mut visible = String::with_capacity(source.len());
    let mut depth = 0usize;
    let mut rest = source;
    while let Some(c) = rest.chars().next() {
        let len;
        if depth > 0 {
            len = if rest.starts_with("/-") {
                depth += 1;
                2
            } else if rest.starts_with("-/") {
                depth -= 1;
                2
            } else {
                c.len_utf8()
            };
            blank(&mut visible, &rest[..len]);
        } else if let Some(body) = rest.strip_prefix("/-") {
            // `/--` and `/-!` are tokens. After a plain `/-` the lexer steps over
            // one more character without looking at it.
            depth = 1;
            len = 2 + body.chars().next().map_or(0, char::len_utf8);
            blank(&mut visible, &rest[..len]);
        } else if rest.starts_with("--") {
            len = rest.find('\n').unwrap_or(rest.len());
            blank(&mut visible, &rest[..len]);
        } else if rest.starts_with("-/") {
            return None;
        } else {
            // `D-` is a token of its own, but not at the end of `BAD-`.
            len = match ABSORBING_TOKENS.iter().find(|t| rest.starts_with(**t)) {
                Some(token) => token.len(),
                None => ascii_identifier(rest).max(c.len_utf8()),
            };
            visible.push_str(&rest[..len]);
        }
        rest = &rest[len..];
    }
    (depth == 0).then_some(visible)
}

// --- Import header ----------------------------------------------------------

struct Header {
    imports: Vec<String>,
    errors: Issues,
    masked: Option<String>,
}

fn import_line(line: &str) -> Option<&str> {
    let rest = line.trim_matches([' ', '\t']).strip_prefix("import")?;
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let name = rest.trim_start_matches([' ', '\t']);
    name.split('.')
        .all(|part| {
            part.starts_with(|c: char| c.is_ascii_alphabetic()) && part.chars().all(ascii_word)
        })
        .then_some(name)
}

fn contains_import(line: &str) -> bool {
    line.match_indices("import").any(|(start, word)| {
        !line[..start].ends_with(ascii_word) && !line[start + word.len()..].starts_with(ascii_word)
    })
}

fn is_mathlib(name: &str) -> bool {
    name == "Mathlib" || name.starts_with("Mathlib.")
}

fn base_import(name: &str) -> bool {
    is_mathlib(name)
        || matches!(name, "Main" | "Statements")
        || name.starts_with("Lib.")
        || name.starts_with("New.")
}

fn is_listed(name: &str, allowed: &BTreeSet<String>) -> bool {
    allowed.contains(name)
        || (allowed.contains("ResearchSupport.GRH")
            && name.starts_with("ResearchSupport.GRHSource."))
}

/// Matches masked text only.
fn opens_shared_block(line: &str) -> bool {
    line.split_whitespace()
        .eq(["namespace", "ProofMesh.Shared"])
}

fn check_import_header(source: &str, allowed: &BTreeSet<String>, target: Option<&str>) -> Header {
    let mut header = Header {
        imports: Vec::new(),
        errors: Issues::default(),
        masked: None,
    };
    let errors = &mut header.errors;
    if source.is_empty() {
        errors.push("proof file is empty".into());
        return header;
    }
    if source.len() > MAX_SOURCE_BYTES {
        errors.push(format!(
            "proof file exceeds {MAX_SOURCE_BYTES} bytes (2 MiB)"
        ));
        return header;
    }
    if source.contains('\0') {
        errors.push("proof file holds a NUL byte".into());
    }
    let mut chars = source.chars().peekable();
    while let Some(c) = chars.next() {
        let line_break = c == '\r' && chars.peek() == Some(&'\n');
        if !line_break && matches!(c, '\0'..='\x08' | '\x0b'..='\x1f' | '\x7f') {
            errors.push("proof file holds control characters".into());
            break;
        }
    }
    if source.contains(|c| {
        matches!(c,
            '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    }) {
        errors.push("proof file holds invisible or direction-changing characters".into());
    }
    header.masked = mask_comments(source);
    if header.masked.is_none() {
        errors.push("unbalanced comment in proof file".into());
    }
    let mut header_lines = 0;
    for (idx, line) in header
        .masked
        .as_deref()
        .unwrap_or(source)
        .split('\n')
        .enumerate()
    {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if !line.chars().all(space) {
            let Some(name) = import_line(line) else {
                break;
            };
            header.imports.push(name.to_owned());
            let listed = is_listed(name, allowed);
            if Some(name) == target || (!base_import(name) && !listed) {
                errors.push(format!("line {}: import {name} is not allowed", idx + 1));
            }
        }
        header_lines += 1;
    }
    let community = header
        .imports
        .iter()
        .filter(|name| name.starts_with("Conjectures."))
        .collect::<BTreeSet<_>>()
        .len();
    if community > MAX_COMMUNITY_IMPORTS {
        errors.push(format!(
            "community imports ({community}) exceed limit of {MAX_COMMUNITY_IMPORTS}"
        ));
    }
    for (idx, line) in source.split('\n').enumerate().skip(header_lines) {
        if errors.full() {
            break;
        }
        if contains_import(line) {
            errors.push(format!(
                "line {}: the word \"import\" appears after the import header lines",
                idx + 1
            ));
        }
    }
    header
}

// --- Token rules ------------------------------------------------------------

/// Drop whole-word `sorry` for draft jobs; `sorryAx` stays visible to the rules.
fn mask_placeholders(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut copied = 0;
    for (pos, word) in source.match_indices("sorry") {
        let end = pos + word.len();
        if !source[..pos].ends_with(ascii_word) && !source[end..].starts_with(ascii_word) {
            out.push_str(&source[copied..pos]);
            out.push_str("     ");
            copied = end;
        }
    }
    out.push_str(&source[copied..]);
    out
}

/// Remove the resource options that are allowed within bounds. Their line breaks
/// stay so later diagnostics keep their line numbers.
fn mask_options(value: &str, errors: &mut Issues) -> String {
    let mut masked = String::with_capacity(value.len());
    let mut cursor = 0;
    let mut counted = 0;
    let mut line = 1;
    for (start, keyword) in value.match_indices("set_option") {
        let rest = &value[start + keyword.len()..];
        if !rest.starts_with(space) {
            continue;
        }
        let Some((name, rest)) = rest.trim_start_matches(space).split_once(space) else {
            continue;
        };
        let max = match name {
            "maxHeartbeats" => 400_000,
            "maxRecDepth" => 4_096,
            "synthInstance.maxSize" => 256,
            "synthInstance.maxHeartbeats" => 80_000,
            _ => continue,
        };
        let Some((digits, rest)) = rest.trim_start_matches(space).split_once(space) else {
            continue;
        };
        let Some(after) = rest.trim_start_matches(space).strip_prefix("in") else {
            continue;
        };
        if after.starts_with(ascii_word) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if !digits.parse::<u32>().is_ok_and(|n| (1..=max).contains(&n)) {
            line += value[counted..start].matches('\n').count();
            counted = start;
            errors.push(format!(
                "line {line}: set_option {name} {digits} out of allowed range [1, {max}]"
            ));
            continue;
        }
        masked.push_str(&value[cursor..start]);
        cursor = value.len() - after.len();
        masked.extend(value[start..cursor].matches('\n'));
    }
    masked.push_str(&value[cursor..]);
    masked
}

/// Forbidden words, applied to code and comments alike.
fn strict_lean_tokens(source: &str) -> Vec<String> {
    let mut errors = Issues::default();
    let masked = mask_options(source, &mut errors).replace("@[local simp]", " ");
    for (idx, line) in masked.lines().enumerate() {
        if errors.full() {
            break;
        }
        let compact = line
            .as_bytes()
            .windows(2)
            .position(|w| ascii_word(char::from(w[0])) && w[1] == b'%');
        let token = match (compact, forbidden_token(line)) {
            (Some(i), Some(t)) if line.find(t).is_some_and(|pos| pos <= i) => t,
            (Some(i), _) => &line[i..i + 2],
            (_, Some(t)) => t,
            _ => continue,
        };
        let hint = if token.ends_with('%') {
            " (use Nat.mod a b instead of a%b)"
        } else {
            ""
        };
        errors.push(format!(
            "line {}: \"{token}\" is not allowed in a proof file (code or comment){hint}",
            idx + 1
        ));
    }
    errors.0
}

fn take_prefix(text: &str, matches: fn(char) -> bool) -> &str {
    &text[..text.find(|c| !matches(c)).unwrap_or(text.len())]
}

/// First forbidden token of a line. The rules mix substrings, prefixes and whole
/// words, with ASCII word boundaries even in Unicode source.
fn forbidden_token(line: &str) -> Option<&str> {
    #[rustfmt::skip]
    const SUBSTRINGS: &[&str] = &[
        "\"", "«", "»", "simproc", "builtin_", "native", "bv_decide", "ofReduce", "reduceNat",
        "reduceBool", "RealWorld", "BaseIO", "include_str", "notation", "polyrith", "initialize",
        "run_cmd", "run_tac", "run_elab", "run_meta", "by_elab", "unsafe", "sorry", "$(", "%[",
        "@[", "register_", "declare_", "lcProof", "lcUnreachable", "set_option",
        "binder_predicate", "unif_hint", "unseal", "compile_inductive", "irreducible_def",
    ];
    #[rustfmt::skip]
    const WORDS: &[&str] = &[
        "Lean", "System", "IO", "Elab", "Meta", "Lake", "FS", "Process", "EIO", "syntax",
        "attribute", "axiom", "opaque", "partial", "admit", "implemented_by", "extern", "prefix",
        "postfix", "variable",
    ];

    let trimmed = line.trim_start_matches(space);
    for command in ["add_aesop_rules", "add_decl_doc"] {
        if trimmed
            .strip_prefix(command)
            .is_some_and(|rest| !rest.starts_with(ascii_word))
        {
            return Some(command);
        }
    }
    for (i, c) in line.char_indices() {
        let rest = &line[i..];
        if let Some(token) = SUBSTRINGS.iter().find(|s| rest.starts_with(**s)) {
            return Some(token);
        }
        if rest
            .strip_prefix("_root_")
            .is_some_and(|tail| !tail.starts_with(ascii_word))
        {
            return Some("_root_");
        }
        if ascii_word(c) && !line[..i].ends_with(ascii_word) {
            let name = take_prefix(rest, ascii_word);
            if WORDS.contains(&name) {
                return Some(name);
            }
            if let Some(prefix) = ["elab", "macro", "infix"]
                .into_iter()
                .find(|p| name.starts_with(p))
            {
                return Some(prefix);
            }
        }
        if let Some(command) = rest.strip_prefix('#') {
            let name = take_prefix(command, |c| c.is_ascii_lowercase() || c == '_');
            if name.len() >= 3 {
                return Some(&rest[..1 + name.len()]);
            }
        }
        if let Some(quote) = rest.strip_prefix("`(") {
            let name = take_prefix(quote, |c| c.is_ascii_lowercase());
            if !name.is_empty() && quote[name.len()..].starts_with('|') {
                return Some(&rest[..3 + name.len()]);
            }
        }
    }
    None
}

// --- Frozen signatures ------------------------------------------------------

fn signature_name(signature: &str) -> Option<&str> {
    signature
        .strip_prefix("theorem ")?
        .split_whitespace()
        .next()
        .filter(|name| valid_declaration(name) && signature.contains(':'))
}

/// `theorem name binders : type` as the closed term `(∀ binders, (type))`.
fn frozen_type_expr(signature: &str) -> Option<String> {
    let rest = signature.strip_prefix("theorem ")?;
    let name = rest.split_whitespace().next()?;
    let after_name = rest.strip_prefix(name)?.trim_start();
    let mut depth = 0usize;
    let colon = after_name.char_indices().find_map(|(idx, ch)| {
        match ch {
            '(' | '[' | '{' | '⦃' => depth += 1,
            ')' | ']' | '}' | '⦄' => depth = depth.saturating_sub(1),
            ':' if depth == 0 && !after_name[idx..].starts_with(":=") => return Some(idx),
            _ => {}
        }
        None
    })?;
    let binders = after_name[..colon].trim();
    let ty = after_name[colon + 1..].trim();
    if ty.is_empty() {
        None
    } else if binders.is_empty() {
        Some(format!("({ty})"))
    } else {
        Some(format!("(∀ {binders}, ({ty}))"))
    }
}

/// Every signature must open exactly one declaration, verbatim, at the start of a
/// line and followed by `:=`. Returns the declared names and the frozen types.
fn match_frozen_signatures<'a>(
    visible: &str,
    signatures: &'a [String],
) -> Result<(Vec<&'a str>, Vec<String>), GuardRejection> {
    let mut declared: HashMap<&str, usize> = signatures
        .iter()
        .filter_map(|s| Some((signature_name(s)?, 0)))
        .collect();
    let mut after_keyword = false;
    for word in visible
        .split(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '.' | '\''))
        .filter(|w| !w.is_empty())
    {
        if after_keyword {
            if let Some(count) = declared.get_mut(word) {
                *count += 1;
            }
        }
        after_keyword = matches!(word, "theorem" | "lemma" | "def" | "abbrev");
    }
    let mut names = Vec::with_capacity(signatures.len());
    let mut types = Vec::with_capacity(signatures.len());
    let mut seen = BTreeSet::new();
    for signature in signatures {
        let normalized = signature.replace("\r\n", "\n");
        let (Some(name), Some(ty)) = (signature_name(signature), frozen_type_expr(&normalized))
        else {
            return Err(GuardRejection::environment("invalid frozen signature"));
        };
        let openings = visible
            .match_indices(&normalized)
            .filter(|(at, _)| {
                let before = visible[..*at].trim_end_matches([' ', '\t']);
                let tail = &visible[*at + normalized.len()..];
                (before.is_empty() || before.ends_with('\n'))
                    && tail.starts_with(char::is_whitespace)
                    && tail
                        .trim_start()
                        .strip_prefix(":=")
                        .is_some_and(|s| s.is_empty() || s.starts_with(char::is_whitespace))
            })
            .take(2)
            .count();
        if declared.get(name) != Some(&1) || openings != 1 {
            return Err(GuardRejection::proof(
                "expected exactly one frozen theorem signature",
            ));
        }
        if !seen.insert(name) {
            return Err(GuardRejection::environment("duplicate audit target"));
        }
        names.push(name);
        types.push(ty);
    }
    Ok((names, types))
}

// --- Declaration scope ------------------------------------------------------

#[derive(Clone, Copy)]
struct Frame<'a> {
    name: &'a str,
    namespace: bool,
}

fn is_node_namespace(name: &str) -> bool {
    name.strip_prefix("ProofMesh.Node_")
        .is_some_and(|s| !s.is_empty() && s.chars().all(ascii_word))
}

/// Follow the line-oriented layout the Host assembles and qualify every target.
/// Unknown forms give `None` instead of a guessed constant.
fn resolve_scope(visible: &str, targets: &[&str]) -> Option<Vec<String>> {
    #[rustfmt::skip]
    const DECL_KEYWORDS: &[&str] = &[
        "def", "abbrev", "theorem", "lemma", "instance", "structure", "inductive", "class",
        "open", "export", "protected", "mutual", "private", "scoped", "local", "noncomputable",
        "namespace", "section", "end", "example", "deriving", "universe",
    ];
    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut resolved = vec![None; targets.len()];
    for line in visible.lines() {
        let line = line.trim();
        let mut fields = line.split_whitespace();
        let Some(first) = fields.next() else {
            continue;
        };
        let tokens: Vec<&str> = line
            .split(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '\'' | '.'))
            .filter(|s| !s.is_empty())
            .collect();
        let mut namespaces = stack.iter().filter(|f| f.namespace);
        let namespace = namespaces.next().map(|f| f.name);
        let nested = namespaces.next().is_some();
        let in_node = !nested && namespace.is_some_and(is_node_namespace);
        let in_section = stack.iter().any(|f| !f.namespace);

        // Position of the one `instance` keyword that a line may hold.
        let instance_head = match tokens.as_slice() {
            _ if !in_section => None,
            ["local", "instance", ..] => Some(1),
            ["local", "noncomputable", "instance", ..]
            | ["noncomputable", "local", "instance", ..] => Some(2),
            _ => None,
        };
        // The contracts the Host writes ahead of helpers.
        let contract = match tokens.as_slice() {
            ["private", "abbrev", "proofMeshRootFrozenContract", ..] => true,
            ["private", "abbrev", "proofMeshFrozenType", ..] => in_node,
            _ => false,
        };
        let one_declaration = |from: usize| {
            !tokens[from..]
                .iter()
                .any(|word| DECL_KEYWORDS.contains(word))
        };
        if (contract && !one_declaration(3))
            || instance_head.is_some_and(|head| !one_declaration(head + 1))
        {
            return None;
        }
        for (idx, &word) in tokens.iter().enumerate() {
            let allowed = match word {
                "namespace" | "section" | "end" => idx == 0,
                "open" => !stack.is_empty(),
                "mutual" | "export" | "protected" => false,
                "scoped" => idx > 0 && tokens[idx - 1] == "open" && !stack.is_empty(),
                "private" => idx == 0 && contract,
                "instance" => instance_head == Some(idx),
                _ => true,
            };
            if !allowed {
                return None;
            }
        }
        match first {
            "namespace" | "section" => {
                let name = fields.next().unwrap_or("");
                let namespace = first == "namespace";
                if stack.len() >= 128
                    || fields.next().is_some()
                    || (name.is_empty() && namespace)
                    || (!name.is_empty() && !valid_declaration(name))
                {
                    return None;
                }
                stack.push(Frame { name, namespace });
            }
            "end" => {
                let frame = stack.pop()?;
                if fields.next().is_some_and(|name| name != frame.name) || fields.next().is_some() {
                    return None;
                }
            }
            "theorem" => {
                let name = fields.next()?;
                if let Some(idx) = targets.iter().position(|t| *t == name) {
                    let qualified = match namespace {
                        None => name.to_owned(),
                        Some(outer) if in_node && name == "goal" => format!("{outer}.{name}"),
                        Some(_) => return None,
                    };
                    if resolved[idx].replace(qualified).is_some() {
                        return None;
                    }
                }
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        return None;
    }
    resolved.into_iter().collect()
}

// --- Expected-type injection ------------------------------------------------

/// Block comment depth at the end of a line that started at `depth`.
fn comment_depth_after(line: &str, mut depth: usize) -> usize {
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if depth == 0 && c == '-' && chars.peek() == Some(&'-') {
            break;
        } else if c == '/' && chars.peek() == Some(&'-') {
            chars.next();
            depth += 1;
        } else if c == '-' && chars.peek() == Some(&'/') && depth > 0 {
            chars.next();
            depth -= 1;
        }
    }
    depth
}

struct Line<'a> {
    /// Byte offset just past the line, including its line break.
    end: usize,
    /// Masked and trimmed text.
    text: &'a str,
    /// No block comment is open at the end of the line.
    closed: bool,
}

/// Where the expected types go, as a byte offset and a line count: after the imports
/// and after a leading `ProofMesh.Shared` block, which frozen statements may refer
/// to. Everything a submitter writes comes later, so local notation, instances and
/// shadowing names cannot change what the frozen statement means.
fn binding_position(source: &str, masked: &str) -> (usize, usize) {
    let mut end = 0;
    let mut depth = 0;
    let lines: Vec<Line<'_>> = source
        .split_inclusive('\n')
        .zip(masked.split('\n'))
        .map(|(raw, text)| {
            end += raw.len();
            depth = comment_depth_after(raw, depth);
            Line {
                end,
                text: text.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\x1c'..='\x1f')),
                closed: depth == 0,
            }
        })
        .collect();
    let position = |idx: usize| (lines[idx].end, idx + 1);
    // A line can end inside a comment; the block then ends where that comment does.
    let close_from = |idx: usize| (idx..lines.len()).find(|&i| lines[i].closed);

    let mut after_imports = (0, 0);
    let mut pending = false;
    for (idx, line) in lines.iter().enumerate() {
        if line.text.is_empty() {
            if pending && line.closed {
                after_imports = position(idx);
                pending = false;
            }
        } else if line
            .text
            .strip_prefix("import")
            .is_some_and(|rest| rest.starts_with([' ', '\t']))
        {
            pending = !line.closed;
            if line.closed {
                after_imports = position(idx);
            }
        } else {
            break;
        }
    }

    let mut body = lines[after_imports.1..]
        .iter()
        .map(|line| line.text)
        .filter(|text| !text.is_empty());
    let wrapped = match (body.next(), body.next()) {
        (Some("section"), Some(second)) if opens_shared_block(second) => true,
        (Some(first), _) if opens_shared_block(first) => false,
        _ => return after_imports,
    };
    let mut depth = 0usize;
    let mut shared_closed = false;
    for (idx, line) in lines.iter().enumerate().skip(after_imports.1) {
        let mut words = line.text.split_whitespace();
        let first = words.next();
        if shared_closed {
            // Anything between the two `end` lines would run in root scope.
            match (first, words.next()) {
                _ if line.text.is_empty() => continue,
                (Some("end"), None) => return close_from(idx).map_or(after_imports, position),
                _ => return after_imports,
            }
        }
        match first {
            Some("section" | "namespace") => depth += 1,
            Some("end") => {
                depth = depth.saturating_sub(1);
                if depth == usize::from(wrapped) {
                    if !matches!(words.next(), None | Some("ProofMesh.Shared"))
                        || words.next().is_some()
                    {
                        return after_imports;
                    }
                    if !wrapped {
                        return close_from(idx).map_or(after_imports, position);
                    }
                    shared_closed = true;
                }
            }
            _ => {}
        }
    }
    after_imports
}

// --- Compiler output --------------------------------------------------------

/// Message part of a `<stdin>:line:column:` diagnostic.
fn positioned_message(line: &str) -> Option<&str> {
    let mut fields = line.strip_prefix("<stdin>:")?.splitn(3, ':');
    let numeric = |field: Option<&str>| {
        field.is_some_and(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
    };
    (numeric(fields.next()) && numeric(fields.next()))
        .then(|| fields.next())
        .flatten()
}

fn has_source_error(diagnostic: &str) -> bool {
    diagnostic.lines().any(|line| {
        positioned_message(line)
            .and_then(|message| message.strip_prefix(" error"))
            .is_some_and(|rest| rest.starts_with([':', '(', ' ']))
    })
}

fn no_axiom_report_name(line: &str) -> Option<&str> {
    line.trim_end()
        .strip_prefix('\'')?
        .strip_suffix("' does not depend on any axioms")
        .filter(|name| !name.is_empty() && !name.contains(char::is_whitespace))
}

fn axiom_report_header(line: &str) -> Option<(&str, &str)> {
    line.trim_end()
        .strip_prefix('\'')?
        .split_once("' depends on axioms:")
        .filter(|(name, _)| !name.is_empty() && !name.contains(char::is_whitespace))
}

/// One whole report. Lean may wrap before the bracket and around any comma, never
/// inside a name.
fn parse_axiom_block<'a>(block: &[&'a str]) -> Option<AxiomReport<'a>> {
    let (&first, wrapped) = block.split_first()?;
    if let Some(name) = no_axiom_report_name(first) {
        return wrapped.is_empty().then_some(AxiomReport {
            name,
            axioms: Vec::new(),
        });
    }
    let (name, initial) = axiom_report_header(first)?;
    let mut pieces = vec![initial.trim()];
    pieces.extend(wrapped.iter().map(|line| line.trim()));
    if pieces[1..].contains(&"") {
        return None;
    }
    if pieces[0].is_empty() {
        pieces.remove(0);
    }
    *pieces.first_mut()? = pieces.first()?.strip_prefix('[')?;
    *pieces.last_mut()? = pieces.last()?.strip_suffix(']')?;
    if pieces.iter().any(|piece| piece.contains(['[', ']'])) {
        return None;
    }
    // Join the lines, then require exactly one name between commas.
    let mut axioms = Vec::new();
    let mut item = None;
    for (idx, piece) in pieces.iter().enumerate() {
        for (nth, part) in piece.split(',').enumerate() {
            if nth > 0 {
                axioms.push(item.take()?);
            }
            for word in part.split_whitespace() {
                if item.replace(word).is_some() {
                    return None;
                }
            }
        }
        if idx + 1 == pieces.len() {
            axioms.push(item.take()?);
        }
    }
    Some(AxiomReport { name, axioms })
}

fn is_tail_warning(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("lake: warning:")
        || line.starts_with("warning:")
        || positioned_message(line).is_some_and(|message| message.starts_with(" warning:"))
}

/// Parse the reports printed by the appended `#print axioms` commands. The version
/// marker must be the last output. Reports are consumed backwards from it in the
/// order of `targets`, and any report left over before them is ambiguous.
pub fn parse_axiom_reports<'a>(
    diagnostic: &'a str,
    targets: &[&str],
) -> Result<Vec<AxiomReport<'a>>, AxiomParseError> {
    use AxiomParseError::{Ambiguous, Malformed};
    if diagnostic.len() > MAX_DIAGNOSTIC_BYTES {
        return Err(Malformed);
    }
    let all: Vec<&str> = diagnostic.lines().collect();
    let mut markers = (0..all.len()).filter(|&idx| all[idx].starts_with(VERSION_MARKER));
    let marker = markers.next().ok_or(Malformed)?;
    if markers.next().is_some() {
        return Err(Ambiguous);
    }
    if all[marker + 1..].iter().any(|line| !line.trim().is_empty()) {
        return Err(Malformed);
    }
    fn trim_blank<'s, 'a>(mut lines: &'s [&'a str]) -> &'s [&'a str] {
        while let Some((last, rest)) = lines.split_last() {
            if !last.trim().is_empty() {
                break;
            }
            lines = rest;
        }
        lines
    }
    let mut lines = trim_blank(&all[..marker]);
    let mut reports = Vec::with_capacity(targets.len().min(MAX_SIGNATURES));
    for expected in targets.iter().rev() {
        while let Some((_, rest)) = lines.split_last().filter(|(last, _)| is_tail_warning(last)) {
            lines = trim_blank(rest);
        }
        let last = lines.last().ok_or(Malformed)?;
        let start = if no_axiom_report_name(last).is_some() {
            lines.len() - 1
        } else {
            lines
                .iter()
                .rposition(|line| axiom_report_header(line).is_some())
                .ok_or(Malformed)?
        };
        let report = parse_axiom_block(&lines[start..])
            .filter(|report| report.name == *expected)
            .ok_or(Malformed)?;
        reports.push(report);
        lines = trim_blank(&lines[..start]);
    }
    if lines
        .iter()
        .any(|line| no_axiom_report_name(line).is_some() || axiom_report_header(line).is_some())
    {
        return Err(Ambiguous);
    }
    reports.reverse();
    Ok(reports)
}

/// Last lines of the compiler output, short enough for an operator message.
fn axiom_fault(reason: &str, diagnostic: &str) -> GuardRejection {
    const TAIL_BYTES: usize = 300;
    const TAIL_LINES: usize = 4;
    let mut lines: Vec<&str> = diagnostic
        .lines()
        .filter(|line| !line.starts_with(VERSION_MARKER))
        .collect();
    while lines.last().is_some_and(|line| line.trim().is_empty()) {
        lines.pop();
    }
    let summary = lines[lines.len().saturating_sub(TAIL_LINES)..].join("\n");
    let mut start = summary.len().saturating_sub(TAIL_BYTES);
    while !summary.is_char_boundary(start) {
        start += 1;
    }
    GuardRejection::environment(&if summary.trim().is_empty() {
        format!("{reason} (empty compiler output)")
    } else {
        format!("{reason}\n{}", &summary[start..])
    })
}

/// Require one report per target, each within [`ALLOWED_AXIOMS`].
pub fn audit_axiom_reports(diagnostic: &str, targets: &[&str]) -> Result<(), GuardRejection> {
    let reports = parse_axiom_reports(diagnostic, targets).map_err(|error| {
        let reason = match error {
            AxiomParseError::Ambiguous => "ambiguous Lean axiom report",
            AxiomParseError::Malformed => "missing Lean axiom report",
        };
        axiom_fault(reason, diagnostic)
    })?;
    if reports
        .iter()
        .flat_map(|report| &report.axioms)
        .all(|axiom| ALLOWED_AXIOMS.contains(axiom))
    {
        Ok(())
    } else {
        Err(GuardRejection::proof(diagnostic))
    }
}

#[cfg(test)]
mod lean_tests;
#[cfg(test)]
mod tests;

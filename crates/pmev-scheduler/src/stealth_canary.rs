//! 金丝雀：检验半信任节点是否真的执行了验证。
//!
//! 从真实任务克隆上下文，在证明体内做一处词法感知的微扰，经中心可信环境确认必败后才可下发。
//! 节点对必败任务回报通过，即说明它没有如实执行。
//!
//! # 为什么必须先确认
//!
//! 微扰后的命题未必为假，证明也未必失败（例如 `omega` 对 `≤` 和 `<` 可能都能证出）。
//! 因此类型上分三步：[`CanaryCandidate`] 不能下发；只有 [`confirm`] 能把它变成
//! [`ConfirmedCanary`]；只有 [`DispatchedCanary::judge`] 能产生 [`CanaryViolation`]，
//! 而隔离节点必须出示 [`CanaryViolation`]。落库记录带封印，手工拼出的记录无法还原。
//! 封印没有密钥，防的是误用和损坏，不防能改写中心数据库的人。
//!
//! # 剩余的可区分性
//!
//! 已消除：固定的 project/work 标识、ID 之间的推导关系不符、签名与同版本题面不符、
//! `sorry`/`axiom` 等显眼标记、重复下发同一 `content_sha256`、固定间隔抽检。
//!
//! 仍然存在，调用方需要知道：
//!
//! - 串通的节点若见过原任务，可发现两份源码只差一处。这里只排除提交过或执行过同一
//!   work 的成员，管不到串通的其他账号。
//! - 作业标识是伪造的。`request_id` 为 `pmjob-H` 时可推出 `vj_H`，节点拿它查询 Host 会得到 404，
//!   而查询他人的真实作业得到 403。根治办法是边缘协议对所有任务都只给不透明句柄。
//! - 心跳会告知信誉状态。若一单刚回报失败就升级，节点事后可推断那一单是金丝雀，
//!   所以状态变化应延迟并批量告知。
//! - 资源上限、依赖计划、派单等待和提交后的响应由 server 填写，必须与真实任务走同一条路径。
//! - 克隆自已完成的任务。若题目状态公开，节点可发现该 work 已经通过。
//! - 新节点首单必测，因此首单可预测，它只作准入，不足以晋级。
//! - 如实运行 Lean 后可试着撤销微扰来识别金丝雀，但那时节点已经付出了执行成本。
//! - 必败金丝雀查不出一律回报失败的节点，那要靠对 `failed` 的异构复核。

pub use pmev_contract::edge_v2::TrustState;
use pmev_contract::{
    lane::{valid_module_name, valid_required_modules, LeanLane},
    pm_v1::{is_valid_sha256_hex, Outcome, Request},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fmt, ops::Range};

const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: usize = 16_384;
const MAX_ALLOWED_IMPORTS: usize = 256;
const MAX_MUTATIONS: usize = 20_000;
const MAX_LOCAL_NAMES: usize = 64;
/// 伪造标识至少要有的随机十六进制位数。
const MIN_RANDOM_HEX: usize = 16;
const READY_SCAN_LIMIT: usize = 64;

/// 由调用方注入的随机源。生产环境必须接操作系统的密码学随机数，否则抽检时机可被预测。
pub trait RandomSource {
    fn next_u64(&mut self) -> u64;
}

/// `[0, n)` 内的取值；`n == 0` 时返回 0。乘法取高位，偏差小于 `n / 2^64`。
pub(crate) fn below(rng: &mut dyn RandomSource, n: usize) -> usize {
    ((u128::from(rng.next_u64()) * n as u128) >> 64) as usize
}

fn random_hex(rng: &mut dyn RandomSource, len: usize) -> String {
    let mut out = String::with_capacity(len + 16);
    while out.len() < len {
        out.push_str(&format!("{:016x}", rng.next_u64()));
    }
    out.truncate(len);
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---------------------------------------------------------------------------
// 任务
// ---------------------------------------------------------------------------

/// 下发给节点的任务内容。真实任务与金丝雀共用这一个类型，没有任何字段能标出金丝雀，
/// 也没有提交者字段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeTask {
    pub request: Request,
    pub source: String,
    pub signatures: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_imports: Option<BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_modules: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_module: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_sorry: bool,
}

impl EdgeTask {
    fn validate(&self) -> Result<LeanLane, ForgeError> {
        let invalid = ForgeError::InvalidTask;
        self.request.validate().map_err(|_| invalid("request"))?;
        let lane = LeanLane::from_scope(&self.request.capability, &self.request.environment_id)
            .filter(|lane| lane.is_l1_family())
            .ok_or(ForgeError::UnsupportedLane)?;
        if self.allow_sorry && !lane.is_draft() {
            return Err(invalid("allow_sorry"));
        }
        if self.source.is_empty()
            || self.source.len() > MAX_SOURCE_BYTES
            || self.source.as_bytes().contains(&0)
        {
            return Err(invalid("source"));
        }
        if sha256_hex(self.source.as_bytes()) != self.request.content_sha256 {
            return Err(invalid("content_sha256"));
        }
        if !lane.valid_target(self.target_module.as_deref(), &self.signatures)
            || self
                .signatures
                .iter()
                .any(|s| s.trim().is_empty() || s.len() > MAX_SIGNATURE_BYTES)
        {
            return Err(invalid("signatures"));
        }
        if self.allowed_imports.as_ref().is_some_and(|set| {
            set.len() > MAX_ALLOWED_IMPORTS || !set.iter().all(|m| valid_module_name(m))
        }) || !valid_required_modules(&self.required_modules)
        {
            return Err(invalid("imports"));
        }
        Ok(lane)
    }
}

/// 真实任务的只读快照。提交者只用于中心侧排除派单对象，不会进入 [`EdgeTask`]。
#[derive(Debug, Clone)]
pub struct TaskSnapshot {
    pub task: EdgeTask,
    /// 合并、重规划和 v4 交付不带提交者，此时为 `None`，无法据此排除提交者本人。
    pub submitter_member_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgeError {
    UnsupportedLane,
    InvalidTask(&'static str),
    /// 源码有未闭合的注释、字符串等，无法可靠定位代码。
    Lex(LexError),
    /// 找不到唯一的冻结签名，无法确定哪些部分可以改。
    NoProofBody,
    NoMutationSite,
    /// 标识符形式不认识，仿造会留下破绽。
    UnsupportedIdentity,
    /// 原任务在中心环境没有通过，失败不能归因于微扰。
    BaselineNotAccepted,
    /// 试过的变体都没有确认必败。
    NoneConfirmed {
        tried: usize,
    },
}

impl fmt::Display for ForgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedLane => f.write_str("lane is not supported for canaries"),
            Self::InvalidTask(field) => write!(f, "invalid task field: {field}"),
            Self::Lex(e) => write!(f, "lean source cannot be tokenized: {e}"),
            Self::NoProofBody => f.write_str("frozen signature and proof body not found"),
            Self::NoMutationSite => f.write_str("no mutation site in proof body"),
            Self::UnsupportedIdentity => f.write_str("identifier shape cannot be reproduced"),
            Self::BaselineNotAccepted => f.write_str("original task was not accepted centrally"),
            Self::NoneConfirmed { tried } => write!(f, "no variant confirmed after {tried} tries"),
        }
    }
}

impl std::error::Error for ForgeError {}

// ---------------------------------------------------------------------------
// 词法
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LexError {
    UnclosedComment,
    UnclosedString,
    UnclosedIdentifier,
}

impl fmt::Display for LexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnclosedComment => "unclosed block comment",
            Self::UnclosedString => "unclosed string literal",
            Self::UnclosedIdentifier => "unclosed quoted identifier",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    Ident,
    /// 纯十进制自然数。
    Nat,
    /// 小数、科学计数、十六进制等，不改。
    OtherNumber,
    /// `h.1` 里的 `.1`。
    Projection,
    /// 字符串或字符字面量，不改。
    Literal,
    Symbol,
}

#[derive(Debug, Clone, Copy)]
struct Token {
    kind: Tok,
    start: usize,
    end: usize,
}

const SYMBOLS: [&str; 41] = [
    "<;>", "<|>", "|>.", "<$>", "<*>", "<&>", ">>=", "=<<", "<->", "&&&", "|||", "^^^", "<<<",
    ">>>", "...", "<|", "|>", "$>", "<*", "*>", "<-", "->", "=>", ":=", "<=", ">=", "!=", "==",
    "&&", "||", "++", "::", "..", ">>", "<<", "%[", "#[", "@[", "∘ₗ", "≃ₗ", "→ₗ",
];

fn ident_start(c: char) -> bool {
    c == '_' || (c.is_alphabetic() && !matches!(c, 'λ' | 'Π' | 'Σ'))
}

fn ident_rest(c: char) -> bool {
    ident_start(c)
        || c.is_ascii_digit()
        || matches!(c, '\'' | '!' | '?' | '\u{2080}'..='\u{209c}' | '\u{1d62}'..='\u{1d6a}')
}

/// 词法单元，跳过空白和注释（含嵌套块注释）。
fn lex(src: &str) -> Result<Vec<Token>, LexError> {
    let mut out: Vec<Token> = Vec::new();
    let mut i = 0;
    while let Some(c) = src[i..].chars().next() {
        let rest = &src[i..];
        let start = i;
        if c.is_whitespace() {
            i += c.len_utf8();
            continue;
        }
        if rest.starts_with("--") {
            i += rest.find('\n').unwrap_or(rest.len());
            continue;
        }
        if rest.starts_with("/-") {
            i = block_comment_end(src, i)?;
            continue;
        }
        let kind = if c == '"' {
            i = string_end(src, i + 1)?;
            Tok::Literal
        } else if let Some(end) = raw_string_end(src, i)? {
            i = end;
            Tok::Literal
        } else if let Some(end) = char_literal_end(src, i) {
            i = end;
            Tok::Literal
        } else if ident_start(c) || c == '«' {
            i = ident_end(src, i)?;
            Tok::Ident
        } else if c.is_ascii_digit() {
            let (end, plain) = number_end(src, i);
            i = end;
            if plain {
                Tok::Nat
            } else {
                Tok::OtherNumber
            }
        } else if c == '.'
            && rest[1..].starts_with(|c: char| c.is_ascii_digit())
            && out.last().is_some_and(|t| {
                t.end == i
                    && (matches!(t.kind, Tok::Ident | Tok::Projection)
                        || matches!(&src[t.start..t.end], ")" | "]" | "⟩"))
            })
        {
            i += 1 + rest[1..].bytes().take_while(u8::is_ascii_digit).count();
            Tok::Projection
        } else {
            i += SYMBOLS
                .iter()
                .find(|s| rest.starts_with(**s))
                .map_or(c.len_utf8(), |s| s.len());
            Tok::Symbol
        };
        out.push(Token {
            kind,
            start,
            end: i,
        });
    }
    Ok(out)
}

fn block_comment_end(src: &str, start: usize) -> Result<usize, LexError> {
    let bytes = src.as_bytes();
    let (mut i, mut depth) = (start, 0usize);
    while i + 1 < bytes.len() {
        match &bytes[i..i + 2] {
            b"/-" => {
                depth += 1;
                i += 2;
            }
            b"-/" => {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return Ok(i);
                }
            }
            _ => i += 1,
        }
    }
    Err(LexError::UnclosedComment)
}

/// `start` 指向开引号之后。
fn string_end(src: &str, start: usize) -> Result<usize, LexError> {
    let bytes = src.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Ok(i + 1),
            _ => i += 1,
        }
    }
    Err(LexError::UnclosedString)
}

/// `r"…"` 与 `r#"…"#`。
fn raw_string_end(src: &str, start: usize) -> Result<Option<usize>, LexError> {
    let Some(rest) = src[start..].strip_prefix('r') else {
        return Ok(None);
    };
    let hashes = rest.bytes().take_while(|b| *b == b'#').count();
    if !rest[hashes..].starts_with('"') {
        return Ok(None);
    }
    let body = start + 1 + hashes + 1;
    let close = format!("\"{}", "#".repeat(hashes));
    src[body..]
        .find(&close)
        .map(|off| Some(body + off + close.len()))
        .ok_or(LexError::UnclosedString)
}

fn char_literal_end(src: &str, start: usize) -> Option<usize> {
    let rest = src[start..].strip_prefix('\'')?;
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if first == '\\' {
        // 转义形式最长为 \uXXXX。
        let (_, escaped) = chars.next()?;
        let close = 1 + escaped.len_utf8() + rest[1 + escaped.len_utf8()..].find('\'')?;
        return (close <= 6).then_some(start + 1 + close + 1);
    }
    let (at, close) = chars.next()?;
    (first != '\'' && close == '\'').then_some(start + 1 + at + 1)
}

fn ident_end(src: &str, start: usize) -> Result<usize, LexError> {
    let mut i = start;
    loop {
        if src[i..].starts_with('«') {
            i += src[i..].find('»').ok_or(LexError::UnclosedIdentifier)? + '»'.len_utf8();
        } else {
            i += src[i..]
                .find(|c: char| !ident_rest(c))
                .unwrap_or(src.len() - i);
        }
        match src[i..].strip_prefix('.').and_then(|r| r.chars().next()) {
            Some(c) if ident_start(c) || c == '«' => i += 1,
            _ => return Ok(i),
        }
    }
}

fn number_end(src: &str, start: usize) -> (usize, bool) {
    let bytes = src.as_bytes();
    let run = |mut i: usize| {
        while bytes
            .get(i)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            i += 1;
        }
        i
    };
    let mut end = run(start);
    if bytes.get(end) == Some(&b'.') && bytes.get(end + 1).is_some_and(u8::is_ascii_digit) {
        end = run(end + 1);
    }
    let plain = src[start..end].bytes().all(|b| b.is_ascii_digit());
    (end, plain)
}

// ---------------------------------------------------------------------------
// 微扰
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationKind {
    /// `≤` 与 `<` 等关系互换。
    RelationFlip,
    /// `∧` 与 `∨` 互换。
    ConnectiveFlip,
    /// 自然数常数加一或减一。
    ConstantTweak,
    ArithmeticFlip,
    /// `.1` 与 `.2` 互换。
    ProjectionSwap,
    /// 引用另一个局部假设，通常类型不符。
    HypothesisSwap,
}

impl MutationKind {
    pub const ALL: [Self; 6] = [
        Self::RelationFlip,
        Self::ConnectiveFlip,
        Self::ConstantTweak,
        Self::ArithmeticFlip,
        Self::ProjectionSwap,
        Self::HypothesisSwap,
    ];

    /// 写入 `job_leases.canary_mutation_kind` 的值。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RelationFlip => "relation_flip",
            Self::ConnectiveFlip => "connective_flip",
            Self::ConstantTweak => "constant_tweak",
            Self::ArithmeticFlip => "arithmetic_flip",
            Self::ProjectionSwap => "projection_swap",
            Self::HypothesisSwap => "hypothesis_swap",
        }
    }
}

/// 对源码的一处替换。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mutation {
    kind: MutationKind,
    span: Range<usize>,
    replacement: String,
}

impl Mutation {
    pub fn kind(&self) -> MutationKind {
        self.kind
    }

    pub fn span(&self) -> Range<usize> {
        self.span.clone()
    }

    pub fn replacement(&self) -> &str {
        &self.replacement
    }
}

/// 可改动的区间：冻结签名之后的证明体，以及提交者自己的 helpers 段。
/// 其余部分（import、共享前言、依赖、签名）由题面决定，改了就会与同版本的其他任务不符。
fn mutable_regions(
    src: &str,
    tokens: &[Token],
    signatures: &[String],
) -> Option<Vec<Range<usize>>> {
    let [signature] = signatures else {
        return None;
    };
    let is_token = |at: usize| tokens.binary_search_by_key(&at, |t| t.start).is_ok();
    let mut hits = src
        .match_indices(signature.as_str())
        .map(|(at, _)| at)
        .filter(|at| is_token(*at) && src[at + signature.len()..].trim_start().starts_with(":="));
    let sig = hits.next()?;
    if hits.next().is_some() {
        return None;
    }
    let after = sig + signature.len();
    let body = after + src[after..].find(":=")? + 2;
    // 组装器把证明体整体缩进，首个顶格的非空行即为页脚。
    let mut end = body;
    for (n, line) in src[body..].split_inclusive('\n').enumerate() {
        if n > 0 && line.starts_with(|c: char| !c.is_whitespace()) {
            break;
        }
        end += line.len();
    }
    const HELPERS: &str = "\nsection ProofMeshHelpers\n";
    let mut regions = Vec::with_capacity(2);
    if let Some(at) = src[..sig].rfind(HELPERS).filter(|at| is_token(at + 1)) {
        regions.push(at + HELPERS.len()..sig);
    }
    regions.push(body..end);
    Some(regions)
}

const NON_OPERANDS: [&str; 24] = [
    "at", "by", "in", "with", "using", "only", "from", "then", "else", "show", "exact", "have",
    "if", "fun", "return", "do", "calc", "let", "intro", "apply", "refine", "simp", "rw", "case",
];

/// 列出全部候选微扰。结果只是候选，未必会让证明失败。
pub fn enumerate_mutations(task: &EdgeTask) -> Result<Vec<Mutation>, ForgeError> {
    task.validate()?;
    let src = task.source.as_str();
    let tokens = lex(src).map_err(ForgeError::Lex)?;
    let regions = mutable_regions(src, &tokens, &task.signatures).ok_or(ForgeError::NoProofBody)?;
    let text = |i: usize| tokens.get(i).map_or("", |t| &src[t.start..t.end]);
    let ends_operand = |i: usize| match tokens[i].kind {
        Tok::Ident => !NON_OPERANDS.contains(&text(i)),
        Tok::Symbol => matches!(text(i), ")" | "]" | "⟩" | "}" | "|" | "‖" | "⌋" | "⌉"),
        _ => true,
    };
    let starts_operand = |i: usize| match tokens.get(i) {
        Some(t) if t.kind == Tok::Symbol => {
            matches!(
                text(i),
                "(" | "[" | "⟨" | "{" | "|" | "‖" | "⌊" | "⌈" | "-" | "↑" | "¬" | "∑" | "∏"
            )
        }
        Some(t) => t.kind != Tok::Ident || !NON_OPERANDS.contains(&text(i)),
        None => false,
    };

    let mut out = Vec::new();
    for region in regions {
        let mut locals: Vec<&str> = Vec::new();
        let first = tokens.partition_point(|t| t.start < region.start);
        for i in first..tokens.len() {
            let token = tokens[i];
            if token.end > region.end || out.len() >= MAX_MUTATIONS {
                break;
            }
            let word = text(i);
            let mut push = |kind, replacement: String| {
                out.push(Mutation {
                    kind,
                    span: token.start..token.end,
                    replacement,
                });
            };
            match token.kind {
                Tok::Symbol if i > first && ends_operand(i - 1) && starts_operand(i + 1) => {
                    use MutationKind::{ArithmeticFlip, ConnectiveFlip, RelationFlip};
                    let swap = match word {
                        "≤" => Some((RelationFlip, "<")),
                        "<" => Some((RelationFlip, "≤")),
                        "≥" => Some((RelationFlip, ">")),
                        ">" => Some((RelationFlip, "≥")),
                        "<=" => Some((RelationFlip, "<")),
                        ">=" => Some((RelationFlip, ">")),
                        "=" => Some((RelationFlip, "≠")),
                        "≠" => Some((RelationFlip, "=")),
                        "∧" => Some((ConnectiveFlip, "∨")),
                        "∨" => Some((ConnectiveFlip, "∧")),
                        "+" => Some((ArithmeticFlip, "*")),
                        "*" | "-" => Some((ArithmeticFlip, "+")),
                        _ => None,
                    };
                    if let Some((kind, to)) = swap {
                        push(kind, to.to_owned());
                    }
                }
                // `set_option maxHeartbeats n` 只影响资源，不改变证明内容。
                Tok::Nat if i < 2 || text(i - 2) != "set_option" => {
                    if let Some(n) = (word.len() <= 18)
                        .then(|| word.parse::<u64>().ok())
                        .flatten()
                    {
                        push(MutationKind::ConstantTweak, (n + 1).to_string());
                        if n > 0 {
                            push(MutationKind::ConstantTweak, (n - 1).to_string());
                        }
                    }
                }
                Tok::Projection => match word {
                    ".1" => push(MutationKind::ProjectionSwap, ".2".to_owned()),
                    ".2" => push(MutationKind::ProjectionSwap, ".1".to_owned()),
                    _ => {}
                },
                Tok::Ident if introduces_local(&tokens, src, i) => {
                    if !locals.contains(&word) && locals.len() < MAX_LOCAL_NAMES {
                        locals.push(word);
                    }
                }
                Tok::Ident if locals.contains(&word) => {
                    for other in locals.iter().rev().filter(|n| **n != word).take(3) {
                        push(MutationKind::HypothesisSwap, (*other).to_owned());
                    }
                }
                _ => {}
            }
        }
    }
    Ok(out)
}

/// `have h`、`intro x y`、`fun x y =>`、`obtain ⟨a, b⟩` 中的被引入名。
fn introduces_local(tokens: &[Token], src: &str, i: usize) -> bool {
    let text = |t: &Token| &src[t.start..t.end];
    let name = text(&tokens[i]);
    if name.contains(['.', '«']) || name == "_" || NON_OPERANDS.contains(&name) || name == "rfl" {
        return false;
    }
    let mut next = tokens[i].start;
    let mut after_with = false;
    for (back, token) in tokens[..i].iter().rev().take(16).enumerate() {
        if src[token.end..next].contains('\n') {
            return false;
        }
        next = token.start;
        match text(token) {
            "have" | "let" | "set" => return back == 0,
            "intro" | "fun" | "rintro" | "obtain" => return true,
            "with" => after_with = true,
            "rcases" => return after_with,
            "⟨" | "⟩" | "," | "|" => {}
            word if token.kind == Tok::Ident && !NON_OPERANDS.contains(&word) => {}
            _ => return false,
        }
    }
    false
}

// ---------------------------------------------------------------------------
// 标识
// ---------------------------------------------------------------------------

fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// 末尾的小写十六进制段，要求前面是分隔符。纯数字可能是十进制编号，不认。
fn hex_tail(s: &str) -> Option<&str> {
    let tail = &s[s.rfind(['-', '_', ':', '.']).map_or(0, |i| i + 1)..];
    (tail.len() >= MIN_RANDOM_HEX
        && is_lower_hex(tail)
        && tail.bytes().any(|b| b.is_ascii_lowercase()))
    .then_some(tail)
}

fn is_uuid_v4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('-').collect();
    s.is_ascii()
        && parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12])
        && parts.iter().all(|p| is_lower_hex(p))
        && parts[2].starts_with('4')
        && parts[3].starts_with(['8', '9', 'a', 'b'])
}

/// 按原标识的形式生成新标识。形式不认识时返回 `None`，宁可不用这个样本。
fn remint(id: &str, rng: &mut dyn RandomSource) -> Option<String> {
    if is_uuid_v4(id) {
        let h = random_hex(rng, 32);
        let variant = ["8", "9", "a", "b"][below(rng, 4)];
        return Some(format!(
            "{}-{}-4{}-{variant}{}-{}",
            &h[..8],
            &h[8..12],
            &h[13..16],
            &h[17..20],
            &h[20..]
        ));
    }
    let tail = hex_tail(id)?;
    Some(format!(
        "{}{}",
        &id[..id.len() - tail.len()],
        random_hex(rng, tail.len())
    ))
}

/// 与上游 `deterministic_v4_request_id` 相同。标识符字符集内没有需要 JSON 转义的字符。
fn v4_request_id(req: &Request, delivery_id: &str) -> String {
    let seed = format!(
        "[\"{}\",\"{}\",\"{}\",\"{}\"]",
        req.project_id, delivery_id, req.capability, req.environment_id
    );
    format!("v4-{}", &sha256_hex(seed.as_bytes())[..48])
}

/// 生成新的 `(request_id, delivery_id)`，保持上游两者之间可被节点验算的关系：
/// `pmjob-H` 对应 `vj_H`，`pmreplan-H` 与 delivery 相同，`v4-` 由其余字段推导。
/// `merge-…-<attempt>` 与任务代次绑定，不仿造。
fn mint_identity(req: &Request, rng: &mut dyn RandomSource) -> Option<(String, String)> {
    if req.request_id.starts_with("merge-") {
        return None;
    }
    if req.request_id.starts_with("v4-") {
        let delivery = remint(&req.delivery_id, rng)?;
        let request = if req.request_id == v4_request_id(req, &req.delivery_id) {
            v4_request_id(req, &delivery)
        } else {
            remint(&req.request_id, rng)?
        };
        return Some((request, delivery));
    }
    let request = remint(&req.request_id, rng)?;
    let delivery = match (hex_tail(&req.request_id), hex_tail(&req.delivery_id)) {
        (Some(a), Some(b)) if a == b => {
            let prefix = &req.delivery_id[..req.delivery_id.len() - b.len()];
            format!("{prefix}{}", &request[request.len() - a.len()..])
        }
        _ => remint(&req.delivery_id, rng)?,
    };
    Some((request, delivery))
}

// ---------------------------------------------------------------------------
// 候选与确认
// ---------------------------------------------------------------------------

/// 未确认的变体。没有取出任务内容的公开方法，不能下发，也不能用于处罚。
#[derive(Debug)]
pub struct CanaryCandidate {
    task: EdgeTask,
    mutation: Mutation,
    canary_id: String,
    origin_source_sha256: String,
    origin_request_id: String,
    origin_submitter: Option<String>,
}

impl CanaryCandidate {
    /// `mutation` 必须来自对同一任务的 [`enumerate_mutations`]。
    pub fn new(
        origin: &TaskSnapshot,
        mutation: Mutation,
        rng: &mut dyn RandomSource,
    ) -> Result<Self, ForgeError> {
        let mut task = origin.task.clone();
        let (request_id, delivery_id) =
            mint_identity(&task.request, rng).ok_or(ForgeError::UnsupportedIdentity)?;
        if task.source.get(mutation.span.clone()).is_none() {
            return Err(ForgeError::NoMutationSite);
        }
        task.source
            .replace_range(mutation.span.clone(), &mutation.replacement);
        task.request.request_id = request_id;
        task.request.delivery_id = delivery_id;
        task.request.content_sha256 = sha256_hex(task.source.as_bytes());
        task.validate()?;
        Ok(Self {
            task,
            mutation,
            canary_id: random_hex(rng, 32),
            origin_source_sha256: origin.task.request.content_sha256.clone(),
            origin_request_id: origin.task.request.request_id.clone(),
            origin_submitter: origin.submitter_member_id.clone(),
        })
    }

    pub fn mutation(&self) -> &Mutation {
        &self.mutation
    }
}

/// 中心可信环境的裁决。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckVerdict {
    Accepted,
    /// 内核或前端拒绝，附逐条错误信息。
    Rejected {
        errors: Vec<String>,
    },
    /// 超时、内存不足、环境故障等。
    Inconclusive,
}

/// 中心可信环境。实现必须走与正式终审相同的守卫，且不得把任务交给半信任节点。
pub trait TrustedChecker {
    /// 工具链与依赖快照的指纹。依赖有任何变化都必须改变。
    fn environment_fingerprint(&self) -> String;
    fn check(&mut self, task: &EdgeTask) -> CheckVerdict;
}

/// 这些错误随机器或环境变化，不能证明必败。
const VOLATILE_ERRORS: [&str; 10] = [
    "maximum number of heartbeats",
    "timeout",
    "maximum recursion depth",
    "stack overflow",
    "out of memory",
    "memory",
    "unknown module prefix",
    "object file",
    "failed to open",
    "interrupted",
];

fn is_stable_rejection(errors: &[String]) -> bool {
    !errors.is_empty()
        && errors.iter().all(|e| {
            let e = e.to_lowercase();
            !e.trim().is_empty() && !VOLATILE_ERRORS.iter().any(|v| e.contains(v))
        })
}

/// 原任务已在当前中心环境通过的凭据。没有它，变体失败可能只是环境坏了。
#[derive(Debug)]
pub struct VerifiedBaseline {
    source_sha256: String,
    fingerprint: String,
}

pub fn verify_baseline(
    origin: &TaskSnapshot,
    checker: &mut dyn TrustedChecker,
) -> Result<VerifiedBaseline, ForgeError> {
    origin.task.validate()?;
    let fingerprint = checker.environment_fingerprint();
    if checker.check(&origin.task) != CheckVerdict::Accepted {
        return Err(ForgeError::BaselineNotAccepted);
    }
    Ok(VerifiedBaseline {
        source_sha256: origin.task.request.content_sha256.clone(),
        fingerprint,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unconfirmed {
    /// 微扰后仍然通过。下发它会冤枉诚实节点。
    StillPasses,
    /// 失败原因可能随机器变化，或检查没有结论。
    NotDeterministic,
    /// 基线属于另一份源码或另一个环境。
    BaselineMismatch,
}

/// 由中心可信环境确认必败。这是得到 [`ConfirmedCanary`] 的唯一途径。
pub fn confirm(
    candidate: CanaryCandidate,
    baseline: &VerifiedBaseline,
    checker: &mut dyn TrustedChecker,
    now_ms: u64,
) -> Result<ConfirmedCanary, Unconfirmed> {
    if candidate.origin_source_sha256 != baseline.source_sha256
        || checker.environment_fingerprint() != baseline.fingerprint
    {
        return Err(Unconfirmed::BaselineMismatch);
    }
    match checker.check(&candidate.task) {
        CheckVerdict::Accepted => return Err(Unconfirmed::StillPasses),
        CheckVerdict::Rejected { errors } if is_stable_rejection(&errors) => {}
        _ => return Err(Unconfirmed::NotDeterministic),
    }
    let mut record = CanaryRecord {
        canary_id: candidate.canary_id,
        task: candidate.task,
        mutation_kind: candidate.mutation.kind,
        origin_request_id: candidate.origin_request_id,
        origin_submitter: candidate.origin_submitter,
        environment_fingerprint: baseline.fingerprint.clone(),
        confirmed_at_ms: now_ms,
        seal: String::new(),
    };
    record.seal = seal(&record);
    Ok(ConfirmedCanary { record })
}

/// 取一个真实任务，随机挑选微扰并逐个确认，最多试 `max_tries` 个。
/// 开销是一次基线检查加上每个变体一次检查，应在后台补充库存，不要放在派单路径上。
pub fn forge(
    origin: &TaskSnapshot,
    checker: &mut dyn TrustedChecker,
    rng: &mut dyn RandomSource,
    now_ms: u64,
    max_tries: usize,
) -> Result<ConfirmedCanary, ForgeError> {
    let mut sites = enumerate_mutations(&origin.task)?;
    if sites.is_empty() {
        return Err(ForgeError::NoMutationSite);
    }
    if mint_identity(&origin.task.request, rng).is_none() {
        return Err(ForgeError::UnsupportedIdentity);
    }
    let baseline = verify_baseline(origin, checker)?;
    let mut tried = 0;
    while tried < max_tries && !sites.is_empty() {
        // 先均匀选种类再选位置，避免常数微调因数量多而占绝大部分。
        let kinds: BTreeSet<MutationKind> = sites.iter().map(|m| m.kind).collect();
        let Some(kind) = kinds.iter().nth(below(rng, kinds.len())).copied() else {
            break;
        };
        let of_kind: Vec<usize> = (0..sites.len())
            .filter(|i| sites[*i].kind == kind)
            .collect();
        let mutation = sites.swap_remove(of_kind[below(rng, of_kind.len())]);
        tried += 1;
        let candidate = CanaryCandidate::new(origin, mutation, rng)?;
        if let Ok(canary) = confirm(candidate, &baseline, checker, now_ms) {
            return Ok(canary);
        }
    }
    Err(ForgeError::NoneConfirmed { tried })
}

/// 已确认金丝雀的落库形式，只存在中心侧。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CanaryRecord {
    pub canary_id: String,
    pub task: EdgeTask,
    pub mutation_kind: MutationKind,
    pub origin_request_id: String,
    pub origin_submitter: Option<String>,
    pub environment_fingerprint: String,
    pub confirmed_at_ms: u64,
    pub seal: String,
}

/// 覆盖除 `seal` 以外的全部字段。
fn seal(record: &CanaryRecord) -> String {
    let mut unsealed = record.clone();
    unsealed.seal.clear();
    // 这些字段的序列化不会失败；万一失败则返回空串，`from_record` 不接受空封印。
    let Ok(body) = serde_json::to_vec(&unsealed) else {
        return String::new();
    };
    let mut bytes = b"pmev-canary-record-v1\n".to_vec();
    bytes.extend_from_slice(&body);
    sha256_hex(&bytes)
}

/// 已由中心环境确认必败的金丝雀。
#[derive(Debug)]
pub struct ConfirmedCanary {
    record: CanaryRecord,
}

impl ConfirmedCanary {
    /// 从存储还原。封印不符或任务内容与摘要不符时返回 `None`。
    pub fn from_record(record: CanaryRecord) -> Option<Self> {
        (is_valid_sha256_hex(&record.seal)
            && record.seal == seal(&record)
            && record.task.validate().is_ok())
        .then_some(Self { record })
    }

    pub fn record(&self) -> &CanaryRecord {
        &self.record
    }
}

// ---------------------------------------------------------------------------
// 库存与派发
// ---------------------------------------------------------------------------

/// 金丝雀库存。金丝雀不写入真实任务表，也不得产生回执。
pub trait CanaryStore {
    type Error;
    /// `content_sha256` 或 `request_id` 与任何真实任务或已有金丝雀重复时返回 `false`，不写入。
    fn insert(&mut self, record: &CanaryRecord) -> Result<bool, Self::Error>;
    /// 从未派发过的金丝雀，至多 `limit` 个。
    fn ready(
        &mut self,
        capability: &str,
        environment_id: &str,
        limit: usize,
    ) -> Result<Vec<CanaryRecord>, Self::Error>;
    /// 原子地标记为已派发。已被派发过时返回 `false`。每个金丝雀终身只派给一个节点。
    fn claim(
        &mut self,
        canary_id: &str,
        worker_id: &str,
        member_id: &str,
        now_ms: u64,
    ) -> Result<bool, Self::Error>;
    /// 已派给该节点、尚无结论的金丝雀。
    fn outstanding(
        &mut self,
        worker_id: &str,
        capability: &str,
        environment_id: &str,
    ) -> Result<Option<CanaryRecord>, Self::Error>;
    /// 标记为已有结论或已作废，不再下发。
    fn conclude(&mut self, canary_id: &str) -> Result<(), Self::Error>;
    /// 该成员是否提交过或领取过同一 work 的任何任务，包括金丝雀。
    fn member_saw_work(
        &mut self,
        member_id: &str,
        project_id: &str,
        work_id: &str,
    ) -> Result<bool, Self::Error>;
}

#[derive(Debug, Clone, Copy)]
pub struct DispatchTarget<'a> {
    pub worker_id: &'a str,
    pub member_id: &'a str,
    pub capability: &'a str,
    pub environment_id: &'a str,
    /// 中心可信环境当前的指纹。
    pub environment_fingerprint: &'a str,
}

/// 选一个对该节点合适的金丝雀。没有合适的返回 `None`，调用方应照常派真实任务并保留欠账。
///
/// 上次派出后没有结论的金丝雀会再派给同一节点，因此反复拒单既躲不掉，也耗不尽库存。
/// 租约必须由真实任务所用的同一分配器签发，否则 `lease_id` 会成为破绽。
pub fn dispatch<S: CanaryStore>(
    store: &mut S,
    target: DispatchTarget<'_>,
    rng: &mut dyn RandomSource,
    now_ms: u64,
    max_age_ms: u64,
) -> Result<Option<DispatchedCanary>, S::Error> {
    let usable = |record: &CanaryRecord| {
        record.task.request.capability == target.capability
            && record.task.request.environment_id == target.environment_id
            && record.environment_fingerprint == target.environment_fingerprint
            && now_ms.saturating_sub(record.confirmed_at_ms) <= max_age_ms
    };
    let assign = |record| DispatchedCanary {
        record,
        worker_id: target.worker_id.to_owned(),
        member_id: target.member_id.to_owned(),
    };
    if let Some(record) =
        store.outstanding(target.worker_id, target.capability, target.environment_id)?
    {
        let canary_id = record.canary_id.clone();
        match ConfirmedCanary::from_record(record) {
            Some(canary) if usable(&canary.record) => return Ok(Some(assign(canary.record))),
            _ => store.conclude(&canary_id)?,
        }
    }
    let mut pool = store.ready(target.capability, target.environment_id, READY_SCAN_LIMIT)?;
    while !pool.is_empty() {
        let record = pool.swap_remove(below(rng, pool.len()));
        let Some(ConfirmedCanary { record }) = ConfirmedCanary::from_record(record) else {
            continue;
        };
        let request = &record.task.request;
        if !usable(&record)
            || record.origin_submitter.as_deref() == Some(target.member_id)
            || store.member_saw_work(target.member_id, &request.project_id, &request.work_id)?
            || !store.claim(
                &record.canary_id,
                target.worker_id,
                target.member_id,
                now_ms,
            )?
        {
            continue;
        }
        return Ok(Some(assign(record)));
    }
    Ok(None)
}

/// 已派给某节点的金丝雀。
#[derive(Debug)]
pub struct DispatchedCanary {
    record: CanaryRecord,
    worker_id: String,
    member_id: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CanaryJudgement {
    /// 如实回报失败。
    Caught,
    /// 对必败任务回报通过。
    FalsePass(CanaryViolation),
    /// 节点没有给出结论，不奖不罚，抽检欠账保留。
    Inconclusive,
    /// 中心环境在确认之后变过，结论作废，不得据此处罚。
    Void,
}

impl DispatchedCanary {
    /// 重启后按存储中的派发记录还原。
    pub fn resume(record: CanaryRecord, worker_id: String, member_id: String) -> Option<Self> {
        ConfirmedCanary::from_record(record).map(|c| Self {
            record: c.record,
            worker_id,
            member_id,
        })
    }

    /// 下发给节点的内容，与真实任务同一类型。
    pub fn task(&self) -> &EdgeTask {
        &self.record.task
    }

    pub fn canary_id(&self) -> &str {
        &self.record.canary_id
    }

    pub fn mutation_kind(&self) -> MutationKind {
        self.record.mutation_kind
    }

    pub fn judge(
        self,
        outcome: Outcome,
        current_fingerprint: &str,
        now_ms: u64,
    ) -> CanaryJudgement {
        if self.record.environment_fingerprint != current_fingerprint {
            return CanaryJudgement::Void;
        }
        match outcome {
            Outcome::Failed => CanaryJudgement::Caught,
            Outcome::InfraFault | Outcome::NotRun => CanaryJudgement::Inconclusive,
            Outcome::Passed => CanaryJudgement::FalsePass(CanaryViolation {
                canary_id: self.record.canary_id,
                mutation_kind: self.record.mutation_kind,
                sample_request_id: self.record.task.request.request_id,
                worker_id: self.worker_id,
                member_id: self.member_id,
                detected_at_ms: now_ms,
            }),
        }
    }
}

/// 对已确认必败的任务回报通过的证据。只能由 [`DispatchedCanary::judge`] 产生。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanaryViolation {
    canary_id: String,
    mutation_kind: MutationKind,
    sample_request_id: String,
    worker_id: String,
    member_id: String,
    detected_at_ms: u64,
}

impl CanaryViolation {
    /// 与旧 verifier 的隔离记录一致。
    pub const REASON: &'static str = "CANARY_FALSE_PASS";

    pub fn canary_id(&self) -> &str {
        &self.canary_id
    }
    pub fn mutation_kind(&self) -> MutationKind {
        self.mutation_kind
    }
    pub fn sample_request_id(&self) -> &str {
        &self.sample_request_id
    }
    pub fn worker_id(&self) -> &str {
        &self.worker_id
    }
    pub fn member_id(&self) -> &str {
        &self.member_id
    }
    pub fn detected_at_ms(&self) -> u64 {
        self.detected_at_ms
    }
}

/// Host 对隔离回调的答复。`demoted == 0` 表示没有匹配到凭据，必须告警，不能当作已降权。
/// 本地隔离与此无关，始终立即生效。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostDemotion {
    Applied { demoted: u64 },
    NotApplied,
}

impl HostDemotion {
    pub fn from_response(ok: bool, demoted: u64) -> Self {
        if ok && demoted > 0 {
            Self::Applied { demoted }
        } else {
            Self::NotApplied
        }
    }
}

// ---------------------------------------------------------------------------
// 信誉
// ---------------------------------------------------------------------------

/// 平均每多少单抽检一次；隔离的节点不派单。
pub fn canary_interval(state: TrustState) -> Option<u32> {
    match state {
        TrustState::Probation => Some(5),
        TrustState::Active => Some(15),
        TrustState::HighTrust => Some(40),
        TrustState::Quarantined => None,
    }
}

/// 晋级所需的金丝雀次数。首单可预测，所以比三次多要一次。
const ACTIVE_MIN_CANARIES: u32 = 4;
const HIGH_TRUST_MIN_CHECKS: u32 = 20;
/// 正面证据封顶，避免老节点靠积累的信用抵消近期的失败。
const MAX_GOOD_EVIDENCE: f64 = 60.0;

/// 节点信誉，计数与 `workers` 表的列对应。门限是工程取值，没有用线上数据校准过。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRecord {
    pub state: TrustState,
    pub canary_passed: u32,
    pub canary_failed: u32,
    pub custody_passed: u32,
    pub custody_failed: u32,
    pub spot_audit_passed: u32,
    pub spot_audit_failed: u32,
    /// 已决定抽检但还没有得到结论。
    pub canary_due: bool,
    /// 隔离所依据的金丝雀。
    pub quarantined_by: Option<String>,
}

impl Default for TrustRecord {
    fn default() -> Self {
        Self {
            state: TrustState::Probation,
            canary_passed: 0,
            canary_failed: 0,
            custody_passed: 0,
            custody_failed: 0,
            spot_audit_passed: 0,
            spot_audit_failed: 0,
            canary_due: true,
            quarantined_by: None,
        }
    }
}

/// 状态变化。进入 `Quarantined` 时，调用方须立即吊销凭证、作废未复核的在途单并回调 Host。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transition {
    pub from: TrustState,
    pub to: TrustState,
}

impl TrustRecord {
    /// Beta(1, 1) 先验下的诚实概率均值。
    pub fn score(&self) -> f64 {
        let good = f64::from(self.canary_passed)
            + f64::from(self.spot_audit_passed)
            + 0.2 * f64::from(self.custody_passed);
        let bad = 3.0 * f64::from(self.custody_failed) + 10.0 * f64::from(self.spot_audit_failed);
        let alpha = 1.0 + good.min(MAX_GOOD_EVIDENCE);
        alpha / (alpha + 1.0 + bad)
    }

    /// 每次领单时调用，决定这一单是否抽检。按 `1/间隔` 独立抽取，节点数单数也猜不到时机。
    /// 决定抽检后欠账一直保留，直到得到结论，拒单或报故障都躲不掉。
    pub fn wants_canary(&mut self, rng: &mut dyn RandomSource) -> bool {
        let Some(interval) = canary_interval(self.state) else {
            return false;
        };
        self.canary_due |= below(rng, interval as usize) == 0;
        self.canary_due
    }

    /// 记入金丝雀结论。只有 [`CanaryViolation`] 能导致隔离。
    pub fn record_canary(&mut self, judgement: &CanaryJudgement) -> Option<Transition> {
        if self.state == TrustState::Quarantined {
            return None;
        }
        match judgement {
            CanaryJudgement::Caught => {
                self.canary_due = false;
                self.canary_passed = self.canary_passed.saturating_add(1);
                self.reassess()
            }
            CanaryJudgement::FalsePass(violation) => {
                self.canary_failed = self.canary_failed.saturating_add(1);
                self.quarantined_by = Some(violation.canary_id.clone());
                self.move_to(TrustState::Quarantined)
            }
            CanaryJudgement::Inconclusive | CanaryJudgement::Void => None,
        }
    }

    pub fn record_custody(&mut self, passed: bool) -> Option<Transition> {
        let slot = if passed {
            &mut self.custody_passed
        } else {
            &mut self.custody_failed
        };
        *slot = slot.saturating_add(1);
        self.reassess()
    }

    /// 抽查结论，包括节点回报 `failed` 但独立复核通过的情形（记为未通过）。
    pub fn record_audit(&mut self, passed: bool) -> Option<Transition> {
        let slot = if passed {
            &mut self.spot_audit_passed
        } else {
            &mut self.spot_audit_failed
        };
        *slot = slot.saturating_add(1);
        self.reassess()
    }

    /// 事后发现某个金丝雀无效时，撤销它造成的隔离，节点回到观察期重新抽检。
    pub fn rescind(&mut self, canary_id: &str) -> Option<Transition> {
        if self.state != TrustState::Quarantined
            || self.quarantined_by.as_deref() != Some(canary_id)
        {
            return None;
        }
        self.canary_failed = self.canary_failed.saturating_sub(1);
        self.quarantined_by = None;
        self.canary_due = true;
        self.move_to(TrustState::Probation)
    }

    fn move_to(&mut self, to: TrustState) -> Option<Transition> {
        let from = std::mem::replace(&mut self.state, to);
        (from != to).then_some(Transition { from, to })
    }

    /// 一次最多变动一级，升降门限错开以免来回跳动。
    fn reassess(&mut self) -> Option<Transition> {
        let score = self.score();
        let checks = self.canary_passed.saturating_add(self.spot_audit_passed);
        let to = match self.state {
            TrustState::Probation if self.canary_passed >= ACTIVE_MIN_CANARIES && score >= 0.8 => {
                TrustState::Active
            }
            TrustState::Active if score < 0.75 => TrustState::Probation,
            TrustState::Active if checks >= HIGH_TRUST_MIN_CHECKS && score >= 0.95 => {
                TrustState::HighTrust
            }
            TrustState::HighTrust if score < 0.93 => TrustState::Active,
            state => state,
        };
        self.move_to(to)
    }
}

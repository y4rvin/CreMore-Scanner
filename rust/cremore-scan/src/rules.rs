//! 규칙 정규식(주·필요·제외 표현식)을 Rust `regex`로 돌린다. 기존 엔진은 RE2(`google-re2`)라서
//! 규칙마다 RE2와 같은 뜻으로 옮길 수 있는지 보고, 옮길 수 없는 규칙은 그 이유 코드를 남겨 Python(RE2)이 돌게 한다.
//!
//! Translations that preserve RE2 behavior:
//! - `\d`·`\w`·`\s`와 그 부정은 RE2처럼 ASCII 집합으로 쓴다. RE2의 `\s`는 `[\t\n\f\r ]`(수직 탭 없음)이다
//! - `\b`·`\B`는 ASCII 단어 경계(`(?-u:\b)`)로 쓴다
//!
//! 뜻이 갈릴 수 있어 옮기지 않는 것(이유 코드 `REGEX_CONSTRUCT_DIFFERS`): 유니코드 집합(`\p`), POSIX 집합,
//! 집합 안의 집합·집합 연산, `\<`·`\>`·`\b{..}` 경계, `x`·`u`·`R` 깃발, 중괄호 반복의 다른 표기(`{,n}`·공백).
//! RE2는 서로게이트와 일부 틀린 UTF-8을 글자로 읽고 Rust는 읽지 않으므로, 그런 바이트가 든 입력은 통째로
//! Python이 돈다(`regex_input_supported`).
//!
//! 규칙은 엔진을 만들 때 옮길 수 있는지(구문·그룹 모양)만 보고, 컴파일은 그 규칙을 처음 쓸 때 한다(`RuleScanner`).
//!
//! 입력·일치 값은 기록하지 않는다. 오류에는 고정 코드만 넣는다.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use regex::bytes::{CaptureLocations, Regex, RegexBuilder};
use regex_syntax::ast::{
    self, AssertionKind, Ast, ClassPerlKind, ClassSet, ClassSetItem, FlagsItemKind, GroupKind,
    RepetitionKind, RepetitionRange,
};

/// 컴파일한 프로그램 크기의 상한. RE2 쪽이 큰 프로그램에 주는 메모리 한도(64MiB)와 같게 둔다
const SIZE_LIMIT: usize = 64 << 20;
/// 지연 DFA 캐시의 상한(정규식마다, 정방향·역방향 따로, 검사하는 스레드마다). `regex`의 기본값이다: 캐시는 검사하며
/// 상한까지 자라고 남으므로 64MiB로 두면 후보가 촘촘한 입력에서 정규식 수만큼 곱해 커진다(실측: 단일 프로세스 최대 RSS
/// 약 1.3GiB → 0.7GiB). 상한에 닿으면 캐시를 비우고 이어 가며, 검사 시간은 늘지 않았다
const DFA_SIZE_LIMIT: usize = 2 << 20;

/// 규칙이 Rust로 돌지 못하는 이유
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fallback {
    /// Rust 정규식 문법으로 읽지 못함
    Syntax,
    /// RE2와 뜻이 갈릴 수 있는 구문
    Construct,
    /// 컴파일한 크기가 상한을 넘음
    SizeLimit,
    /// 그룹 수·이름이 RE2와 다름
    Groups,
}

impl Fallback {
    /// 이유 코드(로그 `DETECTION_RULE_REGEX_FALLBACK`의 reason)
    pub fn code(self) -> &'static str {
        match self {
            Self::Syntax => "REGEX_SYNTAX_UNSUPPORTED",
            Self::Construct => "REGEX_CONSTRUCT_DIFFERS",
            Self::SizeLimit => "REGEX_SIZE_LIMIT",
            Self::Groups => "REGEX_GROUPS_DIFFER",
        }
    }
}

/// RE2 정규식을 같은 뜻의 Rust 정규식 문자열로 옮긴다
pub fn translate(expr: &str) -> Result<String, Fallback> {
    let parsed = ast::parse::Parser::new()
        .parse(expr)
        .map_err(|_| Fallback::Syntax)?;
    let mut out = String::with_capacity(expr.len() + 16);
    emit(&parsed, expr, &mut out)?;
    Ok(out)
}

fn text<'a>(src: &'a str, span: &ast::Span) -> &'a str {
    &src[span.start.offset..span.end.offset]
}

fn perl(kind: &ClassPerlKind, negated: bool) -> &'static str {
    match (kind, negated) {
        (ClassPerlKind::Digit, false) => "[0-9]",
        (ClassPerlKind::Digit, true) => "[^0-9]",
        (ClassPerlKind::Word, false) => "[0-9A-Za-z_]",
        (ClassPerlKind::Word, true) => "[^0-9A-Za-z_]",
        (ClassPerlKind::Space, false) => r"[\t\n\x0C\r ]",
        (ClassPerlKind::Space, true) => r"[^\t\n\x0C\r ]",
    }
}

fn flags_ok(flags: &ast::Flags) -> Result<(), Fallback> {
    let ok = flags.items.iter().all(|item| match &item.kind {
        FlagsItemKind::Negation => true,
        FlagsItemKind::Flag(flag) => matches!(
            flag,
            ast::Flag::CaseInsensitive
                | ast::Flag::MultiLine
                | ast::Flag::DotMatchesNewLine
                | ast::Flag::SwapGreed
        ),
    });
    ok.then_some(()).ok_or(Fallback::Construct)
}

fn emit(node: &Ast, src: &str, out: &mut String) -> Result<(), Fallback> {
    match node {
        Ast::Empty(_) => {}
        Ast::Flags(set) => {
            flags_ok(&set.flags)?;
            out.push_str(text(src, &set.span));
        }
        Ast::Literal(literal) => out.push_str(text(src, &literal.span)),
        Ast::Dot(_) => out.push('.'),
        Ast::Assertion(assertion) => out.push_str(match assertion.kind {
            AssertionKind::StartLine => "^",
            AssertionKind::EndLine => "$",
            AssertionKind::StartText => r"\A",
            AssertionKind::EndText => r"\z",
            AssertionKind::WordBoundary => r"(?-u:\b)",
            AssertionKind::NotWordBoundary => r"(?-u:\B)",
            _ => return Err(Fallback::Construct),
        }),
        Ast::ClassUnicode(_) => return Err(Fallback::Construct),
        Ast::ClassPerl(class) => out.push_str(perl(&class.kind, class.negated)),
        Ast::ClassBracketed(class) => bracketed(class, src, out)?,
        Ast::Repetition(repetition) => {
            emit(&repetition.ast, src, out)?;
            match &repetition.op.kind {
                RepetitionKind::ZeroOrOne => out.push('?'),
                RepetitionKind::ZeroOrMore => out.push('*'),
                RepetitionKind::OneOrMore => out.push('+'),
                RepetitionKind::Range(range) => {
                    // RE2는 `{,n}`·`{ 1 }`을 글자로 읽는다. 숫자로 바로 시작하고 공백이 없는 표기만 옮긴다
                    let written = text(src, &repetition.op.span);
                    let digits_first = written.as_bytes().get(1).is_some_and(u8::is_ascii_digit);
                    if !digits_first || written.contains(char::is_whitespace) {
                        return Err(Fallback::Construct);
                    }
                    // RE2는 1000을 넘는 횟수를 받지 않는다(그런 규칙은 RE2로 돌려 RE2가 컴파일 오류를 낸다)
                    let most = match range {
                        RepetitionRange::Exactly(n) | RepetitionRange::AtLeast(n) => *n,
                        RepetitionRange::Bounded(_, n) => *n,
                    };
                    if most > 1000 {
                        return Err(Fallback::Construct);
                    }
                    out.push_str(&match range {
                        RepetitionRange::Exactly(n) => format!("{{{n}}}"),
                        RepetitionRange::AtLeast(n) => format!("{{{n},}}"),
                        RepetitionRange::Bounded(m, n) => format!("{{{m},{n}}}"),
                    });
                }
            }
            if !repetition.greedy {
                out.push('?');
            }
        }
        Ast::Group(group) => {
            match &group.kind {
                GroupKind::CaptureIndex(_) => out.push('('),
                GroupKind::CaptureName { name, .. } => {
                    out.push_str("(?P<");
                    out.push_str(&name.name);
                    out.push('>');
                }
                GroupKind::NonCapturing(flags) => {
                    flags_ok(flags)?;
                    out.push_str("(?");
                    out.push_str(text(src, &flags.span));
                    out.push(':');
                }
            }
            emit(&group.ast, src, out)?;
            out.push(')');
        }
        Ast::Alternation(alternation) => {
            for (index, branch) in alternation.asts.iter().enumerate() {
                if index > 0 {
                    out.push('|');
                }
                emit(branch, src, out)?;
            }
        }
        Ast::Concat(concat) => {
            for part in &concat.asts {
                emit(part, src, out)?;
            }
        }
    }
    Ok(())
}

fn bracketed(class: &ast::ClassBracketed, src: &str, out: &mut String) -> Result<(), Fallback> {
    out.push('[');
    if class.negated {
        out.push('^');
    }
    match &class.kind {
        ClassSet::Item(item) => set_item(item, src, out)?,
        ClassSet::BinaryOp(_) => return Err(Fallback::Construct),
    }
    out.push(']');
    Ok(())
}

fn set_item(item: &ClassSetItem, src: &str, out: &mut String) -> Result<(), Fallback> {
    match item {
        ClassSetItem::Empty(_) => {}
        ClassSetItem::Literal(literal) => out.push_str(text(src, &literal.span)),
        ClassSetItem::Range(range) => out.push_str(text(src, &range.span)),
        // 집합 안의 Perl 집합은 안쪽 집합으로 쓴다(이웃 글자와 범위로 이어지지 않게)
        ClassSetItem::Perl(class) => out.push_str(perl(&class.kind, class.negated)),
        ClassSetItem::Union(union) => {
            for part in &union.items {
                set_item(part, src, out)?;
            }
        }
        ClassSetItem::Ascii(_) | ClassSetItem::Unicode(_) | ClassSetItem::Bracketed(_) => {
            return Err(Fallback::Construct);
        }
    }
    Ok(())
}

/// RE2가 글자로 읽고 Rust는 읽지 않는 바이트 열(UTF-8 서로게이트 0xED 0xA0..0xBF, 넘친 표기 0xE0 0x80..0x9F·0xF0 0x80..0x8F,
/// U+10FFFF 너머 0xF4 0x90..0xBF)이 없으면 true. 있으면 그 입력은 Python(RE2)이 돈다
pub fn regex_input_supported(data: &[u8]) -> bool {
    !data.windows(2).any(|pair| match pair[0] {
        0xE0 => (0x80..=0x9F).contains(&pair[1]),
        0xED => (0xA0..=0xBF).contains(&pair[1]),
        0xF0 => (0x80..=0x8F).contains(&pair[1]),
        0xF4 => (0x90..=0xBF).contains(&pair[1]),
        _ => false,
    })
}

/// 표현식 하나와 RE2가 알린 그룹 모양(이름 있는 그룹은 (이름, 번호))
#[derive(Clone)]
pub struct PatternSpec {
    pub expr: String,
    pub groups: usize,
    pub names: Vec<(String, usize)>,
}

/// 프로세스 안에서 컴파일한 표현식(표현식 → 결과). 엔진을 다시 만들 때(규칙이 바뀔 때) 큰 표현식을 다시 컴파일하지 않는다.
/// `Regex`는 복제해도 프로그램을 함께 쓴다
static COMPILED: Mutex<Option<HashMap<String, Result<Regex, Fallback>>>> = Mutex::new(None);
/// 캐시 항목 상한(넘으면 비운다). 내장 규칙은 100여 개이고 운영자 규칙이 바뀌며 늘어난다
const COMPILED_LIMIT: usize = 4096;

fn compile_cached(expr: &str) -> Result<Regex, Fallback> {
    let mut cache = COMPILED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let cache = cache.get_or_insert_with(HashMap::new);
    if let Some(found) = cache.get(expr) {
        return found.clone();
    }
    let compiled = translate(expr).and_then(|translated| {
        RegexBuilder::new(&translated)
            .size_limit(SIZE_LIMIT)
            .dfa_size_limit(DFA_SIZE_LIMIT)
            .build()
            .map_err(|error| match error {
                regex::Error::CompiledTooBig(_) => Fallback::SizeLimit,
                _ => Fallback::Syntax,
            })
    });
    if cache.len() >= COMPILED_LIMIT {
        cache.clear();
    }
    cache.insert(expr.to_owned(), compiled.clone());
    compiled
}

/// 옮겨 컴파일하고 그룹 수·이름이 RE2와 같은지 본다
pub fn compile(spec: &PatternSpec) -> Result<Regex, Fallback> {
    let regex = compile_cached(&spec.expr)?;
    let names: Vec<(String, usize)> = regex
        .capture_names()
        .enumerate()
        .filter_map(|(index, name)| name.map(|name| (name.to_owned(), index)))
        .collect();
    same_groups(spec, regex.captures_len() - 1, names)?;
    Ok(regex)
}

fn same_groups(
    spec: &PatternSpec,
    groups: usize,
    mut names: Vec<(String, usize)>,
) -> Result<(), Fallback> {
    let mut expected = spec.names.clone();
    names.sort();
    expected.sort();
    (groups == spec.groups && names == expected)
        .then_some(())
        .ok_or(Fallback::Groups)
}

/// 컴파일하지 않고 옮길 수 있는지 본다(구문, 그룹 수·이름). 크기 상한은 컴파일할 때만 안다
pub fn check(spec: &PatternSpec) -> Result<(), Fallback> {
    let parsed = ast::parse::Parser::new()
        .parse(&spec.expr)
        .map_err(|_| Fallback::Syntax)?;
    emit(&parsed, &spec.expr, &mut String::new())?;
    let mut names = Vec::new();
    let groups = captures(&parsed, &mut names);
    same_groups(spec, groups, names)
}

/// 표현식의 잡는 그룹 수와 이름 있는 그룹 (이름, 번호). Rust 문법으로 읽지 못하면 None.
/// Python 엔진이 Rust로 도는 규칙의 RE2를 미리 컴파일하지 않고 그룹 번호를 정하는 데 쓴다
pub fn shape(expr: &str) -> Option<(usize, Vec<(String, usize)>)> {
    let parsed = ast::parse::Parser::new().parse(expr).ok()?;
    let mut names = Vec::new();
    let groups = captures(&parsed, &mut names);
    Some((groups, names))
}

/// 구문 트리의 잡는 그룹 수와 이름 있는 그룹 (이름, 번호). 옮긴 표현식도 그룹 모양이 같다(`emit`은 그룹을 그대로 쓴다)
fn captures(node: &Ast, names: &mut Vec<(String, usize)>) -> usize {
    match node {
        Ast::Group(group) => {
            let own = match &group.kind {
                GroupKind::CaptureIndex(_) => 1,
                GroupKind::CaptureName { name, .. } => {
                    names.push((name.name.clone(), name.index as usize));
                    1
                }
                GroupKind::NonCapturing(_) => 0,
            };
            own + captures(&group.ast, names)
        }
        Ast::Repetition(repetition) => captures(&repetition.ast, names),
        Ast::Alternation(alternation) => alternation
            .asts
            .iter()
            .map(|branch| captures(branch, names))
            .sum(),
        Ast::Concat(concat) => concat.asts.iter().map(|part| captures(part, names)).sum(),
        _ => 0,
    }
}

/// 규칙 하나의 표현식들. 주 표현식마다 다음 검색을 이어 갈 그룹(비밀 그룹) 번호를 함께 준다
#[derive(Clone)]
pub struct RuleSpec {
    pub primary: Vec<(PatternSpec, usize)>,
    pub required: Vec<PatternSpec>,
    pub negative: Vec<PatternSpec>,
    pub span: usize,
}

struct Rule {
    primary: Vec<(Regex, usize)>,
    required: Vec<Regex>,
    negative: Vec<Regex>,
}

/// 객체 하나의 후보 예산(Python `_CandidateBudget`과 같은 규칙: 개수·남은 바이트·일치 하나의 최대 바이트,
/// 예산을 쓰지 않는 자리표시 후보 몫)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub count: i64,
    pub size: i64,
    pub max_match: i64,
    pub templates: i64,
}

impl Budget {
    fn reserve(&mut self, size: i64) -> bool {
        if self.count <= 0 || size > self.size || size > self.max_match {
            return false;
        }
        self.count -= 1;
        self.size -= size;
        true
    }

    /// 일치 하나를 예산에 적는다: 비밀 값 전체가 자리표시면 자리표시 몫을 먼저 쓴다
    fn consume(&mut self, size: i64, secret: &[u8]) -> bool {
        if self.templates > 0 && template_reference(secret) {
            self.templates -= 1;
            return true;
        }
        self.reserve(size)
    }
}

/// 값 전체가 이름 하나를 가리키는 자리표시인지(`${NAME}`·`$(NAME)`·`{{ .Values.x }}`·`${{ secrets.X }}`, 기본값·파이프 없이).
/// Python `detection_engine.template_reference`와 같은 판정
pub fn template_reference(value: &[u8]) -> bool {
    for (head, tail) in [
        (&b"${{"[..], &b"}}"[..]),
        (b"{{", b"}}"),
        (b"${", b"}"),
        (b"$(", b")"),
    ] {
        if value.starts_with(head) && value.ends_with(tail) && value.len() > head.len() + tail.len()
        {
            let inner = trim_blank(&value[head.len()..value.len() - tail.len()]);
            return !inner.is_empty()
                && inner
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_' || *byte == b'.');
        }
    }
    false
}

/// 앞뒤 공백·탭만 뗀다(Python `bytes.strip(b" \t")`과 같게)
fn trim_blank(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|byte| *byte != b' ' && *byte != b'\t')
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| *byte != b' ' && *byte != b'\t')
        .map_or(start, |index| index + 1);
    &value[start..end.max(start)]
}

/// 주 표현식 일치 하나: 주 표현식 번호와 그룹마다 (시작, 끝)을 이어 놓은 것(일치하지 않은 그룹은 -1, -1)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawMatch {
    pub primary: usize,
    pub spans: Vec<i64>,
}

/// 규칙별 일치와 예산이 바닥났는지
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Matches {
    pub rules: Vec<Vec<RawMatch>>,
    pub exhausted: bool,
}

/// Rust가 쓸 수 없는 규칙을 고름(규칙 번호가 틀렸거나 그 규칙이 기존 경로로 도는 것)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotNative;

/// 규칙 하나. 엔진을 만들 때는 옮길 수 있는지(구문·그룹 모양)만 보고, 컴파일은 그 규칙을 처음 쓸 때 한다:
/// 컴파일한 정규식은 표현식 크기의 몇 배를 차지하고(큰 반복은 상태 수만큼), 입력에 키워드가 나오지 않는 규칙은 쓰이지 않는다
struct Slot {
    spec: RuleSpec,
    checked: Result<(), Fallback>,
    rule: OnceLock<Result<Rule, Fallback>>,
}

fn build(spec: &RuleSpec) -> Result<Rule, Fallback> {
    let all = |patterns: &[PatternSpec]| -> Result<Vec<Regex>, Fallback> {
        patterns.iter().map(compile).collect()
    };
    Ok(Rule {
        primary: spec
            .primary
            .iter()
            .map(|(pattern, resume)| compile(pattern).map(|regex| (regex, *resume)))
            .collect::<Result<_, _>>()?,
        required: all(&spec.required)?,
        negative: all(&spec.negative)?,
    })
}

/// 엔진의 규칙 전부. 규칙마다 Rust로 돌거나 기존 경로로 돌 이유를 든다
pub struct RuleScanner {
    rules: Vec<Slot>,
}

impl RuleScanner {
    pub fn new(specs: &[RuleSpec]) -> Self {
        let rules = specs
            .iter()
            .map(|spec| Slot {
                checked: spec
                    .primary
                    .iter()
                    .map(|(pattern, _)| pattern)
                    .chain(&spec.required)
                    .chain(&spec.negative)
                    .try_for_each(check),
                spec: spec.clone(),
                rule: OnceLock::new(),
            })
            .collect();
        Self { rules }
    }

    /// 규칙 `index`가 기존 경로로 도는 이유(Rust로 돌면 None). 컴파일해야 아는 이유(크기 상한)는 그 규칙을 처음 쓴 뒤에 나온다
    pub fn fallback(&self, index: usize) -> Option<Fallback> {
        let slot = self.rules.get(index)?;
        slot.checked
            .err()
            .or_else(|| slot.rule.get()?.as_ref().err().copied())
    }

    /// 규칙을 처음 쓸 때 컴파일한다(스레드 여럿이 함께 처음 쓰면 하나가 컴파일하고 나머지는 기다린다)
    fn rule(&self, index: usize) -> Result<&Rule, NotNative> {
        let slot = self.rules.get(index).ok_or(NotNative)?;
        slot.checked.map_err(|_| NotNative)?;
        slot.rule
            .get_or_init(|| build(&slot.spec))
            .as_ref()
            .map_err(|_| NotNative)
    }

    /// 규칙들(순서대로)의 주 표현식 일치. Python과 같게: 주 표현식마다 왼쪽부터, 비밀 그룹의 끝에서 다음 검색을
    /// 이어 가고(`resume_group`), 일치마다 예산을 쓴다. 예산이 바닥나면 거기까지(그 규칙의 앞 일치 포함)를 낸다
    pub fn matches(
        &self,
        indexes: &[usize],
        view: &[u8],
        budget: &mut Budget,
    ) -> Result<Matches, NotNative> {
        let rules = indexes
            .iter()
            .map(|&index| self.rule(index))
            .collect::<Result<Vec<_>, _>>()?;
        let mut found = Matches::default();
        for rule in rules {
            let mut rows = Vec::new();
            for (number, (regex, resume)) in rule.primary.iter().enumerate() {
                let mut locations = regex.capture_locations();
                if !scan_primary(regex, *resume, view, budget, &mut locations, |spans| {
                    rows.push(RawMatch {
                        primary: number,
                        spans,
                    })
                }) {
                    found.rules.push(rows);
                    found.exhausted = true;
                    return Ok(found);
                }
            }
            found.rules.push(rows);
        }
        Ok(found)
    }

    /// 후보 하나를 받는가: 제외 표현식이 비밀 전체와 일치하지 않고, 필요 표현식이 모두 비밀 둘레 창(앞뒤 span)에 있다.
    /// 비밀에 RE2와 Rust가 다르게 읽는 바이트가 있으면 None(Python이 판정한다)
    pub fn accept(
        &self,
        index: usize,
        view: &[u8],
        secret: &[u8],
        start: usize,
        end: usize,
    ) -> Result<Option<bool>, NotNative> {
        let rule = self.rule(index)?;
        if !regex_input_supported(secret) {
            return Ok(None);
        }
        let negated = rule.negative.iter().any(|regex| {
            regex
                .find(secret)
                .is_some_and(|found| found.start() == 0 && found.end() == secret.len())
        });
        if negated {
            return Ok(Some(false));
        }
        let (low, high) = self.window(index, view.len(), start, end)?;
        let window = &view[low..high];
        Ok(Some(
            rule.required.iter().all(|regex| regex.is_match(window)),
        ))
    }

    /// 필요 표현식이 보는 창(보기 길이 `len` 안의 [시작, 끝)): 비밀 앞뒤로 규칙의 span 바이트
    pub fn window(
        &self,
        index: usize,
        len: usize,
        start: usize,
        end: usize,
    ) -> Result<(usize, usize), NotNative> {
        // 창은 컴파일 없이 안다(옮기지 못하는 규칙이면 NotNative)
        let slot = self.rules.get(index).ok_or(NotNative)?;
        slot.checked.map_err(|_| NotNative)?;
        let span = slot.spec.span;
        let low = start.saturating_sub(span).min(len);
        Ok((low, end.saturating_add(span).min(len).max(low)))
    }
}

/// 주 표현식 하나를 Python `Pattern.finditer(resume_group=...)`와 같은 순서로 돈다. 예산이 바닥나면 false
fn scan_primary(
    regex: &Regex,
    resume: usize,
    view: &[u8],
    budget: &mut Budget,
    locations: &mut CaptureLocations,
    mut emit: impl FnMut(Vec<i64>),
) -> bool {
    let mut position = 0usize;
    while position <= view.len() {
        if regex.captures_read_at(locations, view, position).is_none() {
            break;
        }
        let Some((start, end)) = locations.get(0) else {
            break;
        };
        let secret = locations.get(resume).map_or(&b""[..], |(s, e)| &view[s..e]);
        if !budget.consume((end - start) as i64, secret) {
            return false;
        }
        let spans = (0..locations.len())
            .flat_map(|group| match locations.get(group) {
                Some((s, e)) => [s as i64, e as i64],
                None => [-1, -1],
            })
            .collect();
        emit(spans);
        let resume_end = locations.get(resume).map_or(-1, |(_, e)| e as i64);
        position = (position as i64 + 1).max(start as i64 + 1).max(resume_end) as usize;
    }
    true
}

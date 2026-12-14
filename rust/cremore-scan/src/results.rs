//! 탐지 결과의 값: 지문(HMAC-SHA256), 오탐 신호, 가린 힌트, 가린 증거 줄, AWS 키 조각의 경계 검사와 쌍 고르기,
//! 후보 하나의 결과 값(식별자 거르기·지문 재료·구성요소 지문). 값은 Python 엔진(`detection_engine`·`fingerprint_engine`·
//! `false_positive_checker`)과 바이트 단위로 같다.
//!
//! 규칙별 Python 함수(검증·정규화·문맥 검증)와 SaaS·클라우드 모듈(STS 세션 묶기·발급자 비교 재료·검증)은 여기에 없다.
//! 결과 객체와 (규칙, 지문) 중복 제거도 Python이 한다. 이 모듈은 Python 없이 부를 수 있다(Python 연결은 `python.rs`).
//!
//! 비밀(비밀 원문·지문 재료·지문 키)은 `Zeroizing`에 두고 놓을 때 지운다. 값·위치는 기록하지 않는다.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// 지문 도메인 구분 접두사(Python `fingerprint_engine._FINGERPRINT_DOMAIN`)
const FINGERPRINT_DOMAIN: &[u8] = b"cremore-credential-fingerprint-v1\x00";
/// 가림 문자와 그 개수(Python `fingerprint_engine.MASK_WIDTH`)
const DOT: &str = "\u{2022}";
pub const MASK_WIDTH: usize = 4;
/// AWS 키 조각 앞뒤에 붙으면 더 긴 토큰의 조각으로 보는 문자(Python `_AWS_TOKEN_CHARS`)
const AWS_TOKEN_CHARS: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+=_-";
/// AWS secret access key의 문자(base64, Python `_AWS_SECRET_CHARS`)
const AWS_SECRET_CHARS: &[u8] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+=";
/// 쌍의 ID와 비밀 사이 최대 거리(바이트)
const AWS_PAIR_GAP: i64 = 512;
/// 지문 키가 이 길이 이상일 때만 키를 쓰는 사실(구성요소 지문 등)을 남긴다
const KEYED_MIN: usize = 32;
const REDACTED: &str = "[Credential material redacted]";
const OMITTED: &str = "[Evidence omitted: detection limit reached]";
const ELLIPSIS: &str = "\u{2026}";

/// 오탐 신호 이름(Python `false_positive_checker.SIGNAL_*`)
pub const SIGNAL_WORDLIST: &str = "wordlist";
pub const SIGNAL_UNIFORM: &str = "uniform";
pub const SIGNAL_SEQUENTIAL: &str = "sequential";
pub const SIGNAL_LOW_ENTROPY: &str = "low_entropy";

type Span = (i64, i64);

/// `material`의 지문(64자 소문자 16진수). 키가 있으면 HMAC-SHA256, 없으면(비었으면) SHA-256. 둘 다 도메인 접두사를 붙인다
pub fn fingerprint(material: &[u8], key: &[u8]) -> String {
    let digest = if key.is_empty() {
        let mut hash = Sha256::new();
        hash.update(FINGERPRINT_DOMAIN);
        hash.update(material);
        hash.finalize().to_vec()
    } else {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
        mac.update(FINGERPRINT_DOMAIN);
        mac.update(material);
        mac.finalize().into_bytes().to_vec()
    };
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// 가운데를 가린 힌트(앞뒤 4글자, 12글자 미만은 모두, 20글자 미만은 앞뒤 2글자). 길이는 글자(코드 포인트) 단위
pub fn mask_hint(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mask = DOT.repeat(MASK_WIDTH);
    if chars.len() < 12 {
        return mask;
    }
    let keep = if chars.len() < 20 { 2 } else { 4 };
    let mut out: String = chars[..keep].iter().collect();
    out.push_str(&mask);
    out.extend(&chars[chars.len() - keep..]);
    out
}

/// `line`을 UTF-8로 읽으며(못 읽는 바이트는 대체 문자) 구간마다 점으로 바꾼다. 범위를 벗어나거나 겹친 구간은 잘라 맞춘다
pub fn redact_line(line: &[u8], spans: &[Span]) -> String {
    let len = line.len() as i64;
    let mut ordered: Vec<Span> = spans
        .iter()
        .filter(|(start, end)| end > start)
        .map(|&(start, end)| (start.max(0), end.min(len)))
        .collect();
    ordered.sort_unstable();
    let mut out = Zeroizing::new(Vec::with_capacity(line.len()));
    let mut cursor = 0i64;
    for (start, end) in ordered {
        let start = start.max(cursor);
        if start >= end {
            continue;
        }
        out.extend_from_slice(&line[cursor as usize..start as usize]);
        for _ in start..end {
            out.extend_from_slice(DOT.as_bytes());
        }
        cursor = end;
    }
    out.extend_from_slice(&line[cursor as usize..]);
    String::from_utf8_lossy(&out).into_owned()
}

/// 오탐 정책(Python `FPPolicy`): 문자당 최소 엔트로피, 신호가 붙은 결과를 남길지, 자리표시자 목록(소문자)
pub struct FpPolicy {
    pub entropy: f64,
    pub retain: bool,
    pub placeholders: Vec<String>,
    /// 엔트로피 합을 보정 합(Neumaier)으로 더하는지. CPython 3.12부터 `sum()`이 float를 그렇게 더한다 —
    /// 기준값(3.0)과 견주는 끝자리가 Python과 같아야 한다
    pub compensated_sum: bool,
}

impl FpPolicy {
    /// 가장 강한 신호 하나(자리표시자·UUID → 한 문자 반복 → 연속 문자 → 낮은 엔트로피), 없으면 ""
    pub fn signal(&self, value: &str) -> &'static str {
        // Python `str.lower()`처럼 유니코드 전체 소문자 대응(켈빈 기호 → k 등)
        let lowered = Zeroizing::new(value.to_lowercase());
        if self
            .placeholders
            .iter()
            .any(|needle| lowered.contains(needle.as_str()))
            || is_uuid(value)
        {
            return SIGNAL_WORDLIST;
        }
        if is_uniform(value) {
            return SIGNAL_UNIFORM;
        }
        if is_sequential(value) {
            return SIGNAL_SEQUENTIAL;
        }
        if self.entropy > 0.0 && shannon_entropy(value, self.compensated_sum) < self.entropy {
            return SIGNAL_LOW_ENTROPY;
        }
        ""
    }
}

/// Python `re.match(r"^[0-9a-fA-F]{8}-…{12}$", value)`: `$`는 끝 또는 맨 끝 줄바꿈 하나 앞
fn is_uuid(value: &str) -> bool {
    let body = value.strip_suffix('\n').unwrap_or(value).as_bytes();
    body.len() == 36
        && body.iter().enumerate().all(|(index, &byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// 서로 다른 글자 수 ≤ max(1, 길이/12)
fn is_uniform(value: &str) -> bool {
    let distinct: HashSet<char> = value.chars().collect();
    distinct.len() <= (value.chars().count() / 12).max(1)
}

/// 코드 포인트가 1씩 오르거나 내리는 구간이 8글자 이상
fn is_sequential(value: &str) -> bool {
    let points: Vec<i64> = value.chars().map(|c| i64::from(u32::from(c))).collect();
    if points.len() < 8 {
        return false;
    }
    let (mut runs, mut best, mut step) = (1, 1, 0);
    for pair in points.windows(2) {
        let delta = pair[1] - pair[0];
        if (delta == 1 || delta == -1) && (step == 0 || delta == step) {
            runs += 1;
            step = delta;
            best = best.max(runs);
        } else {
            runs = 1;
            step = 0;
        }
    }
    best >= 8
}

/// 글자당 Shannon 엔트로피(Python `value_checker.shannon_entropy`와 같은 순서·같은 합)
pub fn shannon_entropy(value: &str, compensated: bool) -> f64 {
    if value.is_empty() {
        return 0.0;
    }
    // 글자가 처음 나온 순서대로 센다(Python dict 순서) — 합의 끝자리가 순서에 따라 달라진다
    let mut order: Vec<(char, u64)> = Vec::new();
    let mut index: HashMap<char, usize> = HashMap::new();
    let mut total = 0u64;
    for c in value.chars() {
        total += 1;
        match index.get(&c) {
            Some(&at) => order[at].1 += 1,
            None => {
                index.insert(c, order.len());
                order.push((c, 1));
            }
        }
    }
    let n = total as f64;
    let terms = order.iter().map(|&(_, count)| {
        let p = count as f64 / n;
        p * p.log2()
    });
    let sum = if compensated {
        // CPython 3.12 `builtin_sum_impl`의 float 경로(Neumaier)
        let (mut sum, mut c) = (0.0f64, 0.0f64);
        for x in terms {
            let t = sum + x;
            if sum.abs() >= x.abs() {
                c += (sum - t) + x;
            } else {
                c += (x - t) + sum;
            }
            sum = t;
        }
        if c != 0.0 && c.is_finite() {
            sum += c;
        }
        sum
    } else {
        terms.sum()
    };
    -sum
}

/// AWS 키 조각 후보의 경계: 비밀(과 식별자) 구간 앞뒤에 토큰 문자가 붙지 않고, 쌍이면 ID·비밀 거리 512바이트 이하,
/// 비밀이 16진수만이 아니며, 여러 줄에 걸치면 두 줄의 들여쓰기가 같다. 구간에 음수가 있으면 None(Python이 판정한다)
pub fn aws_shape_ok(view: &[u8], spans: &[Span], pair: bool, secret: &[u8]) -> Option<bool> {
    if spans.iter().any(|&(start, end)| start < 0 || end < 0) || (pair && spans.len() < 2) {
        return None;
    }
    let token = |at: i64| AWS_TOKEN_CHARS.contains(&view[at as usize]);
    let len = view.len() as i64;
    let glued = spans.iter().any(|&(start, end)| {
        (start > 0 && view[start as usize - 1] != b'=' && token(start - 1))
            || (end < len && token(end))
    });
    if glued {
        return Some(false);
    }
    if !pair {
        return Some(true);
    }
    let ((start, end), (id_start, id_end)) = (spans[0], spans[1]);
    if (start - id_end).max(id_start - end) > AWS_PAIR_GAP
        || secret.iter().all(u8::is_ascii_hexdigit)
    {
        return Some(false);
    }
    let (low, high) = (start.min(id_start) as usize, start.max(id_start) as usize);
    if view[low..high].contains(&b'\n') {
        let indent = |at: usize| {
            let line = view[..at]
                .iter()
                .rposition(|&b| b == b'\n')
                .map_or(0, |n| n + 1);
            view[line..at]
                .iter()
                .take_while(|&&b| b == b' ' || b == b'\t')
                .count()
        };
        if indent(start as usize) != indent(id_start as usize) {
            return Some(false);
        }
    }
    Some(true)
}

/// AWS 쌍 후보 [(ID 구간, 비밀 구간)] 가운데 ID와 비밀이 서로 하나씩만 묶인 것(같은 순서의 참·거짓)
pub fn unique_pairs(pairs: &[(Span, Span)]) -> Vec<bool> {
    let mut ids: HashMap<Span, HashSet<Span>> = HashMap::new();
    let mut secrets: HashMap<Span, HashSet<Span>> = HashMap::new();
    for &(id, secret) in pairs {
        ids.entry(id).or_default().insert(secret);
        secrets.entry(secret).or_default().insert(id);
    }
    pairs
        .iter()
        .map(|(id, secret)| ids[id].len() == 1 && secrets[secret].len() == 1)
        .collect()
}

/// 겹치거나 맞닿은 구간을 합친다
fn merged(spans: &[Span]) -> Vec<Span> {
    let mut sorted = spans.to_vec();
    sorted.sort_unstable();
    let mut out: Vec<Span> = Vec::with_capacity(sorted.len());
    for (start, end) in sorted {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

/// 후보 위치 하나의 증거 줄
#[derive(Debug, PartialEq, Eq)]
pub struct Evidence {
    pub start: i64,
    pub line_no: i64,
    pub text: String,
    /// 줄을 잘라 가린 글이라 Python이 민감 문자열 검사(`safe_evidence_text`)를 더 해야 하는지
    pub needs_check: bool,
}

/// 보기에서 후보 위치마다 (줄 번호, 가린 증거 줄). `spans`는 모든 후보의 비밀 구간, `whole`은 그 가운데 줄 전체를
/// 가릴 구간(AWS 키 조각). `complete`가 거짓이면 글 대신 "생략" 표시
pub fn redacted_lines(
    view: &[u8],
    spans: &[Span],
    whole: &[Span],
    max_context: i64,
    complete: bool,
) -> Vec<Evidence> {
    let mut positions: Vec<i64> = spans.iter().map(|&(start, _)| start).collect();
    positions.sort_unstable();
    positions.dedup();
    let (spans, whole) = (merged(spans), merged(whole));
    let len = view.len() as i64;
    let newlines = |from: i64, to: i64| {
        if from >= to {
            return 0;
        }
        view[from as usize..to as usize]
            .iter()
            .filter(|&&b| b == b'\n')
            .count() as i64
    };
    let mut evidence = Vec::with_capacity(positions.len());
    let (mut previous, mut line_no, mut line_start, mut line_end) = (0i64, 1i64, 0i64, -1i64);
    for start in positions {
        line_no += newlines(previous, start);
        if start > line_end {
            // Python `view.rfind(b"\n", previous, start) + 1`, `view.find(b"\n", start)`
            line_start = view[previous.clamp(0, len) as usize..start.clamp(0, len) as usize]
                .iter()
                .rposition(|&b| b == b'\n')
                .map_or(0, |at| previous + at as i64 + 1);
            line_end = view[start.clamp(0, len) as usize..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(len, |at| start + at as i64);
        }
        previous = start;
        let (text, needs_check) = if !complete {
            (OMITTED.to_owned(), false)
        } else if whole.partition_point(|&(s, _)| s < line_end)
            > whole.partition_point(|&(_, e)| e <= line_start)
        {
            (REDACTED.to_owned(), false)
        } else {
            let left = line_start.max(start - max_context.div_euclid(4));
            let right = line_end.min(left + max_context);
            let first = spans.partition_point(|&(_, e)| e <= left);
            let last = spans.partition_point(|&(s, _)| s < right);
            let local: Vec<Span> = spans
                .get(first..last.max(first))
                .unwrap_or_default()
                .iter()
                .map(|&(s, e)| (s.max(left) - left, e.min(right) - left))
                .collect();
            let mut text = String::new();
            if left > line_start {
                text.push_str(ELLIPSIS);
            }
            text.push_str(&redact_line(
                &view[left as usize..right.max(left) as usize],
                &local,
            ));
            if right < line_end {
                text.push_str(ELLIPSIS);
            }
            (text, true)
        };
        evidence.push(Evidence {
            start,
            line_no,
            text,
            needs_check,
        });
    }
    evidence
}

/// 후보 하나(검증·정규화·문맥 검증과 SaaS·클라우드 값 꺼내기를 지난 뒤)
pub struct Candidate<'a> {
    /// 비밀(정규화·값 꺼내기 뒤)
    pub secret: &'a [u8],
    /// 정규화하는 규칙이면 일치한 비밀 그룹 원본(값이 바뀌었으면 원본 표기의 지문도 낸다)
    pub raw: Option<&'a [u8]>,
    /// 식별자 그룹 바이트(그룹이 없거나 일치하지 않았으면 빈 값)
    pub identifier: &'a [u8],
    /// 식별자 그룹이 곧 비밀 그룹인지(공개 ID만 맞추는 규칙)
    pub identifier_is_secret: bool,
    /// 지문 그룹들의 바이트(지문 그룹을 정한 규칙만). None이면 비밀이 지문 재료다
    pub parts: Option<Vec<&'a [u8]>>,
    /// AWS 키 조각 규칙이면 자격증명 종류(지문 재료 앞에 붙인다)
    pub part_type: Option<&'a [u8]>,
    /// AWS 키 쌍 규칙인지
    pub pair: bool,
    /// 힌트를 앞뒤 글자 없이 모두 가리는지
    pub fully_masked: bool,
}

/// 후보 하나의 결과 값
#[derive(Debug, PartialEq, Eq)]
pub struct Values {
    /// 비밀 조각이 들어 있으면 비운 식별자
    pub identifier: String,
    pub fingerprint: String,
    /// 오탐 신호(없으면 "")
    pub signal: &'static str,
    pub hint: String,
    pub raw_fingerprint: Option<String>,
    pub aws_id_fingerprint: Option<String>,
    pub aws_secret_fingerprint: Option<String>,
}

/// 결과 값을 만드는 설정(지문 키·오탐 정책)
pub struct ResultMaker {
    key: Zeroizing<Vec<u8>>,
    pub policy: FpPolicy,
}

impl ResultMaker {
    pub fn new(key: &[u8], policy: FpPolicy) -> Self {
        Self {
            key: Zeroizing::new(key.to_vec()),
            policy,
        }
    }

    /// 이 설정의 지문 키로 낸 지문
    pub fn fingerprint(&self, material: &[u8]) -> String {
        fingerprint(material, &self.key)
    }

    /// 후보 하나의 결과 값. 오탐 신호가 붙었는데 정책이 남기지 않으면 None
    pub fn values(&self, candidate: &Candidate<'_>) -> Option<Values> {
        let secret = Zeroizing::new(String::from_utf8_lossy(candidate.secret).into_owned());
        let signal = self.policy.signal(&secret);
        if !signal.is_empty() && !self.policy.retain {
            return None;
        }
        let mut identifier = String::from_utf8_lossy(candidate.identifier).into_owned();
        if !identifier.is_empty() && !candidate.identifier_is_secret && leaks(&identifier, &secret)
        {
            identifier.clear();
        }
        let mut material = Zeroizing::new(match &candidate.parts {
            Some(parts) => parts
                .iter()
                .filter(|part| !part.is_empty())
                .copied()
                .collect::<Vec<_>>()
                .join(&b'\x00'),
            None => candidate.secret.to_vec(),
        });
        if let Some(kind) = candidate.part_type {
            let mut prefixed = Zeroizing::new(Vec::with_capacity(kind.len() + 1 + material.len()));
            prefixed.extend_from_slice(kind);
            prefixed.push(0);
            prefixed.extend_from_slice(&material);
            material = prefixed;
        }
        let keyed = self.key.len() >= KEYED_MIN;
        let component = |label: &[u8], value: &[u8]| {
            let mut joined = Zeroizing::new(Vec::with_capacity(label.len() + value.len()));
            joined.extend_from_slice(label);
            joined.extend_from_slice(value);
            self.fingerprint(&joined)
        };
        let (aws_id_fingerprint, aws_secret_fingerprint) = if candidate.pair && keyed {
            (
                Some(component(b"AWS_ACCESS_KEY_ID\x00", identifier.as_bytes())),
                Some(component(b"AWS_SECRET_ACCESS_KEY\x00", candidate.secret)),
            )
        } else if keyed
            && candidate.secret.len() == 40
            && candidate
                .secret
                .iter()
                .all(|b| AWS_SECRET_CHARS.contains(b))
        {
            (
                None,
                Some(component(b"AWS_SECRET_ACCESS_KEY\x00", candidate.secret)),
            )
        } else {
            (None, None)
        };
        let raw_fingerprint = candidate
            .raw
            .filter(|raw| !raw.is_empty() && *raw != candidate.secret)
            .map(|raw| self.fingerprint(raw));
        let hint = if candidate.fully_masked {
            DOT.repeat(MASK_WIDTH)
        } else if identifier.is_empty() {
            mask_hint(&secret)
        } else {
            mask_hint(&identifier)
        };
        Some(Values {
            fingerprint: self.fingerprint(&material),
            identifier,
            signal,
            hint,
            raw_fingerprint,
            aws_id_fingerprint,
            aws_secret_fingerprint,
        })
    }
}

/// 식별자가 비밀을 흘리는지: 비밀 전체가 식별자 안에 있거나(비밀이 16글자 미만이면 이것만), 비밀의 16글자 조각이
/// 식별자 안에 있다(Python `identifier in secret or any(secret[i:i + 16] in identifier …)`)
fn leaks(identifier: &str, secret: &str) -> bool {
    if secret.contains(identifier) {
        return true;
    }
    let bounds: Vec<usize> = secret
        .char_indices()
        .map(|(at, _)| at)
        .chain([secret.len()])
        .collect();
    let chars = bounds.len() - 1;
    // Python range(max(1, len - 15)): 비밀이 16글자보다 짧으면 i = 0 하나(조각은 비밀 전체)
    (0..chars.saturating_sub(15).max(1))
        .any(|i| identifier.contains(&secret[bounds[i]..bounds[(i + 16).min(chars)]]))
}

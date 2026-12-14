//! 텍스트 디코더 네 개(base64·UTF-16·`\u`·`\x` 이스케이프·HTML 문자 참조). Python
//! `cremore/engine/detection/text_decoder_engine.py`의 같은 이름 함수와 바이트 단위로 같은 보기를 만든다.
//! 깊이·중복 제거와 Docker auth 보기는 Python이 맡는다(그 함수가 Python 검사 함수에 기댄다).
//!
//! 보기와 중간 버퍼에는 비밀이 들어 있을 수 있어 놓을 때 지운다(`Zeroizing`). 값은 기록하지 않는다.

use zeroize::Zeroizing;

use crate::html_entities::{HTML5, INVALID_CHARREFS, INVALID_CODEPOINTS};

/// 지우며 놓는 바이트 버퍼
pub type Buffer = Zeroizing<Vec<u8>>;

const MIN_B64_RUN: usize = 24;
const MAX_B64_RUN: usize = 8192;
const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Original-source mapping: output range, input range, and linear byte scale.
pub type MapRun = (usize, usize, usize, usize, usize);

pub struct View {
    pub decoder: &'static str,
    pub data: Buffer,
    pub mapping: Vec<MapRun>,
}

/// Lazily emit independent encoded chunks, allowing the caller to stop at its budget.
pub struct TextViews {
    data: Buffer,
    stage: u8,
    position: usize,
    wrapped: std::collections::VecDeque<(Buffer, usize, usize)>,
    wrapped_ready: bool,
}

impl TextViews {
    pub fn new(data: Buffer) -> Self {
        Self {
            data,
            stage: 0,
            position: 0,
            wrapped: Default::default(),
            wrapped_ready: false,
        }
    }
}

impl Iterator for TextViews {
    type Item = Result<View, &'static str>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let data = self.data.as_slice();
            if self.stage < 4 {
                let url = self.stage >= 2;
                let decoder = if url { "base64:url" } else { "base64:std" };
                let chunk = if self.stage.is_multiple_of(2) {
                    next_base64_run(data, &mut self.position, url)
                        .map(|(a, b)| (Zeroizing::new(data[a..b].to_vec()), a, b))
                } else {
                    if !self.wrapped_ready {
                        self.wrapped = wrapped_base64(data, url).into();
                        self.wrapped_ready = true;
                    }
                    self.wrapped.pop_front()
                };
                if let Some((chunk, start, end)) = chunk {
                    if let Some(decoded) = decode_chunk(&chunk, url)
                        && mostly_text(&decoded)
                    {
                        let mapping = vec![(0, decoded.len(), start, end, 0)];
                        return Some(Ok(View {
                            decoder,
                            data: decoded,
                            mapping,
                        }));
                    }
                    continue;
                }
                self.stage += 1;
                self.position = 0;
                self.wrapped_ready = false;
                continue;
            }
            let stage = self.stage;
            if stage >= 7 {
                return None;
            }
            self.stage += 1;
            let result = match stage {
                4 => utf16_mapped(data),
                5 => unicode_escape_view(data),
                6 => html_entity_view(data),
                _ => return None,
            };
            match result {
                Ok(Some(view)) => return Some(Ok(view)),
                Err(reason) => {
                    self.stage = 7;
                    return Some(Err(reason));
                }
                Ok(None) => continue,
            }
        }
    }
}

pub fn text_views(data: &[u8]) -> Result<Vec<View>, &'static str> {
    TextViews::new(Zeroizing::new(data.to_vec())).collect()
}

/// 출력 가능 바이트(탭·LF·CR·32~126)가 85% 이상인가 (Python `_mostly_text`, 같은 부동소수 비교)
fn mostly_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let printable = data
        .iter()
        .filter(|&&b| matches!(b, 9 | 10 | 13 | 32..=126))
        .count();
    printable as f64 / data.len() as f64 >= 0.85
}

fn in_alphabet(byte: u8, url: bool) -> bool {
    byte.is_ascii_alphanumeric()
        || if url {
            byte == b'_' || byte == b'-'
        } else {
            byte == b'+' || byte == b'/'
        }
}

/// One non-overlapping regex-equivalent base64 run; never materialize all matches.
fn next_base64_run(data: &[u8], position: &mut usize, url: bool) -> Option<(usize, usize)> {
    while *position < data.len() {
        if !in_alphabet(data[*position], url) {
            *position += 1;
            continue;
        }
        let start = *position;
        let mut end = start;
        while end < data.len() && end - start < MAX_B64_RUN && in_alphabet(data[end], url) {
            end += 1;
        }
        *position = end;
        if end - start < MIN_B64_RUN {
            continue;
        }
        let body_end = end;
        while end < data.len() && end - body_end < 2 && data[end] == b'=' {
            end += 1;
        }
        *position = end;
        return Some((start, end));
    }
    None
}

/// `[^\n]*(?:\n|$)`의 finditer(Python `re`): 줄마다 (시작, 끝), 끝에서 빈 줄 하나를 더 낸다
fn lines_from(data: &[u8], start: usize) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut position = Some(start);
    std::iter::from_fn(move || {
        let current = position?;
        if current >= data.len() {
            position = None;
            return Some((current, current));
        }
        let end = data[current..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(data.len(), |offset| current + offset + 1);
        position = Some(end);
        Some((current, end))
    })
}

/// 줄 하나에서 줄바꿈(과 그 앞 CR 하나)을 뗀 것 (`removesuffix(b"\n").removesuffix(b"\r")`)
fn line_body(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// `[A]+={0,2}` 전체 일치
fn valid_line(line: &[u8], url: bool) -> bool {
    let body = line.len()
        - line
            .iter()
            .rev()
            .take(2)
            .take_while(|&&b| b == b'=')
            .count();
    body > 0 && line[..body].iter().all(|&b| in_alphabet(b, url))
}

/// `(?m)^(?:[A]{76}|[A]{64})\r?$`를 `position`부터 찾은 줄의 시작
fn wrapped_start(data: &[u8], position: usize, url: bool) -> Option<usize> {
    lines_from(data, position).find_map(|(start, end)| {
        let line = &data[start..end];
        let line = line.strip_suffix(b"\n").unwrap_or(line);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        (matches!(line.len(), 64 | 76) && line.iter().all(|&b| in_alphabet(b, url)))
            .then_some(start)
    })
}

/// 64·76열로 줄바꿈한 base64 덩어리 (Python `_wrapped_base64`와 같은 순서·같은 덩어리)
fn wrapped_base64(data: &[u8], url: bool) -> Vec<(Buffer, usize, usize)> {
    let mut chunks = Vec::new();
    let join = |lines: &[(&[u8], usize)]| -> (Buffer, usize, usize) {
        (
            Zeroizing::new(
                lines
                    .iter()
                    .flat_map(|(bytes, _)| bytes.iter().copied())
                    .collect(),
            ),
            lines[0].1,
            lines.last().unwrap().1 + lines.last().unwrap().0.len(),
        )
    };
    let mut position = 0;
    while let Some(start) = wrapped_start(data, position, url) {
        let mut lines: Vec<(&[u8], usize)> = Vec::new();
        let (mut size, mut width) = (0usize, 0usize);
        let mut ended = false;
        for (line_start, line_end) in lines_from(data, start) {
            let line = line_body(&data[line_start..line_end]);
            let valid = line.len() <= 76 && valid_line(line, url);
            if !lines.is_empty() && valid && line.len() <= width {
                if size + line.len() > MAX_B64_RUN {
                    chunks.push(join(&lines));
                    lines = lines.split_off(lines.len().saturating_sub(2));
                    size = lines.iter().map(|l| l.0.len()).sum();
                }
                lines.push((line, line_start));
                size += line.len();
                if line.len() < width || line.ends_with(b"=") {
                    chunks.push(join(&lines));
                    lines.clear();
                    size = 0;
                    width = 0;
                }
            } else {
                if lines.len() > 1 {
                    chunks.push(join(&lines));
                }
                lines.clear();
                if valid && matches!(line.len(), 64 | 76) && !line.ends_with(b"=") {
                    lines.push((line, line_start));
                    size = line.len();
                    width = line.len();
                } else {
                    size = 0;
                    width = 0;
                }
            }
            if lines.is_empty() {
                position = line_end;
                ended = true;
                break;
            }
        }
        if !ended {
            if lines.len() > 1 {
                chunks.push(join(&lines));
            }
            break;
        }
    }
    chunks
}

/// 채움 문자를 맞춘 구간을 디코딩 (Python `b64decode`·`urlsafe_b64decode`; 남는 비트는 버린다).
/// 채움 문자를 뺀 길이가 4로 나눠 1이 남으면 올바른 base64가 아니다(Python의 binascii.Error)
fn decode_chunk(chunk: &[u8], url: bool) -> Option<Buffer> {
    let body_len = chunk.len() - chunk.iter().rev().take_while(|&&b| b == b'=').count();
    let body = &chunk[..body_len];
    if body.len() % 4 == 1 {
        return None;
    }
    let alphabet = if url { URL } else { STD };
    let mut out = Zeroizing::new(Vec::with_capacity(body.len() / 4 * 3 + 2));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &byte in body {
        let value = alphabet.iter().position(|&a| a == byte)? as u32;
        acc = (acc << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// 엄격한 UTF-16 디코딩(홀수 길이·짝 없는 서로게이트는 실패)을 UTF-8로
fn utf16_to_utf8(data: &[u8], little: bool) -> Option<Buffer> {
    if data.len() % 2 == 1 {
        return None;
    }
    let units = data.as_chunks::<2>().0.iter().map(|pair| {
        if little {
            u16::from_le_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], pair[1]])
        }
    });
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    let mut encoded = [0u8; 4];
    for unit in char::decode_utf16(units) {
        out.extend_from_slice(unit.ok()?.encode_utf8(&mut encoded).as_bytes());
    }
    Some(out)
}

/// UTF-16으로 보이는 콘텐츠를 UTF-8로 (Python `decode_utf16`)
fn utf16_view(data: &[u8]) -> Option<Buffer> {
    if let Some(rest) = data.strip_prefix(b"\xff\xfe") {
        return utf16_to_utf8(rest, true);
    }
    if let Some(rest) = data.strip_prefix(b"\xfe\xff") {
        return utf16_to_utf8(rest, false);
    }
    let sample = &data[..data.len().min(2048)];
    if sample.len() < 8 {
        return None;
    }
    let nul = sample.iter().filter(|&&b| b == 0).count();
    if (nul as f64) / (sample.len() as f64) < 0.30 {
        return None;
    }
    [true, false]
        .into_iter()
        .filter_map(|little| utf16_to_utf8(data, little))
        .find(|encoded| mostly_text(encoded))
}

fn utf16_mapped(data: &[u8]) -> Result<Option<View>, &'static str> {
    let Some(decoded) = utf16_view(data) else {
        return Ok(None);
    };
    let text = std::str::from_utf8(&decoded).map_err(|_| "DECODE_TRANSFORM_LIMIT")?;
    let mut source = if data.starts_with(b"\xff\xfe") || data.starts_with(b"\xfe\xff") {
        2
    } else {
        0
    };
    let mut output = 0;
    let mut mapping: Vec<MapRun> = Vec::new();
    for ch in text.chars() {
        let out_size = ch.len_utf8();
        let in_size = ch.len_utf16() * 2;
        let linear = if out_size == 1 { 2 } else { 0 };
        if linear == 2 && mapping.last().is_some_and(|r| r.4 == 2) {
            let last = mapping.last_mut().unwrap();
            last.1 = output + out_size;
            last.3 = source + in_size;
        } else {
            mapping.push((output, output + out_size, source, source + in_size, linear));
        }
        output += out_size;
        source += in_size;
        if mapping.len() > 10000 {
            return Err("DECODE_TRANSFORM_LIMIT");
        }
    }
    Ok(Some(View {
        decoder: "utf16",
        data: decoded,
        mapping,
    }))
}

fn hex_value(digits: &[u8]) -> Option<u32> {
    digits.iter().try_fold(0u32, |acc, &b| {
        (b as char).to_digit(16).map(|digit| acc * 16 + digit)
    })
}

/// 위치 `i`의 `\uXXXX`·`\xXX` 이스케이프 (길이, 코드)
fn escape_at(data: &[u8], i: usize) -> Option<(usize, u32)> {
    if data[i] != b'\\' {
        return None;
    }
    match data.get(i + 1) {
        Some(b'u') => data
            .get(i + 2..i + 6)
            .and_then(hex_value)
            .map(|code| (6, code)),
        Some(b'x') => data
            .get(i + 2..i + 4)
            .and_then(hex_value)
            .map(|code| (4, code)),
        _ => None,
    }
}

/// Apply bounded, source-mapped byte substitutions without decoding unrelated bytes.
fn substituted(
    data: &[u8],
    decoder: &'static str,
    find: impl Fn(&[u8], usize) -> Option<(usize, Buffer)>,
) -> Result<Option<View>, &'static str> {
    let mut out = Zeroizing::new(Vec::with_capacity(data.len()));
    let mut mapping = Vec::new();
    let (mut i, mut position, mut changes) = (0, 0, 0);
    while i < data.len() {
        if let Some((size, part)) = find(data, i) {
            if changes >= 10000 {
                return Err("DECODE_TRANSFORM_LIMIT");
            }
            changes += 1;
            if i > position {
                let start = out.len();
                out.extend_from_slice(&data[position..i]);
                mapping.push((start, out.len(), position, i, 1));
            }
            let start = out.len();
            out.extend_from_slice(&part);
            mapping.push((
                start,
                out.len(),
                i,
                i + size,
                usize::from(part.as_slice() == &data[i..i + size]),
            ));
            i += size;
            position = i;
        } else {
            i += 1;
        }
    }
    if position < data.len() {
        let start = out.len();
        out.extend_from_slice(&data[position..]);
        mapping.push((start, out.len(), position, data.len(), 1));
    }
    Ok((out.as_slice() != data).then_some(View {
        decoder,
        data: out,
        mapping,
    }))
}

fn unicode_escape_view(data: &[u8]) -> Result<Option<View>, &'static str> {
    substituted(data, "unicode-escape", |bytes, i| {
        escape_at(bytes, i).map(|(size, code)| {
            let mut out = Zeroizing::new(Vec::new());
            if let Some(ch) = char::from_u32(code) {
                let mut encoded = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut encoded).as_bytes());
            }
            (size, out)
        })
    })
}

/// Match exactly the Python HTML substitution regex, including the required semicolon.
fn entity_at(data: &[u8], i: usize) -> Option<usize> {
    if data[i] != b'&' {
        return None;
    }
    let mut j = i + 1;
    let (test, minimum): (fn(&u8) -> bool, usize) = match data.get(j)? {
        b'#' => {
            j += 1;
            if matches!(data.get(j), Some(b'x' | b'X')) {
                j += 1;
                (u8::is_ascii_hexdigit, 1)
            } else {
                (u8::is_ascii_digit, 1)
            }
        }
        ch if ch.is_ascii_alphabetic() => (u8::is_ascii_alphanumeric, 2),
        _ => return None,
    };
    let start = j;
    while data.get(j).is_some_and(test) {
        j += 1;
    }
    (j - start >= minimum && data.get(j) == Some(&b';')).then_some(j - i + 1)
}

fn named_entity(name: &str) -> Option<&'static str> {
    HTML5
        .binary_search_by(|(key, _)| key.cmp(&name))
        .ok()
        .map(|index| HTML5[index].1)
}

/// 숫자 문자 참조 하나 (Python `html._replace_charref`의 숫자 갈래)
fn numeric_charref(number: u32, out: &mut String) {
    if let Ok(index) = INVALID_CHARREFS.binary_search_by(|(key, _)| key.cmp(&number)) {
        out.push_str(INVALID_CHARREFS[index].1);
    } else if (0xD800..=0xDFFF).contains(&number) || number > 0x10FFFF {
        out.push('\u{FFFD}');
    } else if INVALID_CODEPOINTS.binary_search(&number).is_err() {
        out.extend(char::from_u32(number));
    }
}

/// 이름 문자 참조 하나 (Python `html._replace_charref`의 이름 갈래: 통째로, 아니면 가장 긴 접두사)
fn named_charref(name: &str, out: &mut String) {
    if let Some(value) = named_entity(name) {
        out.push_str(value);
        return;
    }
    let bounds: Vec<usize> = name.char_indices().map(|(i, _)| i).collect();
    for &cut in bounds.iter().skip(2).rev() {
        if let Some(value) = named_entity(&name[..cut]) {
            out.push_str(value);
            out.push_str(&name[cut..]);
            return;
        }
    }
    out.push('&');
    out.push_str(name);
}

fn saturating_number(digits: &str, radix: u32) -> u32 {
    digits.chars().fold(0u32, |acc, ch| {
        acc.saturating_mul(radix)
            .saturating_add(ch.to_digit(radix).unwrap_or(0))
    })
}

/// Python `html.unescape`
fn html_unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let consumed = charref(after, &mut out);
        match consumed {
            Some(size) => rest = &after[size..],
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// `&` 뒤의 `#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\f <&#;]{1,32};?`를 풀어 `out`에 넣고 먹은 길이(맞지 않으면 None)
fn charref(after: &str, out: &mut String) -> Option<usize> {
    let semicolon = |end: usize| end + usize::from(after[end..].starts_with(';'));
    let bytes = after.as_bytes();
    if bytes.first() == Some(&b'#') {
        let digits = bytes[1..].iter().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 {
            numeric_charref(saturating_number(&after[1..1 + digits], 10), out);
            return Some(semicolon(1 + digits));
        }
        if matches!(bytes.get(1), Some(b'x' | b'X')) {
            let digits = bytes[2..]
                .iter()
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
            if digits > 0 {
                numeric_charref(saturating_number(&after[2..2 + digits], 16), out);
                return Some(semicolon(2 + digits));
            }
        }
        return None;
    }
    let end = after
        .char_indices()
        .take(32)
        .take_while(|&(_, ch)| !matches!(ch, '\t' | '\n' | '\x0c' | ' ' | '<' | '&' | '#' | ';'))
        .last()
        .map(|(i, ch)| i + ch.len_utf8())?;
    let end = semicolon(end);
    named_charref(&after[..end], out);
    Some(end)
}

fn html_entity_view(data: &[u8]) -> Result<Option<View>, &'static str> {
    substituted(data, "html-entity", |bytes, i| {
        entity_at(bytes, i).map(|size| {
            let text = std::str::from_utf8(&bytes[i..i + size]).expect("ASCII entity");
            (size, Zeroizing::new(html_unescape(text).into_bytes()))
        })
    })
}

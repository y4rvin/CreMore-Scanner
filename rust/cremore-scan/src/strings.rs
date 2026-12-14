//! 배포물 검사의 출력 가능한 문자열 구간과 바이너리 창 하나의 구간 묶음.
//!
//! `printable_runs`는 Python `cremore/engine/extraction/artifact_engine.py`의 `python_runs`와 같은 구간을 같은 순서로 낸다:
//! 탭과 32~126 바이트가 8개 이상 이어진 ASCII 구간 전부, 그다음 그런 바이트 뒤에 0이 오는 쌍이 8개 이상 이어진
//! UTF-16LE 구간 전부. 구간은 (시작, 끝, 걸음)이고 끝은 마지막 바이트 다음이다.
//! `window_segments`는 같은 모듈의 `python_window_segments`와 같은 구간 묶음(이어 붙인 글과 자리 표)을 낸다.
//! 입력은 기록하지 않는다.

use std::sync::OnceLock;

use aho_corasick::AhoCorasick;

const MIN: usize = 8;

fn printable(byte: u8) -> bool {
    byte == 9 || (32..=126).contains(&byte)
}

/// 출력 가능한 문자열 구간 (시작, 끝, 걸음): ASCII(걸음 1) 다음 UTF-16LE(걸음 2)
pub fn printable_runs(data: &[u8]) -> Vec<(usize, usize, u8)> {
    let mut found = Vec::new();
    // ASCII: 8자 이상 구간은 [i, i+8)의 마지막 바이트를 꼭 품는다 — 그 바이트가 출력 가능하지 않으면 8칸을 건너뛴다.
    // i 바로 앞 바이트는 늘 출력 가능하지 않다(처음, 건너뛴 바이트, 구간 끝 바이트)
    let mut index = 0;
    while index + MIN <= data.len() {
        let probe = index + MIN - 1;
        if !printable(data[probe]) {
            index = probe + 1;
            continue;
        }
        let mut start = probe;
        while start > index && printable(data[start - 1]) {
            start -= 1;
        }
        let mut end = probe + 1;
        while end < data.len() && printable(data[end]) {
            end += 1;
        }
        if end - start >= MIN {
            found.push((start, end, 1));
        }
        index = end + 1;
    }
    // UTF-16LE: 쌍은 (출력 가능, 0)이라 구간 시작 바로 뒤가 0이다 — index 뒤 첫 0 바이트 앞자리만 시작 후보다
    let mut index = 0;
    while index + 1 < data.len() {
        let Some(zero) = data[index + 1..].iter().position(|&byte| byte == 0) else {
            break;
        };
        let start = index + zero;
        let mut end = start;
        while end + 1 < data.len() && printable(data[end]) && data[end + 1] == 0 {
            end += 2;
        }
        if end - start >= 2 * MIN {
            found.push((start, end, 2));
        }
        // 이어진 쌍 안의 다음 자리들은 모두 쌍이 더 짧거나 0 바이트에서 시작한다
        index = if end > start { end } else { start + 1 };
    }
    found
}

/// 탐지 엔진에 넘길 구간 하나: 문자열을 줄바꿈으로 이은 글과, 문자열마다 (글 안 위치, 원래 오프셋, 걸음)
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Segment {
    pub text: Vec<u8>,
    pub texts: Vec<i64>,
    pub raws: Vec<i64>,
    pub steps: Vec<i8>,
}

/// 바이너리 창 하나: 출력 가능한 구간을 그 순서대로 `limit` 바이트 이하 구간으로 묶음(구간 경계는 문자열 사이).
/// `offset`은 창의 항목 안 시작 오프셋이다
pub fn window_segments(window: &[u8], offset: i64, limit: usize) -> Vec<Segment> {
    let mut out = Vec::new();
    let mut segment = Segment::default();
    let mut size = 0usize;
    for (start, end, step) in printable_runs(window) {
        let length = (end - start).div_ceil(step as usize);
        if size > 0 && size + length + 1 > limit {
            out.push(std::mem::take(&mut segment));
            size = 0;
        }
        if size > 0 {
            segment.text.push(b'\n');
        }
        segment.texts.push(size as i64);
        segment.raws.push(offset + start as i64);
        segment.steps.push(step as i8);
        segment
            .text
            .extend(window[start..end].iter().step_by(step as usize));
        size += length + 1;
    }
    if size > 0 {
        out.push(segment);
    }
    out
}

/// 창 안에 암호화 표시(OpenSSL `Salted__`, git-crypt 머리)가 보이는지
pub fn encrypted_marker(window: &[u8]) -> bool {
    static MARKERS: OnceLock<AhoCorasick> = OnceLock::new();
    MARKERS
        .get_or_init(|| {
            AhoCorasick::new([&b"Salted__"[..], &b"\x00GITCRYPT\x00"[..]]).expect("fixed markers")
        })
        .is_match(window)
}

//! 노출 탐지 검사 핵심.
//!
//! Python 탐지 엔진(`cremore/engine/detection/detection_engine.py`)이 확장 모듈 `cremore_scan`으로 부른다.
//! 맡는 것은 후보 찾기의 바이트 일과 결과의 값이다. 결과는 Python 구현과 같다.
//! - 키워드 거르기(`KeywordSet`): 소문자로 바꾼 보기에 등록 키워드 가운데 무엇이 들어 있는지
//! - 텍스트 디코더 보기(`decode::text_views`): base64·UTF-16·이스케이프·HTML 문자 참조
//! - 규칙 정규식(`rules::RuleScanner`): 주 표현식 일치, 필요·제외 표현식 판정, 후보 예산
//! - 결과의 값(`results`): 지문, 오탐 신호, 가린 힌트·증거 줄, AWS 키 조각의 경계와 쌍
//!
//! 이력 전체 검사가 받아 둔 git pack을 읽는 일(`git`: 검증·인덱스, 커밋 걷기, blob 읽기)도 같은 모듈에 있다.
//! Subversion 저장소 읽기(`svn`: svn 클라이언트 실행, XML 해석, 묶음 `cat`, 증분 경로)도 같다. 탐지는 하지 않는다 —
//! 읽은 내용은 Python 탐지 엔진이 검사한다.
//!
//! 입력·보기·일치 값은 기록하지 않는다.

use aho_corasick::AhoCorasick;

pub mod cloudtrail;
pub mod decode;
pub mod git;
mod html_entities;
pub mod results;
pub mod rules;
pub mod strings;
pub mod svn;
pub mod unpack;

#[cfg(feature = "python")]
mod python;

/// 이 크레이트의 판. Python 쪽이 불러온 모듈이 어느 판인지 확인할 때 쓴다
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// 키워드 묶음을 만들지 못함(키워드가 너무 많거나 길어 검색기의 한도를 넘음). 값은 담지 않는다
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeywordSetError;

impl std::fmt::Display for KeywordSetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KEYWORD_SET_BUILD_FAILED")
    }
}

impl std::error::Error for KeywordSetError {}

/// 등록 키워드 묶음. 입력 하나를 한 번 훑어 들어 있는 키워드를 모두 찾는다
pub struct KeywordSet {
    matcher: AhoCorasick,
    // 검색기 패턴 번호 → 처음 목록의 번호(빈 키워드는 검색기에 넣지 않아 번호가 어긋난다)
    ids: Vec<usize>,
    // 빈 키워드는 모든 입력에 들어 있다(`b"" in x`가 참)
    always: Vec<usize>,
    count: usize,
}

impl KeywordSet {
    /// 키워드 목록으로 묶음을 만든다. `present`가 돌려주는 번호는 이 목록의 순서다
    pub fn new<K: AsRef<[u8]>>(keywords: &[K]) -> Result<Self, KeywordSetError> {
        let (mut ids, mut always, mut patterns) = (Vec::new(), Vec::new(), Vec::new());
        for (index, keyword) in keywords.iter().enumerate() {
            let keyword = keyword.as_ref();
            if keyword.is_empty() {
                always.push(index);
            } else {
                ids.push(index);
                patterns.push(keyword);
            }
        }
        let matcher = AhoCorasick::new(&patterns).map_err(|_| KeywordSetError)?;
        Ok(Self {
            matcher,
            ids,
            always,
            count: keywords.len(),
        })
    }

    /// `haystack`에 들어 있는 키워드의 번호(오름차순, 중복 없음)
    pub fn present(&self, haystack: &[u8]) -> Vec<usize> {
        let mut seen = vec![false; self.count];
        for &index in &self.always {
            seen[index] = true;
        }
        let mut left = self.ids.len();
        // 겹치는 일치까지 모두 본다: 한 위치에서 시작하는 여러 키워드, 다른 키워드 안에 든 키워드
        for found in self.matcher.find_overlapping_iter(haystack) {
            let index = self.ids[found.pattern().as_usize()];
            if !seen[index] {
                seen[index] = true;
                left -= 1;
                if left == 0 {
                    break;
                }
            }
        }
        (0..self.count).filter(|&index| seen[index]).collect()
    }
}

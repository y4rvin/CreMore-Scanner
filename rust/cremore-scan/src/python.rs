//! Python 연결(확장 모듈 `cremore_scan`). wheel을 만들 때만 컴파일한다(`python` 기능).
//! 오류에는 고정 코드만 넣고 입력 값·위치는 넣지 않는다. 패닉도 고정 코드의 오류로 바꾼다.
//!
//! 보기 전체를 훑는 바이트 일을 하는 동안 Python 잠금을 푼다(`Python::detach`): 다른 스레드가 다른 객체를 동시에
//! 검사할 수 있다(결과의 값을 만드는 작은 함수는 예외 — 아래 그 함수들 앞 주석).
//! 잠금 밖에서는 Python 객체를 만지지 않는다 — 입력은 잠금을 쥔 채 Rust 소유 버퍼로 옮기고(놓을 때 지운다),
//! 결과의 Python 객체는 잠금을 다시 쥔 뒤 만든다.

use std::borrow::Cow;
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use pyo3::exceptions::{PyOSError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict};
use zeroize::Zeroizing;

use crate::decode::Buffer;
use crate::git::{GitError, Limits, Pack, Walk};
use crate::rules::{Budget, PatternSpec, RuleSpec};

/// 패닉을 고정 코드 오류로(메시지·위치를 Python으로 넘기지 않는다)
fn guarded<T>(work: impl FnOnce() -> PyResult<T>) -> PyResult<T> {
    catch_unwind(AssertUnwindSafe(work))
        .unwrap_or_else(|_| Err(PyRuntimeError::new_err("SCAN_INTERNAL_ERROR")))
}

/// 잠금 밖에서 쓸 입력 사본(Python 버퍼를 빌리지 않는다)
fn owned(data: &[u8]) -> Buffer {
    Buffer::new(data.to_vec())
}

fn not_native(_: crate::rules::NotNative) -> PyErr {
    PyValueError::new_err("RULE_NOT_NATIVE")
}

/// 키워드 묶음. `present(lowered)`는 들어 있는 키워드의 번호 목록(만들 때 준 순서)을 돌려준다
#[pyclass(frozen, name = "KeywordSet", module = "cremore_scan")]
struct PyKeywordSet(crate::KeywordSet);

#[pymethods]
impl PyKeywordSet {
    #[new]
    fn new(keywords: Vec<Vec<u8>>) -> PyResult<Self> {
        crate::KeywordSet::new(&keywords)
            .map(Self)
            .map_err(|error| PyValueError::new_err(error.to_string()))
    }

    fn present(&self, py: Python<'_>, haystack: Cow<'_, [u8]>) -> PyResult<Vec<usize>> {
        guarded(|| {
            let haystack = owned(&haystack);
            Ok(py.detach(|| self.0.present(&haystack)))
        })
    }
}

/// 텍스트 디코더 네 개의 보기 [(디코더, 바이트)]. Rust 쪽 사본은 Python bytes로 옮긴 뒤 지운다
#[pyfunction]
fn text_views<'py>(
    py: Python<'py>,
    data: Cow<'_, [u8]>,
) -> PyResult<Vec<(&'static str, Bound<'py, PyBytes>)>> {
    guarded(|| {
        let data = owned(&data);
        Ok(py
            .detach(|| crate::decode::text_views(&data))
            .map_err(PyValueError::new_err)?
            .into_iter()
            .map(|view| (view.decoder, PyBytes::new(py, &view.data)))
            .collect())
    })
}

/// Source-mapped, lazy decoder. The caller owns depth and aggregate output budgets.
#[pyclass(name = "TextViews", module = "cremore_scan")]
struct PyTextViews(crate::decode::TextViews);

type MappedView<'py> = (
    &'static str,
    Bound<'py, PyBytes>,
    Vec<crate::decode::MapRun>,
);

#[pymethods]
impl PyTextViews {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__<'py>(&mut self, py: Python<'py>) -> PyResult<Option<MappedView<'py>>> {
        guarded(|| {
            py.detach(|| self.0.next())
                .transpose()
                .map_err(PyValueError::new_err)
                .map(|value| value.map(|v| (v.decoder, PyBytes::new(py, &v.data), v.mapping)))
        })
    }
}

#[pyfunction]
fn mapped_text_views(data: Cow<'_, [u8]>) -> PyTextViews {
    PyTextViews(crate::decode::TextViews::new(owned(&data)))
}

type PatternArgs = (String, usize, HashMap<String, usize>);
type RuleArgs = (
    Vec<(String, usize, HashMap<String, usize>, usize)>,
    Vec<PatternArgs>,
    Vec<PatternArgs>,
    usize,
);

fn pattern((expr, groups, names): PatternArgs) -> PatternSpec {
    PatternSpec {
        expr,
        groups,
        names: names.into_iter().collect(),
    }
}

/// 표현식의 그룹 모양 (잡는 그룹 수, 이름→번호). Rust 문법으로 읽지 못하면 None
#[pyfunction]
fn pattern_shape(expr: &str) -> PyResult<Option<(usize, HashMap<String, usize>)>> {
    guarded(|| {
        Ok(crate::rules::shape(expr).map(|(groups, names)| (groups, names.into_iter().collect())))
    })
}

/// 엔진의 규칙 정규식. 규칙마다 ([(주 표현식, 그룹 수, 이름→번호, 이어 갈 그룹)], [필요], [제외], 창)을 받는다
#[pyclass(frozen, name = "RuleScanner", module = "cremore_scan")]
struct PyRuleScanner(crate::rules::RuleScanner);

#[pymethods]
impl PyRuleScanner {
    #[new]
    fn new(rules: Vec<RuleArgs>) -> PyResult<Self> {
        guarded(|| {
            let specs: Vec<RuleSpec> = rules
                .into_iter()
                .map(|(primary, required, negative, span)| RuleSpec {
                    primary: primary
                        .into_iter()
                        .map(|(expr, groups, names, resume)| {
                            (pattern((expr, groups, names)), resume)
                        })
                        .collect(),
                    required: required.into_iter().map(pattern).collect(),
                    negative: negative.into_iter().map(pattern).collect(),
                    span,
                })
                .collect();
            Ok(Self(crate::rules::RuleScanner::new(&specs)))
        })
    }

    /// 규칙이 기존 경로(RE2)로 도는 이유 코드, Rust로 돌면 None
    fn fallback(&self, index: usize) -> Option<&'static str> {
        self.0.fallback(index).map(|reason| reason.code())
    }

    /// 규칙들의 주 표현식 일치 ([[(주 표현식 번호, 그룹 위치)]], 남은 개수, 남은 바이트, 남은 자리표시 몫, 예산이 바닥났는지).
    /// 보기에 RE2와 Rust가 다르게 읽는 바이트가 있으면 None
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    fn matches(
        &self,
        py: Python<'_>,
        indexes: Vec<usize>,
        view: Cow<'_, [u8]>,
        count: i64,
        size: i64,
        max_match: i64,
        templates: i64,
    ) -> PyResult<Option<(Vec<Vec<(usize, Vec<i64>)>>, i64, i64, i64, bool)>> {
        guarded(|| {
            let view = owned(&view);
            let mut budget = Budget {
                count,
                size,
                max_match,
                templates,
            };
            let found = py.detach(|| {
                if !crate::rules::regex_input_supported(&view) {
                    return Ok(None);
                }
                self.0.matches(&indexes, &view, &mut budget).map(Some)
            });
            let Some(found) = found.map_err(not_native)? else {
                return Ok(None);
            };
            let rules = found
                .rules
                .into_iter()
                .map(|rows| {
                    rows.into_iter()
                        .map(|row| (row.primary, row.spans))
                        .collect()
                })
                .collect();
            Ok(Some((
                rules,
                budget.count,
                budget.size,
                budget.templates,
                found.exhausted,
            )))
        })
    }

    /// 후보를 받는지(제외·필요 표현식). Python이 판정해야 하면 None
    fn accept(
        &self,
        py: Python<'_>,
        index: usize,
        view: Cow<'_, [u8]>,
        secret: Cow<'_, [u8]>,
        start: usize,
        end: usize,
    ) -> PyResult<Option<bool>> {
        guarded(|| {
            // 필요 표현식이 보는 창만 옮긴다(후보마다 보기 전체를 베끼지 않는다)
            let (low, high) = self
                .0
                .window(index, view.len(), start, end)
                .map_err(not_native)?;
            let (window, secret) = (owned(&view[low..high]), owned(&secret));
            py.detach(|| {
                self.0.accept(
                    index,
                    &window,
                    &secret,
                    start - low,
                    end.saturating_sub(low),
                )
            })
            .map_err(not_native)
        })
    }
}

// 결과의 값을 만드는 함수는 후보 하나·보기 하나의 작은 일이라 Python 잠금을 쥔 채 돈다(잠금을 풀려면 입력을 베껴야 하고,
// 그 사본이 하는 일보다 크다). 입력 bytes는 베끼지 않고 빌린다.

type Span = (i64, i64);
/// (식별자, 지문, 오탐 신호, 힌트, 원본 표기 지문, AWS ID 구성요소 지문, AWS 비밀 구성요소 지문)
type ValuesRow = (
    String,
    String,
    &'static str,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// 결과 값을 만드는 설정(지문 키·오탐 정책). 키는 Rust 쪽 사본을 놓을 때 지운다
#[pyclass(frozen, name = "ResultMaker", module = "cremore_scan")]
struct PyResultMaker(crate::results::ResultMaker);

#[pymethods]
impl PyResultMaker {
    #[new]
    fn new(
        key: Option<Cow<'_, [u8]>>,
        entropy: f64,
        retain: bool,
        placeholders: Vec<String>,
        compensated_sum: bool,
    ) -> Self {
        let policy = crate::results::FpPolicy {
            entropy,
            retain,
            placeholders,
            compensated_sum,
        };
        Self(crate::results::ResultMaker::new(
            key.as_deref().unwrap_or_default(),
            policy,
        ))
    }

    /// 지문(64자 16진수)
    fn fingerprint(&self, material: Cow<'_, [u8]>) -> PyResult<String> {
        guarded(|| Ok(self.0.fingerprint(&material)))
    }

    /// 오탐 신호(없으면 "")
    fn signal(&self, value: &str) -> PyResult<&'static str> {
        guarded(|| Ok(self.0.policy.signal(value)))
    }

    /// 후보 하나의 결과 값. 신호가 붙었는데 정책이 남기지 않으면 None
    #[allow(clippy::too_many_arguments)]
    fn values(
        &self,
        secret: Cow<'_, [u8]>,
        identifier: Cow<'_, [u8]>,
        identifier_is_secret: bool,
        parts: Option<Vec<Vec<u8>>>,
        part_type: Option<Cow<'_, [u8]>>,
        raw: Option<Cow<'_, [u8]>>,
        pair: bool,
        fully_masked: bool,
    ) -> PyResult<Option<ValuesRow>> {
        guarded(|| {
            let parts: Option<Vec<Zeroizing<Vec<u8>>>> =
                parts.map(|parts| parts.into_iter().map(Zeroizing::new).collect());
            let candidate = crate::results::Candidate {
                secret: &secret,
                raw: raw.as_deref(),
                identifier: &identifier,
                identifier_is_secret,
                parts: parts
                    .as_ref()
                    .map(|parts| parts.iter().map(|part| part.as_slice()).collect()),
                part_type: part_type.as_deref(),
                pair,
                fully_masked,
            };
            Ok(self.0.values(&candidate).map(|v| {
                (
                    v.identifier,
                    v.fingerprint,
                    v.signal,
                    v.hint,
                    v.raw_fingerprint,
                    v.aws_id_fingerprint,
                    v.aws_secret_fingerprint,
                )
            }))
        })
    }
}

/// 가운데를 가린 힌트
#[pyfunction]
fn mask_hint(value: &str) -> PyResult<String> {
    guarded(|| Ok(crate::results::mask_hint(value)))
}

/// 구간을 점으로 바꾼 줄(UTF-8로 못 읽는 바이트는 대체 문자)
#[pyfunction]
fn redact_line(line: Cow<'_, [u8]>, spans: Vec<Span>) -> PyResult<String> {
    guarded(|| Ok(crate::results::redact_line(&line, &spans)))
}

/// AWS 키 조각 후보의 경계 검사. 구간에 음수가 있으면 None(Python이 판정)
#[pyfunction]
fn aws_shape_ok(
    view: Cow<'_, [u8]>,
    spans: Vec<Span>,
    pair: bool,
    secret: Cow<'_, [u8]>,
) -> PyResult<Option<bool>> {
    guarded(|| Ok(crate::results::aws_shape_ok(&view, &spans, pair, &secret)))
}

/// AWS 쌍 후보 [(ID 구간, 비밀 구간)] 가운데 서로 하나씩만 묶인 것
#[pyfunction]
fn unique_pairs(pairs: Vec<(Span, Span)>) -> PyResult<Vec<bool>> {
    guarded(|| Ok(crate::results::unique_pairs(&pairs)))
}

/// 후보 위치마다 [(위치, 줄 번호, 증거 줄, 민감 문자열 검사가 더 필요한지)]
#[pyfunction]
fn redacted_lines(
    view: Cow<'_, [u8]>,
    spans: Vec<Span>,
    whole: Vec<Span>,
    max_context: i64,
    complete: bool,
) -> PyResult<Vec<(i64, i64, String, bool)>> {
    guarded(|| {
        Ok(
            crate::results::redacted_lines(&view, &spans, &whole, max_context, complete)
                .into_iter()
                .map(|row| (row.start, row.line_no, row.text, row.needs_check))
                .collect(),
        )
    })
}

/// 이 모듈의 판
#[pyfunction]
fn engine_version() -> &'static str {
    crate::ENGINE_VERSION
}

// 받아 둔 git pack 읽기. 파일 일(검증·인덱스, 걷기, blob 풀기)은 Python 잠금을 풀고 돈다. 잠금 밖에서는 Rust 값만 만진다

/// 디스크 오류는 `OSError`, pack 탓은 `ValueError`(고정 코드)
fn git_error(error: GitError) -> PyErr {
    match error {
        GitError::Io => PyOSError::new_err(error.code()),
        GitError::Invalid | GitError::Limit => PyValueError::new_err(error.code()),
    }
}

fn object_id(hex: &str) -> PyResult<gix_hash::ObjectId> {
    gix_hash::ObjectId::from_hex(hex.as_bytes()).map_err(|_| git_error(GitError::Invalid))
}

/// pack 파일을 검증하고 인덱스를 `index`에 쓴다. 객체 수
#[pyfunction]
fn git_index_pack(py: Python<'_>, pack: PathBuf, index: PathBuf) -> PyResult<u32> {
    guarded(|| {
        py.detach(|| crate::git::index_pack(&pack, &index, &Limits::default()))
            .map_err(git_error)
    })
}

/// 인덱스와 함께 연 pack. `walk(heads, first_is_default)`는 (커밋, 경로, blob, 크기 또는 None, 모드) 줄의 반복자(`head`는
/// 마지막 줄이 나온 head의 번호), `read_blob(blob, max_bytes)`는 blob 바이트(pack에 없거나 크기가 넘으면 None),
/// `blob_at(commit, path)`는 그 커밋 트리의 경로 객체 ID
#[pyclass(frozen, name = "GitPack", module = "cremore_scan")]
struct PyGitPack(Arc<Pack>);

#[pymethods]
impl PyGitPack {
    #[new]
    fn new(py: Python<'_>, pack: PathBuf, index: PathBuf) -> PyResult<Self> {
        guarded(|| {
            py.detach(|| Pack::open(&pack, &index, Limits::default()))
                .map(|pack| Self(Arc::new(pack)))
                .map_err(git_error)
        })
    }

    fn walk(&self, heads: Vec<String>, first_is_default: bool) -> PyResult<PyGitWalk> {
        guarded(|| {
            let heads = heads
                .iter()
                .map(|head| object_id(head))
                .collect::<PyResult<Vec<_>>>()?;
            Ok(PyGitWalk(Mutex::new(Walk::new(
                self.0.clone(),
                heads,
                first_is_default,
            ))))
        })
    }

    fn read_blob<'py>(
        &self,
        py: Python<'py>,
        blob: &str,
        max_bytes: u64,
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        guarded(|| {
            let id = object_id(blob)?;
            // 놓을 때 지우는 Rust 쪽 사본은 Python bytes로 옮긴 뒤 버린다
            let data = py
                .detach(|| self.0.read_blob(&id, max_bytes))
                .map_err(git_error)?;
            Ok(data.map(|data| PyBytes::new(py, &data)))
        })
    }

    /// 커밋 `commit`의 트리에서 경로 `path`의 객체 ID(16진). 없거나 폴더면 None
    fn blob_at(&self, py: Python<'_>, commit: &str, path: &str) -> PyResult<Option<String>> {
        guarded(|| {
            let id = object_id(commit)?;
            let found = py
                .detach(|| self.0.entry_at(&id, path.as_bytes()))
                .map_err(git_error)?;
            Ok(found.map(|found| found.to_string()))
        })
    }
}

type GitRow = (String, String, String, Option<u64>, u32);

/// `GitPack.walk`의 반복자. 경로는 UTF-8로 못 읽는 바이트를 대체 문자로 바꾼다
#[pyclass(frozen, name = "GitWalk", module = "cremore_scan")]
struct PyGitWalk(Mutex<Walk>);

#[pymethods]
impl PyGitWalk {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    /// 마지막으로 낸 줄이 나온 head의 `walk(heads, …)` 안 번호
    #[getter]
    fn head(&self) -> PyResult<usize> {
        self.0
            .lock()
            .map(|walk| walk.head())
            .map_err(|_| PyRuntimeError::new_err("SCAN_INTERNAL_ERROR"))
    }

    fn __next__(&self, py: Python<'_>) -> PyResult<Option<GitRow>> {
        guarded(|| {
            // 앞 호출이 패닉으로 끝나 잠금이 망가졌으면 고정 코드 오류
            let row = py.detach(|| self.0.lock().ok().map(|mut walk| walk.next()));
            match row.ok_or_else(|| PyRuntimeError::new_err("SCAN_INTERNAL_ERROR"))? {
                None => Ok(None),
                Some(Err(error)) => Err(git_error(error)),
                Some(Ok(row)) => Ok(Some((
                    row.commit.to_string(),
                    String::from_utf8_lossy(&row.path).into_owned(),
                    row.blob.to_string(),
                    row.size,
                    row.mode,
                ))),
            }
        })
    }
}

// Subversion 저장소 읽기. svn 프로세스 일(띄우기·기다리기·XML 읽기·묶음 받기)은 Python 잠금을 풀고 돈다.
// 잠금 밖에서는 Rust 값만 만진다

/// 연결·인증·TLS·시간은 `OSError`, 모양·한도는 `ValueError`(고정 코드)
fn svn_error(error: crate::svn::SvnError) -> PyErr {
    if error.is_connection() {
        PyOSError::new_err(error.code())
    } else {
        PyValueError::new_err(error.code())
    }
}

fn svn_config(config: &Bound<'_, PyDict>) -> PyResult<crate::svn::Config> {
    let invalid = |_| svn_error(crate::svn::SvnError::ConfigInvalid);
    let item = |key: &str| -> PyResult<Option<Bound<'_, PyAny>>> {
        Ok(config.get_item(key)?.filter(|value| !value.is_none()))
    };
    Ok(crate::svn::Config {
        proxy: item("proxy")?
            .map(|value| value.extract::<(String, u16)>().map_err(invalid))
            .transpose()?,
        proxy_exceptions: item("proxy_exceptions")?
            .map(|value| value.extract::<Vec<String>>().map_err(invalid))
            .transpose()?
            .unwrap_or_default(),
        ca_pems: item("ca_pems")?
            .map(|value| value.extract::<Vec<String>>().map_err(invalid))
            .transpose()?
            .unwrap_or_default(),
        ssl_cert_file: item("ssl_cert_file")?
            .map(|value| value.extract::<PathBuf>().map_err(invalid))
            .transpose()?,
        proxy_auth: item("proxy_auth")?
            .map(|value| {
                let (user, password) = value.extract::<(String, Vec<u8>)>().map_err(invalid)?;
                Ok::<_, PyErr>((user, secret(password)))
            })
            .transpose()?,
        client_cert: item("client_cert")?
            .map(|value| {
                let (cert, password) = value.extract::<(Vec<u8>, Vec<u8>)>().map_err(invalid)?;
                Ok::<_, PyErr>((secret(cert), secret(password)))
            })
            .transpose()?,
        ssh: item("ssh")?
            .map(|value| {
                let ssh = value
                    .cast::<PyDict>()
                    .map_err(|_| svn_error(crate::svn::SvnError::ConfigInvalid))?;
                let field = |key: &str| {
                    ssh.get_item(key)
                        .ok()
                        .flatten()
                        .ok_or_else(|| svn_error(crate::svn::SvnError::ConfigInvalid))
                };
                // 키 로그인은 key, 암호 로그인은 password·askpass(둘 다 오면 Rust가 거절한다)
                let bytes = |key: &str| {
                    ssh.get_item(key)
                        .ok()
                        .flatten()
                        .map(|value| value.extract::<Vec<u8>>().map_err(invalid))
                        .transpose()
                };
                Ok::<_, PyErr>(crate::svn::Ssh {
                    program: field("program")?.extract().map_err(invalid)?,
                    user: field("user")?.extract().map_err(invalid)?,
                    key: secret(bytes("key")?.unwrap_or_default()),
                    password: bytes("password")?.map(secret),
                    askpass: ssh
                        .get_item("askpass")
                        .ok()
                        .flatten()
                        .map(|value| value.extract::<PathBuf>().map_err(invalid))
                        .transpose()?,
                    host_keys: field("host_keys")?.extract().map_err(invalid)?,
                    account_library: ssh
                        .get_item("account_library")
                        .ok()
                        .flatten()
                        .map(|value| value.extract::<PathBuf>().map_err(invalid))
                        .transpose()?,
                })
            })
            .transpose()?,
        kerberos: item("kerberos")?
            .map(|value| {
                let kerberos = value
                    .cast::<PyDict>()
                    .map_err(|_| svn_error(crate::svn::SvnError::ConfigInvalid))?;
                let field = |key: &str| {
                    kerberos
                        .get_item(key)
                        .ok()
                        .flatten()
                        .ok_or_else(|| svn_error(crate::svn::SvnError::ConfigInvalid))
                };
                Ok::<_, PyErr>(crate::svn::Kerberos {
                    kinit: field("kinit")?.extract().map_err(invalid)?,
                    keytab: secret(field("keytab")?.extract().map_err(invalid)?),
                    principal: field("principal")?.extract().map_err(invalid)?,
                    krb5_conf: field("krb5_conf")?.extract().map_err(invalid)?,
                })
            })
            .transpose()?,
    })
}

fn secret(bytes: Vec<u8>) -> crate::svn::Secret {
    crate::svn::Secret(Zeroizing::new(bytes))
}

/// svn+ssh 서버의 호스트 키 `<종류> <base64>` 줄들(ssh-keyscan, 로그인하지 않는다 — 포트는 주소의 것, 없으면 22). 실패는 고정 코드
#[pyfunction]
#[pyo3(signature = (program, host, seconds, port = 22))]
fn svn_host_keys(
    py: Python<'_>,
    program: PathBuf,
    host: &str,
    seconds: u64,
    port: u16,
) -> PyResult<Vec<String>> {
    guarded(|| {
        py.detach(|| crate::svn::host_keys(&program, host, port, seconds))
            .map_err(svn_error)
    })
}

fn svn_limits(limits: &HashMap<String, u64>) -> crate::svn::Limits {
    let base = crate::svn::Limits::default();
    let pick = |key: &str, default: u64| limits.get(key).copied().unwrap_or(default);
    crate::svn::Limits {
        batch_files: pick("batch_files", base.batch_files as u64) as usize,
        batch_bytes: pick("batch_bytes", base.batch_bytes),
        parallel: pick("parallel", base.parallel as u64) as usize,
        call_seconds: pick("call_seconds", base.call_seconds),
        list_seconds: pick("list_seconds", base.list_seconds),
        spool_entries: pick("spool_entries", base.spool_entries).min(10_000_000),
        spool_xml_bytes: pick("spool_xml_bytes", base.spool_xml_bytes).min(2 << 30),
        files_per_second: pick("files_per_second", base.files_per_second),
        ..base
    }
}

type SvnInfoRow = (String, String, String, u64, u64, String);
type SvnChanges = (
    String,
    Option<Vec<String>>,
    bool,
    bool,
    Option<&'static str>,
);
/// (경로, 종류, 동작, 내용 바뀜, 복사 원본, 원본 판)
type SvnLogPathRow = (String, String, String, bool, String, u64);
/// (판, 작성자, 날짜, 바뀐 경로)
type SvnLogRow = (u64, String, String, Vec<SvnLogPathRow>);
/// (종류, 크기) — 대상이 없으면 None
type SvnAtRow = Option<(String, Option<u64>)>;

/// 연결 하나의 svn 세션(읽기 전용 계정, 설정 폴더). `close()`가 설정 폴더를 지운다(묶음 읽기가 남아 있으면 그것이 끝난 뒤)
#[pyclass(frozen, name = "SvnSession", module = "cremore_scan")]
struct PySvnSession(Mutex<Option<Arc<crate::svn::Session>>>);

impl PySvnSession {
    fn session(&self) -> PyResult<Arc<crate::svn::Session>> {
        self.0
            .lock()
            .ok()
            .and_then(|session| session.clone())
            .ok_or_else(|| svn_error(crate::svn::SvnError::Failed))
    }
}

#[pymethods]
impl PySvnSession {
    #[new]
    fn new(
        program: PathBuf,
        url: &str,
        username: &str,
        password: Vec<u8>,
        config: &Bound<'_, PyDict>,
        limits: HashMap<String, u64>,
    ) -> PyResult<Self> {
        guarded(|| {
            let config = svn_config(config)?;
            crate::svn::Session::open(
                program,
                url,
                username,
                password,
                &config,
                svn_limits(&limits),
            )
            .map(|session| Self(Mutex::new(Some(Arc::new(session)))))
            .map_err(svn_error)
        })
    }

    /// (주소, 저장소 루트, uuid, 머리 판, 마지막 변경 판, 날짜) — 주소는 디코드한 꼴
    fn info(&self, py: Python<'_>, url: &str) -> PyResult<SvnInfoRow> {
        guarded(|| {
            let session = self.session()?;
            let info = py.detach(|| session.info(url)).map_err(svn_error)?;
            Ok((
                info.url,
                info.root,
                info.uuid,
                info.head,
                info.last_changed_rev,
                info.date,
            ))
        })
    }

    fn list(
        &self,
        py: Python<'_>,
        paths: Vec<String>,
        peg: u64,
        recursive: bool,
    ) -> PyResult<PySvnListing> {
        guarded(|| {
            let session = self.session()?;
            let listing = py
                .detach(|| session.list(&paths, peg, recursive))
                .map_err(svn_error)?;
            Ok(PySvnListing {
                complete: listing.complete,
                missing: listing.missing,
                rows: Mutex::new(listing.entries.into()),
            })
        })
    }

    /// 판 `peg`의 `svn:externals` 정의 [(정의가 걸린 디렉터리, 정의 글)]
    fn externals(&self, py: Python<'_>, peg: u64) -> PyResult<Vec<(String, String)>> {
        guarded(|| {
            let session = self.session()?;
            py.detach(|| session.externals(peg)).map_err(svn_error)
        })
    }

    /// 디렉터리 바로 아래 디렉터리의 저장소 안 경로(`max`개까지) → (경로들, 더 있는지)
    fn folders(
        &self,
        py: Python<'_>,
        path: &str,
        peg: u64,
        max: usize,
    ) -> PyResult<(Vec<String>, bool)> {
        guarded(|| {
            let session = self.session()?;
            py.detach(|| session.folders(path, peg, max))
                .map_err(svn_error)
        })
    }

    /// 경로들 아래 파일 전부를 판 `peg`에서 흘려 나열해 경로 순서로 읽는 임시 파일(메모리는 파일 수와 무관)
    fn spool(&self, py: Python<'_>, paths: Vec<String>, peg: u64) -> PyResult<PySvnSpool> {
        guarded(|| {
            let session = self.session()?;
            let spool = py
                .detach(|| session.spool(&paths, peg))
                .map_err(svn_error)?;
            Ok(PySvnSpool {
                complete: spool.complete,
                missing: spool.missing.clone(),
                files: spool.files,
                paths: spool.path_set(),
                spool: Mutex::new(Some(spool)),
            })
        })
    }

    /// 대상마다 자기 판의 깊이 empty 나열 [(경로, 판)] → 대상 차례로 (종류, 크기) 또는 None
    fn list_at(&self, py: Python<'_>, items: Vec<(String, u64)>) -> PyResult<Vec<SvnAtRow>> {
        guarded(|| {
            let session = self.session()?;
            let rows = py.detach(|| session.list_at(&items)).map_err(svn_error)?;
            Ok(rows
                .into_iter()
                .map(|row| row.map(|entry| (entry.kind, entry.size)))
                .collect())
        })
    }

    /// 판 `start`부터 `end`까지의 로그(`limit`개까지) [(판, 작성자, 날짜, [(경로, 종류, 동작, 내용 바뀜, 복사 원본, 원본 판)])]
    fn log(&self, py: Python<'_>, start: u64, end: u64, limit: usize) -> PyResult<Vec<SvnLogRow>> {
        guarded(|| {
            let session = self.session()?;
            let entries = py
                .detach(|| session.log(start, end, limit))
                .map_err(svn_error)?;
            Ok(entries
                .into_iter()
                .map(|entry| {
                    let paths = entry
                        .paths
                        .into_iter()
                        .map(|path| {
                            (
                                path.path,
                                path.kind,
                                path.action,
                                path.text_mods,
                                path.copyfrom_path,
                                path.copyfrom_rev,
                            )
                        })
                        .collect();
                    (entry.revision, entry.author, entry.date, paths)
                })
                .collect())
        })
    }

    /// (새 커서, 바뀐 경로 또는 None, 지움, 다시 쓰임, 이유)
    fn changes(
        &self,
        py: Python<'_>,
        cursor: &str,
        include: Vec<String>,
        exclude: Vec<String>,
        max_paths: usize,
    ) -> PyResult<SvnChanges> {
        guarded(|| {
            let session = self.session()?;
            let answer = py
                .detach(|| session.changes(cursor, include, exclude, max_paths))
                .map_err(svn_error)?;
            Ok((
                answer.head,
                answer.paths,
                answer.removals,
                answer.rewritten,
                answer.reason,
            ))
        })
    }

    /// 묶음 읽기 [(경로, 판, 크기)] → (경로, 판, 내용 또는 None, 코드 또는 None) 줄의 반복자
    fn read(
        &self,
        files: Vec<(String, u64, u64)>,
        max_bytes: u64,
        skip_suffixes: Vec<String>,
    ) -> PyResult<PySvnRead> {
        guarded(|| {
            let session = self.session()?;
            let rows = session
                .read(&files, max_bytes, &skip_suffixes)
                .map_err(svn_error)?;
            Ok(PySvnRead(Mutex::new(rows)))
        })
    }

    /// 지금까지 띄운 svn 수
    #[getter]
    fn processes(&self) -> PyResult<u64> {
        guarded(|| {
            Ok(self
                .session()
                .map(|session| session.processes())
                .unwrap_or(0))
        })
    }

    fn close(&self) -> PyResult<()> {
        guarded(|| {
            if let Ok(mut session) = self.0.lock() {
                session.take();
            }
            Ok(())
        })
    }
}

type SvnEntryRow = (String, String, Option<u64>, u64, String, String);

/// `SvnSession.list`의 결과. 반복자 줄 (경로, 종류, 크기, 마지막 변경 판, 작성자, 날짜)
#[pyclass(frozen, name = "SvnListing", module = "cremore_scan")]
struct PySvnListing {
    /// 상한 안에서 끝까지 나열했는지
    #[pyo3(get)]
    complete: bool,
    /// "없는 대상" 경고가 난 대상
    #[pyo3(get)]
    missing: Vec<String>,
    rows: Mutex<std::collections::VecDeque<crate::svn::Entry>>,
}

#[pymethods]
impl PySvnListing {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__(&self) -> PyResult<Option<SvnEntryRow>> {
        guarded(|| {
            let mut rows = self
                .rows
                .lock()
                .map_err(|_| PyRuntimeError::new_err("SCAN_INTERNAL_ERROR"))?;
            Ok(rows.pop_front().map(|entry| {
                (
                    entry.path,
                    entry.kind,
                    entry.size,
                    entry.last_changed_rev,
                    entry.author,
                    entry.date,
                )
            }))
        })
    }
}

/// `SvnSession.spool`의 결과. `take(n)`이 다음 파일 n개 [(경로, 크기)]를 경로 순서로 준다(잠금을 풀고 읽는다)
#[pyclass(frozen, name = "SvnSpool", module = "cremore_scan")]
struct PySvnSpool {
    /// 끝까지 나열했는지
    #[pyo3(get)]
    complete: bool,
    /// "없는 대상" 경고가 난 대상
    #[pyo3(get)]
    missing: Vec<String>,
    /// 나열한 파일 수
    #[pyo3(get)]
    files: u64,
    paths: Arc<crate::svn::PathSet>,
    spool: Mutex<Option<crate::svn::Spool>>,
}

#[pymethods]
impl PySvnSpool {
    fn take(&self, py: Python<'_>, limit: usize) -> PyResult<Vec<(String, u64)>> {
        guarded(|| {
            py.detach(|| {
                let mut spool = self
                    .spool
                    .lock()
                    .map_err(|_| crate::svn::SvnError::Failed)?;
                match spool.as_mut() {
                    Some(spool) => spool.take(limit),
                    None => Ok(Vec::new()),
                }
            })
            .map_err(svn_error)
        })
    }

    /// 나열한 파일 경로의 지문 집합(`in`으로 견준다)
    fn paths(&self) -> PySvnPathSet {
        PySvnPathSet(self.paths.clone())
    }

    /// 임시 파일을 지운다(다 읽지 않았어도)
    fn close(&self) -> PyResult<()> {
        guarded(|| {
            if let Ok(mut spool) = self.spool.lock() {
                spool.take();
            }
            Ok(())
        })
    }
}

/// 나열한 파일 경로의 지문 집합. `path in paths`
#[pyclass(frozen, name = "SvnPathSet", module = "cremore_scan")]
struct PySvnPathSet(Arc<crate::svn::PathSet>);

#[pymethods]
impl PySvnPathSet {
    fn __contains__(&self, path: &str) -> bool {
        self.0.contains(path)
    }

    fn __len__(&self) -> usize {
        self.0.len()
    }
}

type SvnReadRow<'py> = (
    String,
    u64,
    Option<Bound<'py, PyBytes>>,
    Option<&'static str>,
);

/// `SvnSession.read`의 반복자. `__next__`는 잠금을 풀고 다음 묶음을 기다린다. 내용의 Rust 쪽 사본은 Python bytes로
/// 옮긴 뒤 지운다
#[pyclass(frozen, name = "SvnRead", module = "cremore_scan")]
struct PySvnRead(Mutex<crate::svn::ReadRows>);

#[pymethods]
impl PySvnRead {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__<'py>(&self, py: Python<'py>) -> PyResult<Option<SvnReadRow<'py>>> {
        guarded(|| {
            let row = py.detach(|| self.0.lock().ok().map(|mut rows| rows.next()));
            match row.ok_or_else(|| PyRuntimeError::new_err("SCAN_INTERNAL_ERROR"))? {
                None => Ok(None),
                Some(Err(error)) => Err(svn_error(error)),
                Some(Ok(row)) => Ok(Some((
                    row.path,
                    row.peg,
                    row.data.as_ref().map(|data| PyBytes::new(py, data)),
                    row.code,
                ))),
            }
        })
    }
}

/// Python 작업자는 AWS 파일 읽기와 승인 확인, 네이티브 모듈은 크기 제한과 메타데이터 추출을 맡는다.
#[pyfunction]
fn cloudtrail_records(py: Python<'_>, input: Vec<u8>, gzipped: bool) -> PyResult<String> {
    let bytes = Zeroizing::new(input);
    guarded(|| {
        py.detach(|| crate::cloudtrail::records(&bytes, gzipped))
            .map_err(PyValueError::new_err)
    })
}

/// 배포물 검사의 출력 가능한 문자열 구간 [(시작, 끝, 걸음)] — Python `artifact_engine.runs`와 같다
#[pyfunction]
fn printable_runs(py: Python<'_>, data: Cow<'_, [u8]>) -> PyResult<Vec<(usize, usize, u8)>> {
    guarded(|| {
        let data = owned(&data);
        Ok(py.detach(|| crate::strings::printable_runs(&data)))
    })
}

type SegmentRow<'py> = (
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
    Bound<'py, PyBytes>,
);

/// 배포물 바이너리 창 하나 — (암호화 표시가 보이는지, [(글, 글 위치 i64들, 원래 오프셋 i64들, 걸음 i8들)]),
/// 수 표는 이 기계 바이트 순서의 묶음 바이트(Python `array("q"/"b").frombytes`). Python
/// `artifact_engine.python_window_segments`와 같다
#[pyfunction]
fn window_segments<'py>(
    py: Python<'py>,
    window: Cow<'_, [u8]>,
    offset: i64,
    limit: usize,
) -> PyResult<(bool, Vec<SegmentRow<'py>>)> {
    guarded(|| {
        let data = owned(&window);
        let (marked, segments) = py.detach(|| {
            (
                crate::strings::encrypted_marker(&data),
                crate::strings::window_segments(&data, offset, limit),
            )
        });
        let packed = |values: &[i64]| {
            values
                .iter()
                .flat_map(|value| value.to_ne_bytes())
                .collect::<Vec<u8>>()
        };
        let rows = segments
            .iter()
            .map(|segment| {
                let steps: Vec<u8> = segment.steps.iter().map(|&step| step as u8).collect();
                (
                    PyBytes::new(py, &segment.text),
                    PyBytes::new(py, &packed(&segment.texts)),
                    PyBytes::new(py, &packed(&segment.raws)),
                    PyBytes::new(py, &steps),
                )
            })
            .collect();
        Ok((marked, rows))
    })
}

/// LZ4 블록 하나를 정확히 `size` 바이트로 푼다(Unity 번들의 칸). 풀지 못하면 ValueError("ARTIFACT_UNPACK_FAILED")
#[pyfunction]
fn lz4_block<'py>(
    py: Python<'py>,
    data: Cow<'_, [u8]>,
    size: usize,
) -> PyResult<Bound<'py, PyBytes>> {
    guarded(|| {
        let data = owned(&data);
        let out = Zeroizing::new(
            py.detach(|| crate::unpack::lz4_block(&data, size))
                .map_err(PyValueError::new_err)?,
        );
        Ok(PyBytes::new(py, &out))
    })
}

/// 압축된 쪽을 Python 함수 `read(n) -> bytes`로 읽는 읽개(풀기는 Python 잠금을 풀고, 읽을 때만 다시 쥔다)
struct CallbackReader(Py<PyAny>);

impl std::io::Read for CallbackReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        Python::attach(|py| {
            let data = self
                .0
                .call1(py, (buffer.len(),))
                .map_err(|_| std::io::Error::other("read"))?;
            let data: Cow<'_, [u8]> = data
                .bind(py)
                .extract()
                .map_err(|_| std::io::Error::other("read"))?;
            let count = data.len().min(buffer.len());
            buffer[..count].copy_from_slice(&data[..count]);
            Ok(count)
        })
    }
}

/// 흘려 푸는 LZ4 프레임·zstd 읽개. `Unpacker(kind, read)`의 kind는 "lz4" 또는 "zstd", `read(n)`은 펼친 바이트(빈 값이면 끝).
/// 풀지 못하면 ValueError("ARTIFACT_UNPACK_FAILED")
#[pyclass(frozen, name = "Unpacker", module = "cremore_scan")]
struct PyUnpacker(Mutex<crate::unpack::Unpacker>);

#[pymethods]
impl PyUnpacker {
    #[new]
    fn new(py: Python<'_>, kind: &str, read: Py<PyAny>) -> PyResult<Self> {
        guarded(|| {
            let source: crate::unpack::Source = Box::new(CallbackReader(read));
            py.detach(|| crate::unpack::Unpacker::new(kind, source))
                .map(|unpacker| Self(Mutex::new(unpacker)))
                .map_err(PyValueError::new_err)
        })
    }

    fn read<'py>(&self, py: Python<'py>, size: usize) -> PyResult<Bound<'py, PyBytes>> {
        guarded(|| {
            let mut buffer = Zeroizing::new(vec![0u8; size.min(16 << 20)]);
            let count = py
                .detach(|| {
                    self.0
                        .lock()
                        .map_err(|_| crate::unpack::FAILED)
                        .and_then(|mut unpacker| unpacker.read(&mut buffer))
                })
                .map_err(PyValueError::new_err)?;
            Ok(PyBytes::new(py, &buffer[..count]))
        })
    }
}

#[pymodule]
fn cremore_scan(module: &Bound<'_, PyModule>) -> PyResult<()> {
    // 기본 패닉 처리기는 메시지(위치·길이가 들어갈 수 있다)를 stderr에 쓴다. 쓰지 않게 바꾼다.
    // 한계: 처리기는 프로세스 전역이라, 같은 프로세스에 다른 Rust 확장이 있으면 그 패닉 메시지도 쓰지 않는다
    std::panic::set_hook(Box::new(|_| {}));
    module.add_class::<PyKeywordSet>()?;
    module.add_class::<PyRuleScanner>()?;
    module.add_class::<PyResultMaker>()?;
    module.add_class::<PyGitPack>()?;
    module.add_class::<PyGitWalk>()?;
    module.add_class::<PySvnSession>()?;
    module.add_class::<PySvnListing>()?;
    module.add_class::<PySvnRead>()?;
    module.add_class::<PySvnSpool>()?;
    module.add_class::<PySvnPathSet>()?;
    module.add_function(wrap_pyfunction!(cloudtrail_records, module)?)?;
    module.add_function(wrap_pyfunction!(svn_host_keys, module)?)?;
    module.add_function(wrap_pyfunction!(git_index_pack, module)?)?;
    module.add_function(wrap_pyfunction!(text_views, module)?)?;
    module.add_function(wrap_pyfunction!(mapped_text_views, module)?)?;
    module.add_function(wrap_pyfunction!(pattern_shape, module)?)?;
    module.add_function(wrap_pyfunction!(mask_hint, module)?)?;
    module.add_function(wrap_pyfunction!(redact_line, module)?)?;
    module.add_function(wrap_pyfunction!(aws_shape_ok, module)?)?;
    module.add_function(wrap_pyfunction!(unique_pairs, module)?)?;
    module.add_function(wrap_pyfunction!(redacted_lines, module)?)?;
    module.add_function(wrap_pyfunction!(engine_version, module)?)?;
    module.add_function(wrap_pyfunction!(printable_runs, module)?)?;
    module.add_function(wrap_pyfunction!(window_segments, module)?)?;
    module.add_function(wrap_pyfunction!(lz4_block, module)?)?;
    module.add_class::<PyUnpacker>()?;
    Ok(())
}

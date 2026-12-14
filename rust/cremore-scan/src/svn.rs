//! Subversion 저장소 읽기. svn 클라이언트(별도 실행 파일, 고치지 않고 이미지에 담는다)를 셸 없이 인자 배열로 띄운다.
//!
//! - `info`·`list`·`log`는 `--xml` 출력을 흘려 읽는다(quick-xml: DTD·외부 개체를 펼치지 않는다. `<!DOCTYPE`·처리 명령·
//!   정의하지 않은 개체는 모양 틀림)
//! - 파일 내용은 묶음 `cat --ignore-keywords`로 받아 나열의 크기대로 자른다. 어긋나면 파일 하나씩 다시 받는다
//! - 증분은 `log -v -q`의 바뀐 경로(디렉터리 복사는 나열로 펼친다)
//! - 이력 검사는 판마다의 로그(`log` — 작성자·날짜·복사 원본)와 대상마다 자기 판의 나열(`list_at`)
//!
//! 암호는 stdin 한 줄로만 넘긴다(인자·환경 변수에 넣지 않는다). 설정 폴더는 실행마다 새로 만들고(0700, 저장소 인증 캐시 끔)
//! 세션을 놓을 때 지운다. 환경 변수는 비우고 다시 넣는다(프록시는 환경 변수가 아니라 설정 폴더의 `servers`로 넘긴다).
//! 오류는 고정 코드(`SvnError`)뿐이다. stderr에서는 `E170001` 꼴 코드만 뽑고 문구·경로는 기록하지 않는다.
//!
//! 이 모듈은 svn 실행 파일만 띄운다. HTTP·TLS를 직접 열지 않는다(https는 svn 안의 serf가 회사 CA로 검증한다).

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::ops::Range;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use zeroize::Zeroizing;

/// 파일 줄 코드: 크기가 상한을 넘어 받지 않음
pub const FILE_TOO_LARGE: &str = "SVN_FILE_TOO_LARGE";
/// 파일 줄 코드: 이름(확장자)이 미디어라 받지 않음
pub const FILE_SKIPPED_NAME: &str = "SVN_FILE_SKIPPED_NAME";
/// 파일 줄 코드: 받지 못함(권한·없어짐·크기 어긋남)
pub const FILE_UNREADABLE: &str = "SVN_FILE_UNREADABLE";
/// 증분 이유: 커서의 저장소 UUID와 다름(저장소를 바꿈)
pub const REASON_REPLACED: &str = "SVN_REPOSITORY_REPLACED";
/// 증분 이유: 저장소 머리가 커서보다 뒤(저장소를 되돌림)
pub const REASON_BEHIND: &str = "SVN_HEAD_BEHIND_CURSOR";
/// 증분 이유: 로그 항목·바뀐 경로가 상한을 넘음
pub const REASON_LOG_LIMIT: &str = "SVN_LOG_LIMIT";
/// 증분 이유: 디렉터리를 지우거나 바꿈(전체 나열이 노출을 거둔다)
pub const REASON_DIRECTORY_REMOVED: &str = "SVN_DIRECTORY_REMOVED";
/// 증분 이유: 로그가 경로 종류를 알려 주지 않음(아주 옛 서버)
pub const REASON_KIND_UNKNOWN: &str = "SVN_CHANGE_KIND_UNKNOWN";

/// 고정 오류 코드
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SvnError {
    /// 로그인 실패(사용자 이름·암호)
    AuthFailed,
    /// 이 계정으로 그 경로를 읽을 수 없음
    AccessDenied,
    /// 서버 인증서를 믿을 수 없음
    TlsUntrusted,
    /// 서버에 연결하지 못함
    ConnectFailed,
    /// 주소·경로가 없음
    NotFound,
    /// svn 실행 파일을 띄우지 못함
    Unavailable,
    /// 호출 시간 상한을 넘음
    Timeout,
    /// 그 밖의 svn 실패
    Failed,
    /// 출력 모양이 틀림
    OutputInvalid,
    /// 출력이 상한을 넘음
    OutputLimit,
    /// 주소·경로 모양이 틀림
    UrlInvalid,
    /// 설정 값(계정·프록시·CA) 모양이 틀림
    ConfigInvalid,
    /// 작업 폴더(나열 임시 파일)에 쓰거나 읽지 못함(디스크 공간)
    WorkdirFailed,
    /// keytab으로 Kerberos 티켓을 받지 못함(keytab·principal·KDC)
    KerberosFailed,
    /// svn+ssh 서버 키가 고정한 키와 다름
    HostKeyChanged,
}

impl SvnError {
    pub fn code(self) -> &'static str {
        match self {
            Self::AuthFailed => "SVN_AUTH_FAILED",
            Self::AccessDenied => "SVN_ACCESS_DENIED",
            Self::TlsUntrusted => "SVN_TLS_UNTRUSTED",
            Self::ConnectFailed => "SVN_CONNECT_FAILED",
            Self::NotFound => "SVN_NOT_FOUND",
            Self::Unavailable => "SVN_UNAVAILABLE",
            Self::Timeout => "SVN_TIMEOUT",
            Self::Failed => "SVN_FAILED",
            Self::OutputInvalid => "SVN_OUTPUT_INVALID",
            Self::OutputLimit => "SVN_OUTPUT_LIMIT",
            Self::UrlInvalid => "SVN_URL_INVALID",
            Self::ConfigInvalid => "SVN_CONFIG_INVALID",
            Self::WorkdirFailed => "SVN_WORKDIR_FAILED",
            Self::KerberosFailed => "SVN_KERBEROS_FAILED",
            Self::HostKeyChanged => "SVN_SSH_HOST_KEY_CHANGED",
        }
    }

    /// 연결·인증·TLS·시간 쪽 오류인지(아니면 모양·한도)
    pub fn is_connection(self) -> bool {
        !matches!(
            self,
            Self::OutputInvalid | Self::OutputLimit | Self::UrlInvalid | Self::ConfigInvalid
        )
    }

    /// 파일 하나만의 실패가 아니라 실행 전체를 멈출 오류인지(하나짜리 되받기에서도 나면 반복을 끝낸다)
    fn stops_run(self) -> bool {
        matches!(
            self,
            Self::AuthFailed
                | Self::TlsUntrusted
                | Self::ConnectFailed
                | Self::Unavailable
                | Self::Timeout
                | Self::KerberosFailed
                | Self::HostKeyChanged
        )
    }
}

impl std::fmt::Display for SvnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for SvnError {}

/// 실행 상한
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// svn 프로세스 하나의 시간(초)
    pub call_seconds: u64,
    /// info·list·log의 XML 출력 바이트
    pub xml_bytes: u64,
    /// 메모리에 모으는 나열(정확 경로·증분 펼치기·이력의 복사 디렉터리)의 항목 수(넘으면 나열이 완전하지 않다)
    pub list_entries: usize,
    /// 임시 파일로 흘려 받는 전체 나열의 파일 수(지문 배열도 파일당 8바이트를 쓴다)
    pub spool_entries: u64,
    /// 전체 나열 하나의 XML 바이트 상한. 임시 run 파일도 이 입력보다 커질 수 없다
    pub spool_xml_bytes: u64,
    /// 전체 나열 svn 하나의 시간(초). 파일 수가 많은 저장소의 나열은 묶음 읽기보다 오래 걸린다
    pub list_seconds: u64,
    /// 초당 받는 파일 수 상한(0이면 없음). 묶음 svn을 띄우기 전에 기다린다
    pub files_per_second: u64,
    /// 증분 로그 항목 수(넘으면 바뀐 경로를 모른다)
    pub log_entries: usize,
    /// stderr에서 읽어 둘 바이트(나머지는 버린다)
    pub stderr_bytes: u64,
    /// 묶음 하나의 인자 바이트(Linux 인자 하나 128 KiB·전체 2 MiB보다 충분히 작게)
    pub argv_bytes: usize,
    /// 묶음 하나의 파일 수
    pub batch_files: usize,
    /// 묶음 하나의 바이트(파일 하나가 이보다 크면 혼자 묶음)
    pub batch_bytes: u64,
    /// 동시에 도는 묶음 수
    pub parallel: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            call_seconds: 300,
            xml_bytes: 256 << 20,
            list_entries: 200_000,
            spool_entries: 2_000_000,
            spool_xml_bytes: 512 << 20,
            list_seconds: 6 * 3600,
            files_per_second: 0,
            log_entries: 5_000,
            stderr_bytes: 64 << 10,
            argv_bytes: 256 << 10,
            batch_files: 500,
            batch_bytes: 64 << 20,
            parallel: 2,
        }
    }
}

/// 비밀 바이트(놓을 때 지운다, 디버그 출력에 보이지 않는다)
#[derive(Clone, Default)]
pub struct Secret(pub Zeroizing<Vec<u8>>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<secret>")
    }
}

/// svn+ssh 터널(ssh 클라이언트를 설정 폴더의 키나 암호·고정한 서버 키로만 띄운다)
#[derive(Debug, Clone, Default)]
pub struct Ssh {
    /// ssh 실행 파일
    pub program: PathBuf,
    /// ssh 로그인 이름
    pub user: String,
    /// 암호 없는 개인 키(OpenSSH·PEM) — 암호 로그인이면 비운다
    pub key: Secret,
    /// SSH 암호 로그인의 암호(`SSH_ASKPASS` 도우미가 설정 폴더의 0600 파일에서 읽어 ssh에 준다)
    pub password: Option<Secret>,
    /// 그 도우미를 돌릴 Python(절대 경로)
    pub askpass: Option<PathBuf>,
    /// 고정한 서버 키 줄(`<종류> <base64>`)
    pub host_keys: Vec<String>,
    /// 실행 uid의 계정 대리 라이브러리(svn·ssh에 `LD_PRELOAD` — 이미지의 계정 목록에 그 uid가 없어도 ssh가 시작한다).
    /// 없으면 붙이지 않는다
    pub account_library: Option<PathBuf>,
}

/// Kerberos(keytab으로 티켓을 받아 svn이 GSSAPI로 쓴다 — https는 Negotiate, svn://은 SASL GSSAPI)
#[derive(Debug, Clone, Default)]
pub struct Kerberos {
    /// kinit 실행 파일
    pub kinit: PathBuf,
    pub keytab: Secret,
    pub principal: String,
    /// krb5.conf 내용
    pub krb5_conf: String,
}

/// 설정 폴더에 쓸 값
#[derive(Debug, Clone, Default)]
pub struct Config {
    /// https 송신 프록시(호스트, 포트). svn://에는 쓰지 않는다
    pub proxy: Option<(String, u16)>,
    /// 프록시를 거치지 않을 호스트 꼴(`*.a.b`)
    pub proxy_exceptions: Vec<String>,
    /// 송신 프록시의 기본 인증(사용자 이름, 암호 — servers 파일에 적는다)
    pub proxy_auth: Option<(String, Secret)>,
    /// 회사 CA 인증서 PEM(인증서 하나당 하나)
    pub ca_pems: Vec<String>,
    /// 공용 CA와 회사 CA를 합친 묶음 파일
    pub ssl_cert_file: Option<PathBuf>,
    /// 클라이언트 인증서(PKCS#12)와 그 암호
    pub client_cert: Option<(Secret, Secret)>,
    pub ssh: Option<Ssh>,
    pub kerberos: Option<Kerberos>,
}

// ---------------------------------------------------------------- stderr·주소

/// stderr 줄의 고정 코드(`E170001`·`W160013`). `svn: E…:`·`svn: warning: W…:` 꼴에서 코드만 뽑는다
pub fn stderr_codes(stderr: &[u8]) -> Vec<String> {
    stderr
        .split(|&byte| byte == b'\n')
        .filter_map(|line| {
            let rest = line.strip_prefix(b"svn: ")?;
            let rest = rest.strip_prefix(b"warning: ").unwrap_or(rest);
            let code = rest.get(..8)?;
            let valid = matches!(code[0], b'E' | b'W')
                && code[1..7].iter().all(u8::is_ascii_digit)
                && code[7] == b':';
            valid.then(|| String::from_utf8_lossy(&code[..7]).into_owned())
        })
        .collect()
}

/// 오류가 난 자리. 세션을 여는 `info`의 E170001은 로그인 실패, 경로를 읽는 호출의 E170001은 그 경로의 권한이다
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Session,
    Path,
}

/// stderr 코드를 고정 오류로(인증 → 권한 → TLS → 없음 → 연결 → 그 밖 순서. 틀린 암호도 E170013을 함께 낸다 — https의
/// 인증 실패·받지 않는 인증 방식(serf `SERF_ERROR_AUTHN_FAILED` 120190·`SERF_ERROR_AUTHN_NOT_SUPPORTED` 120191 — Windows 통합
/// 인증만 받는 서버에 기본 인증으로 갈 때)도 인증 실패다).
/// E170013(저장소에 닿지 못함)에 딸린 원인이 "저장소 없음"(서버에 그 파일 시스템 없음 E000002, svnserve E210005,
/// HTTP 404 E175007, Apache 부모 경로의 500·405 E175002, DAV가 아닌 주소 E175003 — VisualSVN의 저장소 목록 `/svn`)이면 연결
/// 실패가 아니라 없음이다
pub fn classify(codes: &[String], scope: Scope) -> SvnError {
    let has = |numbers: &[&str]| codes.iter().any(|code| numbers.contains(&&code[1..]));
    if has(&["215004", "120190", "120191"]) || (scope == Scope::Session && has(&["170001"])) {
        SvnError::AuthFailed
    } else if has(&["170001", "175013"]) {
        SvnError::AccessDenied
    } else if has(&["230001"]) {
        SvnError::TlsUntrusted
    } else if has(&[
        "160013", "170000", "000002", "210005", "175007", "175002", "175003",
    ]) {
        SvnError::NotFound
    } else if has(&["170013", "000111", "670002", "670003", "670008", "210002"]) {
        SvnError::ConnectFailed
    } else {
        SvnError::Failed
    }
}

/// 실패한 svn 하나의 고정 오류. svn+ssh 터널의 ssh가 고정한 서버 키와 다른 키를 만나면 svn 코드보다 먼저 그것이다
/// (ssh의 고정 문구 하나만 메모리에서 견준다 — 기록하지 않는다)
fn failure(stderr: &[u8], codes: &[String], scope: Scope) -> SvnError {
    if stderr
        .windows(HOST_KEY_FAILED.len())
        .any(|window| window == HOST_KEY_FAILED)
    {
        return SvnError::HostKeyChanged;
    }
    classify(codes, scope)
}

const HOST_KEY_FAILED: &[u8] = b"Host key verification failed";

/// 없는 대상 경고(`W160013`)의 저장소 안 경로(`'/trunk/a.txt'`의 따옴표 안). 메모리에서 대상과 견주는 데만 쓴다
fn missing_paths(stderr: &[u8]) -> Vec<String> {
    stderr
        .split(|&byte| byte == b'\n')
        .filter(|line| line.starts_with(b"svn: warning: W160013:"))
        .filter_map(|line| {
            let end = line.iter().rposition(|&byte| byte == b'\'')?;
            let start = line[..end].iter().rposition(|&byte| byte == b'\'')?;
            Some(String::from_utf8_lossy(&line[start + 1..end]).into_owned())
        })
        .collect()
}

/// 경고·끝 오류가 "없는 대상"뿐인지(나머지 대상은 다 읽었다)
fn only_missing(codes: &[String]) -> bool {
    codes.iter().any(|code| code == "W160013")
        && codes
            .iter()
            .all(|code| code == "W160013" || code == "E200009")
}

fn encode_segment(out: &mut String, segment: &str) {
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
}

fn valid_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && !segment.chars().any(char::is_control)
}

/// 저장소 주소(scheme·호스트·디코드한 경로)와 저장소 안 경로로 svn에 넘길 ASCII 주소 `<URL>@<peg>`.
/// 경로 조각은 unreserved만 남기고 퍼센트 인코딩한다(`@`도 `%40` — 끝의 `@<peg>`만 고정 판으로 읽힌다)
pub fn encode_url(root: &str, rel: &str, peg: &str) -> Result<String, SvnError> {
    let (scheme, rest) = root.split_once("://").ok_or(SvnError::UrlInvalid)?;
    if !matches!(scheme, "svn" | "https" | "http" | "svn+ssh" | "file") {
        return Err(SvnError::UrlInvalid);
    }
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    // file://은 호스트가 없다(작업자에 붙인 폴더)
    let host_ok = if scheme == "file" {
        authority.is_empty() && !path.is_empty()
    } else {
        !authority.is_empty()
            && authority.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
            })
    };
    if !host_ok || !peg.bytes().all(|byte| byte.is_ascii_alphanumeric()) || peg.is_empty() {
        return Err(SvnError::UrlInvalid);
    }
    let mut out = format!("{scheme}://{authority}");
    let root_segments = path
        .split('/')
        .skip(1)
        .filter(|segment| !segment.is_empty());
    let rel_segments: Vec<&str> = if rel.is_empty() {
        Vec::new()
    } else {
        rel.split('/').collect()
    };
    if !rel_segments.iter().all(|segment| valid_segment(segment)) {
        return Err(SvnError::UrlInvalid);
    }
    for segment in root_segments.chain(rel_segments) {
        if segment.chars().any(char::is_control) {
            return Err(SvnError::UrlInvalid);
        }
        out.push('/');
        encode_segment(&mut out, segment);
    }
    out.push('@');
    out.push_str(peg);
    Ok(out)
}

/// 퍼센트 디코드(UTF-8로 못 읽는 바이트는 대체 문자). svn이 XML에 쓴 주소를 설정의 주소(디코드한 꼴)와 견줄 때 쓴다
pub fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let hex = |at: usize| bytes.get(at).and_then(|&b| (b as char).to_digit(16));
        if bytes[index] == b'%'
            && let (Some(high), Some(low)) = (hex(index + 1), hex(index + 2))
        {
            out.push((high * 16 + low) as u8);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `path_under`와 같은 뜻: 경로가 루트와 같거나 슬래시로 구분한 그 아래인가(정규화하지 않는다)
pub fn path_under(path: &str, roots: &[String]) -> bool {
    roots
        .iter()
        .any(|root| path == root || path.starts_with(&format!("{}/", root.trim_end_matches('/'))))
}

fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    }
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

// ---------------------------------------------------------------- XML

/// 출력 상한을 넘으면 읽기 오류를 내고 표시를 남기는 읽개
struct Limited<R> {
    inner: R,
    left: u64,
    exceeded: Arc<AtomicBool>,
}

impl<R: Read> Read for Limited<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            // 상한에 닿았다: 한 바이트라도 더 있으면 넘친 것
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => {
                    self.exceeded.store(true, Ordering::SeqCst);
                    Err(io::Error::other("limit"))
                }
            };
        }
        let want = buf
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let read = self.inner.read(&mut buf[..want])?;
        self.left -= read as u64;
        Ok(read)
    }
}

/// XML 이벤트 하나. 문자 데이터는 미리 정의한 개체·문자 참조만 푼다
enum Xml {
    Open(String, Vec<(String, String)>),
    Close(String),
    Text(String),
    End,
}

struct XmlReader<R: BufRead> {
    reader: Reader<R>,
    buf: Vec<u8>,
    pending_close: Option<String>,
}

fn predefined(name: &str) -> Option<char> {
    match name {
        "lt" => Some('<'),
        "gt" => Some('>'),
        "amp" => Some('&'),
        "apos" => Some('\''),
        "quot" => Some('"'),
        _ => None,
    }
}

fn element(start: &BytesStart<'_>) -> Result<(String, Vec<(String, String)>), SvnError> {
    let name = start.local_name().as_ref().to_owned();
    let mut attributes = Vec::new();
    for attribute in start.attributes() {
        let attribute = attribute.map_err(|_| SvnError::OutputInvalid)?;
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|_| SvnError::OutputInvalid)?;
        attributes.push((
            attribute.key.local_name().as_ref().to_owned(),
            value.into_owned(),
        ));
    }
    Ok((name, attributes))
}

impl<R: BufRead> XmlReader<R> {
    fn new(input: R) -> Self {
        Self {
            reader: Reader::from_reader(input),
            buf: Vec::new(),
            pending_close: None,
        }
    }

    fn next(&mut self) -> Result<Xml, SvnError> {
        if let Some(name) = self.pending_close.take() {
            return Ok(Xml::Close(name));
        }
        loop {
            self.buf.clear();
            let event = self
                .reader
                .read_event_into(&mut self.buf)
                .map_err(|_| SvnError::OutputInvalid)?;
            return Ok(match event {
                Event::Start(start) => {
                    let (name, attributes) = element(&start)?;
                    Xml::Open(name, attributes)
                }
                Event::Empty(start) => {
                    let (name, attributes) = element(&start)?;
                    self.pending_close = Some(name.clone());
                    Xml::Open(name, attributes)
                }
                Event::End(end) => Xml::Close(end.local_name().as_ref().to_owned()),
                Event::Text(text) => Xml::Text(text.xml10_content().into_owned()),
                Event::CData(data) => Xml::Text(data.into_inner().into_owned()),
                Event::GeneralRef(reference) => {
                    let resolved = match reference
                        .resolve_char_ref()
                        .map_err(|_| SvnError::OutputInvalid)?
                    {
                        Some(character) => Some(character),
                        None => predefined(&reference),
                    };
                    Xml::Text(resolved.ok_or(SvnError::OutputInvalid)?.to_string())
                }
                Event::Decl(_) | Event::Comment(_) => continue,
                // DTD·처리 명령은 svn이 쓰지 않는다: 펼치지 않고 모양 틀림으로
                Event::DocType(_) | Event::PI(_) => return Err(SvnError::OutputInvalid),
                Event::Eof => Xml::End,
            });
        }
    }
}

fn attribute<'a>(attributes: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn number(value: Option<&str>) -> Result<u64, SvnError> {
    value
        .and_then(|value| value.parse().ok())
        .ok_or(SvnError::OutputInvalid)
}

/// `svn info --xml`의 첫 항목
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Info {
    /// 그 대상의 주소(디코드한 꼴)
    pub url: String,
    /// 저장소 루트 주소(디코드한 꼴)
    pub root: String,
    pub uuid: String,
    /// 저장소의 머리 판
    pub head: u64,
    pub last_changed_rev: u64,
    pub date: String,
    /// `file`·`dir`
    pub kind: String,
}

/// `svn info --xml` 출력 해석
pub fn parse_info<R: BufRead>(input: R) -> Result<Info, SvnError> {
    let mut xml = XmlReader::new(input);
    let (mut info, mut text, mut seen) = (Info::default(), String::new(), false);
    loop {
        match xml.next()? {
            Xml::Open(name, attributes) => {
                match name.as_str() {
                    "entry" if !seen => {
                        info.head = number(attribute(&attributes, "revision"))?;
                        info.kind = attribute(&attributes, "kind")
                            .unwrap_or_default()
                            .to_owned();
                    }
                    "commit" if !seen => {
                        info.last_changed_rev = number(attribute(&attributes, "revision"))?;
                    }
                    _ => {}
                }
                text.clear();
            }
            Xml::Text(part) => text.push_str(&part),
            Xml::Close(name) => {
                if !seen {
                    match name.as_str() {
                        "url" => info.url = percent_decode(&text),
                        "root" => info.root = percent_decode(&text),
                        "uuid" => info.uuid = text.clone(),
                        "date" => info.date = text.clone(),
                        "entry" => seen = true,
                        _ => {}
                    }
                }
                text.clear();
            }
            Xml::End => break,
        }
    }
    if !seen || info.url.is_empty() || info.root.is_empty() || info.uuid.is_empty() {
        return Err(SvnError::OutputInvalid);
    }
    Ok(info)
}

/// 나열 항목 하나
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Entry {
    /// 저장소 안 경로
    pub path: String,
    pub kind: String,
    /// 파일 크기(디렉터리는 None)
    pub size: Option<u64>,
    pub last_changed_rev: u64,
    pub author: String,
    pub date: String,
}

/// 나열 XML의 글자 하나(이름·작성자·날짜)의 상한. 넘으면 모양 틀림(전체 출력 상한이 없는 흘려 읽기에서 메모리를 지킨다)
pub const TEXT_MAX: usize = 64 << 10;

/// 흘려 읽는 나열의 사건
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListEvent {
    /// 대상 i번째의 `<list>`가 열림
    Group(usize),
    /// 대상 i번째 아래 항목 하나(경로는 저장소 안 경로)
    Entry(usize, Entry),
}

/// `svn list --xml`을 흘려 읽는다. `<list>` 요소 i번째가 대상 i번째다(없는 대상도 빈 `<list>`가 나온다).
/// 재귀면 이름이 대상 아래 상대 경로, 깊이 empty(정확 경로)면 이름이 대상의 마지막 조각인 항목만 낸다.
/// `visit`이 거짓이면 거기서 멈추고 false, 끝까지 읽었으면 true(그때 `<list>` 수가 대상 수와 같아야 한다)
pub fn stream_list<R: BufRead>(
    input: R,
    targets: &[String],
    recursive: bool,
    mut visit: impl FnMut(ListEvent) -> Result<bool, SvnError>,
) -> Result<bool, SvnError> {
    let mut xml = XmlReader::new(input);
    let mut lists = 0usize;
    let (mut entry, mut name, mut text) = (None::<Entry>, String::new(), String::new());
    loop {
        match xml.next()? {
            Xml::Open(element, attributes) => {
                match element.as_str() {
                    "list" => {
                        if lists >= targets.len() {
                            return Err(SvnError::OutputInvalid);
                        }
                        lists += 1;
                        if !visit(ListEvent::Group(lists - 1))? {
                            return Ok(false);
                        }
                    }
                    "entry" => {
                        entry = Some(Entry {
                            kind: attribute(&attributes, "kind")
                                .unwrap_or_default()
                                .to_owned(),
                            ..Entry::default()
                        });
                    }
                    "commit" => {
                        if let Some(entry) = entry.as_mut() {
                            entry.last_changed_rev = number(attribute(&attributes, "revision"))?;
                        }
                    }
                    _ => {}
                }
                text.clear();
            }
            Xml::Text(part) => {
                if text.len() + part.len() > TEXT_MAX {
                    return Err(SvnError::OutputInvalid);
                }
                text.push_str(&part);
            }
            Xml::Close(element) => {
                match (element.as_str(), entry.as_mut()) {
                    ("name", Some(_)) => name = std::mem::take(&mut text),
                    ("size", Some(entry)) => entry.size = Some(number(Some(&text))?),
                    ("author", Some(entry)) => entry.author = text.clone(),
                    ("date", Some(entry)) => entry.date = text.clone(),
                    ("entry", Some(_)) => {
                        let mut done = entry.take().ok_or(SvnError::OutputInvalid)?;
                        let index = lists.checked_sub(1).ok_or(SvnError::OutputInvalid)?;
                        let target = &targets[index];
                        if name.is_empty() {
                            return Err(SvnError::OutputInvalid);
                        }
                        let keep = if recursive {
                            done.path = join(target, &name);
                            true
                        } else if name == basename(target) {
                            done.path = target.clone();
                            true
                        } else {
                            false
                        };
                        name.clear();
                        if keep && !visit(ListEvent::Entry(index, done))? {
                            return Ok(false);
                        }
                    }
                    _ => {}
                }
                text.clear();
            }
            Xml::End => break,
        }
    }
    if lists != targets.len() {
        return Err(SvnError::OutputInvalid);
    }
    Ok(true)
}

/// `svn list --xml` 해석(메모리에 모은다). `<list>` 요소 i번째가 대상 i번째다(없는 대상도 빈 `<list>`가 나온다).
/// 재귀면 이름이 대상 아래 상대 경로, 깊이 empty(정확 경로)면 이름이 대상의 마지막 조각이다.
/// 항목이 `max`를 넘으면 거기서 멈추고 (항목, false)
pub fn parse_list<R: BufRead>(
    input: R,
    targets: &[String],
    recursive: bool,
    max: usize,
) -> Result<(Vec<Vec<Entry>>, bool), SvnError> {
    let mut groups: Vec<Vec<Entry>> = Vec::new();
    let mut count = 0usize;
    let finished = stream_list(input, targets, recursive, |event| {
        match event {
            ListEvent::Group(_) => groups.push(Vec::new()),
            ListEvent::Entry(index, entry) => {
                count += 1;
                if count > max {
                    return Ok(false);
                }
                groups[index].push(entry);
            }
        }
        Ok(true)
    })?;
    Ok((groups, finished))
}

/// `svn propget svn:externals -R --xml` 해석: [(정의가 걸린 디렉터리의 저장소 안 경로, 정의 글)]. 대상 `path`는 주소다(저장소 루트
/// `root`를 떼고 디코드한다 — 루트 밖이면 모양 틀림). 정의가 `max`개를 넘으면 `SVN_OUTPUT_LIMIT`
pub fn parse_externals<R: BufRead>(
    input: R,
    root: &str,
    max: usize,
) -> Result<Vec<(String, String)>, SvnError> {
    let mut xml = XmlReader::new(input);
    let root = percent_decode(root.trim_end_matches('/'));
    let (mut out, mut target, mut text, mut inside) =
        (Vec::new(), None::<String>, String::new(), false);
    loop {
        match xml.next()? {
            Xml::Open(element, attributes) => {
                match element.as_str() {
                    "target" => {
                        let path =
                            percent_decode(attribute(&attributes, "path").unwrap_or_default());
                        let rest = path.strip_prefix(&root).ok_or(SvnError::OutputInvalid)?;
                        if !(rest.is_empty() || rest.starts_with('/')) {
                            return Err(SvnError::OutputInvalid);
                        }
                        target = Some(rest.trim_start_matches('/').to_owned());
                    }
                    "property" => inside = attribute(&attributes, "name") == Some("svn:externals"),
                    _ => {}
                }
                text.clear();
            }
            Xml::Text(part) => {
                if text.len() + part.len() > TEXT_MAX {
                    return Err(SvnError::OutputInvalid);
                }
                text.push_str(&part);
            }
            Xml::Close(element) => {
                if element == "property" && inside {
                    let dir = target.clone().ok_or(SvnError::OutputInvalid)?;
                    if out.len() == max {
                        return Err(SvnError::OutputLimit);
                    }
                    out.push((dir, std::mem::take(&mut text)));
                    inside = false;
                }
                text.clear();
            }
            Xml::End => break,
        }
    }
    Ok(out)
}

/// `svn log -v --xml`의 바뀐 경로 하나
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LogPath {
    /// 저장소 안 경로(앞의 `/`는 뗌)
    pub path: String,
    /// `file`·`dir`·빈 값(아주 옛 서버)
    pub kind: String,
    /// `A`·`M`·`D`·`R`
    pub action: String,
    pub text_mods: bool,
    /// 복사로 생김(`copyfrom-path`)
    pub copied: bool,
    /// 복사 원본 경로(앞의 `/`는 뗌, 복사가 아니면 빈 값)
    pub copyfrom_path: String,
    /// 복사 원본의 판(복사가 아니면 0)
    pub copyfrom_rev: u64,
}

/// `<path>` 요소의 속성(경로 글자는 닫을 때 넣는다)
fn log_path(attributes: &[(String, String)]) -> Result<LogPath, SvnError> {
    let source = attribute(attributes, "copyfrom-path");
    Ok(LogPath {
        kind: attribute(attributes, "kind").unwrap_or_default().to_owned(),
        action: attribute(attributes, "action")
            .unwrap_or_default()
            .to_owned(),
        text_mods: attribute(attributes, "text-mods") == Some("true"),
        copied: source.is_some(),
        copyfrom_path: source
            .unwrap_or_default()
            .trim_start_matches('/')
            .to_owned(),
        copyfrom_rev: match attribute(attributes, "copyfrom-rev") {
            Some(rev) => number(Some(rev))?,
            None => 0,
        },
        ..LogPath::default()
    })
}

/// `svn log -v --xml` 해석. 경로마다 `visit`을 부르고, `visit`이 거짓이면 멈춘다. 항목(판)이 `max_entries`를 넘으면
/// 거기서 멈춘다. (항목 수, 끝까지 읽었는지)
pub fn parse_log<R: BufRead>(
    input: R,
    max_entries: usize,
    mut visit: impl FnMut(LogPath) -> bool,
) -> Result<(usize, bool), SvnError> {
    let mut xml = XmlReader::new(input);
    let (mut entries, mut current, mut text) = (0usize, None::<LogPath>, String::new());
    loop {
        match xml.next()? {
            Xml::Open(element, attributes) => {
                if element == "logentry" {
                    entries += 1;
                    if entries > max_entries {
                        return Ok((entries, false));
                    }
                } else if element == "path" {
                    current = Some(log_path(&attributes)?);
                }
                text.clear();
            }
            Xml::Text(part) => text.push_str(&part),
            Xml::Close(element) => {
                if element == "path" {
                    let mut path = current.take().ok_or(SvnError::OutputInvalid)?;
                    path.path = text.trim_start_matches('/').to_owned();
                    if !visit(path) {
                        return Ok((entries, false));
                    }
                }
                text.clear();
            }
            Xml::End => return Ok((entries, true)),
        }
    }
}

/// `svn log -v --xml`의 판 하나(이력 검사)
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LogEntry {
    pub revision: u64,
    /// 작성자(`svn:author`가 없는 판은 빈 값)
    pub author: String,
    pub date: String,
    pub paths: Vec<LogPath>,
}

/// `svn log -v --xml` 해석(판마다 작성자·날짜·바뀐 경로). 항목이 `max`를 넘으면 거기서 멈추고 (항목, false)
pub fn parse_log_entries<R: BufRead>(
    input: R,
    max: usize,
) -> Result<(Vec<LogEntry>, bool), SvnError> {
    let mut xml = XmlReader::new(input);
    let (mut entries, mut current, mut text) =
        (Vec::<LogEntry>::new(), None::<LogPath>, String::new());
    loop {
        match xml.next()? {
            Xml::Open(element, attributes) => {
                match element.as_str() {
                    "logentry" => {
                        if entries.len() >= max {
                            return Ok((entries, false));
                        }
                        entries.push(LogEntry {
                            revision: number(attribute(&attributes, "revision"))?,
                            ..LogEntry::default()
                        });
                    }
                    "path" => current = Some(log_path(&attributes)?),
                    _ => {}
                }
                text.clear();
            }
            Xml::Text(part) => text.push_str(&part),
            Xml::Close(element) => {
                match (element.as_str(), entries.last_mut()) {
                    ("path", Some(entry)) => {
                        let mut path = current.take().ok_or(SvnError::OutputInvalid)?;
                        path.path = text.trim_start_matches('/').to_owned();
                        entry.paths.push(path);
                    }
                    ("path", None) => return Err(SvnError::OutputInvalid),
                    ("author", Some(entry)) => entry.author = text.clone(),
                    ("date", Some(entry)) => entry.date = text.clone(),
                    _ => {}
                }
                text.clear();
            }
            Xml::End => return Ok((entries, true)),
        }
    }
}

// ---------------------------------------------------------------- 증분

/// 증분 결과
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChangeSet {
    /// 새 커서 `<uuid>:<판>`
    pub head: String,
    /// 바뀐 경로. None이면 모른다(루트 전체를 다시 읽는다)
    pub paths: Option<Vec<String>>,
    pub removals: bool,
    pub rewritten: bool,
    pub reason: Option<&'static str>,
}

/// 커서와 저장소 머리를 견준 다음 할 일
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CursorStep {
    /// 로그를 읽지 않고 이 답으로 끝
    Done(ChangeSet),
    /// 이 판부터 머리까지 로그를 읽는다
    Log(u64),
}

/// 커서(`<uuid>:<판>`, 처음이면 빈 값)와 저장소 (uuid, 머리)
pub fn cursor_step(cursor: &str, uuid: &str, head: u64) -> CursorStep {
    let new_head = format!("{uuid}:{head}");
    let done = |paths, rewritten, reason| {
        CursorStep::Done(ChangeSet {
            head: new_head.clone(),
            paths,
            removals: false,
            rewritten,
            reason,
        })
    };
    if cursor.is_empty() {
        return done(Some(Vec::new()), false, None);
    }
    let parsed = cursor
        .rsplit_once(':')
        .and_then(|(seen, rev)| Some((seen, rev.parse::<u64>().ok()?)));
    match parsed {
        Some((seen, _)) if seen != uuid => done(None, true, Some(REASON_REPLACED)),
        None => done(None, true, Some(REASON_REPLACED)),
        Some((_, rev)) if rev > head => done(None, true, Some(REASON_BEHIND)),
        Some((_, rev)) if rev == head => done(Some(Vec::new()), false, None),
        Some((_, rev)) => CursorStep::Log(rev + 1),
    }
}

/// 고른 결과 (경로 또는 None, 지움, 이유)
pub type Picked = (Option<Vec<String>>, bool, Option<&'static str>);

/// 로그의 바뀐 경로에서 다시 읽을 파일을 고른다
#[derive(Debug, Clone)]
pub struct PathPicker {
    include: Vec<String>,
    exclude: Vec<String>,
    max_paths: usize,
    files: Vec<String>,
    seen: HashSet<String>,
    copies: Vec<String>,
    removals: bool,
    stop: Option<&'static str>,
}

impl PathPicker {
    pub fn new(include: Vec<String>, exclude: Vec<String>, max_paths: usize) -> Self {
        Self {
            include,
            exclude,
            max_paths,
            files: Vec::new(),
            seen: HashSet::new(),
            copies: Vec::new(),
            removals: false,
            stop: None,
        }
    }

    /// 디렉터리가 승인 범위와 겹치는가(펼치기 비용을 줄이는 용도 — 최종 거르기는 Python이 다시 한다)
    fn overlaps(&self, dir: &str) -> bool {
        let included = self.include.is_empty()
            || path_under(dir, &self.include)
            || self
                .include
                .iter()
                .any(|root| path_under(root, &[dir.to_owned()]));
        included && !path_under(dir, &self.exclude)
    }

    fn push(&mut self, path: String) -> bool {
        if self.seen.insert(path.clone()) {
            self.files.push(path);
        }
        if self.files.len() > self.max_paths {
            self.stop = Some(REASON_LOG_LIMIT);
            return false;
        }
        true
    }

    /// 경로 하나. 더 볼 필요가 없으면(경로를 모르게 됨) 거짓
    pub fn add(&mut self, change: LogPath) -> bool {
        match (change.kind.as_str(), change.action.as_str()) {
            ("", _) => {
                self.stop = Some(REASON_KIND_UNKNOWN);
                false
            }
            ("file", "A" | "R") => self.push(change.path),
            // 속성만 바뀐 파일은 내용이 같다
            ("file", "M") => !change.text_mods || self.push(change.path),
            ("file", "D") => {
                self.removals = true;
                self.push(change.path)
            }
            ("dir", "D" | "R") => {
                self.stop = Some(REASON_DIRECTORY_REMOVED);
                false
            }
            // 복사로 생긴 디렉터리만 펼친다: 그냥 만든 디렉터리의 파일은 같은 로그에 하나씩 나온다
            ("dir", "A") => {
                if change.copied && self.overlaps(&change.path) {
                    self.copies.push(change.path);
                    if self.copies.len() > self.max_paths {
                        self.stop = Some(REASON_LOG_LIMIT);
                        return false;
                    }
                }
                true
            }
            _ => true,
        }
    }

    /// 로그를 멈추게 한 이유(있으면)
    pub fn stopped(&self) -> Option<&'static str> {
        self.stop
    }

    /// 복사한 디렉터리를 `expand`(그 디렉터리 아래 파일 경로)로 펼쳐 끝낸다. (경로 또는 None, 지움, 이유)
    pub fn finish(
        mut self,
        mut expand: impl FnMut(&str) -> Result<Vec<String>, SvnError>,
    ) -> Result<Picked, SvnError> {
        if let Some(reason) = self.stop {
            return Ok((None, self.removals, Some(reason)));
        }
        for dir in std::mem::take(&mut self.copies) {
            for path in expand(&dir)? {
                if !self.push(path) {
                    return Ok((None, self.removals, self.stop));
                }
            }
        }
        Ok((Some(self.files), self.removals, None))
    }
}

// ---------------------------------------------------------------- 묶음 읽기 계획·나누기

/// 받을 파일 하나
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub path: String,
    pub peg: u64,
    pub size: u64,
    /// svn에 넘길 주소(`<URL>@<peg>`)
    pub url: String,
}

/// 읽기 결과 줄 하나. 내용이 없으면 코드가 있다
pub struct Row {
    pub path: String,
    pub peg: u64,
    pub data: Option<Zeroizing<Vec<u8>>>,
    pub code: Option<&'static str>,
}

impl std::fmt::Debug for Row {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 내용은 보이지 않는다(크기만)
        f.debug_struct("Row")
            .field("path", &self.path)
            .field("peg", &self.peg)
            .field("bytes", &self.data.as_ref().map(|data| data.len()))
            .field("code", &self.code)
            .finish()
    }
}

fn coded(path: &str, peg: u64, code: &'static str) -> Row {
    Row {
        path: path.to_owned(),
        peg,
        data: None,
        code: Some(code),
    }
}

/// 받지 않을 줄(크기 상한·미디어 이름)과 묶음들. 묶음은 파일 수·바이트·인자 바이트 가운데 하나라도 넘기 전에 자른다
pub fn plan_read(
    root: &str,
    files: &[(String, u64, u64)],
    max_bytes: u64,
    skip_suffixes: &[String],
    limits: &Limits,
) -> Result<(Vec<Row>, Vec<Vec<Item>>), SvnError> {
    let skip: HashSet<String> = skip_suffixes
        .iter()
        .map(|suffix| suffix.to_ascii_lowercase())
        .collect();
    let (mut early, mut batches, mut current) = (Vec::new(), Vec::new(), Vec::<Item>::new());
    let (mut bytes, mut argv) = (0u64, 0usize);
    for (path, peg, size) in files {
        if *size > max_bytes {
            early.push(coded(path, *peg, FILE_TOO_LARGE));
            continue;
        }
        let name = basename(path);
        let suffix = name
            .rsplit_once('.')
            .map(|(_, suffix)| suffix.to_ascii_lowercase());
        if suffix.is_some_and(|suffix| skip.contains(&suffix)) {
            early.push(coded(path, *peg, FILE_SKIPPED_NAME));
            continue;
        }
        let url = encode_url(root, path, &peg.to_string())?;
        let full = current.len() + 1 > limits.batch_files.max(1)
            || bytes + size > limits.batch_bytes
            || argv + url.len() + 1 > limits.argv_bytes;
        if full && !current.is_empty() {
            batches.push(std::mem::take(&mut current));
            (bytes, argv) = (0, 0);
        }
        bytes += size;
        argv += url.len() + 1;
        current.push(Item {
            path: path.clone(),
            peg: *peg,
            size: *size,
            url,
        });
    }
    if !current.is_empty() {
        batches.push(current);
    }
    Ok((early, batches))
}

/// 묶음 출력 나누기의 판정
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Split {
    /// (묶음 안 번호, 출력 안 구간)
    pub files: Vec<(usize, Range<usize>)>,
    /// 없어서 받지 못한 파일
    pub unreadable: Vec<usize>,
    /// 하나씩 다시 받을 파일
    pub refetch: Vec<usize>,
}

fn cut(sizes: &[(usize, u64)]) -> Vec<(usize, Range<usize>)> {
    let mut at = 0usize;
    sizes
        .iter()
        .map(|&(index, size)| {
            let end = at + size as usize;
            let range = at..end;
            at = end;
            (index, range)
        })
        .collect()
}

/// 묶음 `cat`의 출력(받은 바이트 수)을 나열 크기대로 나눈다.
/// - 종료 0이고 합이 맞으면 모두
/// - "없는 대상" 경고뿐이면 경고의 경로를 빼고 다시 나눈다(그 파일은 받지 못함)
/// - 다른 실패로 도중에 멈췄으면(경로 권한은 그 파일에서 묶음 전체가 멈춘다) 다 받은 앞 파일만 내고 나머지는 하나씩 다시
/// - 그 밖(합이 어긋남)은 모두 하나씩 다시
pub fn split_output(items: &[Item], received: usize, exit_ok: bool, stderr: &[u8]) -> Split {
    let total: u64 = items.iter().map(|item| item.size).sum();
    let all: Vec<(usize, u64)> = items.iter().map(|item| item.size).enumerate().collect();
    if exit_ok && received as u64 == total {
        return Split {
            files: cut(&all),
            ..Split::default()
        };
    }
    let everything = || Split {
        refetch: (0..items.len()).collect(),
        ..Split::default()
    };
    if exit_ok {
        return everything();
    }
    let codes = stderr_codes(stderr);
    if only_missing(&codes) {
        let warned = missing_paths(stderr);
        let mut left: Vec<&str> = warned.iter().map(String::as_str).collect();
        let (mut kept, mut gone) = (Vec::new(), Vec::new());
        for (index, item) in items.iter().enumerate() {
            let slashed = format!("/{}", item.path);
            if let Some(at) = left.iter().position(|path| *path == slashed) {
                left.swap_remove(at);
                gone.push(index);
            } else {
                kept.push((index, item.size));
            }
        }
        let kept_total: u64 = kept.iter().map(|&(_, size)| size).sum();
        if left.is_empty() && gone.len() == warned.len() && kept_total == received as u64 {
            return Split {
                files: cut(&kept),
                unreadable: gone,
                refetch: Vec::new(),
            };
        }
        return everything();
    }
    if codes.iter().any(|code| code == "W160013") || received as u64 > total {
        return everything();
    }
    // 도중에 멈춤: 끝이 받은 바이트 안에 드는 앞 파일만(경계에 걸친 빈 파일은 받았는지 알 수 없어 다시 받는다)
    let mut split = Split::default();
    for (index, range) in cut(&all) {
        let complete = range.end < received || (range.end == received && !range.is_empty());
        if complete && split.refetch.is_empty() {
            split.files.push((index, range));
        } else {
            split.refetch.push(index);
        }
    }
    split
}

// ---------------------------------------------------------------- 프로세스

/// 실행마다 새로 만드는 설정 폴더(0700). 놓을 때 지운다
struct Workdir {
    path: PathBuf,
}

impl Drop for Workdir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

static WORKDIR_NUMBER: AtomicU64 = AtomicU64::new(0);

fn private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

fn private_file(path: &Path, text: &str) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(text.as_bytes())
}

fn private_bytes(path: &Path, data: &[u8]) -> Result<(), SvnError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .and_then(|mut file| file.write_all(data))
        .map_err(|_| SvnError::Unavailable)
}

/// 설정 값으로 쓸 수 있는 글(빈 것·공백·따옴표·역슬래시·줄바꿈·NUL 없음)
fn safe(value: &str) -> bool {
    !value.is_empty() && !value.contains([' ', '\t', '\n', '\r', '"', '\'', '\\', '\0'])
}

/// 고정한 서버 키를 적는 이름(`known_hosts`·`HostKeyAlias`). svn은 주소의 `호스트:포트`를 그대로 터널에 넘기므로
/// 실제 호스트·포트는 `HostName`·`Port`로 따로 주고, 서버 키는 포트와 상관없이 이 이름 하나로 찾는다
pub const HOST_KEY_ALIAS: &str = "svn-server";

/// svn `config`의 `[tunnels]` 칸: svn+ssh가 띄울 ssh(이 설정 폴더의 키나 암호와 고정한 서버 키만 쓰고, 묻지 않는다).
/// 암호 로그인은 `BatchMode=yes`면 ssh가 암호를 묻지 않아(askpass도 부르지 않는다) 그것만 끄고, 암호 한 번·키보드 대화형 없음.
/// svn은 `svn+ssh://호스트:포트/…`의 `호스트:포트`를 그대로 ssh의 대상으로 넘긴다 — 그 글로는 닿지 않으므로 실제 호스트와
/// 포트를 `-o HostName`·`-o Port`로 준다(22 밖 포트도 된다)
fn tunnel_text(dir: &Path, ssh: &Ssh, host: &str, port: u16) -> Result<String, SvnError> {
    let dir_text = dir.to_str().ok_or(SvnError::ConfigInvalid)?;
    let program = ssh.program.to_str().ok_or(SvnError::ConfigInvalid)?;
    if !safe(dir_text)
        || !safe(program)
        || !plain(&ssh.user, b"_@")
        || ssh.host_keys.is_empty()
        || !plain(host, b":")
        || port == 0
    {
        return Err(SvnError::ConfigInvalid);
    }
    let (batch, method, key) = if ssh.password.is_some() {
        (
            "no",
            "-o PreferredAuthentications=password -o PubkeyAuthentication=no -o KbdInteractiveAuthentication=no \
             -o NumberOfPasswordPrompts=1",
            String::new(),
        )
    } else {
        (
            "yes",
            "-o IdentitiesOnly=yes",
            format!("-i {dir_text}/ssh-key "),
        )
    };
    Ok(format!(
        "[tunnels]\nssh = {program} -q -F /dev/null -o BatchMode={batch} -o StrictHostKeyChecking=yes \
         -o UserKnownHostsFile={dir_text}/known_hosts -o GlobalKnownHostsFile=/dev/null {method} \
         -o IdentityAgent=none -o ConnectTimeout=30 -o HostName={host} -o Port={port} \
         -o HostKeyAlias={HOST_KEY_ALIAS} {key}-l {}\n",
        ssh.user
    ))
}

/// SSH 암호 로그인의 askpass 도우미(ssh가 묻는 글을 인자로 부른다): 암호를 묻는 글일 때만 설정 폴더의 암호 파일을 그대로 낸다
fn askpass_text(dir: &Path, python: &Path) -> Result<String, SvnError> {
    let dir_text = dir.to_str().ok_or(SvnError::ConfigInvalid)?;
    let python = python.to_str().ok_or(SvnError::ConfigInvalid)?;
    if !safe(dir_text) || !safe(python) || !python.starts_with('/') {
        return Err(SvnError::ConfigInvalid);
    }
    Ok(format!(
        "#!{python} -I\nimport sys\n\
         if len(sys.argv) < 2 or not sys.argv[1].rstrip().lower().endswith(\"password:\"):\n    sys.exit(1)\n\
         with open(\"{dir_text}/ssh-password\", \"rb\") as secret:\n    sys.stdout.buffer.write(secret.read())\n"
    ))
}

/// 설정 폴더의 실행 파일(0700, 새로만)
fn private_program(path: &Path, text: &str) -> Result<(), SvnError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o700);
    options
        .open(path)
        .and_then(|mut file| file.write_all(text.as_bytes()))
        .map_err(|_| SvnError::Unavailable)
}

fn plain(value: &str, extra: &[u8]) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || b".-".contains(&byte) || extra.contains(&byte)
        })
}

/// `servers` 파일 내용(값은 미리 모양을 확인한다 — 줄바꿈으로 칸을 더할 수 없다)
fn servers_text(dir: &Path, config: &Config) -> Result<String, SvnError> {
    let dir_text = dir.to_str().ok_or(SvnError::ConfigInvalid)?;
    if dir_text.contains([';', '\n', '\r']) {
        return Err(SvnError::ConfigInvalid);
    }
    let mut text = String::from(
        "[global]\nstore-passwords = no\nstore-plaintext-passwords = no\nstore-auth-creds = no\n\
         ssl-trust-default-ca = yes\nhttp-timeout = 60\n",
    );
    // Kerberos면 Negotiate(GSSAPI), 아니면 기본 인증만
    text.push_str(if config.kerberos.is_some() {
        "http-auth-types = negotiate\n"
    } else {
        "http-auth-types = basic\n"
    });
    if let Some((_, password)) = &config.client_cert {
        // svn은 PKCS#12 암호를 이 칸으로만 받는다(0600 파일, 세션을 닫을 때 지운다 — 한계)
        let password = std::str::from_utf8(&password.0).map_err(|_| SvnError::ConfigInvalid)?;
        if password.contains(['\n', '\r', '\0']) {
            return Err(SvnError::ConfigInvalid);
        }
        text.push_str(&format!(
            "ssl-client-cert-file = {dir_text}/client.p12\nssl-client-cert-password = {password}\n"
        ));
    }
    if !config.ca_pems.is_empty() {
        let files: Vec<String> = (0..config.ca_pems.len())
            .map(|index| format!("{dir_text}/ca-{index}.pem"))
            .collect();
        text.push_str(&format!("ssl-authority-files = {}\n", files.join(";")));
    }
    if let Some((host, port)) = &config.proxy {
        if !plain(host, b":[]") || *port == 0 {
            return Err(SvnError::ConfigInvalid);
        }
        text.push_str(&format!(
            "http-proxy-host = {host}\nhttp-proxy-port = {port}\n"
        ));
        if let Some((user, password)) = &config.proxy_auth {
            // 프록시 암호도 svn이 이 칸으로만 받는다(0600, 세션을 닫을 때 지운다 — 한계)
            let password = std::str::from_utf8(&password.0).map_err(|_| SvnError::ConfigInvalid)?;
            if !plain(user, b"_@\\") || password.is_empty() || password.contains(['\n', '\r', '\0'])
            {
                return Err(SvnError::ConfigInvalid);
            }
            text.push_str(&format!(
                "http-proxy-username = {user}\nhttp-proxy-password = {password}\n"
            ));
        }
        if !config.proxy_exceptions.is_empty() {
            if !config
                .proxy_exceptions
                .iter()
                .all(|value| plain(value, b"*:[]"))
            {
                return Err(SvnError::ConfigInvalid);
            }
            text.push_str(&format!(
                "http-proxy-exceptions = {}\n",
                config.proxy_exceptions.join(",")
            ));
        }
    }
    Ok(text)
}

impl Workdir {
    /// `ssh_target`은 svn+ssh 세션의 실제 호스트·포트(터널 줄에 넣는다)
    fn create(config: &Config, ssh_target: Option<(&str, u16)>) -> Result<Self, SvnError> {
        let base = std::env::temp_dir();
        for _ in 0..1000 {
            let number = WORKDIR_NUMBER.fetch_add(1, Ordering::SeqCst);
            let path = base.join(format!("cremore-svn-{}-{number}", std::process::id()));
            match private_dir(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(SvnError::Unavailable),
            }
            let dir = Self { path };
            let servers = servers_text(&dir.path, config)?;
            for (index, pem) in config.ca_pems.iter().enumerate() {
                if pem.trim().is_empty() {
                    return Err(SvnError::ConfigInvalid);
                }
                private_file(&dir.path.join(format!("ca-{index}.pem")), pem)
                    .map_err(|_| SvnError::Unavailable)?;
            }
            private_file(&dir.path.join("servers"), &servers).map_err(|_| SvnError::Unavailable)?;
            // 시스템 암호 저장소(gnome-keyring·kwallet 등)를 쓰지 않는다
            let mut settings = String::from("[auth]\npassword-stores =\n");
            if let Some((cert, _)) = &config.client_cert {
                private_bytes(&dir.path.join("client.p12"), &cert.0)?;
            }
            if let Some(ssh) = &config.ssh {
                let (host, port) = ssh_target.ok_or(SvnError::ConfigInvalid)?;
                settings.push_str(&tunnel_text(&dir.path, ssh, host, port)?);
                match (&ssh.password, &ssh.askpass) {
                    (Some(password), Some(python)) if ssh.key.0.is_empty() => {
                        if password.0.is_empty()
                            || password.0.iter().any(|byte| b"\n\r\0".contains(byte))
                        {
                            return Err(SvnError::ConfigInvalid);
                        }
                        let helper = askpass_text(&dir.path, python)?;
                        private_bytes(&dir.path.join("ssh-password"), &password.0)?;
                        private_program(&dir.path.join("askpass"), &helper)?;
                    }
                    (None, None) => private_bytes(&dir.path.join("ssh-key"), &ssh.key.0)?,
                    _ => return Err(SvnError::ConfigInvalid),
                }
            }
            if let Some(kerberos) = &config.kerberos {
                if kerberos.krb5_conf.contains('\0') || !plain(&kerberos.principal, b"_@/") {
                    return Err(SvnError::ConfigInvalid);
                }
                private_bytes(&dir.path.join("krb5.keytab"), &kerberos.keytab.0)?;
                private_file(&dir.path.join("krb5.conf"), &kerberos.krb5_conf)
                    .map_err(|_| SvnError::Unavailable)?;
            }
            private_file(&dir.path.join("config"), &settings).map_err(|_| SvnError::Unavailable)?;
            return Ok(dir);
        }
        Err(SvnError::Unavailable)
    }
}

enum Control {
    Eof,
    Kill,
}

/// 띄운 svn 하나. 감시 스레드가 자식을 갖고 기한에 kill한다
struct Running {
    stdout: Option<ChildStdout>,
    control: mpsc::Sender<Control>,
    watcher: thread::JoinHandle<(Option<ExitStatus>, bool)>,
    stderr: thread::JoinHandle<Vec<u8>>,
}

struct Finished {
    success: bool,
    stderr: Vec<u8>,
    timed_out: bool,
}

impl Running {
    fn finish(mut self, kill: bool) -> Finished {
        // stdout을 먼저 닫는다: svn이 더 쓰려 하면 거기서 끝난다
        drop(self.stdout.take());
        let _ = self
            .control
            .send(if kill { Control::Kill } else { Control::Eof });
        let (status, timed_out) = self.watcher.join().unwrap_or((None, false));
        let stderr = self.stderr.join().unwrap_or_default();
        Finished {
            success: status.is_some_and(|status| status.success()),
            stderr,
            timed_out,
        }
    }
}

fn watch(
    mut child: Child,
    seconds: u64,
    control: mpsc::Receiver<Control>,
) -> (Option<ExitStatus>, bool) {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let remaining = deadline.saturating_duration_since(Instant::now());
    match control.recv_timeout(remaining) {
        Ok(Control::Kill) | Err(mpsc::RecvTimeoutError::Disconnected) => {
            stop_tree(&mut child);
            (child.wait().ok(), false)
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            stop_tree(&mut child);
            (child.wait().ok(), true)
        }
        Ok(Control::Eof) => loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    stop_tree(&mut child);
                    return (Some(status), false);
                }
                Err(_) => return (None, false),
                Ok(None) if Instant::now() >= deadline => {
                    stop_tree(&mut child);
                    return (child.wait().ok(), true);
                }
                Ok(None) => thread::sleep(Duration::from_millis(10)),
            }
        },
    }
}

// svn+ssh의 ssh·askpass 후손도 같은 그룹에 둔다. 자식만 kill하면 후손이 stderr pipe를
// 붙잡아 Running::finish의 drain join이 끝나지 않는다.
fn stop_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        if let Ok(group) = i32::try_from(child.id()) {
            // process_group(0)으로 만든 자식 그룹에만 보낸다. Linux/macOS의 SIGKILL=9.
            let _ = unsafe { kill(-group, 9) };
        }
    }
    let _ = child.kill();
}

#[cfg(all(test, unix))]
mod process_group_tests {
    use super::*;

    #[test]
    fn stop_tree_closes_a_descendant_held_pipe() {
        let mut child = Command::new("sh")
            .arg("-c")
            .arg("sleep 3 & wait")
            .process_group(0)
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn shell");
        thread::sleep(Duration::from_millis(100));
        let mut stderr = child.stderr.take().expect("stderr pipe");
        let started = Instant::now();
        stop_tree(&mut child);
        let _ = child.wait();
        let mut output = Vec::new();
        stderr
            .read_to_end(&mut output)
            .expect("descendant pipe closes");
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}

/// cat 하나의 (받은 바이트, 종료 0인지, stderr)
type Catted = (Zeroizing<Vec<u8>>, bool, Vec<u8>);

/// 인자 바이트 상한 안의 묶음 하나 [(경로, 판, 주소)]
type Chunk = Vec<(String, u64, String)>;

struct Core {
    program: PathBuf,
    username: String,
    password: Zeroizing<Vec<u8>>,
    work: Workdir,
    ssl_cert_file: Option<PathBuf>,
    limits: Limits,
    processes: AtomicU64,
    /// 속도 상한의 다음 빈 시각(묶음마다 파일 수만큼 미룬다)
    next_slot: Mutex<Instant>,
    /// Kerberos: (kinit 실행 파일, principal). svn을 처음 띄우기 전에 한 번 티켓을 받는다
    kerberos: Option<(PathBuf, String)>,
    ticket: std::sync::OnceLock<Result<(), SvnError>>,
    /// svn+ssh: svn(과 svn이 띄우는 ssh)에 붙일 계정 대리 라이브러리
    preload: Option<PathBuf>,
    /// svn+ssh 암호 로그인: 설정 폴더의 askpass 도우미(ssh가 svn의 환경에서 물려받는다)
    askpass: Option<PathBuf>,
}

impl Core {
    /// keytab으로 설정 폴더의 티켓 캐시를 채운다(`kinit -k -t <keytab> <principal>` — Heimdal·MIT 둘 다 받는 꼴)
    fn kinit(&self, program: &Path, principal: &str) -> Result<(), SvnError> {
        let dir = &self.work.path;
        let mut child = Command::new(program)
            .env_clear()
            .env("LC_ALL", "C.UTF-8")
            .env("HOME", dir)
            .env("KRB5_CONFIG", dir.join("krb5.conf"))
            .env(
                "KRB5CCNAME",
                format!("FILE:{}", dir.join("ccache").display()),
            )
            .args(["-k", "-t"])
            .arg(dir.join("krb5.keytab"))
            .arg(principal)
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| SvnError::Unavailable)?;
        self.processes.fetch_add(1, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(_)) | Err(_) => return Err(SvnError::KerberosFailed),
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(SvnError::Timeout);
                }
                Ok(None) => thread::sleep(Duration::from_millis(50)),
            }
        }
    }

    /// 속도 상한(`files_per_second`)에 맞춰 파일 `files`개를 받기 전에 기다린다. 스레드가 여럿이어도 합이 상한을 넘지 않는다
    fn pace(&self, files: usize) {
        let rate = self.limits.files_per_second;
        if rate == 0 || files == 0 {
            return;
        }
        let wait = {
            let mut next = self
                .next_slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = Instant::now();
            let start = (*next).max(now);
            *next = start + Duration::from_secs_f64(files as f64 / rate as f64);
            start.saturating_duration_since(now)
        };
        if !wait.is_zero() {
            thread::sleep(wait);
        }
    }

    fn spawn(&self, args: &[String], seconds: u64) -> Result<Running, SvnError> {
        let dir = &self.work.path;
        if let Some((kinit, principal)) = &self.kerberos {
            (*self.ticket.get_or_init(|| self.kinit(kinit, principal)))?;
        }
        let mut command = Command::new(&self.program);
        command
            .env_clear()
            .env("LC_ALL", "C.UTF-8")
            .env("LANG", "C.UTF-8")
            .env("HOME", dir)
            .env("TMPDIR", dir);
        if let Some(file) = &self.ssl_cert_file {
            command.env("SSL_CERT_FILE", file);
        }
        if let Some(helper) = &self.askpass {
            command
                .env("SSH_ASKPASS", helper)
                .env("SSH_ASKPASS_REQUIRE", "force");
        }
        if let Some(library) = &self.preload {
            command.env("LD_PRELOAD", library);
        }
        if self.kerberos.is_some() {
            command.env("KRB5_CONFIG", dir.join("krb5.conf")).env(
                "KRB5CCNAME",
                format!("FILE:{}", dir.join("ccache").display()),
            );
        }
        let (sub, rest) = args.split_first().ok_or(SvnError::Failed)?;
        command
            .arg(sub)
            .args(rest.iter().take_while(|arg| *arg != "--"))
            .arg("--non-interactive")
            .arg("--no-auth-cache")
            .arg("--config-dir")
            .arg(dir);
        // 계정이 없으면(익명·svn+ssh·Kerberos) 계정 인자를 넘기지 않는다
        if !self.username.is_empty() {
            command
                .arg("--username")
                .arg(&self.username)
                .arg("--password-from-stdin");
        }
        command
            .args(rest.iter().skip_while(|arg| *arg != "--"))
            .current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        command.process_group(0);
        let mut child = command.spawn().map_err(|_| SvnError::Unavailable)?;
        self.processes.fetch_add(1, Ordering::SeqCst);
        if let Some(mut stdin) = child.stdin.take() {
            // 암호는 stdin 한 줄로만. 암호가 pipe 버퍼보다 훨씬 작아 막히지 않는다. svn이 먼저 끝나면 쓰기 실패는 버린다
            let mut line = Zeroizing::new(Vec::with_capacity(self.password.len() + 1));
            line.extend_from_slice(&self.password);
            line.push(b'\n');
            let _ = stdin.write_all(&line);
        }
        let stdout = child.stdout.take();
        let mut err = child.stderr.take().ok_or(SvnError::Unavailable)?;
        let keep = self.limits.stderr_bytes;
        let stderr = thread::spawn(move || {
            let mut kept = Vec::new();
            let _ = (&mut err).take(keep).read_to_end(&mut kept);
            let _ = io::copy(&mut err, &mut io::sink());
            kept
        });
        let (control, receiver) = mpsc::channel();
        let watcher = thread::spawn(move || watch(child, seconds, receiver));
        Ok(Running {
            stdout,
            control,
            watcher,
            stderr,
        })
    }

    /// XML을 내는 호출 하나. `parse`가 (값, 끝까지 읽었는지)를 돌려준다. 도중에 멈추면 svn을 kill한다.
    /// 종료가 0이 아니면: `allow_missing`이고 "없는 대상" 경고뿐이면 받고, 아니면 stderr 코드로 고정 오류
    fn xml<T>(
        &self,
        args: &[String],
        seconds: u64,
        scope: Scope,
        allow_missing: bool,
        parse: impl FnOnce(BufReader<Limited<ChildStdout>>) -> Result<(T, bool), SvnError>,
    ) -> Result<(T, Vec<u8>), SvnError> {
        self.xml_within(
            args,
            seconds,
            self.limits.xml_bytes,
            scope,
            allow_missing,
            parse,
        )
    }

    /// `xml`과 같고 출력 바이트 상한을 따로 받는다(흘려 받는 전체 나열)
    fn xml_within<T>(
        &self,
        args: &[String],
        seconds: u64,
        bytes: u64,
        scope: Scope,
        allow_missing: bool,
        parse: impl FnOnce(BufReader<Limited<ChildStdout>>) -> Result<(T, bool), SvnError>,
    ) -> Result<(T, Vec<u8>), SvnError> {
        let mut running = self.spawn(args, seconds)?;
        let exceeded = Arc::new(AtomicBool::new(false));
        let stdout = running.stdout.take().ok_or(SvnError::Unavailable)?;
        let input = BufReader::new(Limited {
            inner: stdout,
            left: bytes,
            exceeded: exceeded.clone(),
        });
        let parsed = parse(input);
        let stopped = matches!(parsed, Ok((_, false)));
        let finished = running.finish(stopped || parsed.is_err());
        if finished.timed_out {
            return Err(SvnError::Timeout);
        }
        if exceeded.load(Ordering::SeqCst) {
            return Err(SvnError::OutputLimit);
        }
        if stopped {
            return parsed.map(|(value, _)| (value, finished.stderr));
        }
        if !finished.success {
            let codes = stderr_codes(&finished.stderr);
            if allow_missing
                && only_missing(&codes)
                && let Ok((value, _)) = parsed
            {
                return Ok((value, finished.stderr));
            }
            return Err(failure(&finished.stderr, &codes, scope));
        }
        parsed.map(|(value, _)| (value, finished.stderr))
    }

    /// `cat` 하나: 받은 바이트(상한 `limit`), 종료 0인지, stderr
    fn cat(&self, urls: &[String], limit: u64) -> Result<Catted, SvnError> {
        let mut args = vec![
            "cat".to_owned(),
            "--ignore-keywords".to_owned(),
            "--".to_owned(),
        ];
        args.extend(urls.iter().cloned());
        let mut running = self.spawn(&args, self.limits.call_seconds)?;
        let stdout = running.stdout.take().ok_or(SvnError::Unavailable)?;
        // 상한을 넘는 출력은 어긋난 것이다(크기대로 자르므로). 한 바이트 더 받아 넘침을 안다
        // 버퍼를 미리 잡아 늘리지 않는다(늘릴 때 버린 옛 버퍼는 지워지지 않는다)
        let capacity = usize::try_from(limit)
            .unwrap_or(usize::MAX)
            .saturating_add(1)
            .min(1 << 30);
        let mut data = Zeroizing::new(Vec::with_capacity(capacity));
        let read = stdout.take(limit + 1).read_to_end(&mut data);
        let finished = running.finish(read.is_err() || data.len() as u64 > limit);
        if finished.timed_out {
            return Err(SvnError::Timeout);
        }
        Ok((data, finished.success && read.is_ok(), finished.stderr))
    }
}

/// 파일 하나 다시 받기. 실행을 멈출 오류만 Err, 나머지는 받지 못한 줄
fn fetch_one(core: &Core, item: &Item) -> Result<Row, SvnError> {
    let (data, success, stderr) = core.cat(std::slice::from_ref(&item.url), item.size)?;
    if success && data.len() as u64 == item.size {
        return Ok(Row {
            path: item.path.clone(),
            peg: item.peg,
            data: Some(data),
            code: None,
        });
    }
    let error = failure(&stderr, &stderr_codes(&stderr), Scope::Path);
    if !success && error.stops_run() {
        return Err(error);
    }
    Ok(coded(&item.path, item.peg, FILE_UNREADABLE))
}

/// 묶음 하나: 한 번에 받고 나눈 뒤, 어긋난 파일은 하나씩 다시 받는다
fn fetch_batch(core: &Core, items: &[Item]) -> Result<Vec<Row>, SvnError> {
    core.pace(items.len());
    let urls: Vec<String> = items.iter().map(|item| item.url.clone()).collect();
    let total: u64 = items.iter().map(|item| item.size).sum();
    let (data, success, stderr) = core.cat(&urls, total)?;
    let error = failure(&stderr, &stderr_codes(&stderr), Scope::Path);
    if !success && data.is_empty() && error.stops_run() {
        return Err(error);
    }
    let split = split_output(items, data.len(), success, &stderr);
    let mut rows: Vec<(usize, Row)> = Vec::with_capacity(items.len());
    for (index, range) in &split.files {
        let item = &items[*index];
        rows.push((
            *index,
            Row {
                path: item.path.clone(),
                peg: item.peg,
                data: Some(Zeroizing::new(data[range.clone()].to_vec())),
                code: None,
            },
        ));
    }
    drop(data);
    for &index in &split.unreadable {
        rows.push((
            index,
            coded(&items[index].path, items[index].peg, FILE_UNREADABLE),
        ));
    }
    // 한계: 되받기는 이 묶음을 맡은 스레드에서 차례로 한다(경로 권한으로 막힌 파일은 나열에서 보통 숨겨져 드물다)
    for &index in &split.refetch {
        rows.push((index, fetch_one(core, &items[index])?));
    }
    rows.sort_by_key(|(index, _)| *index);
    Ok(rows.into_iter().map(|(_, row)| row).collect())
}

type BatchResult = Result<Vec<Row>, SvnError>;

/// 묶음 읽기 반복자. 묶음은 `parallel`개 스레드가 차례로 나눠 맡고(스레드 k는 k, k+n, …), 내보내는 순서는 묶음 순서다.
/// 스레드마다 다 받은 묶음 하나만 들고 기다리므로 메모리는 대략 `parallel × batch_bytes`다
pub struct ReadRows {
    queue: VecDeque<Row>,
    receivers: Vec<mpsc::Receiver<BatchResult>>,
    next: usize,
    total: usize,
    done: bool,
    cancel: Arc<AtomicBool>,
}

impl Iterator for ReadRows {
    type Item = Result<Row, SvnError>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(row) = self.queue.pop_front() {
                return Some(Ok(row));
            }
            if self.done || self.next >= self.total {
                return None;
            }
            let worker = self.next % self.receivers.len();
            self.next += 1;
            match self.receivers[worker].recv() {
                Ok(Ok(rows)) => self.queue.extend(rows),
                Ok(Err(error)) => {
                    self.done = true;
                    self.cancel.store(true, Ordering::SeqCst);
                    return Some(Err(error));
                }
                Err(_) => {
                    self.done = true;
                    return Some(Err(SvnError::Failed));
                }
            }
        }
    }
}

impl Drop for ReadRows {
    fn drop(&mut self) {
        // 다 읽지 않고 놓으면 다음 묶음을 시작하지 않는다(받는 쪽이 사라져 기다리던 스레드도 끝난다)
        self.cancel.store(true, Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------- 전체 나열 임시 파일

/// 정렬 덩어리 하나의 파일 수. 나열은 이만큼씩 메모리에서 정렬해 임시 파일에 쓰고 마지막에 합친다(메모리는 파일 수와 무관)
pub const RUN_ENTRIES: usize = 1 << 18;

/// 경로의 64비트 지문(한 실행 안에서만 견준다)
fn fingerprint(path: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::hash::DefaultHasher::new();
    path.hash(&mut hasher);
    hasher.finish()
}

/// 나열한 파일 경로의 지문 집합(정렬 배열 — 파일당 8바이트). 지운 파일을 확인할 때 그 경로가 나열에 있었는지만 본다.
/// 한계: 지문이 겹치면 없는 경로를 있다고 본다(파일 100만 개에서 약 10^-13)
#[derive(Debug, Clone, Default)]
pub struct PathSet(Vec<u64>);

impl PathSet {
    pub fn contains(&self, path: &str) -> bool {
        self.0.binary_search(&fingerprint(path)).is_ok()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn write_record(out: &mut impl Write, path: &str, size: u64) -> io::Result<()> {
    let length = u32::try_from(path.len()).map_err(|_| io::Error::other("path"))?;
    out.write_all(&length.to_le_bytes())?;
    out.write_all(path.as_bytes())?;
    out.write_all(&size.to_le_bytes())
}

fn read_record(input: &mut impl Read) -> io::Result<Option<(String, u64)>> {
    let mut length = [0u8; 4];
    match input.read_exact(&mut length) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let mut path = vec![0u8; u32::from_le_bytes(length) as usize];
    input.read_exact(&mut path)?;
    let mut size = [0u8; 8];
    input.read_exact(&mut size)?;
    let path = String::from_utf8(path).map_err(|_| io::Error::other("utf8"))?;
    Ok(Some((path, u64::from_le_bytes(size))))
}

/// 나열을 덩어리마다 정렬해 임시 파일(0600)에 쓰는 쪽
pub struct RunWriter {
    dir: PathBuf,
    stem: String,
    runs: Vec<PathBuf>,
    buffer: Vec<(String, u64)>,
    prints: Vec<u64>,
    count: u64,
}

impl RunWriter {
    pub fn new(dir: &Path, stem: &str) -> Self {
        Self {
            dir: dir.to_owned(),
            stem: stem.to_owned(),
            runs: Vec::new(),
            buffer: Vec::new(),
            prints: Vec::new(),
            count: 0,
        }
    }

    /// 쓴 파일 수(겹친 경로 포함)
    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn push(&mut self, path: String, size: u64) -> io::Result<()> {
        self.prints.push(fingerprint(&path));
        self.buffer.push((path, size));
        self.count += 1;
        if self.buffer.len() >= RUN_ENTRIES {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        self.buffer.sort_unstable();
        self.buffer.dedup_by(|a, b| a.0 == b.0);
        let path = self.dir.join(format!("{}-{}", self.stem, self.runs.len()));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        // 파일을 먼저 적어 두어 쓰다 실패해도 지운다
        self.runs.push(path.clone());
        let mut out = io::BufWriter::new(options.open(&path)?);
        for (name, size) in self.buffer.drain(..) {
            write_record(&mut out, &name, size)?;
        }
        out.flush()
    }

    /// 남은 덩어리를 쓰고 합쳐 읽는 쪽과 지문 집합을 돌려준다
    pub fn finish(mut self) -> io::Result<(SpoolReader, PathSet)> {
        self.flush()?;
        let mut prints = std::mem::take(&mut self.prints);
        prints.sort_unstable();
        prints.dedup();
        let runs = std::mem::take(&mut self.runs);
        Ok((SpoolReader::open(runs)?, PathSet(prints)))
    }
}

impl Drop for RunWriter {
    fn drop(&mut self) {
        // 끝내지 못하고 놓으면 쓴 덩어리를 지운다(끝낸 덩어리는 SpoolReader가 맡는다)
        for path in &self.runs {
            let _ = fs::remove_file(path);
        }
    }
}

/// 정렬한 덩어리들을 경로 순서(UTF-8 바이트 순서 = 유니코드 코드 포인트 순서)로 합쳐 읽는 쪽. 같은 경로는 한 번만 낸다
pub struct SpoolReader {
    paths: Vec<PathBuf>,
    runs: Vec<io::BufReader<fs::File>>,
    heap: std::collections::BinaryHeap<std::cmp::Reverse<(String, u64, usize)>>,
    last: Option<String>,
}

impl SpoolReader {
    fn open(paths: Vec<PathBuf>) -> io::Result<Self> {
        let mut reader = Self {
            paths,
            runs: Vec::new(),
            heap: std::collections::BinaryHeap::new(),
            last: None,
        };
        for index in 0..reader.paths.len() {
            let mut run =
                io::BufReader::with_capacity(64 << 10, fs::File::open(&reader.paths[index])?);
            if let Some((path, size)) = read_record(&mut run)? {
                reader.heap.push(std::cmp::Reverse((path, size, index)));
            }
            reader.runs.push(run);
        }
        Ok(reader)
    }

    /// 다음 (경로, 크기), 다 읽었으면 None
    pub fn next_file(&mut self) -> io::Result<Option<(String, u64)>> {
        while let Some(std::cmp::Reverse((path, size, run))) = self.heap.pop() {
            if let Some((next, next_size)) = read_record(&mut self.runs[run])? {
                self.heap.push(std::cmp::Reverse((next, next_size, run)));
            }
            if self.last.as_deref() == Some(path.as_str()) {
                continue;
            }
            self.last = Some(path.clone());
            return Ok(Some((path, size)));
        }
        Ok(None)
    }
}

impl Drop for SpoolReader {
    fn drop(&mut self) {
        self.runs.clear();
        for path in &self.paths {
            let _ = fs::remove_file(path);
        }
    }
}

/// 흘려 받은 전체 나열: 파일을 경로 순서로 읽는 쪽, 지문 집합, 완전한지
pub struct Spool {
    reader: SpoolReader,
    paths: Arc<PathSet>,
    /// 끝까지 나열했는지(파일 수 상한에서 멈추지 않았는지)
    pub complete: bool,
    /// "없는 대상" 경고가 난 대상
    pub missing: Vec<String>,
    /// 나열한 파일 수
    pub files: u64,
    // 임시 파일이 든 설정 폴더를 읽는 동안 살려 둔다
    _core: Arc<Core>,
}

impl Spool {
    /// 다음 파일 `limit`개까지(경로 순서)
    pub fn take(&mut self, limit: usize) -> Result<Vec<(String, u64)>, SvnError> {
        let mut out = Vec::with_capacity(limit.min(1 << 16));
        while out.len() < limit {
            match self
                .reader
                .next_file()
                .map_err(|_| SvnError::WorkdirFailed)?
            {
                Some(file) => out.push(file),
                None => break,
            }
        }
        Ok(out)
    }

    pub fn path_set(&self) -> Arc<PathSet> {
        self.paths.clone()
    }
}

static SPOOL_NUMBER: AtomicU64 = AtomicU64::new(0);

/// ssh-keyscan이 묻는 서버 호스트 키 종류(OpenSSH 기본은 보안 키·실험 종류까지 연결마다 하나씩 더 묻는다)
pub const HOST_KEY_TYPES: &str = "rsa,ecdsa,ed25519";

/// svn+ssh 서버가 내놓는 호스트 키(`ssh-keyscan -T <초> -t rsa,ecdsa,ed25519 -p <포트> -- <호스트>` — 로그인하지 않는다,
/// 종류마다 연결 하나). `<종류> <base64>` 줄들.
/// 받은 것을 그대로 믿지 않는다: 부르는 쪽이 지문을 보이고 관리자가 확인한 것만 고정한다
pub fn host_keys(
    program: &Path,
    host: &str,
    port: u16,
    seconds: u64,
) -> Result<Vec<String>, SvnError> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.is_empty() || !plain(bare, b":") || port == 0 {
        return Err(SvnError::UrlInvalid);
    }
    let child = Command::new(program)
        .env_clear()
        .env("LC_ALL", "C.UTF-8")
        .args([
            "-T",
            &seconds.to_string(),
            "-t",
            HOST_KEY_TYPES,
            "-p",
            &port.to_string(),
            "--",
            bare,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| SvnError::Unavailable)?;
    let output = child.wait_with_output().map_err(|_| SvnError::Failed)?;
    let mut keys: Vec<String> = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if line.starts_with('#') || parts.len() != 3 {
            continue;
        }
        let valid = plain(parts[1], b"@")
            && parts[2]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b));
        let key = format!("{} {}", parts[1], parts[2]);
        if valid && !keys.contains(&key) {
            keys.push(key);
        }
    }
    if keys.is_empty() {
        return Err(SvnError::ConnectFailed);
    }
    Ok(keys)
}

/// 흘려 읽는 나열을 임시 파일로 받는 쪽. 대상 하나의 처음 항목은 둘째 항목이 오거나 대상이 끝날 때까지 잡아 둔다:
/// 항목이 하나뿐이고 대상과 같은 이름의 파일이면 대상이 파일인지 디렉터리인지 나중에 가린다
struct SpoolSink {
    writer: RunWriter,
    max: u64,
    failed: bool,
    target: Option<usize>,
    seen: usize,
    held: Option<Entry>,
    ambiguous: Vec<(String, Entry)>,
}

impl SpoolSink {
    /// 파일 하나를 쓴다. 상한에 닿았거나 쓰지 못했으면 거짓
    fn put(&mut self, entry: Entry) -> bool {
        if entry.kind != "file" {
            return true;
        }
        if self.writer.count() >= self.max {
            return false;
        }
        if self
            .writer
            .push(entry.path, entry.size.unwrap_or(0))
            .is_err()
        {
            self.failed = true;
            return false;
        }
        true
    }

    /// 지금 대상을 끝낸다(잡아 둔 항목을 쓰거나 가릴 목록에)
    fn close_group(&mut self, targets: &[String]) -> bool {
        let Some(entry) = self.held.take() else {
            return true;
        };
        let target = &targets[self.target.unwrap_or_default()];
        if self.seen == 1
            && !target.is_empty()
            && entry.kind == "file"
            && entry.path == join(target, basename(target))
        {
            if self
                .writer
                .count()
                .saturating_add(self.ambiguous.len() as u64)
                >= self.max
            {
                return false;
            }
            self.ambiguous.push((target.clone(), entry));
            return true;
        }
        self.put(entry)
    }

    fn event(&mut self, targets: &[String], event: ListEvent) -> bool {
        match event {
            ListEvent::Group(index) => {
                let ok = self.close_group(targets);
                (self.target, self.seen) = (Some(index), 0);
                ok
            }
            ListEvent::Entry(_, entry) => {
                self.seen += 1;
                if self.seen == 1 {
                    self.held = Some(entry);
                    return true;
                }
                let first = self.held.take();
                first.is_none_or(|first| self.put(first)) && self.put(entry)
            }
        }
    }
}

/// svn 세션 하나(계정·설정 폴더). 여러 스레드가 함께 쓸 수 있다
pub struct Session {
    core: Arc<Core>,
    root: String,
}

/// 나열 결과
#[derive(Debug, Clone, Default)]
pub struct Listing {
    pub entries: Vec<Entry>,
    /// 상한 안에서 끝까지 나열했는지
    pub complete: bool,
    /// "없는 대상" 경고가 난 대상
    pub missing: Vec<String>,
}

/// 대상마다의 나열(대상 차례 — 항목 상한에서 멈췄으면 거기까지)
#[derive(Debug, Default)]
struct Grouped {
    groups: Vec<Vec<Entry>>,
    complete: bool,
    missing: Vec<String>,
}

/// 계정 모양: 사용자 이름·암호가 둘 다 비면 로그인 없이(익명·svn+ssh·Kerberos — svn에 계정 인자를 넘기지 않는다)
fn valid_account(username: &str, password: &[u8]) -> bool {
    (username.is_empty() && password.is_empty())
        || ((1..=256).contains(&username.len())
            && username.bytes().all(|byte| byte.is_ascii_graphic())
            && (1..=1024).contains(&password.len())
            && !password
                .iter()
                .any(|byte| matches!(byte, b'\r' | b'\n' | 0)))
}

/// svn+ssh 주소의 실제 호스트(IPv6는 대괄호 없이)와 포트(없으면 22)
fn ssh_target(url: &str) -> Result<(&str, u16), SvnError> {
    let rest = url
        .strip_prefix("svn+ssh://")
        .ok_or(SvnError::ConfigInvalid)?;
    let authority = &rest[..rest.find('/').unwrap_or(rest.len())];
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (host, after) = inner.split_once(']').ok_or(SvnError::UrlInvalid)?;
        (host, after.strip_prefix(':'))
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = match port {
        None => 22,
        Some(text) => text
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0 && text.bytes().all(|b| b.is_ascii_digit()))
            .ok_or(SvnError::UrlInvalid)?,
    };
    let bracketed = authority.starts_with('[');
    if host.is_empty() || !plain(host, b":") || (host.contains(':') && !bracketed) {
        return Err(SvnError::UrlInvalid);
    }
    Ok((host, port))
}

impl Session {
    /// 설정 폴더를 만들고 세션을 연다(아직 svn을 띄우지 않는다)
    pub fn open(
        program: PathBuf,
        url: &str,
        username: &str,
        password: Vec<u8>,
        config: &Config,
        limits: Limits,
    ) -> Result<Self, SvnError> {
        let password = Zeroizing::new(password);
        if !valid_account(username, &password) {
            return Err(SvnError::ConfigInvalid);
        }
        encode_url(url, "", "HEAD")?;
        if let Some(file) = &config.ssl_cert_file
            && !file.is_absolute()
        {
            return Err(SvnError::ConfigInvalid);
        }
        let limits = Limits {
            batch_files: limits.batch_files.max(1),
            parallel: limits.parallel.clamp(1, 8),
            ..limits
        };
        let preload = config
            .ssh
            .as_ref()
            .and_then(|ssh| ssh.account_library.clone());
        if preload
            .as_ref()
            .is_some_and(|library| !library.is_absolute())
        {
            return Err(SvnError::ConfigInvalid);
        }
        let ssh_target = config.ssh.as_ref().map(|_| ssh_target(url)).transpose()?;
        let work = Workdir::create(config, ssh_target)?;
        if let Some(ssh) = &config.ssh {
            let mut lines = String::new();
            for key in &ssh.host_keys {
                if key.split(' ').count() != 2 || key.contains(['\n', '\r', '\0']) {
                    return Err(SvnError::ConfigInvalid);
                }
                lines.push_str(&format!("{HOST_KEY_ALIAS} {key}\n"));
            }
            private_file(&work.path.join("known_hosts"), &lines)
                .map_err(|_| SvnError::Unavailable)?;
        }
        let askpass = config
            .ssh
            .as_ref()
            .filter(|ssh| ssh.password.is_some())
            .map(|_| work.path.join("askpass"));
        Ok(Self {
            core: Arc::new(Core {
                program,
                username: username.to_owned(),
                password,
                ssl_cert_file: config.ssl_cert_file.clone(),
                kerberos: config
                    .kerberos
                    .as_ref()
                    .map(|kerberos| (kerberos.kinit.clone(), kerberos.principal.clone())),
                ticket: std::sync::OnceLock::new(),
                preload,
                askpass,
                work,
                limits,
                processes: AtomicU64::new(0),
                next_slot: Mutex::new(Instant::now()),
            }),
            root: url.to_owned(),
        })
    }

    /// 지금까지 띄운 svn 수
    pub fn processes(&self) -> u64 {
        self.core.processes.load(Ordering::SeqCst)
    }

    /// 설정 폴더 위치(시험이 지워졌는지 본다)
    pub fn config_dir(&self) -> PathBuf {
        self.core.work.path.clone()
    }

    /// 주소 하나의 정보(그 주소의 머리 판)
    pub fn info(&self, url: &str) -> Result<Info, SvnError> {
        self.info_at(url, "", "HEAD", Scope::Session)
    }

    fn info_at(&self, url: &str, rel: &str, peg: &str, scope: Scope) -> Result<Info, SvnError> {
        let target = encode_url(url, rel, peg)?;
        let args = ["info", "--xml", "--", &target].map(str::to_owned);
        self.core
            .xml(
                &args,
                self.core.limits.call_seconds,
                scope,
                false,
                |input| parse_info(input).map(|info| (info, true)),
            )
            .map(|(info, _)| info)
    }

    /// 세션 저장소 안 경로들의 나열(판 `peg`). 재귀가 아니면 깊이 empty(정확 경로 — 파일만 나온다)
    pub fn list(&self, paths: &[String], peg: u64, recursive: bool) -> Result<Listing, SvnError> {
        let items: Vec<(String, u64)> = paths.iter().map(|path| (path.clone(), peg)).collect();
        let grouped = self.list_for(&items, recursive, self.core.limits.call_seconds)?;
        Ok(Listing {
            entries: grouped.groups.into_iter().flatten().collect(),
            complete: grouped.complete,
            missing: grouped.missing,
        })
    }

    /// 디렉터리 `path` 바로 아래 디렉터리의 저장소 안 경로(판 `peg`, svn이 내는 차례, `max`개까지 — 넘으면 거기서 멈추고
    /// (경로들, true)). 검사 범위 화면이 폴더 나무를 한 단계씩 펼칠 때 쓴다(파일은 내지 않는다)
    pub fn folders(
        &self,
        path: &str,
        peg: u64,
        max: usize,
    ) -> Result<(Vec<String>, bool), SvnError> {
        let url = encode_url(&self.root, path, &peg.to_string())?;
        let args: Vec<String> = ["list", "--xml", "--depth", "immediates", "--", &url]
            .map(str::to_owned)
            .to_vec();
        let targets = vec![path.to_owned()];
        let (mut names, mut more) = (Vec::new(), false);
        self.core.xml(
            &args,
            self.core.limits.call_seconds,
            Scope::Path,
            false,
            |input| {
                // 바로 아래 항목의 이름은 대상 아래 상대 경로와 같다(재귀 나열의 경로 잇기를 그대로 쓴다)
                let finished = stream_list(input, &targets, true, |event| {
                    if let ListEvent::Entry(_, entry) = event
                        && entry.kind == "dir"
                    {
                        if names.len() == max {
                            more = true;
                            return Ok(false);
                        }
                        names.push(entry.path);
                    }
                    Ok(true)
                })?;
                Ok(((), finished))
            },
        )?;
        Ok((names, more))
    }

    /// 판 `peg`의 저장소 전체 `svn:externals` 정의 [(디렉터리, 정의 글)] — `propget -R`(정의는 `list_entries`개까지)
    pub fn externals(&self, peg: u64) -> Result<Vec<(String, String)>, SvnError> {
        let target = encode_url(&self.root, "", &peg.to_string())?;
        let args: Vec<String> = ["propget", "svn:externals", "-R", "--xml", "--", &target]
            .map(str::to_owned)
            .to_vec();
        let max = self.core.limits.list_entries;
        self.core
            .xml(
                &args,
                self.core.limits.call_seconds,
                Scope::Path,
                false,
                |input| Ok((parse_externals(input, &self.root, max)?, true)),
            )
            .map(|(found, _)| found)
    }

    /// 대상마다 자기 판의 깊이 empty 나열(이력 검사 — 판마다 다른 파일). 대상 차례로 그 항목, 없으면 None
    pub fn list_at(&self, items: &[(String, u64)]) -> Result<Vec<Option<Entry>>, SvnError> {
        let grouped = self.list_for(items, false, self.core.limits.call_seconds)?;
        let mut out: Vec<Option<Entry>> = grouped
            .groups
            .into_iter()
            .map(|group| group.into_iter().next())
            .collect();
        out.resize(items.len(), None);
        Ok(out)
    }

    /// (경로, 판) 대상들을 인자 바이트 상한 안의 묶음으로 나눈다 [(경로, 판, 주소)]
    fn chunks(&self, items: &[(String, u64)]) -> Result<Vec<Chunk>, SvnError> {
        let mut chunks: Vec<Chunk> = vec![Vec::new()];
        let mut argv = 0usize;
        for (path, peg) in items {
            let url = encode_url(&self.root, path, &peg.to_string())?;
            if argv + url.len() + 1 > self.core.limits.argv_bytes
                && !chunks[chunks.len() - 1].is_empty()
            {
                chunks.push(Vec::new());
                argv = 0;
            }
            argv += url.len() + 1;
            let last = chunks.len() - 1;
            chunks[last].push((path.clone(), *peg, url));
        }
        chunks.retain(|chunk| !chunk.is_empty());
        Ok(chunks)
    }

    /// 경로들 아래 파일 전부를 판 `peg`에서 흘려 나열해 경로 순서의 임시 파일로(메모리는 파일 수와 무관).
    /// 파일 하나를 대상으로 넣으면 그 파일 하나다(같은 이름의 파일 하나만 든 디렉터리와는 대상의 종류로 가린다)
    pub fn spool(&self, paths: &[String], peg: u64) -> Result<Spool, SvnError> {
        let limits = &self.core.limits;
        let stem = format!("list-{}", SPOOL_NUMBER.fetch_add(1, Ordering::SeqCst));
        let items: Vec<(String, u64)> = paths.iter().map(|path| (path.clone(), peg)).collect();
        let mut sink = SpoolSink {
            writer: RunWriter::new(&self.core.work.path, &stem),
            max: limits.spool_entries,
            failed: false,
            target: None,
            seen: 0,
            held: None,
            ambiguous: Vec::new(),
        };
        let (mut complete, mut missing) = (true, Vec::new());
        let bytes = limits
            .spool_entries
            .saturating_mul(4 << 10)
            .min(limits.spool_xml_bytes);
        for chunk in self.chunks(&items)? {
            let targets: Vec<String> = chunk.iter().map(|(path, ..)| path.clone()).collect();
            let mut args: Vec<String> = ["list", "--xml", "-R", "--"].map(str::to_owned).to_vec();
            args.extend(chunk.into_iter().map(|(.., url)| url));
            let result = self.core.xml_within(
                &args,
                limits.list_seconds,
                bytes,
                Scope::Path,
                true,
                |input| {
                    let finished = stream_list(input, &targets, true, |event| {
                        Ok(sink.event(&targets, event))
                    })? && sink.close_group(&targets);
                    Ok((finished, finished))
                },
            );
            if sink.failed {
                return Err(SvnError::WorkdirFailed);
            }
            let (finished, stderr) = result?;
            let warned = missing_paths(&stderr);
            missing.extend(
                targets
                    .iter()
                    .filter(|target| {
                        warned
                            .iter()
                            .any(|path| path.trim_start_matches('/') == target.as_str())
                    })
                    .cloned(),
            );
            if !finished {
                complete = false;
                break;
            }
        }
        for (target, mut entry) in std::mem::take(&mut sink.ambiguous) {
            if self
                .info_at(&self.root, &target, &peg.to_string(), Scope::Path)?
                .kind
                == "file"
            {
                entry.path = target;
            }
            if !sink.put(entry) {
                if sink.failed {
                    return Err(SvnError::WorkdirFailed);
                }
                complete = false;
                break;
            }
        }
        let files = sink.writer.count();
        let (reader, paths) = sink.writer.finish().map_err(|_| SvnError::WorkdirFailed)?;
        Ok(Spool {
            reader,
            paths: Arc::new(paths),
            complete,
            missing,
            files,
            _core: self.core.clone(),
        })
    }

    /// (경로, 판) 대상들의 나열. 인자 바이트 상한 안에서 나눠 부르고, 항목 상한에서 멈춘다
    fn list_for(
        &self,
        items: &[(String, u64)],
        recursive: bool,
        seconds: u64,
    ) -> Result<Grouped, SvnError> {
        let limits = &self.core.limits;
        let mut grouped = Grouped {
            complete: true,
            ..Grouped::default()
        };
        let mut count = 0usize;
        for chunk in self.chunks(items)? {
            let targets: Vec<String> = chunk.iter().map(|(path, ..)| path.clone()).collect();
            let pegs: Vec<u64> = chunk.iter().map(|(_, peg, _)| *peg).collect();
            let mut args: Vec<String> = vec!["list".into(), "--xml".into()];
            if recursive {
                args.push("-R".into());
            } else {
                args.extend(["--depth".into(), "empty".into()]);
            }
            args.push("--".into());
            args.extend(chunk.into_iter().map(|(.., url)| url));
            let left = limits.list_entries.saturating_sub(count);
            let ((groups, complete), stderr) =
                self.core.xml(&args, seconds, Scope::Path, true, |input| {
                    let (groups, complete) = parse_list(input, &targets, recursive, left)?;
                    Ok(((groups, complete), complete))
                })?;
            let warned = missing_paths(&stderr);
            for ((target, peg), mut group) in targets.iter().zip(&pegs).zip(groups) {
                if warned
                    .iter()
                    .any(|path| path.trim_start_matches('/') == target)
                {
                    grouped.missing.push(target.clone());
                }
                // 파일 하나를 재귀로 나열하면 이름이 그 파일 이름이다. 같은 이름의 파일 하나만 든 디렉터리와 구별하려고
                // 그때만 대상의 종류를 묻는다
                if recursive
                    && !target.is_empty()
                    && group.len() == 1
                    && group[0].kind == "file"
                    && group[0].path == join(target, basename(target))
                    && self
                        .info_at(&self.root, target, &peg.to_string(), Scope::Path)?
                        .kind
                        == "file"
                {
                    group[0].path = target.clone();
                }
                count += group.len();
                grouped.groups.push(group);
            }
            if !complete {
                grouped.complete = false;
                break;
            }
        }
        Ok(grouped)
    }

    /// 판 `from`부터 `to`까지의 로그(오래된 판부터 `limit`개까지 — 메시지는 받지 않는다). 대상은 저장소 루트@`to`
    pub fn log(&self, from: u64, to: u64, limit: usize) -> Result<Vec<LogEntry>, SvnError> {
        if from == 0 || from > to || limit == 0 || limit > self.core.limits.log_entries {
            return Err(SvnError::ConfigInvalid);
        }
        let target = encode_url(&self.root, "", &to.to_string())?;
        let args: Vec<String> = [
            "log",
            "--xml",
            "-v",
            "-q",
            "-r",
            &format!("{from}:{to}"),
            "--limit",
            &limit.to_string(),
            "--",
            &target,
        ]
        .map(str::to_owned)
        .to_vec();
        self.core
            .xml(
                &args,
                self.core.limits.call_seconds,
                Scope::Path,
                false,
                |input| parse_log_entries(input, limit),
            )
            .map(|(entries, _)| entries)
    }

    /// 증분: 커서 뒤 바뀐 파일. 시간 상한은 세션 상한
    pub fn changes(
        &self,
        cursor: &str,
        include: Vec<String>,
        exclude: Vec<String>,
        max_paths: usize,
    ) -> Result<ChangeSet, SvnError> {
        let seconds = self.core.limits.call_seconds;
        let info = self.info_at(&self.root, "", "HEAD", Scope::Session)?;
        let head = format!("{}:{}", info.uuid, info.head);
        let from = match cursor_step(cursor, &info.uuid, info.head) {
            CursorStep::Done(answer) => return Ok(answer),
            CursorStep::Log(from) => from,
        };
        let peg = info.head.to_string();
        let target = encode_url(&self.root, "", &peg)?;
        let max_entries = self.core.limits.log_entries;
        let args: Vec<String> = [
            "log",
            "--xml",
            "-v",
            "-q",
            "-r",
            &format!("{from}:{}", info.head),
            "--limit",
            &(max_entries + 1).to_string(),
            "--",
            &target,
        ]
        .map(str::to_owned)
        .to_vec();
        let mut picker = PathPicker::new(include, exclude, max_paths);
        let (finished, _) = self.core.xml(&args, seconds, Scope::Path, false, |input| {
            let (_, finished) = parse_log(input, max_entries, |change| picker.add(change))?;
            Ok((finished, finished))
        })?;
        if !finished && picker.stopped().is_none() {
            return Ok(ChangeSet {
                head,
                paths: None,
                reason: Some(REASON_LOG_LIMIT),
                ..ChangeSet::default()
            });
        }
        // 펼친 나열이 상한을 넘으면(OutputLimit) 경로를 모르는 것으로 둔다
        let picked = picker.finish(|dir| {
            let grouped = self.list_for(&[(dir.to_owned(), info.head)], true, seconds)?;
            if !grouped.complete {
                return Err(SvnError::OutputLimit);
            }
            Ok(grouped
                .groups
                .into_iter()
                .flatten()
                .filter(|entry| entry.kind == "file")
                .map(|entry| entry.path)
                .collect())
        });
        let (paths, removals, reason) = match picked {
            Err(SvnError::OutputLimit) => (None, false, Some(REASON_LOG_LIMIT)),
            other => other?,
        };
        Ok(ChangeSet {
            head,
            paths,
            removals,
            rewritten: false,
            reason,
        })
    }

    /// 묶음 읽기. 크기 상한·미디어 이름 줄을 먼저 내고, 그다음 묶음 순서대로 파일 줄을 낸다
    pub fn read(
        &self,
        files: &[(String, u64, u64)],
        max_bytes: u64,
        skip_suffixes: &[String],
    ) -> Result<ReadRows, SvnError> {
        let limits = self.core.limits;
        let (early, batches) = plan_read(&self.root, files, max_bytes, skip_suffixes, &limits)?;
        let total = batches.len();
        let workers = limits.parallel.min(total.max(1));
        let batches = Arc::new(batches);
        let cancel = Arc::new(AtomicBool::new(false));
        let mut receivers = Vec::with_capacity(workers);
        for worker in 0..workers {
            // 주고받기(버퍼 0): 다 받은 묶음 하나를 넘길 때까지 다음 묶음을 시작하지 않는다
            let (sender, receiver) = mpsc::sync_channel::<BatchResult>(0);
            receivers.push(receiver);
            let (core, batches, cancel) = (self.core.clone(), batches.clone(), cancel.clone());
            thread::spawn(move || {
                for index in (worker..batches.len()).step_by(workers) {
                    if cancel.load(Ordering::SeqCst) {
                        break;
                    }
                    let result = fetch_batch(&core, &batches[index]);
                    let failed = result.is_err();
                    if sender.send(result).is_err() || failed {
                        break;
                    }
                }
            });
        }
        Ok(ReadRows {
            queue: early.into(),
            receivers,
            next: 0,
            total,
            done: false,
            cancel,
        })
    }
}

// 한계: EOL은 저장소에 담긴 형태로 받는다. svn:eol-style=native는 Linux에서 LF라 나열 크기와 같다(수집기가 Windows에서
// 돌면 다시 봐야 한다).
// 한계: https(mod_dav_svn) 서버는 keep-alive 연결 하나로 `GET <주소>?p=<판>`을 보내면 더 빠를 수 있다. 재 보니 느릴 때만
// 검토한다.

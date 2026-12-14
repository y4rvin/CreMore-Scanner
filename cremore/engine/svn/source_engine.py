"""Subversion 콘텐츠 소스 모듈: 저장소 하나를 읽기 전용 계정으로 검사(범위 화면 항목·수집기 조립·증분·자격증명 확인)"""

import ipaddress
import re
import unicodedata
from datetime import timedelta
from urllib.parse import unquote, urlsplit

from cremore.config import SVN_HISTORY_AMOUNTS, TRIGGER_HISTORY_INTERVAL
from cremore.engine.source.source_contract_model import SOURCE_CONTRACTS

_CONTRACT = SOURCE_CONTRACTS["svn"]

PROVIDER = _CONTRACT.provider
SOURCE_TYPE = _CONTRACT.source_type
JOB_KINDS = _CONTRACT.job_kinds
RESOURCE_TYPES = _CONTRACT.resource_types
SCOPE_KIND = _CONTRACT.scope_kind
FILTERS = ()
CAPABILITY_ORDER = 4
TOKEN_AUTH = _CONTRACT.token_auth
# 머리 판의 전체 나열이 사라진 경로를 확인한다(지운 파일: 정확 경로 재검사는 없음으로, 끝까지 나열한 전체 읽기는 노출을 거둔다)
CONFIRMS_REMOVALS = True
# 이력 검사: 1판부터 머리까지 판마다 바뀐 파일을 그 판으로(따라잡은 뒤에는 이 간격마다 새 판만). 밀려 있으면 쉬지 않고 다음
# 작업자 회차에 잇는다(판은 다시 쓰이지 않아 한 실행씩 끝까지 나아간다)
HISTORY_INTERVAL = TRIGGER_HISTORY_INTERVAL
HISTORY_CONTINUE_AFTER = timedelta(0)
# 예산·시간으로 멈춘 전체 검사를 경로 커서(start_after — 수집기가 경로 순서로 내보낸다)에서 잇는다
RESUMABLE = True
# 발견 맥락: svn 호출마다 범위·예산을 다시 확인한다(HTTP 클라이언트를 쓰지 않는다)
CONTEXT_CHECK_SCOPE = True
REVOCATION_GUIDANCE = None
# 검사 범위 화면의 폴더 나무가 한 번에 받는 하위 폴더 수(넘으면 "더 있음")
FOLDERS_MAX = 2000
CAPABILITY = {"id": "svn", "name": "Subversion", "command": "svn", "kind": "BATCH",
    "description": "Files of one Subversion repository at its latest revision and in earlier revisions, read with the svn client (read-only account).",
    "credential_env": [], "external_credential_env": [], "profile_runnable": False, "requires_compatibility": False}
# 받는 주소 꼴과 기본 포트. http://는 연결 설정이 평문을 허락했을 때만 쓴다(access.plain_http), svn+ssh는 어느 포트든(터널이
# 주소의 호스트·포트를 ssh에 따로 준다), file://은 작업자에 붙인 폴더(SVN_FILE_ROOTS 아래)만
DEFAULT_PORTS = {"svn": 3690, "https": 443, "http": 80, "svn+ssh": 22}
# 사내 짧은 이름(svnserver)도 받는다: 점은 선택
_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")
_INVALID = "svn connection requires a repository 'url' (svn://, https://, http://, svn+ssh:// or file://)"


def _host(parts) -> str:
    """주소의 호스트 표준 꼴(이름·IPv4는 소문자 그대로, IPv6은 '[압축 꼴]'), 받지 않는 호스트면 빈 값"""
    host = (parts.hostname or "").lower()
    if not parts.netloc.startswith("["):
        return host if _HOST.fullmatch(host) else ""
    if "%" in host:  # 영역 ID는 받지 않는다
        return ""
    try:
        return f"[{ipaddress.IPv6Address(host).compressed}]"
    except ValueError:
        return ""


def canonical_url(url) -> str:
    """
    저장소 주소의 표준 꼴: scheme·호스트 소문자, 기본 포트(svn 3690·https 443)와 끝 '/'를 뺀다, 경로는 디코드한 꼴

    svn://·https://만, 사용자 정보·질의·조각·제어 문자·'.'·'..' 조각·인코딩한 '/'는 받지 않는다(ValueError)

    Examples:
        canonical_url("HTTPS://SVN.Example.local:443/svn/my%20game/") -> "https://svn.example.local/svn/my game"
        canonical_url("svn://[FD00::0001]:3691/x") -> "svn://[fd00::1]:3691/x"
    """
    text = str(url or "").strip()
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        raise ValueError(_INVALID) from None
    raw_path = parts.path
    local = parts.scheme == "file"
    host = "" if local else _host(parts)
    if ((parts.scheme not in DEFAULT_PORTS and not local) or port == 0 or "@" in parts.netloc or parts.query
            or parts.fragment or "?" in text or "#" in text or (not host and not local) or (local and parts.netloc)
            or re.search(r"%(2f|00)", raw_path, re.IGNORECASE)):
        raise ValueError(_INVALID)
    path = unquote(raw_path).rstrip("/")
    segments = path.split("/")[1:]
    if any(not part or part in (".", "..") or any(not ch.isprintable() for ch in part) for part in segments):
        raise ValueError(_INVALID)
    if local:
        if not segments:
            raise ValueError(_INVALID)
        return f"file://{path}"
    netloc = host if port in (None, DEFAULT_PORTS[parts.scheme]) else f"{host}:{port}"
    return f"{parts.scheme}://{netloc}{path}"


def _nfc(value: str) -> str:
    return unicodedata.normalize("NFC", value)


def scope_allows(location: str, paths, excluded) -> bool:
    """
    승인 범위(paths·excluded_paths)가 저장소 경로를 받아들이는지. 한글의 NFC·NFD를 같게 본다(맥에서 올린 파일 이름은 NFD일 수 있고
    콘솔에서 넣은 범위는 NFC다). 읽기 주소·노출 위치는 저장소에 든 그대로 쓴다

    한계: 범위 경로 자체는 svn 나열의 대상으로 그대로 넘긴다 — 저장소의 디렉터리 이름과 꼴이 다르면 그 범위는 찾지 못한다.

    Examples:
        scope_allows("trunk/한글/a.txt"(NFD), ["trunk/한글"](NFC), []) -> True
    """
    from cremore.engine.collector.collector_base_engine import path_under

    location, paths, excluded = _nfc(location), [_nfc(p) for p in paths or []], [_nfc(p) for p in excluded or []]
    return not path_under(location, excluded) and (not paths or path_under(location, paths))


def _both_forms(paths) -> list[str]:
    """경로마다 NFC·NFD 두 꼴(Rust 증분의 펼치기 겹침 판단 — 넓혀도 최종 거르기는 scope_allows가 한다)"""
    return list(dict.fromkeys(form for path in paths or [] for form in (_nfc(path), unicodedata.normalize("NFD", path))))


def instance(url) -> str:
    """주소의 서버 'scheme://host[:port]'(노출 위치를 서버마다 나눈다)"""
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


# 연결 설정(config.options)의 칸과 받는 값. 기본값과 같은 칸은 저장하지 않는다(기본은 지금 동작 — 탐지가 줄지 않는다)
_OPTIONS = {
    "max_file_mib": lambda v: type(v) is int and 1 <= v <= 4096,
    "parallel": lambda v: type(v) is int and 1 <= v <= 8,
    "files_per_second": lambda v: type(v) is int and 1 <= v <= 1_000_000,
    "history_amount": lambda v: v in SVN_HISTORY_AMOUNTS,
    # svn:externals 따라가기(같은 서버, 기본 끔 — 켜면 찾는 것이 는다)
    "externals": lambda v: v is True,
}


_FINGERPRINT = re.compile(r"(?:[0-9a-f]{64}|SHA256:[A-Za-z0-9+/]{43})")
_HOST_PORT = re.compile(r"[A-Za-z0-9.-]{1,253}:[0-9]{1,5}")
# 연결이 서버에 닿는 방법(config.access — 공개 값, 연결 확인에서 관리자가 확인한 것): 평문 http 허락, 고정한 회사 CA(지문 또는
# 올린 PEM), 고정한 svn+ssh 서버 키 지문, 이 연결의 송신 프록시, Kerberos KDC, file://의 접근 규칙 계정
_ACCESS = {
    "plain_http": lambda v: v is True,
    "ca_fingerprint": lambda v: isinstance(v, str) and bool(re.fullmatch(r"[0-9a-f]{64}", v)),
    "ca_pem": lambda v: isinstance(v, str) and len(v) <= 16384 and "-----BEGIN CERTIFICATE-----" in v,
    "ssh_fingerprint": lambda v: isinstance(v, str) and v.startswith("SHA256:") and bool(_FINGERPRINT.fullmatch(v)),
    "proxy": lambda v: isinstance(v, str) and bool(_HOST_PORT.fullmatch(v)),
    "kdc": lambda v: isinstance(v, str) and bool(re.fullmatch(r"[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?", v)),
    # file://: 이 계정이 저장소의 svnserve 접근 규칙으로 읽을 수 있는 경로만(없으면 모든 경로)
    "file_user": lambda v: isinstance(v, str) and bool(re.fullmatch(r"[\x21-\x7e]{1,256}", v)),
}


def options_of(cfg) -> dict:
    """연결 설정의 고른 값(없으면 빈 값 — 모두 기본)"""
    return dict((cfg or {}).get("options") or {})


def access_of(cfg) -> dict:
    """연결이 서버에 닿는 방법(없으면 빈 값)"""
    return dict((cfg or {}).get("access") or {})


def validate_config(cfg):
    """
    소스 설정 확인: url(저장소 루트 주소, 표준 꼴로 바꾼다), 선택 options(연결 설정 — 동시 읽기 수·속도 상한·크기 상한·예전 판
    한 번에 읽는 양·svn:externals)와 access(평문 http 허락·회사 CA·svn+ssh 서버 키 지문·송신 프록시·KDC). http://는 평문을
    허락했을 때만. 아니면 ValueError. 지운 칸 options.history(예전 판 검사 끄기)는 저장된 옛 값이어도 버린다 — 예전 판은 늘 검사한다

    Returns:
        dict: {"url": 표준 꼴 주소} (+ {"options": 고른 값}, {"access": 닿는 방법} — 있는 칸만)
    """
    if not isinstance(cfg, dict) or set(cfg) - {"url", "options", "access"} or "url" not in cfg:
        raise ValueError(_INVALID)
    options, access = cfg.get("options") or {}, cfg.get("access") or {}
    if isinstance(options, dict):
        options = {key: value for key, value in options.items() if key != "history"}
    if not isinstance(options, dict) or set(options) - set(_OPTIONS) or not all(_OPTIONS[k](v) for k, v in options.items()):
        raise ValueError("svn connection options are not valid")
    if not isinstance(access, dict) or set(access) - set(_ACCESS) or not all(_ACCESS[k](v) for k, v in access.items()):
        raise ValueError("svn connection access is not valid")
    url = canonical_url(cfg["url"])
    if url.startswith("http://") and not access.get("plain_http"):
        raise ValueError("svn http:// needs plain_http")
    if access.get("file_user") and not url.startswith("file://"):
        raise ValueError("svn file_user is for file:// only")
    return {"url": url, **({"options": options} if options else {}), **({"access": access} if access else {})}


def onboarding_coordinate(cfg):
    """소스의 안정 좌표는 저장소 주소뿐이다(연결 설정을 바꿔도 같은 소스·이력을 잇는다)"""
    return {"url": cfg["url"]}


def job_payload(cfg):
    """검사 작업 payload: url·instance(+ 연결 설정 options·access)"""
    options, access = options_of(cfg), access_of(cfg)
    return {"url": cfg["url"], "instance": instance(cfg["url"]), **({"options": options} if options else {}),
            **({"access": access} if access else {})}


def job_kind(cfg):
    """작업 종류(늘 'svn')"""
    return "svn"


def scope_ref(cfg):
    """설정의 범위 문자열(저장소 주소)"""
    return cfg.get("url", "")


def build_collector(job, payload, *, s3_client_factory=None, http_client_factory=None, max_object_bytes=None):
    """범위 없는 옛 작업은 받지 않는다(늘 CollectorError SCOPE_APPROVAL_REQUIRED) — 범위 승인 작업은 build_root가 만든다"""
    from cremore.engine.collector.collector_base_engine import CollectorError

    raise CollectorError("SCOPE_APPROVAL_REQUIRED")


def build_root(job, payload, root, *, s3_client_factory=None, http_client_factory=None,
               max_object_bytes=None, request_budget=None):
    """
    범위 root 하나(저장소와 그 안의 경로 범위)의 수집기. 목적지는 연결 설정의 주소뿐이다

    Args:
        job: 검사 작업
        payload: 자격증명이 풀린 작업 payload (url·instance·username·password)
        root: 범위 root (provider_resource_id = 저장소 주소, ref, paths, excluded_paths, exact_paths)
        max_object_bytes: 객체 크기 한도
        request_budget: 공통 요청 예산

    Returns:
        SvnCollector: 수집기
    """
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.source.collector_builder_engine import object_limit
    from cremore.engine.svn import session_engine
    from cremore.engine.svn.repository_collector_sync import SvnCollector

    if root.get("provider_resource_id") != payload.get("url"):
        raise CollectorError("OUT_OF_CONNECTION_SCOPE", "repository")
    if root.get("ref") not in ("", None, "HEAD"):
        raise CollectorError("OUT_OF_CONNECTION_SCOPE", "ref")
    options = options_of(payload)
    limit = object_limit(max_object_bytes)
    if options.get("max_file_mib"):  # 연결 설정의 크기 상한은 설치 상한보다 크게 하지 못한다
        limit = min(limit, options["max_file_mib"] << 20)
    common = {"url": payload["url"], "instance": payload["instance"], "paths": root.get("paths") or [],
              "excluded_paths": root.get("excluded_paths") or [], "max_object_bytes": limit,
              "request_budget": request_budget, "readable": session_engine.file_access(payload)}
    if payload.get("scan_mode") == "HISTORY":
        # 이력 검사: 예전 판을 루트 상태의 진행에서 잇는다
        from cremore.engine.svn.history_collector_sync import SvnHistoryCollector

        revisions, files = SVN_HISTORY_AMOUNTS[options.get("history_amount") or "500"]
        return SvnHistoryCollector(session_engine.open_session(payload), history_state=root.get("history_state"),
                                   seconds=(payload.get("budgets") or {}).get("seconds"), revisions_per_run=revisions,
                                   files_per_run=files, **common)
    # 한계: 묶음 파일 수는 설치 기본(500)으로 어림한다 — 설치의 SVN_CAT_*를 크게 올리면 묶음 사이에 조금 쉰다
    externals = (lambda url: session_engine.open_session(payload, url=url)) if options.get("externals") else None
    return SvnCollector(session_engine.open_session(payload), exact_paths=root.get("exact_paths"),
                        start_after=root.get("start_after") or "", failed_keys=root.get("failed_keys"),
                        read_chunk=500 * int(options.get("parallel") or 2) * 4, open_external=externals, **common)


def changes_since(payload, root, cursor, *, http_client=None, request_budget):
    """
    변경 피드: 커서(`<uuid>:<판>`, 지난번에 본 머리) 뒤 `svn log -v`의 바뀐 파일 (cremore.service.change_feed_service)

    처음(커서 없음)은 머리만 돌려준다. 저장소 UUID가 바뀌었거나 머리가 커서보다 뒤면 다시 쓰인 것(기준선부터), 디렉터리를 지웠거나
    바꿨거나·로그가 상한을 넘으면 경로를 모른다(루트 전체). 복사한 디렉터리는 범위와 겹칠 때만 펼친다. 최종 범위 거르기는 부르는 쪽이
    다시 한다.

    Args:
        payload: 자격증명이 풀린 작업 payload (url·username·password)
        root: 범위 root (provider_resource_id = 저장소 주소, paths, excluded_paths)
        cursor: 지난 확인의 커서 (처음이면 빈 값)
        request_budget: 공통 요청 예산 (띄운 svn 수만큼 쓴다)

    Returns:
        Changes: 새 커서와 바뀐 경로

    Raises:
        CollectorError: 연결·인증·권한 고정 코드(커서는 그대로, 다음 확인에 다시 묻는다)
    """
    from cremore.engine.collector.change_contract_engine import Changes
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.scanning.trigger_contract_model import MAX_EVENT_KEYS
    from cremore.engine.svn import session_engine
    from cremore.engine.svn.repository_collector_sync import call

    if root.get("provider_resource_id") != payload.get("url"):
        raise CollectorError("OUT_OF_CONNECTION_SCOPE", "repository")
    session = session_engine.open_session(payload, feed=True)
    try:
        head, paths, removals, rewritten, reason = call(session.changes, cursor or "", _both_forms(root.get("paths")),
                                                        _both_forms(root.get("excluded_paths")), MAX_EVENT_KEYS)
        spent = int(session.processes)
    finally:
        session.close()
    # 한계: 예산은 svn을 띄운 뒤에 그 수만큼 쓴다
    for _ in range(spent):
        request_budget.consume()
    return Changes(head=head, paths=None if paths is None else list(paths), rewritten=bool(rewritten), reason=reason,
                   removals=bool(removals))


def list_resources(payload, kind, cid, *, s3_client=None, http_client=None, now, request_budget, **_):
    """
    범위 화면의 저장소 항목(연결의 저장소 하나). payload에 ``folders``가 있으면 대신 ``path`` 폴더 바로 아래 폴더(검사 범위 화면의
    폴더 나무 한 단계 — 카탈로그 항목이 아니다, worker가 작업 결과로만 남긴다)

    Returns:
        tuple: ([리소스], 'COMPLETE'), 폴더면 ([{"path": 저장소 안 경로}], FOLDERS_MAX개를 넘으면 'PARTIAL')
    """
    from cremore.engine.svn import session_engine
    from cremore.engine.svn.repository_collector_sync import call, catalog_resources

    session = session_engine.open_session(payload)
    try:
        for _ in range(2):  # info·나열
            request_budget.consume()
        if payload.get("folders") is True:
            _url, _root, _uuid, head, *_ = call(session.info, payload["url"])
            paths, more = call(session.folders, str(payload.get("path") or ""), head, FOLDERS_MAX)
            return [{"path": path} for path in paths], "PARTIAL" if more else "COMPLETE"
        return catalog_resources(session, payload["url"], payload["instance"], kind, cid, now)
    finally:
        session.close()


def check_credential(payload, **_):
    """
    연결 자격증명 확인: 저장소 주소의 info 한 번

    Returns:
        CredentialCheck: ACTIVE(저장소 주소), REJECTED(로그인 실패) 또는 INDETERMINATE(그 밖의 고정 코드)
    """
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.collector.credential_result_model import (
        ACTIVE,
        INDETERMINATE,
        REJECTED,
        CredentialCheck,
    )
    from cremore.engine.svn import session_engine
    from cremore.engine.svn.repository_collector_sync import call

    try:
        session = session_engine.open_session(payload)
    except CollectorError as exc:
        return CredentialCheck(INDETERMINATE, error=exc.code)
    try:
        call(session.info, payload["url"])
    except CollectorError as exc:
        return CredentialCheck(REJECTED if exc.code == "SVN_AUTH_FAILED" else INDETERMINATE, error=exc.code)
    finally:
        session.close()
    return CredentialCheck(ACTIVE, owner=payload["url"])


_CONTEXT_STATUS = {"SVN_NOT_FOUND": "NOT_FOUND", "SVN_ACCESS_DENIED": "FORBIDDEN"}


def exposure_context(payload, location, *, http_client=None, members=True, check_scope=None):
    """
    발견 맥락: 노출 파일을 그 판에서 마지막으로 바꾼 커밋의 작성자·시각(깊이 empty 나열 한 번). CODEOWNERS·접근 권한은 없다
    (svn 클라이언트로 authz를 읽을 수 없다)

    Args:
        payload: 자격증명이 풀린 작업 payload (url·username·password)
        location: 노출 위치 (repository = 저장소 주소, path, version = 이력 노출이면 그 판)
        members: 접근 권한도 읽을지(읽지 않는다 — 있는 칸만 맞춘다)
        check_scope: svn을 띄우기 전마다 부를 범위·예산 확인

    Returns:
        dict: {"codeowners": {"status": "UNSUPPORTED"}, "author": {"status", "login", "at", "revision"}} — 작성자 상태는
            OBSERVED·NOT_FOUND·FORBIDDEN·UNAVAILABLE

    Raises:
        ValueError: 위치가 연결의 저장소가 아니면 OUT_OF_CONNECTION_SCOPE
    """
    from cremore.engine.collector.collector_base_engine import CollectorError
    from cremore.engine.svn import session_engine
    from cremore.engine.svn.repository_collector_sync import call

    if location.get("repository") != payload.get("url"):
        raise ValueError("OUT_OF_CONNECTION_SCOPE")
    check = check_scope if callable(check_scope) else (lambda: None)
    out = {"codeowners": {"status": "UNSUPPORTED"}}
    session = session_engine.open_session(payload)
    try:
        version = str(location.get("version") or "")
        if version.isdecimal():
            peg = int(version)
        else:
            check()
            peg = int(call(session.info, payload["url"])[3])
        check()
        rows = list(call(session.list, [location["path"]], peg, False))
    except CollectorError as exc:
        return {**out, "author": {"status": _CONTEXT_STATUS.get(exc.code, "UNAVAILABLE")}}
    finally:
        session.close()
    if not rows:
        return {**out, "author": {"status": "NOT_FOUND"}}
    _path, _kind, _size, last_rev, author, date = rows[0]
    return {**out, "author": {"status": "OBSERVED", "login": author or None, "at": date or None, "revision": str(last_rev)}}

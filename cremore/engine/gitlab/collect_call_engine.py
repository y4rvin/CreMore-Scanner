"""
회사 GitLab 연결의 수집 토큰으로 발급 목록·저장소 노출 검사 쪽 호출 전부(COLLECT_CALLS)와 그 HTTP를 보내는 하나뿐인 함수(send)

수집 토큰은 연결 하나에 하나다(최상위 그룹마다 역할을 받은 계정의 PAT, 관리자가 아니어도 된다 — scope read_api). 연결 설정 쪽
호출은 read_call_engine의 목록이고, 작업자의 발급 목록 수집(토큰 감사 이벤트 포함)·저장소 노출 검사(변경 피드 포함)와 그 권한 확인만
이 함수로 보낸다. 발급 자격으로는 이 목록을 부르지 않는다. 목록 밖의 메서드·경로는 요청을 만들기 전에 거절하고
(ReadCallError GITLAB_COLLECT_CALL_NOT_LISTED — 부른 코드의 잘못이다), 리디렉션을 따르지 않는다. 호출을 더해야 하면 COLLECT_CALLS에
읽기 줄(GET, 본문 없는 머리만이면 HEAD)을 더하고 그 까닭을 주석에 적는다. /api/v4 밖의 호출은 예전 커밋 pack 받기 하나다(git_url —
같은 연결 주소의 저장소 git 주소, 읽기 upload-pack만).

일부러 넣지 않는 것:
- CI/CD 변수 목록(/projects/:id/variables, /groups/:id/variables, /admin/ci/variables)과 Pipeline 변수 — 응답에 값이 들어 있다. 받은 뒤
  버리는 것도 "값을 읽지 않는다"가 아니다.
- 인스턴스 관리자 API(/admin/…, 모든 개인 토큰 목록 /personal_access_tokens, 모든 배포 토큰 /deploy_tokens) — 인스턴스 전체 목록이라
  그룹마다의 수집이 받으면 다른 그룹의 봇 토큰까지 섞인다(인스턴스 범위의 수집이 생길 때 더한다).
- 찾은 토큰을 확인하는 호출 — 그 토큰의 GitLab 마지막 사용 시각이 바뀐다.

값이 든 응답의 예외는 하나다: 관리자가 그 연결에서 '토큰 값 읽기'를 승인했을 때만(기본 꺼짐) 파이프라인 트리거 목록·러너 등록 토큰
(runners_token)·오류 추적 클라이언트 키를 읽고, 값은 메모리에서 설치 키 지문으로만 바꾼다(원문은 저장·기록하지 않는다 —
inventory_sync.VALUE_LISTS). 승인하지 않은 연결은 이 호출을 하지 않는다.

한계: 이 목록은 CreMore가 그 토큰으로 무엇을 부르는가만 고정한다. Owner 토큰 자체의 권한은 GitLab에 그대로 남는다.
"""

from __future__ import annotations

import re

from cremore.config import ONBOARDING_PROBE_RESPONSE_MAX_BYTES
from cremore.engine.gitlab import read_call_engine as read_call
from cremore.engine.gitlab.address_engine import ADDRESS

# 감사 이벤트 API가 읽기를 거절한 까닭(연결 확인 _audit_check와 발급 목록 수집기의 감사 보고가 같이 쓴다 — audit_refusal)
AUDIT_AUTH_FAILED = "GITLAB_AUDIT_EVENTS_AUTH_FAILED"
AUDIT_ACCESS_DENIED = "GITLAB_AUDIT_EVENTS_ACCESS_DENIED"
AUDIT_UNCONFIRMED = "GITLAB_AUDIT_EVENTS_UNCONFIRMED"


def audit_refusal(status: int, owner: bool | None) -> str | None:
    """
    감사 이벤트 API의 401·403·404를 근거가 있는 만큼만 나눈다(상태 코드 하나로 요금제·역할을 단정하지 않는다)

    401 → 그 API의 인증 실패(AUDIT_AUTH_FAILED — 연결 전체의 기능을 거두는 근거가 아니다). 403이고 같은 확인·실행에서 그룹 토큰 목록도
    거절됐다(owner False — 그룹 Owner가 아니라는 근거) → 권한·정책 거절(AUDIT_ACCESS_DENIED). 그 밖의 403(Owner로 확인됐거나 모름)과
    404 → 원인 미확인(AUDIT_UNCONFIRMED — 요금제 미달·대상 없음으로 단정하지 않는다). 요금제 미지원은 그 근거를 확인할 길이 아직 없어
    내지 않는다. 429·5xx·전송 실패는 여기서 나누지 않는다(제한·일시 장애 — 부르는 쪽의 기존 다시 시도)

    Args:
        status: 감사 이벤트 API의 HTTP 상태
        owner: 같은 토큰의 그룹 토큰 목록이 읽혔는가(True), 거절됐는가(False), 모르는가(None)

    Returns:
        str | None: 까닭 코드, 거절이 아니면 None
    """
    if status == 401:
        return AUDIT_AUTH_FAILED
    if status == 403 and owner is False:
        return AUDIT_ACCESS_DENIED
    return AUDIT_UNCONFIRMED if status in (403, 404) else None


_ID = r"[1-9][0-9]{0,18}"
_GROUP = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}"  # 최상위 그룹 경로 또는 숫자 ID — 슬래시·%·?·#이 들어갈 수 없다
# 브랜치 이름이나 커밋 SHA 하나를 통째로 퍼센트 인코딩한 것(quote(…, safe="") — git이 받는 한글·+·@ 이름도, 슬래시는 %2F로만).
# '..'과 인코딩한 '.'(%2E)·제어 문자(%00-%1F·%7F)는 받지 않는다 — 경로를 벗어나지 못한다. 길이는 1,024바이트 이름까지
_REF = r"(?!.*\.\.)(?:[A-Za-z0-9._-]|%(?!2E|[01][0-9A-F]|7F)[0-9A-F]{2}){1,3072}"
_SHA = r"(?:[0-9a-f]{40}|[0-9a-f]{64})"
_FILE = r"(?:[A-Za-z0-9_~-]|%[0-9A-F]{2}){1,12288}"  # 파일 경로 하나를 통째로 퍼센트 인코딩한 것(`/`·`.`도 %2F·%2E — 경로를 벗어나지 못한다)
# 수집용 토큰으로 부르는 호출 전부: (메서드, /api/v4 뒤 경로의 틀 — 질의 문자열 없이 통째로 맞아야 한다)
COLLECT_CALLS = tuple((method, re.compile(path)) for method, path in (
    ("GET", rf"/groups/{_GROUP}"),                 # 그룹 하나(숫자 ID 찾기, 권한 확인)
    ("GET", rf"/namespaces/{_ID}"),                # 최상위 그룹의 요금제(GitLab.com — Free면 그 요금제에 없는 목록을 부르지 않는다)
    ("GET", r"/version"),                          # 자체 운영의 판·요금제(CE·Free면 감사 이벤트를 부르지 않는다)
    ("GET", rf"/groups/{_ID}/projects"),           # 그룹의 프로젝트 목록(하위 그룹 포함)
    ("GET", rf"/groups/{_ID}/access_tokens"),      # 그룹 액세스 토큰 목록(값 없음)
    ("GET", rf"/groups/{_ID}/deploy_tokens"),      # 그룹 배포 토큰 목록(값 없음)
    ("GET", rf"/projects/{_ID}/access_tokens"),    # 프로젝트 액세스 토큰 목록(값 없음)
    ("GET", rf"/projects/{_ID}/deploy_tokens"),    # 프로젝트 배포 토큰 목록(값 없음)
    # 토큰 값 읽기를 승인한 연결만(값은 지문만): 파이프라인 트리거(직접 만든 것만 값 전체), 오류 추적 클라이언트 키(public_key·active).
    # 러너 등록 토큰은 아래 프로젝트 하나·그룹 하나 응답의 runners_token(Owner·관리자에게만)
    ("GET", rf"/projects/{_ID}/triggers"),
    ("GET", rf"/projects/{_ID}/error_tracking/client_keys"),
    ("GET", rf"/groups/{_ID}/manage/personal_access_tokens"),  # 회사 계정의 개인 액세스 토큰(GitLab.com, 값 없음)
    ("GET", rf"/groups/{_ID}/manage/ssh_keys"),    # 회사 계정의 SSH 키(GitLab.com, 공개 키 지문만 — 개인 키는 없다)
    ("GET", rf"/groups/{_ID}/audit_events"),       # 그룹 감사 이벤트(Premium 이상 — 늘 읽는다)
    ("GET", rf"/projects/{_ID}/audit_events"),     # 프로젝트 감사 이벤트(같음)
    # 저장소 노출 검사(콘텐츠 검사 위치 연결): 프로젝트 하나, ref → 커밋 하나, 그 커밋의 트리, blob 원문(SHA로)
    ("GET", rf"/projects/{_ID}"),
    ("GET", rf"/projects/{_ID}/repository/commits/{_REF}"),
    ("GET", rf"/projects/{_ID}/repository/tree"),
    ("GET", rf"/projects/{_ID}/repository/blobs/{_SHA}/raw"),
    # Git LFS 객체(blob이 LFS 포인터일 때만 — 질의 ref는 그 커밋 SHA, lfs=true, 경로는 통째로 퍼센트 인코딩)
    ("GET", rf"/projects/{_ID}/repository/files/{_FILE}/raw"),
    # 지금 내용 검사의 압축 파일(질의 sha로 커밋 고정 — 흘려 읽어 트리의 blob SHA와 맞는 파일만 쓴다, stream)
    ("GET", rf"/projects/{_ID}/repository/archive\.tar\.gz"),
    # 프로젝트 스니펫(목록 — 쪽, 파일 원문 — 스니펫 저장소의 ref·통째로 퍼센트 인코딩한 경로)과 위키(쪽 목록 — 질의 with_content)
    ("GET", rf"/projects/{_ID}/snippets"),
    ("GET", rf"/projects/{_ID}/snippets/{_ID}/files/{_REF}/{_FILE}/raw"),
    ("GET", rf"/projects/{_ID}/wikis"),
    # 변경 피드(바뀐 곳만 다시 검사): 지난 커밋이 아직 있고 조상인지(공통 조상), 두 커밋 사이에 바뀐 파일
    ("GET", rf"/projects/{_ID}/repository/merge_base"),
    ("GET", rf"/projects/{_ID}/repository/compare"),
    # 이력(예전 커밋) 검사: 걸을 브랜치 head, 브랜치의 커밋 목록(쪽), 커밋이 바꾼 파일, 그 커밋의 파일 머리(blob ID만 — 본문 없음),
    # 다시 검사한 이력 노출의 커밋을 담은 브랜치. 커밋 목록은 발견 맥락도 부른다(질의 path·ref_name·per_page=1 — 노출 파일을 마지막으로
    # 바꾼 커밋의 작성자)
    ("GET", rf"/projects/{_ID}/repository/branches"),
    ("GET", rf"/projects/{_ID}/repository/branches/{_REF}"),
    # 이력 검사가 걷는 태그와 태그가 가리키는 커밋(https://docs.gitlab.com/api/tags/)
    ("GET", rf"/projects/{_ID}/repository/tags"),
    ("GET", rf"/projects/{_ID}/repository/commits"),
    ("GET", rf"/projects/{_ID}/repository/commits/{_SHA}/diff"),
    ("GET", rf"/projects/{_ID}/repository/commits/{_SHA}/refs"),
    ("HEAD", rf"/projects/{_ID}/repository/files/{_FILE}"),
    ("GET", r"/personal_access_tokens/self"),      # 이 수집 토큰 자신의 scope(권한 확인의 scope 검사·경고)
))


def send(client, method: str, base: str, token: str, path: str, *, params: dict | None = None,
         timeout: float | None = None, max_response_bytes: int = ONBOARDING_PROBE_RESPONSE_MAX_BYTES, pacer=None):
    """
    목록 안의 수집 호출 하나(pacer를 주면 차례를 기다리고 한도 응답은 기다렸다 다시 보낸다 — read_call_engine.closed_send)

    Args:
        client: HTTP 클라이언트
        method: HTTP 메서드(목록에는 GET과 파일 머리의 HEAD만 있다)
        base: API 기준 주소 'https://<호스트>/api/v4'
        token: 연결의 수집 토큰
        path: /api/v4 뒤의 경로(질의 문자열 없이 — 질의는 params로)
        params: 질의 인자(쪽·필터)
        timeout: 요청 시간 제한(초), 없으면 클라이언트 기본
        max_response_bytes: 응답 본문 상한

    Returns:
        응답 그대로(상태 코드의 뜻은 부르는 쪽이 정한다). 전송 예외도 그대로 올린다

    Raises:
        ReadCallError: GITLAB_COLLECT_CALL_NOT_LISTED — 목록 밖의 메서드·경로·기준 주소(요청을 보내지 않았다)

    Examples:
        send(c, "GET", "https://gitlab.com/api/v4", t, "/groups/1/access_tokens") -> 응답
        send(c, "GET", "https://gitlab.com/api/v4", t, "/projects/1/variables") -> ReadCallError
    """
    return read_call.closed_send(COLLECT_CALLS, "GITLAB_COLLECT_CALL_NOT_LISTED", client, method, base, token, path,
                                 params=params, timeout=timeout, max_response_bytes=max_response_bytes, pacer=pacer)


def stream(base: str, token: str, path: str, params: dict | None = None) -> tuple[str, dict]:
    """목록 안의 받기 하나를 흘려 읽을 (주소, 머리) — 지금 내용 검사의 압축 파일(read_call_engine.closed_stream)"""
    return read_call.closed_stream(COLLECT_CALLS, "GITLAB_COLLECT_CALL_NOT_LISTED", base, token, path, params)


_BASE = re.compile(rf"https?://{ADDRESS}/api/v4")
# 프로젝트 경로(path_with_namespace — 그룹/하위 그룹/프로젝트): GitLab 경로 글자만, '.'·'..' 마디 없음
_SEGMENT = r"(?!\.\.?(?:/|$))[A-Za-z0-9_.-]{1,255}"
_PROJECT_PATH = re.compile(rf"{_SEGMENT}(?:/{_SEGMENT}){{1,20}}")


def git_url(base: str, project_path: str) -> str:
    """
    예전 커밋 pack 받기의 저장소 git 주소: 연결 주소(scheme·호스트·포트·하위 경로 — base에서 /api/v4를 뗀 것) + 프로젝트 경로 + .git.
    이 주소 아래로는 git_pack_engine이 능력 알림(GET info/refs?service=git-upload-pack)과 받기(POST git-upload-pack)만 보낸다
    (쓰기 git-receive-pack은 부르지 않는다). 서버가 주는 http_url_to_repo는 쓰지 않는다 — 토큰이 연결 주소 밖으로 가지 않는다

    Raises:
        ReadCallError: GITLAB_COLLECT_CALL_NOT_LISTED — 기준 주소나 프로젝트 경로가 꼴 밖(요청을 보내지 않았다)

    Examples:
        git_url("https://corp.example:8443/gitlab/api/v4", "acme/team/api") -> "https://corp.example:8443/gitlab/acme/team/api.git"
        git_url("https://gitlab.com/api/v4", "acme/../x") -> ReadCallError
    """
    if not _BASE.fullmatch(base) or not isinstance(project_path, str) or not _PROJECT_PATH.fullmatch(project_path):
        raise read_call.ReadCallError("GITLAB_COLLECT_CALL_NOT_LISTED")
    return base.removesuffix("/api/v4") + "/" + project_path + ".git"

"""
GitLab 개인·프로젝트·그룹 액세스 토큰 확인

토큰을 ``PRIVATE-TOKEN`` 머리글에 실어 그 토큰 자신의 정보(``GET /api/v4/personal_access_tokens/self``)를 한 번 읽는다.
권한 목록·만료일·활성·폐기 여부가 나온다. 회전(``self/rotate``)은 부르지 않는다.

1. 호스트: GitLab 소스에서 찾은 토큰이면 그 소스의 주소(회사가 등록한 연결 — 하위 경로에 설치한 GitLab이면
   https://<호스트>/<하위 경로>/api/v4로 묻는다). 다른 곳에서 찾았으면 자체 GitLab 연결이
   없을 때만 gitlab.com — 있으면 어느 서버의 토큰인지 몰라 묻지 않는다. 느슨한 본문 규칙(사용자 지정 접두)의 토큰은 GitLab
   소스에서 찾았을 때만
2. 200: 폐기면 무효, 활성이 아니면 만료, 아니면 유효(권한·만료·사용자 ID). 401은 무효
한계: 프로젝트·그룹 토큰도 봇 사용자의 PAT라 같은 경로로 읽힐 것으로 본다(문서에 따로 적혀 있지 않다)

문서: https://docs.gitlab.com/api/personal_access_tokens/
"""

from __future__ import annotations

import re
import secrets
import urllib.parse
import zlib

from cremore.engine.detection.paired_verifier_engine import _fake_code as fake_code
from cremore.engine.detection.paired_verifier_engine import _fake_code_read as fake_code_read
from cremore.engine.detection.service_check_engine import (
    Reply,
    Request,
    ServiceCheck,
    json_value,
    register_checks,
    result,
)
from cremore.engine.detection.verifier_engine import VerificationState, VerifierConfig, register
from cremore.engine.gitlab.address_engine import ADDRESS_RE

PUBLIC_HOST = "gitlab.com"
DOC = "https://docs.gitlab.com/api/personal_access_tokens/"
_PAT = re.compile(r"glpat-[A-Za-z0-9_.-]{8,600}")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_ID = re.compile(r"[1-9][0-9]{0,18}")


def _source_host(context: dict) -> str:
    """
    GitLab 소스에서 찾은 토큰이면 그 소스의 주소, 아니면 ''

    주소는 수집기가 등록한 연결에서 옮겨 적은 값(호스트[:포트][/하위 경로] — 하위 경로에 설치한 GitLab이면 그 경로까지)이다.
    하위 경로는 대소문자를 가리므로 바꾸지 않는다
    """
    authority, slash, path = str(context.get("source_instance") or "").partition("/")
    host = authority.lower() + slash + path
    return host if context.get("source_type") == "gitlab" and ADDRESS_RE.fullmatch(host) else ""


def _request(source_only: bool):
    """토큰 자신의 정보 요청 (호스트를 정할 수 없으면 그 까닭의 결과)"""
    def build(secret: str, context: dict, config: VerifierConfig):
        if not _PAT.fullmatch(secret):
            return result(VerificationState.UNSUPPORTED, "GITLAB_TOKEN_KIND")
        host = _source_host(context)
        if not host:
            if source_only or any(h not in ("", PUBLIC_HOST) for h in config.known_gitlab_hosts):
                return result(VerificationState.UNSUPPORTED, "GITLAB_ISSUER_HOST_UNCONFIRMED")
            host = PUBLIC_HOST
        return Request("GET", f"https://{host}/api/v4/personal_access_tokens/self", {"PRIVATE-TOKEN": secret})
    return build


def _read(reply: Reply):
    """토큰 정보를 상태와 권한·만료로"""
    host = _source_host(reply.context) or PUBLIC_HOST
    if reply.status == 401:
        return result(VerificationState.REJECTED, "HTTP_401", host=host)
    if reply.status != 200 or not isinstance(reply.data, dict):
        return result(VerificationState.INDETERMINATE, f"HTTP_{reply.status}", host=host)
    data = reply.data
    if data.get("revoked") is True:
        return result(VerificationState.REJECTED, "GITLAB_TOKEN_REVOKED", host=host)
    expires = json_value(data, "expires_at")
    token_id = json_value(data, "id")
    facts = {"scopes": json_value(data, "scopes"), "owner_id": json_value(data, "user_id"), "owner_kind": "gitlab_user",
             "expires_at": expires if _DATE.fullmatch(expires) else "", "host": host,
             # 토큰 자신의 ID: 발급 목록(액세스 토큰 표의 같은 ID)과 맞춘다
             "token_id": token_id if _ID.fullmatch(token_id) else ""}
    if data.get("active") is False:
        return result(VerificationState.EXPIRED, "GITLAB_TOKEN_INACTIVE", **facts)
    return result(VerificationState.VERIFIED, **facts)


def gitlab_base(context: dict, config: VerifierConfig) -> str:
    """토큰을 보낼 GitLab 주소(PAT와 같은 규칙), 정할 수 없으면 ''"""
    host = _source_host(context)
    if host:
        return host
    return "" if any(h not in ("", PUBLIC_HOST) for h in config.known_gitlab_hosts) else PUBLIC_HOST


def _token_request(shape: str, method: str, path: str, headers):
    """기본 꺼짐 확인 요청: 토큰 모양이 맞고 주소를 정할 수 있을 때만"""
    pattern = re.compile(shape)

    def build(secret: str, context: dict, config: VerifierConfig):
        if not pattern.fullmatch(secret):
            return result(VerificationState.UNSUPPORTED, "GITLAB_TOKEN_KIND")
        base = gitlab_base(context, config)
        if not base:
            return result(VerificationState.UNSUPPORTED, "GITLAB_ISSUER_HOST_UNCONFIRMED")
        made = headers(secret)
        return Request(method, f"https://{base}{path}{made.get('query', '')}", made.get("headers", {}), made.get("body", b""))
    return build


def _status_read(owner_kind: str, *, reject=(401,), paths: dict | None = None):
    """200 유효(경로표의 사실), reject 무효, 그 밖은 결론 없음"""
    def read(reply: Reply):
        host = _source_host(reply.context) or PUBLIC_HOST
        if reply.status == 200:
            facts = {name: json_value(reply.data, path) for name, path in (paths or {}).items()}
            return result(VerificationState.VERIFIED, owner_kind=owner_kind, host=host, **facts)
        if reply.status in reject:
            return result(VerificationState.REJECTED, f"HTTP_{reply.status}", host=host)
        return result(VerificationState.INDETERMINATE, f"HTTP_{reply.status}", host=host)
    return read


def _session(secret: str) -> dict:
    value = secret.split("=", 1)[-1]
    return {"headers": {"Cookie": "_gitlab_session=" + value, "Accept": "application/json"}}


# 기본 꺼짐(관리자가 '로그인해서 확인'을 켰을 때만): 쓰면 응답에 작업·피드 내용이 섞이거나 그 사용자로 로그인한다.
# 내용은 읽어 버리고 상태만 본다. 러너 토큰(`POST /runners/verify`)은 system_id가 필수라 러너 관리자 기록이 생길 수 있어 넣지 않는다
INTRUSIVE_CHECKS = (
    ServiceCheck("gitlab", ("gitleaks-gitlab-cicd-job-token-v1",), (PUBLIC_HOST,),
                 _token_request(r"glcbt-[0-9a-zA-Z]{1,5}_[0-9a-zA-Z_-]{20}", "GET", "/api/v4/job",
                                lambda secret: {"headers": {"JOB-TOKEN": secret, "Accept": "application/json"}}),
                 _status_read("gitlab_ci_job"), "https://docs.gitlab.com/api/jobs/#get-job-tokens-job",
                 intrusive="응답에 작업·커밋 정보가 섞여 온다(읽어 버린다)"),
    # 피드 토큰은 쿼리 feed_token으로만 받는다(auth_finders.rb find_user_from_feed_token). 틀린·꺼진 토큰과 차단된 사용자는
    # 로그인이 안 된 요청이 되고, Atom은 Devise 탐색 형식이 아니라 로그인 화면으로 돌리지 않고 401을 준다(8_devise.rb
    # navigational_formats, devise_failure.rb — gitlab.com에 가짜 토큰으로 401 확인). 값 바로 뒤가 토큰 글자면(경로
    # 묶음 토큰 glft-<64자>-<ID>·라우팅 토큰의 앞 20자만 잡힘) 401을 무효로 보지 않는다. URL에 토큰이 실려 URL은 기록하지 않는다
    ServiceCheck("gitlab", ("gitleaks-gitlab-feed-token-v1",), (PUBLIC_HOST,),
                 _token_request(r"glft-[0-9A-Za-z_-]{20,64}", "GET", "/dashboard/projects.atom",
                                lambda secret: {"headers": {"Accept": "application/atom+xml"},
                                                "query": "?feed_token=" + urllib.parse.quote(secret, safe="")}),
                 lambda reply: _status_read("gitlab_feed", reject=() if reply.context.get("value_continues") else (401,))(reply),
                 "https://gitlab.com/gitlab-org/gitlab/-/raw/master/lib/gitlab/auth/auth_finders.rb",
                 intrusive="활동 피드를 읽는다(내용은 버린다)"),
    ServiceCheck("gitlab", ("gitleaks-gitlab-session-cookie-v1",), (PUBLIC_HOST,),
                 _token_request(r"(?:_gitlab_session=)?[0-9a-z]{32}", "GET", "/api/v4/user", _session),
                 _status_read("gitlab_user", paths={"owner_id": "id", "owner_name": "username"}),
                 "https://docs.gitlab.com/api/users/#get-the-current-user", intrusive="그 사용자의 세션으로 로그인한다"),
)

# 그룹 SCIM API(내부 API — IdP의 SCIM 연동용, RFC 7644 일부): GET /api/scim/v2/groups/<그룹 경로>/Users. 그룹과 그 그룹의 SAML
# 설정을 먼저 찾고(없으면 404) 토큰이 그 그룹의 SCIM 토큰이 아니면 401(group_scim.rb check_access_to_group!). 무작위 id로 걸러
# 사용자 정보는 오지 않는다. 주소는 같은 파일에 적힌 그룹 SCIM 주소이고, 그 GitLab이 gitlab.com이거나 이 토큰을 찾은 GitLab 소스이거나
# 회사가 등록한 GitLab일 때만 보낸다(검사한 파일 속 다른 주소로는 보내지 않는다)
SCIM_DOC = "https://docs.gitlab.com/development/internal_api/#group-scim-api"
_SCIM_TOKEN = re.compile(r"glsoat-[A-Za-z0-9_-]{20,512}")
# 그룹 SCIM은 최상위 그룹 하나(경로에 / 없음 — namespace 'groups/:group')
_SCIM_GROUP = re.compile(r"[A-Za-z0-9_.%-]{1,255}")


def _scim_request(secret: str, context: dict, config: VerifierConfig):
    """같은 파일의 그룹 SCIM 주소로 무작위 id 사용자 조회 (부를 수 없으면 결론 없음 — 주소가 없거나 허용 GitLab이 아니다)"""
    if not _SCIM_TOKEN.fullmatch(secret):
        return result(VerificationState.UNSUPPORTED, "GITLAB_TOKEN_KIND")
    url = urllib.parse.urlsplit(context.get("gitlab_scim_url") or "")
    root, marker, group = url.path.partition("/api/scim/v2/groups/")
    address = url.netloc.lower() + root.rstrip("/")
    if not marker or not _SCIM_GROUP.fullmatch(group.strip("/")):
        return result(VerificationState.INDETERMINATE, "PAIR_NOT_FOUND")
    allowed = {PUBLIC_HOST, _source_host(context), *(host for host in config.known_gitlab_hosts if host)}
    if url.scheme != "https" or url.username or not ADDRESS_RE.fullmatch(address) or address not in allowed:
        return result(VerificationState.INDETERMINATE, "HOST_NOT_ALLOWED")
    query = urllib.parse.quote(f'id eq "{secrets.token_hex(16)}"', safe="")
    return Request("GET", f"https://{address}/api/scim/v2/groups/{group.strip('/')}/Users?filter={query}",
                   {"Authorization": "Bearer " + secret, "Accept": "application/scim+json"})


def _scim_read(reply: Reply):
    """200 유효(무작위 id라 사용자는 없다 — 읽지 않는다), 401 무효(값 뒤가 이어지면 결론 없음), 그 밖(404 그룹·SAML 없음 등) 결론 없음"""
    if reply.status == 200:
        return result(VerificationState.VERIFIED, owner_kind="gitlab_scim_token")
    if reply.status == 401 and not reply.context.get("value_continues"):
        return result(VerificationState.REJECTED, "HTTP_401")
    return result(VerificationState.INDETERMINATE, f"HTTP_{reply.status}")


def _oauth_app_request(secret: str, context: dict, config):
    """GitLab OAuth 앱 비밀: 그 GitLab의 토큰 주소에 없는 인가 코드(주소를 정할 수 없으면 부르지 않는다)"""
    if not re.fullmatch(r"gloas-[0-9a-zA-Z_-]{64}", secret):
        return result(VerificationState.UNSUPPORTED, "KEY_FORMAT")
    base = gitlab_base(context, config)
    if not base:
        return result(VerificationState.UNSUPPORTED, "GITLAB_ISSUER_HOST_UNCONFIRMED")
    return fake_code(f"https://{base}/oauth/token", r"gloas-[0-9a-zA-Z_-]{64}", "gitlab_app_id",
                      extra={"redirect_uri": "https://localhost/"})(secret, context, config)


CHECKS = (
    # GitLab 주소는 PAT와 같은 규칙(GitLab 소스면 그 서버, 자체 GitLab 등록이 없을 때만 gitlab.com). Doorkeeper는 client를 grant보다
    # 먼저 본다(authorization_code_request.rb validate :params → :client → :grant, GitLab Gemfile doorkeeper ~> 5.8): invalid_client는
    # 이 앱 ID·비밀이 맞지 않음(무효), invalid_grant는 짝이 맞고 코드만 거절(유효). 토큰은 만들어지지 않는다
    ServiceCheck("gitlab", ("gitleaks-gitlab-oauth-app-secret-v1",), ("gitlab.com",), _oauth_app_request,
                 fake_code_read("gitlab_oauth_app", invalid=("invalid_client",), alive=("invalid_grant",)),
                 "https://raw.githubusercontent.com/doorkeeper-gem/doorkeeper/main/lib/doorkeeper/oauth/authorization_code_request.rb"),
    ServiceCheck("gitlab", ("gitlab-scim-token-v1", "gitleaks-gitlab-scim-token-v1"), (PUBLIC_HOST,), _scim_request, _scim_read,
                 SCIM_DOC),
    ServiceCheck("gitlab", ("gitlab-pat-v1", "gitleaks-gitlab-pat-v1", "gitleaks-gitlab-pat-routable-v1",
                            "slack-message-gitlab-token-v1"), (PUBLIC_HOST,), _request(False), _read, DOC),
    ServiceCheck("gitlab", ("gitlab-custom-prefix-pat-v1",), (), _request(True), _read, DOC),
)


# 라우팅 토큰: 접두 + base64url(임의 16바이트 + 경로 정보 + 길이) + (".01" 판) + "." + 길이 2자 + CRC32 36진수 7자.
# CRC32는 체크섬 앞 문자열 전체(접두 포함)를 zlib CRC32로 계산해 36진수로 쓰고 앞을 0으로 7자 채운다(공식 소스
# lib/authn/token_field/generator/routable_token.rb). 판 표시가 없는 옛 라우팅 형식도 같은 방식이다
_ROUTABLE = re.compile(r"[A-Za-z0-9_-]{27,}(?:\.[0-9a-z]{2})?\.[0-9a-z]{2}[0-9a-z]{7}")
_BASE36 = "0123456789abcdefghijklmnopqrstuvwxyz"


def routable_checksum_ok(token: str) -> bool | None:
    """
    라우팅 토큰이면 체크섬이 맞는지, 라우팅 형식이 아니면(옛 토큰) None

    Args:
        token: 찾은 값 (접두 포함)

    Returns:
        bool | None: 체크섬 일치 여부
    """
    if not _ROUTABLE.fullmatch(token):
        return None
    number, digits = zlib.crc32(token[:-7].encode("ascii")), ""
    while number:
        number, rest = divmod(number, 36)
        digits = _BASE36[rest] + digits
    return digits.rjust(7, "0") == token[-7:]


class RoutableChecksum:
    """
    라우팅 형식 GitLab 토큰의 체크섬만 본다(부르지 않는다): 틀리면 GitLab이 만든 값이 아니어서 무효(예시·잘린 값·오타),
    맞으면 결론 없음(읽기 확인 호출이 없거나 러너 확인처럼 기록이 남는 호출뿐이다), 옛 형식은 판정하지 않는다
    """

    service, recheck, billable, intrusive = "gitlab", False, False, False

    def verify(self, *, secret: str, identifier: str, config: VerifierConfig, client=None, context=None):
        if not config.enabled:
            return result(VerificationState.NOT_ATTEMPTED)
        ok = routable_checksum_ok(secret)
        if ok is None:
            return result(VerificationState.UNSUPPORTED, "TOKEN_NOT_ROUTABLE")
        return result(VerificationState.INDETERMINATE, "CHECKSUM_OK") if ok \
            else result(VerificationState.REJECTED, "CHECKSUM_MISMATCH")


# 확인 호출이 없는 라우팅 토큰(작업 공간·러너 인증·클러스터 에이전트): 체크섬만
ROUTABLE_ONLY = ("gitlab-workspace-token-v1", "gitlab-runner-token-v1", "gitlab-registration-runner-token-v1",
                 "gitleaks-gitlab-runner-authentication-token-routable-v1", "gitlab-kubernetes-agent-token-v1")


def register_all() -> None:
    """GitLab 액세스 토큰 탐지기에 검증기를 등록(기본 꺼짐 확인 포함), 확인 호출이 없는 라우팅 토큰은 체크섬만"""
    register_checks(CHECKS + INTRUSIVE_CHECKS)
    checksum = RoutableChecksum()
    for detector_id in ROUTABLE_ONLY:
        register(detector_id, checksum)

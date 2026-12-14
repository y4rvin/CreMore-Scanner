"""
호스트를 아는 GitHub 메타데이터 읽기와 범위별 설치 토큰

제품의 호스트 해석과 크기 제한 HTTP 클라이언트를 써서, GHES나 ghe.com 연결도 콘텐츠 검사가 이미 쓰는 경로로
메타데이터를 읽는다. 실패는 고정 코드로만 남기며 응답 본문·URL·토큰은 담지 않는다.
"""

from __future__ import annotations

import logging
import time
from email.utils import parsedate_to_datetime

from cremore.config import (
    GITHUB_COVERAGE_USER_AGENT,
    GITHUB_EXPORT_MAX_RETRY_SECONDS,
    GITHUB_METADATA_CANCEL_CHECK_SECONDS,
    GITHUB_METADATA_MAX_RETRY_SECONDS,
    GITHUB_METADATA_RETRY_SECONDS,
    GITHUB_RATE_RESET_MARGIN_SECONDS,
)
from cremore.engine.github.app_auth_engine import (
    GitHubAppTokenSource,
    GitHubAuthError,
    app_assertion,
    app_identity,
)
from cremore.engine.github.host_engine import api_base, normalize_host
from cremore.engine.github.http_request_engine import bounded_request
from cremore.engine.github.metadata import API_VERSION, SERVER_API_VERSION
from cremore.engine.github.metadata.endpoint_checker import validate_operation
from cremore.engine.github.metadata.projection_engine import (
    installation_info,
    slug,
)
from cremore.utils.http_client import HTTPResponseTooLargeError
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

KEPT_HEADERS = {"link", "x-github-request-id", "x-accepted-github-permissions",
                "x-ratelimit-remaining", "x-ratelimit-reset", "retry-after"}


class SourceError(Exception):
    """정리된 SaaS·클라우드 실패 (재시도 지연을 담을 수 있다)"""

    def __init__(self, code, *, status=0, retry_after=None):
        super().__init__(code)
        self.code, self.status, self.retry_after = code, status, retry_after


class BudgetError(Exception):
    """예산(요청·시간·페이지·크기) 초과를 알리는 고정 코드"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def retry_delay(headers, *, max_seconds=GITHUB_METADATA_MAX_RETRY_SECONDS):
    """
    rate limit 응답 헤더에서 기다릴 초를 구함

    retry-after(초 또는 HTTP 날짜)와 x-ratelimit-reset 가운데 긴 쪽을 쓰고, 최소 60초·최대 max_seconds로 묶는다.

    Args:
        headers: 소문자 키의 응답 헤더
        max_seconds: 상한(초)

    Returns:
        int: 기다릴 초

    Examples:
        {'retry-after': '120'} -> 120
    """
    delay = GITHUB_METADATA_RETRY_SECONDS
    value = headers.get("retry-after", "")
    try:
        delay = max(delay, int(value))
    except (ValueError, TypeError):
        try:
            delay = max(delay, int(parsedate_to_datetime(value).timestamp() - time.time()) + 1)
        except (ValueError, TypeError, OverflowError) as exc:
            logger.debug("retry_delay: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    try:
        delay = max(delay, int(headers.get("x-ratelimit-reset", "0")) - int(time.time()) + GITHUB_RATE_RESET_MARGIN_SECONDS)
    except (ValueError, TypeError) as exc:
        logger.debug("retry_delay: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    return min(delay, max_seconds)


class Transport:
    """문서화된 GET과 토큰 발급 POST 하나를 공통 예산 안에서 보내는 transport"""

    def __init__(self, client, *, origin, options, max_requests, enterprise="", check=None,
                 sleep=time.sleep, site_admin=False):
        """
        연결 하나의 GitHub API transport를 만듦

        Args:
            client: HTTP 클라이언트
            origin: 연결 origin
            options: 수집 옵션 (requests_per_second·burst·timeout_seconds·max_response_bytes)
            max_requests: 요청 상한
            enterprise: 엔터프라이즈 slug (있으면 엔터프라이즈 경로를 허용)
            check: 요청 전후로 부르는 취소·승인 확인 함수
            sleep: 기다리는 함수
            site_admin: GHES 사이트 관리자 목록(/admin 경로)을 읽는 실행인지
        """
        self.client = client
        host = normalize_host(origin)
        self.api = api_base(host)
        # GHES 3.20 이하는 2026-03-10 버전에 400으로 답한다. 그 버전이 없앤 필드는 우리가 읽지 않는 것뿐이다
        self.version = API_VERSION if not host or host.endswith(".ghe.com") else SERVER_API_VERSION
        self.options = options
        self.max_requests = max_requests
        self.enterprise = enterprise
        # GHES 사이트 관리자 목록을 읽는 실행만 /admin 경로를 쓸 수 있다
        self.site_admin = site_admin
        self.check = check or (lambda: None)
        self.sleep = sleep
        self.requests = 0
        self._next_slot = 0.0

    def charge(self):
        """요청 예산 하나를 씀 (넘으면 BudgetError)"""
        self.check()
        if self.requests >= self.max_requests:
            raise BudgetError("REQUEST_BUDGET_EXCEEDED")
        self.requests += 1

    def pace(self):
        """초당 요청 수와 burst에 맞춰 기다림"""
        now = time.monotonic()
        interval = 1.0 / self.options.requests_per_second
        earliest = self._next_slot - interval * self.options.burst
        if now < earliest:
            self.wait(earliest - now)
            now = time.monotonic()
        self._next_slot = max(now, self._next_slot) + interval

    def wait(self, seconds):
        """
        seconds만큼 1초씩 나눠 기다리며 그 사이 취소를 확인

        Args:
            seconds: 기다릴 초
        """
        remaining = seconds
        while remaining > 0:
            self.check()
            step = min(remaining, GITHUB_METADATA_CANCEL_CHECK_SECONDS)
            self.sleep(step)
            remaining -= step

    def request(self, method, path, bearer, *, json=None):
        """
        API 요청 하나의 JSON과 남길 헤더

        Args:
            method: HTTP 메서드
            path: 쿼리를 포함한 경로
            bearer: bearer 문자열 또는 그것을 주는 함수
            json: 요청 본문

        Returns:
            tuple: (JSON, 남길 헤더: link·rate limit·x-github-enterprise-* 등)
        """
        response, headers = self.response(method, path, bearer, json=json)
        try:
            payload = response.json()
        except ValueError:
            logger.debug("request: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise SourceError("github_invalid_response") from None
        return payload, {key: value for key, value in headers.items()
                         if key in KEPT_HEADERS or key.startswith("x-github-enterprise-")}

    def response(self, method, path, bearer, *, json=None, export=False):
        """
        크기 제한 안의 인증된 API 응답 (서명된 다운로드 URL은 메타데이터가 되지 않는다)

        1. 경로를 허용 목록으로 확인
        2. 요청 예산을 쓰고 초당 요청 수에 맞춰 기다림
        3. 크기 제한 안에서 요청을 보냄
        4. 2xx가 아니면 rate limit·5xx·상태 코드별 SourceError를 올림 (준비된 export의 302만 그대로 돌려준다)

        Args:
            method: HTTP 메서드
            path: 쿼리를 포함한 경로
            bearer: bearer 문자열 또는 그것을 주는 함수
            json: 요청 본문
            export: Enterprise 자격증명 export 요청인지

        Returns:
            tuple: (응답, 소문자 키 헤더)
        """
        # 1. 경로를 허용 목록으로 확인
        safe = validate_operation(method, path, enterprise=self.enterprise, allow_export_create=export,
                                  site_admin=self.site_admin)
        del safe
        # 2. 요청 예산과 속도
        self.charge()
        self.pace()
        if callable(bearer):
            bearer = bearer()
        self.check()
        # 3. 크기 제한 안에서 요청
        try:
            response = bounded_request(
                self.client, method, self.api + path,
                headers={"Authorization": "Bearer " + bearer,
                         "Accept": "application/vnd.github+json",
                         "X-GitHub-Api-Version": self.version,
                         "User-Agent": GITHUB_COVERAGE_USER_AGENT},
                json=json, timeout=self.options.timeout_seconds, follow_redirects=False,
                max_response_bytes=self.options.max_response_bytes)
        except HTTPResponseTooLargeError:
            logger.debug("response: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise SourceError("github_response_limit") from None
        except BudgetError:
            raise
        except Exception:
            logger.warning("response: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise SourceError("github_unavailable") from None
        finally:
            self.check()
        # 4. 2xx가 아니면 고정 코드의 SourceError
        status = response.status_code
        headers = {key.lower(): value for key, value in (response.headers or {}).items()}
        ready = export and method == "GET" and status == 302 and path.startswith(
            f"/enterprises/{self.enterprise}/credentials/exports/")
        if not 200 <= status < 300 and not ready:
            limited = status == 429 or (
                status == 403 and ("retry-after" in headers
                                   or headers.get("x-ratelimit-remaining") == "0"))
            raise SourceError(
                "github_rate_limited" if limited
                else "github_unavailable" if status >= 500
                else "github_http_" + str(status),
                status=status, retry_after=retry_delay(headers, max_seconds=GITHUB_EXPORT_MAX_RETRY_SECONDS if export else GITHUB_METADATA_MAX_RETRY_SECONDS) if limited else None)
        return response, headers


class TokenBroker:
    """범위마다 설치 토큰 하나 (쓰기 전에 설치를 찾아 확인한다)"""

    def __init__(self, transport, *, app_id, private_key, client_factory, enterprise="",
                 installation_id=None, now=None):
        """
        실행 하나의 토큰 broker를 만듦

        Args:
            transport: 메타데이터 HTTP transport
            app_id: JWT issuer (숫자 App ID 또는 Client ID)
            private_key: Base64로 감싼 PEM 개인키
            client_factory: 토큰 발급에 쓸 HTTP 클라이언트를 만드는 함수
            enterprise: 엔터프라이즈 slug
            installation_id: 설정한 설치 ID (installation 범위에서 쓴다)
            now: 현재 시각을 주는 함수
        """
        self.transport = transport
        # 설정한 JWT issuer: 숫자 App ID 또는 App의 Client ID
        self.app_id = str(app_id)
        self._app = None
        self.private_key = private_key
        self.client_factory = client_factory
        self.enterprise = enterprise
        self.installation_id = installation_id
        self.now = now
        self._sources = {}
        self._refused = {}
        self._discovered = []
        self._installations = {}

    def token_for(self, scope, name=""):
        """
        범위의 설치 토큰

        설치가 없거나 정지돼 거절된 범위는 다시 묻지 않고 같은 SourceError를 올린다.

        Args:
            scope: 'organization'·'enterprise'·'installation'
            name: 조직 이름 (organization 범위)

        Returns:
            str: 설치 토큰
        """
        key = (scope, (name or "").lower())
        if key in self._refused:
            raise SourceError(self._refused[key])
        if key not in self._sources:
            self._sources[key] = self._source(scope, name, key)
        try:
            return self._sources[key]()
        except GitHubAuthError as error:
            logger.debug("token_for: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise SourceError("installation_token_" + error.code.lower()) from None

    def export_identity(self, enterprise):
        """
        이 export를 읽는 토큰의, 확인된 설치 신원

        token_for로 엔터프라이즈 토큰을 받아 설치를 확인한 뒤에 부른다.

        Args:
            enterprise: 엔터프라이즈 slug

        Returns:
            dict: app_id·installation_id (문자열)
        """
        info = self._installations[("enterprise", enterprise.lower())]
        return {"app_id": str(info["app_id"]), "installation_id": str(info["id"])}

    def app_jwt(self):
        """
        App 자신에 대한 읽기(신원·설치)에 쓰는 App JWT

        Returns:
            str: RS256으로 서명한 JWT, 키나 ID가 맞지 않으면 SourceError
        """
        try:
            return app_assertion(self.app_id, self.private_key, now=self.now)
        except GitHubAuthError as error:
            logger.debug("app_jwt: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise SourceError(error.code.lower()) from None

    def app(self):
        """
        실행마다 한 번 GET /app: 키가 서명하는 App을 설정한 ID와 대조

        Returns:
            dict: app_identity가 줄인 App 신원 (처음 한 번만 요청하고 이후는 저장한 값)
        """
        if self._app is None:
            raw, _headers = self.transport.request("GET", "/app", self.app_jwt())
            try:
                self._app = app_identity(raw, self.app_id)
            except GitHubAuthError as error:
                logger.debug("app: operation could not complete", exc_info=True, extra=STACK_ONLY)
                raise SourceError(error.code.lower()) from None
        return self._app

    def _app_number(self):
        """설치는 숫자 App ID를 쓴다. Client ID면 GET /app으로 숫자 ID를 찾는다"""
        return self.app_id if self.app_id.isdecimal() else str(self.app()["id"])

    def _source(self, scope, name, key):
        installation = self.installation_id if scope == "installation" else self._discover(
            scope, name, key)
        # 수집은 읽기만 한다. App이 무엇을 할 수 있든 토큰은 read 권한만 담는다. 엔터프라이즈 설치의 토큰은 여전히
        # 모든 권한을 담는다. 토큰 요청에 문서화된 권한은 조직·저장소 권한이고, GitHub가 엔터프라이즈 권한을 read로
        # 받는지는 확인되지 않았다.
        return GitHubAppTokenSource(self.client_factory, self.app_id, installation,
                                    self.private_key, base_url=self.transport.api, close_client=False,
                                    read_only=scope != "enterprise", **({"now": self.now} if self.now else {}))

    def _discover(self, scope, name, key):
        return self.installation_for(scope, name)["id"]

    def installation_for(self, scope, name=""):
        """
        확인된 설치 메타데이터 (읽기 전용 온보딩 확인에도 쓴다)

        설치 종류·계정·App ID가 맞아야 한다. 정지된 설치와 403·404 범위는 거절로 기억한다.

        Args:
            scope: 'organization' 또는 'enterprise'
            name: 조직 이름

        Returns:
            dict: installation_info가 줄인 설치 정보
        """
        key = (scope, (name or "").lower())
        assertion = self.app_jwt()
        path = (f"/enterprises/{slug(self.enterprise)}/installation" if scope == "enterprise"
                else f"/orgs/{slug(name)}/installation")
        try:
            raw, _headers = self.transport.request("GET", path, assertion)
        except SourceError as error:
            logger.debug("installation_for: operation could not complete", exc_info=True, extra=STACK_ONLY)
            if error.code in ("github_http_403", "github_http_404"):
                self._refused[key] = (
                    "enterprise" if scope == "enterprise" else "organization"
                ) + "_installation_" + error.code
                raise SourceError(self._refused[key]) from None
            raise
        info = installation_info(raw)
        expected = "Enterprise" if scope == "enterprise" else "Organization"
        owner = self.enterprise if scope == "enterprise" else name
        if (info["target_type"] != expected
                or info["account_login"].lower() != owner.lower()
                or str(info["app_id"]) != self._app_number()):
            raise SourceError("installation_not_authorized")
        # 거기 있는 이 App의 설치(권한·정지 여부)는 토큰이 이어지든 아니든 조직 화면의 근거가 된다
        self._discovered.append((scope, owner, info))
        if info["suspended_at"]:
            self._refused[key] = ("enterprise" if scope == "enterprise" else "organization") + "_installation_suspended"
            raise SourceError(self._refused[key])
        self._installations[key] = info
        return info

    def account_id(self, scope, name=""):
        """
        그 범위에서 찾아 확인한 설치 계정의 숫자 ID(조직 설치면 그 조직의 불변 ID — installation_for가 계정 종류·로그인·App을 견준 설치)

        Args:
            scope: 토큰 범위 ('org' 등 — token_for와 같은 값)
            name: 조직 이름

        Returns:
            str | None: 숫자 ID, 아직 찾지 않았거나 모르면 None
        """
        found = (self._installations.get((scope, (name or "").lower())) or {}).get("account_id")
        return str(found) if found else None

    def discovered(self):
        """
        지난 호출 뒤로 찾아본 설치 (그것이 필요했던 페이지와 함께 기록한다)

        Returns:
            list[tuple]: (범위 종류, 소유자, 설치 정보), 부르면 목록을 비운다
        """
        found, self._discovered = self._discovered, []
        return found

    def refused(self):
        """
        App이 설치되지 않은 범위 (다시 시작해도 다시 묻지 않게 checkpoint에 남긴다)

        Returns:
            dict: 'scope|이름' -> 거절 코드
        """
        return {key[0] + "|" + key[1]: value for key, value in self._refused.items()}

    def restore(self, refused):
        """
        refused()로 남긴 거절 범위를 되살림

        Args:
            refused: 'scope|이름' -> 거절 코드
        """
        for key, value in (refused or {}).items():
            parts = key.split("|", 1)
            if len(parts) == 2 and isinstance(value, str):
                self._refused[(parts[0], parts[1])] = value

    def close(self):
        """토큰 소스를 버림"""
        self._sources.clear()

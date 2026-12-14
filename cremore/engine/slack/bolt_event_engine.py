"""HTTPS 요청을 Bolt 미들웨어·message 리스너로 분기한다. 탐지·DB·댓글 전송은 콜백 경계 밖이다."""

from __future__ import annotations

import hashlib
import json
import threading

from slack_bolt import App
from slack_bolt.authorization import AuthorizeResult
from slack_bolt.authorization.authorize import Authorize
from slack_bolt.oauth.oauth_settings import OAuthSettings
from slack_bolt.request import BoltRequest
from slack_bolt.response import BoltResponse
from slack_sdk.oauth import InstallationStore, OAuthStateStore

from cremore.config import SLACK_OAUTH_BOT_SCOPES, slack_bolt_oauth_environment_present
from cremore.engine.governance.contact_setting_store import ContactError
from cremore.utils.failure import FailureReason
from cremore.utils.slack_sdk_client import FRAMEWORK_LOGGER, BoundedSlackWebClient


class _ExternalInstallationStore(InstallationStore):
    """Bolt 기본 파일 저장소를 금지한다. 설치 쓰기는 기존 admin·브라우저 결합 트랜잭션만 담당한다."""

    @property
    def logger(self):
        return FRAMEWORK_LOGGER

    def save(self, installation):
        raise RuntimeError("SLACK_OAUTH_USE_BOUND_SESSION")

    def find_bot(self, **kwargs):
        return None

    def find_installation(self, **kwargs):
        return None


class _ExternalStateStore(OAuthStateStore):
    """익명 Bolt OAuth 경로는 노출하지 않는다. state는 기존 DB의 일회용 관리자 세션으로 검사한다."""

    def issue(self, *args, **kwargs):
        raise RuntimeError("SLACK_OAUTH_USE_BOUND_SESSION")

    def consume(self, state):
        return False


class _SavedIdentity(Authorize):
    """수신 ACK에서 auth.test를 호출하거나 토큰을 개봉하지 않는다. 감시 범위는 기존 정책이 검사한다."""

    def __call__(self, *, context, **kwargs):
        identity = context["cremore_identity"]
        return AuthorizeResult(enterprise_id=identity.get("enterprise_id"), team_id=identity.get("team_id"),
                               bot_id=identity.get("bot_id"), bot_user_id=identity.get("user_id"))


def _oauth_options(settings):
    """운영자의 OAuth 환경변수가 있어도 Bolt가 File*Store를 자동 생성하지 못하게 한다."""
    client_id = getattr(settings, "slack_client_id", "")
    client_secret = getattr(settings, "slack_client_secret", "")
    if not (client_id and client_secret) and not slack_bolt_oauth_environment_present():
        return None
    return OAuthSettings(client_id=client_id or None, client_secret=client_secret or None,
                         scopes=list(SLACK_OAUTH_BOT_SCOPES), user_scopes=[],
                         installation_store=_ExternalInstallationStore(), state_store=_ExternalStateStore(),
                         install_page_rendering_enabled=False, logger=FRAMEWORK_LOGGER)


def _app(signing_secret, settings):
    app = App(
        name="cremore.slack.events", logger=FRAMEWORK_LOGGER, signing_secret=signing_secret,
        client=BoundedSlackWebClient(), authorize=_SavedIdentity(), oauth_settings=_oauth_options(settings),
        process_before_response=True, token_verification_enabled=False, request_verification_enabled=True,
        # 사람 메시지 한정·자기 댓글 루프 방지·ON/OFF 정책은 기존 이벤트 정책 엔진이 판단한다.
        ignoring_self_events_enabled=False, attaching_function_token_enabled=False, ssl_check_enabled=False,
        before_authorize=_envelope,
    )

    @app.event("message")
    def message(body, context, ack):
        # 탐지 자체가 아니라 bounded queue 삽입만 한다. 실패/가득 참이면 200 ACK를 보내지 않는다.
        context["cremore_receive"](body)
        ack({"ok": True})

    @app.error
    def failure(error, context, response):
        context["cremore_error"] = error if isinstance(error, ContactError) else ContactError(
            "SLACK_EVENTS_RECEIVER_UNAVAILABLE", FailureReason.UNAVAILABLE)
        response.status = 503
        response.body = '{"error":"SLACK_EVENTS_RECEIVER_UNAVAILABLE"}'

    return app


def _envelope(body, context, next):
    # Bolt는 요청마다 기본 WebClient를 복제한다. ACK 경로에서는 이 우회 전송도 금지한다.
    # 실제 발송은 기존 Delivery가 transport를 명시한 SDK 어댑터로만 수행한다.
    context["client"] = BoundedSlackWebClient()
    # URL challenge는 service의 앱·팀·형식 검사를 거친 뒤 Bolt UrlVerification이 응답한다.
    # 잘못된/미지원 이벤트도 기존처럼 고정 ACK하며 Bolt의 자동 Slack 호출 경로로 보내지 않는다.
    result = context["cremore_envelope"](body)
    return next() if result is None else BoltResponse(status=200, body=result)


class BoltEventDispatcher:
    """Signing Secret 변경 시에만 앱을 교체한다. 요청별 본문·감시 설정은 캐시하지 않는다."""

    def __init__(self, settings):
        self.settings, self.lock = settings, threading.Lock()
        self.fingerprint, self.app = None, None

    def dispatch(self, raw, payload, signature, timestamp, secret, *, identity, envelope, receive):
        fingerprint = hashlib.sha256(secret.encode()).digest()
        with self.lock:
            if self.fingerprint != fingerprint:
                self.app = _app(secret, self.settings)
                self.fingerprint = fingerprint
            app = self.app
        # 이미 서명·중복 키를 검사한 본문만 넣는다. Bolt의 context 추출기가 임의 team/event 형식을
        # 해석하기 전에 안전한 빈 객체로 요청을 조립한다. mode는 항상 HTTP이며 lazy 헤더는 전달하지 않는다.
        request = BoltRequest(body="{}", headers={"content-type": "application/json",
            "x-slack-signature": signature, "x-slack-request-timestamp": timestamp}, context={
                "cremore_identity": identity, "cremore_envelope": envelope, "cremore_receive": receive})
        request.raw_body, request.body = raw.decode("utf-8"), payload
        response = app.dispatch(request)
        if request.context.get("cremore_error"):
            raise request.context["cremore_error"]
        if response.status == 401:
            raise ContactError("SLACK_EVENTS_SIGNATURE_INVALID", FailureReason.FORBIDDEN)
        if response.status != 200:
            raise ContactError("SLACK_EVENTS_RECEIVER_UNAVAILABLE", FailureReason.UNAVAILABLE)
        return json.loads(response.body)

"""서버 전용 Slack 수신 설정과 앱 단위 URL 검증 상태. 사용자 감시 정책과 분리한다."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from cremore.config import SLACK_DLP_EVENTS_PATH
from cremore.engine.governance.contact_setting_store import ContactError
from cremore.engine.slack import app_environment_engine as app_environment
from cremore.engine.slack.message_engine import iso_value, utcnow
from cremore.engine.store.installation_settings_engine import (
    locked_installation_settings,
    setting_changed,
)
from cremore.utils.failure import FailureReason

KEY = "slack_events:receiver"
APP_ID = re.compile(r"A[A-Z0-9]{7,20}\Z")
SIGNING_SECRET = re.compile(r"[A-Za-z0-9]{32,256}\Z")
_CONFIG_CACHE_SECONDS = 30.0
_CONFIG_LOCK = threading.Lock()
_CONFIG_KEY = None
_CONFIG_VALUE = None
_CONFIG_UNTIL = 0.0


def events_url(value):
    """공개 HTTPS 훅 주소의 형태만 검사한다. 입력 주소로 네트워크 요청하지 않는다."""
    if not isinstance(value, str) or len(value) > 2048 or any(ord(ch) < 33 for ch in value):
        raise ContactError("SLACK_DLP_EVENTS_URL_INVALID")
    try:
        parsed = urlsplit(value)
        valid = (parsed.scheme == "https" and parsed.hostname and parsed.username is None and parsed.password is None
                 and not parsed.query and not parsed.fragment and parsed.path == SLACK_DLP_EVENTS_PATH
                 and parsed.hostname.lower() not in ("localhost", "127.0.0.1", "::1")
                 and parsed.port in (None, 443))
        if valid:
            try:
                valid = ipaddress.ip_address(parsed.hostname).is_global
            except ValueError:
                valid = bool(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", parsed.hostname))
    except ValueError:
        valid = False
    if not valid:
        raise ContactError("SLACK_DLP_EVENTS_URL_INVALID")
    return value


@dataclass(frozen=True)
class ReceiverConfiguration:
    """비밀은 repr·API·DB에 내보내지 않는다. 환경변수/서버 secret 파일만이 진실의 원천이다."""

    app_id: str
    events_url: str
    secret: str = field(repr=False)

    @property
    def fingerprint(self):
        return hashlib.sha256(f"{self.app_id}\0{self.events_url}\0{self.secret}".encode()).hexdigest()


def configuration(settings, repo=None):
    """서버 env, 없으면 콘솔에서 넣은 앱 자격(app_credential_store — env 우선). 예전 감시 설정의 Signing Secret은 읽지 않는다."""
    global _CONFIG_KEY, _CONFIG_VALUE, _CONFIG_UNTIL

    # 저장된 봉인값이 바뀌면 즉시 다시 연다. 동일 암호문에 대한 KMS Decrypt는 짧게 캐시해
    # 신선하지만 서명이 틀린 공개 요청 수만큼 KMS가 호출되지 않게 한다.
    if repo is not None:
        stored = repo.get_setting("slack:app") or {}
        digest = hashlib.sha256(json.dumps(stored.get("value") or {}, sort_keys=True).encode()).digest()
        key = (id(repo), id(settings), stored.get("updated_at"), digest)
        with _CONFIG_LOCK:
            now = time.monotonic()
            if key == _CONFIG_KEY and now < _CONFIG_UNTIL:
                return _CONFIG_VALUE
            configured = _configuration_uncached(settings, repo)
            _CONFIG_KEY, _CONFIG_VALUE, _CONFIG_UNTIL = key, configured, now + _CONFIG_CACHE_SECONDS
            return configured
    return _configuration_uncached(settings, repo)


def _configuration_uncached(settings, repo):
    from cremore.engine.slack.app_credential_store import effective

    settings = effective(settings, repo)
    app_environment.validate(settings)
    values = [getattr(settings, name, "") for name in ("slack_app_id", "slack_signing_secret")]
    if not all(isinstance(value, str) and value.strip() for value in values):
        raise ContactError("SLACK_DLP_RECEIVER_NOT_CONFIGURED", FailureReason.CONFLICT)
    app_id, secret = (value.strip() for value in values)
    if not APP_ID.fullmatch(app_id) or not SIGNING_SECRET.fullmatch(secret):
        raise ContactError("SLACK_DLP_RECEIVER_CONFIG_INVALID", FailureReason.CONFLICT)
    # 공개 주소는 배포 안내용 메타데이터다. 실제로 도착한 요청의 인증 조건이 아니다.
    url = getattr(settings, "slack_events_url", "")
    try:
        url = events_url(url.strip()) if isinstance(url, str) and url.strip() else ""
    except ContactError:
        url = ""
    return ReceiverConfiguration(app_id, url, secret)


def status(repo, settings):
    """호환 응답의 ready는 인증 설정 유효 여부다. URL 검증 이력은 동작 조건이 아니다."""
    result = {"managed_by": "server", "configured": False, "ready": False, "url_verified_at": None,
              "error_code": None}
    try:
        configured = configuration(settings, repo)
    except ContactError as exc:
        return {**result, "error_code": exc.code}
    receipt = (repo.get_setting(KEY) or {}).get("value") or {}
    stamp = receipt.get("url_verified_at") if receipt.get("configuration") == configured.fingerprint else None
    stamp = stamp if iso_value(stamp) is not None else None
    return {**result, "configured": True, "ready": True, "url_verified_at": stamp}


def verified(repo, settings, expected):
    """서명 검증한 challenge의 서버 설정 지문만 저장한다. 워크스페이스 교체로 초기화하지 않는다."""
    with locked_installation_settings(repo) as bound:
        if configuration(settings, bound).fingerprint != expected.fingerprint:
            raise ContactError("SETTING_CHANGED_MEANWHILE", FailureReason.CONFLICT)
        bound.put_setting(KEY, {"configuration": expected.fingerprint, "url_verified_at": utcnow().isoformat()},
                          "system:slack-events")
        setting_changed(bound, "system:slack-events", "slack_events_url", {"verified": True, "managed_by": "server"})

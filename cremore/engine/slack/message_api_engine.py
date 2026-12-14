"""Slack 메시지 메타데이터·스레드 발송 연동.

1. 공개된 봇 세션 인터페이스로 표시 이름을 조회한다.
2. 채널 상태를 재확인하고 기존 경고를 게시·갱신한다.
3. 실패를 성공으로 바꾸지 않고 기존 오류를 service에 전달한다.
"""

import logging
import uuid
from urllib.parse import urlsplit

from cremore.config import SLACK_DLP_AUTHOR_MAX_LENGTH, SLACK_FILE_HOSTS
from cremore.engine.detection.safe_text_checker import safe_fact_text
from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.slack import slack_connection_engine as connection
from cremore.engine.slack.message_engine import time_value
from cremore.engine.slack.warning_message_engine import warning_message
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY
from cremore.utils.slack import Slack, SlackError

logger = logging.getLogger(__name__)


def author_name(repo, settings, author_id, *, http_client_factory=None):
    """표시 이름 조회 실패가 탐지를 취소하지 않도록 기존 ID 대체 동작을 유지한다.

    Args:
        repo: 기존 봉인 봇 설정 저장소.
        settings: 설치 설정.
        author_id: Slack 작성자 ID.
        http_client_factory: 합성 시험용 HTTP 클라이언트 생성기.

    Returns:
        str: 정제·길이 제한한 표시 이름. 기존과 같이 실패 시 author_id.
    """
    name = author_id
    try:
        with connection.bot_session(repo, settings, None, http_client_factory) as (call, _secret):
            user = call("users.info", data={"user": author_id}).get("user") or {}
            profile = user.get("profile") or {}
            candidate = profile.get("display_name") or profile.get("real_name") or user.get("name")
            name = safe_fact_text(candidate) if isinstance(candidate, str) else None
            name = (name or author_id)[:SLACK_DLP_AUTHOR_MAX_LENGTH]
    except (contact.ContactError, SlackError) as exc:
        # 외부 응답·토큰·이름을 찍지 않고 예외 종류와 호출 경로만 남긴다.
        logger.debug("Slack author lookup fallback: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    return name


def granted_scopes(repo, settings, *, http_client_factory=None) -> set[str]:
    """
    저장된 봇 토큰이 받은 권한(auth.test 응답의 x-oauth-scopes)

    Returns:
        set[str]: 권한 이름. 묻지 못하면 빈 집합
    """
    scopes: set[str] = set()
    try:
        with connection.bot_session(repo, settings, None, http_client_factory) as (call, _secret):
            call("auth.test", granted_scopes=scopes)
    except (contact.ContactError, SlackError) as exc:
        logger.debug("Slack scope lookup fallback: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    return scopes


def file_info(repo, settings, file_id, *, http_client_factory=None):
    """
    Slack Connect 채널처럼 이벤트가 파일 칸을 덜 실었을 때 files.info로 파일 객체를 다시 읽는다
    (https://docs.slack.dev/reference/events/message/file_share/ — file_access check_file_info)

    Returns:
        dict | None: 파일 객체, 읽지 못하면 None
    """
    try:
        with connection.bot_session(repo, settings, None, http_client_factory) as (call, _secret):
            found = call("files.info", data={"file": file_id}).get("file")
    except (contact.ContactError, SlackError) as exc:
        logger.debug("Slack file info fallback: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return None
    return found if isinstance(found, dict) else None


def download_file(repo, settings, url, limit, *, http_client_factory=None) -> bytes | None:
    """
    Slack이 호스팅한 파일을 봇 토큰으로 받는다(files:read — https://docs.slack.dev/reference/objects/file-object/)

    토큰은 https이고 호스트가 SLACK_FILE_HOSTS와 정확히 같은 주소에만 싣고, 리다이렉트는 따르지 않는다
    (https://docs.slack.dev/messaging/working-with-files/). 200이 아니거나 limit 바이트를 넘으면 받지 않은 것으로 본다.

    Args:
        repo: 봉인 봇 설정 저장소
        settings: 설치 설정
        url: 파일의 url_private_download(없으면 url_private)
        limit: 받을 최대 바이트
        http_client_factory: 합성 시험용 HTTP 클라이언트 생성기

    Returns:
        bytes | None: 파일 내용, 받지 못하면 None
    """
    parts = urlsplit(url or "")
    if parts.scheme != "https" or parts.hostname not in SLACK_FILE_HOSTS or parts.port not in (None, 443):
        return None
    try:
        with connection.bot_session(repo, settings, None, http_client_factory) as (_call, secret), \
                Slack.client(http_client_factory) as client, \
                client.stream("GET", url, headers={"Authorization": "Bearer " + secret["token"]}) as response:
            if response.status_code != 200:
                return None
            data = bytearray()
            for chunk in response.iter_bytes():
                data += chunk
                if len(data) > limit:
                    return None
            return bytes(data)
    except Exception as exc:  # noqa: BLE001 -- 전송 오류 문구에 토큰이 실릴 수 있다: 종류만 남기고 받지 않은 것으로 본다
        logger.warning("Slack file download failed: %s", type(exc).__name__, extra=STACK_ONLY)
        return None


def deliver_warning(repo, settings, row, *, http_client_factory=None):
    """원래 스레드에 기존 형식의 경고를 발송하거나 갱신한다.

    Args:
        repo: 발송 직전 설정 잠금에 바인딩된 저장소.
        settings: 설치 설정.
        row: 기존 저장 스키마의 대기 경고 작업.
        http_client_factory: 합성 시험용 HTTP 클라이언트 생성기.

    Returns:
        str: Slack이 수락한 댓글 타임스탬프.

    Raises:
        ContactError: 기존 채널·권한·발송 응답 오류. service가 기존 재시도 정책을 적용한다.
    """
    with connection.bot_session(repo, settings, None, http_client_factory) as (call, _secret):
        found = connection.channel_metadata(call("conversations.info", data={"channel": row["channel_id"]}).get("channel"))
        if not found or found["is_archived"] or not found["is_member"]:
            raise contact.ContactError("SLACK_DLP_CHANNEL_NOT_READY", FailureReason.CONFLICT)
        message = warning_message(row, contact.console_address())
        if row["warning_ts"]:
            sent = call("chat.update", json={"channel": row["channel_id"], "ts": row["warning_ts"],
                                            "text": message["text"], "blocks": message["blocks"],
                                            "attachments": message["attachments"], "parse": "none", "link_names": False})
        else:
            # 성공 후 응답 유실의 중복까지 보장하지 않는 기존 idempotency 힌트다.
            message["client_msg_id"] = str(uuid.uuid5(uuid.NAMESPACE_URL, "cremore:dlp:" + row["id"]))
            sent = call("chat.postMessage", json=message)
        if time_value(sent.get("ts")) is None or sent.get("channel") != row["channel_id"]:
            raise contact.ContactError("SLACK_INVALID_RESPONSE", FailureReason.UPSTREAM)
    return sent["ts"]

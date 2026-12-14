"""작업 저장과 SaaS·클라우드 checkpoint가 함께 쓰는 크기 제한 JSON 상태.

1. 중첩 상태에 비밀 원문이나 콘텐츠를 담는 키가 없는지 검사한다.
2. 직렬화 크기를 제한하고 JSON 사본만 반환한다.
3. 화면에 내보낼 수집 진척은 정해진 카운터·리전·시각만 허용한다.
"""

import json
import logging
import re
from datetime import UTC, datetime

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def safe_task_state(value):
    """
    작업 상태를 저장할 수 있는 JSON으로 검사

    비밀·내용을 담는 키(password·token·text·data 등)가 어디에든 있으면 거절하고, 직렬화한 크기는 2 MB까지다.

    Args:
        value: 작업 상태

    Returns:
        Any: JSON으로 왕복한 사본, 맞지 않으면 ValueError(TASK_PAYLOAD_CONTAINS_CONTENT_OR_CREDENTIALS·TASK_STATE_LIMIT)
    """
    forbidden = {"password", "secret", "secret_key", "secret_access_key", "access_token", "token",
                 "refresh_token", "session_token", "client_secret", "private_key", "authorization",
                 "api_key", "raw_content", "raw_secret", "text", "data"}
    def check(node):
        """
        dict·list를 끝까지 돌며 금지 키를 찾음

        Args:
            node: 검사할 JSON 값 (dict·list가 아니면 건너뛴다)
        """
        if isinstance(node, dict):
            if any(not isinstance(k, str) or k.lower() in forbidden for k in node):
                raise ValueError("TASK_PAYLOAD_CONTAINS_CONTENT_OR_CREDENTIALS")
            for child in node.values():
                check(child)
        elif isinstance(node, list):
            for child in node:
                check(child)
    check(value)
    encoded = json.dumps(value, allow_nan=False, separators=(",", ":"))
    if len(encoded.encode()) > 2_000_000:
        raise ValueError("TASK_STATE_LIMIT")
    return json.loads(encoded)


def public_collection_progress(value):
    """
    저장 전 수집 진척에서 화면에 필요한 값만 고른다.

    checkpoint 전체에는 재개용 상태가 있으므로 그대로 공개하지 않는다. 이전 버전이나 손상된 상태는
    기존 작업 단위 진행 표시로 돌아간다. 저장 완료 여부는 확인한 경로의 명시적인 표지만 공개한다.

    Args:
        value: 작업 checkpoint의 collection_progress 값

    Returns:
        dict | None: 안전한 진척 요약, 형식이 맞지 않으면 None
    """
    if not isinstance(value, dict) or value.get("provider") != "aws_cloudtrail":
        return None
    if value.get("phase") not in ("COLLECTING", "PUBLISHING"):
        return None
    region = value.get("region")
    if not isinstance(region, str) or len(region) > 64 or (region and not re.fullmatch(r"[a-z]{2,4}(?:-[a-z]+)+-[0-9]+", region)):
        return None
    counters = ("regions_completed", "regions_total", "events_read", "observations", "requests")
    if any(type(value.get(key)) is not int or not 0 <= value[key] <= 2**53 - 1 for key in counters):
        return None
    if not 0 <= value["regions_completed"] <= value["regions_total"] or value["regions_total"] < 1:
        return None
    stamp = value.get("updated_at")
    if not isinstance(stamp, str) or len(stamp) > 64:
        return None
    try:
        updated = datetime.fromisoformat(stamp)
        if updated.tzinfo is None:
            return None
        updated_at = updated.astimezone(UTC).isoformat()
    except (ValueError, OverflowError):
        logger.debug("public_collection_progress: 수집 진척 시각을 해석할 수 없어 기본 표시를 사용합니다",
                     exc_info=True, extra=STACK_ONLY)
        return None
    ranges = {key: _ranges(value.get(key), 2 * value["regions_total"]) for key in ("read_ranges", "unread_ranges")}
    return {"provider": "aws_cloudtrail", "phase": value["phase"], "region": region,
            **{key: value[key] for key in counters}, "updated_at": updated_at,
            **({"mode": value["mode"]} if value.get("mode") in ("FULL", "INCREMENTAL", "RECENT", "BACKFILL") else {}),
            **({"recent_ready": value["recent_ready"]} if type(value.get("recent_ready")) is bool else {}),
            **{key: items for key, items in ranges.items() if items is not None}}


def _ranges(items, limit):
    """
    리전별 읽은·읽지 못한 구간 목록을 검사한다(리전 이름과 시작 < 끝인 시각만)

    Args:
        items: [{region, start, end}] (없으면 None)
        limit: 최대 개수

    Returns:
        list[dict] | None: 검사한 사본, 없거나 형식이 다르면 None(그 칸만 내보내지 않는다)
    """
    if not isinstance(items, list) or len(items) > limit:
        return None
    out = []
    for item in items:
        if not isinstance(item, dict) or set(item) != {"region", "start", "end"}:
            return None
        region, start, end = item["region"], item["start"], item["end"]
        if (not isinstance(region, str) or not re.fullmatch(r"[a-z]{2,4}(?:-[a-z]+)+-[0-9]+", region)
                or not isinstance(start, str) or not isinstance(end, str) or len(start) > 64 or len(end) > 64):
            return None
        try:
            low, high = datetime.fromisoformat(start), datetime.fromisoformat(end)
        except ValueError:
            logger.debug("_ranges: 구간 시각을 해석할 수 없어 내보내지 않습니다", exc_info=True, extra=STACK_ONLY)
            return None
        if low.tzinfo is None or high.tzinfo is None or not low < high:
            return None
        out.append({"region": region, "start": low.astimezone(UTC).isoformat(), "end": high.astimezone(UTC).isoformat()})
    return out

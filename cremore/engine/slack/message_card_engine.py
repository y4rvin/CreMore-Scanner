"""Slack 알림 카드의 공통 표현.

1. 제목·두 열 메타데이터·고정 안내·버튼을 Block Kit으로 구성한다.
2. 색상 레일은 blocks를 담은 attachment로만 표현하고 대체 text도 유지한다.
3. 외부 이름은 호출자가 선별한 plain_text로만 받으며 멘션·자동 링크를 켜지 않는다.
"""

from cremore.config import (
    SLACK_MESSAGE_COLORS,
    SLACK_MESSAGE_FIELD_MAX,
    SLACK_MESSAGE_FIELDS_PER_BLOCK,
    SLACK_MESSAGE_TEXT_MAX,
)


def fit(text, limit=SLACK_MESSAGE_TEXT_MAX):
    """
    이미 이스케이프한 문구를 엔티티 중간에서 자르지 않고 제한한다.

    Args:
        text: 이스케이프를 마친 문구.
        limit: 최대 글자 수. 넘으면 끝을 줄임표로 바꾼다.

    Returns:
        str: limit 이하의 문구. 자르는 자리가 엔티티(예: '&amp;') 중간이면 그 앞에서 끊는다.
    """
    if len(text) <= limit:
        return text
    cut = text[:limit - 1]
    amp = cut.rfind("&")
    return (cut[:amp] if amp != -1 and ";" not in cut[amp:] else cut) + "…"


def plain(text):
    """
    동적 값이 서식·멘션으로 해석되지 않는 텍스트 객체를 반환한다.

    Args:
        text: 보여 줄 글자.

    Returns:
        dict: emoji 해석을 끈 plain_text 객체.
    """
    return {"type": "plain_text", "text": text, "emoji": False}


def fields(pairs):
    """
    정제된 (이름, 값) 쌍을 Slack의 두 열 필드로 나눈다.

    Args:
        pairs: 정제된 (이름, 값) 쌍 목록.

    Returns:
        list[dict]: SLACK_MESSAGE_FIELDS_PER_BLOCK개씩 묶은 section 블록 목록.
    """
    values = [plain(fit(f"{label}\n{value}", SLACK_MESSAGE_FIELD_MAX)) for label, value in pairs]
    return [{"type": "section", "fields": values[start:start + SLACK_MESSAGE_FIELDS_PER_BLOCK]}
            for start in range(0, len(values), SLACK_MESSAGE_FIELDS_PER_BLOCK)]


def fixed_section(title, text):
    """
    고정 안내만 강조한다. 사용자 이름·본문·외부 메타데이터를 전달하면 안 된다.

    Args:
        title: 고정 제목.
        text: 고정 안내 문구.

    Returns:
        dict: 제목을 굵게 쓴 mrkdwn section 블록.
    """
    return {"type": "section", "text": {"type": "mrkdwn", "text": fit(f"*{title}*\n{text}"), "verbatim": True}}


def highest(severities):
    """
    설정의 심각도 순서로 가장 높은 평가를 고르고 모르면 중립으로 둔다.

    Args:
        severities: 탐지들의 평가 등급 집합 (예: {'HIGH', 'LOW'}).

    Returns:
        str: SLACK_MESSAGE_COLORS 순서상 가장 높은 등급. 하나도 없으면 'UNKNOWN'.
    """
    return next((grade for grade in SLACK_MESSAGE_COLORS if grade in severities), "UNKNOWN")


def message(text, blocks, *, severity="UNKNOWN", kicker="CreMore · Security alert"):
    """정제한 알림을 색상 레일 카드와 접근성용 대체 본문으로 감싼다.

    Args:
        text: 비밀을 제외한 알림 전체의 대체 본문.
        blocks: 제목·필드·안내·링크 블록.
        severity: 허용된 평가 등급. 모르면 중립 색상.
        kicker: 고정된 기능 이름.

    Returns:
        dict: Slack 게시·갱신에 함께 사용하는 text/blocks/attachments 본문.
    """
    return {"text": fit(text), "blocks": [{"type": "context", "elements": [plain(kicker)]}],
            "attachments": [{"color": SLACK_MESSAGE_COLORS.get(severity, SLACK_MESSAGE_COLORS["UNKNOWN"]),
                             "blocks": blocks}],
            "mrkdwn": False, "parse": "none", "link_names": False, "unfurl_links": False, "unfurl_media": False}

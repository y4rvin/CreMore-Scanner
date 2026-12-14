"""
새 탐지의 Slack 메시지 구성(한국어·영어, 표준·간단). 발송은 cremore/service/alert_delivery_service.py가 한다

메시지에는 보안팀이 대응에 쓰는 것을 담는다: 심각도, 자격증명 유형과 발급자, 검증 상태, 발견 위치(콘텐츠 소스·연결·
리소스·위치·줄), 처음 발견 시각, 검사를 시작한 것(변경 이벤트면 변경 피드·고객 큐·웹훅 중 무엇이 알렸는지), 아직 이 값을
가진 다른 위치 수, 표준 메시지에서는 AWS 키가 마지막으로 쓰인 주소(자격증명에 이미 있는 사용 조회 결과), 콘솔 링크.
비밀은 넘겨받지 않는다: 값·가린 힌트·가린 줄·지문·SaaS·클라우드 응답이 모두 없다.
넘겨받는 이름(연결·리소스·위치)은 SaaS·클라우드 사실처럼 걸러(cremore.engine.detection.safe_text_checker) 자격증명처럼 생긴 것은
보이지 않고, URL 위치는 쿼리·프래그먼트·사용자 정보도 뺀다.
모든 값은 일반 텍스트다(``plain_text`` 블록, Slack이 모든 텍스트 객체에 요구하는 대로 &·<·>를 이스케이프하고 Slack이
표시할 때 되돌린다, 제어·양방향 문자 제거, 길이 제한). 그래서 이름이 서식·멘션·링크가 되지 못한다.
"""

from __future__ import annotations

import datetime as _dt
import logging
import re
from functools import lru_cache
from urllib.parse import urlsplit

from cremore.config import SLACK_MESSAGE_HEADER_MAX as HEADER_MAX
from cremore.config import SLACK_MESSAGE_TEXT_MAX as TEXT_MAX
from cremore.engine.alert import provider_channel_engine as channel_providers
from cremore.engine.detection.safe_text_checker import safe_fact_text
from cremore.utils.logger import STACK_ONLY
from cremore.utils.text import unsafe_text

logger = logging.getLogger(__name__)
card = channel_providers.slack_card()

KST = _dt.timezone(_dt.timedelta(hours=9), "KST")
SOURCES_SHOWN = 3  # 표준 알림이 직접 보이는 주소 수, 나머지는 개수로만 센다
DIGEST_BUDGET = 6000  # 묶음 메시지 항목 텍스트의 글자 예산, 메시지 하나의 Slack 한도보다 넉넉히 작다

_TITLES = {"finding.created": ("새 자격증명 노출", "New credential exposure"),
           "finding.location_added": ("새 위치에서 발견", "Found at a new location"),
           "finding.reappeared": ("제거 후 다시 노출", "Exposure reappeared"),
           "finding.severity_raised": ("심각도 상승", "Severity raised")}
_SEVERITY = {"CRITICAL": ("심각", "Critical"), "HIGH": ("높음", "High"), "MEDIUM": ("보통", "Medium"),
             "LOW": ("낮음", "Low"), "INFO": ("정보", "Info"), "NONE": ("없음", "None")}
# 검증 상태 이름은 콘솔 유효성 표시와 같은 낱말(폐기도 서비스에서 꺼진 키라 비활성)
_STATUS = {"Active": ("활성", "Active"), "Inactive": ("비활성", "Inactive"), "Revoked": ("비활성", "Inactive"),
           "Expired": ("만료", "Expired")}
# 검사를 시작한 것, 콘솔과 같은 표현(web/console/views/logs.tsx)
_TRIGGERS = {"MANUAL": ("직접 실행", "Manual"), "SCHEDULE": ("예약", "Scheduled"), "EVENT": ("변경 알림", "Change event"),
             "RESCAN": ("다시 검사", "Rescan"), "POLICY_SWEEP": ("룰 변경 재검사", "Rule change sweep"),
             "HISTORY": ("이력 검사", "History scan"), "RESUME": ("이어서", "Resumed")}
# 변경 이벤트의 출처, 실행이 기록한 값 그대로(cremore.engine.scanning.trigger_plan_engine.event_origin)
_ORIGINS = {"feed": ("피드", "feed"), "queue": ("큐", "queue"), "webhook": ("웹훅", "webhook")}


def render(items: list[dict], *, detail: str, language: str, buttons: bool = True) -> dict:
    """
    Slack 메시지 하나를 만듦: 알림 한 건은 전체 형식, 여러 건은 묶음

    어느 쪽으로 보낼지는 cremore/service/alert_delivery_service.py가 항목 수로 정한다.

    Args:
        items: 알림 항목 목록 (한 건이면 단일 메시지, 여러 건이면 묶음)
        detail: "standard" 또는 "minimal"
        language: "ko" 또는 "en"
        buttons: False면 콘솔 링크를 모두 텍스트로만 넣는다

    Returns:
        dict: Slack 메시지 본문(text·blocks와 서식 끄기 옵션)
    """
    say = _say(language)
    return _single(items[0], say, detail, buttons) if len(items) == 1 else _digest(items, say, detail, buttons)



def trial_message(console_url: str | None, *, language: str, buttons: bool = True) -> dict:
    """
    관리자 시험 발송 메시지: 알림이 올 곳과 알림에 실릴 콘솔 링크를 알린다

    Args:
        console_url: 콘솔 주소 (없으면 링크를 넣지 않는다)
        language: "ko" 또는 "en"
        buttons: False면 콘솔 링크를 텍스트로만 넣는다

    Returns:
        dict: Slack 메시지 본문
    """
    say = _say(language)
    title = say("CreMore Slack 탐지 알림 시험", "CreMore Slack detection alert test")
    lines = [say("새 탐지 알림이 이 채널로 옵니다. 알림에 비밀값은 들어가지 않습니다.",
                 "New detection alerts arrive in this channel. An alert never carries a secret value.")]
    if console_url:
        lines.append(f"{say('콘솔', 'Console')}: {_clean(console_url, 300)}")
    blocks = [{"type": "header", "text": _plain(title)},
              *card.fields([(say("메시지 종류", "Message type"), say("연결 확인 시험", "Connection test")),
                            (say("비밀 정보", "Secret values"), say("포함하지 않음", "Not included"))]),
              {"type": "section", "text": _plain("\n".join(lines[:-1] if console_url and buttons else lines))},
              {"type": "context", "elements": [_plain(say("연결 시험 메시지이며 실제 자격증명 탐지가 아닙니다.",
                                                         "This is a connection test, not a credential detection."))]}]
    if console_url and buttons:
        blocks.append({"type": "actions", "elements": [_button(say("콘솔 열기", "Open the console"), console_url + "/",
                                                                "open_console")]})
    return _message("\n".join([title, *lines]), blocks, severity="INFO", kicker=say("CreMore · 연결 시험", "CreMore · Connection test"))


def _single(item, say, detail, buttons) -> dict:
    title = _title(item, say)
    lines = _lines(item, say, detail)
    link = item.get("link")
    if link:
        lines.append(f"{say('콘솔', 'Console')}: {_clean(link, 600)}")
    # 외부 이름은 계속 plain_text로 두고 필드 배치만 바꾼다. 라벨 뒤의 URL 콜론은 분리하지 않는다.
    display_lines = lines[:-1] if link and buttons else lines
    pairs = ([(say("평가 등급", "Severity"), _severity(item["severity"], say))] +
             [tuple(line.split(": ", 1)) for line in display_lines if ": " in line]) if detail != "minimal" else [
                 (say("평가 등급", "Severity"), _severity(item["severity"], say)),
                 (say("유형", "Type"), _clean(_type(item, say), 100)),
                 (say("발견 위치", "Found in"), _clean(_source(item.get("source_type")), 60))]
    if detail == "minimal" and link and not buttons:
        pairs.append((say("콘솔", "Console"), _clean(link, 600)))
    blocks = [{"type": "header", "text": _plain(_fit(title, HEADER_MAX))}, *card.fields(pairs)]
    if link and buttons:
        blocks.append({"type": "actions", "elements": [_button(say("콘솔에서 열기", "Open in console"), link, "open_finding")]})
    ids = f"Credential ID {_clean(item['credential_id'], 40)} · {say('이벤트', 'Event')} {_clean(item['event_id'], 40)}"
    blocks.append({"type": "context", "elements": [_plain(ids)]})
    return _message("\n".join([title, *lines]), blocks, severity=item["severity"],
                    kicker=say("CreMore · 자격증명 탐지", "CreMore · Credential detection"))


def _digest(items, say, detail, buttons) -> dict:
    title = say(f"CreMore 새 탐지 {len(items)}건", f"CreMore: {len(items)} new detections")
    blocks, used = [{"type": "header", "text": _plain(title)}], 0
    for number, item in enumerate(items):
        if number:
            blocks.append({"type": "divider"})
        link = item.get("link")
        tail = [f"{say('콘솔', 'Console')}: {_clean(link, 600)}" if link else f"Credential ID {_clean(item['credential_id'], 40)}",
                f"{say('이벤트', 'Event')} {_clean(item['event_id'], 40)}"]
        text = "\n".join([_title(item, say), *_lines(item, say, detail), *tail])
        if used + len(text) > DIGEST_BUDGET:  # 예산을 넘으면 나머지는 간단 형식으로 넣는다
            text = "\n".join([_title(item, say), *_lines(item, say, "minimal"), *tail])
        text = _fit(text, TEXT_MAX)
        used += len(text)
        block = {"type": "section", "text": _plain(text)}
        if link and buttons:
            block["accessory"] = _button(say("열기", "Open"), link, f"open_finding_{number}")
        blocks.append(block)
    return _message("\n".join([title, *[_title(item, say) + " · " + _lines(item, say, "minimal")[0] for item in items]]),
                    blocks, severity=card.highest({item["severity"] for item in items}),
                    kicker=say("CreMore · 탐지 요약", "CreMore · Detection digest"))


def _lines(item, say, detail) -> list[str]:
    type_name, source = _clean(_type(item, say), 100), _clean(_source(item.get("source_type")), 60)
    if detail == "minimal":
        return [f"{type_name} · {source}"]
    issuer = item.get("provider")
    lines = [f"{say('유형', 'Type')}: {type_name}" + (f" · {say('발급', 'Issuer')}: {_clean(issuer, 60)}" if issuer else ""),
             f"{say('검증', 'Verification')}: {say(*_STATUS.get(item.get('status'), ('미확인', 'Not verified')))}",
             f"{say('발견 위치', 'Found in')}: {source}"
             + (f" · {_name(item['connection'], 100, say)}" if item.get("connection") else "")]
    if item.get("previous_severity"):
        lines.insert(0, f"{say('심각도', 'Severity')}: {_severity(item['previous_severity'], say)} → "
                        f"{_severity(item['severity'], say)}")
    resource, location = item.get("resource"), item.get("location")
    if resource and resource != location:
        lines.append(f"{say('리소스', 'Resource')}: {_name(resource, 200, say)}")
    line = item.get("line") if type(item.get("line")) is int and item["line"] > 0 else None
    if location or line:
        place = _name(_place(location), 500, say) if location else ""
        number = say(f"{line}행", f"line {line}") if line else ""
        lines.append(f"{say('위치', 'Location')}: " + (f"{place} ({number})" if place and number else place or number))
    seen = item.get("first_seen")
    if seen is not None:
        seen = seen.replace(tzinfo=_dt.UTC) if seen.tzinfo is None else seen
        lines.append(f"{say('처음 발견', 'First seen')}: " + say(seen.astimezone(KST).strftime("%Y-%m-%d %H:%M KST"),
                                                                seen.astimezone(_dt.UTC).strftime("%Y-%m-%d %H:%M UTC")))
    if item.get("trigger") in _TRIGGERS:
        started = say(*_TRIGGERS[item["trigger"]])
        origin = _ORIGINS.get(item.get("origin")) if item["trigger"] == "EVENT" else None
        if origin:
            started = say(f"{started}({origin[0]})", f"{started} ({origin[1]})")
        lines.append(f"{say('검사 시작', 'Scan started by')}: {started}")
    if shown := [_source_address(entry, say) for entry in (item.get("sources") or [])[:SOURCES_SHOWN]]:
        # 합계는 조회가 본 서로 다른 주소를 모두 센다. sources_more는 셀 수 있는 한도를 넘었다는 뜻이라 합계는 하한이다.
        # 보인 주소 밖에 알려진 것이 없는 하한은 숫자 없이 그렇다고만 쓴다("+0 이상"은 잡음으로 읽힌다).
        rest, more = max((item.get("sources_total") or 0) - len(shown), 0), bool(item.get("sources_more"))
        tail = (say(f" +{rest:,}" + (" 이상" if more else ""), f" +{rest:,}" + ("+" if more else "")) if rest
                else say(", 더 있을 수 있음", ", possibly more") if more else "")
        lines.append(f"{say('최근 사용 출처', 'Recently used from')}: " + ", ".join(shown) + tail)
    others, more = item.get("others") or 0, bool(item.get("others_more"))  # more: 앞쪽 행만 세었다는 뜻
    lines.append(f"{say('다른 열린 위치', 'Other open locations')}: "
                 + say(f"{others:,}곳" + (" 이상" if more else ""), f"{others:,}" + ("+" if more else "")))
    return lines


def _title(item, say) -> str:
    return f"[{_severity(item['severity'], say)}] {say(*_TITLES[item['kind']])}"


def _source_address(entry, say) -> str:
    """조회가 본 키 사용 주소와 그 시각. CloudTrail의 AWS 서비스 호스트는 IP 주소가 아니므로 따로 표시한다"""
    address = _clean(entry.get("address"), 100)
    text = say(f"AWS 서비스 {address}", f"AWS service {address}") if entry.get("kind") == "AWS_INTERNAL" else address
    try:
        at = _dt.datetime.fromisoformat(entry["last_seen_at"])
    except (KeyError, TypeError, ValueError):
        logger.debug("_source_address: handled exception", exc_info=True, extra=STACK_ONLY)
        return text
    at = at.replace(tzinfo=_dt.UTC) if at.tzinfo is None else at
    return f"{text} ({say(at.astimezone(KST).strftime('%Y-%m-%d %H:%M KST'), at.astimezone(_dt.UTC).strftime('%Y-%m-%d %H:%M UTC'))})"


def _severity(value, say) -> str:
    return say(*_SEVERITY.get(value, ("미확인", "Unknown")))


@lru_cache(maxsize=1)
def _type_names() -> dict:
    # (발급자, 유형)마다 탐지 규칙 카탈로그의 이름. 그 쌍의 탐지 규칙끼리 이름이 다르면 이름이 없다.
    # 단, 유형 이름 그대로인 탐지 규칙이 있으면 그 이름을 쓴다(GITHUB_TOKEN: 변형들 옆의 "GitHub token").
    from cremore.engine.detection.detector_registry_engine import managed_definitions

    names, own = {}, {}
    for definition in managed_definitions():
        key, name = (definition.catalog.provider, definition.catalog.credential_type), definition.catalog.name
        if not definition.catalog.default_enabled and key in names:
            continue
        names[key] = name if names.get(key, name) == name else None
        if name.lower() == key[1].replace("_", " ").lower():
            own.setdefault(key, name)
    return {**names, **own}


def _type(item, say) -> str:
    provider, code = item.get("provider"), str(item.get("credential_type") or "")
    if provider == "custom":
        return say("사용자 규칙 일치", "Custom rule match")
    return (_type_names().get((provider, code)) or " ".join(word.capitalize() for word in code.split("_") if word)
            or say("자격증명", "Credential"))


def _source(source_type) -> str:
    from cremore.engine.source.source_registry_engine import BY_SOURCE

    module = BY_SOURCE.get(source_type)
    return module.CAPABILITY["name"] if module else "Slack" if source_type == "slack" else str(source_type or "UNKNOWN")


def _place(value: str) -> str:
    """보여 줄 위치. URL은 scheme·호스트·포트·경로만 남긴다"""
    if "://" not in value:
        return value
    try:
        parts = urlsplit(value)
        host, port = parts.hostname or "", f":{parts.port}" if parts.port is not None else ""
    except ValueError:  # urlsplit이 거절하는 주소(범위 밖 포트): 토큰이 실릴 수 있는 부분을 직접 잘라 낸다
        logger.debug("_place: handled exception", exc_info=True, extra=STACK_ONLY)
        return re.sub(r"^([A-Za-z][A-Za-z0-9+.-]*://)[^/]*@", r"\1", value.split("#", 1)[0].split("?", 1)[0])
    return f"{parts.scheme}://{f'[{host}]' if ':' in host else host}{port}{parts.path}"


def _name(value, limit: int, say) -> str:
    """스캔한 소스에서 온 이름. 자격증명처럼 생기지 않았을 때만 길이를 제한해 보인다"""
    text = " ".join("".join(" " if unsafe_text(char) else char for char in str(value)).split())
    if safe_fact_text(text) is None:
        return say("(표시하지 않음 · 콘솔에서 확인)", "(not shown · see the console)")
    return _clean(text, limit)


def _clean(value, limit: int) -> str:
    """일반 텍스트 한 줄: 제어·양방향 문자 제거, 길이 제한, & < > 이스케이프"""
    text = " ".join("".join(" " if unsafe_text(char) else char for char in str(value)).split())
    text = text if len(text) <= limit else text[:limit - 1] + "…"
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _fit(text: str, limit: int) -> str:
    """이스케이프한 텍스트를 엔티티가 쪼개지지 않게 Slack 한도에 맞춰 자름"""
    if len(text) <= limit:
        return text
    cut = text[:limit - 1]
    amp = cut.rfind("&")
    return (cut[:amp] if amp != -1 and ";" not in cut[amp:] else cut) + "…"


def _say(language):
    return (lambda ko, en: ko) if language == "ko" else (lambda ko, en: en)


def _plain(text: str) -> dict:
    return {"type": "plain_text", "text": text, "emoji": False}


def _button(label: str, url: str, action: str) -> dict:
    return {"type": "button", "text": _plain(label), "url": url, "action_id": action, "style": "primary"}


def _message(text: str, blocks: list[dict], *, severity="UNKNOWN", kicker="CreMore · Security alert") -> dict:
    return card.message(text, blocks, severity=severity, kicker=kicker)

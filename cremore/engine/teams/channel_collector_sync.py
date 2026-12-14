"""
Teams 수집기: 승인된 팀 하나의 채널 메시지·답글·첨부(카드 등 메시지에 담긴 내용)

1. 채널: 팀의 채널 목록을 실행마다 읽어(새 채널도 들어온다) 범위의 paths·excluded_paths(채널 ID)로 거른다. 목록에 없는 채널의 다
   읽은 시각은 버린다(되살리거나 앱을 다시 넣어 다시 보이면 처음부터 읽는다)
2. 메시지: 채널마다 스레드(첫 메시지 + 답글)를 답글까지 합친 마지막 수정 시각 순으로 읽어, 지난 실행이 다 읽은 시각보다 오래된
   스레드가 나오면 멈춘다(처음은 남은 메시지 전부, 그 뒤는 새로 쓰거나 고친 스레드만 — 같은 시각은 다시 읽는다). 답글이 한 쪽을 넘으면
   replies@odata.nextLink를 따라간다
3. 본문은 HTML 표시를 걷어 낸 글(제목 포함), 첨부는 카드처럼 메시지에 내용이 담긴 것만 따로 객체로 읽는다. 파일 첨부(SharePoint·
   OneDrive에 있는 파일)는 내용을 읽지 않고 수만 센다(Teams는 메시지 글만 검사한다 — 파일을 읽는 권한을 받지 않는다)
4. 지운 메시지·시스템 메시지는 읽지 않는다. 앱을 넣지 않은 비공개·공유 채널(403)은 건너뛰고 '읽지 않음'으로 센다
   (채널 권한은 팀에 넣은 앱의 표준 채널에만 미친다 —
   https://learn.microsoft.com/en-us/microsoftteams/platform/graph-api/rsc/resource-specific-consent)
5. 노출 하나 다시 검사(exact_paths — 노출 위치): 그 채널을 처음부터 다시 걸어 그 위치의 메시지·첨부만 낸다. 루트 상태는 바꾸지
   않는다(한계: 채널 하나를 다 읽는다 — 그 위치가 보이지 않으면 6처럼 그 메시지 하나만 묻는다)
6. 저장된 노출의 메시지가 아직 있는지: 스레드는 지난번 시각 뒤만 읽으므로, 이번에 목록에서 보지 못한 저장된 메시지는 지워졌는지 따로
   본다. 지워짐은 셋이다 — 목록에서 본 메시지의 deletedDateTime(그 메시지·첨부), 채널 목록을 끝까지 받았는데 앞 실행이 표준 채널로 본
   채널이 없음(그 채널의 모든 위치 — 표준 채널은 팀에 넣은 앱에 늘 보인다), 메시지·답글 하나 읽기(get chatMessage —
   https://learn.microsoft.com/en-us/graph/api/chatmessage-get?view=graph-rest-1.0)의 deletedDateTime·404(Graph 404는 없는 자원 —
   https://learn.microsoft.com/en-us/graph/errors). 비공개·공유 채널이 목록에 없는 것은 모른다(앱을 그 채널에서 빼도 빠질 수 있다) —
   그 메시지를 하나씩 묻고, 403이면 이번 검사에서 그 채널은 더 묻지 않는다. 401·한도·바쁜 서버·닿지 않음은 남은 확인을 다음 검사로
   미루고, 모르는 답은 그대로 둔다(거두지도, 읽지 못한 것으로 세지도 않는다). 한 검사에 메시지 _CHECKS_PER_SCAN개까지, 요청 예산이
   _CHECK_RESERVE 넘게 남았을 때만 — 많으면 검사마다 이어서 돌아가며 확인한다(진행 messages_checked, 표준 채널 standard는
   durable_state — 읽기 실패가 있는 실행도 남긴다)

노출 위치는 팀 안의 상대 경로다: 첫 메시지 <채널 ID>/<메시지 ID>, 답글 <채널 ID>/<첫 메시지 ID>/<답글 ID>, 첨부는 그 뒤에 #attachment/<ID>.
한계: 실시간 알림(변경 구독)은 받지 않는다 — 검사 주기마다 읽는다. 1:1·그룹 채팅(채널이 아닌 대화)은 읽지 않는다. 지운 메시지를
되살리면(undoSoftDelete) 수정 시각이 바뀌어 다음 검사가 다시 읽는다고 본다(lastModifiedDateTime은 고칠 때마다 바뀐다 — 되살림을 따로
적은 공식 문장은 없다).
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import html
import logging
import re
from collections import Counter
from collections.abc import Iterator
from urllib.parse import quote

from cremore.engine.collector.collector_base_engine import (
    CollectedObject,
    CollectorError,
    path_under,
    run_stop,
)
from cremore.engine.detection.detection_model import ResourceRef
from cremore.engine.teams.graph_call_engine import PAGE, GraphToken, get, pages
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

SOURCE_TYPE = "teams"
_BREAK = re.compile(r"<\s*(br|/p|/div|/li|/tr|/h[1-6]|/pre)\b[^>]*>", re.IGNORECASE)
_TAG = re.compile(r"<[^>]*>")
# 한계: 저장된 메시지가 아직 있는지 한 검사에 이만큼(메시지·답글 하나가 요청 하나)만 묻는다 — 더 많으면 검사마다 이어서 돌아가며
# 확인한다. 요청 예산이 _CHECK_RESERVE 넘게 남았을 때만(확인 때문에 검사가 예산으로 멈추지 않게)
_CHECKS_PER_SCAN = 50
_CHECK_RESERVE = 100
_BUSY = (429, 502, 503, 504)


def message_text(message: dict) -> bytes:
    """메시지 제목과 본문을 글로(HTML이면 줄 바꿈 표시는 줄로, 다른 표시는 지우고 문자 참조는 풀어서)"""
    body = message.get("body") if isinstance(message.get("body"), dict) else {}
    content = body.get("content") if isinstance(body.get("content"), str) else ""
    if str(body.get("contentType") or "").lower() == "html":
        content = html.unescape(_TAG.sub("", _BREAK.sub("\n", content)))
    subject = message.get("subject") if isinstance(message.get("subject"), str) else ""
    return "\n".join(part for part in (subject, content) if part).encode()


def stamp(value) -> str:
    """Graph 시각을 견줄 수 있는 한 꼴로(UTC, 소수 여섯 자리 — 자릿수가 달라도 순서가 맞게), 읽지 못하면 빈 글"""
    try:
        return _dt.datetime.fromisoformat(str(value)).astimezone(_dt.UTC).isoformat(timespec="microseconds")
    except ValueError:
        return ""


def state_key(channel: str) -> str:
    """루트 상태에서 채널 하나를 가리키는 키(채널 ID의 SHA-256 앞 12자 — 저장 금지 키와 겹치지 않는다)"""
    return hashlib.sha256(channel.encode()).hexdigest()[:12]


def _channel_path(team: str, channel: str) -> str:
    return f"/v1.0/teams/{quote(team, safe='')}/channels/{quote(channel, safe=':@.')}"


def message_spot(location: str) -> str | None:
    """노출 위치의 메시지 자리(<채널>/<메시지> 또는 <채널>/<첫 메시지>/<답글> — 첨부 표시를 뗀다), 모양이 다르면 None"""
    spot = location.split("#", 1)[0]
    parts = spot.split("/")
    return spot if len(parts) in (2, 3) and all(parts) else None


def _spot_key(spot: str) -> str:
    """돌아가며 확인할 차례의 키(메시지 자리의 SHA-256 — 채널·메시지 ID를 상태에 남기지 않는다)"""
    return hashlib.sha256(spot.encode()).hexdigest()


class TeamsCollector:
    """
    Teams 팀 하나의 수집기

    Args:
        client: httpx 호환 클라이언트(리다이렉트를 따르지 않는다)
        tenant: 테넌트 ID
        client_id: 앱 등록의 클라이언트 ID
        private_key: 개인 키 PEM + 인증서 PEM
        root: {"team": 팀 ID, "paths": [채널 ID…](비면 전부), "excluded_paths": [채널 ID…], "exact_paths"?: [노출 위치…]}
        max_object_bytes: 객체 크기 상한(넘으면 그 객체를 읽지 못한 것으로 센다)
        request_budget: 실행의 요청 예산
        provider_state: 지난번 루트 실행이 남긴 상태({"since": {state_key: 다 읽은 스레드의 마지막 수정 시각}})
        watched_keys: 저장된 노출의 위치(이번에 목록에서 보지 못한 것은 아직 있는지 묻는다)
        durable_state: 실행이 완전하지 않아도 남는 상태({"standard": [앞 실행이 본 표준 채널의 state_key],
            "messages_checked": 마지막으로 물은 메시지 자리의 _spot_key})
    """

    # 지운 메시지·채널은 _check_watched가 확인한 것만 거둔다(목록에 없다는 것만으로는 거두지 않는다)
    authoritative_listing = False

    def __init__(self, client, *, tenant, client_id, private_key, root, max_object_bytes, request_budget=None,
                 provider_state=None, watched_keys=None, durable_state=None):
        self.client, self.root, self.max_object_bytes = client, root, max_object_bytes
        self.tenant, self.team = tenant, str(root["team"])
        self.token = GraphToken(client, tenant=tenant, client_id=client_id, private_key=private_key)
        self.request_budget = request_budget
        self.failed_objects = 0
        exact = root.get("exact_paths")
        self.exact = None if exact is None else {str(p).split("#", 1)[0] for p in exact}
        # 읽지 않음: 앱을 넣지 않은 비공개·공유 채널, 파일 첨부(메시지 글만 검사한다)
        self.unread = Counter()
        self.provider_state = {"since": dict((provider_state or {}).get("since") or {})}
        durable = durable_state if isinstance(durable_state, dict) else {}
        standard = durable.get("standard")
        self.standard = (frozenset(standard) if isinstance(standard, list) and all(isinstance(k, str) for k in standard)
                         else frozenset())
        checked = durable.get("messages_checked")
        self.checked = checked if exact is None and isinstance(checked, str) and len(checked) == 64 else None
        # 저장된 노출: 메시지 자리 -> 그 자리의 위치(본문·첨부). 다시 검사는 그 위치만
        self.spots: dict[str, set[str]] = {}
        for location in exact if exact is not None else watched_keys or ():
            if (spot := message_spot(str(location))) is not None:
                self.spots.setdefault(spot, set()).add(str(location))
        self.confirmed_missing_keys: set[str] = set()
        # 이번에 목록에서 본 메시지 자리(지운 것 포함), 이번 검사에서 더 묻지 않을 채널(403·404), 이번 채널 목록과 그 표준 채널
        self.seen: set[str] = set()
        self.skipped: set[str] = set()
        self.listed: set[str] | None = None
        self.listed_standard: list[str] | None = None

    @property
    def request_budget(self):
        """실행의 요청 예산(토큰 받기도 같은 예산에서 센다). 루트 실행이 만든 뒤 내구 예산으로 바꿔 넣는다"""
        return self.token.budget

    @request_budget.setter
    def request_budget(self, budget):
        self.token.budget = budget

    @property
    def unread_reasons(self) -> dict:
        """읽지 않은 것의 사유 코드별 수(검사 기록 화면)"""
        return dict(self.unread)

    @property
    def durable_state(self) -> dict:
        """실행이 완전하지 않아도 남길 상태: 표준 채널(채널 목록을 받았으면 이번 것), 마지막으로 물은 메시지 자리(돌아가며 확인)"""
        standard = self.listed_standard if self.listed_standard is not None else sorted(self.standard)
        return {**({"standard": standard} if standard else {}), **({"messages_checked": self.checked} if self.checked else {})}

    def channels(self) -> list[str]:
        """범위 안의 채널 ID(실행마다 목록을 읽는다 — 새 채널 포함). 끝까지 받은 목록과 그 표준 채널을 남긴다"""
        paths, excluded = self.root.get("paths") or [], self.root.get("excluded_paths") or []
        found, listed, standard = [], set(), set()
        for item in pages(self.client, self.token, f"/v1.0/teams/{quote(self.team, safe='')}/channels",
                          budget=self.request_budget):
            channel = item.get("id")
            if not isinstance(channel, str) or not channel:
                continue
            listed.add(channel)
            if item.get("membershipType") == "standard":
                standard.add(state_key(channel))
            if (not path_under(channel, excluded) and (not paths or channel in paths)
                    and (self.exact is None or any(p.split("/", 1)[0] == channel for p in self.exact))):
                found.append(channel)
        self.listed, self.listed_standard = listed, sorted(standard)
        if self.exact is None:
            keys = {state_key(channel) for channel in listed}
            self.provider_state["since"] = {k: v for k, v in self.provider_state["since"].items() if k in keys}
        return sorted(found)

    def collect(self) -> Iterator[CollectedObject]:
        """채널마다 새로 쓰거나 고친 스레드의 메시지·답글·첨부, 그 뒤 저장된 메시지가 아직 있는지"""
        for channel in self.channels():
            yield from self._channel(channel)
        self._check_watched()

    def _ref(self, location, revision, size):
        return ResourceRef(source_type=SOURCE_TYPE, resource=self.team, location=location, revision=revision, size=size,
                           metadata={"source_instance": self.tenant})

    def _channel(self, channel):
        key = state_key(channel)
        since = (self.provider_state["since"].get(key) or "") if self.exact is None else ""
        newest = since
        try:
            for thread in pages(self.client, self.token, _channel_path(self.team, channel) + "/messages",
                                params={"$top": str(PAGE), "$expand": "replies"}, budget=self.request_budget):
                replies = [r for r in thread.get("replies") or [] if isinstance(r, dict)]
                more = thread.get("replies@odata.nextLink")
                if isinstance(more, str):
                    replies += list(pages(self.client, self.token, more, budget=self.request_budget))
                changed = max((stamp(m.get("lastModifiedDateTime")) for m in [thread, *replies]), default="")
                if since and changed < since:
                    break  # 목록은 스레드의 마지막 수정 시각 순이다: 그 뒤는 지난 실행이 다 읽었다
                newest = max(newest, changed)
                root_id = str(thread.get("id") or "")
                yield from self._message(thread, f"{channel}/{root_id}")
                for reply in replies:
                    yield from self._message(reply, f"{channel}/{root_id}/{reply.get('id')}")
        except CollectorError as exc:
            if exc.code == "TEAMS_ACCESS_DENIED":  # 앱을 넣지 않은 비공개·공유 채널
                self.unread["TEAMS_CHANNEL_FORBIDDEN"] += 1
                self.skipped.add(channel)
                return
            if exc.code == "TEAMS_NOT_FOUND":  # 그사이 지운 채널
                self.skipped.add(channel)
                return
            raise
        if newest and self.exact is None:
            self.provider_state["since"][key] = newest

    def _message(self, message, location):
        self.seen.add(location)
        if message.get("deletedDateTime"):
            self.confirmed_missing_keys.update(self.spots.get(location, ()))  # 지운 메시지(그 첨부까지)
            return
        if message.get("messageType") not in (None, "message"):
            return
        revision = str(message.get("etag") or message.get("lastModifiedDateTime") or "")
        yield from self._object(location, revision, message_text(message))
        for attachment in message.get("attachments") or []:
            if not isinstance(attachment, dict):
                continue
            if attachment.get("contentType") == "reference":
                if self.exact is None or location in self.exact:
                    self.unread["TEAMS_FILES_PENDING"] += 1  # SharePoint·OneDrive 파일(내용은 읽지 않는다)
            elif isinstance(attachment.get("content"), str) and attachment["content"]:
                yield from self._object(f"{location}#attachment/{attachment.get('id')}", revision, attachment["content"].encode())

    def _object(self, location, revision, data):
        if not data or (self.exact is not None and location.split("#", 1)[0] not in self.exact):
            return
        if len(data) > self.max_object_bytes:
            self.failed_objects += 1
            return
        yield CollectedObject(self._ref(location, revision, len(data)), data)

    # 저장된 메시지가 아직 있는지

    def _check_watched(self) -> None:
        """
        이번에 목록에서 보지 못한 저장된 메시지가 아직 있는지 보고, 지워진 것의 위치만 confirmed_missing_keys에 넣는다

        앞 실행이 표준 채널로 본 채널이 끝까지 받은 목록에 없으면 그 채널의 저장된 위치 모두(묻지 않는다). 나머지는 메시지 자리를
        _spot_key 차례로 놓고 앞 검사가 멈춘 다음부터 _CHECKS_PER_SCAN개를 하나씩 묻는다 — 다음 검사가 이어서, 끝까지 물었으면
        처음부터(한 검사 안에서는 되감지 않는다). 403은 그 채널만 이번 검사에서 더 묻지 않고, 401·한도·바쁜 서버·닿지 않음이면 남은
        확인을 다음 검사로 미룬다. 실행 취소·예산 소진은 그대로 올린다
        """
        if not self.spots or self.listed is None:
            return
        gone = {spot.split("/", 1)[0] for spot in self.spots} - self.listed
        gone = {channel for channel in gone if state_key(channel) in self.standard}
        units = {}
        for spot, locations in self.spots.items():
            if spot.split("/", 1)[0] in gone:
                self.confirmed_missing_keys |= locations
            elif spot not in self.seen:
                units[spot] = locations
        order = sorted(units, key=_spot_key)
        start = next((i for i, spot in enumerate(order) if self.checked and _spot_key(spot) > self.checked), 0)
        budget, asked = self.request_budget, 0
        for spot in order[start:]:
            if asked >= _CHECKS_PER_SCAN:
                return
            channel = spot.split("/", 1)[0]
            if channel not in self.skipped:
                # 다시 검사는 그 위치 몇 개뿐이라 예산을 남기지 않는다
                if self.exact is None and budget is not None and budget.limit - budget.used <= _CHECK_RESERVE:
                    return
                try:
                    answer = self._present(spot)
                except CollectorError as exc:
                    if run_stop(exc):
                        raise
                    logger.debug("TeamsCollector._check_watched: presence check stopped", exc_info=True, extra=STACK_ONLY)
                    return  # 닿지 않음·토큰 못 받음: 남은 확인은 다음 검사로(이 검사는 실패로 세지 않는다)
                if answer == "stop":
                    return
                asked += 1
                if answer == "denied":
                    self.skipped.add(channel)
                elif answer == "gone":
                    self.confirmed_missing_keys |= units[spot]
            self.checked = _spot_key(spot)

    def _present(self, spot) -> str:
        """
        메시지·답글 하나가 있는지(get chatMessage — 본문은 쓰지 않고 버린다): present·gone(deletedDateTime·404)·unknown·
        denied(403 — 그 채널)·stop(401·한도·바쁜 서버)
        """
        parts = spot.split("/")
        path = _channel_path(self.team, parts[0]) + "/messages/" + quote(parts[1], safe="")
        if len(parts) == 3:
            path += "/replies/" + quote(parts[2], safe="")
        try:
            response = get(self.client, self.token, path, budget=self.request_budget)
        except ValueError:  # 닫힌 목록 밖 모양(보내지 않았다)
            return "unknown"
        status = response.status_code
        if status == 404:
            return "gone"
        if status == 403:
            return "denied"
        if status == 401 or status in _BUSY:
            return "stop"
        try:
            body = response.json() if status == 200 else None
        except ValueError:
            body = None
        if not isinstance(body, dict) or str(body.get("id")) != parts[-1]:
            return "unknown"
        return "gone" if body.get("deletedDateTime") else "present"

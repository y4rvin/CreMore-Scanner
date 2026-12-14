"""
Slack 실시간 감시의 끊긴 구간·지난 기간 다시 읽기

1. 열린 구간을 하나씩 잡는다(채널 없는 구간은 감시하는 채널마다 나눈다)
2. conversations.history(oldest·latest·inclusive·쪽 커서)로 한 쪽을 읽고, 답글이 있는 메시지는 conversations.replies로
3. 메시지마다 이벤트와 같은 처리(SlackMonitorService.process)에 넣는다 — 영수증 키 history:<채널>:<ts>, 오래된 판 막기 그대로,
   다시 읽은 지난 메시지에는 경고 댓글을 달지 않는다(탐지 결과·노출만)
4. 한도 응답은 Retry-After만큼 기다리고, 그 밖의 실패는 SLACK_DLP_MAX_ATTEMPTS번까지 다시 한다

공식 문서: https://docs.slack.dev/reference/methods/conversations.history/ (Tier 3, oldest·latest·inclusive·cursor, 쪽은 200 이하
권장), https://docs.slack.dev/apis/web-api/rate-limits/ (429의 Retry-After). 한계: 지난 메시지의 답글은 부모가 그 구간에 있을 때만
읽는다(구간 밖 부모에 달린 답글은 읽지 않음).
"""

from __future__ import annotations

import logging

from cremore.config import SLACK_DLP_MAX_ATTEMPTS
from cremore.engine.governance import contact_setting_store as contact
from cremore.engine.slack import monitor_setting_engine as setup
from cremore.engine.slack import slack_connection_engine as connection
from cremore.engine.slack.gap_store import GapStore
from cremore.engine.slack.message_engine import history_message, iso_value
from cremore.utils.logger import STACK_ONLY
from cremore.utils.slack import SlackError

logger = logging.getLogger(__name__)
PAGE = 200


def plan_backfills(gaps, config):
    """
    감시에 넣은 채널마다 고른 지난 기간(backfill_days)을 구간 하나로 연다: 감시를 시작한 때까지(그 뒤는 이벤트가 온다).
    채널·감시 시작·기간이 같으면 한 번만 연다(기간을 늘리면 새 구간 — 겹친 메시지는 영수증·판이 막는다).

    Args:
        gaps: 끊긴 구간 저장(GapStore)
        config: 감시 설정(team_id·channels의 watch_started_at·backfill_days·조직 설치면 team_id)
    """
    for channel_id, channel in config["channels"].items():
        team = channel.get("team_id") or config.get("team_id")  # 조직 설치는 그 채널의 워크스페이스
        window = backfill_window(channel)
        if not team or window is None:
            continue
        gaps.record(team, channel_id, *window, "backfill",
                    key=(team, channel_id, channel["watch_started_at"], channel["backfill_days"]))


def backfill_window(channel):
    """채널이 지금 고른 지난 기간 구간 (from_ts, to_ts) — 감시 시작 − 일 수 ~ 감시 시작, 고르지 않았으면 None"""
    days, started = channel.get("backfill_days") or 0, iso_value(channel.get("watch_started_at"))
    if not days or started is None:
        return None
    end = started / 1_000_000
    return f"{end - days * 86400:.6f}", f"{end:.6f}"


class SlackBackfillService:
    """다시 읽기 한 걸음(step)을 수신 실행기의 따로 스레드가 되풀이한다"""

    def __init__(self, repo, settings, monitor, *, http_client_factory=None):
        self.repo, self.settings, self.monitor = repo, settings, monitor
        self.http_client_factory = http_client_factory
        self.gaps = GapStore(repo)

    def step(self):
        """
        열린 구간 하나의 한 쪽을 읽는다

        Returns:
            float | None: 기다릴 초(한도 응답), 읽을 것이 없으면 None, 바로 다음 걸음을 해도 되면 0
        """
        gap = self.gaps.next()
        if gap is None:
            return None
        config = setup.config(self.repo)
        if not gap["channel_id"]:
            # 감시하는 채널 모두의 구간: 채널마다 나눠 연다(나눈 구간의 ID는 원래 구간에 묶여 두 번 생기지 않는다).
            # 조직 설치는 채널마다 그 워크스페이스로(메시지 행 ID가 워크스페이스를 품는다)
            for channel_id, channel in config["channels"].items():
                self.gaps.record(channel.get("team_id") or gap["team_id"], channel_id, gap["from_ts"], gap["to_ts"],
                                 gap["reason"], key=(gap["id"], channel_id))
            self.gaps.update(gap["id"], state="done")
            return 0
        channel = config["channels"].get(gap["channel_id"])
        # 감시에서 뺀 채널·끈 감시, 관리자가 지난 기간을 바꾼(줄이거나 끈) 채널의 예전 지난 기간 구간은 더 읽지 않는다
        if (channel is None or not config["enabled"]
                or gap["reason"] == "backfill" and backfill_window(channel) != (gap["from_ts"], gap["to_ts"])):
            self.gaps.update(gap["id"], state="done")
            return 0
        try:
            read, cursor = self._page(gap, config)
        except contact.ContactError as exc:
            if exc.code == "SLACK_RATE_LIMITED":
                return float(exc.retry_after or 1)
            attempts = gap["attempts"] + 1
            logger.warning("Slack DLP backfill page failed: %s", exc.code, extra=STACK_ONLY)
            self.gaps.update(gap["id"], attempts=attempts, state="failed" if attempts >= SLACK_DLP_MAX_ATTEMPTS else "reading")
            return 1.0
        self.gaps.update(gap["id"], cursor=cursor, read_count=gap["read_count"] + read,
                         state="reading" if cursor else "done")
        return 0

    def _page(self, gap, config):
        """구간의 한 쪽(과 그 쪽 메시지의 답글)을 읽어 처리하고 (읽은 메시지 수, 다음 커서)를 돌려준다"""
        window = {"channel": gap["channel_id"], "oldest": gap["from_ts"], "latest": gap["to_ts"], "inclusive": "true"}
        read = 0
        with connection.bot_session(self.repo, self.settings, None, self.http_client_factory) as (call, _secret):
            page = call("conversations.history", data={**window, "limit": PAGE, **({"cursor": gap["cursor"]} if gap["cursor"] else {})})
            for raw in page.get("messages") or []:
                read += self._one(gap, config, raw)
                if raw.get("reply_count") and raw.get("thread_ts") == raw.get("ts"):
                    cursor = ""
                    while True:  # 답글(부모가 첫 줄로 다시 온다 — 영수증이 겹침을 막는다)
                        replies = call("conversations.replies", data={**window, "ts": raw["ts"], "limit": PAGE,
                                                                       **({"cursor": cursor} if cursor else {})})
                        read += sum(self._one(gap, config, item) for item in replies.get("messages") or []
                                    if item.get("ts") != raw["ts"])
                        cursor = (replies.get("response_metadata") or {}).get("next_cursor") or ""
                        if not cursor:
                            break
        return read, (page.get("response_metadata") or {}).get("next_cursor") or ""

    def _one(self, gap, config, raw):
        """메시지 하나를 이벤트와 같은 처리에 넣는다(대상이 아니면 0)"""
        message = history_message(raw, gap["team_id"], gap["channel_id"], config)
        if message is None:
            return 0
        try:
            self.monitor.count("backfill_" + self.monitor.process(message))
        except (contact.ContactError, SlackError):
            logger.debug("Slack DLP backfill message failed", exc_info=True, extra=STACK_ONLY)
            self.monitor.count("backfill_failed")
        return 1

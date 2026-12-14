"""페이지마다 저장한 CloudTrail 관측을 기존 인벤토리 응답으로 읽는다.

1. 연결의 현재 수집 세대만 읽고, 새 저장 상태가 없는 설치는 기존 실행 이력을 사용한다.
2. 승인·연결 판·계약·최신성을 확인해 관측의 현재성과 전체 기간의 수집 완료를 구분한다.
3. 선택한 기간 안의 행만 DB에서 제한해 읽고, 응답 한도를 넘으면 잘림을 명시한다.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime, timedelta

from cremore.config import AWS_INVENTORY_FRESHNESS_HOURS, AWS_INVENTORY_MAX_OBSERVATIONS
from cremore.engine.aws import account_access_checker as aws_access
from cremore.engine.coverage.cloudtrail_store import CloudTrailStore
from cremore.engine.coverage.coverage_store import CoverageStore
from cremore.utils.time_format import utc


def _time(value):
    """저장한 ISO 시각을 응답과 최신성 계산에 쓸 UTC 시각으로 바꾼다."""
    return utc(datetime.fromisoformat(value)) if isinstance(value, str) else utc(value)


def _operation_reports(connection, saved):
    """원본 이벤트 수와 구별한 실제 관측 수·조회 요청·실패 사유를 리전별로 유지한다."""
    state = saved["row"]["state"]
    start, end = _time(state["window_start"]), _time(state["window_end"])
    reports = []
    for region, row in state["regions"].items():
        windows = [row["recent"], row["backfill"]]
        reasons = {reason for window in windows for reason in window["reasons"]}
        reasons.update(state.get("data_reasons", ()))
        complete = (all(window["done"] and not window["failed"] for window in windows)
                    and row["covered_start"] and row["covered_end"]
                    and _time(row["covered_start"]) <= start and _time(row["covered_end"]) >= end)
        status = ("FAILED" if all(window["failed"] for window in windows) else
                  "COMPLETE" if complete and not reasons else "PARTIAL")
        pending = ("RECENT_COLLECTION_PENDING" if not row["recent"]["done"] else "BACKFILL_PENDING")
        if "trail_round" in state:
            trail = row["recent"]
            trail_errors = trail["reasons"]
            reports.append({"source": "TRAIL_S3", "operation": "READ_TRAIL_LOGS", "region": region,
                "status": "COMPLETE" if row.get("trail_finished") and not trail_errors else "PARTIAL",
                "records_observed": trail["events_read"], "requests": trail["requests"],
                "error_code": min(trail_errors) if trail_errors else None, "connection_id": str(connection["id"])})
            windows = [row["backfill"]]
            backfill = windows[0]
            if backfill["start"] >= backfill["end"]:
                continue
            reasons = set(backfill["reasons"]) | set(state.get("data_reasons", ()))
            complete = backfill["done"] and not backfill["failed"]
            status = "FAILED" if backfill["failed"] else "COMPLETE" if complete and not reasons else "PARTIAL"
            pending = "BACKFILL_PENDING"
        reports.append({"source": "EVENT_HISTORY", "operation": "LOOKUP_EVENTS", "region": region,
            "status": status, "records_observed": (windows[0]["events_read"] if "trail_round" in state
                                                    else saved.get("region_counts", {}).get(region, 0)),
            "requests": sum(window["requests"] for window in windows),
            "error_code": min(reasons) if reasons else None if complete else pending,
            "connection_id": str(connection["id"])})
    return reports


class CloudTrailViewStore:
    """실행 상태와 별개로 이미 커밋한 CloudTrail 관측을 읽는 투영 저장소."""

    def __init__(self, repo):
        self.repo = repo
        self.store = CloudTrailStore(repo)
        self.legacy = CoverageStore(repo)
        self._access = None

    def _access_reasons(self, connection, row):
        """더 넓었던 이전 승인의 관측이 새 승인의 현재 근거가 되지 않게 한다."""
        if self._access is None:
            approved = aws_access.approval(self.repo, aws_access.SCANNER)
            self._access = {}
            for account in self.repo.list_aws_accounts():
                refusal = aws_access.use_refusal(account, aws_access.SCANNER, approved)
                pin = aws_access.validation_key(account, aws_access.SCANNER, approved["revision"]) if approved else None
                self._access[account.account_id] = (pin, refusal)
        pin, refusal = self._access.get(connection["spec"].get("account_id"), (None, "ACCOUNT_NOT_REGISTERED"))
        reasons = {refusal} if refusal else set()
        if pin is None or pin != row["access_pin"]:
            reasons.add("AWS_ACCESS_REVISION_CHANGED")
        return reasons

    def _state(self, connection, maximum=None, *, include_usage=True, sessions=None, fold_usage=False):
        """새 페이지 저장소가 맡는 Event History 연결에만 상태를 읽는다."""
        spec = connection["spec"]
        if (spec.get("schema_version", 1) != 1 or spec.get("provider") != "aws_cloudtrail"
                or spec.get("cloudtrail_source", "event_history") not in ("event_history", "s3_history")):
            return None
        return self.store.read_view(connection["id"], limit=maximum, include_usage=include_usage, sessions=sessions,
                                    fold_usage=fold_usage)

    def _header(self, connection, saved, now, contract):
        """관측을 읽지 않고 수집 범위·진척과 현재성 판정을 기존 실행 모양으로 만든다."""
        row = saved["row"]
        state, spec = row["state"], connection["spec"]
        start, end = _time(state["window_start"]), _time(state["window_end"])
        committed = _time(state["last_committed_at"]) if state.get("last_committed_at") else None
        status = state["status"]
        reasons = set(state.get("reasons") or [])
        if not committed:
            status = "FAILED" if status == "FAILED" else "RUNNING"
            reasons.add("RECENT_COLLECTION_PENDING")
        elif status == "COMPLETE" and not state.get("scope_complete"):
            status = "PARTIAL"
            reasons.add("BACKFILL_PENDING")
        current_reasons = self._access_reasons(connection, row)
        run_id = state.get("run_id")
        valid_id = isinstance(run_id, str) and re.fullmatch(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", run_id)
        if not valid_id:
            current_reasons.add("CLOUDTRAIL_STATE_INCOMPLETE")
        if not saved.get("scope_current", True):
            current_reasons.add("SCOPE_CHANGED")
        if not connection["enabled"]:
            current_reasons.add("CONNECTION_DISABLED")
        if row["revision"] != connection["revision"]:
            current_reasons.add("SCOPE_CHANGED")
        if contract is not None and row["contract"] != contract:
            current_reasons.add("CONTRACT_CHANGED")
        if not committed or end + timedelta(hours=spec.get("freshness_hours", AWS_INVENTORY_FRESHNESS_HOURS)) < now:
            current_reasons.add("STALE_OR_RUNNING")
        reasons.update(current_reasons)
        return {"id": uuid.UUID(run_id) if valid_id else uuid.uuid5(
                uuid.NAMESPACE_URL, f"cremore-cloudtrail:{connection['id']}:{row['epoch']}"),
            "request_id": state.get("request_id", ""),
            "connection_id": connection["id"], "revision": row["revision"],
            "sequence": state.get("run_sequence", 0), "contract": row["contract"],
            "status": status, "reasons": sorted(reasons),
            "item_count": saved["item_count"] if committed else 0,
            "started_at": end, "finished_at": committed,
            "completeness": "API_LISTING" if status == "COMPLETE" else None,
            "window_start": start, "window_end": end,
            "scope_complete": bool(state.get("scope_complete")) and status == "COMPLETE",
            "current_evidence": bool(committed) and not current_reasons,
            "recent_ready": bool(state.get("recent_ready")) and not current_reasons,
            "operation_reports": _operation_reports(connection, saved),
            "cloudtrail_indexed": True, "epoch": str(row["epoch"]), "state_version": row["version"],
            "items": [], "truncated": False}

    def latest(self, connection, *, status=None, now=None, contract=None):
        """관측 본문을 읽지 않고 현재 수집 상태를 반환한다.

        Args:
            connection: 현재 수집 연결 행.
            status: 이 상태만 반환할 때 지정한다.
            now: 최신성을 계산할 시각. 없으면 현재 UTC.
            contract: 호출자가 확인한 현재 계약. 지정하면 이전 계약의 현재성을 낮춘다.

        Returns:
            dict | None: 페이지 수집 상태 또는 기존 실행 헤더.
        """
        saved = self._state(connection)
        if saved is None:
            return self.legacy.latest_run(connection["id"], status=status)
        result = self._header(connection, saved, utc(now or datetime.now(UTC)), contract)
        return result if status is None or result["status"] == status else None

    def snapshots(self, connection, *, limit=2, max_items=AWS_INVENTORY_MAX_OBSERVATIONS, now=None, contract=None,
                  include_usage=True, sessions=None, fold_usage=False):
        """선택 기간 안에 커밋한 관측을 응답 예산 안에서 읽는다.

        Args:
            connection: 현재 수집 연결 행.
            limit: 이전 실행 저장소로 읽을 때의 실행 수 한도.
            max_items: 응답에 실을 최대 관측 수. 초과 행은 DB에서 한 개만 더 확인한다.
            now: 최신성을 계산할 시각. 없으면 현재 UTC.
            contract: 현재 비교 계약. 다른 계약으로 수집한 행은 과거 근거로 남긴다.
            include_usage: False면 사용 이벤트 본문만 DB에서 빼고 발급·생성 근거를 읽는다(새 저장소는 관측 행, 이전
                방식은 배치 JSON에서 뺀다).
            sessions: CloudTrailStore.read_view의 sessions (오래된 STS 세션 발급 본문 거르기, 새 저장소만)
            fold_usage: True면 새 저장소(Event History 색인)에서 사용 이벤트를 (식별자, 리전)마다 대표 하나로 묶어
                읽는다. 이전 방식(S3 트레일·상태 없는 연결)은 실행마다 이벤트 단위로 돌려준다: 실행을 합쳐 묶는 것은
                호출자(발급·노출 비교 보고서)의 몫이다(fold_usage_events).

        Returns:
            list[dict]: 새 저장소의 현재 세대 한 개 또는 이전 방식의 실행 이력.
        """
        maximum = AWS_INVENTORY_MAX_OBSERVATIONS if max_items is None else max(0, min(max_items, AWS_INVENTORY_MAX_OBSERVATIONS))
        saved = self._state(connection, maximum, include_usage=include_usage, sessions=sessions, fold_usage=fold_usage)
        if saved is None:
            # 사용 근거를 읽지 않으면 이전 방식도 DB에서 사용 이벤트를 빼고 읽는다. 그래야 그 이벤트가 이
            # 연결의 항목 상한과 다음 연결의 행 예산을 쓰지 않는다
            return self.legacy.snapshots(connection["id"], limit=limit, max_items=maximum, include_usage=include_usage)
        result = self._header(connection, saved, utc(now or datetime.now(UTC)), contract)
        if result["finished_at"]:
            result.update(items=saved["items"], truncated=saved["truncated"])
        return [result]

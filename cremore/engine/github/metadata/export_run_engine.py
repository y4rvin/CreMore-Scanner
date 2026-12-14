"""
기존의 원자적 메타데이터 page·checkpoint 프로토콜 안에서 도는 Enterprise export 수명 주기

1. 처음이면 Enterprise 예약을 잡고, 제출 의도를 먼저 커밋한 뒤 export를 정확히 한 번 만듦
    1-1. 확인된 export ID 없이 끊긴 POST는 다시 보내지 않는다(submission_unknown)
2. 준비될 때까지 poll하며 기다림 (WAITING 페이지)
3. 준비되면 CSV를 받아 page_size 행마다 기록 페이지를 냄
    3-1. 이어 받을 때는 이미 낸 행까지의 정규화 근거 digest가 같아야 한다
4. 마지막 페이지에 설치 근거와 작업 보고를 붙임
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
from contextlib import closing
from copy import deepcopy
from datetime import UTC, datetime

from cremore.config import (
    GITHUB_EXPORT_RETRY_SECONDS,
    GITHUB_METADATA_MAX_RETRY_SECONDS,
)
from cremore.engine.coverage.metadata_model import MetadataPage
from cremore.engine.github.metadata import export_http_sync as export_http
from cremore.engine.github.metadata.export_csv_engine import ExportError, Projection, rows
from cremore.engine.github.metadata.metadata_http_sync import BudgetError, SourceError
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def _canonical(value):
    """checkpoint 비교용 값: 관측 시각을 빼고 fact·omission 목록 순서를 고정"""
    if isinstance(value, dict):
        return {key: _canonical(child) for key, child in value.items() if key not in {"observed_at", "read_at"}}
    if isinstance(value, list):
        result = [_canonical(child) for child in value]
        if result and all(isinstance(child, dict) and "name" in child for child in result):
            # 빈 마지막 사용을 명시적 null로 남기기 전에 만든 checkpoint도 그대로 맞게 한다
            result = [child for child in result if not (child["name"] == "last_used_at" and child.get("state") == "NULL")]
            result.sort(key=lambda child: child["name"])
        elif result and all(isinstance(child, dict) and "path" in child for child in result):
            result.sort(key=lambda child: (child["path"], child.get("reason", "")))
        return result
    return value


def _prefix(digest, records):
    # 이어 받기 cursor를 정규화한 근거(선택했으면 설치 키 digest 포함)에 묶는다.
    # 원본 행·다운로드 위치·SaaS·클라우드 해시는 checkpoint에 넣지 않는다.
    data = [_canonical(record.model_dump()) for record in records]
    digest.update(json.dumps(data, sort_keys=True, separators=(",", ":")).encode())
    digest.update(b"\n")


def collect(spec, run, current, transport, broker, *, value_context, spent, report, validate,
            control=None):
    """
    Enterprise export를 한 단계 진행하며 MetadataPage를 냄

    generator가 끝나며 돌려주는 값은 작업자가 미뤄야 하면 True, 이 소스가 끝났으면 False다. control은 작업자의
    영구적인 Enterprise 예약 서비스다. page 프로토콜은 멱등이 아닌 POST 한 번 전에 제출 의도를 먼저 커밋하며,
    확인된 export ID 없이 끊긴 POST는 다시 보내지 않는다.

    Args:
        spec: 수집 spec
        run: 실행 상태 (tasks·charge·checkpoint·degrade 등)
        current: 이 export 작업 (복사해서 쓴다)
        transport: 메타데이터 HTTP transport
        broker: 토큰 broker (token_for·export_identity·discovered·refused)
        value_context: SaaS·클라우드 해시를 지문화할 값 대조 맥락
        spent: 이 실행이 앞서 쓴 요청 수
        report: 작업 보고를 만드는 함수
        validate: 기록을 확인하는 함수
        control: Enterprise 예약 서비스 (없으면 export 상태를 저장하지 않는다)

    Returns:
        Iterator[MetadataPage]: 기록·checkpoint 페이지 (끝나며 True 또는 False를 돌려준다)
    """
    current = deepcopy(current)
    state = current.setdefault("export", {})
    # 예약이 생기기 전에 인증이 실패할 수 있다. 상태 저장이 그 실패를 예약 소유 오류 뒤에 가리지 않게 한다
    can_save = False

    def publish(records=(), *, waiting=False, reason=None, retry_after=GITHUB_EXPORT_RETRY_SECONDS):
        """기록을 확인·계산하고 작업 상태와 checkpoint를 담은 페이지를 만듦"""
        checked = validate(spec, list(records))
        run.charge(checked)
        run.tasks[current["id"]] = deepcopy(current)
        run.requests = spent + transport.requests
        run.refused = broker.refused()
        return MetadataPage(records=checked, checkpoint=run.checkpoint(),
            status="WAITING" if waiting else None, reasons=[reason] if reason else [],
            retry_after_seconds=max(1, min(GITHUB_METADATA_MAX_RETRY_SECONDS, math.ceil(retry_after))))

    def budget():
        """취소·시간·페이지 예산 확인"""
        transport.check()
        if run.out_of_time():
            raise BudgetError("TIME_BUDGET_EXCEEDED")
        if sum(task["pages"] for task in run.tasks.values()) >= spec.max_pages:
            raise BudgetError("PAGE_BUDGET_EXCEEDED")

    def save():
        """예약이 있고 저장할 수 있을 때만 export 상태를 저장"""
        if control is not None and can_save:
            control.save(dict(state))

    try:
        budget()
        bearer = broker.token_for("enterprise", run.enterprise)
        if control is not None:
            control.bind_identity(broker.export_identity(run.enterprise))
        can_save = bool(state.get("export_id"))
        if state and control is not None and (left := control.quota_wait_seconds()):
            # 이어 받는 export도 GitHub Enterprise의 429 기간을 기다린다. export 핸들은 checkpoint에 남는다
            yield publish(waiting=True, reason="GITHUB_EXPORT_QUOTA_WAIT", retry_after=left)
            return True
        # 1. 예약과 제출 의도 커밋 뒤 export를 정확히 한 번 만듦
        if not state:
            if control is not None:
                reserved = control.reserve()
                state.update(reserved)
                can_save = state.get("stage") not in {"quota_wait", "submission_unknown"}
                if state.get("stage") == "quota_wait":
                    # 할당량 대기는 플랫폼이 알린다. 새 export도, 빈 성공 실행도 만들지 않는다
                    raise ExportError("github_export_quota_wait")
            if not state.get("export_id"):
                if state.get("stage") in {"submitting", "submission_unknown"}:
                    raise ExportError("github_export_submission_unknown")
                moment = run.now() if callable(run.now) else datetime.now(UTC)
                state.update(stage="submitting", submitted_at=moment.astimezone(UTC).isoformat())
                save()
                # 작업자는 다음 페이지를 요청하기 전에, 곧 export를 밖에 제출하기 전에 이 의도를 커밋한다
                yield publish()
                moment = run.now() if callable(run.now) else datetime.now(UTC)
                state["submitted_at"] = moment.astimezone(UTC).isoformat()
                save()
                try:
                    created = export_http.create(transport, bearer)
                except SourceError as exc:
                    logger.debug("collect: operation could not complete", exc_info=True, extra=STACK_ONLY)
                    state["stage"] = ("quota_wait" if exc.status == 429 else "rejected"
                                      if exc.status in (401, 403, 404, 422) else "submission_unknown")
                    state["error"] = exc.code
                    if exc.retry_after:
                        state["retry_after_seconds"] = int(exc.retry_after)
                    save()
                    if exc.status == 429:
                        raise ExportError("github_export_quota_wait") from None
                    if exc.status in (401, 403, 404, 422):
                        raise
                    raise ExportError("github_export_submission_unknown") from None
                state.update(created)
                save()
                run.generated_at = state.get("as_of")
                yield publish(waiting=True, reason="GITHUB_EXPORT_QUEUED")
                return True
        if state.get("stage") in {"submitting", "submission_unknown"} or not state.get("export_id"):
            raise ExportError("github_export_submission_unknown")
        run.generated_at = state.get("as_of")
        if state.get("warnings"):
            current["warnings"] = list(state["warnings"])
            run.degrade("PARTIAL", "github_inventory_metadata_incomplete")
        # 2. 준비될 때까지 poll
        known = state.get("as_of")
        location = export_http.poll(transport, bearer, state)
        if control is not None and not control.confirm_read(state["export_id"]):
            raise ExportError("github_export_identity_changed")
        if state.get("as_of") != known:
            # GitHub는 스냅샷을 찍기 전까지 as_of가 null일 수 있다고 문서화한다
            run.generated_at = state["as_of"]
            save()
        if location is None:
            yield publish(waiting=True, reason="GITHUB_EXPORT_QUEUED")
            return True
        # 3. CSV를 받아 page_size 행마다 기록 페이지
        projection = Projection(spec, export=state["export_id"], generated_at=state.get("as_of"), value_context=value_context)
        cursor, expected = state.get("rows", 0), state.get("prefix")
        if (isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0
                or cursor and (not isinstance(expected, str) or len(expected) != 64)):
            raise ExportError("github_export_invalid_cursor")
        pending, digest, index = [], hashlib.sha256(), 0
        state["stage"] = "reading"
        save()
        with closing(export_http.download(transport, location)) as chunks:
            for index, raw in rows(chunks, check=budget):
                records = projection.project(index, raw)
                if any(omission.reason == "INVALID_PROVIDER_DIGEST" for record in records for omission in record.omissions):
                    run.degrade("PARTIAL", "invalid_provider_digest")
                    current["warnings"] = sorted(set(current["warnings"] + ["invalid_provider_digest"]))
                _prefix(digest, records)
                # 작업자에게 제어를 돌려주기 전에 일시적인 CSV 행(선택한 SaaS·클라우드 해시 포함)을 버린다
                del raw
                if index <= cursor:
                    if index == cursor and digest.hexdigest() != expected:
                        raise ExportError("github_export_content_changed")
                    continue
                pending.extend(records)
                if (index - cursor) % spec.options.page_size == 0:
                    state.update(rows=index, prefix=digest.hexdigest())
                    current["pages"] += 1
                    current["count"] += len(pending)
                    current["received_count"] = index
                    yield publish(pending)
                    pending = []
        if index < cursor:
            raise ExportError("github_export_content_changed")
        # 4. 마지막 페이지에 설치 근거와 작업 보고
        current["count"] += len(pending)
        current["received_count"] = index
        current["pages"] += 1
        state.update(stage="complete", rows=index, prefix=digest.hexdigest())
        current.update(status="complete", next_path=None)
        pending.extend(_discovered(spec, broker))
        pending.append(report(spec, run, current, generated_at=state.get("as_of")))
        yield publish(pending)
        # 이제 작업자가 이 소스의 마지막 페이지와 checkpoint를 커밋했다
        save()
        return False
    except SourceError as exc:
        logger.debug("collect: operation could not complete", exc_info=True, extra=STACK_ONLY)
        if exc.code in {"github_unavailable", "github_rate_limited", "github_export_download_expired", "github_export_dns_unavailable"}:
            # 있는 export는 그대로 두고, 서명 URL은 새로 poll해 받는다
            yield publish(waiting=True, reason=exc.code.upper(), retry_after=exc.retry_after or GITHUB_EXPORT_RETRY_SECONDS)
            return True
        code = "github_export_unavailable_or_not_authorized" if exc.code == "github_http_404" else exc.code
        state["error"] = code
        if state.get("stage") not in {"submitting", "submission_unknown", "quota_wait", "rejected"}:
            state["stage"] = "failed"
        save()
        current.update(status="failed", error=code)
        run.degrade("PARTIAL", code)
        yield publish([*_discovered(spec, broker), report(spec, run, current)])
        return False


def _discovered(spec, broker):
    # 기존 설치 근거 투영을 다시 쓴다. adapter와 이 전용 작업이 import 때 서로 묶이지 않게 부를 때 import한다
    from cremore.engine.github.metadata.installation_projection_engine import installation_records
    return installation_records(spec, broker.discovered())

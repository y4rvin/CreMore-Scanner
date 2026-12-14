"""
선택적 Control Tower 맥락과 예산 안의 수명 주기 알림

1. 맥락 수집(collect_context): AWSControlTowerBaseline을 켠 OU·계정을 읽어 계정별 등록 OU·baseline 상태를 남긴다
2. 수명 주기 알림(poll_lifecycle_events): 전용 SQS 대기열의 Control Tower 이벤트를 받아 재발견을 요청한다

이벤트는 Organizations·역할을 새로 확인하라는 요청일 뿐이며 계정을 승인하지 않는다. 정기 발견 주기가 여전히
기준이 되는 대체 경로다.
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import UTC, datetime

from cremore.config import (
    AWS_CONTROL_TOWER_EVENT_BATCH,
    AWS_CONTROL_TOWER_EVENT_MAX_BYTES,
    AWS_CONTROL_TOWER_PAGE_SIZE,
    AWS_CONTROL_TOWER_PREVIOUS_EVENT_IDS,
    AWS_CONTROL_TOWER_QUEUE_WAIT_SECONDS,
    AWS_CONTROL_TOWER_VISIBILITY_SECONDS,
)
from cremore.engine.aws import organization_setting_store as aws_org_settings
from cremore.engine.aws.organization_context_store import (
    SUMMARY_KEY,
    Reader,
    account_context,
    put_account_context,
    refresh_org_context,
)
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

CONTEXT_KEY = "aws-controltower-context"
EVENT_KEY = "aws-controltower-lifecycle"
_TARGET = re.compile(r"^arn:aws(?:-[a-z]+)*:organizations::[0-9]{12}:(ou|account)/(o-[a-z0-9]+)/([^/]+)$")
_EVENTS = {"CreateManagedAccount": "createManagedAccountStatus",
           "UpdateManagedAccount": "updateManagedAccountStatus",
           "RegisterOrganizationalUnit": "registerOrganizationalUnitStatus",
           "DeregisterOrganizationalUnit": "deregisterOrganizationalUnitStatus",
           "EnableBaseline": "enableBaselineStatus", "ResetEnabledBaseline": "resetEnabledBaselineStatus",
           "UpdateEnabledBaseline": "updateEnabledBaselineStatus", "DisableBaseline": "disableBaselineStatus"}


def unavailable_context(repo, error):
    """
    맥락을 읽지 못했을 때 이전 사실을 두고 PARTIAL과 사유만 표시

    Args:
        repo: 저장소
        error: 실패한 예외 (사유는 오류 코드만 남긴다)

    Returns:
        dict: 이전 요약에 status='PARTIAL'·reason을 더한 요약
    """
    previous = (repo.get_setting(CONTEXT_KEY) or {}).get("value") or {}
    summary = {**previous, "status": "PARTIAL", "reason": error_code(error)}
    for account in repo.list_aws_accounts():
        old = account_context(repo, account.account_id)["control_tower"]
        put_account_context(repo, account.account_id, "control_tower",
                            {**old, "status": "PARTIAL", "reason": error_code(error)})
    repo.put_setting(CONTEXT_KEY, summary, "aws-discovery")
    return summary


def _baseline(row):
    """enabled baseline 상세에서 저장할 상태만 추림 (길이를 자르고 모르는 상태는 UNKNOWN)"""
    status = (row.get("statusSummary") or {}).get("status", "UNKNOWN")
    drift = (((row.get("driftStatusSummary") or {}).get("types") or {}).get("inheritance") or {}).get("status")
    return {"baseline_arn": str(row.get("arn") or "")[:2048],
            "baseline_version": str(row.get("baselineVersion") or "")[:64],
            "account_status": status if status in ("SUCCEEDED", "FAILED", "UNDER_CHANGE") else "UNKNOWN",
            "drift_status": str(drift)[:64] if drift else None}


def collect_context(repo, org_client, control_tower_client, *, check=None, now=None):
    """
    Control Tower 맥락(등록 OU, 계정별 baseline 상태)을 모아 저장

    AWSControlTowerBaseline만 본다. 다른 baseline 종류는 등록(enrollment)을 증명하지 않는다.

    Args:
        repo: 저장소
        org_client: Organizations client (저장된 조직 맥락이 없을 때 새로 읽음)
        control_tower_client: Control Tower client
        check: SaaS·클라우드 요청마다 부르는 확인 함수
        now: 기록 시각 (없으면 지금)

    Returns:
        dict: 요약(status·last_successful_at·registered_ou_ids), 실패하면 unavailable_context 결과
    """
    now = (now or datetime.now(UTC)).isoformat()
    org = (repo.get_setting(SUMMARY_KEY) or {}).get("value") or {}
    if not org:
        org = refresh_org_context(repo, org_client, check=check)
    try:
        if not org.get("organization_id"):
            raise ValueError("AWS_ORGANIZATION_CONTEXT_REQUIRED")
        reader = Reader(control_tower_client, check)
        baseline_ids = {row["arn"] for row in reader.pages("list_baselines", "baselines", maxResults=AWS_CONTROL_TOWER_PAGE_SIZE)
                        if row.get("name") == "AWSControlTowerBaseline"}
        ous, accounts, parent_ous = {}, {}, {}
        if baseline_ids:
            for row in reader.pages("list_enabled_baselines", "enabledBaselines", includeChildren=True,
                                    maxResults=AWS_CONTROL_TOWER_PAGE_SIZE, filter={"baselineIdentifiers": sorted(baseline_ids)}):
                if row.get("baselineIdentifier") not in baseline_ids:
                    continue
                details = reader.call("get_enabled_baseline", enabledBaselineIdentifier=row["arn"])["enabledBaselineDetails"]
                if details.get("arn") != row["arn"] or details.get("baselineIdentifier") not in baseline_ids:
                    raise ValueError("AWS_CONTROL_TOWER_BASELINE_MISMATCH")
                target = _TARGET.fullmatch(str(details.get("targetIdentifier") or ""))
                if not target or target[2] != org["organization_id"]:
                    raise ValueError("AWS_CONTROL_TOWER_TARGET_MISMATCH")
                kind, _, target_id = target.groups()
                if kind == "ou":
                    ous[target_id] = details
                    parent_ous[details["arn"]] = target_id
                elif re.fullmatch(r"[0-9]{12}", target_id):
                    accounts[target_id] = details
        summary = {"status": "COMPLETE", "last_successful_at": now, "reason": None,
                   "registered_ou_ids": sorted(ou for ou, row in ous.items()
                                               if (row.get("statusSummary") or {}).get("status") == "SUCCEEDED")}
        for account in repo.list_aws_accounts():
            context = account_context(repo, account.account_id)["organization"]
            path = context.get("path", []) if context.get("status") == "COMPLETE" else []
            observed = accounts.get(account.account_id)
            parent = parent_ous.get((observed or {}).get("parentIdentifier"))
            if parent not in summary["registered_ou_ids"]:
                parent = next((node["id"] for node in reversed(path)
                               if node["id"] in summary["registered_ou_ids"]), None)
            value = {"status": "COMPLETE", "last_successful_at": now, "reason": None,
                     "registered_ou_id": parent,
                     "registered_ou_name": next((node["name"] for node in path if node["id"] == parent), None),
                     "account_status": "NOT_OBSERVED", "baseline_arn": None, "baseline_version": None,
                     "drift_status": None}
            if observed:
                value.update(_baseline(observed))
            put_account_context(repo, account.account_id, "control_tower", value)
    except Exception as exc:  # 선택 맥락이므로 이전 사실을 두고 불확실함을 명시한다
        logger.debug("collect_context: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return unavailable_context(repo, exc)
    repo.put_setting(CONTEXT_KEY, summary, "aws-discovery")
    return summary


def _lifecycle_event(body, management_account_id, region):
    """메시지가 이 관리 계정·리전에서 성공한 Control Tower 수명 주기 이벤트인지 확인하고 {id, event}로 줄임"""
    if (not isinstance(body, dict) or body.get("source") != "aws.controltower"
            or body.get("detail-type") != "AWS Service Event via CloudTrail"
            or body.get("account") != management_account_id or body.get("region") != region):
        raise ValueError("AWS_CONTROL_TOWER_EVENT_OUT_OF_SCOPE")
    detail = body.get("detail") or {}
    if (not isinstance(detail, dict) or detail.get("eventSource") != "controltower.amazonaws.com"
            or detail.get("eventType") != "AwsServiceEvent" or detail.get("awsRegion") != region
            or detail.get("eventName") not in _EVENTS):
        raise ValueError("AWS_CONTROL_TOWER_EVENT_UNSUPPORTED")
    statuses = detail.get("serviceEventDetails") or {}
    status = statuses.get(_EVENTS[detail["eventName"]]) if isinstance(statuses, dict) else None
    if not isinstance(status, dict):
        raise TypeError("AWS_CONTROL_TOWER_EVENT_INVALID_STATUS")
    state = status.get("state")
    if "Baseline" in detail["eventName"]:
        state = ((status.get("enabledBaselineDetails") or {}).get("statusSummary") or {}).get("status")
    if state != "SUCCEEDED":
        raise ValueError("AWS_CONTROL_TOWER_EVENT_NOT_SUCCEEDED")
    return {"id": str(uuid.UUID(str(body.get("id")))), "event": detail["eventName"]}


def _locked(repo, operation):
    """조직 설정 키를 잠근 채 이벤트 상태를 읽어 operation(bound, state)을 실행"""
    from cremore.engine.store.settings_store import locked_settings

    with locked_settings(repo, setting_key=aws_org_settings.KEY) as bound:
        state = (bound.get_setting(EVENT_KEY) or {}).get("value") or {}
        return operation(bound, state)


def rediscovery_pending(repo):
    """
    대기 중인 재발견 요청

    Args:
        repo: 저장소

    Returns:
        dict | None: 요청(id·event·requested_at), 없으면 None
    """
    return ((repo.get_setting(EVENT_KEY) or {}).get("value") or {}).get("pending_request")


def request_rediscovery(repo, *, source="SETTINGS_CHANGED"):
    """
    재발견 요청을 영구 저장

    로컬 설정 변경도 수명 주기 이벤트와 같은 영구 깨우기 경로를 쓴다.

    Args:
        repo: 저장소
        source: 요청 원인 (예: 'SETTINGS_CHANGED')
    """
    def request(bound, state):
        state["pending_request"] = {"id": str(uuid.uuid4()), "event": source,
                                    "requested_at": datetime.now(UTC).isoformat()}
        bound.put_setting(EVENT_KEY, state, "aws-discovery")
    _locked(repo, request)


def complete_rediscovery(repo, request_id):
    """
    끝난 재발견 요청을 지움

    그사이 다른 요청이 들어왔으면 그 요청은 그대로 둔다.

    Args:
        repo: 저장소
        request_id: 처리한 요청 ID
    """
    def complete(bound, state):
        if (state.get("pending_request") or {}).get("id") == request_id:
            state["pending_request"] = None
            bound.put_setting(EVENT_KEY, state, "aws-discovery")
    _locked(repo, complete)


def poll_lifecycle_events(repo, settings, client_factory, *, now=None):
    """
    Control Tower 수명 주기 대기열을 한 번 읽어 재발견을 요청

    재발견 요청을 영구 저장한 뒤에만 메시지를 ACK(삭제)한다. 대기열은 스캔 트리거 SQS 대기열과 달라야 한다.

    Args:
        repo: 저장소
        settings: 설정
        client_factory: 홈 리전 -> SQS client
        now: 요청 시각 (없으면 지금)

    Returns:
        dict: acknowledged·failed·requested 개수, 기능이 꺼져 있으면 모두 0,
            대기열이 겹치거나 관리 계정을 모르면 reason도 담는다
    """
    from cremore.engine.scanning import trigger_setting_store as trigger_settings
    config = aws_org_settings.config(settings, repo)
    result = {"acknowledged": 0, "failed": 0, "requested": 0}
    queue = config["lifecycle_queue_url"]
    if not (aws_org_settings.effective(settings, repo) and config["control_tower_enabled"] and queue
            and config["lifecycle_queue_acknowledged"]):
        return result
    if queue == trigger_settings.stored(repo)["sqs_queue_url"]:
        return {**result, "reason": "AWS_CONTROL_TOWER_SEPARATE_QUEUE_REQUIRED"}
    org = (repo.get_setting(SUMMARY_KEY) or {}).get("value") or {}
    management_id = org.get("management_account_id")
    if not isinstance(management_id, str) or not re.fullmatch(r"[0-9]{12}", management_id):
        return {**result, "reason": "AWS_CONTROL_TOWER_MANAGEMENT_ACCOUNT_UNKNOWN"}
    region = config["control_tower_region"]
    try:
        client = client_factory(region)
        messages = client.receive_message(QueueUrl=queue, MaxNumberOfMessages=AWS_CONTROL_TOWER_EVENT_BATCH,
                                          WaitTimeSeconds=AWS_CONTROL_TOWER_QUEUE_WAIT_SECONDS,
                                          VisibilityTimeout=AWS_CONTROL_TOWER_VISIBILITY_SECONDS)
    except Exception:
        logger.warning("Control Tower lifecycle queue read failed", exc_info=True, extra=STACK_ONLY)
        raise
    for message in messages.get("Messages", [])[:AWS_CONTROL_TOWER_EVENT_BATCH]:
        try:
            raw = message.get("Body")
            if not isinstance(raw, str) or len(raw.encode()) > AWS_CONTROL_TOWER_EVENT_MAX_BYTES:
                raise ValueError("AWS_CONTROL_TOWER_EVENT_TOO_LARGE")
            event = _lifecycle_event(json.loads(raw), management_id, region)
            def accept(bound, state, event=event):
                recent = state.get("recent_ids", [])
                if event["id"] in recent:
                    return False
                state.update(recent_ids=[*recent[-AWS_CONTROL_TOWER_PREVIOUS_EVENT_IDS:], event["id"]], pending_request={**event,
                             "requested_at": (now or datetime.now(UTC)).isoformat()})
                bound.put_setting(EVENT_KEY, state, "aws-controltower-event")
                return True
            if _locked(repo, accept):
                result["requested"] += 1
            client.delete_message(QueueUrl=queue, ReceiptHandle=message["ReceiptHandle"])
            result["acknowledged"] += 1
        except Exception as exc:  # 잘못됐거나 영구 저장하지 못한 입력은 ACK하지 않고 대기열 redrive에 맡긴다
            logger.debug("poll_lifecycle_events: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            result["failed"] += 1
    return result

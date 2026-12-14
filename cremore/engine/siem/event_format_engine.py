"""
목적지가 고를 수 있는 이벤트 인코딩: OCSF 1.3.0, CEF, LEEF

기본은 ``native``(스키마 v1)다. OCSF는 뜻이 맞는 클래스가 있을 때만 쓴다: 탐지 결과는 Detection
Finding(클래스 2004), 관리자 행동은 API Activity(클래스 6003)가 되고, 연결·수집·생존 신호·전달 이벤트는 맞는 클래스가 없어
native로 남는다. CEF(ArcSight)와 LEEF 2.0(QRadar)은 syslog 수신기를 위해 native 이벤트를 인코딩한다.

native 이벤트에 이미 있는 필드(내부 UUID, 알려진 코드, 개수, 시각)만 쓴다. 여기서 이름·경로·비밀을 더하지 않는다.

참고: https://schema.ocsf.io/1.3.0/classes/detection_finding,
https://schema.ocsf.io/1.3.0/classes/api_activity, ArcSight "Implementing ArcSight
Common Event Format (CEF)", IBM QRadar "Log Event Extended Format (LEEF)".
"""

from __future__ import annotations

import logging
from datetime import datetime

from cremore.config import (
    APP_VERSION,
)
from cremore.engine.siem.sink_contract_model import DeliveryError, event_family
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

OCSF_VERSION = "1.3.0"
PRODUCT_NAME = "CreMore"
PRODUCT_VERSION = APP_VERSION

_SEVERITY_ID = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
_SEVERITY_NAME = {0: "Unknown", 1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}
_CLOSED = ("RESOLVED", "FALSE_POSITIVE", "IGNORED")
_FINDING_STATUS = {"OPEN": (1, "New"), "ACKNOWLEDGED": (2, "In Progress"), "RESOLVED": (4, "Resolved"),
                   "FALSE_POSITIVE": (3, "Suppressed"), "IGNORED": (3, "Suppressed")}
_ACTIVITY = {1: "Create", 2: "Update", 3: "Close"}
_API_ACTIVITY = {1: "Create", 3: "Update", 4: "Delete"}


def _ms(value: str) -> int:
    """ISO-8601 시각을 epoch 밀리초로 (tz가 없거나 읽을 수 없으면 INVALID_EVENT_TIME)"""
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        logger.debug("_ms: handled exception", exc_info=True, extra=STACK_ONLY)
        raise DeliveryError("INVALID_EVENT_TIME") from None
    if parsed.tzinfo is None:
        raise DeliveryError("INVALID_EVENT_TIME")
    return int(parsed.timestamp() * 1000)


def _metadata(event: dict) -> dict:
    """OCSF metadata (버전·event_id·이벤트 유형·제품, 설치 ID는 tenant_uid)"""
    metadata = {"version": OCSF_VERSION, "uid": event["event_id"], "log_name": event["event_type"],
                "product": {"name": PRODUCT_NAME, "vendor_name": PRODUCT_NAME, "version": PRODUCT_VERSION}}
    if event.get("installation_id"):
        metadata["tenant_uid"] = event["installation_id"]
    return metadata


def _finding(event: dict, *, activity: int, uid: str, title: str, types: list, severity_id: int,
             status: tuple[int, str], resources: list, unmapped: dict, message: str) -> dict:
    """OCSF Detection Finding(2004)의 공통 모양"""
    return {
        "category_uid": 2, "category_name": "Findings",
        "class_uid": 2004, "class_name": "Detection Finding",
        "activity_id": activity, "activity_name": _ACTIVITY[activity],
        "type_uid": 2004 * 100 + activity, "type_name": "Detection Finding: " + _ACTIVITY[activity],
        "time": _ms(event["occurred_at"]),
        "severity_id": severity_id, "severity": _SEVERITY_NAME[severity_id],
        "status_id": status[0], "status": status[1],
        "message": message,
        "finding_info": {"uid": uid, "title": title, "types": types,
                         "analytic": {"type_id": 1, "type": "Rule", "uid": types[0]}},
        "resources": [item for item in resources if item.get("uid")],
        "metadata": _metadata(event),
        "unmapped": {key: value for key, value in unmapped.items() if value is not None},
    }


def _finding_event(event: dict) -> dict:
    """탐지 결과 이벤트의 OCSF 모양 (생성은 Create, 처음 닫히면 Close, 그 밖은 Update)"""
    finding, credential = event["finding"], event["credential"]
    created = event["event_type"] == "finding.created"
    closing = (not created and finding["workflow_status"] in _CLOSED
               and finding.get("previous_workflow_status") not in _CLOSED)
    activity = 1 if created else 3 if closing else 2
    kind = credential["credential_type"]
    ocsf = _finding(event, activity=activity, uid=finding["id"], title="Exposed credential: " + kind,
                    types=[kind], severity_id=_SEVERITY_ID.get(finding["severity"], 0),
                    status=_FINDING_STATUS.get(finding["workflow_status"], (0, "Unknown")),
                    resources=[{"uid": finding["credential_id"], "type": "Credential"}],
                    unmapped={"credential": credential, "exposure": event.get("exposure"),
                              "change": event.get("change"), "finding": finding},
                    message="Credential exposure " + ("found" if created else "forwarded" if event["event_type"] == "finding.forwarded"
                                                      else "updated"))
    time_field = "created_time" if created else "modified_time"
    ocsf["finding_info"][time_field] = ocsf["time"]
    if event.get("exposure", {}).get("source_type"):
        ocsf["finding_info"]["data_sources"] = [event["exposure"]["source_type"]]
    return ocsf


def _audit_event(event: dict) -> dict:
    """관리자 행동 이벤트의 OCSF API Activity(6003) 모양"""
    audit = event["audit"]
    action = audit["action"]
    activity = (1 if action.endswith(("_CREATED", "_ADDED", "_SET", "_REGISTERED", "_CONNECTED")) else
                4 if action.endswith(("_DELETED", "_REMOVED", "_REVOKED", "_CLEARED", "_DISCONNECTED")) else 3)
    resources = [{"uid": audit["target_id"], "type": audit["target_type"]}] if audit.get("target_id") else []
    return {
        "category_uid": 6, "category_name": "Application Activity",
        "class_uid": 6003, "class_name": "API Activity",
        "activity_id": activity, "activity_name": _API_ACTIVITY[activity],
        "type_uid": 6003 * 100 + activity, "type_name": "API Activity: " + _API_ACTIVITY[activity],
        "time": _ms(event["occurred_at"]),
        "severity_id": 1, "severity": "Informational",
        "status_id": 1, "status": "Success",
        "message": ("Collector activity " if audit.get("actor_source") == "collector" else "Administrator action ") + action,
        "actor": {"user": {"uid": audit["actor_ref"]}},
        "api": {"operation": action, "service": {"name": PRODUCT_NAME}},
        # 감사 기록은 요청이 어디서 왔는지 남기지 않는다
        "src_endpoint": {"name": "unknown"},
        "resources": resources,
        "metadata": _metadata(event),
        "unmapped": {key: audit[key] for key in ("id", "finding_id", "from_status", "to_status", "actor_source") if audit.get(key)},
    }


_OCSF = {"finding.created": _finding_event, "finding.updated": _finding_event, "finding.forwarded": _finding_event,
         "finding.reappeared": _finding_event, "finding.location_added": _finding_event,
         "audit.action": _audit_event}


def _to_ocsf(event: dict) -> dict | None:
    """
    이벤트의 OCSF 모양

    Args:
        event: native 이벤트

    Returns:
        dict | None: OCSF 이벤트, 맞는 클래스가 없으면 None (native로 남는다)

    Raises:
        DeliveryError: INVALID_EVENT·INVALID_EVENT_TIME
    """
    build = _OCSF.get(event.get("event_type"))
    if build is None:
        return None
    try:
        return build(event)
    except (KeyError, TypeError):
        logger.debug("to_ocsf: handled exception", exc_info=True, extra=STACK_ONLY)
        raise DeliveryError("INVALID_EVENT") from None


def encode(event: dict, form: str) -> dict:
    """
    목적지가 고른 형식으로 이벤트를 인코딩

    Args:
        event: native 이벤트
        form: "native" 또는 "ocsf"

    Returns:
        dict: 인코딩한 이벤트 (OCSF 클래스가 없으면 native 그대로)

    Raises:
        DeliveryError: INVALID_EVENT (모르는 형식이거나 이벤트 모양이 틀렸을 때)
    """
    if form == "native":
        return event
    if form == "ocsf":
        return _to_ocsf(event) or event
    raise DeliveryError("INVALID_EVENT")


# --- CEF·LEEF -----------------------------------------------------------------

def severity(event: dict) -> int:
    """
    이벤트 중요도 0~10 (높을수록 중요, CEF·LEEF·syslog가 함께 쓴다)

    Args:
        event: native 이벤트

    Returns:
        int: 중요도
    """
    kind = event.get("event_type", "")
    if kind.startswith("finding."):
        return {"CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 3}.get(event.get("finding", {}).get("severity"), 1)
    if kind == "audit.chain_anchor":
        return 1 if event.get("audit", {}).get("chain_state") == "INTACT" else 9
    return {"connection.auth_failed": 6, "collection.failed": 6, "collection.stale": 6,
            "connection.auth_expiring": 4, "siem.delivery_backlog": 6, "audit.action": 3}.get(kind, 2 if kind.endswith(
                "recovered") else 1)


def syslog_severity(event: dict) -> int:
    """
    RFC 5424 심각도 (2 critical, 3 error, 4 warning, 5 notice, 6 informational)

    Args:
        event: native 이벤트

    Returns:
        int: syslog 심각도
    """
    value = severity(event)
    return 2 if value >= 9 else 3 if value >= 7 else 4 if value >= 5 else 5 if value >= 3 else 6


_NAMES = {
    "finding.created": "Credential exposure found", "finding.updated": "Credential finding updated",
    "finding.reappeared": "Credential exposure reappeared", "finding.location_added": "Credential exposure in a new location",
    "finding.forwarded": "Credential finding forwarded", "connection.auth_failed": "Connection authentication failed", "connection.auth_recovered": "Connection authentication recovered",
    "connection.auth_expiring": "Connection credential expiring", "collection.failed": "Collection failed",
    "collection.stale": "Collection stale", "collection.recovered": "Collection recovered",
    "platform.heartbeat": "Platform heartbeat", "siem.delivery_backlog": "SIEM delivery backlog",
    "siem.delivery_recovered": "SIEM delivery recovered", "siem.test": "SIEM test event",
    "audit.action": "Administrator action",
    "audit.chain_anchor": "Audit trail chain anchor",
}

# (CEF 확장 키, 이름표, native 이벤트 안의 경로). cs1~cs6은 이름표를 함께 보내고 cn1~cn3은 숫자다. 같은 이름표가 LEEF 키다
_FIELDS = {
    "finding": [("cs1", "findingId", "finding.id"), ("cs2", "credentialId", "finding.credential_id"),
                ("cs3", "credentialType", "credential.credential_type"), ("cs4", "workflowStatus", "finding.workflow_status"),
                ("cs5", "sourceType", "exposure.source_type"), ("act", "change", "change"),
                ("cn1", "lineNumber", "exposure.line_number")],
    "connection": [("cs1", "connectionId", "connection.id"), ("cs2", "connectionKind", "connection.kind"),
                   ("cs3", "provider", "connection.provider"), ("cs4", "authState", "health.auth_state"),
                   ("cs5", "reason", "health.reason"), ("act", "freshness", "health.freshness")],
    "platform": [("cn1", "workersAlive", "platform.workers_alive"), ("cn2", "queuedJobs", "platform.queued_jobs"),
                 ("cn3", "oldestQueuedSeconds", "platform.oldest_queued_seconds")],
    "siem": [("cs1", "destination", "delivery.destination"), ("cs5", "lastErrorCode", "delivery.last_error_code"),
             ("cn1", "pending", "delivery.pending"), ("cn2", "held", "delivery.held"), ("cs2", "nonce", "test.nonce")],
    "audit": [("act", "action", "audit.action"), ("cs1", "targetType", "audit.target_type"),
              ("cs2", "targetId", "audit.target_id"), ("suid", "actorRef", "audit.actor_ref"),
              ("cs4", "fromStatus", "audit.from_status"), ("cs5", "toStatus", "audit.to_status"),
              ("cs3", "actorSource", "audit.actor_source"),
              # audit.chain_anchor에는 대상이 없으므로 거기서는 cs1·cs2가 머리와 시작의 MAC을 담는다
              ("cs3", "chainState", "audit.chain_state"), ("cs1", "chainMac", "audit.chain_mac"),
              ("cs2", "genesisMac", "audit.genesis_mac"), ("cn1", "chainSeq", "audit.chain_seq"),
              ("cn2", "anchorNo", "audit.anchor_no"), ("cn3", "openProblems", "audit.open_problems")],
}
_FIELDS["collection"] = _FIELDS["connection"]
_FIELDS["control"] = [("cs2", "targetId", "control.target_id"), ("cs3", "targetType", "control.target_type"),
                      ("cs4", "fromStatus", "control.from_status"), ("cs5", "toStatus", "control.to_status"),
                      ("act", "kind", "control.kind")]


def _path(event: dict, path: str):
    """점으로 나눈 경로를 따라 이벤트에서 값을 꺼냄 (중간이 dict가 아니면 None)"""
    node = event
    for part in path.split("."):
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node


def _fields(event: dict) -> list[tuple[str, str, str]]:
    """이벤트 분류에 맞는 (CEF 키, 이름표, 값) 목록 (빈 값은 빼고, 설치 ID는 cs6)"""
    out = []
    for key, label, path in _FIELDS.get(event_family(event.get("event_type")), []):
        value = _path(event, path)
        if value is not None and value != "":
            out.append((key, label, str(value)))
    if event.get("installation_id"):
        out.append(("cs6", "installationId", str(event["installation_id"])))
    return out


def _ascii(value: str) -> str:
    """ASCII 문자열만 통과 (아니면 INVALID_EVENT)"""
    if not value.isascii():
        raise DeliveryError("INVALID_EVENT")
    return value


def _cef_header(value: str) -> str:
    """CEF 머리 필드 이스케이프 (역슬래시와 |)"""
    return _ascii(value).replace("\\", "\\\\").replace("|", "\\|")


def _cef_value(value: str) -> str:
    """CEF 확장 값 이스케이프 (역슬래시·=·CR·LF)"""
    return (_ascii(value).replace("\\", "\\\\").replace("=", "\\=")
            .replace("\r", "\\r").replace("\n", "\\n"))


def to_cef(event: dict) -> str:
    """
    CEF:0 한 줄 (rt는 epoch 밀리초, externalId·cat과 이름표가 붙은 사용자 정의 필드)

    Args:
        event: native 이벤트

    Returns:
        str: CEF 문자열

    Raises:
        DeliveryError: INVALID_EVENT (ASCII가 아닌 값)·INVALID_EVENT_TIME
    """
    kind = event.get("event_type", "")
    extension = [("rt", str(_ms(event.get("occurred_at")))), ("externalId", str(event.get("event_id", ""))),
                 ("cat", event_family(kind))]
    for key, label, value in _fields(event):
        extension.append((key, value))
        if key.startswith(("cs", "cn", "flexString")):
            extension.append((key + "Label", label))
    name = "Collector activity" if kind == "audit.action" and (event.get("audit") or {}).get("actor_source") == "collector" else _NAMES.get(kind, kind)
    header = "|".join(_cef_header(part) for part in (
        "CEF:0", PRODUCT_NAME, PRODUCT_NAME, PRODUCT_VERSION, kind, name, str(severity(event))))
    return header + "|" + " ".join(f"{key}={_cef_value(value)}" for key, value in extension)


def to_leef(event: dict) -> str:
    """
    LEEF 2.0 한 줄 (탭 구분자 x09, devTime은 epoch 밀리초라 형식 지정이 필요 없다)

    Args:
        event: native 이벤트

    Returns:
        str: LEEF 문자열

    Raises:
        DeliveryError: INVALID_EVENT (ASCII가 아니거나 탭·줄바꿈이 든 값)·INVALID_EVENT_TIME
    """
    kind = event.get("event_type", "")
    attributes = [("devTime", str(_ms(event.get("occurred_at")))), ("cat", event_family(kind)),
                  ("sev", str(max(1, severity(event)))), ("eventId", str(event.get("event_id", "")))]
    attributes += [(label, value) for _key, label, value in _fields(event)]
    for key, value in attributes:
        if any(char in _ascii(value) for char in "\t\r\n") or "|" in kind:
            raise DeliveryError("INVALID_EVENT")
    header = "|".join(("LEEF:2.0", PRODUCT_NAME, PRODUCT_NAME, PRODUCT_VERSION, _ascii(kind), "x09"))
    return header + "|" + "\t".join(f"{key}={value}" for key, value in attributes)

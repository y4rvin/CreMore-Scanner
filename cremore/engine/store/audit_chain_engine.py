"""
감사 기록을 변조 탐지 가능하게 만드는 keyed MAC

감사 행마다 MAC 두 개를 붙인다. 격리 배포의 전역 키 AUDIT_CHAIN_KEY는 API·control만 갖고, 수집기는 지문 키의
별도 HKDF 도메인에서 만든 entry 키만 갖는다. DB는 어느 키도 갖지 않는다. 비격리 혼합 프로세스만 전역 키가 없으면
FINGERPRINT_KEY에서 예전 전역 키를 파생한다.
- entry_mac: API·control의 기존 64자리 MAC 또는 collector:v1: MAC. 수집기의 행위자는 collector: 출처를 남긴다
- chain_mac: control(비격리 배포에서는 mixed worker)이 행을 순서대로 체인에 봉인할 때 붙인다. 순번·내용·이전 MAC을 덮으므로
  봉인된 행을 바꾸거나 지우거나 끼워 넣으면 그 지점부터 체인이 깨진다

봉인기는 system:audit-chain으로 자기 행도 체인에 쓴다.
- AUDIT_CHAIN_STARTED: 그 전에 쓴 모든 행 뒤에서 체인을 시작한다. 그 전에 봉인된 행은 entry_mac이 없을 수 있지만
  그 뒤 행은 반드시 있어야 한다
- AUDIT_CHAIN_ANCHORED: 매시간 체인 머리를 기록한다. 검증은 이런 주장을 모두 다시 확인하므로, DB가 봉인을 푼 행을
  다시 봉인해도 worker를 재시작한 뒤까지 드러난다
- AUDIT_CHAIN_REWOUND: 봉인기가 마지막으로 봉인한 머리가 제자리를 잃었다는 기록. 이어 봉인할 체인이 남지 않았으면
  이 행 하나가 봉인기가 도는 동안 봉인되지 않은 채 기다리며, 지워지면 다시 쓴다

관리자의 AUDIT_CHAIN_ACKNOWLEDGED 행은 관리자가 살펴본 문제를 받아들인다. 각 문제는 살펴본 때의 모습에 묶인다.
"""

from __future__ import annotations

import datetime as _dt
import enum
import hashlib
import hmac
import json
import uuid
from collections.abc import Mapping

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cremore.engine.model.domain_model import FindingEvent

GENESIS_EVENT = "AUDIT_CHAIN_STARTED"
ANCHOR_EVENT = "AUDIT_CHAIN_ANCHORED"
REWOUND_EVENT = "AUDIT_CHAIN_REWOUND"
ACK_EVENT = "AUDIT_CHAIN_ACKNOWLEDGED"
# keys split-audit의 기준 행: 이전 키로 MAC을 걸고 note "to:<새 키 id>". 그 뒤 행은 새 키로 검증한다
KEY_CHANGED_EVENT = "AUDIT_CHAIN_KEY_CHANGED"
# 봉인기 자신의 행: 이 행이 있으면 체인이 있었다는 뜻이다.
# 수집기 감사 키가 바뀐 지점(note "to:<키 ID>"). 봉인기가 남기고, 검증은 그 뒤 수집기 행을 그 키로만 인정한다
COLLECTOR_KEY_EVENT = "AUDIT_COLLECTOR_KEY"
CHAIN_EVENTS = (GENESIS_EVENT, ANCHOR_EVENT, REWOUND_EVENT, KEY_CHANGED_EVENT)
CHAIN_ACTOR = "system:audit-chain"
CHAIN_TARGET = "audit_chain"
TARGET_ID = uuid.uuid5(uuid.NAMESPACE_URL, "cremore:audit-chain")
FIELDS = ("id", "finding_id", "target_type", "target_id", "actor", "event_type", "from_status", "to_status",
          "note", "created_at")
_INFO = b"cremore:audit-chain:v1"
COLLECTOR_ACTOR_PREFIX = "collector:"
COLLECTOR_MAC_PREFIX = "collector:v1:"
_COLLECTOR_INFO = b"cremore:audit-entry:collector:v1"
# collector 작업과 유지 보수가 실제로 남기는 대상·사건 쌍. DB 쓰기 정책도 이 목록을 쓴다.
# 새 수집기 사건은 호출 경로를 확인한 뒤 여기에도 추가해야 한다.
COLLECTOR_EVENTS = frozenset({
    ("finding", "ROLLUP_UPDATED"),
    ("finding", "RISK_REEVALUATED"),
    ("finding", "CREDENTIAL_VERIFICATION_CALLED"),
    ("coverage_entity", "ENTITY_TENANCY_CONFIRMED"),
    ("coverage_entity", "ENTITY_TENANCY_CONTINUATION_ENDED"),
    ("onboarding_session", "ONBOARDING_EXPIRED"),
    ("coverage_connection", "METADATA_COLLECTION_SCHEDULED"),
    ("coverage_connection", "METADATA_RECORDS_PURGED"),
    ("coverage_connection", "METADATA_CONNECTION_CREATED"),
    ("coverage_connection", "COVERAGE_CONNECTION_CREATED"),
    ("coverage_connection", "COLLECTION_PLAN_CHANGED"),
    ("coverage_connection", "COLLECTION_TURNED_OFF_BY_PLAN"),
    ("provider_connection", "PROVIDER_CONNECTION_RECORD_ADOPTED"),
    ("provider_connection", "PROVIDER_CONNECTION_RECORD_TAKEN_OVER"),
    ("provider_connection", "PROVIDER_CONNECTION_TARGETS_CHANGED"),
    ("provider_connection", "PROVIDER_CONNECTION_PLAN_REAPPLIED"),
    ("provider_connection", "PROVIDER_CONNECTION_PLAN_REAPPLY_FAILED"),
    ("provider_connection", "GITHUB_ENTERPRISE_ORG_CONNECTED"),
    ("provider_connection", "GITHUB_ENTERPRISE_ORG_ACTIVATED"),
    ("provider_connection", "GITHUB_ENTERPRISE_AUTO_INSTALL_OFF"),
    ("provider_connection", "GITHUB_ENTERPRISE_STOPPED_WITH_SOURCE"),
    ("provider_connection", "GITHUB_ENTERPRISE_ORG_INSTALL_FAILED"),
    ("provider_connection", "connection.oauth_refresh_failed"),  # GitLab OAuth 갱신 거절(쓸 때 갱신 — 작업자)
    ("source", "SOURCE_REMOVED_FROM_PROVIDER_TARGETS"),
})


def collector_key(fingerprint_key: bytes | None) -> bytes | None:
    """수집기의 일반 감사 기록에만 쓰는 키를 별도 도메인에서 만든다.

    Args:
        fingerprint_key: 수집기와 검증기가 공유하는 지문 키.

    Returns:
        bytes | None: 수집기 entry 키, 지문 키가 없으면 None.
    """
    if not fingerprint_key:
        return None
    return HKDF(hashes.SHA256(), 32, salt=None, info=_COLLECTOR_INFO).derive(fingerprint_key)


def collector_source(row) -> bool:
    """MAC 접두사로 수집기 출처를 구분한다. 서명 인증은 별도로 해야 한다.

    Args:
        row: 감사 행 또는 그 열 값 Mapping.

    Returns:
        bool: entry_mac에 수집기 접두사가 있으면 True.
    """
    mac = row.get("entry_mac") if isinstance(row, Mapping) else getattr(row, "entry_mac", None)
    return isinstance(mac, str) and mac.startswith(COLLECTOR_MAC_PREFIX)


def collector_allowed(row) -> bool:
    """수집기 출처가 명시되고 허용된 대상·사건 쌍인 기록인지 확인한다.

    Args:
        row: 감사 행 또는 그 열 값 Mapping.

    Returns:
        bool: 수집기가 인증할 수 있는 일반 기록이면 True.
    """
    get = row.get if isinstance(row, Mapping) else lambda name: getattr(row, name, None)
    actor, target_type, event_type = get("actor"), get("target_type"), get("event_type")
    return (isinstance(actor, str) and actor.startswith(COLLECTOR_ACTOR_PREFIX)
            and isinstance(target_type, str) and isinstance(event_type, str)
            and (target_type, event_type) in COLLECTOR_EVENTS)


def collector_entry(secret: bytes, row) -> str:
    """수집기 신원을 포함하는 일반 entry MAC을 만든다.

    Args:
        secret: collector_key()가 만든 키.
        row: collector: 행위자를 가진 일반 감사 행.

    Returns:
        str: collector:v1: 접두사가 있는 entry MAC.
    """
    if not collector_allowed(row):
        raise ValueError("AUDIT_COLLECTOR_EVENT_FORBIDDEN")
    return COLLECTOR_MAC_PREFIX + _entry_of(secret, content(row))


def collector_authentic(secret: bytes | None, row, body: bytes | None = None) -> bool:
    """수집기 서명과 출처·권한 범위를 함께 검증한다.

    Args:
        secret: 수집기 entry 키, 없으면 인증하지 않는다.
        row: 검증할 감사 행.
        body: 이미 정규화한 본문, 없으면 content()로 만든다.

    Returns:
        bool: 수집기에게 허용된 기록의 서명이 맞으면 True.
    """
    if secret is None or not collector_allowed(row):
        return False
    mac = row.get("entry_mac") if isinstance(row, Mapping) else getattr(row, "entry_mac", None)
    return same(mac, COLLECTOR_MAC_PREFIX + _entry_of(secret, content(row) if body is None else body))


def key(fingerprint_key: bytes | None, dedicated: bytes | None = None) -> bytes | None:
    """
    감사 MAC 키(HKDF-SHA256 32바이트)

    Args:
        fingerprint_key: FINGERPRINT_KEY
        dedicated: AUDIT_CHAIN_KEY (있으면 이것을 쓴다)

    Returns:
        bytes | None: 파생한 키, 둘 다 없으면 None
    """
    root = dedicated or fingerprint_key
    if not root:
        return None
    return HKDF(hashes.SHA256(), 32, salt=None, info=_INFO).derive(root)


def key_id(secret: bytes) -> str:
    """
    키의 이름(체인 시작 행에 함께 저장해 키가 바뀌면 바뀐 것으로 읽히게 한다)

    Args:
        secret: 감사 MAC 키

    Returns:
        str: 16자 16진수
    """
    return hmac.new(secret, b"key-id", hashlib.sha256).hexdigest()[:16]


def _value(name: str, value):
    """열 값 하나를 MAC 대상 값으로 정규화(created_at은 UTC ISO, UUID·enum은 문자열)"""
    if value is None:
        return None
    if isinstance(value, _dt.datetime) and name == "created_at":
        value = value.replace(tzinfo=_dt.UTC) if value.tzinfo is None else value.astimezone(_dt.UTC)
        return value.isoformat()
    if isinstance(value, enum.Enum):
        value = value.value
    if isinstance(value, uuid.UUID | str):
        return str(value)
    # CreMore가 쓰지 않는 값: 봉인기를 멈추지 않고 그 행이 바뀐 것으로 읽히도록 표시를 붙인다.
    return f"!{type(value).__name__}:{value!r}"[:4096]


def content(row) -> bytes:
    """
    행 하나의 감사 대상 내용(행을 어떻게 읽었든 같은 바이트)

    Args:
        row: 감사 행 (Mapping 또는 FindingEvent 같은 객체)

    Returns:
        bytes: FIELDS를 키 정렬한 compact JSON(UTF-8)
    """
    get = row.get if isinstance(row, Mapping) else lambda name: getattr(row, name, None)
    return json.dumps({name: _value(name, get(name)) for name in FIELDS}, sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _entry_of(secret: bytes, body: bytes) -> str:
    """
    내용의 entry MAC(HMAC-SHA256)

    Args:
        secret: 감사 MAC 키
        body: content()가 만든 내용

    Returns:
        str: 64자 16진수
    """
    return hmac.new(secret, b"entry\n" + body, hashlib.sha256).hexdigest()


def link_of(secret: bytes, previous: str, seq: int, body: bytes) -> str:
    """
    체인 MAC: 순번·이전 행의 chain_mac·내용을 함께 덮는 HMAC-SHA256

    Args:
        secret: 감사 MAC 키
        previous: 이전 행의 chain_mac
        seq: 이 행의 체인 순번
        body: content()가 만든 내용

    Returns:
        str: 64자 16진수
    """
    return hmac.new(secret, f"link\n{seq}\n{previous}\n".encode() + body, hashlib.sha256).hexdigest()


def entry(secret: bytes, row) -> str:
    """
    행의 entry MAC(_entry_of(secret, content(row)))

    Args:
        secret: 감사 MAC 키
        row: 감사 행 (Mapping 또는 FindingEvent 같은 객체)

    Returns:
        str: 64자 16진수
    """
    return _entry_of(secret, content(row))


def link(secret: bytes, previous: str, seq: int, row) -> str:
    """
    행의 chain MAC(link_of(secret, previous, seq, content(row)))

    Args:
        secret: 감사 MAC 키
        previous: 이전 행의 chain_mac
        seq: 이 행의 체인 순번
        row: 감사 행 (Mapping 또는 FindingEvent 같은 객체)

    Returns:
        str: 64자 16진수
    """
    return link_of(secret, previous, seq, content(row))


def same(stored, expected: str) -> bool:
    """
    저장된 MAC이 기대한 MAC과 같은지(상수 시간 비교)

    DB가 그 자리에 넣을 수 있는 MAC 아닌 값(문자열이 아님·ASCII 아님)은 같지 않다.

    Args:
        stored: DB에서 읽은 값
        expected: 계산한 MAC

    Returns:
        bool: 같으면 True
    """
    return isinstance(stored, str) and stored.isascii() and hmac.compare_digest(stored, expected)


def authentic(secret: bytes, row, body: bytes | None = None) -> bool:
    """
    행의 entry_mac이 그 내용의 MAC과 같은지

    Args:
        secret: 감사 MAC 키
        row: 감사 행
        body: 이미 만든 content(row) (없으면 새로 만든다)

    Returns:
        bool: CreMore 프로세스가 쓴 그대로면 True
    """
    mac = row.get("entry_mac") if isinstance(row, Mapping) else getattr(row, "entry_mac", None)
    return same(mac, _entry_of(secret, content(row) if body is None else body))


def evidence(value: bytes | str) -> str:
    """
    관리자 확인(acknowledgement)이 묶이는 값: 문제 행의 내용이나 범위의 해시

    Args:
        value: 문제 행의 내용(bytes) 또는 범위 설명(str)

    Returns:
        str: SHA-256 앞 32자
    """
    return hashlib.sha256(value if isinstance(value, bytes) else value.encode()).hexdigest()[:32]


def chain_event(event_type: str, note: str) -> FindingEvent:
    """
    봉인기가 체인 자체에 관해 체인에 쓰는 행

    Args:
        event_type: GENESIS_EVENT·ANCHOR_EVENT·REWOUND_EVENT 등
        note: 메모

    Returns:
        FindingEvent: system:audit-chain 행위자의 audit_chain 대상 행
    """
    return FindingEvent(target_type=CHAIN_TARGET, target_id=TARGET_ID, actor=CHAIN_ACTOR, event_type=event_type, note=note)

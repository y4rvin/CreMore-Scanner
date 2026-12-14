"""
감사 기록의 변조 증거: 봉인, 검증, 문제 인정, 한 시간마다의 anchor

1. 봉인(seal): 작업자가 유지 보수 회차마다 새 감사 행을 키를 건 체인에 봉인한다
   (cremore/engine/store/audit_chain_engine.py)
2. 검증(verify): 체인 전체를 처음부터 걸으며 첫 문제만이 아니라 찾은 문제를 모두 알린다
    2-1. 빠진 위치(지운 행)나 더는 맞지 않는 MAC(바뀐 행)
    2-2. 체인 시작 뒤에 CreMore 프로세스가 쓰지 않은 행, 어느 체인에도 없는 위치의 행
    2-3. 주장이 더는 맞지 않는 anchor (봉인을 풀었다가 다시 봉인한 행이 드러난다)
    2-4. 봉인기가 기록한 증거, 위치가 사라진 체인
3. 인정(acknowledge): 관리자는 살펴본 문제를 인정할 수 있다. 인정은 문제의 종류·위치·내용을 적고 그 자체가 체인
   행이며, 가리킨 행이나 범위가 바뀌면 더는 적용되지 않는다
4. 발행(publish): 한 시간에 한 번 복제본 하나가 한다
    4-1. 체인을 검증한다 (읽을 수 없는 체인도 경보로 남긴다)
    4-2. 체인에 anchor 행을 쓴다
    4-3. 결과와 체인의 시작·머리를 담은 ``audit.chain_anchor``를 큐에 넣는다
    4-4. 같은 줄을 로그에 남긴다 (DB 밖 사본)

이것을 보관하는 SIEM은 DB 안의 어떤 검사도 못 잡는 것을 잡는다: 마지막 anchor 뒤에 다시 쓴 체인, 또는 anchor 행까지
모두 지운 사람이 처음부터 다시 쓴 체인.
"""

from __future__ import annotations

import datetime as _dt
import json
import logging
import re

from cremore.config import AUDIT_ANCHOR_SECONDS as ANCHOR_SECONDS
from cremore.config import (
    AUDIT_PENDING_CHECK_LIMIT,
    AUDIT_PROBLEM_LIST_LIMIT,
    AUDIT_PROBLEM_RETAIN_LIMIT,
)
from cremore.config import AUDIT_SEAL_BATCH as SEAL_BATCH
from cremore.config import AUDIT_SEAL_BATCHES as SEAL_BATCHES
from cremore.config import AUDIT_VERIFY_PAGE as PAGE
from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.siem.event_engine import audit_chain_anchor
from cremore.engine.store import audit_chain_engine as audit_chain
from cremore.service.health_service import utc
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

SLOT_KEY = "operations:audit-anchor"
PENDING_CHECKED = AUDIT_PENDING_CHECK_LIMIT
LISTED = AUDIT_PROBLEM_LIST_LIMIT
KEPT = AUDIT_PROBLEM_RETAIN_LIMIT  # 걷는 동안 담아 두는 문제 수 (넘어도 세기는 계속한다)
# 행이 바뀌었거나 지워졌거나 자리를 옮겼다는 문제. 나머지는 누가 행을 썼는지에 관한 문제다
STRUCTURAL = frozenset({"SEQUENCE_GAP", "SEQUENCE_INVALID", "MAC_MISMATCH", "GENESIS_MISSING", "GENESIS_INVALID",
                        "GENESIS_MOVED", "CHAIN_RESET", "KEY_MISMATCH", "ANCHOR_CLAIM_MISMATCH", "ANCHOR_SEQUENCE_GAP",
                        "CHAIN_REWOUND"})
# 체인 전체에 관한 문제: 인정이 가리킬 곳이 없다
_WHOLE = frozenset({"GENESIS_MISSING", "CHAIN_RESET", "KEY_MISMATCH"})
_ANCHOR = re.compile(r"\Aanchor=(\d+) seq=(\d+) mac=([0-9a-f]{64})\b")
_ACK = re.compile(r"\Aitems=(\S+) reason=")
_LEGACY = re.compile(r"\blegacy_rows=(\d+)\b")
# KIND@seq:N#evidence 또는 KIND@event:ID#evidence: 관리자가 살펴본 때 모습 그대로의 문제 하나
ITEM = re.compile(r"\A[A-Z_]{3,40}@(?:seq:[1-9][0-9]{0,17}|event:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
                  r"#[0-9a-f]{32}\Z")


def key(settings) -> bytes | None:
    """
    전역 감사 키. 수집기는 반환받지 않으며 격리 배포에는 dedicated 키만 허용한다.

    비격리 혼합 프로세스는 예전 FINGERPRINT_KEY fallback을 유지한다.

    Args:
        settings: cremore.config.Settings

    Returns:
        bytes | None: 체인 키, 두 키가 모두 없으면 None
    """
    if getattr(settings, "worker_execution_role", "mixed") == "collector":
        return None
    dedicated = getattr(settings, "audit_chain_key_bytes", None)
    if getattr(settings, "isolated_deployment", False):
        return audit_chain.key(None, dedicated)
    return audit_chain.key(getattr(settings, "fingerprint_key_bytes", None), dedicated)


def attach(repo, settings) -> None:
    """
    저장소에 이 프로세스의 서명 역할과 수집기 기록 검증 키를 연결한다.

    Args:
        repo: Repository
        settings: cremore.config.Settings
    """
    collector = getattr(settings, "worker_execution_role", "mixed") == "collector"
    repo.audit_role = "collector" if collector else "control"
    repo.audit_collector_key = audit_chain.collector_key(getattr(settings, "fingerprint_key_bytes", None))
    secret = repo.audit_collector_key if collector else key(settings)
    if collector or secret is not None:
        repo.audit_key = secret


def seal(repo, settings) -> int:
    """
    기다리는 감사 행을 봉인 (한 회차에 최대 SEAL_BATCHES 묶음)

    이 프로세스는 자기가 봉인한 머리를 기억한다. 그래서 그 머리가 옮겨지면 알아채고, 도는 동안 체인을 다시 시작하지
    않는다.

    Args:
        repo: Repository
        settings: cremore.config.Settings

    Returns:
        int: 봉인한 행 수, 키가 없으면 0
    """
    secret = key(settings)
    if secret is None:
        return 0
    total = 0
    for _ in range(SEAL_BATCHES):
        done = repo.seal_audit(secret, SEAL_BATCH, getattr(repo, "audit_sealed_head", None))
        if done["rewound"]:
            logger.warning("[!] audit chain: the head this worker sealed lost its place; recorded in the chain")
        if done["reset"]:
            # 머리는 계속 기억한다: 기다리는 되감기 행을 지워도 이 프로세스가 처음부터 다시 시작하게 만들 수 없다
            logger.warning("[!] audit chain: its positions are gone while it existed; not sealing")
            return total
        if done["head"] is not None:
            repo.audit_sealed_head = done["head"]
        total += done["sealed"]
        if done["sealed"] < SEAL_BATCH:
            break
    return total


def _items(note) -> set[str]:
    """인정 행의 메모에서 형식이 맞는 문제 키들"""
    found = _ACK.match(note or "")
    return {item for item in found.group(1).split(",") if ITEM.match(item)} if found else set()


def _state(problems: list[dict], anchor_state, seq: int) -> str:
    """인정하지 않은 문제와 anchor 상태로 정한 체인 상태 (BROKEN·ANCHOR_MISMATCH·UNAUTHENTICATED·NOT_STARTED·INTACT)"""
    open_ = [item for item in problems if not item["acknowledged"]]
    return ("BROKEN" if any(item["kind"] in STRUCTURAL for item in open_) else
            "ANCHOR_MISMATCH" if anchor_state in ("MISMATCH", "MISSING") else
            "UNAUTHENTICATED" if open_ else
            "NOT_STARTED" if not seq else "INTACT")


def verify(repo, settings, *, anchor: tuple[int, str] | None = None, now=None) -> dict:
    """
    체인을 첫 행부터 걸으며 모든 문제, CreMore 프로세스가 쓰지 않은 행, 머리를 알린다

    Args:
        repo: Repository
        settings: cremore.config.Settings (체인 키)
        anchor: CreMore 밖에 둔 (seq, chain_mac) 쌍 (예: audit.chain_anchor 이벤트에서), 없으면 None
        now: 검사 시각 (없으면 지금)

    Returns:
        dict: 검사 결과 (상태, 확인한 위치, 머리, 시작, anchor 수, 문제 목록, anchor 상태)
    """
    return with_anchor(repo, walk(repo, settings, now=now), anchor)


def walk(repo, settings, *, now=None) -> dict:
    """
    체인을 끝까지 걸은 전체 보고서

    인정과 anchor 확인에 쓰려고 담아 둔 문제를 모두(``_problems``) 함께 싣는다.

    Args:
        repo: Repository
        settings: cremore.config.Settings (체인 키, 없으면 ValueError FINGERPRINT_KEY_REQUIRED)
        now: 검사 시각 (없으면 지금)

    Returns:
        dict: 보고서와 ``_problems``
    """
    now = utc(now) or _dt.datetime.now(_dt.UTC)
    secret = key(settings)
    if secret is None:
        raise ValueError("FINGERPRINT_KEY_REQUIRED")
    collector_secret = audit_chain.collector_key(getattr(settings, "fingerprint_key_bytes", None))
    # 키를 나눈 설치: 이전 루트로 시작하고 기준 행(AUDIT_CHAIN_KEY_CHANGED)마다 그 행이 가리키는 키로 바꾼다
    ring = {audit_chain.key_id(k): k for k in (*previous_keys(settings), secret)}
    collectors = [collector_secret, *previous_collector_keys(settings)]
    # 수집기 키 표시(COLLECTOR_KEY_EVENT)를 지나면 그 키와 지금 키만 인정한다(물러난 키는 빠진다). 표시가 없던 체인은 아는 키를
    # 모두 인정한다. 지금 키를 함께 두는 것은 회전 때 수집기가 봉인기보다 먼저 새 키로 쓴 행 때문이다
    active = [c for c in collectors if c]
    found: list[dict] = []
    total = 0

    def problem(kind: str, seq: int | None, row: dict | None = None, extent: str | None = None, body: bytes | None = None) -> None:
        """문제 하나를 센다 (KEPT를 넘으면 세기만 하고 담지 않는다). 인정 키는 어떤 행·증거를 가리키는지로 만든다"""
        nonlocal total
        total += 1
        if len(found) >= KEPT:
            return
        stamp = utc(row.get("created_at")) if row else None
        # 누가 행을 썼는지는 행의 자리와 무관하다: 그런 행의 인정은 봉인 뒤에도 유지된다
        where = (f"event:{row['id']}" if row and (kind == "UNAUTHENTICATED" or not seq) else f"seq:{seq}" if seq else None)
        proof = extent if extent is not None else body if body is not None else audit_chain.content(row) if row else None
        found.append({"kind": kind, "seq": seq, "event_id": str(row["id"]) if row else None,
                      "created_at": stamp.isoformat() if stamp else None,
                      "ack": f"{kind}@{where}#{audit_chain.evidence(proof)}" if where and proof is not None and kind not in _WHOLE else None})

    # 체인이 시작하는 곳: 인증되는 첫 시작 행. 인증되지 않는 시작 행은 그 자체로 문제(GENESIS_INVALID)이고, 인증되는
    # 시작 행이 하나도 없을 때만 경계를 정한다. 그래서 망가진 시작 행이 경계를 뒤로 미루거나 가짜 시작 행이 앞으로 당기지
    # 못한다.
    own = repo.audit_chain_rows()
    starts = [row for row in own if row["event_type"] == audit_chain.GENESIS_EVENT and row["chain_seq"]]
    if len(ring) > 1 and starts:
        first = min(starts, key=lambda row: row["chain_seq"])
        secret = next((k for k in ring.values() if audit_chain.authentic(k, first)), secret)
    real = [row["chain_seq"] for row in starts if audit_chain.authentic(secret, row)]
    boundary = (min(real) if real else min((row["chain_seq"] for row in starts), default=0)
                or min((row["chain_seq"] for row in own if row["chain_seq"] and audit_chain.authentic(secret, row)), default=0))
    expect, seq, previous, head_mac = 1, 0, "", None
    genesis, last_anchor = None, None
    links = control_entries = 0
    claims: list[tuple[int | None, int, str, dict]] = []
    acks: set[str] = set()
    after = 0
    # 한계: 부를 때마다 체인 전체를 걷는다(작업자 자신의 스레드에서 한 시간마다, 요청 시에는 1분 캐시 뒤에서).
    # 기록이 수백만 행으로 커지면 마지막 anchor부터 이어서 걷는다.
    while True:
        rows = repo.audit_chain_page(after, PAGE)
        for row in rows:
            at = row["chain_seq"]
            body = audit_chain.content(row)
            if at != expect:
                # 2-1. 빠진 위치. 빈 범위와 그 양쪽: 틈 앞의 MAC과 틈 뒤의 행(그 행 자신의 연결은 더 확인할 수 없다). 틈을 인정하면
                # 이것들을 인정하는 것이고, 그 행을 바꾸거나 바꿔치기하면 문제가 다시 열린다.
                problem("SEQUENCE_GAP", expect, extent=f"to:{at}|prev:{previous}|mac:{row['chain_mac']}|row:{audit_chain.evidence(body)}")
                previous = None  # 앞 행이 사라져 맞춰 볼 MAC이 없다
            linked = None if previous is None else audit_chain.same(row["chain_mac"], audit_chain.link_of(secret, previous, at, body))
            privileged = audit_chain.authentic(secret, row, body)
            ok = privileged or any(audit_chain.collector_authentic(c, row, body) for c in active)
            links += bool(linked)
            control_entries += privileged
            previous = head_mac = row["chain_mac"] if isinstance(row["chain_mac"], str) else None
            seq, expect = at, at + 1
            if linked is False or (linked is None and row.get("entry_mac") is not None and not ok):
                # 2-1. 봉인 뒤에 바뀌었다. 틈 바로 뒤에서는 그 행 자신의 entry MAC이 남은 유일한 확인이다
                problem("MAC_MISMATCH", at, row, body=body)
            elif not ok and row["actor"] == audit_chain.CHAIN_ACTOR and row["event_type"] == audit_chain.GENESIS_EVENT:
                problem("GENESIS_INVALID", at, row, body=body)  # 2-4. 체인 시작을 주장하지만 봉인기가 쓴 행이 아니다
            elif at > boundary and not ok:
                # 2-2. 체인 시작 뒤에 CreMore 프로세스가 쓰지 않은 행
                problem("UNAUTHENTICATED", at, row, body=body)
            mine = privileged and row["actor"] == audit_chain.CHAIN_ACTOR
            if mine and row["event_type"] == audit_chain.GENESIS_EVENT and genesis is None:
                genesis = {"seq": at, "mac": head_mac}
                named = _LEGACY.search(row["note"] or "")
                if named and at != int(named.group(1)) + 1:
                    # 2-4. 시작 행은 그 앞에 행이 몇 개 있었는지 적는다: 그 앞에 다시 봉인한 행이 시작을 옮겼고, 거기 들어온
                    # 것은 무엇이든 체인 전에 쓴 기록처럼 보일 것이다.
                    problem("GENESIS_MOVED", at, row, body=body)
            elif mine and row["event_type"] == audit_chain.ANCHOR_EVENT and (match := _ANCHOR.match(row["note"] or "")):
                number = int(match.group(1))
                if number != (last_anchor or {}).get("no", 0) + 1:
                    problem("ANCHOR_SEQUENCE_GAP", at, row, body=body)
                last_anchor = {"no": number, "seq": int(match.group(2)), "mac": match.group(3)}
                claims.append((at, int(match.group(2)), match.group(3), row))
            elif mine and row["event_type"] == audit_chain.REWOUND_EVENT:
                problem("CHAIN_REWOUND", at, row, body=body)  # 2-4. 봉인기가 남긴 되감기 증거
            elif privileged and row["event_type"] == audit_chain.ACK_EVENT:
                acks |= _items(row["note"])
            elif mine and row["event_type"] == audit_chain.COLLECTOR_KEY_EVENT:
                target = (row["note"] or "").removeprefix("to:")
                marked = [c for c in collectors if c and audit_chain.key_id(c) == target]
                if not marked:
                    problem("KEY_MISSING", at, row, body=body)  # 표시가 가리키는 수집기 키를 이 설치가 갖지 않는다
                active = [c for c in collectors if c and (c in marked or c == collector_secret)]
            elif mine and row["event_type"] == audit_chain.KEY_CHANGED_EVENT:
                target = (row["note"] or "").removeprefix("to:")
                if target in ring:
                    secret = ring[target]
                else:
                    problem("KEY_MISSING", at, row, body=body)  # 기준 행이 가리키는 키를 이 설치가 갖지 않는다
        if len(rows) < PAGE:
            break
        after = rows[-1]["chain_seq"]
    if seq and not links and not control_entries:
        # 2-4. 수집기 서명은 별도 키다. 봉인 키로 맞는 연결·제어 서명이 없으면 다른 봉인 키로 쓴 체인이다.
        found[:], total = [], 0
        problem("KEY_MISMATCH", None)
    elif seq and not starts:
        problem("GENESIS_MISSING", None)
    for row in repo.audit_rows_outside_chain(LISTED):  # 2-2. 어느 체인에도 없는 위치의 행
        problem("SEQUENCE_INVALID", None, row)
    pending = repo.unsealed_audit(PENDING_CHECKED)
    pending_count = repo.count_unsealed_audit() if len(pending) == PENDING_CHECKED else len(pending)
    if not seq and any(row["actor"] == audit_chain.CHAIN_ACTOR and row["event_type"] in audit_chain.CHAIN_EVENTS
                       and audit_chain.authentic(secret, row) for row in pending):
        problem("CHAIN_RESET", None)  # 2-4. 봉인기가 쓴 행은 있는데 체인의 위치가 하나도 남지 않았다
    started = bool(seq) or any(item["kind"] == "CHAIN_RESET" for item in found)
    for row in pending:
        if audit_chain.authentic(secret, row):
            if row["event_type"] == audit_chain.ACK_EVENT:
                acks |= _items(row["note"])
            elif (row["actor"] == audit_chain.CHAIN_ACTOR and row["event_type"] == audit_chain.ANCHOR_EVENT
                  and (match := _ANCHOR.match(row["note"] or ""))):
                # 봉인기가 아직 닿지 않은 anchor도 머리를 주장하므로 함께 센다
                claims.append((None, int(match.group(2)), match.group(3), row))
                if int(match.group(1)) > (last_anchor or {}).get("no", 0):
                    last_anchor = {"no": int(match.group(1)), "seq": int(match.group(2)), "mac": match.group(3)}
        elif started and not any(audit_chain.collector_authentic(c, row) for c in active):
            problem("UNAUTHENTICATED", None, row)
    # 2-3. 주장이 더는 맞지 않는 anchor
    macs = repo.audit_macs_at([claimed for _at, claimed, _mac, _row in claims])
    for at, claimed, mac, row in claims:
        if not audit_chain.same(macs.get(claimed), mac):
            problem("ANCHOR_CLAIM_MISMATCH", at, row)
    for item in found:
        item["acknowledged"] = item["ack"] is not None and item["ack"] in acks
    open_count = sum(1 for item in found if not item["acknowledged"]) + (total - len(found))
    report = {
        "state": _state(found, None, seq), "checked_at": now.isoformat(), "verified_through": seq,
        "head": {"seq": seq, "mac": head_mac} if seq else None,
        "genesis": genesis, "legacy_rows": boundary - 1 if boundary else 0,
        "anchors": {"count": len(claims), "last": last_anchor},
        "pending": pending_count,
        "problem_count": total, "open_problems": open_count,
        "problems": sorted(found, key=lambda item: item["acknowledged"])[:LISTED],
        "unauthenticated": {"sealed_count": sum(1 for item in found if item["kind"] == "UNAUTHENTICATED" and item["seq"]),
                            "pending_count": sum(1 for item in found if item["kind"] == "UNAUTHENTICATED" and not item["seq"])},
        "anchor": None,
        "_problems": found,
    }
    return report


def with_anchor(repo, report: dict, anchor: tuple[int, str] | None) -> dict:
    """
    보고서를 CreMore 밖에 둔 머리와 맞춰 본다 (다시 걷지 않고 조회 한 번)

    Args:
        repo: Repository
        report: walk의 보고서
        anchor: (seq, chain_mac), 없으면 None

    Returns:
        dict: ``_problems``를 뺀 보고서, anchor가 있으면 그 상태(MATCHED·MISMATCH·MISSING)와 다시 정한 체인 상태
    """
    out = {key: value for key, value in report.items() if key != "_problems"}
    if anchor is None:
        return out
    head = report["verified_through"]
    mac = repo.audit_macs_at([anchor[0]]).get(anchor[0]) if anchor[0] <= head else None
    state = "MISSING" if anchor[0] > head else "MATCHED" if audit_chain.same(mac, anchor[1]) else "MISMATCH"
    return {**out, "anchor": {"seq": anchor[0], "state": state},
            "state": _state(report.get("_problems") or report["problems"], state, head)}


def acknowledge(repo, settings, actor: str, items: list[str], reason: str) -> FindingEvent:
    """
    관리자가 지금 열린 문제를 지금 모습 그대로 인정한다 (인정 자체가 체인에 묶이는 행)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        actor: 인정한 관리자
        items: 문제 키 목록 (``KIND@place#evidence``, 형식이 틀리면 ValueError AUDIT_ACK_INVALID)
        reason: 사유 (공백은 하나로 줄인다)

    Returns:
        FindingEvent: 기록한 인정 행, 지금 열린 문제가 아니면 ValueError AUDIT_ACK_NOT_OPEN
    """
    if not items or any(not ITEM.match(item) for item in items):
        raise ValueError("AUDIT_ACK_INVALID")
    open_ = {item["ack"] for item in walk(repo, settings)["_problems"] if not item["acknowledged"] and item["ack"]}
    if set(items) - open_:
        raise ValueError("AUDIT_ACK_NOT_OPEN")
    return repo.record_finding_event(FindingEvent(
        target_type=audit_chain.CHAIN_TARGET, target_id=audit_chain.TARGET_ID, actor=actor,
        event_type=audit_chain.ACK_EVENT, note=f"items={','.join(items)} reason={' '.join(reason.split())}"))


def publish(repo, settings, *, now=None, actor: str = "worker") -> bool:
    """
    모든 복제본을 통틀어 한 시간에 한 번: 검증하고, 머리를 체인에 anchor로 남기고, 결과를 밖으로 보낸다

    Args:
        repo: Repository
        settings: cremore.config.Settings
        now: 지금 시각 (없으면 지금)
        actor: 슬롯을 잡는 주체

    Returns:
        bool: 이 호출이 발행했는지 (키가 없거나, 다른 복제본이 슬롯을 가졌거나, 체인이 시작되지 않았으면 False)
    """
    now = utc(now) or _dt.datetime.now(_dt.UTC)
    slot = int(now.timestamp()) // ANCHOR_SECONDS
    if key(settings) is None or not repo.claim_slot(SLOT_KEY, slot, actor):
        return False
    last = getattr(repo, "audit_last_anchor", None)
    # 4-1. 체인 검증
    try:
        report = verify(repo, settings, anchor=last, now=now)
    except Exception as exc:  # 읽을 수 없는 체인은 그 자체가 경보다. 이 슬롯은 조용히 지나가면 안 된다
        logger.warning("[!] audit chain: verification failed: %s", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        report = {"state": "UNKNOWN", "head": None, "genesis": None, "anchors": {"count": 0, "last": None}}
    if report["state"] == "NOT_STARTED":
        return False
    number = None
    # 4-2. 체인에 anchor 행 쓰기
    if report["state"] != "UNKNOWN" and report["head"]:
        number = ((report["anchors"]["last"] or {}).get("no") or 0) + 1
        head = report["head"]
        repo.record_finding_event(audit_chain.chain_event(
            audit_chain.ANCHOR_EVENT, f"anchor={number} seq={head['seq']} mac={head['mac']} state={report['state']}"))
        repo.audit_last_anchor = (head["seq"], head["mac"])
    # 4-3. 발신 대기열에 넣기
    event = audit_chain_anchor(now=now, slot=slot, report=report, number=number)
    repo.record_audit_anchor(event)
    # 4-4. DB 밖에 남기는 기록 사본: 위의 발신 대기열은 DB만큼만 안전하다
    if event["audit"]["chain_state"] == "INTACT":
        logger.info("audit chain anchor %s", json.dumps(event["audit"], sort_keys=True))
    else:
        logger.warning("[!] audit chain anchor %s", json.dumps(event["audit"], sort_keys=True))
    return True


def previous_keys(settings) -> list[bytes]:
    """AUDIT_CHAIN_KEY_PREVIOUS의 루트들로 만든 감사 MAC 키"""
    roots = (getattr(settings, "audit_chain_key_previous", "") or "").replace(",", "\n").split()
    return [audit_chain.key(None, bytes.fromhex(r)) for r in roots if r.strip()]


def previous_collector_keys(settings) -> list[bytes]:
    """AUDIT_COLLECTOR_KEY_PREVIOUS: 회전한 이전 지문 키에서 파생한 수집기 감사 키(16진)"""
    values = (getattr(settings, "audit_collector_key_previous", "") or "").replace(",", "\n").split()
    return [bytes.fromhex(v) for v in values if v.strip()]

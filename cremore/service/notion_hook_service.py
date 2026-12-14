"""
Notion 웹훅: 관리자가 확인한 구독과, Notion이 보내는 사건 받기

1. 구독 목록: 저장된 구독, 그리고 구독을 걸 수 있는 Notion 범위 프로필(사건 모드 켜짐·준비됨·승인됨)
2. 구독 만들기 → 확인 토큰 보기 → 운영자가 Notion에서 확인했다고 확정 → 끄기
3. 받기: 인증 없는 호출이다. 서명과 구독별 검사(cremore.engine.notion.notion_webhook_store)가 지킨다
4. 웹훅·범위·봉인 오류는 같은 상태 코드와 코드의 ServiceError로 바꾼다 (모르는 구독 404, 서명 403, 나머지 409)
"""

from __future__ import annotations

import hashlib
import hmac
import uuid
from datetime import UTC, datetime, timedelta

from cremore.config import NOTION_WEBHOOK_SETUP_TTL_MINUTES, NOTION_WEBHOOK_SUBSCRIPTION_LIMIT
from cremore.engine.notion import notion_webhook_store as hooks
from cremore.engine.notion import webhook_checker as provider
from cremore.engine.scanning import trigger_plan_engine as triggers
from cremore.engine.scanning.scope_engine import ScopeError
from cremore.engine.secretstore.sealing_engine import SealedSecretError, seal_fields, unseal
from cremore.engine.secretstore.sealing_key_engine import control_sealing_keys
from cremore.engine.store.settings_store import locked_settings
from cremore.service.service_error import ServiceError, parse_uuid
from cremore.service.trigger_event_service import enqueue_event
from cremore.utils.failure import FailureReason

# 받는 본문의 상한: controller가 본문을 읽으며 이보다 커지면 413으로 끊는다
MAX_BODY = provider.MAX_BODY


def _invoke(fn, *args, **kwargs):
    """fn을 부르고, 웹훅·범위·봉인 오류를 같은 상태 코드와 코드의 ServiceError로 바꾼다

    Args:
        fn: 오류 계약을 변환하며 실행할 함수.
        *args: 함수에 그대로 전달할 위치 인자.
        **kwargs: 함수에 그대로 전달할 이름 인자.

    Returns:
        Any: 호출한 함수의 결과를 그대로 반환한다.
    """
    try:
        return fn(*args, **kwargs)
    except hooks.Error as exc:
        code = str(exc)
        reason = FailureReason.NOT_FOUND if code == "NOTION_WEBHOOK_UNKNOWN" else FailureReason.FORBIDDEN if "SIGNATURE" in code else FailureReason.CONFLICT
        raise ServiceError(reason, code) from None
    except ScopeError as exc:
        raise ServiceError(exc.reason, exc.code) from None
    except SealedSecretError:
        raise ServiceError(FailureReason.CONFLICT, "NOTION_WEBHOOK_SEALING_KEY_REQUIRED") from None


def subscriptions(repo) -> dict:
    """
    구독 목록과 구독을 걸 수 있는 범위 프로필

    Args:
        repo: Repository

    Returns:
        dict: {"bindings": 구독의 공개 모양, "profiles": 꺼지지 않은 Notion 연결의 사건 모드·준비·승인된 범위 프로필}
    """
    profiles = []
    for conn in repo.list_connections():
        if conn.provider == "notion" and conn.status != "DISABLED":
            profiles.extend({"id": str(p.id), "name": p.name, "connection": conn.name}
                for p in repo.list_scope_profiles("source", conn.id)
                if p.event_mode == "ENABLED" and p.state == "READY" and p.approved_at)
    return {"bindings": hooks.public(repo), "profiles": profiles}


def create(repo, settings, profile_id: str, actor: str) -> dict:
    """
    범위 프로필 하나에 구독을 만든다 (30분 안에 Notion의 확인과 운영자의 확정을 마쳐야 켜진다)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        profile_id: 범위 프로필 ID (UUID 문자열)
        actor: 요청한 관리자

    Returns:
        dict: 생성한 구독. HTTP 수신 경로는 controller가 응답에 붙인다.
    """
    return _invoke(_create, repo, settings, profile_id, actor)


def verification(repo, settings, binding_id: str) -> dict:
    """
    확인을 기다리는 구독의 확인 토큰 (운영자가 Notion에 적는다)

    Args:
        repo: Repository
        settings: cremore.config.Settings (봉인 키)
        binding_id: 구독 ID

    Returns:
        dict: {"verification_token"}, 확인을 기다리지 않거나 기한이 지났으면 409
    """
    return _invoke(_challenge, repo, settings, binding_id)


def confirm(repo, settings, binding_id, verified_in_notion, probe_digest, actor: str) -> dict:
    """
    운영자가 Notion에서 확인한 구독을, 서명된 시험 사건과 맞춰 켠다

    Args:
        repo: Repository
        settings: cremore.config.Settings
        binding_id: 경로의 구독 ID (확인 표시를 먼저 보고 그다음 UUID인지 본다)
        verified_in_notion: 운영자가 Notion에서 확인했다는 표시 (True가 아니면 409)
        probe_digest: 화면이 본 시험 사건의 다이제스트
        actor: 요청한 관리자

    Returns:
        dict: {"state": "ACTIVE"}
    """
    if verified_in_notion is not True:
        raise ServiceError(FailureReason.CONFLICT, "NOTION_WEBHOOK_OPERATOR_CONFIRMATION_REQUIRED")
    return _invoke(_confirm, repo, settings, str(parse_uuid(binding_id, "binding_id")), actor,
                   probe_digest=probe_digest)


def disable(repo, binding_id: str, actor: str) -> dict:
    """
    구독을 끈다: 인증 설정만 지우고 탐지·감사 기록은 남긴다

    Args:
        repo: Repository
        binding_id: 구독 ID
        actor: 요청한 관리자

    Returns:
        dict: {"disabled": True}
    """
    _invoke(_remove, repo, binding_id, actor)
    return {"disabled": True}


def receive(repo, settings, binding_id: str, raw: bytes, signature: str | None) -> dict:
    """
    Notion이 보낸 사건 하나 (인증 없는 호출)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        binding_id: 구독 ID (UUID 문자열)
        raw: 받은 본문 (MAX_BODY 이하)
        signature: X-Notion-Signature 헤더

    Returns:
        dict: 받았는지와 상태, 켜진 구독이면 넣은 작업 수
    """
    return _invoke(_receive, repo, settings, binding_id, raw, signature)


def _profile(repo, settings, identity):
    """Notion source 프로필의 EVENT 트리거 계획 (아니면 NOTION_WEBHOOK_PROFILE_REQUIRED)

    Args:
        repo: 현재 작업이 사용하는 저장소.
        settings: 봉인·실행 정책을 제공하는 설치 설정.
        identity: 구독 ID.

    Returns:
        tuple: Notion 프로필과 승인된 이벤트 실행 계획.
    """
    profile, plan, target, _base, _source = triggers.prepare_trigger_plan(repo, settings, identity, "EVENT")
    if profile.kind != "source" or target.provider != "notion":
        raise hooks.Error("NOTION_WEBHOOK_PROFILE_REQUIRED")
    return profile, plan


def _create(repo, settings, profile_id, actor):
    """
    새 웹훅 구독을 WAITING으로 만듦 (30분 안에 Notion에서 설정해야 한다)

    Args:
        repo: 저장소
        settings: 설정 (제어 봉인 키)
        profile_id: Notion source 스캔 프로필 ID
        actor: 만든 사람

    Returns:
        dict: 구독 ID와 설정 상태를 담은 행. 수신 경로는 controller가 붙인다.

    Raises:
        WebhookError: NOTION_WEBHOOK_PROFILE_REQUIRED·NOTION_WEBHOOK_SUBSCRIPTION_LIMIT, 봉인 키를 쓸 수 없으면 봉인 오류
    """
    profile, _plan = _profile(repo, settings, profile_id)
    # 이 API가 키를 보호할 수 없으면 구독을 만들기 전에 실패한다
    seal_fields(control_sealing_keys(settings), {"probe": "configuration-check"})
    repo.put_setting(hooks.LOCK, {"version": 1}, "system:notion-webhook")
    with locked_settings(repo, setting_key=hooks.LOCK) as bound:
        rows = hooks.rows(bound)
        if len(rows) >= NOTION_WEBHOOK_SUBSCRIPTION_LIMIT:
            raise hooks.Error("NOTION_WEBHOOK_SUBSCRIPTION_LIMIT")
        identity = str(uuid.uuid4())
        row = {"id": identity, "profile_id": str(profile.id), "state": "WAITING",
               "expires_at": (datetime.now(UTC) + timedelta(minutes=NOTION_WEBHOOK_SETUP_TTL_MINUTES)).isoformat()}
        rows[identity] = row
        hooks.save(bound, rows, actor)
        hooks.audit(bound, identity, actor, "NOTION_WEBHOOK_CREATED")
    return row


def _challenge(repo, settings, identity):
    """
    PENDING 구독의 확인 토큰 (관리자가 Notion에 붙여 넣을 값)

    Args:
        repo: 저장소
        settings: 설정
        identity: 구독 ID

    Returns:
        dict: {"verification_token": 토큰}

    Raises:
        WebhookError: NOTION_WEBHOOK_VERIFICATION_UNAVAILABLE (PENDING이 아니거나 만료)
    """
    row = hooks.rows(repo).get(identity)
    if row is None or row["state"] != "PENDING" or datetime.fromisoformat(row["expires_at"]) <= datetime.now(UTC):
        raise hooks.Error("NOTION_WEBHOOK_VERIFICATION_UNAVAILABLE")
    return {"verification_token": unseal(control_sealing_keys(settings), row["secret_ref"])["token"]}


def _confirm(repo, settings, identity, actor, *, probe_digest):
    """
    관리자가 서명된 탐침의 신원을 확인하면 구독을 ACTIVE로 바꿈

    Args:
        repo: 저장소
        settings: 설정
        identity: 구독 ID
        actor: 확인한 사람
        probe_digest: 관리자가 본 탐침 digest (workspace·subscription·integration ID의 SHA-256)

    Returns:
        dict: {"state": "ACTIVE"}

    Raises:
        WebhookError: NOTION_WEBHOOK_CONFIRMATION_STALE·NOTION_WEBHOOK_PROFILE_REQUIRED
    """
    with locked_settings(repo, setting_key=hooks.LOCK) as bound:
        rows = hooks.rows(bound)
        row = rows.get(identity)
        if (row is None or row["state"] != "PENDING" or not row.get("probe")
                or datetime.fromisoformat(row["expires_at"]) <= datetime.now(UTC)
                or probe_digest != row["probe"]["digest"]):
            raise hooks.Error("NOTION_WEBHOOK_CONFIRMATION_STALE")
        _profile(bound, settings, row["profile_id"])
        row["state"] = "ACTIVE"
        row.pop("expires_at", None)
        hooks.save(bound, rows, actor)
        hooks.audit(bound, identity, actor, "NOTION_WEBHOOK_CONFIRMED")
    return {"state": "ACTIVE"}


def _remove(repo, identity, actor):
    """구독을 지움 (인증 설정만 지우고 탐지·감사 이력은 남긴다)

    Args:
        repo: 저장소
        identity: 구독 ID
        actor: 지운 사람

    Returns:
        None: 구독 인증 설정만 삭제하고 감사 기록을 남긴다.
    """
    with locked_settings(repo, setting_key=hooks.LOCK) as bound:
        rows = hooks.rows(bound)
        if identity in rows:
            del rows[identity]  # 인증 설정만 지우고 탐지·감사 이력은 지우지 않는다
            hooks.save(bound, rows, actor)
            hooks.audit(bound, identity, actor, "NOTION_WEBHOOK_DISABLED")


def _receive(repo, settings, identity, raw, signature):
    """
    Notion 웹훅 요청 하나를 받음

    확인 토큰만 담은 요청은 WAITING 구독에서 봉인한 후보가 되고(PENDING), PENDING에서 서명된 첫 이벤트는 관리자가 확인할
    탐침이 된다. ACTIVE 구독은 서명과 신원이 맞는 이벤트만 대상별 EVENT 작업으로 대기열에 넣는다.

    1. 알 수 없는 구독이면 잠금 전에 거절 (인증되지 않은 호출자가 설정을 건드리지 못하게)
    2. 잠금 안에서 구독을 다시 읽고, 설정 기한이 지난 WAITING·PENDING이면 거절
    3. 확인 토큰만 담은 요청
        3-1. WAITING: 토큰을 봉인해 후보로 두고 PENDING으로 바꿈
        3-2. PENDING: 봉인한 후보와 같은 토큰인지만 확인, 그 밖의 상태는 거절
    4. 그 밖의 요청은 서명된 이벤트 (WAITING이면 거절, 서명은 봉인한 토큰으로 확인)
        4-1. PENDING: 이벤트의 신원(workspace·subscription·integration)을 탐침으로 남김
        4-2. ACTIVE: 탐침과 신원이 같은 이벤트만 대상별 EVENT 작업으로 대기열에 넣음

    Args:
        repo: 저장소
        settings: 설정
        identity: 구독 ID (URL 경로의 값)
        raw: 요청 본문 바이트
        signature: 서명 헤더 값

    Returns:
        dict: accepted와 state, 또는 대기열에 넣은 작업 수(enqueued)

    Raises:
        WebhookError: NOTION_WEBHOOK_UNKNOWN·NOTION_WEBHOOK_SETUP_EXPIRED·NOTION_WEBHOOK_CHALLENGE_REFUSED·
            NOTION_WEBHOOK_VERIFICATION_REQUIRED·NOTION_WEBHOOK_IDENTITY_MISMATCH 또는 본문·서명 검사 오류
    """
    now = datetime.now(UTC)
    # 1. 인증되지 않은 호출자가 설정을 초기화하게 두지 않는다
    if identity not in hooks.rows(repo):
        raise hooks.Error("NOTION_WEBHOOK_UNKNOWN")
    # 2. 잠금 안에서 다시 읽는다 (그사이 지워졌거나 기한이 지났을 수 있다)
    with locked_settings(repo, setting_key=hooks.LOCK) as bound:
        rows = hooks.rows(bound)
        row = rows.get(identity)
        if row is None:
            raise hooks.Error("NOTION_WEBHOOK_UNKNOWN")
        if row["state"] != "ACTIVE" and datetime.fromisoformat(row["expires_at"]) <= now:
            raise hooks.Error("NOTION_WEBHOOK_SETUP_EXPIRED")
        data = provider.body(raw)
        # 3. 확인 토큰만 담은 요청
        if set(data) == {"verification_token"}:
            candidate = provider.token(data["verification_token"])
            # 3-1. WAITING: 봉인한 후보로 저장
            if row["state"] == "WAITING":
                row.update(state="PENDING", secret_ref=seal_fields(control_sealing_keys(settings), {"token": candidate}))
                hooks.save(bound, rows, "system:notion-webhook")
            # 3-2. PENDING: 같은 토큰만 다시 받는다
            elif row["state"] != "PENDING" or not hmac.compare_digest(candidate, unseal(control_sealing_keys(settings), row["secret_ref"])["token"]):
                raise hooks.Error("NOTION_WEBHOOK_CHALLENGE_REFUSED")
            return {"accepted": True, "state": "PENDING"}
        # 4. 서명된 이벤트: 확인 토큰을 받기 전에는 받지 않는다
        if row["state"] == "WAITING":
            raise hooks.Error("NOTION_WEBHOOK_VERIFICATION_REQUIRED")
        event = provider.event(raw, signature, unseal(control_sealing_keys(settings), row["secret_ref"])["token"], now=now)
        probe = {key: event[key] for key in ("workspace_id", "subscription_id", "integration_id")}
        digest = hashlib.sha256(":".join(probe.values()).encode()).hexdigest()
        # 4-1. PENDING: 관리자가 확인할 탐침으로 남긴다
        if row["state"] == "PENDING":
            if row.get("probe") and row["probe"]["digest"] != digest:
                raise hooks.Error("NOTION_WEBHOOK_IDENTITY_MISMATCH")
            row["probe"] = {**probe, "digest": digest}
            hooks.save(bound, rows, "system:notion-webhook")
            return {"accepted": True, "state": "PENDING"}
        # 4-2. ACTIVE: 확인한 탐침과 신원이 같은 이벤트만 작업으로 넣는다
        if row["state"] != "ACTIVE" or digest != row["probe"]["digest"]:
            raise hooks.Error("NOTION_WEBHOOK_IDENTITY_MISMATCH")
        _profile_row, plan = _profile(bound, settings, row["profile_id"])
        count = 0
        if event["supported"]:
            for target in provider.targets(plan, event):
                _job, created = enqueue_event(bound, settings, row["profile_id"],
                    {**target, "event_id": event["id"] + ":" + target["resource_id"]}, origin="notion:" + identity, now=now)
                count += int(created)
        row["last_received_at"] = now.isoformat()
        hooks.save(bound, rows, "system:notion-webhook")
        # 바깥 트랜잭션이 수신 기록·작업을 모두 커밋한 뒤에야 route가 2xx를 돌려준다
        return {"accepted": True, "enqueued": count}

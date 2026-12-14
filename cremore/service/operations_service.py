"""
운영 상태: 설치 전체 요약, 연결마다의 건강, 운영자가 적는 만료 시각

1. 운영 요약: 연결 인증 상태 수, 연결 건강, SIEM 전달, 작업자 생존 신호와 대기열, 작업 수, 경고.
   설치 자체의 경고(AWS 신원·작업자·SIEM)가 앞에 오고, 연결·작업 경고만 100개에서 자른다
2. 연결 건강: 모든 연결 종류를 한 가지 말로 보인다 (코드만, 비밀값은 없다)
3. 만료 시각 입력: SaaS·클라우드가 알려 주지 않는 만료를 감사 행과 함께 저장하고, null이면 지운다
4. 설치 진단: 첫 설치에서 확인할 것(DB·작업자·키·주소·여는 주소·첫 연결·첫 검사)을 할 일 순서대로. Hyper-V 예약 포트도 여기서 만든다
"""

from __future__ import annotations

import ipaddress
import logging
import re
import uuid

from cremore.config import (
    OPERATIONS_ALERT_DISPLAY_LIMIT,
    OPERATIONS_HEARTBEAT_MINUTES,
    OPERATIONS_JOB_DISPLAY_LIMIT,
    OPERATIONS_JOB_FETCH_LIMIT,
    OPERATIONS_WORKER_DISPLAY_LIMIT,
    hook_address_detail,
    hook_origin,
    public_host,
)
from cremore.engine.model.domain_model import FindingEvent
from cremore.engine.scanning.scope_engine import job_is_partial, job_superseded
from cremore.engine.siem.outbox_store import SiemOutbox
from cremore.engine.store.settings_store import locked_record
from cremore.service import health_service as health
from cremore.service import heartbeat_service as heartbeat
from cremore.service import schema_upgrade_service, slack_connection_service
from cremore.service.health_event_service import backlogged, exporter_active
from cremore.service.service_error import ServiceError
from cremore.service.source_view_service import present_connection as _dashboard_connection
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import utc_now as _now

# TLS 없이 붙어도 경고하지 않는 같은 서버의 DB 호스트(Compose 한 대 설치의 동봉 DB 서비스 이름, 루프백). Unix 소켓 경로도 같다
SAME_HOST_DATABASES = ("db", "localhost", "127.0.0.1", "::1")


def database_tls_state(host: str, sslmode: str, ssl_in_use: bool) -> tuple[str, str]:
    """
    DB 연결 하나의 TLS 판정

    Args:
        host: 붙은 호스트(libpq host, Unix 소켓이면 경로)
        sslmode: 적용된 sslmode(URL·PGSSLMODE)
        ssl_in_use: 그 연결이 TLS인지

    Returns:
        tuple: (state, code) — 인증서·이름까지 확인한 TLS만 DATABASE_TLS_VERIFIED
    """
    if ssl_in_use:
        return ("OK", "DATABASE_TLS_VERIFIED") if sslmode == "verify-full" else ("WARN", "DATABASE_TLS_UNVERIFIED")
    if not host or host.startswith("/") or host.lower() in SAME_HOST_DATABASES:
        return "OK", "DATABASE_TLS_SAME_HOST"
    return "WARN", "DATABASE_TLS_OFF"


def _database_tls(repo, add) -> None:
    """설치 진단 database_tls: 설정 값이 아니라 지금 붙은 연결의 실제 TLS·sslmode·호스트(사용자·비밀번호는 싣지 않는다)"""
    with repo.engine.connect() as conn:
        pgconn = getattr(getattr(conn.connection, "driver_connection", None), "pgconn", None)
        if pgconn is None:  # psycopg가 아닌 드라이버(시험 대역)는 연결 정보를 읽지 못한다
            return
        info = {o.keyword.decode(): (o.val or b"").decode() for o in pgconn.info
                if o.keyword in (b"host", b"hostaddr", b"sslmode")}
        ssl = bool(pgconn.ssl_in_use)
    host = info.get("host") or info.get("hostaddr") or ""
    add("database_tls", *database_tls_state(host, info.get("sslmode", ""), ssl), host=host or None)


def setup_checks(repo, settings) -> dict:
    """
    설치 진단: 첫 설치가 끝났는지 할 일 순서대로 (이미 있는 신호만 읽고 밖으로 호출하지 않는다)

    항목마다 state는 OK·WARN(동작하지만 고칠 것)·TODO(아직 하지 않은 단계)·FAIL(동작하지 않음)이고, code가 이유다.

    Args:
        repo: Repository
        settings: cremore.config.Settings

    Returns:
        dict: checks(id·state·code 목록)와 ready(FAIL·TODO가 없는지)
    """
    from cremore.engine.governance.contact_setting_store import console_address
    from cremore.engine.onboarding.connection_store import ProviderConnectionStore
    from cremore.engine.secretstore.credential_source_engine import FINGERPRINT_KEY, sealing_root
    from cremore.engine.source.source_contract_model import CONTENT_SCAN_KINDS

    checks = []

    def add(check_id, state, code, **extra):
        """
        진단 항목 하나를 checks에 더한다

        Args:
            check_id: 항목 ID (예: 'database', 'worker')
            state: OK·WARN·TODO·FAIL
            code: 이유 코드
            extra: 항목에 함께 싣는 값(예: expires_at)
        """
        checks.append({"id": check_id, "state": state, "code": code, **extra})

    try:
        repo.job_queue_summary()
        add("database", "OK", "DATABASE_REACHABLE")
    except Exception:  # 진단은 DB가 없어도 답한다. 나머지 DB 항목은 읽지 않는다
        logging.getLogger(__name__).warning("DATABASE_UNREACHABLE", exc_info=True, extra=STACK_ONLY)
        add("database", "FAIL", "DATABASE_UNREACHABLE")
        return {"checks": checks, "ready": False}
    _database_tls(repo, add)
    # db-upgrade가 남았으면 다른 /api/*는 503이고 이 진단만 답한다
    add("schema_revision", *(("FAIL", "SCHEMA_UPGRADE_REQUIRED") if schema_upgrade_service.upgrade_required(repo)
                             else ("OK", "SCHEMA_CURRENT")))
    workers = heartbeat.workers(repo)
    add("worker", *(("OK", "WORKER_ALIVE") if any(row["alive"] for row in workers)
                    else ("FAIL", "WORKER_HEARTBEAT_MISSING") if workers else ("FAIL", "WORKER_NOT_SEEN")))
    root = sealing_root(settings)
    add("keys", *(("WARN", "SEALING_MASTER_CANNOT_ROTATE") if root == FINGERPRINT_KEY else ("OK", f"SEALING_{root}")))
    add("address", *(("OK", "PUBLIC_HOST_SET") if console_address() else address_state(settings)))
    add("bind_address", *bind_address_state(settings))
    # 알림 받는 주소: 비워 두면(주기 수집만) 항목이 없고, 적은 값이 틀리면 고칠 항목이다(알림 받기가 준비되지 않는다)
    hook, hook_problem = hook_origin(settings)
    if hook or hook_problem:
        add("hook_address", *(("OK", "HOOK_PUBLIC_HOST_SET") if hook else
                              ("WARN", "HOOK_PUBLIC_HOST_PORT_NOT_443") if hook_address_detail(settings) == "PORT_NOT_443"
                              else ("WARN", "HOOK_PUBLIC_HOST_INVALID")))
    saved =ProviderConnectionStore(repo).list()
    add("connection", *(("OK", "CONNECTION_SAVED") if saved else ("TODO", "FIRST_CONNECTION")))
    scanned = bool(repo.latest_connection_jobs(CONTENT_SCAN_KINDS, "SUCCEEDED"))
    add("scan", *(("OK", "SCAN_FINISHED") if scanned else ("TODO", "FIRST_SCAN")))
    from cremore.service import egress_service, server_identity_service

    # 서버 기본 신원(수집 쪽 인증서, AWS·GCP 임시 자격의 마지막 확인)
    server_identity_service.checks(repo, settings, saved, add)
    # 나가는 길(회사 송신 프록시·허용 주소 목록)과 회사 CA 묶음
    egress_service.checks(repo, settings, saved, add)
    if settings.hyperv_excluded_port_ranges.strip():  # 비었으면(Linux 또는 install.ps1 -Check 전) 항목 없음
        ports = (settings.console_port, settings.api_port)  # 콘솔과 API의 호스트 포트
        add("hyperv_port_range", *(("WARN", "HYPERV_PORT_RESERVED")
                                   if _reserved(settings.hyperv_excluded_port_ranges, ports) else ("OK", "HYPERV_PORTS_FREE")))
    return {"checks": checks, "ready": not any(check["state"] in ("FAIL", "TODO") for check in checks)}


def address_state(settings) -> tuple[str, str]:
    """
    설치 진단 address에서 콘솔 주소(PUBLIC_HOST)가 없을 때: 이 PC에서만 여는 설치(CREMORE_BIND_ADDRESS가 루프백, PUBLIC_HOST를
    적지 않음)는 알림에 콘솔 링크만 빠지는 정상 상태라 OK(안내). 사내 주소로 열었거나 PUBLIC_HOST 값이 틀렸으면 WARN

    Returns:
        tuple: (state, code)
    """
    try:
        local = ipaddress.ip_address(settings.cremore_bind_address.strip()).is_loopback
    except ValueError:
        local = False
    return ("OK", "PUBLIC_HOST_LOCAL_ONLY") if local and not public_host() else ("WARN", "PUBLIC_HOST_MISSING")


def bind_address_state(settings) -> tuple[str, str]:
    """
    설치 진단 bind_address: 콘솔·API를 연 주소(CREMORE_BIND_ADDRESS)

    루프백이면 OK. 0.0.0.0·::이면 WILDCARD(FAIL). 루프백 밖인데 HTTPS 앞단이 없으면 NEEDS_TLS(FAIL) — 앞단은 PUBLIC_TLS가
    internal·files일 때만 있다고 본다(설치 도구가 Caddy 오버레이를 켜며 넣는 값. acme·빈 값은 앞단이 아니다).
    IP가 아닌 값은 api가 시작을 거절하므로 루프백 밖과 같이 본다.

    Returns:
        tuple: (state, code)
    """
    try:
        address = ipaddress.ip_address(settings.cremore_bind_address.strip())
    except ValueError:
        address = None
    if address is not None and address.is_unspecified:
        return "FAIL", "BIND_ADDRESS_WILDCARD"
    if address is not None and address.is_loopback or settings.public_tls.strip().lower() in ("internal", "files"):
        return "OK", "BIND_ADDRESS_OK"
    return "FAIL", "BIND_ADDRESS_NEEDS_TLS"


def _reserved(ranges: str, ports) -> bool:
    """HYPERV_EXCLUDED_PORT_RANGES("start-end,start-end") 안에 든 포트가 있는지(모양이 아닌 조각은 건너뛴다)"""
    spans = [(int(m[1]), int(m[2])) for part in ranges.split(",") if (m := re.fullmatch(r"\s*(\d+)\s*-\s*(\d+)\s*", part))]
    return any(lo <= port <= hi for lo, hi in spans for port in ports)


def operations_status(repo, settings, *, worker_offset: int = 0) -> dict:
    """
    설치 전체의 운영 요약 (SaaS·클라우드 오류 문장과 작업 payload는 내보내지 않는다)

    Args:
        repo: Repository
        settings: cremore.config.Settings

    Returns:
        dict: 인증 상태 수, 연결 건강 요약, SIEM, 작업자, 작업 수, 경고(100개까지)와 잘렸는지
    """
    connections = [_dashboard_connection(c) for c in repo.list_connections()]
    observed_jobs = repo.list_jobs(OPERATIONS_JOB_FETCH_LIMIT)
    jobs, jobs_truncated = observed_jobs[:OPERATIONS_JOB_DISPLAY_LIMIT], len(observed_jobs) > OPERATIONS_JOB_DISPLAY_LIMIT
    auth_states = (
        "READY", "REAUTH_REQUIRED", "SECRET_UNAVAILABLE", "AUTH_EXPIRED",
        "AUTH_LIFETIME_TOO_SHORT", "AUTH_FRESHNESS_UNKNOWN", "DISABLED",
    )
    auth_counts = {state: 0 for state in auth_states}
    alerts = []
    for connection in connections:
        state = connection["connection_auth"]["state"]
        auth_counts[state] = auth_counts.get(state, 0) + 1
        needs_auth = (
            connection.get("credential_source") != "NONE"
            or connection.get("source_type") == "s3"
        )
        if state not in ("READY", "DISABLED") and needs_auth:
            alerts.append({
                "code": f"CONNECTION_{state}",
                "resource_type": "connection",
                "resource_id": connection["id"],
            })
    health_items = health.evaluate(repo, settings)
    # 작업 경고만으로도 상한 100개를 채울 수 있어 그보다 먼저 넣는다
    alerts.extend(health.feed_alerts(repo, settings, health_items))
    job_counts = {state: 0 for state in ("QUEUED", "RUNNING", "FAILED", "PARTIAL")}
    for job in jobs:
        if job_superseded(job):
            continue  # 연결 설정이 바뀌어 새 수집으로 이어진 이전 수집(대체됨)은 실패가 아니다
        if job.status in job_counts:
            job_counts[job.status] += 1
        if job_is_partial(job):
            job_counts["PARTIAL"] += 1
            alerts.append({"code": "JOB_PARTIAL", "resource_type": "job",
                           "resource_id": str(job.id)})
        if job.status == "FAILED":
            alerts.append({"code": "JOB_FAILED", "resource_type": "job",
                           "resource_id": str(job.id)})
    active = repo.job_queue_summary()
    job_counts.update(QUEUED=active["queued"], RUNNING=active["running"])
    if job_counts["QUEUED"] and not job_counts["RUNNING"]:
        activity = "QUEUE_WAITING"
    elif job_counts["RUNNING"]:
        activity = "PROCESSING"
    else:
        activity = "IDLE_OR_UNOBSERVED"
    alerts.extend(health.alerts(health_items, settings))
    beats, waiting = heartbeat.workers(repo), heartbeat.queue(repo, summary=active)
    alive = sum(row["alive"] for row in beats)
    worker_end = worker_offset + OPERATIONS_WORKER_DISPLAY_LIMIT
    worker_page = sorted(beats, key=lambda row: row["alive"])[worker_offset:worker_end]
    if beats and not alive:
        alerts.append({"code": "WORKER_HEARTBEAT_MISSING", "resource_type": "worker", "resource_id": "all"})
    now, siem_rows = _now(), SiemOutbox(repo).status()
    behind = [row["destination"] for row in siem_rows if backlogged(row, now)]
    siem_active = any(exporter_active(row, now) for row in siem_rows)
    alerts.extend({"code": "SIEM_DELIVERY_BACKLOG", "resource_type": "siem_destination", "resource_id": name}
                  for name in behind)
    if siem_rows and not siem_active:
        alerts.append({"code": "SIEM_EXPORTER_INACTIVE", "resource_type": "siem", "resource_id": "exporter"})
    # 설치 자체의 경고(AWS에 닿는 방법, 작업자, SIEM 내보내기)는 앞에 두고, 바쁜 설치가 먼저 채우는
    # 연결·작업 경고의 상한으로 잘리지 않게 한다
    whole = ("aws_identity", "worker", "siem")
    installation = [alert for alert in alerts if alert["resource_type"] in whole]
    alerts = [alert for alert in alerts if alert["resource_type"] not in whole]
    return {
        "generated_at": _now().isoformat(),
        "authentication": {"counts": auth_counts, "total": len(connections)},
        "connection_health": health.summarize(health_items),
        "siem": {"destinations": len(siem_rows), "exporter_active": siem_active, "backlogged": behind},
        "worker": {
            "activity": activity,
            "queued_jobs": job_counts["QUEUED"],
            "running_jobs": job_counts["RUNNING"],
            # 작업자마다 DB에 남기는 생존 신호다. 멈춘 프로세스를 다시 띄우는 것은 여전히 감독 프로세스다
            "availability": ("HEARTBEAT_OBSERVED" if alive else "HEARTBEAT_MISSING" if beats
                             else "EXTERNAL_PROBE_REQUIRED"),
            "health_source": "WORKER_HEARTBEAT_OR_PROCESS_SUPERVISOR",
            "alive": alive,
            "observed": len(beats),
            "last_beat_at": beats[0].get("beat_at") if beats else None,
            "queue_delay_seconds": waiting["oldest_queued_seconds"],
            "oldest_queued_job_id": waiting["oldest_queued_id"],
            "cancelling_jobs": waiting["cancelling"],
            "instances": [{key: row.get(key) for key in ("worker_id", "host", "version", "started_at",
                                                         "beat_at", "alive")} for row in worker_page],
            "instances_next_offset": worker_end if worker_end < len(beats) else None,
            "heartbeat_interval_minutes": OPERATIONS_HEARTBEAT_MINUTES,
        },
        "jobs": {"counts": job_counts, "observed": len(jobs), "truncated": jobs_truncated},
        "alerts": ([{"code": hold, "resource_type": "aws_identity", "resource_id": "worker"}]
                   if (hold := health.aws_identity_hold(repo)) else []) + installation + alerts[:OPERATIONS_ALERT_DISPLAY_LIMIT],
        "alerts_truncated": len(alerts) > OPERATIONS_ALERT_DISPLAY_LIMIT,
    }


def connection_health(repo, settings) -> dict:
    """
    모든 연결 종류의 건강 상태 (코드만, 비밀값은 없다)

    Args:
        repo: Repository
        settings: cremore.config.Settings

    Returns:
        dict: 생성 시각, 요약, 연결마다의 상태
    """
    items = health.evaluate(repo, settings)
    return {"generated_at": _now().isoformat(), "summary": health.summarize(items), "items": items,
            "slack": slack_connection_service.status(repo)}


def declare_expiry(repo, settings, key: str, expires_at, actor: str) -> dict:
    """
    SaaS·클라우드가 알려 주지 않는 자격증명 만료 시각을 적는다 (None이면 지운다)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        key: 연결 건강 항목의 키 (예: content:<연결 ID>)
        expires_at: 만료 시각 (UTC) 또는 None
        actor: 적은 사람

    Returns:
        dict: 바뀐 연결 건강 항목
    """
    item = next((i for i in health.evaluate(repo, settings) if i["key"] == key), None)
    if item is None:
        raise ServiceError(FailureReason.NOT_FOUND, "CONNECTION_NOT_FOUND: no connection has this health key")
    value = expires_at.isoformat() if expires_at else None
    with locked_record(repo, health.EXPIRY_PREFIX + key) as bound:
        bound.put_setting(health.EXPIRY_PREFIX + key, {"expires_at": value}, actor)
        bound.record_finding_event(FindingEvent(
            target_type="connection_health", target_id=uuid.UUID(item["id"]), actor=actor,
            event_type="CONNECTION_EXPIRY_DECLARED" if value else "CONNECTION_EXPIRY_CLEARED", note=value))
    return next(i for i in health.evaluate(repo, settings) if i["key"] == key)

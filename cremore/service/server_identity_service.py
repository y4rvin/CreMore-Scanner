"""
서버 기본 신원: 수집 쪽 인증서·AWS IAM Roles Anywhere·GCP X.509 연합의 설치 진단 항목과 확인 주기

1. checks: 설치 진단 항목 server_identity_collector·cloud_identity_aws·cloud_identity_gcp. 이미 있는 신호(파일·확인 기록)만 읽고
   밖으로 부르지 않는다. 인증서 칸은 공개 정보만
2. probe_tick: 설정한 클라우드 기본 신원으로 임시 자격을 한 번 받아 보고(PROBE마다) 결과 시각·고정 코드를 설치 설정에 남긴다.
   받은 자격은 버린다(수집은 SaaS·클라우드 연결이 그때 받는다)
"""

from __future__ import annotations

import datetime as dt
import logging

from cremore.engine.identity import server_certificate_engine as certs
from cremore.utils.logger import STACK_ONLY
from cremore.utils.time_format import utc_now

AWS_KEY = "server_identity:aws_collector"
GCP_KEY = "server_identity:gcp"
PROBE = dt.timedelta(hours=6)
ACTOR = "system:server_identity"
logger = logging.getLogger(__name__)


def _record(repo, key) -> dict:
    return (repo.get_setting(key) or {}).get("value") or {}


def _iso(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ") if isinstance(value, dt.datetime) else value


def _collector(settings, add, now) -> None:
    path = getattr(settings, "server_identity_cert_file", "")
    if not path:
        return
    renewal = getattr(settings, "server_identity_renewal", "manual")
    cert, problem = certs.load(path, getattr(settings, "server_identity_key_file", ""))
    code = certs.judge(cert, role="collector", problem=problem, expected_cn=getattr(settings, "server_identity_cn", ""), now=now)
    entry = certs.fields(cert, role="collector", renewal=renewal) if cert else {"role": "collector", "instance_id": None, "renewal": renewal}
    if code == "SERVER_CERT_UNSUITABLE" and cert:
        entry["problems"] = certs.problems(cert)
    add("server_identity_collector", certs.STATES[code], code, certificates=[{**entry, "code": code}])


def _cloud_state(roles, prefix) -> tuple[str, str]:
    if not roles:
        return "TODO", f"{prefix}_UNSET"
    if any(r.get("last_error_code") for r in roles):
        return "FAIL", f"{prefix}_REFUSED"
    if any(not r.get("last_ok_at") for r in roles):
        return "WARN", f"{prefix}_NOT_TRIED"
    return "OK", f"{prefix}_READY"


def _aws(repo, saved, add) -> None:
    from cremore.config import roles_anywhere_config_path
    from cremore.engine.aws.roles_anywhere_engine import targets

    path = roles_anywhere_config_path()
    roles = []
    if path:
        record = _record(repo, AWS_KEY)
        roles.append({"role": "collector", **targets(path), "last_ok_at": record.get("last_ok_at"),
                      "last_error_code": record.get("last_error_code")})
    if roles or any(row.get("provider") == "aws" for row in saved):
        add("cloud_identity_aws", *_cloud_state(roles, "AWS_ROLES_ANYWHERE"), roles=roles)


def _gcp(repo, settings, saved, add) -> None:
    audience, account = getattr(settings, "gcp_x509_audience", ""), getattr(settings, "gcp_x509_service_account", "")
    if not (audience or any(row.get("provider") == "gcp" for row in saved)):
        return
    record = _record(repo, GCP_KEY) if audience and account else {}
    state, code = _cloud_state([record] if audience and account else [], "GCP_X509_FEDERATION")
    add("cloud_identity_gcp", state, code, audience=audience or None, service_account=account or None,
        last_ok_at=record.get("last_ok_at"), last_error_code=record.get("last_error_code"))


def checks(repo, settings, saved, add, *, now=None) -> None:
    """
    설치 진단 항목 셋(설정·기록이 없으면 그 항목을 넣지 않는다)

    Args:
        repo: Repository
        settings: cremore.config.Settings
        saved: 저장된 SaaS·클라우드 연결 행
        add: 설치 진단의 항목 더하기
        now: 기준 시각(시험용)
    """
    now = now or dt.datetime.now(dt.UTC)
    _collector(settings, add, now)
    _aws(repo, saved, add)
    _gcp(repo, settings, saved, add)


def _probe(repo, key, attempt, now) -> str | None:
    """attempt()를 한 번 부르고 결과를 남긴다. PROBE 안에 남긴 결과가 있으면 부르지 않는다"""
    record = _record(repo, key)
    tried = record.get("tried_at")
    if tried and dt.datetime.fromisoformat(tried) > now - PROBE:
        return None
    try:
        attempt()
        record = {"last_ok_at": _iso(now), "last_error_code": None}
    except ValueError as exc:  # RolesAnywhereError·GcpError(고정 코드)
        logger.debug("probe: identity not available", exc_info=True, extra=STACK_ONLY)
        record = {"last_ok_at": record.get("last_ok_at"), "last_error_code": str(exc) or "IDENTITY_PROBE_FAILED"}
    record["tried_at"] = _iso(now)
    repo.put_setting(key, record, ACTOR)
    return record["last_error_code"] or "OK"


def probe_tick(core) -> dict:
    """
    설정한 클라우드 기본 신원을 한 번 받아 본다(AWS Roles Anywhere 수집 쪽, GCP X.509 연합)

    Returns:
        dict: {"aws"|"gcp": "OK"|고정 코드} — 이번에 확인한 것만
    """
    from cremore.config import roles_anywhere_config_path

    settings, now, out = core.settings, utc_now(), {}
    path = roles_anywhere_config_path()
    if path:
        from cremore.engine.aws.roles_anywhere_engine import credentials

        if (result := _probe(core.repo, AWS_KEY, lambda: credentials(path), now)) is not None:
            out["aws"] = result
    audience, account = getattr(settings, "gcp_x509_audience", ""), getattr(settings, "gcp_x509_service_account", "")
    if audience and account and settings.server_identity_cert_file:
        from cremore.engine.gcp.x509_federation_engine import from_settings

        def attempt():
            from_settings(settings)()

        if (result := _probe(core.repo, GCP_KEY, attempt, now)) is not None:
            out["gcp"] = result
    return out

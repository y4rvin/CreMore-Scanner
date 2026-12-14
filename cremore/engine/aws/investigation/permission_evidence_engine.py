"""주체 하나에 대해 저장된 IAM 근거(AWS를 부르지 않으며 인증 여부를 주장하지 않는다)"""

import logging
from dataclasses import replace

from cremore.engine.aws.account_session_engine import account_of_arn
from cremore.engine.aws.investigation.potential_access_engine import (
    ACTION_CATALOG,
    ActionDecision,
    PotentialAccess,
    missing_context,
    to_risk_signal,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def permission_snapshot(snapshot, principal_arn):
    """
    다시 쓸 수 있는 저장 권한 근거

    소유 계정에서 수집했고 바로 이 주체를 가리키는 결과만 다시 쓸 수 있다.

    Args:
        snapshot: 저장된 사용 스냅샷
        principal_arn: 주체 ARN

    Returns:
        dict: identity_policies·potential_access 중 다시 쓸 수 있는 것, 없으면 빈 dict
    """
    account = account_of_arn(principal_arn)
    if (not isinstance(snapshot, dict) or not account
            or snapshot.get("collected_account_id") != account
            or snapshot.get("collection_status") == "ACCOUNT_UNVERIFIED"):
        return {}
    return {key: row for key in ("identity_policies", "potential_access")
            if isinstance(row := snapshot.get(key), dict) and row.get("principal_arn") == principal_arn}


def saved_risk_signal(potential, account):
    """
    저장된 완전한 시뮬레이션을 수집기와 같은 점수 매핑으로 다시 읽음

    버전 2는 빠진 조건 맥락을 담고, 버전 3은 주체 정책이 가리키는 리소스에서만 허용된 작업을 더한다. 완전하지
    않거나 모양이 다른 근거는 평가 실패 신호가 된다.

    Args:
        potential: 저장된 potential_access 보기
        account: 계정 ID

    Returns:
        AWSPrivilegeSignal: 위험 신호 (account_id 포함)
    """
    result = PotentialAccess(potential.get("principal_arn", ""), "FAILED")
    rows = potential.get("actions")
    risks = dict(ACTION_CATALOG)
    if (potential.get("assessment_version") in (2, 3) and potential.get("collection_status") == "COMPLETE"
            and isinstance(rows, list) and len(rows) == len(risks)
            and all(isinstance(row, dict) and isinstance(row.get("action"), str)
                    and row["action"] in risks
                    and row.get("decision") in ("ALLOWED", "EXPLICIT_DENY", "IMPLICIT_DENY") for row in rows)
            and {row["action"] for row in rows} == set(risks)):
        try:
            result.actions = [ActionDecision(
                row["action"], row["decision"], risks[row["action"]],
                missing_context(row.get("missing_context_values", [])),
                _saved_detail(row, "organizations_allowed"), _saved_detail(row, "permissions_boundary_allowed"),
                *_saved_scope(row),
            ) for row in rows]
            result.collection_status = "COMPLETE"
        except ValueError as exc:
            # 잘못 저장된 근거로 낮은 권한을 정하지 않는다
            logger.debug("saved_risk_signal: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    return replace(to_risk_signal(result), account_id=account)


def _saved_scope(row):
    """저장된 결정의 리소스 범위: 이름 있는 리소스 ARN에서만 허용된 경우가 아니면 ``*``(ALL)"""
    scope, resources = row.get("resource_scope", "ALL"), row.get("resources", [])
    if (scope not in ("ALL", "NAMED") or not isinstance(resources, list) or len(resources) > 25
            or any(not isinstance(arn, str) or not arn.startswith("arn:") or len(arn) > 2048 for arn in resources)
            or (scope == "NAMED") != bool(resources) or (scope == "NAMED" and row["decision"] != "ALLOWED")):
        raise ValueError("IAM_SIMULATION_MALFORMED")
    return scope, tuple(resources)


def _saved_detail(row, name):
    """저장된 세부 bool 값(None 허용, 그 밖의 값은 잘못된 근거)"""
    value = row.get(name)
    if value is not None and type(value) is not bool:
        raise ValueError("IAM_SIMULATION_MALFORMED")
    return value

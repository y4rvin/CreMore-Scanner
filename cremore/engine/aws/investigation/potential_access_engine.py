"""
선별한 IAM 잠재 접근 평가

주체에 대해 영향이 큰 작업의 선별 목록으로 ``iam:SimulatePrincipalPolicy``를 돌리고 무엇이 허용되는지 요약한다.
*잠재* 근거일 뿐 요청이 성공한다는 증명이 아니지만, SaaS·클라우드 scope로 토큰을 점수 매기듯 위험 모델이 AWS 주체의
권한을 점수 매길 수 있게 한다.

1. ``*`` 리소스로 선별 작업을 시뮬레이션한다
2. ``*``에 대한 요청은 ``arn:aws:s3:::*``나 버킷 하나에 쓴 문장과 맞지 않으므로, ``*``에서 허용되지 않은 작업은
   주체 자신의 Allow 문장이 가리키는 리소스 ARN에서 다시 시뮬레이션한다(``NAMED`` 범위)
    2-1. IAM 사용자는 리소스 자체 정책도 넣는다: 같은 계정 S3 버킷 정책, Secrets Manager 비밀 정책, KMS 키 정책.
         그래서 그 명시적 거부도 센다(시뮬레이터는 호출자가 사용자일 때만 리소스 정책을 받는다)
    2-2. 시뮬레이터는 같은 계정 리소스 정책을 신원 정책과 합치지만 KMS는 그렇지 않다. 키 정책이 그 사용자에게 직접
         허락하지 않는 한, 신원 정책은 키 정책이 IAM 정책의 권한 부여를 허락하는 곳에서만 키 사용을 허용한다.
         그래서 읽은 키 정책으로 여기서 확인한다
https://docs.aws.amazon.com/kms/latest/developerguide/key-policy-default.html

작업 목록과 위험 분류는 AWS 작업 참조를 보고 여기서 작성했고, 시뮬레이션 호출은 문서화된 IAM API다.
https://docs.aws.amazon.com/IAM/latest/APIReference/API_SimulatePrincipalPolicy.html
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from cremore.config import (
    AWS_POTENTIAL_ACCESS_TTL_SECONDS,
)
from cremore.engine.aws.iam_pagination_engine import iam_pages
from cremore.engine.aws.scanner_identity_engine import collection_error_code
from cremore.engine.risk.risk_score_engine import AWSPrivilegeSignal
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# arn:{partition}:sts::{account}:assumed-role/{role-name}/{session-name}
_ASSUMED_ROLE = re.compile(r"arn:(aws[\w-]*):sts::(\d{12}):assumed-role/([\w+=,.@-]+)/.+")

# (작업, 위험 분류). 분류가 권한 점수 구간을 정한다
ACTION_CATALOG: tuple[tuple[str, str], ...] = (
    ("iam:AttachUserPolicy", "PRIVILEGE_ESCALATION"),
    ("iam:AttachRolePolicy", "PRIVILEGE_ESCALATION"),
    ("iam:CreateAccessKey", "PRIVILEGE_ESCALATION"),
    ("iam:PassRole", "PRIVILEGE_ESCALATION"),
    ("iam:PutUserPolicy", "PRIVILEGE_ESCALATION"),
    ("sts:AssumeRole", "PRIVILEGE_ESCALATION"),
    ("s3:DeleteObject", "DESTRUCTIVE"),
    ("dynamodb:DeleteItem", "DESTRUCTIVE"),
    ("secretsmanager:GetSecretValue", "SECRET_ACCESS"),
    ("kms:Decrypt", "SECRET_ACCESS"),
    ("ssm:GetParameter", "SECRET_ACCESS"),
    ("lambda:UpdateFunctionCode", "CODE_MODIFICATION"),
    ("lambda:InvokeFunction", "EXECUTION"),
    ("ec2:RunInstances", "RESOURCE_CREATION"),
    ("s3:PutObject", "WRITE"),
    ("dynamodb:PutItem", "WRITE"),
    ("s3:GetObject", "READ"),
    ("s3:ListBucket", "READ"),
    ("logs:GetLogEvents", "READ"),
    ("ecr:GetDownloadUrlForLayer", "READ"),
)

_RISK_BY_ACTION = {action: risk for action, risk in ACTION_CATALOG}
# 선별 작업마다 그 리소스 ARN의 서비스(sts:AssumeRole은 IAM 역할에 작용한다). ec2:RunInstances는 여러 리소스 종류에
# 함께 작용하므로 ``*`` 요청으로 둔다
_ARN_SERVICE = {"iam": "iam", "sts": "iam", "s3": "s3", "dynamodb": "dynamodb", "secretsmanager": "secretsmanager",
                "kms": "kms", "ssm": "ssm", "lambda": "lambda", "logs": "logs", "ecr": "ecr"}
# 버킷 수준 S3 작업은 버킷 ARN을, 다른 S3 작업은 객체 ARN을 받는다
_S3_BUCKET_ACTIONS = {"s3:ListBucket"}
MAX_NAMED_RESOURCES = 25
_ARN = re.compile(r"arn:(aws[\w-]*):([a-z0-9-]+):([a-z0-9-]*):(\d{12})?:(.+)")
# SimulatePrincipalPolicy가 ResourcePolicy에 받는 문자(최대 131072자). 여기서 읽는 리소스 정책은 최대 32KB다
# (KMS 키 정책, S3·Secrets Manager는 20KB)
_SIMULATOR_TEXT = re.compile(r"[\t\n\r\x20-\xff]{1,32768}")
_CONTEXT_KEY = re.compile(r"[\w:/+.@=-]{1,256}")

_BASE_LIMITATIONS = (
    "Curated high-impact actions only; not a complete IAM inventory.",
    ("Grants on particular resources are checked only on the ARNs the principal's own Allow statements name "
     f"(up to {MAX_NAMED_RESOURCES}); access another account's resource policy grants is not found."),
    "No request context was supplied; decisions apply only to the simulated input.",
    ("Resource policies are evaluated only for an IAM user, and only a same-account S3 bucket policy, Secrets "
     "Manager secret policy or KMS key policy of a resource its own ARN names; a pattern or *, other resource "
     "policies and resource control policies are not. An action on a KMS key whose policy could not be read is "
     "judged by the identity policies alone."),
    "Organizations and permissions-boundary details apply only where returned by IAM; absent details are unknown.",
    "SCP evaluation does not report missing context keys; no supplied request context is not proof of complete conditions.",
    "Actual session policies, session tags and request conditions are not reproduced.",
    "KMS grants, encryption context and dependent permissions are not evaluated; a grant can allow what policies do not.",
)
# IAM은 역할의 권한 경계는 넣을 수 있지만 실제 STS 세션은 재현하지 못한다
_SESSION_LIMITATION = ("Evaluated the assumed role, not the STS session; session policies, session tags and "
                       "other session context can change access. The role's boundary is separate evidence.")


def _limitations(is_session: bool) -> tuple[str, ...]:
    """평가의 한계 문구 모음 (STS 세션이면 세션을 재현하지 못한다는 문구를 더함)"""
    return _BASE_LIMITATIONS + ((_SESSION_LIMITATION,) if is_session else ())


@dataclass
class ActionDecision:
    """선별 작업 하나의 시뮬레이션 결정"""

    action: str
    decision: str  # ALLOWED | EXPLICIT_DENY | IMPLICIT_DENY
    risk: str
    missing_context_values: tuple[str, ...] = ()
    organizations_allowed: bool | None = None
    permissions_boundary_allowed: bool | None = None
    #: ALL: ``*``에서 정한 결정, NAMED: 주체 자신의 정책이 가리키는 ARN(``resources``)에서만 허용
    resource_scope: str = "ALL"
    resources: tuple[str, ...] = ()


@dataclass
class NamedResource:
    """주체의 Allow 문장이 가리키는 ARN 하나(``*``에서 허용되지 않은 선별 작업을 여기서 다시 시뮬레이션)"""

    resource: str
    actions: tuple[str, ...]
    allowed: tuple[str, ...] = ()
    explicit_deny: tuple[str, ...] = ()
    missing_context_values: tuple[str, ...] = ()
    #: EVALUATED(자체 정책을 함께 시뮬레이션), NONE(정책 없음), NOT_READ, NOT_SUPPORTED(호출자가 사용자가 아니거나
    #: 여기서 정책을 읽지 않는 리소스)
    resource_policy: str = "NOT_SUPPORTED"
    #: KMS 키의 경우: 신원 정책은 허용하지만 키 정책이 IAM 정책의 권한 부여를 허락하지도(계정 자신에 대한 문장 없음)
    #: 사용자나 모두(``*``)에게 허락하지도 않아 KMS가 거절하는 작업
    key_policy_blocks: tuple[str, ...] = ()
    #: 시뮬레이션에 없던 요청 맥락이 조건에 필요해 여기서 답이 없는 작업(그 키는 리소스별로 모은
    #: ``missing_context_values``)
    conditional: tuple[str, ...] = ()


@dataclass
class PotentialAccess:
    """주체 하나의 잠재 접근 평가 결과"""

    principal_arn: str
    collection_status: str  # COMPLETE | PARTIAL | UNSUPPORTED | FAILED
    method: str = "IAM_SIMULATE_PRINCIPAL_POLICY"
    scope: str = "CURATED_HIGH_IMPACT_ACTIONS_ON_ALL_RESOURCES"
    error_code: str = ""
    #: ``principal_arn``이 STS 세션일 때 실제로 시뮬레이션한 역할 ARN
    evaluated_role_arn: str = ""
    actions: list[ActionDecision] = field(default_factory=list)
    limitations: tuple[str, ...] = _BASE_LIMITATIONS
    named_resources: list[NamedResource] = field(default_factory=list)
    #: 이름 있는 리소스를 모두 시뮬레이션했는지(``False``: 신원 정책을 못 읽었거나 한도를 넘음)
    named_resources_complete: bool = False

    @property
    def allowed(self) -> list[ActionDecision]:
        """
        실제로 허용된 작업

        Returns:
            list[ActionDecision]: 빠진 맥락 없이 허용되고 Organizations·권한 경계가 막지 않은 작업
        """
        return [a for a in self.actions if a.decision == "ALLOWED" and not a.missing_context_values
                and a.organizations_allowed is not False and a.permissions_boundary_allowed is not False]


class PotentialAccessService:
    """주체의 잠재 접근을 시뮬레이션하는 서비스(주체 계정의 읽기 전용 client로 돈다)"""

    def __init__(self, iam, *, s3=None, secrets=None, kms=None) -> None:
        """
        잠재 접근 평가 서비스 구성

        Args:
            iam: 시뮬레이션을 돌릴 IAM client
            s3: 버킷 정책을 읽을 S3 client (없으면 그 정책을 읽지 않음)
            secrets: 리전 -> Secrets Manager client (없으면 비밀 정책을 읽지 않음)
            kms: 리전 -> KMS client (없으면 키 정책을 읽지 않음)
        """
        self.iam, self.s3, self.secrets, self.kms = iam, s3, secrets, kms

    def _simulation_source(self, principal_arn: str) -> tuple[str, str]:
        """
        (시뮬레이션할 ARN, 세션 ARN 또는 "")

        SimulatePrincipalPolicy는 STS 세션 ARN을 받지 않으므로 임시 자격증명은 위임받은 역할로 평가한다. 역할의 실제
        ARN(경로 포함)은 ``iam:GetRole``로 찾고, 그 권한이 없거나 역할이 지워졌으면 경로 없는 역할 ARN을 쓴다.
        """
        match = _ASSUMED_ROLE.fullmatch(principal_arn or "")
        if not match:
            return principal_arn, ""
        partition, account, role_name = match.group(1), match.group(2), match.group(3)
        fallback = f"arn:{partition}:iam::{account}:role/{role_name}"
        try:
            resolved = str(self.iam.get_role(RoleName=role_name)["Role"]["Arn"])
        except Exception as exc:  # iam:GetRole 권한이 없거나 역할이 지워졌으면 경로 없는 ARN을 쓴다
            logger.debug("PotentialAccessService._simulation_source: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            resolved = ""
        return (resolved or fallback), principal_arn

    def collect(self, principal_arn: str, identity_policies: dict | None = None) -> PotentialAccess:
        """
        주체의 잠재 접근을 평가

        Args:
            principal_arn: IAM 사용자·역할·assumed-role ARN
            identity_policies: 호출자가 이미 가진 주체 정책(identity_policy_sync.collect_identity_policies 결과),
                없으면 이름 있는 리소스 단계에서 여기서 읽음

        Returns:
            PotentialAccess: COMPLETE·PARTIAL·FAILED, 주체를 정할 수 없으면 UNSUPPORTED
        """
        source_arn, session_arn = self._simulation_source(principal_arn)
        evaluated_role_arn = source_arn if session_arn else ""
        limitations = _limitations(bool(session_arn))
        if not _is_principal(source_arn):
            return PotentialAccess(principal_arn, "UNSUPPORTED", error_code="IAM_PRINCIPAL_UNRESOLVED",
                                   evaluated_role_arn=evaluated_role_arn, limitations=limitations)
        actions = [a for a, _ in ACTION_CATALOG]
        result = PotentialAccess(principal_arn, "COMPLETE", evaluated_role_arn=evaluated_role_arn,
                                 limitations=limitations)
        seen = set()
        # 1. ``*`` 리소스로 선별 작업 시뮬레이션
        try:
            for page in iam_pages(self.iam.simulate_principal_policy, PolicySourceArn=source_arn,
                                  ActionNames=actions, ResourceArns=["*"]):
                rows = page.get("EvaluationResults")
                if not isinstance(rows, list):
                    raise ValueError("IAM_SIMULATION_MALFORMED")  # noqa: TRY004 -- 잘못된 응답은 ValueError라는 계약을 유지한다
                for ev in rows:
                    if not isinstance(ev, dict):
                        raise ValueError("IAM_SIMULATION_MALFORMED")  # noqa: TRY004 -- 잘못된 응답은 ValueError라는 계약을 유지한다
                    action = ev.get("EvalActionName", "")
                    if not isinstance(action, str) or action not in _RISK_BY_ACTION or action in seen:
                        raise ValueError("IAM_SIMULATION_MALFORMED")
                    decision = _decision(ev.get("EvalDecision", ""))
                    if decision == "UNKNOWN":
                        raise ValueError("IAM_SIMULATION_MALFORMED")
                    seen.add(action)
                    result.actions.append(ActionDecision(
                        action=action,
                        decision=decision,
                        risk=_RISK_BY_ACTION.get(action, ""),
                        missing_context_values=missing_context(ev.get("MissingContextValues", [])),
                        organizations_allowed=_detail(ev, "OrganizationsDecisionDetail", "AllowedByOrganizations"),
                        permissions_boundary_allowed=_detail(ev, "PermissionsBoundaryDecisionDetail",
                                                             "AllowedByPermissionsBoundary"),
                    ))
            if seen != set(actions):
                raise ValueError("IAM_SIMULATION_INCOMPLETE")
        except Exception as exc:  # SaaS·클라우드 실패는 빈 권한 집합이 아니라 실패 스냅샷과 안전한 코드가 된다
            logger.debug("PotentialAccessService.collect: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            result.collection_status = "PARTIAL" if result.actions else "FAILED"
            result.error_code = _safe_code(exc)
        # 2. 허용되지 않은 작업을 이름 있는 리소스에서 다시 시뮬레이션
        if result.collection_status == "COMPLETE":
            self._named(source_arn, result, identity_policies)
        result.actions.sort(key=lambda a: a.action)
        return result

    def _named(self, source_arn: str, result: PotentialAccess, policies: dict | None) -> None:
        """
        ``*``에서 허용되지 않은 선별 작업을 주체의 Allow 문장이 가리키는 ARN에서 다시 시뮬레이션

        그중 하나에서 허용된 작업은 ``NAMED`` 범위의 ALLOWED가 된다. 실패하면 ``*`` 결정을 그대로 둔다.
        """
        from cremore.engine.aws.investigation.identity_policy_sync import collect_identity_policies

        pending = {a.action: a for a in result.actions if a.decision == "IMPLICIT_DENY"}
        if not pending:
            result.named_resources_complete = True
            return
        if policies is None or policies.get("principal_arn") not in (source_arn, result.principal_arn):
            policies = collect_identity_policies(self.iam, source_arn)
        if policies.get("collection_status") != "COMPLETE" or policies.get("statements_truncated"):
            return
        targets = _named_targets(policies, pending)
        user = ":user/" in source_arn
        try:
            for resource in sorted(targets)[:MAX_NAMED_RESOURCES]:
                # 2-1. IAM 사용자는 리소스 자체 정책도 함께 시뮬레이션
                extra, state = self._resource_policy(resource, source_arn) if user else ({}, "NOT_SUPPORTED")
                key_policy = extra.get("ResourcePolicy") if resource.split(":")[2] == "kms" else None
                named = NamedResource(resource, tuple(sorted(targets[resource])), resource_policy=state)
                missing: set[str] = set()
                for page in iam_pages(self.iam.simulate_principal_policy, PolicySourceArn=source_arn,
                                      ActionNames=list(named.actions), ResourceArns=[resource], **extra):
                    rows = page.get("EvaluationResults")
                    if not isinstance(rows, list):
                        raise ValueError("IAM_SIMULATION_MALFORMED")  # noqa: TRY004 -- 잘못된 응답은 ValueError라는 계약을 유지한다
                    for ev in rows:
                        action = ev.get("EvalActionName") if isinstance(ev, dict) else None
                        decision = _decision(ev.get("EvalDecision", "")) if action in named.actions else "UNKNOWN"
                        if decision == "UNKNOWN":
                            raise ValueError("IAM_SIMULATION_MALFORMED")
                        # 리소스 ARN을 주면 시뮬레이터는 빠진 맥락을 리소스별로 알린다
                        parts = _with_resource_results(ev)
                        context = tuple(sorted({key for part in parts
                                                for key in missing_context(part.get("MissingContextValues", []))}))
                        missing.update(context)
                        layers = (_detail(ev, "OrganizationsDecisionDetail", "AllowedByOrganizations"),
                                  _detail(ev, "PermissionsBoundaryDecisionDetail", "AllowedByPermissionsBoundary"))
                        if decision == "ALLOWED" and not context and False not in layers:
                            # 2-2. KMS는 키 정책이 허락할 때만 신원 정책의 허용을 따른다
                            verdict, keys = (_key_policy_admits(key_policy, resource, source_arn, action)
                                             if key_policy and not _resource_statement_matched(parts) else ("ENABLED", ()))
                            missing.update(keys)
                            if verdict == "ENABLED":
                                named.allowed += (action,)
                            elif verdict == "REFUSED":
                                named.key_policy_blocks += (action,)
                            else:
                                named.conditional += (action,)
                        elif decision == "EXPLICIT_DENY":
                            named.explicit_deny += (action,)
                        elif context:
                            named.conditional += (action,)
                named.missing_context_values = tuple(sorted(missing))
                result.named_resources.append(named)
        except Exception as exc:  # ``*`` 결정은 그대로 두고 이 단계를 미완료로 표시한다
            logger.debug("PotentialAccessService._named: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            result.error_code = result.error_code or _safe_code(exc)
            return
        for named in result.named_resources:
            for action in named.allowed:
                pending[action].resources += (named.resource,)
        for action in pending.values():
            if action.resources:
                action.decision, action.resource_scope = "ALLOWED", "NAMED"
        result.scope = "CURATED_HIGH_IMPACT_ACTIONS_ON_ALL_AND_NAMED_RESOURCES"
        result.named_resources_complete = len(targets) <= MAX_NAMED_RESOURCES

    def _resource_policy(self, resource: str, user_arn: str) -> tuple[dict, str]:
        """
        이름 있는 리소스 자체 정책을 시뮬레이션 인자로, 그리고 그 정책의 상태

        리소스 하나의 정책만 읽는다: 패턴(``*``·``?``)은 여럿을 가리키고, 다른 계정의 리소스는 그 계정 것이다.
        """
        match = _ARN.fullmatch(resource)
        service = match.group(2) if match else ""
        if {"s3": self.s3, "secretsmanager": self.secrets, "kms": self.kms}.get(service) is None:
            return {}, "NOT_SUPPORTED"
        account = user_arn.split(":")[4]
        name = match.group(5).split("/", 1)[0] if service == "s3" else resource
        if "*" in name or "?" in name or (service != "s3" and match.group(4) != account):
            return {}, "NOT_READ"
        try:
            if service == "s3":
                # 시뮬레이터는 리소스 정책을 호출자 계정의 것으로 보므로 버킷도 그 계정 것이어야 한다
                policy = self.s3.get_bucket_policy(Bucket=name, ExpectedBucketOwner=account).get("Policy")
            elif service == "secretsmanager":
                policy = self.secrets(match.group(3)).get_resource_policy(SecretId=resource).get("ResourcePolicy")
            else:
                policy = self.kms(match.group(3)).get_key_policy(KeyId=resource, PolicyName="default").get("Policy")
        except Exception as exc:  # 읽지 못한 정책은 빼고 시뮬레이션하며 그렇다고 표시한다
            logger.debug("PotentialAccessService._resource_policy: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
            return {}, "NONE" if code == "NoSuchBucketPolicy" else "NOT_READ"
        if not policy:
            return {}, "NONE"
        if not isinstance(policy, str) or not _SIMULATOR_TEXT.fullmatch(policy):
            return {}, "NOT_READ"
        return {"ResourcePolicy": policy}, "EVALUATED"


def _named_targets(policies: dict, pending) -> dict[str, set[str]]:
    """
    리소스 ARN -> 그 ARN에 Allow 문장이 허용하는 대기 중인 선별 작업

    권한 경계는 아무것도 허용하지 않고, NotAction·NotResource 문장은 특정 리소스를 가리키지 않는다.
    """
    targets: dict[str, set[str]] = {}
    for policy in policies.get("policies", []):
        if policy.get("source") == "PERMISSIONS_BOUNDARY":
            continue
        for statement in policy.get("statements", []):
            if statement.get("effect") != "Allow" or statement.get("not_actions") or statement.get("not_resources"):
                continue
            for action in pending:
                if any(fnmatchcase(action.lower(), str(pattern).lower()) for pattern in statement.get("actions", [])):
                    for resource in statement.get("resources", []):
                        if resource != "*" and _fits(action, resource):
                            targets.setdefault(resource, set()).add(action)
    return targets


def _fits(action: str, resource: str) -> bool:
    """
    ``resource``가 ``action``이 작용하는 ARN인지

    같은 서비스의 ARN이어야 하고, S3는 ListBucket이면 버킷, 다른 작업이면 객체여야 한다(패턴은 둘 다 가리킬 수 있다).
    """
    match = _ARN.fullmatch(resource)
    service = _ARN_SERVICE.get(action.split(":", 1)[0])
    if not match or not service or match.group(2) != service:
        return False
    rest = match.group(5)
    if service == "kms":
        # KMS는 키 사용을 키 ARN으로 허가한다. 정책의 별칭 ARN은 아무것도 허용하지 않는다
        return fnmatchcase("key", rest.split("/", 1)[0])
    if service != "s3" or "*" in rest or "?" in rest:
        return True
    return ("/" in rest) != (action in _S3_BUCKET_ACTIONS)


def _with_resource_results(evaluation: dict) -> list[dict]:
    """평가 하나와 그 ``ResourceSpecificResults``(리소스 ARN 요청은 세부 결과를 여기에 담는다)"""
    rows = evaluation.get("ResourceSpecificResults", [])
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("IAM_SIMULATION_MALFORMED")
    return [evaluation, *rows]


def _resource_statement_matched(parts: list[dict]) -> bool:
    """
    넣어 준 리소스 정책의 문장이 결과를 정했다고 시뮬레이터가 말하는지

    API 참조는 유형을 ``resource``로 적지만 예시(와 실제 서비스)는 ``Resource Policy``와 ID ``ResourcePolicy``를
    쓴다. 관리형 정책의 ID는 자기 이름이므로 ID만으로는 유형이 없을 때만 센다.
    """
    return any(isinstance(statement, dict) and (
        statement.get("SourcePolicyType") in ("resource", "Resource Policy")
        or ("SourcePolicyType" not in statement and statement.get("SourcePolicyId") == "ResourcePolicy"))
        for part in parts for statement in _listed(part.get("MatchedStatements")))


def _key_policy_admits(policy: str, key_arn: str, principal_arn: str, action: str) -> tuple[str, tuple[str, ...]]:
    """
    ``key_arn``의 키 정책이 ``principal_arn``(IAM 사용자)에게, 그것을 허용하는 신원 정책과 함께 ``action``으로 키를
    쓰게 하는지

    계정 자신에 대한 Allow(기본 키 정책처럼 root ARN이나 계정 ID, IAM 정책의 권한 부여를 허락한다)나 그 사용자·모두에
    대한 Allow가 있어야 한다. 결과는 ENABLED, 조건 아래에서만 허락하면 UNKNOWN(그 조건 키를 함께 돌려준다), 아니면
    REFUSED다. KMS는 신원 정책만 허용하는 것을 거절한다.
    """
    partition, account = principal_arn.split(":")[1], principal_arn.split(":")[4]
    admitted = {account, f"arn:{partition}:iam::{account}:root", principal_arn, "*"}
    try:
        statements = _listed(json.loads(policy).get("Statement"))
    except (ValueError, AttributeError):
        logger.debug("_key_policy_admits: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return "UNKNOWN", ()
    verdict, keys = "REFUSED", set()
    for statement in statements:
        if (not isinstance(statement, dict) or statement.get("Effect") != "Allow" or "NotPrincipal" in statement
                or ("Action" in statement) == ("NotAction" in statement) or "NotResource" in statement):
            continue
        # 키 정책의 Resource는 "*"(이 키)다. 다른 키만 가리키는 문장은 이 키에 대해 말하지 않는다
        if not any(fnmatchcase(key_arn, str(pattern)) for pattern in _listed(statement.get("Resource", "*"))):
            continue
        principal = statement.get("Principal")
        names = _listed(principal.get("AWS")) if isinstance(principal, dict) else _listed(principal)
        if not admitted & {name for name in names if isinstance(name, str)}:
            continue
        named = any(fnmatchcase(action.lower(), str(pattern).lower())
                    for pattern in _listed(statement.get("Action", statement.get("NotAction"))))
        if named != ("Action" in statement):  # NotAction은 이름을 대지 않은 작업을 덮는다
            continue
        condition = statement.get("Condition")
        if not condition:
            return "ENABLED", ()
        verdict = "UNKNOWN"
        tests = condition.values() if isinstance(condition, dict) else ()
        keys.update(key for test in tests if isinstance(test, dict) for key in test if _CONTEXT_KEY.fullmatch(key))
    return verdict, tuple(sorted(keys))


def _listed(value) -> list:
    """값 하나나 목록을 담을 수 있는 정책 필드를 목록으로(None은 빈 목록)"""
    return value if isinstance(value, list) else [] if value is None else [value]


def service_for(session, region: str | None = None) -> PotentialAccessService:
    """
    계정 하나의 스캐너 세션으로 도는 잠재 접근 평가

    IAM이 시뮬레이션하고, S3·Secrets Manager·KMS가 이름 있는 리소스의 정책을 읽는다(스캐너의 읽기 전용 작업
    get_bucket_policy·get_resource_policy·get_key_policy).

    Args:
        session: 주체 계정의 스캐너 세션
        region: IAM·S3 client 리전 (없으면 기본)

    Returns:
        PotentialAccessService: 평가 서비스
    """
    return PotentialAccessService(session.client("iam", region), s3=session.client("s3", region),
                                  secrets=lambda name: session.client("secretsmanager", name),
                                  kms=lambda name: session.client("kms", name))


def provider_from_sessions(sessions, region: str, *, ttl_seconds: float = AWS_POTENTIAL_ACCESS_TTL_SECONDS):
    """
    주체 자신의 계정에서 잠재 접근을 평가하고 위험 신호를 잠깐 기억

    계정 세션은 부를 때마다 연다(접근 확인도 매번 다시 한다). 평가 결과만 잠깐 기억한다. 계정을 쓸 수 없는 주체는
    평가하지 않은 신호가 된다.

    Args:
        sessions: 계정 세션 생성기 (AccountSessions)
        region: IAM·S3 client 리전
        ttl_seconds: 평가 결과 캐시 시간(초)

    Returns:
        Callable: principal_arn -> AWSPrivilegeSignal (평가했으면 account_id 포함)
    """

    import time

    from cremore.engine.aws.account_access_checker import SCANNER, AccessBlockedError
    from cremore.engine.aws.account_session_engine import account_of_arn

    cache: dict[str, tuple[float, AWSPrivilegeSignal]] = {}

    def provider(principal_arn: str) -> AWSPrivilegeSignal:
        try:
            session = sessions.open(account_of_arn(principal_arn), SCANNER)
        except AccessBlockedError as exc:
            logger.warning("[!] AWS potential access evaluation blocked: %s", exc.code)
            return AWSPrivilegeSignal(evaluated=False, blocked_reason=exc.code)
        now = time.monotonic()
        hit = cache.get(principal_arn)
        if hit and now - hit[0] < ttl_seconds:
            return hit[1]
        signal = to_risk_signal(service_for(session, region).collect(principal_arn))
        if signal.evaluated:
            from dataclasses import replace

            signal = replace(signal, account_id=session.account_id)
        cache[principal_arn] = (now, signal)
        return signal

    return provider


def to_risk_signal(access: PotentialAccess) -> AWSPrivilegeSignal:
    """
    완료한 평가를 위험 모델의 권한 축 신호로 요약

    완료가 아니거나, 빠진 맥락이 있거나, Organizations·권한 경계가 허용을 막은 작업이 있으면 평가하지 않은 신호다.

    Args:
        access: 잠재 접근 평가 결과

    Returns:
        AWSPrivilegeSignal: evaluated·allowed_risks·allowed_count·actions_evaluated
    """

    if access.collection_status != "COMPLETE" or any(
            a.missing_context_values or (a.decision == "ALLOWED" and
                (a.organizations_allowed is False or a.permissions_boundary_allowed is False))
            for a in access.actions):
        return AWSPrivilegeSignal(evaluated=False)
    allowed = access.allowed
    return AWSPrivilegeSignal(
        evaluated=True,
        allowed_risks=frozenset(a.risk for a in allowed if a.risk),
        allowed_count=len(allowed),
        actions_evaluated=len(access.actions),
    )


def missing_context(value) -> tuple[str, ...]:
    """크기 제한 안의 IAM 맥락 키 이름만(맥락 값이나 응답 본문은 담지 않는다)

    Args:
        value: IAM이 보고한 누락 맥락 키 이름의 목록 또는 튜플.

    Returns:
        tuple[str, ...]: 중복 없이 정렬한 키 이름. 개수·형식이 맞지 않으면 IAM_SIMULATION_MALFORMED 오류.
    """
    if (not isinstance(value, (list, tuple)) or len(value) > 200
            or any(not isinstance(key, str) or not _CONTEXT_KEY.fullmatch(key) for key in value)):
        raise ValueError("IAM_SIMULATION_MALFORMED")
    return tuple(sorted(set(value)))


def _detail(evaluation, field, key):
    """Organizations·권한 경계 세부 결정의 bool 값, 없으면 None"""
    detail = evaluation.get(field)
    if detail is None:
        return None
    if not isinstance(detail, dict) or type(detail.get(key)) is not bool:
        raise ValueError("IAM_SIMULATION_MALFORMED")
    return detail[key]


def _decision(value: str) -> str:
    """IAM EvalDecision 값을 ALLOWED·EXPLICIT_DENY·IMPLICIT_DENY로, 모르는 값은 UNKNOWN으로 바꿈"""
    mapping = {"allowed": "ALLOWED", "explicitDeny": "EXPLICIT_DENY", "implicitDeny": "IMPLICIT_DENY"}
    return mapping.get(value, "UNKNOWN") if isinstance(value, str) else "UNKNOWN"


def _is_principal(arn: str) -> bool:
    """IAM 사용자나 역할 ARN인지"""
    return ":iam::" in arn and ("user/" in arn or "role/" in arn)


def _safe_code(exc: Exception) -> str:
    """SaaS·클라우드 예외를 고정 오류 코드로 바꿈 (예외 문구는 쓰지 않는다)"""
    return collection_error_code(exc)

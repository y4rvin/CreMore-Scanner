"""
주체에 붙은 IAM 신원 기반 정책을 쓰인 그대로 읽음(읽기 전용 IAM)

선별한 시뮬레이션(``potential_access_engine``)은 몇 가지 작업이 허용되는지 묻는다. 이 모듈은 실효 권한이 아니라
정책 문장을 읽는다: 사용자와 그 그룹(또는 assumed-role 세션 뒤의 역할)의 인라인·관리형 정책과 권한 경계.
발견한 자격증명이 아니라 주체 자신의 계정에서 CreMore 스캐너 세션으로 돈다.

1. 주체 ARN으로 root·사용자·역할을 가른다 (root는 해당 없음, 그 밖의 주체는 지원하지 않음)
2. 사용자는 인라인·관리형 정책과 소속 그룹의 정책을, 역할은 인라인·관리형 정책을 읽는다
3. 권한 경계가 있으면 그 정책도 읽는다
4. 자르기 전에 읽은 모든 문장으로 요약하고, 저장할 문장은 MAX_STATEMENTS까지만 남긴다

조건 값은 저장하지 않는다(연산자와 키만). 리소스 정책(버킷·KMS 키)·SCP·세션 정책은 이 보기 밖이다.
https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
"""

from __future__ import annotations

import datetime as _dt
import json
import logging
import re
from urllib.parse import unquote

from cremore.engine.aws.iam_pagination_engine import iam_pages
from cremore.engine.aws.scanner_identity_engine import collection_error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_STATEMENTS = 300
MAX_ITEMS = 200
LIMITATIONS = (
    "Identity-based policies only: resource policies, SCPs and session policies can further allow or deny.",
    "Condition values are not stored; a conditional statement applies only when its condition matches.",
    "Quarantine policy attachments do not establish the attaching actor or exposure of a specific key.",
)
_USER = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:user/(?:.*/)?([\w+=,.@-]+)$")
_ROLE = re.compile(r"^arn:aws[a-z-]*:(?:iam::\d{12}:role/(?:.*/)?|sts::\d{12}:assumed-role/)([\w+=,.@-]+)(?:/[^/]+)?$")
_ROOT = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:root$")
# 이 AWS 관리형 정책은 AWS가 붙일 수도, IAM 권한이 있는 고객이 붙일 수도 있다. 붙어 있다는 사실은 주체에 그 정책이
# 있다는 뜻일 뿐 붙인 주체나 특정 키의 노출 사건을 뜻하지 않는다. 고객 네임스페이스의 비슷한 이름은 거절하되,
# 진짜 정책이 붙어 있어도 노출로 승격하지 않는다
_QUARANTINE = re.compile(r"^arn:aws[a-z-]*:iam::aws:policy/AWSCompromisedKeyQuarantine")


def _pages(call, key: str, **kwargs) -> list:
    """IAM 목록의 모든 쪽 항목(항목마다 필요한 필드가 있는지 확인)"""
    out = []
    required = {"AttachedPolicies": "PolicyArn", "Groups": "GroupName"}.get(key)
    for page in iam_pages(call, **kwargs):
        items = page.get(key)
        if not isinstance(items, list):
            raise ValueError("IAM_LIST_MALFORMED")  # noqa: TRY004 -- 잘못된 응답은 ValueError라는 계약을 유지한다
        for item in items:
            value = _object(item).get(required) if required else item
            if not isinstance(value, str) or not value:
                raise ValueError("IAM_LIST_MALFORMED")
        out.extend(items)
    return out


def _object(value) -> dict:
    """IAM 응답 조각이 dict인지 확인 (아니면 IAM_RESPONSE_MALFORMED)"""
    if not isinstance(value, dict):
        raise ValueError("IAM_RESPONSE_MALFORMED")  # noqa: TRY004 -- 잘못된 응답은 ValueError라는 계약을 유지한다
    return value


def _items(value) -> tuple[list[str], bool]:
    """문장의 Action·Resource 값을 목록으로(MAX_ITEMS까지, 잘렸는지 함께)"""
    values = [value] if isinstance(value, str) else [] if value is None else value
    if not isinstance(values, list) or any(not isinstance(v, str) for v in values):
        raise ValueError("IAM_POLICY_MALFORMED")
    return values[:MAX_ITEMS], len(values) > MAX_ITEMS


def _statements(document) -> list[dict]:
    """정책 문서의 문장 요약 목록(조건은 '연산자:키'만, 값은 남기지 않는다)"""
    if isinstance(document, str):
        document = json.loads(unquote(document))
    raw = _object(document).get("Statement", [])
    if not isinstance(raw, (dict, list)):
        raise ValueError("IAM_POLICY_MALFORMED")  # noqa: TRY004 -- 잘못된 응답은 ValueError라는 계약을 유지한다
    out = []
    for s in [raw] if isinstance(raw, dict) else raw:
        if not isinstance(s, dict) or s.get("Effect") not in ("Allow", "Deny"):
            raise ValueError("IAM_POLICY_MALFORMED")
        condition = _object(s.get("Condition", {}))
        if any(not isinstance(keys, dict) for keys in condition.values()):
            raise ValueError("IAM_POLICY_MALFORMED")
        row = {"sid": str(s.get("Sid") or "")[:128], "effect": s["Effect"],
               "condition_keys": sorted(f"{op}:{key}" for op, keys in condition.items() for key in keys)[:MAX_ITEMS]}
        truncated = False
        for field, source in (("actions", "Action"), ("not_actions", "NotAction"),
                              ("resources", "Resource"), ("not_resources", "NotResource")):
            row[field], cut = _items(s.get(source))
            truncated |= cut
        row["truncated"] = truncated
        out.append(row)
    return out


def _everything(s: dict) -> bool:
    """조건 없이 ``*`` 리소스에 ``*`` 작업을 적용하는 문장인지"""
    return "*" in s["actions"] and "*" in s["resources"] and not (s["condition_keys"] or s["not_actions"] or s["not_resources"])


def _summarize(policies: list[dict]) -> dict:
    """
    읽은 정책 요약

    Args:
        policies: 읽은 정책 목록 (source·name·arn·statements)

    Returns:
        dict: quarantine_policies·deny_all_policies·allow_all_policies(전체 거부가 있으면 빈 목록)·permissions_boundary·
            boundary_limits_allow_all·allow/deny/conditional 문장 수·allowed_actions(MAX_ITEMS까지)·allowed_actions_truncated
    """
    boundary = [p for p in policies if p["source"] == "PERMISSIONS_BOUNDARY"]
    granted = [p for p in policies if p["source"] != "PERMISSIONS_BOUNDARY"]
    statements = [s for p in policies for s in p["statements"]]
    # 적용되는 정책 어디든 명시적 거부가 있으면 리소스 정책을 포함한 모든 허용을 이긴다
    deny_all = [p["name"] for p in policies if any(s["effect"] == "Deny" and _everything(s) for s in p["statements"])]
    allow_all = [p["name"] for p in granted if any(s["effect"] == "Allow" and _everything(s) for s in p["statements"])]
    bounded = bool(boundary) and not any(s["effect"] == "Allow" and _everything(s) for p in boundary for s in p["statements"])
    allowed = sorted({a for p in granted for s in p["statements"] if s["effect"] == "Allow" for a in s["actions"]})
    return {
        "quarantine_policies": [p["name"] for p in policies if _QUARANTINE.match(str(p.get("arn") or ""))],
        "deny_all_policies": deny_all,
        "allow_all_policies": [] if deny_all else allow_all,
        "permissions_boundary": bool(boundary),
        "boundary_limits_allow_all": bool(allow_all) and bounded,
        "allow_statements": sum(s["effect"] == "Allow" for s in statements),
        "deny_statements": sum(s["effect"] == "Deny" for s in statements),
        "conditional_statements": sum(bool(s["condition_keys"]) for s in statements),
        "allowed_actions": allowed[:MAX_ITEMS],
        "allowed_actions_truncated": len(allowed) > MAX_ITEMS,
    }


def collect_identity_policies(iam, principal_arn: str, now: _dt.datetime | None = None) -> dict:
    """
    읽기 전용 IAM client로 주체의 신원 기반 정책을 읽음(예외를 올리지 않는다)

    Args:
        iam: 주체 계정의 읽기 전용 IAM client
        principal_arn: IAM 사용자·역할·assumed-role ARN
        now: 수집 시각 (없으면 지금)

    Returns:
        dict: principal_arn·method·collected_at·limitations·collection_status(COMPLETE·PARTIAL·FAILED, root는
            NOT_APPLICABLE, 그 밖의 주체는 UNSUPPORTED)·principal_type·policies(문장은 모두 합쳐 MAX_STATEMENTS까지)·
            errors(단계·오류 코드)·summary·statements_truncated
    """

    # 1. 주체 ARN으로 root·사용자·역할 가르기
    arn = str(principal_arn or "")
    base = {"principal_arn": arn, "method": "IAM_IDENTITY_POLICY_DOCUMENTS",
            "collected_at": (now or _dt.datetime.now(_dt.UTC)).isoformat(), "limitations": list(LIMITATIONS)}
    if _ROOT.match(arn):
        return {**base, "collection_status": "NOT_APPLICABLE", "principal_type": "ROOT", "policies": [], "errors": []}
    user, role = _USER.match(arn), _ROLE.match(arn)
    if not (user or role):
        return {**base, "collection_status": "UNSUPPORTED", "principal_type": "UNKNOWN", "policies": [], "errors": []}
    policies: list[dict] = []
    errors: list[dict] = []
    documents: dict[str, list[dict]] = {}
    succeeded = 0

    def attempt(step: str, fn, default=None):
        nonlocal succeeded
        try:
            value = fn()
            succeeded += 1
            return value
        except Exception as exc:  # SaaS·클라우드 문구가 아니라 안전한 코드로 기록한다
            logger.debug("collect_identity_policies.attempt: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            errors.append({"step": step, "error_code": collection_error_code(exc)})
            return default

    def managed(arn_: str, name: str, source: str, **extra) -> None:
        def read():
            if arn_ not in documents:
                version = iam.get_policy(PolicyArn=arn_)["Policy"]["DefaultVersionId"]
                documents[arn_] = _statements(iam.get_policy_version(PolicyArn=arn_, VersionId=version)["PolicyVersion"]["Document"])
            return documents[arn_]
        statements = attempt(f"GetPolicyVersion:{name}", read)
        if statements is not None:
            policies.append({"source": source, "name": name, "arn": arn_, "aws_managed": ":iam::aws:policy/" in arn_,
                             "statements": statements, **extra})

    # 작업을 ``attempt`` 안에서 찾으므로 거절된 작업은 예외로 올리지 않고 기록한다
    def inline(kind: str, source: str, **target) -> None:
        listed = attempt(f"List{kind}Policies", lambda: _pages(getattr(iam, f"list_{kind.lower()}_policies"), "PolicyNames", **target), [])
        for name in listed:
            statements = attempt(f"Get{kind}Policy:{name}", lambda name=name: _statements(
                getattr(iam, f"get_{kind.lower()}_policy")(**target, PolicyName=name)["PolicyDocument"]))
            if statements is not None:
                policies.append({"source": source, "name": name, "statements": statements,
                                 **({"group": target["GroupName"]} if "GroupName" in target else {})})

    def attached(kind: str, source: str, **target) -> None:
        listed = attempt(f"ListAttached{kind}Policies",
                         lambda: _pages(getattr(iam, f"list_attached_{kind.lower()}_policies"), "AttachedPolicies", **target), [])
        for item in listed:
            managed(item["PolicyArn"], item.get("PolicyName") or item["PolicyArn"].rsplit("/", 1)[-1], source,
                    **({"group": target["GroupName"]} if "GroupName" in target else {}))

    # 2. 사용자(와 그룹) 또는 역할의 인라인·관리형 정책 읽기
    if user:
        name = user.group(1)
        entity = attempt("GetUser", lambda: _object(iam.get_user(UserName=name)["User"]), {})
        inline("User", "INLINE_USER", UserName=name)
        attached("User", "MANAGED_USER", UserName=name)
        for group in attempt("ListGroupsForUser", lambda: _pages(iam.list_groups_for_user, "Groups", UserName=name), []):
            inline("Group", "INLINE_GROUP", GroupName=group["GroupName"])
            attached("Group", "MANAGED_GROUP", GroupName=group["GroupName"])
    else:
        name = role.group(1)
        entity = attempt("GetRole", lambda: _object(iam.get_role(RoleName=name)["Role"]), {})
        inline("Role", "INLINE_ROLE", RoleName=name)
        attached("Role", "MANAGED_ROLE", RoleName=name)
    # 3. 권한 경계 정책
    boundary = entity.get("PermissionsBoundary", {})
    if not isinstance(boundary, dict) or (boundary and not isinstance(boundary.get("PermissionsBoundaryArn"), str)):
        errors.append({"step": "PermissionsBoundary", "error_code": "IAM_RESPONSE_MALFORMED"})
        boundary = {}
    if boundary.get("PermissionsBoundaryArn"):
        managed(boundary["PermissionsBoundaryArn"], boundary["PermissionsBoundaryArn"].rsplit("/", 1)[-1], "PERMISSIONS_BOUNDARY")

    # 4. 요약과 저장할 문장 한도
    summary = _summarize(policies)  # 저장 목록을 자르기 전에 읽은 모든 문장으로 요약한다
    total = truncated = 0
    for policy in policies:
        keep = policy["statements"][:max(0, MAX_STATEMENTS - total)]
        truncated += len(policy["statements"]) - len(keep)
        policy["statements"], total = keep, total + len(keep)
    status = "COMPLETE" if not errors else "PARTIAL" if succeeded else "FAILED"
    return {**base, "collection_status": status, "principal_type": "IAM_USER" if user else "IAM_ROLE",
            "policies": policies, "errors": errors, "summary": summary, "statements_truncated": truncated > 0}

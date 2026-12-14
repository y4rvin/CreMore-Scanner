"""AWS 온보딩 템플릿 읽기.

1. 운영자가 지정한 디렉터리를 먼저 확인한다.
2. 없으면 배포에 포함된 템플릿으로 돌아간다.
"""
import copy
import functools
import json
import re
from dataclasses import dataclass
from pathlib import Path

from cremore.config import (
    AWS_MEMBER_TEMPLATE_FALLBACK_DIR,
    AWS_SERVER_SCAN_TEMPLATE_FILE,
    cloudformation_dir,
)
from cremore.config import AWS_MEMBER_TEMPLATE_FILE as TEMPLATE_FILE

# 내려받을 수 있는 템플릿: 계정 역할 스택과 EC2 서버 안 키 검사 스택(이 둘 밖의 파일 이름은 받지 않는다)
TEMPLATES = (TEMPLATE_FILE, AWS_SERVER_SCAN_TEMPLATE_FILE)
# 계정 역할 템플릿을 함수 표기({"Ref"}·{"Fn::If"} 등) JSON으로 옮긴 사본. 런타임은 YAML 해석기 없이 이것만 읽고,
# 시험이 deploy/cloudformation/member-account-role.yaml과 같은지 본다
TEMPLATE_JSON = Path(__file__).with_name("member_account_role.json")


def member_template_path(name=TEMPLATE_FILE):
    """
    계정 CloudFormation 템플릿 파일 위치

    CREMORE_CLOUDFORMATION_DIR(기본 /app/cloudformation)을 먼저 보고, 없으면 저장소의 deploy/cloudformation을 본다.

    Args:
        name: TEMPLATES 가운데 하나(기본 계정 역할 스택)

    Returns:
        Path | None: 있는 파일, 둘 다 없으면 None

    Raises:
        ValueError: TEMPLATES 밖의 이름
    """
    if name not in TEMPLATES:
        raise ValueError("unknown template")
    for candidate in (Path(cloudformation_dir()) / name, AWS_MEMBER_TEMPLATE_FALLBACK_DIR / name):
        if candidate.is_file():
            return candidate
    return None


def member_template_text(name=TEMPLATE_FILE):
    """운영자가 선택한 템플릿을 API 응답용 UTF-8 텍스트로 읽는다.

    Args:
        name: TEMPLATES 가운데 하나(기본 계정 역할 스택)

    Returns:
        str | None: 템플릿의 전체 내용. 설치 경로에 파일이 없으면 None.
    """
    path = member_template_path(name)
    return path.read_text(encoding="utf-8") if path is not None else None


@dataclass(frozen=True)
class ResolvedRole:
    """계정 역할의 조건을 계산한 결과."""

    role_name: str
    max_session_duration: int
    trust_policy: dict
    policies: list


_NO_VALUE = object()


@functools.lru_cache(maxsize=1)
def _parsed():
    """제품과 함께 싣는 JSON 사본을 한 번만 읽는다.

    한계: 운영자가 CREMORE_CLOUDFORMATION_DIR로 바꾼 YAML은 내려받기에만 쓰이고 수동 JSON·매개변수 검사는 이 사본을 따른다.
    """
    return json.loads(TEMPLATE_JSON.read_text(encoding="utf-8"))


def _values(definitions, params):
    unknown = set(params) - definitions.keys()
    if unknown:
        raise ValueError(f"Unknown template parameters: {', '.join(sorted(unknown))}")
    values = {}
    for name, definition in definitions.items():
        value = params.get(name, definition.get("Default"))
        if value is None:
            raise ValueError(f"Missing template parameter: {name}")
        items = ([part.strip() for part in value.split(",")] if isinstance(value, str) else value
                 ) if definition["Type"] == "CommaDelimitedList" else [str(value)]
        for item in items:
            if ("AllowedValues" in definition and item not in definition["AllowedValues"]
                    or "AllowedPattern" in definition and not re.fullmatch(definition["AllowedPattern"], item)
                    or len(item) < definition.get("MinLength", 0)
                    or len(item) > definition.get("MaxLength", float("inf"))):
                raise ValueError(f"Invalid template parameter: {name}")
        values[name] = items if definition["Type"] == "CommaDelimitedList" else items[0]
    return values


def _partition(params):
    for name in ("CollectorBaseRoleArn", "TrustedPrincipalArn", "TrustedPrincipalPattern"):
        match = re.match(r"arn:([^:]+):", str(params.get(name, "")))
        if match:
            return match[1]
    return "aws"


def resolve(params: dict) -> ResolvedRole:
    """같은 계정 템플릿의 매개변수·규칙·조건을 계산하고 역할 하나를 푼다.

    Args:
        params: CloudFormation 이름을 그대로 쓰는 배포 매개변수.

    Returns:
        ResolvedRole: 신뢰 정책·인라인 정책. AWS::NoValue는 결과에서 제외한다.

    Raises:
        ValueError: 모르는·빠진·모양이 틀린 매개변수, 규칙 위반(``AWS_TEMPLATE_RULE_FAILED: <규칙>``)
    """
    template = copy.deepcopy(_parsed())
    values = _values(template["Parameters"], params)
    partition = _partition(values)
    values.update({"AWS::Partition": partition, "AWS::AccountId": values["TargetAccountId"],
                   "AWS::URLSuffix": {"aws-cn": "amazonaws.com.cn", "aws-eusc": "amazonaws.eu"}.get(partition, "amazonaws.com"),
                   "AWS::NoValue": _NO_VALUE})

    def evaluate(node):
        if isinstance(node, list):
            return [value for item in node if (value := evaluate(item)) is not _NO_VALUE]
        if not isinstance(node, dict):
            return node
        if len(node) == 1:
            key, arg = next(iter(node.items()))
            if key == "Ref":
                return values[arg]
            if key == "Condition":
                return evaluate(template["Conditions"][arg])
            if key == "Fn::If":
                return evaluate(arg[1] if evaluate({"Condition": arg[0]}) else arg[2])
            if key == "Fn::Equals":
                return evaluate(arg[0]) == evaluate(arg[1])
            if key == "Fn::And":
                return all(evaluate(item) for item in arg)
            if key == "Fn::Or":
                return any(evaluate(item) for item in arg)
            if key == "Fn::Not":
                return not evaluate(arg[0])
            if key == "Fn::Join":
                return arg[0].join(map(str, evaluate(arg[1])))
            if key == "Fn::Sub":
                text, local = (arg, {}) if isinstance(arg, str) else (arg[0], arg[1])
                return re.sub(r"\$\{([^}]+)\}", lambda match: "${" + match[1][1:] + "}" if match[1].startswith("!") else
                              str(evaluate(local[match[1]]) if match[1] in local else values[match[1]]), text)
            if key.startswith("Fn::"):
                raise ValueError(f"Unsupported CloudFormation function: {key}")
        return {key: value for key, item in node.items() if (value := evaluate(item)) is not _NO_VALUE}

    for name, rule in template.get("Rules", {}).items():
        # 계정 신원은 생성 서버가 아니라 실제 적용할 Terraform/AWS가 확인한다.
        if name == "TargetAccountMustMatch" or not evaluate(rule.get("RuleCondition", True)):
            continue
        if not all(evaluate(assertion["Assert"]) for assertion in rule["Assertions"]):
            raise ValueError(f"AWS_TEMPLATE_RULE_FAILED: {name}")
    roles = [item for item in template["Resources"].values()
             if item["Type"] == "AWS::IAM::Role" and evaluate({"Condition": item["Condition"]} if "Condition" in item else True)]
    if len(roles) != 1:
        raise ValueError("Account template must resolve to one IAM role")
    props = evaluate(roles[0]["Properties"])
    return ResolvedRole(props["RoleName"], props["MaxSessionDuration"], props["AssumeRolePolicyDocument"],
                        props.get("Policies", []))


def manual_policies(params: dict) -> dict:
    """템플릿의 역할 이름·신뢰 정책·인라인 정책 문장을 IAM 콘솔용 JSON으로 만든다."""
    role = resolve(params)
    return {"role_name": role.role_name, "trust_policy": role.trust_policy,
            "permission_policy": {"Version": "2012-10-17", "Statement": [
                statement for policy in role.policies for statement in policy["PolicyDocument"]["Statement"]]}}

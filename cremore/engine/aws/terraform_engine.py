"""계정 역할의 변수형 Terraform 파일 셋(deploy/terraform/aws-account-role)을 받은 값을 기본값으로 채운 zip으로 묶는다."""

import io
import json
import re
import zipfile
from pathlib import Path

from cremore.config import AWS_TERRAFORM_DIRS

BUNDLE_FILES = ("main.tf", "outputs.tf", "variables.tf")
_BLOCK = re.compile(r'^variable "([a-z0-9_]+)" \{$')
_DEFAULT = re.compile(r"^(  default\s*= ).*$")
_TYPE = re.compile(r"^  type\s*= (.+)$")


def module_dir() -> Path:
    """
    실을 Terraform 파일 폴더(이미지 안 폴더, 없으면 저장소)

    Raises:
        FileNotFoundError: 둘 다 없을 때
    """
    for folder in AWS_TERRAFORM_DIRS:
        if (folder / "main.tf").is_file():
            return folder
    raise FileNotFoundError("aws-account-role Terraform files")


def _snake(name):
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)).lower()


def _literal(value):
    """HCL 한 줄 값: 문자열 안의 ${·%{는 Terraform 식으로 읽히지 않게 $${·%%{로"""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return "[" + ", ".join(_literal(item) for item in value) + "]"
    return json.dumps(value, ensure_ascii=False).replace("${", "$${").replace("%{", "%%{")


def _value(kind, text):
    if kind == "bool":
        return text == "true"
    if kind == "list(string)":
        return [part.strip() for part in text.split(",")]
    return text


def _with_defaults(source, params):
    """variables.tf의 변수마다 default 줄 하나를 받은 값으로 바꾼다. 변수와 매개변수가 정확히 맞아야 한다"""
    values = {_snake(name): value for name, value in params.items()}
    lines, name, kind, filled = [], None, None, set()
    for line in source.split("\n"):
        if match := _BLOCK.match(line):
            name, kind = match[1], None
        elif name and (match := _TYPE.match(line)):
            kind = match[1].strip()
        elif name and (match := _DEFAULT.match(line)):
            if name not in values or name in filled:
                raise ValueError(f"Terraform variable without one value: {name}")
            line = match[1] + _literal(_value(kind, str(values[name])))
            filled.add(name)
        elif line == "}":
            name = None
        lines.append(line)
    if filled != values.keys():
        raise ValueError(f"Values without a Terraform variable: {', '.join(sorted(values.keys() - filled))}")
    return "\n".join(lines)


def bundle(params: dict) -> bytes:
    """실은 Terraform 파일 셋을, variables.tf의 기본값만 받은 매개변수로 채운 결정적 zip으로 만든다.

    Args:
        params: CloudFormation 이름의 배포 매개변수(검사를 지난 것)

    Returns:
        bytes: main.tf·outputs.tf·variables.tf zip(같은 입력이면 같은 바이트)

    한계: EC2 서버 검사 스택과 조직 StackSet은 CloudFormation 안내로 배포한다.
    """
    folder = module_dir()
    files = {name: (folder / name).read_text(encoding="utf-8") for name in BUNDLE_FILES}
    files["variables.tf"] = _with_defaults(files["variables.tf"], params)
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in BUNDLE_FILES:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, files[name].encode("utf-8"))
    return data.getvalue()

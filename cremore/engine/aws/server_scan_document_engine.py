"""
EC2 서버 검사 문서의 내용 확인: 고객 계정의 CreMore-ServerScan 문서가 서버 검사 스택(server-scan.yaml)이 그린 그대로인지

같은 계정에서 ``ssm:UpdateDocument``만 가진 주체가 문서를 바꾸거나, 스택이 없는 리전에 같은 이름의 문서를 먼저 만들 수 있다.
CreMore는 보내기 전에 그 리전의 문서(그 판)를 읽어, 템플릿의 두 스크립트에 문서에 적힌 매개변수 값(ServerScanExtraPaths —
허용 꼴인지 다시 확인, ServerScanPublicKey — CreMore가 가진 공개 키인지)을 넣어 그린 내용과 구조가 같은지 본다. 같을 때만
그 판 번호와 내용 해시로 보낸다(판은 바뀌지 않는다 — 확인한 내용만 돈다).

스크립트는 제품이 함께 싣는 템플릿 파일에서 읽는다(PyYAML 없이 이 템플릿의 ``- !Sub |`` 블록만 읽는다 — 시험이 PyYAML로
읽은 결과와 같은지 본다).
"""

from __future__ import annotations

import functools
import json
import re

from cremore.config import AWS_SERVER_SCAN_TEMPLATE_FILE

# 템플릿 매개변수의 허용 꼴(server-scan.yaml과 같다)
EXTRA_PATHS = re.compile(r"[A-Za-z0-9 _./\\:*?,+@=-]{0,1024}")
PUBLIC_KEY = re.compile(r"MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA[A-Za-z0-9+/]{512}AgMBAAE=")
_EXTRA = re.compile(r"^EXTRA='([^'\n]*)'$", re.MULTILINE)
_PUB = re.compile(r"^PUB='([^'\n]*)'$", re.MULTILINE)
_STEPS = (("aws:runShellScript", "scanLinux", "Linux"), ("aws:runPowerShellScript", "scanWindows", "Windows"))


def _block(lines: list[str]) -> list[str]:
    """들여쓴 YAML 블록 줄(블록의 들여쓰기를 뺀 것, 빈 줄 유지) — 들여쓰기가 줄면 끝"""
    body, indent = [], None
    for line in lines:
        if not line.strip():
            body.append("")
            continue
        width = len(line) - len(line.lstrip(" "))
        indent = width if indent is None else indent
        if width < indent:
            break
        body.append(line[indent:])
    while body and not body[-1]:
        body.pop()
    return body


@functools.lru_cache(maxsize=1)
def _template_parts() -> tuple[str, tuple[str, ...]]:
    """템플릿 문서의 설명(>- 접힌 글)과 두 스크립트(| 블록 — 끝에 줄바꿈 하나), 매개변수 자리는 ${이름} 그대로"""
    from cremore.engine.aws.template_engine import member_template_text

    text = member_template_text(name=AWS_SERVER_SCAN_TEMPLATE_FILE)
    section = text[text.index("\n  ServerScanDocument:\n"):text.index("\n  ServerScanOutputBucket:\n")]
    lines = section.split("\n")
    described = next(i for i, line in enumerate(lines) if line.strip() == "description: >-")
    description = " ".join(line.strip() for line in _block(lines[described + 1:]))
    scripts = tuple("\n".join(_block(lines[i + 1:])) + "\n" for i, line in enumerate(lines) if line.strip() == "- !Sub |")
    return description, scripts


def expected(extra_paths: str, public_key: str) -> dict:
    """
    서버 검사 스택이 그 매개변수로 그리는 문서 내용

    Args:
        extra_paths: ServerScanExtraPaths 값
        public_key: ServerScanPublicKey 값

    Returns:
        dict: 문서 내용(schemaVersion·description·mainSteps)
    """
    description, scripts = _template_parts()
    steps = []
    for (action, name, platform), script in zip(_STEPS, scripts, strict=True):
        body = script.replace("${ServerScanExtraPaths}", extra_paths).replace("${ServerScanPublicKey}", public_key)
        steps.append({"action": action, "name": name, "precondition": {"StringEquals": ["platformType", platform]},
                      "inputs": {"timeoutSeconds": "600", "runCommand": [body]}})
    return {"schemaVersion": "2.2", "description": description, "mainSteps": steps}


def check(content: str, public_keys) -> str | None:
    """
    받은 문서 내용이 템플릿이 그린 그대로인지

    Args:
        content: GetDocument(DocumentFormat=JSON)의 Content
        public_keys: CreMore가 가진 공개 키(base64 DER — 지금 키와 교체 전 키)

    Returns:
        str | None: 같으면 None, 공개 키만 CreMore 것이 아니면 SERVER_SCAN_KEY_MISMATCH, 그 밖에 다르면
            SERVER_SCAN_DOCUMENT_CHANGED

    Examples:
        check(json.dumps(expected("", key)), [key]) -> None
        check(json.dumps(expected("/etc'; id #", key)), [key]) -> "SERVER_SCAN_DOCUMENT_CHANGED"
    """
    try:
        document = json.loads(content)
        linux = document["mainSteps"][0]["inputs"]["runCommand"][0]
    except (ValueError, TypeError, KeyError, IndexError):
        return "SERVER_SCAN_DOCUMENT_CHANGED"
    extra, public = _EXTRA.search(str(linux)), _PUB.search(str(linux))
    if not extra or not public or not EXTRA_PATHS.fullmatch(extra[1]) or not PUBLIC_KEY.fullmatch(public[1]):
        return "SERVER_SCAN_DOCUMENT_CHANGED"
    if document != expected(extra[1], public[1]):
        return "SERVER_SCAN_DOCUMENT_CHANGED"
    return None if public[1] in set(public_keys) else "SERVER_SCAN_KEY_MISMATCH"

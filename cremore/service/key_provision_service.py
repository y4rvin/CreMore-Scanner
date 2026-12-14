"""
격리 배포의 연결별 수신자 키와 제어 키를 오프라인으로 만든다 (python -m cremore.main_admin keys-provision)

1. 계획의 연결마다 인증 맥락을 검사해 키 묶음(binding)을 정한다(bindings_for). 찾은 키 확인 재료의 묶음 하나를 늘 더한다
2. 묶음마다 RSA 키를 만들고 공개 키는 recipients.json, 개인 키는 실행 역할별 파일, 제어 키는 control-key.txt에 쓴다

운영자 PC에서 돌리고 API·작업자에서는 돌리지 않는다. 입력에는 계획한 인증 맥락만 있고 자격증명은 없다.
이미 있는 출력은 덮어쓰지 않는다.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from cremore.engine.secretstore.isolation_key_engine import (
    AWS_SERVER_SCAN_BINDING,
    FOUND_CREDENTIAL_BINDING,
    binding_for_record,
)
from cremore.engine.secretstore.recipient_key_engine import RecipientKeys
from cremore.utils.private_file import create_private_directory, write_exclusive


def _bindings_for(plan):
    """
    계획 파일의 연결마다 키 묶음(binding)을 정한다 (같은 묶음은 하나로)

    Args:
        plan: 계획 JSON ({"version": 1, "connections": [연결 1~256개]})

    Returns:
        list[dict]: 서로 다른 키 묶음, 계획이 틀리면 ValueError·TypeError
    """
    if not isinstance(plan, dict) or plan.get("version") != 1:
        raise ValueError("PROVISION_PLAN_INVALID")
    records = plan.get("connections")
    if not isinstance(records, list) or not 1 <= len(records) <= 256:
        raise ValueError("PROVISION_PLAN_INVALID")
    bindings = []
    for record in records:
        if not isinstance(record, dict):
            raise TypeError("PROVISION_PLAN_INVALID")
        from cremore.engine.onboarding import connection_catalog_engine as catalog
        from cremore.engine.onboarding import onboarding_model
        from cremore.service import onboarding_service as service

        descriptor = catalog.descriptor(record.get("provider"))
        edition = record.get("edition") or descriptor["editions"][0]["id"]
        if edition not in {item["id"] for item in descriptor["editions"]}:
            raise ValueError("PROVISION_EDITION_INVALID")
        purposes = record.get("purposes", [])
        method = service.auth_method(record["provider"], purposes, record.get("auth_method"), edition)
        target = record.get("target") or {}
        support = method.get("auth_first")
        module = catalog.module(record["provider"])
        if isinstance(support, dict):
            fields = [field for field in descriptor.get("target", []) if field["name"] in support.get("context", [])]
            target = onboarding_model.validated_fields(fields, target, edition)
            normalize = getattr(module, "auth_context", None)
            if callable(normalize):
                target = onboarding_model.by_method(normalize, record["provider"], edition, target, method=method["id"])
        else:
            target = module.target(record["provider"], edition,
                                   onboarding_model.validated_fields(descriptor.get("target", []), target, edition))
        binding = binding_for_record({**record, "target": target})
        if binding not in bindings:
            bindings.append(binding)
    return [*bindings, FOUND_CREDENTIAL_BINDING, AWS_SERVER_SCAN_BINDING]




def _json_file(path, value):
    write_exclusive(path, json.dumps(value, indent=2, ensure_ascii=True) + "\n")


def provision(plan, output):
    """
    계획으로 연결별 수신자 키와 실행 역할별 개인 키, 제어 키를 새 디렉터리에 만든다

    Args:
        plan: 계획 JSON (인증 맥락만 있고 자격증명은 없다)
        output: 새로 만들 비공개 디렉터리 (이미 있으면 실패)

    Returns:
        dict: {"groups": 키 묶음 수, "roles": 개인 키를 받은 실행 역할} (키·자격증명은 없다)
    """
    # 1. 키 묶음
    bindings = _bindings_for(plan)
    output = Path(output)
    # 이미 있는 디렉터리(심볼릭 링크 포함)는 오류다. Windows에서는 운영자가 먼저 부모 디렉터리에 비공개 상속 DACL을
    # 둬야 한다
    create_private_directory(output)
    # 2. 키 만들기와 쓰기
    recipients, private = [], {"collector": []}
    for binding in bindings:
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        recipients.append({**binding, "public_keys": [key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii")]})
        private[binding["purpose"]].append(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii"))
    RecipientKeys(recipients)  # 파일을 쓰기 전에 정확한 정책을 검사한다
    _json_file(output / "recipients.json", {"version": 1, "recipients": recipients})
    for role, keys in private.items():
        if keys:
            _json_file(output / f"{role}-private.json", {"version": 1, "private_keys": keys})
    write_exclusive(output / "control-key.txt", os.urandom(32).hex() + "\n")
    return {"groups": len(recipients), "roles": [role for role, keys in private.items() if keys]}

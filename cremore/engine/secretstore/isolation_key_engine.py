"""
연결 자격증명의 공개키 접수와 인증 주체에 묶인 개봉

DB 행이 아니라 배포가 가진 수신자 파일이 목적·SaaS·클라우드·인증 주체 묶음 하나의 키를 정한다. 다른 묶음의 개인키를
가져도 그 봉투는 열 수 없다. 공개키 암호화가 새 자격증명을 승인하지는 않는다: 기존 온보딩·범위 확인은 그대로 필요하다.
"""

from __future__ import annotations

import hashlib
import json
from urllib.parse import urlsplit, urlunsplit

from cremore.config import GITHUB_WEB_URL
from cremore.engine.secretstore.sealing_engine import SealedSecretError
from cremore.engine.secretstore.sealing_key_engine import credential_sealing_keys, validate_sealing

_URL_KEYS = {"host", "address", "base_url", "organization"}
# 찾은 키 확인 재료(api가 검사한 글에서 찾은 비밀)를 작업자에게 넘기는 봉투의 묶음. 연결이 아니라 설치 하나에 하나다
# (keys-provision이 늘 만든다). 확인할 곳은 봉투가 아니라 검증기에 고정된 주소가 정한다
FOUND_CREDENTIAL_BINDING = {"purpose": "collector", "provider": "found_credential", "authority": {}}
# EC2 서버 검사 출력을 여는 개인 키(설치에 하나)를 봉인하는 묶음 — 수집 쪽만 연다(keys-provision이 늘 만든다)
AWS_SERVER_SCAN_BINDING = {"purpose": "collector", "provider": "aws_server_scan", "authority": {}}


def _authority_value(key, value):
    """binding에 넣을 인증 주체 값: URL은 https origin(base_url은 경로 포함), CA PEM은 SHA-256, 그 밖은 그대로"""
    if not isinstance(value, str):
        raise SealedSecretError("CREDENTIAL_AUTHORITY_INVALID")
    if key in _URL_KEYS and ("://" in value or key == "host"):
        parts = urlsplit(value if "://" in value else "https://" + value)
        if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment:
            raise SealedSecretError("CREDENTIAL_AUTHORITY_INVALID")
        port = parts.port
        host = parts.hostname.lower()
        if ":" in host:
            host = "[" + host + "]"
        authority = host + (f":{port}" if port and port != 443 else "")
        # host 필드는 origin이고, base_url은 API 접두사 경로를 일부러 포함할 수 있다
        return urlunsplit(("https", authority, parts.path.rstrip("/"), "", ""))
    # 인증서 신뢰는 인증 주체에 속하지만 긴 PEM을 헤더에 넣지 않는다
    if key == "tls_ca_pem":
        return "sha256:" + hashlib.sha256(value.encode()).hexdigest()
    return value


def credential_binding(provider, target, *, purposes=(), auth_method=""):
    """
    바뀌지 않는 인증 맥락(바뀔 수 있는 수집 선택은 넣지 않는다)

    맥락 필드는 기존 SaaS·클라우드 descriptor에서 온다. API와 작업자는 봉투의 인증되지 않은 헤더가 아니라 자기의 현재
    연결에서 이것을 만들어야 한다. 하위 작업도 소유 연결의 목적지를 그대로 지켜야 한다.

    Args:
        provider: SaaS·클라우드
        target: 연결 대상
        purposes: 용도 (binding에 넣지 않는다)
        auth_method: 인증 방식 id

    Returns:
        dict: {"purpose": "collector", "provider", "authority"}, 인증 방식이 없으면 SealedSecretError
    """
    from cremore.engine.onboarding import connection_catalog_engine as catalog

    descriptor = catalog.descriptor(provider)
    methods = descriptor["auth_methods"]
    method = next((item for item in methods if item["id"] == auth_method), None)
    if method is None:
        raise SealedSecretError("CREDENTIAL_AUTH_METHOD_INVALID")
    context = (method.get("auth_first") or {}).get("context")
    if context is None:
        # 예전 방식에는 auth-first 흐름이 없지만 URL 대상 필드가 여전히 목적지를 고정한다
        context = [field["name"] for field in descriptor.get("target", []) if field.get("kind") == "url"]
        context += [key for key in ("tenant", "realm", "namespace") if key in target]
    # 목록 칸은 인증 단계에서 받아도 수집 선택이다 — 인증 주체에 넣지 않는다
    selections = {field["name"] for field in descriptor.get("target", []) if field.get("kind") == "list"}
    authority = {key: _authority_value(key, target[key]) for key in sorted(set(context) - selections)
                 if target.get(key) not in (None, "")}
    if provider == "github":
        authority.setdefault("host", GITHUB_WEB_URL)
        # 엔터프라이즈 App은 엔터프라이즈에 묶인다: 그 아래 조직 루트마다 같은 자격이라 조직은 인증 주체가 아니다
        # (조직 App만 조직에 묶인다 — github onboarding_engine.auth_context와 같은 규칙)
        if authority.get("enterprise"):
            authority.pop("organization", None)
    return {"purpose": "collector", "provider": provider, "authority": authority}


def binding_for_record(record):
    """
    연결 기록 하나의 binding(하위 루트도 소유 연결과 같은 인증 목적지·신뢰 설정이어야 한다)

    Args:
        record: SaaS·클라우드 연결 기록 (provider·target·purposes·auth_method)

    Returns:
        dict: credential_binding의 결과, 루트가 다른 주체를 가리키면 SealedSecretError(CREDENTIAL_AUTHORITY_MISMATCH)
    """
    from cremore.engine.onboarding.target_engine import records_of

    purposes = record.get("purposes") or []
    target = record.get("target") or {}
    binding = credential_binding(record["provider"], target, purposes=purposes, auth_method=record["auth_method"])
    if "version" in target:
        # 루트는 수집 범위를 좁힐 수 있지만 자격증명은 소유 연결의 인증 목적지와 신뢰 설정을 지켜야 한다
        for root in records_of({**record, "target": target, "purposes": record.get("purposes") or []}):
            if credential_binding(record["provider"], root["target"], purposes=purposes,
                                  auth_method=record["auth_method"]) != binding:
                raise SealedSecretError("CREDENTIAL_AUTHORITY_MISMATCH")
    return binding


def seal_credential(settings, fields, binding):
    """
    연결 자격증명을 설치에 맞는 키로 봉인

    Args:
        settings: 설정
        fields: 봉인할 값 묶음
        binding: credential_binding의 결과 (격리 배포에서 필요)

    Returns:
        str: 봉인 참조
    """
    from cremore.engine.secretstore.sealing_engine import seal_fields

    return seal_fields(credential_sealing_keys(settings), fields, binding=binding)


def validate_process_keys(settings, process_role):
    """
    격리 배포에서 프로세스 역할에 맞는 키만 가졌는지 시작할 때 확인(설정 생성은 키 파일을 읽지 않는다)

    API·control·SIEM은 연결 개인키를 가질 수 없고, 수집기는 CONTROL_SEALING_KEY를 가질 수 없으며 자기 역할의 모든
    묶음을 현재 개인키로 열 수 있어야 한다.

    Args:
        settings: 설정
        process_role: api·control·collector·siem
    """
    if not settings.isolated_deployment:
        return
    validate_sealing(settings)
    if process_role not in ("api", "control", "collector", "siem"):
        raise ValueError("ISOLATED_PROCESS_ROLE_REQUIRED")
    if process_role in ("api", "control", "siem") and settings.sealing_private_keys_file:
        raise ValueError("CONTROL_PROCESS_CANNOT_HOLD_CONNECTOR_PRIVATE_KEYS")
    if process_role == "collector" and settings.control_sealing_key:
        raise ValueError("CONNECTOR_WORKER_CANNOT_HOLD_CONTROL_SEALING_KEY")
    if process_role in ("api", "control") and not settings.control_sealing_key:
        raise ValueError("CONTROL_SEALING_KEY_REQUIRED")
    ring = credential_sealing_keys(settings)
    if process_role == "collector":
        if not ring.private:
            raise ValueError("CONNECTOR_PRIVATE_KEY_REQUIRED")
        if any(json.loads(ring.key_bindings[kid])["purpose"] != process_role for kid in ring.private):
            raise ValueError("CONNECTOR_PRIVATE_KEY_ROLE_MISMATCH")
        if any(ring.recipients[ring.key_bindings[kid]][0] not in ring.private for kid in ring.private):
            raise ValueError("CONNECTOR_CURRENT_PRIVATE_KEY_REQUIRED")
        # 대기열은 인증 주체 묶음이 아니라 실행 역할로 작업을 나눈다. 역할 작업자는 모든 묶음의 새 작업을 열 수 있어야 한다.
        if any(ids[0] not in ring.private for binding, ids in ring.recipients.items()
               if json.loads(binding)["purpose"] == process_role):
            raise ValueError("CONNECTOR_ROLE_PRIVATE_KEY_SET_INCOMPLETE")

"""
GCP 발급 목록 항목과 노출의 정확한 연결(cremore.engine.coverage.issuer_link_engine의 SaaS·클라우드 links 모듈)

1. 수집한 사용자 관리 키의 공개키 지문(SPKI SHA-256)만 그 키를 가리킨다. 노출된 JSON 키의 개인키에서 계산한 공개키 지문과 같으면
   같은 키다(탐지가 남긴 links — 노출 쪽은 이 모듈이 더할 것이 없다)
2. 키 ID(JSON의 private_key_id)는 글에 적힌 값일 뿐이라 키로 쓰지 않는다
"""

from __future__ import annotations

import re

from cremore.engine.coverage.fact_tree_engine import unpack_facts
from cremore.engine.coverage.issuer_link_engine import public_key

ORIGIN = "https://googleapis.com"


def exposure_links(credential, metadata):
    """노출 자신의 근거에서 더할 키: 없다(탐지가 남긴 공개키 지문이 그대로 쓰인다)"""
    return ()


def entity_links(entity):
    """
    발급 목록 항목(사용자 관리 키)의 공개키 키

    Args:
        entity: metadata entity 행

    Yields:
        str: 'public:spki-sha256:<값>'
    """
    if entity.get("provider") != "gcp" or entity.get("origin") != ORIGIN or entity.get("object_kind") != "credential":
        return
    facts = unpack_facts((entity.get("summary") or {}).get("facts") or [])
    if (facts.get("key_type") != "service_account_user_managed_key"
            or entity.get("object_id") != f"serviceAccountKey:{facts.get('service_account_email')}:{facts.get('key_id')}"):
        return
    digest = facts.get("spki_sha256")
    if isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest):
        yield public_key("spki-sha256", digest)

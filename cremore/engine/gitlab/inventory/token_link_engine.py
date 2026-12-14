"""
GitLab 발급 목록 항목과 노출의 정확한 연결(cremore.engine.coverage.issuer_link_engine의 SaaS·클라우드 links 모듈)

찾은 액세스 토큰을 그 GitLab에 확인하면(``GET /api/v4/personal_access_tokens/self``) 토큰 자신의 ID가 온다. 그룹·프로젝트
액세스 토큰과 회사 계정의 개인 액세스 토큰은 GitLab의 같은 토큰 표에 있어, 같은 GitLab의 발급 목록 ``token:<ID>`` 항목과
ID가 같으면 같은 토큰이다. 배포 토큰은 ID 공간이 달라 잇지 않는다.
"""

from __future__ import annotations

import re

from cremore.engine.gitlab.address_engine import ADDRESS_RE

BASIS = "GITLAB_VERIFIED_TOKEN_ID"
_ID = re.compile(r"[1-9][0-9]{0,18}")


def _key(origin, token_id):
    """한 GitLab의 액세스 토큰 하나를 가리키는 키(주소는 포트·하위 경로까지 — 회사 GitLab 주소 꼴), 모양이 틀리면 None"""
    host = origin.removeprefix("https://") if isinstance(origin, str) else ""
    if not ADDRESS_RE.fullmatch(host) or not isinstance(token_id, str) or not _ID.fullmatch(token_id):
        return None
    return f"gitlab:token:https://{host}:{token_id}"


def exposure_links(credential, metadata):
    """
    찾은 토큰의 확인 응답이 알려 준 토큰 ID의 키

    Args:
        credential: 노출 자격증명 (쓰지 않는다 — 토큰 ID는 확인 응답에만 있다)
        metadata: 노출의 metadata (verification_state·verification_host·verification_token_id, GitLab 확인만 남긴다)

    Yields:
        tuple[str, str]: (키, BASIS)
    """
    if metadata.get("verification_owner_kind") != "gitlab_user" or metadata.get("verification_state") not in (
            "verified", "restricted", "expired"):
        return
    key = _key("https://" + str(metadata.get("verification_host") or ""), metadata.get("verification_token_id"))
    if key:
        yield key, BASIS


def entity_links(entity):
    """
    발급 목록 항목(액세스 토큰)의 키

    Args:
        entity: metadata entity 행

    Yields:
        str: 'gitlab:token:{origin}:{토큰 ID}'
    """
    object_id = str(entity.get("object_id") or "")
    if entity.get("provider") != "gitlab" or entity.get("object_kind") != "credential" or not object_id.startswith("token:"):
        return
    key = _key(entity.get("origin"), object_id.removeprefix("token:"))
    if key:
        yield key

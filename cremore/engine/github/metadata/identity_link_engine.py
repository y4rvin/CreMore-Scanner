"""GitHub 발급 목록의 정확한 공개키·토큰 신원 연결 (App ID는 키 ID가 아니다)"""

import base64
import binascii
import datetime as _dt
import logging
import re

from cremore.engine.coverage.fact_tree_engine import unpack_facts
from cremore.engine.github.host_engine import normalize_host, web_base
from cremore.engine.github.metadata.projection_engine import user_login
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# stateless 설치 토큰(ghs_APPID_JWT)을 읽는 탐지 규칙. 탐지 엔진은 APPID 부분만 남긴다
INSTALLATION_TOKEN_RULE = "github-installation-token-stateless-v1"
_APP_ID = re.compile(r"[1-9][0-9]{0,19}")
# GitHub "Check a token"이 답한 토큰 종류마다 (접두사, 짧은 종류 이름, 발급 목록이 부르는 이름)
TOKEN_FAMILIES = {"oauth_app_user_token": ("gho_", "oauth", "OAuth app token"),
                  "github_app_user_token": ("ghu_", "app_user", "GitHub app token")}
# 검증 응답의 주인·만료로 발급 목록 행을 잇는 토큰 종류(탐지의 github_token_family = 발급 목록의 credential_type).
# 둘 다 사람이 만든 PAT라 만료가 만든 시각 기준 초 단위로 정해진다
OWNER_EXPIRY_FAMILIES = frozenset({"fine_grained_pat", "classic_pat"})
OWNER_EXPIRY_BASIS = "GITHUB_VERIFIED_OWNER_EXPIRY"


def _is_login(value):
    """사용자 로그인인지 (관리형 사용자의 "IDP-USERNAME_SHORT-CODE" 포함)"""
    try:
        return bool(user_login(value))
    except ValueError:
        logger.debug("_is_login: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return False




def authenticated_apps(credential, exposures):
    """
    인증 근거로 확인한 App 좌표 (키 신원이 아니다)

    Args:
        credential: 노출 자격증명 (PRIVATE_KEY만 본다)
        exposures: 그 자격증명의 노출 목록 (verification_* metadata)

    Returns:
        set: (웹 origin, 'app:{App ID}') 집합
    """
    if credential.credential_type != "PRIVATE_KEY":
        return set()
    result = set()
    for exposure in exposures:
        metadata = exposure.metadata or {}
        app_id = str(metadata.get("verification_app_id") or "")
        if (metadata.get("verification_state") != "verified"
                or metadata.get("verification_app_association_basis") != "GITHUB_APP_AUTHENTICATION"
                or not metadata.get("verification_host") or not re.fullmatch(r"[1-9][0-9]{0,19}", app_id)):
            continue
        try:
            result.add((web_base(metadata["verification_host"]), "app:" + app_id))
        except (ValueError, TypeError) as exc:
            logger.debug("authenticated_apps: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            continue
    return result


def _origin(value):
    """호스트 값의 웹 origin (형식이 아니면 None)"""
    try:
        return web_base(value) if isinstance(value, str) and value else None
    except ValueError:
        logger.debug("_origin: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None


def _facts(entity):
    """저장된 엔티티 요약의 fact를 풀어 dict로"""
    try:
        return unpack_facts((entity.get("summary") or {}).get("facts") or [])
    except (KeyError, TypeError, AttributeError):  # 형식이 틀린 저장 행은 아무것도 가리키지 않는다
        logger.debug("_facts: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return {}


def _token_check(metadata):
    """GitHub "Check a token"이 발견한 토큰에 대해 답한 것: (origin, 종류, 로그인, 토큰 ID, client ID), 아니면 None"""
    family = TOKEN_FAMILIES.get(metadata.get("verification_issuer_lookup_type"))
    origin = _origin(metadata.get("verification_issuer_lookup_origin"))
    login = metadata.get("verification_issuer_lookup_login")
    token_id = str(metadata.get("verification_issuer_lookup_object_id") or "")
    if (family and origin and metadata.get("verification_issuer_lookup_status") == "IDENTIFIED"
            and metadata.get("verification_issuer_lookup_binding") == "TOKEN_ID"
            and _is_login(login) and _APP_ID.fullmatch(token_id)):
        return origin, family[1], login.lower(), token_id, metadata.get("verification_issuer_lookup_client_id")
    return None


def _installation_app(entity, app_id):
    """stateless 토큰을 발급하는 GitHub에서 수집한 App, 또는 그 App의 설치·발급 principal인지"""
    origin = _origin(entity.get("origin"))
    host = normalize_host(origin) if origin else None
    # "GitHub Enterprise Server isn't impacted by this change": github.com과 GHE.com만 이 토큰을 발급한다
    if host is None or host and not host.endswith(".ghe.com"):
        return False
    if entity.get("object_kind") == "context":
        return entity.get("object_id") == "app:" + app_id
    return (entity.get("object_kind") in ("installation", "principal")
            and str(_facts(entity).get("app_id", "")) == app_id)


def app_association_entity(entity):
    """App·설치·사용자 관계를 가질 수 있는 인벤토리 행인지. 실제 판정은 app_association이 한다."""
    kind = entity.get("object_kind")
    return entity.get("provider") == "github" and (
        kind in ("installation", "principal")
        or kind == "context" and str(entity.get("object_id", "")).startswith("app:"))


def app_association_evidence(credential, exposures):
    """관계 판정에 필요한 근거가 하나라도 저장됐는지. 형식·호스트 검사는 기존 판정이 맡는다."""
    metadata = ((exposure.metadata or {}) for exposure in exposures)
    if credential.credential_type == "PRIVATE_KEY":
        return any(item.get("verification_app_association_basis") == "GITHUB_APP_AUTHENTICATION" for item in metadata)
    return credential.credential_type == "GITHUB_TOKEN" and any(
        item.get("catalog_id") == INSTALLATION_TOKEN_RULE
        or item.get("verification_issuer_lookup_status") == "IDENTIFIED" for item in metadata)


def app_association(entity, credential, exposures):
    """
    키나 토큰이 App 하나나 사용자 하나와 관련 있는지 (발급 자격증명의 신원이 아니다)

    Args:
        entity: 저장된 GitHub 엔티티 행
        credential: 노출 자격증명 (PRIVATE_KEY 또는 GITHUB_TOKEN)
        exposures: 그 자격증명의 노출 목록

    Returns:
        dict | None: relation·match_basis(·reason), 관련이 없으면 None
    """
    if entity.get("provider") != "github":
        return None
    if credential.credential_type == "PRIVATE_KEY":
        if (entity.get("object_kind") == "context"
                and (entity.get("origin"), entity.get("object_id")) in authenticated_apps(credential, exposures)):
            return {"relation": "app_association", "match_basis": "GITHUB_APP_AUTHENTICATION"}
        # 운영자가 넣던 App 키 지문(OPERATOR_DECLARED)은 지운 기능이다. 이전 수집이 남긴 지문은 연결에 쓰지 않는다
        return None
    if credential.credential_type != "GITHUB_TOKEN":
        return None
    for exposure in exposures:
        metadata = exposure.metadata or {}
        private = metadata.get("issuer_comparison") or {}
        app_id = private.get("github_installation_app_id")
        if (metadata.get("catalog_id") == INSTALLATION_TOKEN_RULE and isinstance(app_id, str)
                and _APP_ID.fullmatch(app_id) and _installation_app(entity, app_id)):
            return {"relation": "app_association", "match_basis": "GITHUB_INSTALLATION_TOKEN_APP_ID",
                    "reason": "APP_ID_READ_FROM_TOKEN_TEXT_NOT_VERIFIED"}
        checked = _token_check(metadata)
        if checked is None or _origin(entity.get("origin")) != checked[0]:
            continue
        if (entity.get("object_kind") == "context" and str(entity.get("object_id", "")).startswith("app:")
                and isinstance(checked[4], str) and checked[4] and _facts(entity).get("client_id") == checked[4]):
            return {"relation": "app_association", "match_basis": "GITHUB_TOKEN_CHECK_APP"}
        if (entity.get("object_kind") == "principal"
                and str(entity.get("object_id", "")).lower() == "principal:" + checked[2]):
            return {"relation": "resource_association", "match_basis": "GITHUB_TOKEN_CHECK_USER"}
    return None


def _owner_expiry_key(origin, family, owner_id, expires_at):
    """
    PAT 하나를 가리키는 (주인 ID, 만료 초) 키, 근거가 모자라면 None

    Args:
        origin: 그 GitHub의 웹 origin 값이나 호스트 이름표
        family: 토큰 종류 (OWNER_EXPIRY_FAMILIES)
        owner_id: GitHub 사용자 숫자 ID
        expires_at: 만료 시각 ISO 8601 (시간대 포함)

    Returns:
        str | None: 'github:owner-expiry:{origin}:{종류}:{주인 ID}:{만료 epoch 초}'
    """
    origin = _origin(origin)
    owner = str(owner_id) if isinstance(owner_id, int | str) and not isinstance(owner_id, bool) else ""
    if not origin or family not in OWNER_EXPIRY_FAMILIES or not _APP_ID.fullmatch(owner) or not isinstance(expires_at, str):
        return None
    try:
        expires = _dt.datetime.fromisoformat(expires_at)
    except ValueError:
        logger.debug("_owner_expiry_key: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None
    if expires.tzinfo is None:  # 시간대 없는 시각은 어느 초인지 모른다
        return None
    return f"github:owner-expiry:{origin}:{family}:{owner}:{int(expires.timestamp())}"


def exposure_links(credential, metadata):
    """
    검증 응답이 알려 준 주인·만료로 PAT 하나를 가리키는 키

    Check a token의 Authorization.id에는 API 사이에 쓰는, 문서화된 자격증명 ID 이름공간이 없고, PAT에는 자기 ID를
    알려 주는 API가 없다. 대신 발견한 토큰으로 부른 /user 응답이 그 토큰의 주인(사용자 ID)과 만료 시각(초 단위
    GitHub-Authentication-Token-Expiration)을 알려 준다. 발급 목록도 같은 PAT에 대해 주인 ID와 만료 시각을 준다.

    한계: 값 일치가 아니라 주인·만료 일치다. 같은 사람이 같은 초에 만료되는 같은 종류 PAT를 둘 만들면 구분하지 못한다
    (만료는 만든 시각 기준이라 사실상 일어나지 않는다). 만료 없는 PAT는 키를 만들지 않는다.

    Args:
        credential: 노출 자격증명 (GITHUB_TOKEN만 본다)
        metadata: 노출의 metadata (verification_* 결과와 탐지의 issuer_comparison.github_token_family)

    Yields:
        tuple[str, str]: (키, OWNER_EXPIRY_BASIS)
    """
    if credential.credential_type != "GITHUB_TOKEN" or metadata.get("verification_state") not in ("verified", "restricted"):
        return
    family = (metadata.get("issuer_comparison") or {}).get("github_token_family")
    key = _owner_expiry_key(metadata.get("verification_host"), family,
                            metadata.get("verification_owner_id"), metadata.get("verification_expires_at"))
    if key:
        yield key, OWNER_EXPIRY_BASIS


def entity_links(entity):
    """
    GitHub 엔티티가 가리키는 키: 공개키의 SHA256 지문, PAT의 주인·만료

    Args:
        entity: 저장된 GitHub 엔티티 행

    Returns:
        Iterator[str]: 'public:ssh-sha256:{지문}' 또는 'github:owner-expiry:…'(exposure_links와 같은 모양)
    """
    if entity.get("provider") != "github":
        return
    if entity.get("object_kind") == "credential":
        facts = _facts(entity)
        if key := _owner_expiry_key(entity.get("origin"), facts.get("credential_type"),
                                    facts.get("owner_id"), facts.get("expires_at")):
            yield key
        return
    if entity.get("object_kind") != "public_key":
        return
    summary = entity.get("summary") or {}
    kinds = [fact for fact in summary.get("facts", []) if fact.get("name") == "credential_type"]
    if len(kinds) != 1 or kinds[0].get("state") != "PRESENT":
        return
    facts = [fact for fact in summary.get("facts", []) if fact.get("name") == "fingerprint"]
    if len(facts) != 1 or facts[0].get("state") != "PRESENT" or facts[0].get("children"):
        return
    value = facts[0].get("value")
    if kinds[0].get("value") not in {"SSH key", "ssh_key", "Deploy key", "SSH signing key"}:
        return
    if not isinstance(value, str) or not value.startswith("SHA256:"):
        return
    value = value[7:].rstrip("=")
    try:
        raw = base64.b64decode(value + "=", validate=True)
        if len(raw) == 32 and base64.b64encode(raw).decode().rstrip("=") == value:
            yield "public:ssh-sha256:" + value
    except (ValueError, binascii.Error):
        logger.debug("entity_links: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return

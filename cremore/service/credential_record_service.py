"""
대시보드의 자격증명 목록: 노출로 발견한 자격증명과 발급처가 목록에 올린 자격증명 전부

자격증명 하나에 한 행이며 CreMore가 이미 가진 것을 이어 붙인다. 여기서는 SaaS·클라우드를 부르거나 비밀을 읽지 않는다.
1. 발급·사용·노출 비교 보고서(cremore.engine.coverage.vault_correlation_engine.report)를 출처별로 나눈다
2. 발견 행: 노출된 자격증명과 위치·검증·처리 상태·검토·담당자(present_finding), 분석가가 더한 것
   (태그·검토 단계·조치 단계·담당자 연락)
3. 발급 목록 행(schema 2 메타데이터 수집): 발급·노출 비교 근거(키를 건 값 지문, GitHub 토큰 다이제스트, 발급
   연결 키)로 같은 자격증명의 발견 행에 합친다. 노출되지 않은 자격증명은 따로 행이 된다
    3-1. GitHub 스냅샷 관측은 이어지는 발견 행에만 합치고, GitHub secret scanning 경고를 관계로 붙인다
4. AWS 발급 행(schema 1 IAM·CloudTrail 수집): 접근 키 ID로 합치고, STS 세션·서비스 리소스·소유자 조회·SES SMTP
   파생을 붙인다. 이어지지 않은 공개 키는 뺀다
5. 행마다 검증 뒤에 발급처가 끝났다고 알렸거나 기록된 만료가 지난 활성 검증을 고친다

발급처 사실은 SaaS·클라우드에 소유자 모듈이 있으면 그것에서(서비스 쪽 이름), 없으면 알려진 메타데이터 컨테이너의
선언한 칸에서 읽는다.
"""

from __future__ import annotations

import logging

from cremore.engine.github.metadata.credential_correlation_engine import (
    fine_grained_pat_parents,
    github_sso_inventory_evidence,
    pat_inventory_scope,
    pat_observation_groups,
)
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

import datetime as _dt
import hashlib
import re
import threading
import time
from collections import Counter
from importlib import import_module

from cremore.config import (
    CREDENTIAL_RECORDS_CACHE_SECONDS,
)
from cremore.engine.coverage import issuer_link_engine as issuer_links
from cremore.engine.coverage.coverage_model import (
    AWS_PUBLIC_KEY_TYPES,
    AWS_RESOURCE_TYPES,
    AWS_VALUE_TYPES,
    SCHEME,
    digest,
)
from cremore.engine.coverage.fact_tree_engine import unpack_facts
from cremore.engine.detection.custom_rule_engine import rule_credential_type
from cremore.engine.onboarding.connection_catalog_engine import inventory_type
from cremore.engine.risk.verification_record_engine import timestamp
from cremore.engine.slack.presentation_engine import exposure_view as slack_exposure_view
from cremore.engine.store.annotation_store import AnnotationStore
from cremore.service.credential_governance_service import later_issuer_end
from cremore.service.detection_catalog_service import category, kind, kind_of
from cremore.service.finding_evidence_service import (
    gitlab_paths,
    merged_locations,
    removal_pending,
    source_location,
)
from cremore.service.finding_view_service import present_finding
from cremore.service.usage_source_service import recent_sources
from cremore.utils.time_format import isoformat

# 행 하나에 싣는 노출 위치 수
MAX_LOCATIONS = 10
# 위치가 상한에 잘린 행에만 싣는, 가장 최근에 발견한 지금 위치 수(노출 현황 최근 발견 줄 수와 같다)
LATEST_LOCATIONS = 6
# 행 하나에 싣는 권한 범위 수
MAX_SCOPES = 50
_STATUS = {"OPEN": "pending", "RESOLVED": "done", "FALSE_POSITIVE": "fp", "IGNORED": "ignored"}
# 조치 탭에서 시작한 것으로 보는 단계 상태(진행 중·완료). 시작 전·해당 없음은 아니다
_STEP_STARTED = frozenset({"progress", "done"})
_RISK = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "info"}
_VERIFIED = {"VERIFIED_ACTIVE": "active", "VERIFIED_INACTIVE": "failed", "VERIFIED_EXPIRED": "expired"}
_CREDENTIAL_STATUS = {"Active": "active", "Inactive": "inactive", "Revoked": "revoked", "Expired": "expired"}
_ISSUED_STATE = {"ACTIVE": "active", "INACTIVE": "inactive", "DISABLED": "inactive", "EXPIRED": "expired",
                 "REVOKED": "revoked", "DELETED": "revoked"}
_VISIBILITY = {"public": "public", "internal": "internal", "private": "private", "org": "org",
               "organization": "org", "workspace": "org"}


def _visibility(meta) -> str:
    """노출 위치의 공개 범위: 수집기가 자세히 남긴 visibility(GitLab private·org·public), 없으면 위험 판단의 exposure"""
    meta = meta or {}
    return _VISIBILITY.get(str(meta.get("visibility") or meta.get("exposure") or "").lower(), "unknown")


_TYPE_BY_PREFIX = (("fgpat:", "GITHUB_FINE_GRAINED_PAT"), ("sso:", "GITHUB_SSO_AUTHORIZED_CREDENTIAL"),
                   ("deployKey:", "GITHUB_DEPLOY_KEY"))
# GitHub의 credential-authorizations 목록(REST "List SAML SSO authorizations")이 주는 credential_type 값
_GITHUB_SSO_TYPES = {"personal access token": "GITHUB_CLASSIC_PAT", "SSH key": "GITHUB_SSH_KEY",
                     "OAuth app token": "GITHUB_OAUTH_TOKEN", "GitHub app token": "GITHUB_APP_USER_TOKEN"}
# 탐지기가 토큰이 주장하는 서명 키 ID만 남기는 미리 서명된 SigV4 bearer 토큰
_SIGV4_TYPES = ("AWS_CLAUDE_PLATFORM_SHORT_TERM_API_KEY", "AWS_RDS_AUTH_TOKEN", "AWS_S3_PRESIGNED_URL",
                "AWS_EKS_AUTH_TOKEN")
# STS 임시 자격증명의 최대 유효 시간(GetSessionToken·GetFederationToken 36시간)보다 넉넉하게: 이보다 먼저 발급한 세션은
# 이미 끝났다
_SESSION_LOOKBACK = _dt.timedelta(hours=48)
# ID가 여러 서비스에서 오는 AWS 발급 행: IAM 키 ID와 따로 두고 유형으로도 구분한다
_AWS_RESOURCE_ROWS = frozenset(AWS_RESOURCE_TYPES)
# 여러 SaaS·클라우드가 같은 사실에 쓰는 칸 이름 (가장 구체적인 것부터)
_FIELDS = {
    "name": ("token_name", "name", "display_name", "displayName", "label", "title", "authorized_credential_title",
             "authorized_credential_note", "clientName", "user_programmatic_access_name"),
    # GitHub의 access_granted_at(세분화 PAT의 조직 허용)과 credential_authorized_at(SAML SSO 허가)은 조직이
    # 자격증명을 허용한 시각이지 만든 시각이 아니어서 넣지 않는다
    "created": ("created_at", "createdAt", "token_created_at", "created", "created_on",
                "valid_after_time", "added_on", "issued_at"),
    "expires": ("expires_at", "expiresAt", "token_expires_at", "authorized_credential_expires_at", "valid_before_time",
                "expiry", "expires", "expires_on", "token_expiration"),
    "last_used": ("last_used_at", "token_last_used_at", "lastActiveAt", "last_active_at", "lastAccess", "last_used",
                  "lastUsed", "credential_accessed_at", "last_accessed_at", "last_active"),
    "issuer": ("owner", "owner_id", "login", "username", "service_account_email", "serviceAccount", "authorized_user",
               "user.name", "serviceAccount.name", "user.id", "serviceAccount.id"),
    "creator": ("created_by", "createdBy", "creator", "added_by", "created_by_user_id", "createdByUser",
                "createdBy.name", "createdBy.id"),
    "scopes": ("scopes", "token_scopes", "granular_scopes"),
}
# 이름에 이 낱말이 있거나 이 범위면 쓰기 권한으로 본다
_WRITE_WORDS = ("write", "admin", "delete", "manage", "full", "owner", "sudo", "push")
_WRITE_SCOPES = {"repo", "workflow"}


def _lookup(tree, names, *, skip_null=False):
    """
    선언한 사실 경로를 읽고, 그다음 알려진 메타데이터 컨테이너를 읽어 (찾았는지, 값)을 돌려준다 (하위 리소스는 읽지 않는다)

    원래의 null은 찾은 값으로 알린다(이름을 읽을 때처럼 skip_null이면 건너뛴다). 정규화된 null과 present·{status, value}
    포장은 값이 아니다. ``fields`` 배열은 칸 목록이지 하위 리소스 목록이 아니다.
    """
    observation = tree.get("observation")
    containers = [tree, tree.get("metadata"), observation.get("metadata") if isinstance(observation, dict) else None]
    for node in containers:
        if not isinstance(node, dict):
            continue
        for name in names:
            value = node
            for part in name.split(".") if name not in node else (name,):
                if not isinstance(value, dict) or part not in value:
                    break
                value = value[part]
            else:
                if skip_null and value is None:
                    continue
                if (value != "present" and not (
                        isinstance(value, dict) and ("status" in value or "state" in value) and "value" in value)):
                    return True, value
        fields = node.get("fields")
        if not isinstance(fields, list):
            continue
        for name in names:
            for field in fields:
                if not isinstance(field, dict) or field.get("name") != name:
                    continue
                metadata = field.get("metadata")
                if (isinstance(metadata, dict) and metadata.get("state") == "present"
                        and metadata.get("value") != "present" and not (skip_null and metadata.get("value") is None)):
                    return True, metadata.get("value")
    return False, None


def _when(value, *, end_of_day=False):
    """SaaS·클라우드의 ISO 문자열이나 epoch 숫자(초·밀리초)에서 ISO 시각, 그 밖에는 None"""
    if isinstance(value, int | float) and not isinstance(value, bool):
        try:
            return _dt.datetime.fromtimestamp(value / 1000 if value > 10**11 else value, _dt.UTC).isoformat()
        except (OverflowError, OSError, ValueError):
            logger.debug("_when: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            return None
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        parsed = _dt.datetime.fromisoformat(text)
    except ValueError:
        logger.debug("_when: handled with a fallback", exc_info=True, extra=STACK_ONLY)
        return None
    if len(text) == 10 and end_of_day:  # 날짜만 있으면 그날 끝까지 유효하다
        parsed = parsed.replace(hour=23, minute=59, second=59)
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=_dt.UTC)).isoformat()


def _label(value):
    """사람·주체를 나타내는 값에서 표시 이름 하나 (200자까지, 없으면 None)"""
    if isinstance(value, dict):
        profile = value.get("profile") if isinstance(value.get("profile"), dict) else {}
        value = (value.get("login") or value.get("username") or value.get("name") or profile.get("username")
                 or value.get("email") or value.get("display_name") or value.get("id"))
    return str(value)[:200] if isinstance(value, str | int) and not isinstance(value, bool) and value != "" else None


def _writes(name: str) -> bool | None:
    """권한 이름이 쓰기 권한인지 (모르면 None)"""
    # 어디에 걸린 권한인지 붙은 이름("<역할> · <리소스>")은 권한 부분만 보고 판단한다
    name = name.split(" · ", 1)[0].rsplit(": ", 1)[-1]
    lowered = name.lower()
    if lowered in _WRITE_SCOPES or any(word in lowered for word in _WRITE_WORDS):
        return True
    if "read" in lowered or lowered.endswith(":view"):
        return False
    return None


def _scopes(names, provider=None) -> list[dict] | None:
    names = [str(n)[:256] for n in dict.fromkeys(names) if isinstance(n, str) and n][:MAX_SCOPES]
    return [{"name": name, "write": True if provider == "gitlab" and name.lower() == "api" else _writes(name)} for name in names] or None


def _permission_names(summary) -> list[str]:
    """요약의 허용(ALLOW) 권한을 범위 이름 목록으로 (권한은 '이름:동작')"""
    out = []
    for permission in summary.get("permissions") or []:
        if permission.get("effect") != "ALLOW":
            continue  # 거부·알 수 없는 허용은 토큰 범위나 쓸 수 있는 권한이 아니다
        if permission.get("kind") in ("scope", "role"):
            out.append(permission["name"])
        elif permission.get("kind") == "permission":
            actions = [a for a in permission.get("actions") or [] if isinstance(a, str)]
            out.extend([f"{permission['name']}:{a}" for a in actions] or [permission["name"]])
    return out


def search_records(result: dict, q: str, types: list[str], limit: int) -> dict:
    """검색 창에 표시할 행만 반환한다. 검색 대상은 화면이 보여주는 자격증명과 노출 요약이다."""
    term, type_ids = q.casefold().strip(), set(types)
    def rank(row):
        name = (row.get("name") or "").casefold()
        if name.startswith(term):
            return 3
        if term in name:
            return 2
        owner, issuer = row.get("owner") or {}, row.get("issuer") or {}
        fields = [row.get("hint"), row.get("credential_type"), row.get("provider"),
                  owner.get("name"), owner.get("team"), issuer.get("name"), *(row.get("tags") or [])]
        for exposure in row.get("exposures") or []:
            fields.extend([exposure.get("resource_name"), exposure.get("location")])
        return int(row.get("credential_type") in type_ids or any(term in str(value).casefold() for value in fields if value))
    matched = [(rank(row), row) for row in result["items"]]
    matches = [row for score, row in sorted(matched, key=lambda item: -item[0]) if score]
    return {**result, "items": matches[:limit], "total": len(matches)}


def page_records(result: dict, offset: int, limit: int) -> dict:
    """
    목록 한 쪽: offset번째부터 limit개와 다음 쪽 커서. total·complete·coverage·generated_at은 목록 전체의 값이다

    한계: 커서는 목록 안의 자리라 쪽 사이에 목록을 다시 계산하면(캐시 CREDENTIAL_RECORDS_CACHE_SECONDS) 행이 밀린다 — 받는 쪽이
    쪽마다 generated_at이 같은지 보고 다르면 처음부터 다시 읽는다. 계산 결과를 커서마다 붙잡아 두지 않는다

    Returns:
        dict: build와 같은 모양에 items는 그 쪽, next_cursor(다음 쪽의 시작, 마지막 쪽이면 None)
    """
    end = offset + limit
    return {**result, "items": result["items"][offset:end], "next_cursor": str(end) if end < len(result["items"]) else None}


def _expiry(expires_at, known: bool) -> str:
    return "date" if expires_at else "none" if known else "unknown"


def _compatible(match, contract, key_id) -> bool:
    """값 일치 근거가 지금의 지문 키·탐지 정책으로 만든 자격증명 근거인지"""
    return (bool(key_id) and match.get("key_id") == key_id and match.get("material_kind") == "credential"
            and all(match.get(name) == contract[name] for name in ("engine_digest", "policy_digest")))


class _Index:
    """발급 자격증명이 같은 자격증명을 가리킬 수 있는 근거마다 모은 발견 행"""

    def __init__(self, contract, key_id):
        self.contract, self.key_id = contract, key_id
        self.value, self.digest, self.aws, self.links = {}, {}, {}, {}
        self.bases, self.relations = {}, []
        self.bedrock_signers = {}
        # Bedrock 외의 미리 서명된 SigV4 토큰(Claude Platform·RDS·S3·EKS): 토큰마다 주장하는 키
        self.sigv4_signers = {}
        # 노출된 SES SMTP 자격증명을 사용자 이름(IAM 접근 키 ID, AKIA만)으로
        self.ses = {}
        self.bridge_metadata, self.bridge_index, self.bridge_events = [], {}, {}
        self.exposure_records = []
        self.value_context = {}
        # IAM 서비스 전용 자격과 이을 발견 행: (서비스, 서비스 사용자 이름)·별칭 지문
        self.service_users, self.service_aliases = {}, {}
        # GitLab 배포 토큰과 이을 발견 행: (GitLab 주소, 배포 토큰 ID — 같은 파일의 gitlab+deploy-token-<ID>)
        self.gitlab_deploy = {}

    def add(self, cred, exposures, record):
        """
        발견 행 하나를 근거마다 색인한다 (값 지문·AWS 키 ID·GitHub 다이제스트·발급 연결 키·서명 키)

        Args:
            cred: 발견의 자격증명
            exposures: 그 자격증명의 노출 목록
            record: _exposed가 만든 발견 행 (색인이 이 행을 가리킨다)
        """
        self.exposure_records.append((cred, exposures, record))
        self.value_context[id(record)] = (cred, exposures)
        if cred.fingerprint:
            self.value.setdefault((cred.credential_type, cred.fingerprint), record)
            if not cred.credential_type.startswith("AWS_"):
                self.value.setdefault(("OPAQUE_VALUE", cred.fingerprint), record)
        if cred.provider == "aws" and cred.identifier and cred.credential_type in ("AWS_ACCESS_KEY", *_KEY_ID_TYPES):
            self.aws.setdefault(cred.identifier, record)
        if cred.credential_type == "GITLAB_DEPLOY_TOKEN":
            # GitLab에서 찾은 노출만: 토큰 ID는 GitLab 하나 안에서만 유일하다(그 노출의 서버 주소)
            for exposure in exposures:
                meta = exposure.metadata or {}
                if exposure.source_type == "gitlab" and meta.get("gitlab_deploy_token_id") and meta.get("server_url"):
                    where = (str(meta["server_url"]).rstrip("/"), str(meta["gitlab_deploy_token_id"]))
                    if record not in self.gitlab_deploy.setdefault(where, []):
                        self.gitlab_deploy[where].append(record)
        # SES SMTP 사용자 이름은 비밀번호를 파생한 IAM 접근 키 ID다(SES 개발자 안내서). 같은 ID가 ID만 있는 발견으로도
        # 자주 잡히므로 SES 자격증명은 따로 목록을 둔다
        if cred.provider == "aws" and cred.identifier and cred.credential_type == "AWS_SES_SMTP_CREDENTIAL":
            self.ses.setdefault(cred.identifier, []).append(record)
        for exposure in exposures:
            private = (exposure.metadata or {}).get("issuer_comparison") or {}
            if not self.key_id or private.get("key_id") != self.key_id:
                continue
            service = private.get("codecommit") or {}
            if cred.credential_type in _SERVICE_USER_TYPES and service.get("service_username"):
                self.service_users.setdefault((service.get("service"), service["service_username"]), []).append(record)
            if cred.credential_type in _SERVICE_ALIAS_TYPES and private.get("aws_service_credential_alias_digest"):
                self.service_aliases.setdefault(private["aws_service_credential_alias_digest"], []).append(record)
            if private.get("github_token_digest"):
                self.digest.setdefault(private["github_token_digest"], record)
                if cred.credential_type == "GITHUB_TOKEN" and exposure.status not in {"REMOVED", "FALSE_POSITIVE"}:
                    self.bridge_metadata.append(exposure.metadata or {})
        # 두 쪽이 한 자격증명에 붙이는 키(cremore.engine.coverage.issuer_link_engine)
        for link, basis in issuer_links.exposure_links(cred, exposures, self.key_id).items():
            self.links.setdefault(link, record)
            self.bases.setdefault(link, basis)
        # 이 유형은 GitHub가 App·토큰 관계를 알려 준다(cremore.engine.coverage.metadata_correlation_engine.association)
        if cred.credential_type in ("PRIVATE_KEY", "GITHUB_TOKEN"):
            self.relations.append((cred, exposures, record))
        claimed = {"AWS_BEDROCK_SHORT_TERM_API_KEY": ("aws_bedrock_signer", self.bedrock_signers)}
        claimed.update(dict.fromkeys(_SIGV4_TYPES, ("aws_sigv4_signer", self.sigv4_signers)))
        if cred.credential_type in claimed:
            field, target = claimed[cred.credential_type]
            signers = set()
            for exposure in exposures:
                private = (exposure.metadata or {}).get("issuer_comparison") or {}
                if (self.key_id and private.get("key_id") == self.key_id
                        and exposure.status not in {"REMOVED", "FALSE_POSITIVE"}):
                    signer = private.get(field)
                    if isinstance(signer, str) and re.fullmatch(r"(?:AKIA|ASIA)[A-Z0-9]{16}", signer):
                        signers.add(signer)
            if len(signers) == 1:
                target.setdefault(signers.pop(), []).append(record)

    def prepare_bridge(self, store):
        """
        감사 로그의 토큰 사용 요약을 노출 메타데이터와 묶는 색인을 준비한다

        Args:
            store: MetadataStore

        Returns:
            bool: 요약을 상한 안에서 모두 읽었으면 True (넘으면 묶지 않는다)
        """
        from cremore.engine.coverage.metadata_correlation_engine import MAX_ACTIVITY_SUMMARIES
        from cremore.engine.github.metadata import audit_bridge_engine as audit_bridge

        rows = store.token_activity(self.digest, limit=MAX_ACTIVITY_SUMMARIES + 1) if self.digest else []
        if len(rows) <= MAX_ACTIVITY_SUMMARIES:
            self.bridge_index = audit_bridge.bindings(rows, self.bridge_metadata)
        return len(rows) <= MAX_ACTIVITY_SUMMARIES

    def entity(self, entity):
        """
        발급 항목과 같은 자격증명인 발견 행

        Args:
            entity: 발급 목록 항목 (schema 2)

        Returns:
            dict | None: 발견 행, 없으면 None
        """
        return self.match(entity)[0]

    def match(self, entity):
        """
        발급 항목과 같은 자격증명인 발견 행과 그 근거

        값 지문(GitHub는 SaaS·클라우드 다이제스트) → 감사 로그 연결 → 발급 연결 키 순으로 찾는다.

        Args:
            entity: 발급 목록 항목 (schema 2)

        Returns:
            tuple: (발견 행, 근거), 없으면 (None, None)
        """
        if entity.get("purpose") not in (None, "issuer_inventory"):
            return None, None
        match = (entity.get("summary") or {}).get("value_match") or {}
        if match.get("fingerprint") and _compatible(match, self.contract, self.key_id):
            from cremore.engine.coverage.metadata_correlation_engine import value_link

            linked = None
            if match.get("evidence") == "PROVIDER_DIGEST" and entity["provider"] == "github":
                linked = self.digest.get(match["fingerprint"])
            elif match.get("evidence") == "VALUE" and match.get("scheme") == SCHEME:
                linked = (self.value.get((match.get("credential_type"), match["fingerprint"]))
                          or self.value.get(("OPAQUE_VALUE", match["fingerprint"])))
            if linked is not None:
                evidence, basis = value_link(entity, *self.value_context[id(linked)])
                if evidence == "VALUE":
                    return linked, basis
        from cremore.engine.github.metadata import audit_bridge_engine as audit_bridge

        if (bridge := audit_bridge.match(entity, self.bridge_index)) is not None:
            self.bridge_events[entity["id"]] = bridge["events"]
            return self.digest.get(bridge["fingerprint"]), bridge["match_basis"]
        if self.links:
            for link in sorted(issuer_links.entity_links(entity)):
                if link in self.links:
                    return self.links[link], self.bases[link]
        return None, None

    def value_record(self, credential_type, fingerprint):
        """
        값 지문으로 찾은 발견 행 (유형이 달라도 불투명 값으로 기록된 것은 찾는다)

        Args:
            credential_type: 자격증명 유형
            fingerprint: 키를 건 값 지문

        Returns:
            dict | None: 발견 행, 없으면 None
        """
        return self.value.get((credential_type, fingerprint)) or self.value.get(("OPAQUE_VALUE", fingerprint))

# 원천을 함께 쓰는 카드: 그 연결이 소유한 원천의 노출은 화면에 카드의 서비스로 보인다(Forgejo 연결의 gitea 원천 → forgejo).
# 저장된 원천 종류는 그대로다(범위·원본 링크·작성자 대조는 gitea)
SHOWN_AS = ("forgejo",)


def _place(exposure, shown) -> str:
    """노출 위치의 화면 서비스: 원천 연결이 SHOWN_AS 카드의 것이면 그 카드, 아니면 저장된 원천 종류"""
    return shown.get(str(exposure.source_connection_id), exposure.source_type) if shown else exposure.source_type


def _exposure_periods(locations) -> list[list[str | None]]:
    """
    노출 위치가 남아 있던 기간들 (위치 개수 상한 없이, 겹치면 합친다)

    노출 현황 8주 추이가 그 주에 위치가 남아 있었는지 본다 — 이번 주 점(지금 위치가 남은 것)과 지난 점을
    같은 기준으로 센다. 오탐으로 표시한 위치는 지금 노출로도 세지 않으므로 뺀다.
    제거 확인 시각이 없는 제거 행은 마지막으로 본 시각까지 남아 있던 것으로 본다.

    Args:
        locations: merged_locations 결과 [(대표 행, 같은 위치의 행들)]

    Returns:
        list: [[처음 발견, 제거 확인 또는 None(지금도 남음)], ...] 시작 순
    """
    spans = []
    for representative, rows in locations:
        start = min((r.first_seen_at for r in rows if r.first_seen_at), default=None)
        if representative.status == "FALSE_POSITIVE" or start is None:
            continue
        end = (representative.removed_at or representative.last_seen_at) if representative.status == "REMOVED" else None
        if representative.status == "REMOVED" and end is None:
            continue
        spans.append((start, end))
    merged = []
    for start, end in sorted(spans, key=lambda span: span[0]):
        if merged and (merged[-1][1] is None or start <= merged[-1][1]):
            merged[-1] = (merged[-1][0], None if merged[-1][1] is None or end is None else max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return [[isoformat(start), isoformat(end)] for start, end in merged]


def _pending_location_summary(locations, shown):
    """제거 확인 대기 위치도 상세 상한과 무관하게 서비스와 공개 범위별로 센다."""
    places, visibility = Counter(), Counter()
    for representative, rows in locations:
        if removal_pending(representative, rows):
            places[_place(representative, shown)] += 1
            visibility[_visibility(representative.metadata)] += 1
    return {"places": places, "visibility": visibility}


def _location_summary(locations, shown, shape) -> dict | None:
    """
    지금 남은 위치의 상한 없는 요약 — 행의 exposures가 MAX_LOCATIONS에 잘려 지금 위치가 빠졌을 때만

    노출 현황 대시보드가 노출 위치(곳 수·공개 범위)·긴급 점검 사내 공유·최근 발견을 이것으로 센다. 잘린
    exposures로 세면 한 키가 11곳 이상에 남을 때 곳 수가 모자라고 가장 최근 위치가 최근 발견에서 빠진다

    Args:
        locations: 정렬한 merged_locations 결과 [(대표 행, 같은 위치의 행들)] (지금 위치가 앞)
        shown: 원천 연결 ID -> 화면 서비스
        shape: (대표 행, 행들) -> 목록의 위치 모양(_exposure)

    Returns:
        dict | None: {"places": {화면 서비스: 곳 수}, "visibility": {공개 범위: 곳 수}, "latest": [위치 모양, 최신순]}.
            잘린 지금 위치가 없으면 None(대시보드는 exposures로 센다)
    """
    def live(item):
        return item[0].status not in ("REMOVED", "FALSE_POSITIVE")

    def first_seen(item):
        seen = [row.first_seen_at for row in item[1] if row.first_seen_at]
        return min(seen) if seen else _dt.datetime.min.replace(tzinfo=_dt.UTC)

    current = [item for item in locations if live(item)]
    if len(current) <= sum(1 for item in locations[:MAX_LOCATIONS] if live(item)):
        return None
    places, visibility = Counter(), Counter()
    for representative, _rows in current:
        places[_place(representative, shown)] += 1
        visibility[_visibility(representative.metadata)] += 1
    newest = sorted(current, key=first_seen, reverse=True)[:LATEST_LOCATIONS]
    return {"places": dict(places), "visibility": dict(visibility), "latest": [shape(*item) for item in newest]}


# 화면의 유효성 표시(목록 "활성 여부"·상세): 활성, 거절됨, 비활성, 만료, 형식 오류, ID만 노출, 비밀 값만 노출, 확인 실패,
# 미지원, 확인 안 함, 확인 전
DISPLAYS = ("ACTIVE", "AUTH_FAILED", "INACTIVE", "EXPIRED", "FORMAT_ERROR", "IDENTIFIER_ONLY", "PAIR_MISSING", "CHECK_FAILED",
            "UNSUPPORTED", "CHECK_OFF", "CHECK_PENDING")
# 확인 결과 코드 → 까닭: 다른 서버의 키일 수 있음, 값 모양이 확인 요청에 맞지 않음, 짝이 없음
_OTHER_SERVER = frozenset({"SELF_HOSTED_TOKEN", "GITHUB_ISSUER_HOST_UNCONFIRMED", "GITLAB_ISSUER_HOST_UNCONFIRMED",
                           "AWS_REGION_UNKNOWN", "SENTRY_REGION_NOT_LISTED", "REGION_MISMATCH", "NOT_REGISTERED_HERE",
                           "TOKEN_NOT_ROUTABLE", "ISSUER_UNKNOWN"})
_PAIR_CODES = frozenset({"PAIR_NOT_FOUND", "X_KEYS_NOT_PAIRED"})
_NO_ANSWER = frozenset({"PROVIDER_UNREACHABLE", "PROVIDER_RATE_LIMITED", "TLS_NOT_AVAILABLE"})


def verification_checks(repo, settings) -> dict:
    """
    지금 확인 스위치(유효성 표시의 '확인 꺼짐' 까닭): 활성 여부 확인·로그인해서 확인·유료 조회 허용

    Args:
        repo: Repository
        settings: 설정 (없으면 설치가 허용하는 것으로 본다)

    Returns:
        dict: enabled·intrusive·billable
    """
    from cremore.engine.scanning import verification_switch_store as switch

    return {"enabled": bool(getattr(settings, "verification_enabled", True)) and switch.switch(repo)["enabled"],
            "intrusive": switch.switch(repo, switch.INTRUSIVE_KEY)["enabled"],
            "billable": switch.switch(repo, switch.BILLABLE_KEY)["enabled"]}


def display_verification(v: dict, *, credential_type: str, rules, error: str, checks: dict) -> tuple[str, str]:
    """
    목록 행 유효성의 화면 표시와 까닭(DISPLAYS 하나, 까닭 코드 또는 "")

    거절됨과 비활성(서비스가 꺼짐·폐기를 명시, 연동 목록 비활성)과 만료와 형식 오류(체크섬)를 나누고, 확인하지 못한 것은 까닭으로
    가른다: 식별자 룰이 짝을 못 찾음 → ID만 노출, 비밀 값이 짝을 못 찾음 → 비밀 값만 노출, 룰에 확인 방법이 없음 → 미지원,
    스위치가 꺼짐·회사 서버 주소에 없음 → 확인 안 함, 스위치는 켜졌는데 아직 확인하지 않음 → 확인 전, 그 밖(답 없음·서버 오류·
    다른 서버일 수 있음·가를 수 없는 응답) → 확인 실패

    Args:
        v: 목록 행의 verification(state·basis·reason)
        credential_type: 자격증명 종류
        rules: 노출을 찾은 탐지 룰 ID
        error: 마지막 확인의 오류 코드(verification_error, 없으면 "")
        checks: verification_checks 결과

    Returns:
        tuple: (표시, 까닭) — 까닭은 SWITCH_OFF·LOGIN_CHECK_OFF·PAID_CHECK_OFF·HOST_NOT_LISTED·EXCLUDED(확인 안 함), NOT_CHECKED(확인 전),
            NO_ANSWER·SERVER_ERROR·OTHER_SERVER·KEY_FORMAT·AMBIGUOUS(확인 실패), PAIR_CHECKED(식별자 룰이 같은 파일의 비밀 값으로
            확인), 나머지는 ""

    Examples:
        display_verification({"state": "failed", "basis": "ACTIVE_VERIFICATION", "reason": None}, credential_type="X", rules=[], error="HTTP_401", checks={}) -> ("AUTH_FAILED", "")
    """
    from cremore.engine.detection.provider_verifier_engine import (
        BILLABLE,
        LOGIN,
        UNSUPPORTED,
        verification_support,
    )
    from cremore.engine.risk.verification_record_engine import ENDED_CODES

    supports = [verification_support(rule) for rule in dict.fromkeys(rules) if rule]
    identifier = credential_type == "AWS_ACCESS_KEY_ID" or (supports and all(s["identifier"] for s in supports))
    state, basis, reason = v.get("state"), v.get("basis"), v.get("reason") or ""
    paired = "PAIR_CHECKED" if identifier and basis == "ACTIVE_VERIFICATION" else ""
    if state == "active":
        return "ACTIVE", paired
    if state == "failed":
        if error == "CHECKSUM_MISMATCH":
            return "FORMAT_ERROR", ""
        return ("INACTIVE", "") if basis == "ISSUER_LIST" or error in ENDED_CODES else ("AUTH_FAILED", paired)
    if state == "expired":
        return "EXPIRED", ""
    if state in ("revoked", "inactive"):
        return "INACTIVE", ""
    if basis == "DISCOVERY_SOURCE" or reason in _PAIR_CODES:
        return ("IDENTIFIER_ONLY" if identifier else "PAIR_MISSING"), ""
    if reason == "VERIFICATION_EXCLUDED":
        return "CHECK_OFF", "EXCLUDED"
    if reason == "HOST_NOT_ALLOWED":
        return "CHECK_OFF", "HOST_NOT_LISTED"
    if not supports or all(s["support"] == UNSUPPORTED for s in supports) or reason in ("NOT_SUPPORTED", "KEY_TYPE_NOT_SUPPORTED"):
        return "UNSUPPORTED", ""
    if reason == "NOT_REQUESTED":
        kinds = {s["support"] for s in supports}
        why = ("SWITCH_OFF" if not checks.get("enabled") else "LOGIN_CHECK_OFF" if LOGIN in kinds and not checks.get("intrusive")
               else "PAID_CHECK_OFF" if BILLABLE in kinds and not checks.get("billable") else "")
        # 설정이 꺼진 것만 확인 안 함이다. 켜졌는데 아직 확인하지 않은 키는 확인 전(다음 검사가 확인한다)
        return ("CHECK_OFF", why) if why else ("CHECK_PENDING", "NOT_CHECKED")
    code = error or reason
    why = ("NO_ANSWER" if code in _NO_ANSWER else "SERVER_ERROR" if re.fullmatch(r"HTTP_5\d\d", code)
           else "OTHER_SERVER" if code in _OTHER_SERVER else "KEY_FORMAT" if code.endswith("FORMAT") else "AMBIGUOUS")
    return "CHECK_FAILED", why


def _exposure(representative, rows, authors=(), shown=None) -> dict:
    """노출 위치 하나의 목록 모양 (대표 행과 같은 위치의 행들, shown: 원천 연결 ID -> 화면 서비스)"""
    meta = representative.metadata or {}
    slack = slack_exposure_view(representative)
    return {"exposure_id": str(representative.id), "source_type": _place(representative, shown),
            "resource_name": representative.resource_name,
            # 코드 호스트가 알려 준, 파일을 마지막으로 바꾼 사람(cremore.service.ownership_service)
            "author": (slack["author_name"] if slack else None) or next((name for source, connection_id, repository, path, name in authors
                            if (source, connection_id, repository, path) == (representative.source_type,
                                str(representative.source_connection_id), representative.resource_name, representative.location)), None),
            "location": representative.location,
            "line": representative.line_number if isinstance(representative.line_number, int) else None,
            "snippet": representative.redacted_line or None,
            "visibility": _visibility(meta),
            "current": representative.status not in ("REMOVED", "FALSE_POSITIVE"),
            "removal_pending": removal_pending(representative, rows),
            "first_seen_at": isoformat(min((r.first_seen_at for r in rows if r.first_seen_at), default=None)),
            "last_seen_at": isoformat(representative.last_seen_at),
            # 값이 자리 표시로 보이는 이유 코드(목록에서 거르는 데 쓴다, 탐지·위험도는 그대로)
            **({"dummy_value": meta["dummy_value"]} if meta.get("dummy_value") else {}),
            # 원본 바로가기(상세의 source_location과 같은 값 — 상세를 받기 전·받지 못할 때도 목록에서 연다)
            "source_location": source_location(representative),
            **({"slack": slack} if slack else {})}


def _verified_principal(cred, observed):
    """
    검증 때 SaaS·클라우드가 알려 준 소유 계정

    AWS 검증은 자격증명 칸(principal_name·principal_arn)을 채우고, GitHub 같은 토큰 검증은 주인을 노출의 검증
    결과(verification_owner_name)에만 남긴다. 둘 다 같은 근거(검증 응답)이므로 앞의 것이 없을 때 뒤의 것을 쓴다.

    Args:
        cred: 발견의 자격증명 (없을 수 있다)
        observed: 그 발견의 최신 검증 (latest_verification)

    Returns:
        str | None: 소유 계정 이름, 검증이 알려 주지 않았으면 None
    """
    principal = (cred.principal_name or cred.principal_arn) if cred else None
    if not principal and observed.state in ("verified", "restricted"):
        principal = observed.metadata.get("verification_owner_name") or None
    return principal


def _token_type(credential_type, exposures, hint) -> str:
    """
    탐지기 유형 하나가 여러 토큰 종류를 잡을 때 목록에 보일 실제 유형 (ghp_ → GITHUB_CLASSIC_PAT, xoxb- → SLACK_BOT_TOKEN)

    탐지가 남긴 종류(issuer_comparison.token_type)를 먼저 보고, 없으면(종류를 남기기 전의 탐지) 가린 값의 앞 글자로 한 종류만
    맞을 때 정한다. 위치마다 종류가 다르거나 모르면 탐지기 유형 그대로

    Args:
        credential_type: 탐지기 유형
        exposures: 발견의 노출 위치
        hint: 앞 글자를 남긴 가린 값 (예: 'ghp_••••2qR7')

    Returns:
        str: 목록에 보일 유형 코드
    """
    from cremore.engine.detection.token_type_engine import PREFIX_TYPES, hint_type

    if credential_type not in PREFIX_TYPES:
        return credential_type
    found = {((exposure.metadata or {}).get("issuer_comparison") or {}).get("token_type") for exposure in exposures} - {None}
    if not found:
        found = {hint_type(credential_type, hint)} - {None}
    return found.pop() if len(found) == 1 else credential_type


def _exposed(finding, cred, exposures, notes, settings, context=None, shown=None, *, criteria) -> dict:

    """발견 하나의 목록 행 (노출·검증·담당자·분석가 주석, 발급 칸은 비운 채로)"""
    from cremore.engine.aws.investigation.permission_evidence_engine import permission_snapshot
    from cremore.engine.risk.verification_record_engine import latest_verification

    observed = latest_verification(exposures, cred)
    view = present_finding(finding, cred, exposures, settings=settings, verification=observed,
                           criteria=criteria)
    # 읽어 둔 발견의 맥락 요약(cremore.engine.governance.ownership_store.summary)
    known = context or {}
    facts = {fact["key"]: fact for fact in (view.get("governance") or {}).get("metadata") or []}
    verification = facts.get("verification") or {}
    state = _VERIFIED.get(verification.get("value"), "unknown")
    if state == "unknown" and observed.state != "excluded" and cred is not None and cred.credential_status in _CREDENTIAL_STATUS:
        state = _CREDENTIAL_STATUS[cred.credential_status]
    expires = (facts.get("expires_at") or {}).get("value")
    # 모든 위치가 한 자격증명을 가리킨다. 오래된 위치가 다른 곳의 최근 확인으로 대체된 범위를 되살리면 안 된다
    scopes = ([s.strip() for s in str(observed.metadata.get("verification_scopes") or "").split(",") if s.strip()]
              if observed.state in ("verified", "restricted") else [])
    locations = merged_locations(exposures)
    # 개수 상한이 있는 상세에 이력도 남으므로 지금 근거가 앞에 보이게 한다
    locations.sort(key=lambda item: (item[0].status == "REMOVED", not removal_pending(*item)))
    active_locations = view["exposure_count"]
    pending_locations = view["removal_pending_location_count"]
    workflow = finding.workflow_status
    owner = cred.business_owner if cred else None
    team = cred.team if cred else None
    principal = _verified_principal(cred, observed)
    credential_type = view["credential_type"]
    credential_type = _token_type(credential_type, exposures, view.get("identifier_hint"))
    provider = view.get("provider") or ""
    sources, sources_total, sources_more = recent_sources(cred) if cred and provider == "aws" else ([], 0, False)
    return {
        "id": "credential:" + str(finding.credential_id), "credential_id": str(finding.credential_id),
        "finding_id": str(finding.id), "entity_id": None,
        "provider": provider, "credential_type": credential_type, "category": category(credential_type),
        "kind": kind(credential_type, provider), "name": (cred.principal_name if cred else None) or None,
        "hint": view.get("identifier_hint"),
        "exposed": True, "status": _handling_status(workflow, notes),
        "exposure_state": "REMOVED" if finding.all_locations_removed else "ACTIVE",
        "all_locations_removed": finding.all_locations_removed,
        "active_location_count": active_locations,
        "removed_location_count": len(locations) - active_locations - pending_locations,
        "removal_pending_location_count": pending_locations,
        "workflow_status": workflow, "acknowledged_at": isoformat(finding.acknowledged_at),
        "resolved_at": isoformat(finding.resolved_at),
        "risk": _RISK.get(str(view.get("severity") or "").upper(), "info"),
        "verification": {"state": state, "at": verification.get("observed_at"),
                         "basis": verification.get("source") or None, "reason": verification.get("reason") or None,
                         # 처음 본 시각 + 최대 수명으로 본 만료의 근거(근거 시각·종류·수명 초)
                         **({"lifetime": verification["lifetime"]} if verification.get("lifetime") else {}),
                         # 서비스가 알려 준 사용 제한(제한 없음·웹사이트·IP·앱·일부 API)
                         "restriction": (observed.metadata.get("verification_restriction") or None)
                         if observed.state in ("verified", "restricted") else None,
                         # 무료 확인 호출이 없어 과금되는 확인 호출을 한 번 했다
                         **({"billable": True} if observed.metadata.get("verification_billable") else {}),
                         **({"previous_verification": {"state": "active", "at": isoformat(observed.checked_at),
                                                        "basis": "ACTIVE_VERIFICATION"}}
                            if observed.state_at_check in ("verified", "restricted") else {})},
        "owner": ({"name": owner, "team": team, "basis": "BUSINESS_OWNER"}
                  if owner else {"name": known["owner"]["name"], "team": team or known["owner"]["team"],
                                 "basis": "CODEOWNERS", "where": known["owner"]["where"]} if known.get("owner")
                  else {"name": None, "team": team, "basis": "TEAM"} if team else None),
        "access": known.get("access"),
        "issuer": {"name": principal, "role": None, "basis": "VERIFIED_PRINCIPAL"} if principal else None,
        "exposures": [_exposure(e, rows, known.get("author_sources") or (), shown) for e, rows in locations[:MAX_LOCATIONS]],
        "exposure_periods": _exposure_periods(locations),
        # 위치가 상한에 잘린 행만: 대시보드가 상한 없이 세는 지금 위치 요약
        **({"location_summary": summary} if (summary := _location_summary(
            locations, shown, lambda e, rows: _exposure(e, rows, known.get("author_sources") or (), shown))) else {}),
        **({"pending_location_summary": _pending_location_summary(locations, shown)} if pending_locations else {}),
        "exposure_sources": sorted({_place(e, shown) for e, rows in locations
                                    if e.status not in ("REMOVED", "FALSE_POSITIVE") or removal_pending(e, rows)}),
        "exposure_visibilities": sorted({_visibility(e.metadata)
                                         for e, rows in locations
                                         if e.status not in ("REMOVED", "FALSE_POSITIVE") or removal_pending(e, rows)}),
        "exposure_count": view["exposure_count"], "location_count": len(locations),
        "first_seen_at": view.get("first_seen_at") or None, "last_seen_at": view.get("last_seen_at") or None,
        "created_at": None, "expires_at": expires, "expiry": _expiry(expires, False),
        "last_used": {"at": view["last_used_at"], "basis": "CREDENTIAL_USAGE"} if view.get("last_used_at") else None,
        "scopes": _scopes(scopes, provider),
        # 권한 목록이 어디서 왔는지: 찾은 키의 확인 응답(VERIFICATION), 발급 목록(INVENTORY — _merge가 더 넓을 때 바꾼다)
        "scopes_basis": "VERIFICATION" if scopes else None,
        "aws_permissions": permission_snapshot(cred.usage_snapshot, cred.principal_arn)
        if cred and provider == "aws" else None,
        "recent_sources": sources, "recent_sources_total": sources_total, "recent_sources_more": sources_more,
        "tags": list(notes.get("tags") or []), "stage": notes.get("stage"), "steps": dict(notes.get("steps") or {}),
        "contact": notes.get("contact"), "annotations_revision": notes.get("revision", 0),
        "issued": None,
        # 유효성 화면 표시의 재료(build 끝에서 꺼내 쓴다): 노출을 찾은 탐지 룰, 마지막 확인의 오류 코드
        "_check": {"rules": [str((e.metadata or {}).get("catalog_id") or "") for e, _ in locations],
                   "error": str(observed.metadata.get("verification_error") or "")},
        # 기록 단계 판정(목록 대조)이 유효성을 바꾸거나 발급 목록의 권한이 더 넓으면 그것으로 위험도를 다시 매긴다(build가
        # 꺼내 쓴다). _observed는 이 행의 검사 때 확인(발급 목록 권한을 얹을 바탕)
        "_observed": observed,
        "_rescore": lambda observation: _RISK.get(str(present_finding(
            finding, cred, exposures, settings=settings, verification=observation, criteria=criteria
        ).get("severity") or "").upper(), "info"),
    }


def _entity_facts(entity, owners) -> dict:
    """발급처가 목록의 자격증명 하나에 대해 알린 것"""
    summary = entity.get("summary") or {}
    tree = unpack_facts(summary.get("facts") or [])
    owner = None
    if module := owners.get(entity["provider"]):
        try:
            owner = import_module(module).credential_owner(entity)
        except (KeyError, TypeError, ValueError, AttributeError):
            logger.debug("_entity_facts: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            owner = None
    owner = owner or {}

    def fact(field, *, end_of_day=False):
        """(null로 알렸는지, 시각): SaaS·클라우드가 칸을 두고 값을 null로 알렸으면 첫 값이 True"""
        found, value = _lookup(tree, _FIELDS[field])
        if not found and owner.get(field + "_at") is not None:
            found, value = True, owner[field + "_at"]
        return found and value is None, _when(value, end_of_day=end_of_day)

    created_null, created = fact("created")
    reported_null, expires = fact("expires", end_of_day=entity["provider"] != "gitlab")
    # Google Cloud는 만료가 없는 서비스 계정 키의 validBeforeTime을 9999-12-31T23:59:59Z로 준다 — 날짜가 아니라 "만료 없음"이다
    # (날짜로 두면 콘솔이 한국 시각으로 바꿔 "10000년 1월 1일"을 보였다)
    if expires and expires.startswith("9999-"):
        reported_null, expires = True, None
    never = reported_null or _lookup(tree, ("never_expires",))[1] is True
    last_used_null, last_used = fact("last_used")
    name = owner.get("name") or _label(_lookup(tree, _FIELDS["name"], skip_null=True)[1])
    issuer = owner.get("label") if owner.get("relation") != "created_by" else None
    issuer = issuer or _label(_lookup(tree, _FIELDS["issuer"])[1])
    # GHES SSH 키 목록은 로그인 대신 사용자 ID만 준다. 표시만 보완하고 사람 계정으로 연결하지 않는다.
    if (not issuer and entity["provider"] == "github" and str(entity["object_id"]).startswith("adminKey:")
            and tree.get("credential_type") == "SSH key" and type(tree.get("user_id")) is int and tree["user_id"] > 0):
        issuer = f"GitHub user ID: {tree['user_id']}"
    creator = _label(_lookup(tree, _FIELDS["creator"])[1])
    if owner.get("relation") == "created_by":
        creator = owner.get("label") or creator
    state = _ISSUED_STATE.get(summary.get("normalized_state"), "unknown")
    if state == "unknown" and owner.get("state") == "REVOKED_OR_EXPIRED":
        state = "revoked"
    match = summary.get("value_match") or {}
    credential_type = (owner.get("credential_type")
                       or (match.get("credential_type") if match.get("credential_type") not in (None, "UNKNOWN") else None)
                       or next((t for p, t in _TYPE_BY_PREFIX if str(entity["object_id"]).startswith(p)), None)
                       or "ISSUED_CREDENTIAL")
    if credential_type == "GITHUB_SSO_AUTHORIZED_CREDENTIAL":
        credential_type = _GITHUB_SSO_TYPES.get(tree.get("credential_type"), credential_type)
    # SaaS·클라우드가 선언한 발급 목록 유형(cremore.engine.onboarding.connection_catalog_engine). 위에서 유형이 정해지지
    # 않았으면 이것으로 정한다
    declared = inventory_type(entity["provider"], {
        "provider": entity["provider"], "object_id": entity["object_id"], "object_kind": entity.get("object_kind"),
        "facts": tree, "credential_type": credential_type})
    if declared and credential_type == "ISSUED_CREDENTIAL" and declared.get("credential_type"):
        credential_type = declared["credential_type"]
    # Enterprise 목록의 OAuth 사용자 토큰은 토큰 이름 대신 App 이름(application)을 제공한다.
    # 이름 없는 행에만 출처가 분명한 표시명을 붙이고, 같은 App의 여러 토큰은 ID로 구분한다.
    if not name and entity["provider"] == "github" and credential_type == "GITHUB_OAUTH_TOKEN":
        application = _label(_lookup(tree, ("application",), skip_null=True)[1])
        if application:
            name = f"{application} OAuth App access token"
    found_scopes = _lookup(tree, _FIELDS["scopes"])[1]
    display_id = None
    if entity["provider"] == "github" and str(entity["object_id"]).startswith("sso:"):
        display_id = _label(tree.get("authorized_credential_id"))
    last_eight = tree.get("token_last_eight")
    observed = entity["observed_at"]
    return {"name": name, "credential_type": credential_type, "created": created, "expires": expires,
            "expiry_known": never, "last_used": last_used,
            "issuer": {"name": issuer, "role": None, "basis": entity["provider"]} if issuer else None,
            "scopes": _scopes(_permission_names(summary) or (found_scopes if isinstance(found_scopes, list) else []), entity["provider"]),
            "state": state, "hint": "••••" + last_eight[-8:] if isinstance(last_eight, str) and last_eight else None,
            "source": {"entity_id": str(entity["id"]), "provider": entity["provider"], "origin": entity["origin"],
                       "tenant": entity["tenant"], "object_id": entity["object_id"],
                       "type": declared["id"] if declared else None,
                       "role": declared.get("role", "credential") if declared else "credential",
                       "display_id": display_id,
                       "null_reported": [field for field, reported in (
                           ("created", created_null), ("last_used", last_used_null)) if reported],
                       "creator_name": creator,
                       "observed_at": isoformat(observed) if hasattr(observed, "isoformat") else observed}}


def _issuer_verification(found) -> dict:
    """최근 수집이 아직 자격증명을 목록에 올리는 동안의 발급처 보고 상태.
    그보다 오래된 관측은 이력이지 지금 상태가 아니다"""
    at = found["source"]["observed_at"]
    if found["source"].get("current") is False:
        reason = ("NOT_IN_LATEST_COMPLETE_LISTING"
                  if "NOT_IN_LATEST_COMPLETE_LISTING" in found["source"].get("reasons", [])
                  else "ISSUER_OBSERVATION_NOT_CURRENT")
        return {"state": "unknown", "at": at, "basis": None, "reason": reason}
    if found["state"] == "unknown":
        return {"state": "unknown", "at": at, "basis": None, "reason": None}
    return {"state": found["state"], "at": at, "basis": "ISSUER_REPORTED", "reason": None}


# 기록 단계 판정: 연동 목록이 알린 상태를 검사 때 확인과 같은 뜻의 상태로
_LIST_STATE = {"active": "active", "inactive": "inactive", "expired": "expired", "revoked": "inactive"}
# 목록 대조로 판정하는 자격증명 종류 -> 그 판정에 필요한 연동 목록(이어진 목록이 없으면 무엇을 연결하면 되는지 알린다)
# 키 ID뿐인 값(내장 규칙과 gitleaks 식별자 규칙의 종류)
_KEY_ID_TYPES = ("AWS_ACCESS_KEY_ID", "AWS_ACCESS_TOKEN_IDENTIFIER")
ISSUER_LISTS = {**dict.fromkeys(_KEY_ID_TYPES, "AWS_IAM_ACCESS_KEYS"), "AWS_ACCESS_KEY": "AWS_IAM_ACCESS_KEYS",
                "AWS_SES_SMTP_CREDENTIAL": "AWS_IAM_ACCESS_KEYS", "AWS_S3_PRESIGNED_URL": "AWS_IAM_ACCESS_KEYS"}
# IAM 서비스 전용 자격: 같은 파일의 서비스 사용자 이름으로 잇는 종류, 키 값 안 별칭으로 잇는 종류
_SERVICE_USER_TYPES = frozenset({"AWS_CODECOMMIT_PASSWORD", "AWS_KEYSPACES_PASSWORD"})
_SERVICE_ALIAS_TYPES = frozenset({"AWS_CLOUDWATCH_LOGS_API_KEY", "AWS_BEDROCK_API_KEY",
                                  "AWS_AMAZON_BEDROCK_API_KEY_LONG_LIVED"})
ISSUER_LISTS.update(dict.fromkeys(_SERVICE_USER_TYPES | _SERVICE_ALIAS_TYPES, "AWS_IAM_SERVICE_CREDENTIALS"))
# AWS 서비스 키 값(연결의 "서비스 키 값 읽기"가 켜졌을 때 값 지문으로 잇는다)과 GitLab 배포 토큰
AWS_SERVICE_KEY_LISTS = {"AWS_API_GATEWAY_API_KEY": "AWS_API_GATEWAY_API_KEYS", "AWS_APPSYNC_API_KEY": "AWS_APPSYNC_API_KEYS",
                         "AWS_IVS_STREAM_KEY": "AWS_IVS_STREAM_KEYS", "AWS_LOCATION_API_KEY": "AWS_LOCATION_API_KEYS"}
ISSUER_LISTS.update(AWS_SERVICE_KEY_LISTS, GITLAB_DEPLOY_TOKEN="GITLAB_DEPLOY_TOKENS")
# GitLab 연결에서 '토큰 값 읽기'를 승인했을 때 값 지문으로 잇는 종류(파이프라인 트리거·러너 등록 토큰·오류 추적 클라이언트 키).
# 클러스터 에이전트 토큰은 목록에 값이 없고 토큰 안의 프로젝트 칸이 공식 문서에 없어 판정하지 않는다(미지원)
ISSUER_LISTS.update(dict.fromkeys(("GITLAB_PIPELINE_TRIGGER_TOKEN", "GITLAB_PTT", "GITLAB_RUNNER_REGISTRATION_TOKEN",
                                   "GITLAB_RRT", "GITLAB_ERROR_TRACKING_TOKEN"), "GITLAB_TOKEN_VALUES"))
# 수집이 끝나면 저장 심각도를 다시 매길 연동 목록(수집 종류 → 그 수집이 채우는 목록 이름, 비밀 검사 경보는 'github_secret_scanning')
COLLECTION_LISTS = {"aws_iam": frozenset({"AWS_IAM_ACCESS_KEYS", "AWS_IAM_SERVICE_CREDENTIALS", *AWS_SERVICE_KEY_LISTS.values()}),
                    "gitlab": frozenset({"GITLAB_DEPLOY_TOKENS", "GITLAB_TOKEN_VALUES"}),
                    "github_secret_scanning": frozenset({"GITHUB_SECRET_SCANNING"})}
_GITLAB_VALUE_OBJECT = re.compile(r"(?:pipeline_trigger|project_runner_registration|group_runner_registration"
                                  r"|error_tracking_key):[1-9][0-9]{0,18}")
# GitHub 비밀 검사가 유효성을 판정하는 종류(GitHub 지원 패턴 표의 Validity check) — GitHub에서 찾은 노출만 경보와 잇는다
GITHUB_ALERT_TYPES = frozenset({"GITHUB_TOKEN", "GITHUB_REFRESH_TOKEN", "AWS_SESSION_TOKEN", "GCP_SERVICE_ACCOUNT_KEY",
                                "SLACK_WEBHOOK_URL", "AZURE_MAPS_SUBSCRIPTION_KEY", "MESSAGEBIRD_API_TOKEN",
                                "YANDEX_ACCESS_TOKEN", "SENTRY_USER_TOKEN", "HASHICORP_TF_API_TOKEN", "DB_CONNECTION_STRING",
                                "DATABASE_PASSWORD"})
# 검사 때 확인으로 고르는 기록(근거)
_CHECKED = ("ACTIVE_VERIFICATION", "LINKED_PAIR_ACTIVE_VERIFICATION")
_OBSERVED_STATE = {"active": "verified", "inactive": "rejected", "expired": "expired"}


def _listed(record, state, at, issuer_list, *, proves=False, reason="ISSUER_LIST_STATE", last_seen_at=None):
    """
    연동 목록이 이 자격증명에 알린 상태 하나를 기록 단계 판정 후보로 단다 (_record_stage가 합친다)

    Args:
        record: 발견 행
        state: 목록의 상태(active·inactive·expired·revoked)
        at: 목록을 모은 시각
        issuer_list: 목록 이름 코드(AWS_IAM_ACCESS_KEYS 등)
        proves: 목록의 활성이 이 자격증명 자체를 다 설명하는지(식별자뿐인 값·값 지문 일치·값을 본 경보). 아니면 목록의
            활성은 검사 때 결론이 없을 때만 쓴다
        reason: ISSUER_LIST_STATE(목록의 상태) 또는 NOT_IN_LATEST_COMPLETE_LISTING(완전한 수집에서 사라짐)
        last_seen_at: 사라졌으면 마지막으로 본 때
    """
    state, when = _LIST_STATE.get(state), timestamp(at)
    if state and when is not None:
        record.setdefault("_issuer_list", []).append({
            "state": state, "at": when.isoformat(), "issuer_list": issuer_list, "proves": proves, "reason": reason,
            **({"last_seen_at": timestamp(last_seen_at).isoformat()} if timestamp(last_seen_at) else {})})


def _iam_listed(record, found, *, proves, issuer_list="AWS_IAM_ACCESS_KEYS", now=None):
    """IAM 목록의 지금 상태(최근 수집이 아직 올린 행만 — 부분 수집이 이월한 행은 판정하지 않는다). 알린 만료가 지난 활성은 만료"""
    if found["source"].get("current"):
        state = found["state"]
        if state == "active" and now is not None and (expiry := timestamp(found.get("expires"))) is not None and expiry <= now:
            state = "expired"
        _listed(record, state, found["source"]["observed_at"], issuer_list, proves=proves)


def _service_targets(index, item, key) -> list:
    """IAM 서비스 전용 자격 행과 같은 자격의 발견 행들: 서비스 사용자 이름(CodeCommit·Keyspaces) 또는 별칭 지문(CloudWatch
    Logs·Bedrock 장기 키 — 키 값 안의 별칭)"""
    from cremore.engine.aws.detection.bedrock_token_engine import service_alias_digest

    targets = list(index.service_users.get((item.get("service"), item.get("service_user_name")), [])
                   if item.get("service_user_name") else [])
    if item.get("service_credential_alias") and (alias := service_alias_digest(item["service_credential_alias"], key)):
        targets += [record for record in index.service_aliases.get(alias, []) if record not in targets]
    return targets


def _iam_gone(compared, index, key=None) -> None:
    """
    최근 완전한 IAM 수집에서 사라진 접근 키를 그 키의 발견 행(키 ID·키 쌍·SES SMTP·S3 서명 URL)에 비활성 후보로 단다

    그 키를 올렸던 연결의 가장 최근 실행이 완전하고(COMPLETE·API_LISTING, 사유 없음 — 새롭고 같은 범위·계약·접근 승인)
    그 키를 올린 실행보다 뒤에 끝났을 때만. 부분 수집·권한 부족·오래된 수집은 판정하지 않는다.

    Args:
        compared: 발급·노출 비교 보고서(aws_key_listings·connections)
        index: 발견 행 색인
    """
    complete = {str(state["id"]): state["latest"] for state in compared.get("connections") or []
                if (state.get("spec") or {}).get("provider") == "aws_iam" and state.get("latest")
                and state["latest"].get("status") == "COMPLETE" and state["latest"].get("completeness") == "API_LISTING"
                and not state.get("reasons") and not state.get("access_reasons")}
    for key_id, items in (compared.get("aws_key_listings") or {}).items():
        if any(item.get("current_evidence") for item in items):
            continue
        if items[0].get("credential_type") == "AWS_SERVICE_SPECIFIC_CREDENTIAL":
            targets, issuer_list = _service_targets(index, items[0], key), "AWS_IAM_SERVICE_CREDENTIALS"
        elif items[0].get("credential_type") in AWS_SERVICE_KEY_LISTS:
            fingerprints = {item.get("issuer_value_fingerprint") for item in items
                            if index.key_id and item.get("issuer_value_key_id") == index.key_id} - {None}
            targets = [record for fingerprint in fingerprints
                       if (record := index.value_record(items[0]["credential_type"], fingerprint)) is not None]
            issuer_list = AWS_SERVICE_KEY_LISTS[items[0]["credential_type"]]
        else:
            targets = [record for record in (index.aws.get(key_id), *index.ses.get(key_id, [])) if record is not None]
            targets += [record for record in index.sigv4_signers.get(key_id, [])
                        if record["credential_type"] == "AWS_S3_PRESIGNED_URL"]
            issuer_list = "AWS_IAM_ACCESS_KEYS"
        for connection_id, latest in complete.items():
            seen = [at for item in items if str(item.get("connection_id")) == connection_id
                    and (at := timestamp(item.get("observed_at"))) is not None]
            finished = timestamp(latest.get("finished_at"))
            if seen and finished is not None and finished > max(seen):
                for record in targets:
                    _listed(record, "inactive", finished, issuer_list, proves=True,
                            reason="NOT_IN_LATEST_COMPLETE_LISTING", last_seen_at=max(seen))


def _record_stage(record) -> None:
    """
    연동 목록 대조(_listed 후보)와 검사 때 확인을 합친다 — 확인 시각이 늦은 쪽, 같으면 검사 때 확인. 처음 본 시각 + 최대
    수명으로 본 만료(근거 MAX_LIFETIME)는 그 뒤에 만료로만 바꾸므로, 수명이 끝난 뒤의 목록 활성만 그것을 이긴다

    이어진 목록이 없고 검사 때 확인도 없으면 상태는 그대로 두고 까닭 ISSUER_LIST_NOT_CONNECTED와 필요한 목록(issuer_list)을
    단다. 목록 대조가 상태를 바꾸면 위험도도 그 상태로 다시 매긴다.

    Args:
        record: 목록 행 (제자리에서 바꾼다)
    """
    found, rescore = record.pop("_issuer_list", []), record.get("_rescore")
    if not record["exposed"]:
        return
    current = record["verification"]
    if not found:
        # 목록 행이 이어졌는데(지금 근거가 아니거나 부분 수집) 판정하지 못한 것은 연결이 없는 것이 아니다
        needed = ISSUER_LISTS.get(record["credential_type"]) or (
            "GITHUB_SECRET_SCANNING" if record["credential_type"] in GITHUB_ALERT_TYPES
            and "github" in (record.get("exposure_sources") or []) else None)
        # 검사 때 확인으로 판정할 수 없을 때만(값이 조각뿐이거나 확인 방법이 없음) — 확인을 꺼 둔 것(NOT_REQUESTED)·확인했지만
        # 결론이 없던 까닭은 그대로 둔다
        if (needed and not record.get("issued") and current["state"] == "unknown"
                and (current.get("basis") == "DISCOVERY_SOURCE" or current.get("reason") == "NOT_SUPPORTED")
                and not str(record.get("hint") or "").startswith("ASIA")):
            record["verification"] = {**current, "reason": "ISSUER_LIST_NOT_CONNECTED", "issuer_list": needed}
        return
    best = max(found, key=lambda item: item["at"])
    at = timestamp(best["at"])
    if current.get("basis") == "MAX_LIFETIME":
        if not (best["state"] == "active" and best["proves"]
                and at >= timestamp(current["lifetime"]["expired_at"])):
            return
    elif current.get("basis") in _CHECKED and current["state"] != "unknown":
        checked = timestamp(current.get("at"))
        if (best["state"] == "active" and not best["proves"]) or (checked is not None and at <= checked):
            return
    record["verification"] = {
        "state": best["state"], "at": best["at"], "basis": "ISSUER_LIST", "reason": best["reason"],
        "issuer_list": best["issuer_list"], **({"last_seen_at": best["last_seen_at"]} if "last_seen_at" in best else {}),
        **({"previous_verification": current} if current["state"] != "unknown" else {})}
    if rescore is not None:
        record["risk"] = rescore(listed_observation(record))


def _wider_scopes(record) -> None:
    """
    발급 목록의 권한이 확인 응답보다 넓어 목록 행의 권한이 발급 목록 것(scopes_basis INVENTORY)이면 그 권한으로 위험도를 다시
    매긴다(연동 목록 대조로 이미 다시 매긴 행은 _record_stage가 같은 권한으로 매겼다). 숨은 칸 _rescore·_observed는 늘 뺀다

    Args:
        record: 목록 행 (제자리에서 바꾼다)
    """
    rescore, observed = record.pop("_rescore", None), record.pop("_observed", None)
    if (rescore is not None and record["exposed"] and record.get("scopes_basis") == "INVENTORY"
            and record["verification"].get("basis") != "ISSUER_LIST"):
        record["risk"] = rescore(listed_observation(record, observed))


def _scope_names(scopes) -> list[str]:
    return [scope["name"] for scope in scopes or ()]


def _wider(provider, found, current) -> bool:
    """발급 목록의 권한(found)이 지금 권한(current)보다 넓은지 — 위험도의 권한 범위로 견준다(같으면 확인 응답을 둔다)"""
    from cremore.engine.risk.risk_score_engine import scopes_privilege

    rank = {"unknown": 0, "read": 1, "write": 2, "admin": 3}
    return rank[scopes_privilege(provider, _scope_names(found))] > rank[scopes_privilege(provider, _scope_names(current))]


def listed_observation(record, observed=None):
    """
    목록 행이 정한 검증을 위험도 계산이 읽는 검증 결과로 — 목록·상세 위험 카드·저장 심각도(다시 매기기)가 모두 이 함수를 지나
    같은 판정을 쓴다. 연동 목록 대조가 이긴 유효성(근거 ISSUER_LIST)은 그 결과로, 발급 목록의 더 넓은 권한(scopes_basis
    INVENTORY)은 그 권한으로 바꾼다

    Args:
        record: 목록 행 (verification·scopes·scopes_basis)
        observed: 검사 때 확인(latest_verification) — 발급 목록 권한을 얹을 바탕, 없으면 None

    Returns:
        Observation | None: 바꿀 것이 없거나 바탕이 없으면 observed 그대로
    """
    from cremore.engine.risk.verification_record_engine import Observation

    verification = record.get("verification") or {}
    if verification.get("basis") == "ISSUER_LIST":
        observed = Observation(_OBSERVED_STATE[verification["state"]], timestamp(verification["at"]),
                               reason=verification["reason"], basis="ISSUER_LIST",
                               listed={key: verification[key] for key in ("issuer_list", "last_seen_at") if key in verification})
    if observed is not None and record.get("scopes_basis") == "INVENTORY":
        observed = observed.with_scopes(_scope_names(record.get("scopes")))
    return observed


def listed_observations(repo, settings, orchestrator) -> dict:
    """
    자격증명 ID -> 연동 목록 대조가 이긴 검증 결과(listed_observation). 상세와 다시 매기기가 목록과 같은 판정을 쓰게 목록 계산
    결과(캐시)에서 읽는다

    Args:
        repo: Repository
        settings: 설정 (없어도 된다)
        orchestrator: 스캔 orchestrator

    Returns:
        dict: {자격증명 ID 문자열: Observation}
    """
    return {record["credential_id"]: observed for record in _snapshot(repo, settings, orchestrator)["items"]
            if record.get("credential_id") and (observed := listed_observation(record)) is not None}


def listed_verification(repo, settings, orchestrator, credential_id, observed):
    """
    자격증명 하나의 위험도 계산용 검증 — 목록 계산 결과(캐시)의 그 행으로 listed_observation을 지난다(상세·다시 매기기가 목록과
    같은 유효성·권한을 쓴다)

    Args:
        repo: Repository
        settings: 설정 (없어도 된다)
        orchestrator: 스캔 orchestrator
        credential_id: 자격증명 ID
        observed: 검사 때 확인(latest_verification)

    Returns:
        Observation: 목록이 바꾼 검증, 목록에 그 행이 없으면 observed
    """
    for record in _snapshot(repo, settings, orchestrator)["items"]:
        if record.get("credential_id") == str(credential_id):
            return listed_observation(record, observed) or observed
    return observed


def _later(value, than) -> bool:
    """SaaS·클라우드 시각 하나가 다른 시각보다 뒤인지. ``than``을 읽을 수 없으면 비교할 시각이 없는 것으로 본다"""
    value, than = _when(value), _when(than)
    return bool(value) and (not than or _dt.datetime.fromisoformat(value) > _dt.datetime.fromisoformat(than))


def _merge(record, found):
    """발급처가 알린 것을 발견 행 자신의 사실을 덮지 않고 채운다"""
    record["issued"] = record.get("issued") or found["source"]
    sources = record.setdefault("issued_sources", [])
    if found["source"] not in sources:
        sources.append(found["source"])
    signals = record.setdefault("organization_access_signals", list(
        (record.get("issued") or {}).get("organization_access_signals", [])))
    seen = {(item["connection_id"], item["event_id"]) for item in signals}
    for signal in found["source"].get("organization_access_signals", []):
        if (signal["connection_id"], signal["event_id"]) not in seen:
            signals.append(signal)
            seen.add((signal["connection_id"], signal["event_id"]))
    if found["source"].get("match_basis") == "PRIVATE_KEY_PUBLIC_KEY":
        # 개인키 하나는 여러 인증서·앱에 등록될 수 있다. 등록 하나의 만료·소유자·범위·상태가 모든 등록의 개인키를
        # 설명하지 않는다
        return
    if found.get("issuer_evidence"):
        record.setdefault("_issuer_end_evidence", []).append({
            **found["issuer_evidence"], "evidence": "IDENTIFIER",
            "match_basis": found["source"].get("match_basis")})
    record["created_at"] = record["created_at"] or found["created"]
    record["expires_at"] = record["expires_at"] or found["expires"]
    record["expiry"] = _expiry(record["expires_at"], record["expiry"] == "none" or found["expiry_known"])
    # 발견의 사용 기록 새로 고침과 발급 목록 가운데 더 최근 것을 각자의 근거와 함께 쓴다
    if found["last_used"] and (not record["last_used"] or _later(found["last_used"], record["last_used"]["at"])):
        record["last_used"] = {"at": found["last_used"], "basis": found.get("last_used_basis", "ISSUER_REPORTED")}
    record["name"] = record["name"] or found["name"]
    record["hint"] = record["hint"] or found.get("hint")
    record["issuer"] = record["issuer"] or found["issuer"]
    if found["scopes"] and (not record["scopes"] or _wider(record["provider"], found["scopes"], record["scopes"])):
        record["scopes"], record["scopes_basis"] = found["scopes"], "INVENTORY"
    issuer = _issuer_verification(found)
    if record["verification"]["state"] == "unknown" and issuer["state"] != "unknown":
        record["verification"] = issuer


def _issued(rid, provider, found) -> dict:
    """발견 없이 발급 목록에만 있는 자격증명의 행"""
    credential_type = found["credential_type"]
    return {
        "id": rid, "credential_id": None, "finding_id": None, "entity_id": found["source"]["entity_id"],
        "provider": provider, "credential_type": credential_type, "category": category(credential_type),
        "kind": kind(credential_type, provider), "name": found["name"], "hint": found["hint"],
        "exposed": False, "status": None, "workflow_status": None, "acknowledged_at": None, "resolved_at": None,
        "exposure_state": None, "all_locations_removed": False,
        "active_location_count": 0, "removed_location_count": 0, "removal_pending_location_count": 0,
        # 노출 없는 발급 목록 항목은 늘 정보다(위험도 기준의 규칙은 노출된 자격증명에만 쓴다)
        "risk": "info",
        "verification": _issuer_verification(found),
        "owner": None, "access": None, "issuer": found["issuer"], "exposures": [], "exposure_count": 0, "location_count": 0,
        "first_seen_at": None, "last_seen_at": None, "created_at": found["created"], "expires_at": found["expires"],
        "expiry": _expiry(found["expires"], found["expiry_known"]),
        "last_used": {"at": found["last_used"], "basis": found.get("last_used_basis", "ISSUER_REPORTED")} if found["last_used"] else None,
        "scopes": found["scopes"], "scopes_basis": "INVENTORY" if found["scopes"] else None,
        "tags": [], "stage": None, "steps": {}, "contact": None,
        "recent_sources": [], "recent_sources_total": 0, "recent_sources_more": False,
        "annotations_revision": 0, "issued": found["source"], "issued_sources": [found["source"]],
    }


def _handling_status(workflow, notes) -> str:
    """
    목록의 처리 상태: 조치 전(pending) → 조치 중(action) → 조치 완료(done), 그 밖에 오탐(fp)·예외 처리(ignored)

    확인(ACKNOWLEDGED)한 발견은 검토 단계와 상관없이 조치 중이다. 열린 발견도
    조치 탭의 단계를 하나라도 진행 중·완료로 기록하면 조치 중이다. 발견의 상태는 바꾸지 않으므로 단계를 모두 시작 전으로
    되돌리면 다시 조치 전이 되고, 단계가 모두 완료여도 조치 완료는 운영자가 닫아야 한다.

    Args:
        workflow: 발견의 workflow_status
        notes: 발견 주석(steps)

    Returns:
        str: pending·action·done·fp·ignored
    """
    closed = _STATUS.get(workflow)
    if closed and closed != "pending":
        return closed
    started = any((step or {}).get("status") in _STEP_STARTED for step in (notes.get("steps") or {}).values())
    return "action" if workflow != "OPEN" or started else "pending"


def _excepted(record, held) -> None:
    """발급 목록 행에 운영자의 예외 처리(사유·사람·시각)를 싣는다. 처리 상태는 발견의 예외(IGNORED)와 같은 이름을 쓴다"""
    at = held["created_at"]
    record.update(status="ignored", workflow_status="IGNORED", exception={
        "reason": held["reason"], "by": held["created_by"], "at": at.isoformat() if hasattr(at, "isoformat") else at})


def _aws_found(issued) -> dict:
    """schema 1 인벤토리의 AWS 발급 행 하나(IAM 키 등)를 ``_entity_facts``와 같은 모양으로"""
    arn = issued.get("principal_arn") or issued.get("reference") or ""
    user = arn.rsplit("/", 1)[-1] if ":user/" in arn else None
    key_id = issued.get("identifier") or ""
    observed = issued.get("observed_at")
    credential_type = issued.get("credential_type") or "AWS_ACCESS_KEY"
    declared = inventory_type("aws", {"provider": "aws_iam", "object_id": key_id, "credential_type": credential_type})
    resource = issued.get("aws_resource") or {}
    expires = _when(issued.get("expires_at"))
    return {"name": user or resource.get("name") or resource.get("subject") or None, "credential_type": credential_type,
            "created": _when(issued.get("created_at")),
            # 접근 키는 만료되지 않는다. 서비스 API 키의 ExpirationDate, 인증서의 notAfter, 서비스 토큰의 만료는
            # SaaS·클라우드가 줄 때 모으고, 없으면 만료를 모른다
            "expires": expires, "expiry_known": credential_type == "AWS_ACCESS_KEY" or bool(expires),
            "last_used": _when(issued.get("last_used_at")),
            "issuer": {"name": user, "role": "IAM_USER", "basis": "aws_iam"} if user else None,
            "scopes": _scopes(resource.get("scopes") or []),
            # 예전 Cognito 행은 SaaS·클라우드가 알린 상태가 아니라 고정값 Active를 썼다
            "state": ("unknown" if credential_type == "AWS_COGNITO_CLIENT_SECRET" else
                      {"Active": "active", "Inactive": "inactive", "Expired": "expired",
                       "Revoked": "revoked"}.get(issued.get("state"), "unknown")),
            "hint": key_id[:4] + "••••••••" + key_id[-4:] if len(key_id) == 20 else None,
            "source": {"entity_id": None, "provider": "aws_iam", "origin": issued.get("connection_name") or "",
                       "tenant": issued.get("account_id") or "", "object_id": key_id,
                       "reference": issued.get("reference") or "", "region": issued.get("region") or "",
                       "type": declared["id"] if declared else None,
                       "role": declared.get("role", "credential") if declared else "credential",
                       "current": bool(issued.get("current_evidence")),
                       "last_used_status": (issued.get("iam_last_used") or {}).get("status", "NOT_COLLECTED"),
                       "iam_policies": issued.get("iam_policies"),
                       "creator": issued.get("creator"), "creator_status": issued.get("creator_status", "NOT_CONNECTED"),
                       "observed_at": isoformat(observed) if hasattr(observed, "isoformat") else observed}}


def _aws_session_found(rows) -> dict:
    """CloudTrail 발급 관측으로 만든 STS 세션 하나 (살아 있는 STS 세션 목록이 아니다)"""
    observations = [row["issued"] for row in rows]
    selected = max(observations, key=lambda item: (bool(item.get("current_evidence")), str(item.get("observed_at") or "")))
    found = _aws_found(selected)
    sessions = [item.get("session") or {} for item in observations]

    def unambiguous(name):
        values = {session.get(name) for session in sessions} - {None, ""}
        return next(iter(values)) if len(values) == 1 else None

    issuer = unambiguous("issuer_arn")
    role = "IAM_ROLE" if issuer and ":role/" in issuer else "IAM_USER" if issuer and ":user/" in issuer else None
    found.update(credential_type="AWS_STS_SESSION", name=unambiguous("session_name"), created=_when(unambiguous("issued_at")),
                 expires=_when(unambiguous("expires_at")), expiry_known=False,
                 issuer={"name": issuer, "role": role, "basis": "CLOUDTRAIL_STS_ISSUANCE"} if issuer else None,
                 state="unknown", last_used=None)
    declared = inventory_type("aws", {"provider": "aws_cloudtrail", "object_id": "", "credential_type": "AWS_STS_SESSION"})
    found["source"].update(provider="aws_cloudtrail", type="sts_session", role=(declared or {}).get("role", "credential"),
                           evidence="SESSION_ISSUED",
                           match_basis="ACCESS_KEY_ID", inventory_complete=False,
                           reasons=["OBSERVED_SESSION_ISSUANCE", "NOT_COMPLETE_SESSION_INVENTORY",
                                    "CURRENT_SESSION_VALIDITY_NOT_VERIFIED"])
    return found


def _session_shown(index, session_id, rows, now) -> bool:
    """
    CloudTrail STS 세션이 목록의 행이 되거나 발견 행에 붙을 수 있는지

    아니면 세션 정리(_aws_session_found)를 건너뛴다. 결과는 건너뛰지 않을 때와 같다: 노출·서명 주장·세션 토큰 조각과
    이어지지 않고 하나로 알려진 만료가 지났거나 없는 세션은 아무 행도 만들거나 바꾸지 않는다. 90일 CloudTrail
    수집에는 끝난 세션이 수천 개라 요청마다 모두 정리하면 목록이 느려진다.

    Args:
        index: 발견 행 색인
        session_id: 세션 접근 키 ID
        rows: 그 세션의 발급 관측 행
        now: 기준 시각

    Returns:
        bool: 정리해야 하면 True
    """
    if session_id in index.aws or session_id in index.bedrock_signers or session_id in index.sigv4_signers:
        return True
    if index.key_id and any(row["issued"].get("session_token_key_id") == index.key_id
                            and ("AWS_SESSION_TOKEN", row["issued"].get("session_token_fingerprint")) in index.value
                            for row in rows):
        return True
    ends = {(row["issued"].get("session") or {}).get("expires_at") for row in rows} - {None, ""}
    expiry = timestamp(_when(next(iter(ends)))) if len(ends) == 1 else None
    return expiry is not None and expiry > now


def _session_reads(index, now) -> dict:
    """
    목록이 읽을 STS 세션 발급: 최근 것과, 오래됐어도 _session_shown이 발견 행에 잇는 것 (report의 sessions)

    _session_shown에 잇는 경우를 더하면 여기에도 더한다(아니면 그 세션은 DB에서 읽지 않는다).

    Args:
        index: 발견 행 색인 (키만 쓴다)
        now: 기준 시각

    Returns:
        dict: before(이보다 오래된 발급은 keep에 든 것만 읽는다)·keep_ids·keep_tokens
    """
    return {"before": now - _SESSION_LOOKBACK,
            "keep_ids": set(index.aws) | set(index.bedrock_signers) | set(index.sigv4_signers),
            "keep_tokens": {value for kind, value in index.value if kind == "AWS_SESSION_TOKEN"}}


def _bedrock_relations(index, identifier, found):
    """토큰이 서명 키로 주장한 접근 키의 발급 행을 그 토큰의 발견 행에 관계(claimed_signer)로 붙인다"""
    for signers, basis in ((index.bedrock_signers, "BEDROCK_SIGV4_SIGNER_ID"),
                           (index.sigv4_signers, "SIGV4_PRESIGNED_SIGNER_ID")):
        for record in signers.get(identifier, []):
            # 토큰은 이 서명자를 주장할 뿐이다. 서명은 검증하지 않으므로 위조한 토큰은 어떤 키든 댈 수 있다
            source = {**found["source"], "relation": "claimed_signer", "match_basis": basis,
                      "signature_verified": False}
            relations = record.setdefault("related_sources", [])
            if source not in relations:
                relations.append(source)


def _public_key_link(index, item):
    """AWS 행이 올린 공개 키를 만들어 내는 개인키를 가진 발견 행과 그 연결 근거"""
    for key_kind, field in (("spki-sha256", "public_key_spki_sha256"), ("ssh-sha256", "public_key_ssh_sha256")):
        if item.get(field) and (link := issuer_links.public_key(key_kind, item[field])) in index.links:
            return index.links[link], index.bases.get(link, "PRIVATE_KEY_PUBLIC_KEY")
    return None, None


def _merge_public_keys(index, rows) -> bool:
    """관측마다 다른 수집에 없는 공개 자료가 있을 수 있어 모두 맞춰 본다. 하나라도 노출과 이어졌는지 돌려준다"""
    linked_any = False
    for row in rows:
        item = row["issued"]
        linked, basis = _public_key_link(index, item)
        if linked is not None:
            found = _aws_found(item)
            found["source"]["match_basis"] = basis
            _merge(linked, found)
            linked_any = True
    return linked_any


def _exposure_records(repo, settings, contract, key_id, findings, found, now):
    """
    발견 행과 발급 항목을 이어 줄 색인

    Args:
        repo: Repository
        settings: 설정
        contract: 지금의 지문 계약
        key_id: 지문 키 ID
        findings: 모든 finding
        found: findings의 (finding, 자격증명, 노출) 목록
        now: 기준 시각

    Returns:
        tuple: (_Index, found 순서의 발견 행 목록)
    """
    notes = AnnotationStore(repo).many([f.id for f in findings])
    from cremore.engine.governance.ownership_store import ContextStore

    contexts = ContextStore(repo).summaries([f.id for f in findings])
    index, out = _Index(contract, key_id), []
    # 조직 규칙은 그 값이 무엇인지 정한다. 그 규칙의 일치는 규칙의 분류를 따른다
    declared = {rule_credential_type(rule): rule.category for rule in repo.list_rules() if rule.category}
    from cremore.engine.coverage.metadata_correlation_engine import latest_token_use
    from cremore.engine.coverage.metadata_store import MetadataStore
    from cremore.engine.risk.risk_criteria_store import criteria as risk_criteria

    last_use = latest_token_use(MetadataStore(repo), ((finding.id, exposures) for finding, _, exposures in found))
    from cremore.engine.onboarding.connection_store import content_owner_kinds

    shown = content_owner_kinds(repo, SHOWN_AS)
    criteria = risk_criteria(repo)
    for finding, cred, exposures in found:
        record = _exposed(finding, cred, exposures,
                          notes.get(finding.id) or {}, settings, contexts.get(finding.id), shown, criteria=criteria)
        last_used = last_use.get(finding.id)
        if last_used and _later(last_used, (record["last_used"] or {}).get("at")):
            record["last_used"] = {"at": last_used, "basis": "GITHUB_AUDIT"}
        if record["credential_type"] in declared:
            record["category"] = declared[record["credential_type"]]
            record["kind"] = kind_of(record["category"], record["provider"])
        # 오탐은 자격증명이 아니다. 같은 값의 발급 키는 따로 행으로 남는다
        if cred is not None and finding.workflow_status != "FALSE_POSITIVE":
            index.add(cred, exposures, record)
        out.append(record)
    _fold_aws_key_ids(index, out)
    return index, out


def _fold_aws_key_ids(index, out) -> None:
    """
    같은 AWS 접근 키의 '키 ID만' 발견 행을 그 키 쌍 발견 행에 접는다 — 키 하나가 목록에 두 행으로 보이지 않게

    목록 행만 바꾼다: 저장된 발견·노출·위험도·처리 상태는 그대로다. 키 ID만 보인 곳은 비밀이 드러난 곳이 아니어서 키 쌍 행의
    노출 위치·공개 범위·위험 판단에 섞지 않고 same_key_id(접힌 발견마다 발견 ID·위험도·처리 상태·노출 위치)로 단다.
    키 ID가 같은 키 쌍 행이 정확히 하나일 때만 접는다(둘 이상이면 어느 비밀과 짝인지 모른다). 오탐 행은 색인에 없어 접지 않는다.
    발급 목록·소유 조회가 값·키 ID로 이 행을 찾는 색인도 키 쌍 행을 가리키게 바꾼다

    Args:
        index: _exposure_records의 색인 (바꾼다)
        out: 발견 행 목록 (접힌 행을 뺀다)
    """
    pairs, key_ids = {}, []
    for cred, _exposures, record in index.exposure_records:
        if cred.provider == "aws" and cred.identifier and cred.credential_type == "AWS_ACCESS_KEY":
            pairs.setdefault(cred.identifier, []).append(record)
        elif cred.provider == "aws" and cred.identifier and cred.credential_type == "AWS_ACCESS_KEY_ID":
            key_ids.append((cred.identifier, record))
    into = {}
    for key_id, record in key_ids:
        if len(pair := pairs.get(key_id, [])) != 1:
            continue
        pair[0].setdefault("same_key_id", []).append({name: record[name] for name in (
            "finding_id", "credential_id", "credential_type", "risk", "workflow_status", "active_location_count",
            "exposures")})
        into[id(record)] = pair[0]
    for table in (index.value, index.aws, index.links, index.digest):
        for key, record in table.items():
            if id(record) in into:
                table[key] = into[id(record)]
    out[:] = [record for record in out if id(record) not in into]


# 목록 계산 결과 캐시: 사용자와 상관없는 설치 전체의 목록이다. 계산은 한 번에 하나만 하고(기다린 요청은 그 결과를
# 쓴다), 이 API의 변경 요청이 세대를 올리면 버린다
_CACHE_LOCK = threading.Lock()
_CACHE = {"generation": 0, "value": None, "built_generation": -1, "at": 0.0}


def invalidate() -> None:
    """이 API 프로세스의 변경(저장·요청·보고 등) 뒤에 목록 캐시를 버린다"""
    _CACHE["generation"] += 1


def cached(repo, settings, orchestrator) -> dict:
    """
    build의 결과를 CREDENTIAL_RECORDS_CACHE_SECONDS 동안 다시 쓴다 (목록 API용)

    Args:
        repo: Repository
        settings: 설정
        orchestrator: 스캔 orchestrator

    Returns:
        dict: build와 같은 모양
    """
    value = _snapshot(repo, settings, orchestrator)
    # 노출 현황 8주 추이의 날짜별 기록(몇 분에 한 번). 잠금 밖에서 써서 다른 목록 읽기를 막지 않는다
    from cremore.service import exposure_trend_service

    exposure_trend_service.record(repo, value)
    return value


def _snapshot(repo, settings, orchestrator) -> dict:
    """build의 결과를 CREDENTIAL_RECORDS_CACHE_SECONDS 동안 다시 쓴다(계산은 한 번에 하나)"""
    with _CACHE_LOCK:
        generation = _CACHE["generation"]
        if (_CACHE.get("repo") is repo and _CACHE["value"] is not None and _CACHE["built_generation"] == generation
                and time.monotonic() - _CACHE["at"] < CREDENTIAL_RECORDS_CACHE_SECONDS):
            return _CACHE["value"]
        value = build(repo, settings, orchestrator)
        # 계산하는 동안 변경이 있었으면 이 결과는 다음 읽기에 쓰지 않는다
        _CACHE.update(repo=repo, value=value, built_generation=generation, at=time.monotonic())
    return value


# 목록 응답 JSON: 같은 계산 결과에는 한 번만 만든다. 3만 행이면 응답이 약 80MB라 주기 조회마다
# 다시 직렬화하면 그것만으로 1초를 넘고 요청마다 같은 크기의 메모리를 새로 쓴다.
_ENCODED_LOCK = threading.Lock()
_ENCODED = {}


def encoded(repo, settings, orchestrator) -> bytes:
    """
    cached()의 결과를 목록 API 응답 JSON으로

    Args:
        repo: Repository
        settings: 설정
        orchestrator: 스캔 orchestrator

    Returns:
        bytes: UTF-8 JSON
    """
    from pydantic_core import to_json

    value = cached(repo, settings, orchestrator)
    with _ENCODED_LOCK:
        made = _ENCODED.get("records")
        if made is None or made[0] is not value:
            made = (value, to_json(value))
            _ENCODED["records"] = made
        return made[1]


def build(repo, settings, orchestrator, *, now=None) -> dict:
    """
    자격증명 목록 전체와 발급·노출 요약

    Args:
        repo: Repository
        settings: 설정
        orchestrator: 스캔 orchestrator (탐지 규칙·지문 키·탐지 정책 다이제스트)
        now: 지금 시각 (없으면 현재 UTC)

    Returns:
        dict: items(행)·total·complete(상한 안에서 모두 읽었는지)·coverage(대조 요약)·
            generated_at
    """
    from cremore.engine.coverage.coverage_model import Contract
    from cremore.engine.coverage.metadata_correlation_engine import (
        association,
        issuer_observation_evidence,
    )
    from cremore.engine.coverage.metadata_store import MetadataStore
    from cremore.engine.coverage.provider_correlation_engine import github_identity_link
    from cremore.engine.coverage.provider_registry_engine import ADAPTERS
    from cremore.engine.coverage.vault_correlation_engine import REPORT_LIMIT, report
    from cremore.engine.detection.provider_verifier_engine import load_default_verifiers

    now = now or _dt.datetime.now(_dt.UTC)
    orchestrator.refresh_rules()
    # 표시(미지원인지)는 등록된 검증기로 가른다. 설치가 확인을 잠그면 탐지 엔진이 등록하지 않으므로 여기서 등록한다
    load_default_verifiers()
    checks = verification_checks(repo, settings)
    contract = Contract(engine_digest=orchestrator.engine.detection_digest,
                        policy_digest=orchestrator.coverage_policy_digest).model_dump()
    key = orchestrator.config.fingerprint_key
    key_id = hashlib.sha256(key).hexdigest() if key else None
    # 1. 발급·사용·노출 비교 보고서를 출처별로 나눈다. 이 목록에서 쓰지 않는 USAGE 본문은 두 저장소 모두 DB에서 빼고 읽어
    # 수십만 사용 이벤트가 발급·생성 근거의 조회 예산과 메모리를 소진하지 않게 한다.
    # 끝난 STS 세션도 발견 행과 이어질 때만 쓰인다(_session_shown). STS 자격증명은 길어야 36시간이라 그보다 오래된
    # 발급은 발견 행이 가리키는 키 ID·세션 토큰 지문만 읽는다. 90일 CloudTrail에는 수만 개라 요청마다 읽으면 느리다
    # 발견 행과 그 색인을 먼저 만들고 같은 색인으로 읽을 세션을 정한다. 보고서에는 읽은 finding·노출을
    # 넘겨 다시 읽지 않는다.
    findings = repo.list_findings()
    found = list(repo.findings_with_exposures([f.id for f in findings]))
    found = [(finding, cred, named) for (finding, cred, _), named in zip(found, gitlab_paths(repo, [e for *_, e in found]))]
    index, out = _exposure_records(repo, settings, contract, key_id, findings, found, now)
    store = MetadataStore(repo)
    listed, inventory_truncated = store.issuer_items(limit=REPORT_LIMIT)
    collections = {row["id"]: row for row in store.list_connections()}
    # 종류별 상한에 걸렸으면 비교 보고서가 자기 예산으로 완전성을 다시 확인한다.
    inventory = None if inventory_truncated else ([row for row in listed if row["object_kind"] == "credential"], collections)
    compared = report(repo, contract, limit=REPORT_LIMIT, now=now, fingerprint_key_id=key_id, private_aliases=True,
                      include_usage=False, sessions=_session_reads(index, now), found=found, issuer_inventory=inventory)
    by_key, by_session = {}, {}
    # IAM 사용자 키 밖의 AWS 인벤토리는 유형으로도 구분한다: ID가 여러 서비스에서 온다
    by_resource, owner_lookups = {}, {}
    for row in compared["items"]:
        if (row["origin"] == "ISSUANCE" and row["issued"].get("evidence") == "ISSUED" and row["identifier"]
              and row["credential_type"] in _AWS_RESOURCE_ROWS):
            item = row["issued"]
            identity = (row["credential_type"], item.get("account_id"), item.get("region"),
                        item.get("reference"), row["identifier"])
            by_resource.setdefault(identity, []).append(row)
        elif row["origin"] == "ISSUANCE" and row["issued"].get("evidence") == "ISSUED" and row["identifier"]:
            by_key.setdefault(row["identifier"], []).append(row)
        elif row["origin"] == "OWNER_LOOKUP":
            owner_lookups.setdefault(row["identifier"], []).append(row)
        elif (row["origin"] == "ISSUANCE" and row["issued"].get("evidence") == "SESSION_ISSUED"
              and str(row["identifier"]).startswith("ASIA")
              and (row["issued"].get("session") or {}).get("outcome") == "SUCCEEDED"):
            by_session.setdefault(row["identifier"], []).append(row)

    # 3. 발급 목록 행
    owners = {provider: registration.owners for provider, registration in ADAPTERS.items() if registration.owners}
    bridge_complete = index.prepare_bridge(store)
    complete = bridge_complete and not inventory_truncated
    usage = store.latest_usage([entity["id"] for entity in listed])
    creators = store.explicit_creators([entity["id"] for entity in listed])
    # 발급처의 최근 수집이 아직 자격증명을 목록에 올리는지(보고서와 같은 검사)
    representatives, stable_ids = {}, {}
    matches = {entity["id"]: index.match(entity) for entity in listed}
    groups = pat_observation_groups(listed)
    for group in groups:
        linked_ids = {row["id"] for e in group if (row := matches[e["id"]][0]) is not None}
        if len(linked_ids) > 1:
            continue
        # 같은 등급이면 classic PAT·OAuth·App 사용자 토큰과 SSO는 최근 제공된 내용으로 표시하되 목록 ID는 유지한다.
        if group[0]["object_id"].startswith(("inventory:classic_pat:", "inventory:oauth_app_user_token:",
                                              "inventory:github_app_user_token:", "sso:")):
            stable_id = min(e["id"] for e in group)
            group.sort(key=lambda e: timestamp(e["summary"]["provenance"].get("provider_generated_at"))
                       or e["observed_at"], reverse=True)
        else:
            stable_id = None
            group.sort(key=lambda e: str(e["id"]))
        parent, *others = sorted(group, key=lambda e: (
            matches[e["id"]][0] is None, not e["object_id"].startswith("inventory:")))
        if stable_id is not None:
            stable_ids[parent["id"]] = stable_id
        for other in others:
            representatives[other["id"]] = parent["id"]
    github_sso, access_signals, truncated = github_sso_inventory_evidence(
        store, listed, limit=REPORT_LIMIT, representatives=representatives)
    complete = complete and not truncated
    enterprise_parents = {**github_sso, **fine_grained_pat_parents(store, groups, limit=REPORT_LIMIT)}
    aliases = {eid: (parent, "PROVIDER_ID") for eid, parent in representatives.items()}
    for eid, export in github_sso.items():
        aliases[eid] = representatives.get(export, export), "SSO_AUTHORIZED_CREDENTIAL_ID"
    listed.sort(key=lambda entity: entity["id"] in aliases)
    github_records = {}
    observation_cache = {}
    identity_link = github_identity_link()
    # 발급 목록이 비면 대조할 행이 없으니 발견 쪽 근거를 훑지 않는다
    app_evidence = [entry for entry in index.relations
                    if identity_link.app_association_evidence(*entry[:2])] if listed else []
    for entity in listed:
        found = _entity_facts(entity, owners)
        if scope := pat_inventory_scope(entity):
            found["source"]["inventory_scope"] = scope
        if entity["id"] in enterprise_parents:
            found["source"]["enterprise_entity_id"] = str(enterprise_parents[entity["id"]])
        evidence = issuer_observation_evidence(
            store, entity, collections.get((entity["observation_run"] or {}).get("connection_id")),
            now=now, cache=observation_cache)
        found["issuer_evidence"] = evidence
        found["source"].update(current=evidence["current_evidence"], reasons=evidence["reasons"])
        found["source"]["organization_access_signals"] = access_signals.get(entity["id"], [])
        if entity["id"] in creators:
            found["source"]["creator_name"] = creators[entity["id"]]
        observed_use = usage.get(entity["id"])
        if observed_use and (not found["last_used"] or observed_use["at"] > found["last_used"]):
            found.update(last_used=observed_use["at"], last_used_basis=observed_use["basis"])
        linked, basis = matches[entity["id"]]
        if alias := aliases.get(entity["id"]):
            parent_record = github_records.get(alias[0])
            if parent_record is not None and (linked is None or linked is parent_record and entity["id"] in github_sso):
                linked, basis = parent_record, alias[1]
        if app_evidence and identity_link.app_association_entity(entity):
            for credential, exposures, related in app_evidence:
                if related is not linked and (relation := association(entity, credential, exposures)):
                    related.setdefault("related_sources", []).append({**found["source"], **relation})
        if (linked is None and entity.get("provider") == "gitlab"
                and str(entity.get("object_id") or "").startswith("deploy_token:")
                and (deploys := index.gitlab_deploy.get((str(entity.get("origin") or "").rstrip("/"),
                                                         str(entity["object_id"]).removeprefix("deploy_token:"))))):
            # 같은 GitLab의 같은 배포 토큰 ID(같은 파일의 기본 사용자 이름). 목록에 값이 없어 활성은 보지 않고 폐기·만료만
            found["source"]["match_basis"] = "GITLAB_DEPLOY_TOKEN_USERNAME"
            for deployed in deploys:
                _merge(deployed, found)
                if found["source"].get("current") and found["state"] in ("revoked", "expired"):
                    _listed(deployed, found["state"], found["source"]["observed_at"], "GITLAB_DEPLOY_TOKENS", proves=True)
            continue
        gitlab_value = entity.get("provider") == "gitlab" and _GITLAB_VALUE_OBJECT.fullmatch(str(entity.get("object_id") or ""))
        if linked is not None:
            found["source"]["match_basis"] = basis
            if entity["id"] in index.bridge_events:
                found["source"]["events"] = index.bridge_events[entity["id"]]
            _merge(linked, found)
            github_records[entity["id"]] = linked
            if gitlab_value and found["source"].get("current"):
                # 값 지문이 같은 목록 행: 켜짐 → 활성, active false → 비활성
                _listed(linked, found["state"], found["source"]["observed_at"], "GITLAB_TOKEN_VALUES", proves=True)
            elif gitlab_value and "NOT_IN_LATEST_COMPLETE_LISTING" in found["source"].get("reasons", []):
                # 그 목록(작업)의 가장 최근 수집이 완전한데 없다 → 지웠거나 바꿨다
                _listed(linked, "inactive", now, "GITLAB_TOKEN_VALUES", proves=True,
                        reason="NOT_IN_LATEST_COMPLETE_LISTING", last_seen_at=found["source"]["observed_at"])
            continue
        if gitlab_value:
            continue  # 값 지문 대조용으로만 읽은 행이다(노출과 이어지지 않으면 따로 행을 만들지 않는다)
        if found["source"]["role"] != "credential":
            continue
        if entity.get("provider") == "okta" and entity.get("object_kind") == "context":
            continue
        if entity.get("object_kind") != "credential" and not found["source"]["type"]:
            continue
        record = _issued("issued:" + str(stable_ids.get(entity["id"], entity["id"])), entity["provider"], found)
        github_records[entity["id"]] = record
        out.append(record)
    # 3-1. GitHub 스냅샷 관측과 secret scanning 경고
    snapshots = store.snapshot_matches(index.digest, limit=REPORT_LIMIT)
    complete = complete and not snapshots["truncated"]
    for entity in snapshots["items"]:
        linked, basis = index.match(entity)
        if linked is not None:
            found = _entity_facts(entity, owners)
            evidence = issuer_observation_evidence(
                store, entity, collections.get((entity["observation_run"] or {}).get("connection_id")),
                now=now, cache=observation_cache)
            found["issuer_evidence"] = evidence
            found["source"].update(current=evidence["current_evidence"], reasons=evidence["reasons"])
            found["source"].update(snapshot_observation=True, match_basis=basis)
            _merge(linked, found)
    # 이어지지 않은 스냅샷 행으로 새 자격증명 행을 만들지 않는다
    from cremore.engine.github.alert_link_engine import related_alerts

    sources = repo.list_connections()
    for credential, exposures, related in index.exposure_records:
        for exposure in exposures:
            for source in related_alerts(credential, exposure, sources, key_id=key_id,
                                        engine_digest=contract["engine_digest"], policy_digest=contract["policy_digest"]):
                if source not in related.setdefault("related_sources", []):
                    related["related_sources"].append(source)
                    # GitHub 비밀 검사가 같은 값으로 본 유효성(값 지문이 같다 — 값을 본 판정이라 활성도 그대로 쓴다)
                    _listed(related, source["validity"], source.get("observed_at"), "GITHUB_SECRET_SCANNING", proves=True)
    # 4. AWS 발급 행: 접근 키
    for key_id_, rows in by_key.items():
        rows.sort(key=lambda row: not row["issued"].get("current_evidence"))
        found = _aws_found(rows[0]["issued"])
        if found["credential_type"] == "AWS_ACCESS_KEY":
            _bedrock_relations(index, key_id_, found)
        if found["credential_type"] in AWS_PUBLIC_KEY_TYPES:
            _merge_public_keys(index, rows)
            continue
        if found["credential_type"] == "AWS_SERVICE_SPECIFIC_CREDENTIAL" and (
                services := _service_targets(index, rows[0]["issued"], key)):
            # 서비스 전용 자격은 비밀번호만 다시 만들 수 있어 목록의 활성은 찾은 값이 맞다는 뜻이 아니다(검사 때 결론이 없을 때만)
            for linked in services:
                _merge(linked, found)
                _iam_listed(linked, found, proves=False, issuer_list="AWS_IAM_SERVICE_CREDENTIALS", now=now)
            continue
        smtp = index.ses.get(key_id_, []) if found["credential_type"] == "AWS_ACCESS_KEY" else []
        for linked in smtp:
            _merge(linked, found)
            _iam_listed(linked, found, proves=False)
        if found["credential_type"] == "AWS_ACCESS_KEY" and found["state"] != "active":
            # 서명한 키가 꺼졌으면 그 키로 서명한 URL도 쓸 수 없다(살아 있어도 URL 만료는 따로라 활성은 보지 않는다)
            for signed in index.sigv4_signers.get(key_id_, []):
                if signed["credential_type"] == "AWS_S3_PRESIGNED_URL":
                    _iam_listed(signed, found, proves=True)
        if (linked := index.aws.get(key_id_)) is not None:
            _merge(linked, found)
            _iam_listed(linked, found, proves=linked["credential_type"] in _KEY_ID_TYPES)
            continue
        if smtp:
            continue
        if found["source"]["role"] != "credential":
            continue
        out.append(_issued("issued:aws:" + key_id_, "aws", found))
    # STS 세션
    for session_id, rows in by_session.items():
        # 아래에 세션을 발견 행에 잇는 경우를 더하면 _session_shown과 _session_reads에도 더한다(아니면 그 세션을 건너뛴다)
        if not _session_shown(index, session_id, rows, now):
            continue
        found = _aws_session_found(rows)
        _bedrock_relations(index, session_id, found)
        linked_any = False
        for row in rows:
            item = row["issued"]
            if (index.key_id and item.get("session_token_key_id") == index.key_id
                    and (token := index.value.get(("AWS_SESSION_TOKEN", item.get("session_token_fingerprint"))))):
                component = {**found, "source": {**found["source"], "match_basis": "SESSION_TOKEN_COMPONENT",
                             "reasons": [*found["source"].get("reasons", []), "NOT_COMPLETE_SESSION_MATERIAL"]}}
                _merge(token, component)
                linked_any = True
        if (linked := index.aws.get(session_id)) is not None:
            _merge(linked, found)
            linked_any = True
        # 발급이 아직 지나지 않은 만료를 알린 세션만 따로 행이 된다. 끝났거나 만료가 없는 세션은 노출 옆에만 보인다.
        expiry = timestamp(found["expires"])
        if not linked_any and found["source"]["role"] == "credential" and expiry is not None and expiry > now:
            out.append(_issued("issued:aws-session:" + session_id, "aws", found))
    # 서비스 리소스(ID가 여러 서비스에서 오는 행)
    resource_names = Counter((identity[0], identity[-1]) for identity in by_resource)
    for identity, rows in by_resource.items():
        credential_type = identity[0]
        rows.sort(key=lambda row: not row["issued"].get("current_evidence"))
        # 공개 키는 노출 옆에만 보인다. credential 역할인 것(CA 키가 역할 인증서를 찍는 Roles Anywhere 번들 앵커)은
        # 따로 행도 되지만, 키를 가리키지 않는 Private CA 앵커는 그러지 않는다
        if credential_type in AWS_PUBLIC_KEY_TYPES and (
                _merge_public_keys(index, rows) or _aws_found(rows[0]["issued"])["source"]["role"] != "credential"
                or not any(row["issued"].get("public_key_spki_sha256") for row in rows)):
            continue
        item = rows[0]["issued"]
        found = _aws_found(item)
        linked = None
        if (credential_type in AWS_VALUE_TYPES and index.key_id and item.get("issuer_value_key_id") == index.key_id
                and item.get("issuer_value_fingerprint")):
            # 발급처가 이 키의 값을 돌려줬다. 같은 바이트의 노출은 키를 건 HMAC도 같다
            fingerprint_ = item["issuer_value_fingerprint"]
            linked = index.value.get((credential_type, fingerprint_)) or index.value.get(("OPAQUE_VALUE", fingerprint_))
            if linked is not None:
                found["source"]["match_basis"] = "VALUE_FINGERPRINT"
        if linked is not None:
            _merge(linked, found)
            if credential_type in AWS_SERVICE_KEY_LISTS:
                # 발급처가 돌려준 값과 지문이 같다: 목록에 있으면(꺼짐·만료가 아니면) 그 값이 지금 쓰이는 키다. IVS 스트림 키는
                # 켜짐 칸이 없어 목록에 있음이 곧 활성이다
                listed = {**found, "state": "active" if found["state"] == "unknown" and credential_type == "AWS_IVS_STREAM_KEY"
                          else found["state"]}
                _iam_listed(linked, listed, proves=True, issuer_list=AWS_SERVICE_KEY_LISTS[credential_type], now=now)
            continue
        if found["source"]["role"] != "credential":
            continue
        record_id = f"issued:aws:{credential_type.lower()}:{identity[-1]}"
        # 예전 이름이 리소스 둘 이상을 가리킬 때만 ID를 늘리고, 아니면 기존 바로가기 링크를 유지한다
        if resource_names[(credential_type, identity[-1])] > 1:
            record_id += ":" + digest(identity)
        out.append(_issued(record_id, "aws", found))
    # 소유자 조회
    for key_id_, rows in owner_lookups.items():
        targets = [record for record in (index.aws.get(key_id_), *index.ses.get(key_id_, [])) if record is not None]
        if not targets:
            continue
        rows.sort(key=lambda row: not row["issued"].get("current_evidence"))
        item = rows[0]["issued"]
        # 소유 계정의 IAM이 이 키 ID에 답했다: 누구의 키인지일 뿐, 비밀이 유효하다는 뜻이 아니다
        source = {**_aws_found(item)["source"], "relation": "owner", "match_basis": "IAM_ACCESS_KEY_LAST_USED",
                  "owner_arn": item.get("principal_arn") or item.get("reference") or "",
                  "user_returned": bool(item.get("principal_arn")),
                  "reasons": ["KEY_ID_LOOKUP_ONLY"] + ([] if item.get("principal_arn") else ["OWNER_USER_NOT_RETURNED"])}
        for linked in targets:
            relations = linked.setdefault("related_sources", [])
            if source not in relations:
                relations.append(source)
    _iam_gone(compared, index, key)
    # 5. 기록 단계 판정(연동 목록 대조와 검사 때 확인 합치기), 발급처가 알린 끝과 기록된 만료. 운영자가 예외로 정한 발급 목록
    # 행(inventory_exception_service)은 노출·발견이 없을 때만 예외로 싣는다. 나중에 노출되면 발견의 처리 상태를 따른다
    from cremore.engine.store.inventory_exception_store import InventoryExceptionStore

    exceptions = InventoryExceptionStore(repo).all()
    for record in out:
        _record_stage(record)
        _wider_scopes(record)
        if (held := exceptions.get(record["id"])) is not None and not record["exposed"] and not record.get("finding_id"):
            _excepted(record, held)
        record.setdefault("organization_access_signals", (record.get("issued") or {}).get("organization_access_signals", []))
        evidence = record.pop("_issuer_end_evidence", [])
        if record["verification"]["state"] == "active":
            ended = later_issuer_end(record["verification"].get("at"), evidence)
            if ended:
                record["verification"] = {
                    "state": "revoked", "at": isoformat(timestamp(ended["provider_time"])),
                    "basis": "ISSUER_REPORTED", "reason": "ISSUER_REPORTED_ENDED_AFTER_VERIFICATION",
                    "issuer_state": ended["state"], "issuer_source": ended.get("source"),
                    "match_basis": ended.get("match_basis"), "previous_verification": record["verification"]}
        # 기록된 만료 전에 받은 활성 답은 그 시각이 지나면 더는 성립하지 않는다. SaaS·클라우드 확인이 기록한 만료와 같다
        # (cremore.engine.risk.verification_record_engine.latest_verification). 만료 뒤나 시각 없는 확인 답은 그대로 둔다:
        # 만료는 기록의 날짜이지 확인이 아니며, 콘솔이 지났다는 것을 따로 보인다. 발급처 목록의 활성은 써 본 확인이 아니라
        # 목록에 있다는 뜻이라 관측 시각과 상관없이 만료로 끝난다(GitHub: 만료된 토큰은 인증에 쓸 수 없다,
        # docs.github.com/en/authentication/keeping-your-account-and-data-secure/token-expiration-and-revocation)
        expiry = timestamp(record["expires_at"])
        checked = timestamp(record["verification"].get("at"))
        if (record["verification"]["state"] == "active" and expiry is not None and expiry <= now
                and (record["verification"].get("basis") == "ISSUER_REPORTED" or checked is not None and checked < expiry)):
            record["verification"] = {**record["verification"], "state": "expired",
                                      "reason": "RECORDED_PROVIDER_EXPIRATION_ELAPSED",
                                      "previous_verification": record["verification"]}
        # 6. 화면 표시(DISPLAYS)와 까닭
        if (check := record.pop("_check", None)) is not None and record["exposed"]:
            display, why = display_verification(record["verification"], credential_type=record["credential_type"],
                                                rules=check["rules"], error=check["error"], checks=checks)
            record["verification"] = {**record["verification"], "display": display, **({"why": why} if why else {})}
    return {"items": out, "total": len(out),
            "complete": bool(compared["summary"].get("complete", True)) and complete,
            "coverage": compared["summary"], "generated_at": now.isoformat()}

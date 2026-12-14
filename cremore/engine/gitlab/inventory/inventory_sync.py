"""
GitLab 최상위 그룹의 발급 목록 수집: 그룹·프로젝트 액세스 토큰, 그룹·프로젝트 배포 토큰, 회사 계정의 개인 액세스 토큰·SSH 키
(GitLab.com)의 값 없는 메타데이터

등록된 schema 2 adapter(provider_registry_engine의 "gitlab")다. 연결의 수집 토큰(역할 credential — 그룹 Owner, read_api)으로
collect_call_engine.send만 부른다. 순서: 그룹(숫자 ID) → 그룹 액세스 토큰 → 그룹 배포 토큰 → (GitLab.com) 회사 계정의 개인 액세스
토큰·SSH 키(groups/:id/manage/* — 그 최상위 그룹의 회사 계정 것만) → 프로젝트 목록(하위 그룹 포함) → 프로젝트마다 액세스 토큰·배포
토큰. 이 목록 API들은 토큰 값을 돌려주지 않는다(SSH 키는 공개 키 쪽만). 감사를 켠 수집(능력 audit — 연결의 감사 로그 수집을 골랐을
때, Premium 이상)은 그 뒤 기간 안의 그룹·프로젝트 감사 이벤트 가운데 토큰 관련만 ProviderEvent로 싣는다(대상이 토큰이면 같은 객체 ID).
감사만 켠 수집(능력 audit 하나)은 토큰 목록을 읽지 않고 토큰 보고도 내지 않는다: 그룹 → 요금제 → 프로젝트 목록(프로젝트 감사 이벤트) →
그룹 액세스 토큰 목록 첫 쪽(감사 거절을 나눌 Owner 근거 — 행은 싣지 않는다) → 감사 이벤트.

GitLab.com은 먼저 최상위 그룹의 요금제를 읽어 Premium 미만(Free)이면 그 요금제에 없는 목록(그룹·프로젝트 액세스 토큰, 회사 계정)과
감사 이벤트를 부르지 않는다(그런 토큰이 있을 수 없어 빠진 목록이 아니다 — 감사 보고만 NOT_REQUESTED GITLAB_PLAN_PREMIUM_FEATURE로
실행을 일부 완료로 만들지 않고, 감사만 켠 수집이면 읽은 것이 없어 UNSUPPORTED). 자체 운영 CE·Free의 감사도 같다.
한 목록이 거절(401·403)·없음(404 — 요금제·판)·모양 틀림이면 그 목록만 빠지고 실행은 PARTIAL(까닭 코드)이다. 빠진 목록의 토큰이
없다는 뜻이 아니다. 429·5xx·전송 실패는 실행 전체를 나중에 다시 한다. 그룹 자체를 읽지 못하면 실행이 실패한다.

감사 API의 거절은 연결 확인과 같은 분류(collect_call_engine.audit_refusal)로 나눈다: 그룹 감사 API의 401은 인증 실패(감사 보고 FAILED
GITLAB_AUDIT_EVENTS_AUTH_FAILED), 그룹 토큰 목록도 거절된 토큰의 403은 권한·정책 거절(FAILED GITLAB_AUDIT_EVENTS_ACCESS_DENIED), 그 밖의
403·404는 원인 미확인(UNKNOWN GITLAB_AUDIT_EVENTS_UNCONFIRMED — Free 등 요금제일 수도 있지만 단정하지 않는다). 어느 쪽이든 감사 보고만
그렇고 토큰 보고는 읽은 그대로다 — "감사 0건"으로도, "지원 안 함"으로도 남기지 않는다. 프로젝트 하나의 거절은 그 까닭으로 PARTIAL.

한계: 한 번의 실행이 모든 목록을 읽어 마지막 페이지 하나로 낸다(중간 저장 없음) — 끊기면 처음부터 다시 읽는다. 프로젝트가 아주
많은 그룹은 요청 예산(max_requests)·레코드 한도(4,999 — RECORDS_MAX)에 걸려 PARTIAL이 된다(완전성 주장 없음 — 저장하지 못한
토큰이 지워졌거나 폐기됐다는 근거가 아니다). 회사 계정이 아닌 사람의 개인 토큰, 자체 운영의 인스턴스 전체 개인 토큰·배포 토큰 목록
(관리자 API — 그룹마다의 수집이 받으면 다른 그룹의 봇 토큰까지 섞인다), Runner 인증 토큰은 현재 수집기가 지원하지 않는다
(GitLab에서 늘 읽을 수 없다는 뜻이 아니다 — 이번 수집 범위 밖이다).

토큰 값 읽기(연결 계획 value_read — 기본 꺼짐, 관리자가 그 연결에서 승인해야만): 수집 spec이 include_values·능력 issuer_value를
실을 때만 프로젝트마다 파이프라인 트리거(값 전체가 보이는 것만 — 남이 만든 트리거는 네 글자뿐이라 싣지 않는다), 프로젝트·그룹의
러너 등록 토큰(runners_token — Owner·관리자에게만 오는 칸, 없으면 싣지 않는다), 오류 추적 클라이언트 키(public_key·active)를 더 읽는다.
값은 메모리에서 설치 키 지문(value_match VALUE)으로만 바꾸고 원문은 저장·기록하지 않는다. 빠짐없이 읽은 목록만 목록마다 COMPLETE 보고(VALUE_LISTS의
작업 이름)를 내고, 거절·칸 없음으로 빠진 목록은 보고를 내지 않는다(실행 상태·토큰 목록의 완전성은 그대로 — 기록 단계 판정은 보고가
완전한 목록에서만 "사라짐"을 본다).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

from cremore.engine.coverage.coverage_error import CoverageError
from cremore.engine.coverage.metadata_model import (
    EntityIdentity,
    EntityObservation,
    MetadataConnectionSpec,
    MetadataFact,
    MetadataPage,
    MetadataProvenance,
    OperationReport,
    ProviderEvent,
    RecordQuality,
    in_metadata_scope,
    timestamp,
)
from cremore.engine.gitlab import collect_call_engine as collect_call
from cremore.engine.gitlab import oauth_engine as oauth
from cremore.engine.gitlab import read_call_engine as read_call
from cremore.engine.gitlab.address_engine import ORIGIN_RE
from cremore.engine.gitlab.feature_contract_model import BELOW_PREMIUM, PREMIUM_FEATURE
from cremore.engine.identity.idp_collector_sync import Pacer, ReadError
from cremore.utils.http_client import create_client

CONTRACT = "gitlab-tokens-v1"
REPORT = "gitlab.tokens"
PAGES_MAX = 100  # 목록 하나에 1만 행까지(쪽 100개 × 100행)
RECORDS_MAX = 4999  # 한 페이지(MetadataPage 5,000행)에 보고 한 줄을 더해 낸다
# 목록마다 작업 이름 → (토큰 종류, 객체 ID 앞머리). 액세스 토큰은 GitLab 개인 토큰 표의 ID, 배포 토큰은 따로 매긴 ID다
LISTS = {
    "gitlab.group_access_tokens": ("group_access_token", "token"),
    "gitlab.group_deploy_tokens": ("group_deploy_token", "deploy_token"),
    "gitlab.project_access_tokens": ("project_access_token", "token"),
    "gitlab.project_deploy_tokens": ("project_deploy_token", "deploy_token"),
    # 회사 계정(GitLab.com의 enterprise user) 것: 개인 액세스 토큰은 액세스 토큰과 같은 ID 공간, SSH 키는 공개 키
    "gitlab.enterprise_personal_access_tokens": ("enterprise_personal_access_token", "token"),
    "gitlab.enterprise_ssh_keys": ("enterprise_ssh_key", "ssh_key"),
}
PUBLIC_KEYS = frozenset({"ssh_key"})  # 이 앞머리의 객체는 공개 키(public_key)다
# 토큰 값 읽기를 승인한 연결만 읽는 목록: 작업 이름 → (토큰 종류, 객체 ID 앞머리). 값은 설치 키 지문으로만 남는다
VALUE_LISTS = {
    "gitlab.pipeline_triggers": ("pipeline_trigger", "pipeline_trigger"),
    "gitlab.project_runner_registration": ("project_runner_registration_token", "project_runner_registration"),
    "gitlab.group_runner_registration": ("group_runner_registration_token", "group_runner_registration"),
    "gitlab.error_tracking_client_keys": ("error_tracking_client_key", "error_tracking_key"),
}
VALUE_MAX_BYTES = 4096
AUDIT = "gitlab.audit_events"  # 감사 이벤트의 작업·보고 이름(수집 spec이 감사를 실을 때 — 연결 설정은 늘 싣는다)
AUDIT_DAYS_MAX = 90
# 토큰 관련 이벤트: 이벤트 이름의 낱말 token(s), 또는 GitLab이 밝힌 대상 종류. 대상 종류 → 발급 목록의 객체 ID 앞머리
_TOKEN_EVENT = re.compile(r"(?:^|_)tokens?(?:_|$)")
_TARGETS = {"PersonalAccessToken": "token", "DeployToken": "deploy_token"}
_OBJECT = re.compile(r"(?:token|deploy_token|ssh_key|pipeline_trigger|project_runner_registration|group_runner_registration"
                     r"|error_tracking_key):[1-9][0-9]{0,18}")
_HOST = ORIGIN_RE  # 'https://<회사 GitLab 주소>'(포트·하위 경로·IP 가능 — address_engine)
_GROUP = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}")  # 연결 마법사의 최상위 그룹 경로와 같은 모양


def validate_spec(spec):
    """
    수집 spec이 이 SaaS·클라우드 계약에 맞는지 확인(맞지 않으면 사유 코드로 ValueError)

    Args:
        spec: 수집 spec (MetadataConnectionSpec)
    """
    if not _HOST.fullmatch(spec.origin):
        raise ValueError("GITLAB_INVENTORY_HOST_INVALID")
    if spec.edition not in ("cloud", "self_managed", "dedicated"):
        raise ValueError("GITLAB_INVENTORY_EDITION_UNSUPPORTED")
    if len(spec.scopes) != 1 or spec.scopes[0].kind != "group" or not _GROUP.fullmatch(spec.scopes[0].id):
        raise ValueError("GITLAB_INVENTORY_GROUP_SCOPE_REQUIRED")
    if spec.auth_type != "bearer" or set(spec.secret_refs) != {"token"}:
        raise ValueError("GITLAB_COLLECT_TOKEN_REQUIRED")
    audit = spec.options.include_audit_events
    values = spec.options.include_values  # 토큰 값 읽기 승인(능력 issuer_value — 토큰 목록과 함께만)
    capabilities = [name for name in spec.capabilities if name != "issuer_value"]
    if (capabilities not in (["inventory"], ["audit"], ["inventory", "audit"]) or ("audit" in spec.capabilities) != audit
            or ("issuer_value" in spec.capabilities) != values or (values and "inventory" not in spec.capabilities)
            or spec.options.mode != "inventory"
            or spec.options.page_size > 100
            or audit and not 1 <= (spec.options.audit_lookback_days or 0) <= AUDIT_DAYS_MAX):
        raise ValueError("GITLAB_INVENTORY_OPTION_NOT_SUPPORTED")


def validate_record(spec, item):
    """
    레코드가 이 수집이 내는 모양인지: 토큰 하나의 관측(ID 앞머리·작업 이름·계약 판), 토큰 관련 감사 이벤트 하나, 실행 보고

    Returns:
        bool: 맞으면 True
    """
    try:
        validate_spec(spec)
        p = item.provenance
        if not in_metadata_scope(spec, item) or p.contract_version != CONTRACT or p.source_commit is not None:
            return False
        if isinstance(item, ProviderEvent):
            return (item.purpose == "usage" and p.operation == AUDIT and item.value_match is None
                    and (item.target is None or item.target.kind == "credential" and bool(_OBJECT.fullmatch(item.target.object_id))))
        if isinstance(item, OperationReport):
            return (item.report_type == p.operation and item.collection_mode == "inventory"
                    and item.purpose == ("usage" if p.operation == AUDIT else "issuer_inventory")
                    and (p.operation == REPORT and "inventory" in spec.capabilities
                         or p.operation == AUDIT and spec.options.include_audit_events
                         or p.operation in VALUE_LISTS and spec.options.include_values)
                    and item.value_access == "NOT_REQUESTED" and item.value_contract is None
                    and item.proves_completeness == (item.status == "COMPLETE"))
        if isinstance(item, EntityObservation) and p.operation in VALUE_LISTS:
            match = item.value_match
            return (item.purpose == "issuer_inventory" and spec.options.include_values and item.identity.kind == "credential"
                    and bool(_OBJECT.fullmatch(item.identity.object_id))
                    and item.identity.object_id.startswith(VALUE_LISTS[p.operation][1] + ":")
                    and match is not None and match.evidence == "VALUE" and match.material_kind == "credential"
                    and match.reference == item.identity.object_id)
        return (isinstance(item, EntityObservation) and item.purpose == "issuer_inventory" and p.operation in LISTS
                and item.identity.kind == ("public_key" if LISTS[p.operation][1] in PUBLIC_KEYS else "credential")
                and bool(_OBJECT.fullmatch(item.identity.object_id))
                and item.identity.object_id.startswith(LISTS[p.operation][1] + ":")
                and item.value_match is None)
    except (ValueError, TypeError, AttributeError):
        return False


def validate_machine_record(spec, item):
    """
    작업자 밖에서 제출한 레코드: 받지 않는다(토큰 ID의 문법만으로는 그 그룹의 토큰임이 입증되지 않는다 — 작업자만 수집한다)
    """
    return False


def _fact(name, value):
    """GitLab 칸 하나의 사실: null은 NULL, 값 검사에 걸리면 INVALID(값은 남기지 않는다)"""
    if value is None:
        return MetadataFact(name=name, state="NULL")
    try:
        if name in ("created_at", "last_used_at"):
            value = timestamp(value)
        return MetadataFact(name=name, value=value)
    except (ValueError, TypeError):
        return MetadataFact(name=name, state="INVALID", reason="GITLAB_FIELD_INVALID")


def _state(row, kind, stamp):
    """(SaaS·클라우드 상태, 정규 상태, 근거): 폐기됨 → REVOKED, 액세스 토큰의 active 거짓·배포 토큰의 expired 참 → EXPIRED.
    SSH 키는 목록에 있으면 쓰는 키이고 만료일이 지났으면 EXPIRED(GitLab이 폐기 칸을 주지 않는다)"""
    if kind == "enterprise_ssh_key":
        try:
            ends = timestamp(row.get("expires_at")) if row.get("expires_at") is not None else None
        except (ValueError, TypeError):
            return "UNKNOWN", "UNKNOWN", "UNKNOWN"
        return ("EXPIRED", "EXPIRED", "PROVIDER_REPORTED") if ends and ends <= stamp else ("ACTIVE", "ACTIVE", "PROVIDER_REPORTED")
    revoked = row.get("revoked")
    ended = (row.get("active") is False) if kind.endswith("access_token") else row.get("expired")
    if type(revoked) is not bool or type(ended) is not bool:
        return "UNKNOWN", "UNKNOWN", "UNKNOWN"
    if revoked:
        return "REVOKED", "REVOKED", "PROVIDER_REPORTED"
    return ("EXPIRED", "EXPIRED", "PROVIDER_REPORTED") if ended else ("ACTIVE", "ACTIVE", "PROVIDER_REPORTED")


class _Run:
    """실행 하나: 수집용 토큰·HTTP·간격·쪽 수·까닭"""

    def __init__(self, spec, token, client, pacer, stamp, value_context=None):
        self.spec, self.token, self.client, self.pacer, self.stamp = spec, token, client, pacer, stamp
        # 토큰 값 읽기를 승인한 연결만: 값 지문 맥락(설치 키·엔진·정책)과 목록별 빠진 까닭
        self.values = value_context if spec.options.include_values else None
        self.value_reasons = {operation: [] for operation in VALUE_LISTS}
        self.base = spec.origin + "/api/v4"
        self.pages, self.reasons, self.records, self.received = 0, [], [], 0
        self.limit = min(spec.max_records - 2, RECORDS_MAX - 1)  # 보고 두 줄(토큰·감사)을 더해 한 페이지
        self.gid, self.projects = None, []
        self.events, self.audit_reasons, self.audit_status, self.audit_received, self.window = [], [], None, 0, (None, None)
        self.owner = None  # 그룹 액세스 토큰 목록이 읽혔는가(True)·거절됐는가(False)·모르는가(None) — 감사 거절의 역할 근거
        self.refused = None  # 마지막 목록이 거절된 HTTP 상태(401·403·404, 그 밖은 None)
        self.free = False  # GitLab.com 최상위 그룹이 Premium 미만으로 읽혔는가(_below_premium)
        self.no_audit = False  # 자체 운영이 CE·Free로 읽혔는가(_self_managed_free — 감사 이벤트 API가 없다)
        self.lists = "inventory" in spec.capabilities  # 토큰 목록을 읽는가(감사만 켠 수집은 거짓)

    def _send(self, path, params):
        """수집 호출 하나(429·5xx·전송 실패는 실행 전체를 다시 하게 올린다)"""
        try:
            self.pacer.before()
        except ReadError as exc:
            raise _Stop(exc.code) from None
        try:
            response = collect_call.send(self.client, "GET", self.base, self.token, path, params=params,
                                         timeout=self.spec.options.timeout_seconds,
                                         max_response_bytes=self.spec.options.max_response_bytes)
        except read_call.ReadCallError:
            raise
        except oauth.OAuthError as exc:  # OAuth 연결의 갱신: 거절이면 그 코드로 실패, 일시 장애면 다시 한다
            raise CoverageError(exc.code) from None
        except Exception:  # noqa: BLE001 -- 전송 오류 문구에 주소·머리가 실릴 수 있어 코드만 남긴다
            raise CoverageError("METADATA_TEMPORARY_FAILURE") from None
        if response.status_code == 429:
            raise CoverageError("RATE_LIMITED")
        if response.status_code >= 500:
            raise CoverageError("METADATA_TEMPORARY_FAILURE")
        return response

    def rows(self, path, params=None):
        """
        목록 하나의 모든 행과 빠진 까닭(없으면 None). 거절·없음·모양 틀림이면 그때까지 읽은 행과 까닭
        """
        rows, page, size = [], 1, self.spec.options.page_size
        self.refused = None
        while True:
            response = self._send(path, {**(params or {}), "per_page": size, "page": page})
            code = response.status_code
            if code in (401, 403, 404):
                self.refused = code
            if code in (401, 403):
                return rows, "GITLAB_INVENTORY_ACCESS_DENIED"
            if code == 404:
                return rows, "GITLAB_INVENTORY_NOT_AVAILABLE"
            if code != 200:
                return rows, "GITLAB_INVENTORY_REQUEST_FAILED"
            try:
                body = response.json()
            except (ValueError, RecursionError):
                return rows, "GITLAB_INVENTORY_INVALID_RESPONSE"
            if not isinstance(body, list):
                return rows, "GITLAB_INVENTORY_INVALID_RESPONSE"
            self.pages += 1
            rows += body
            following = response.headers.get("x-next-page")
            if (not following.strip()) if following is not None else len(body) < size:
                return rows, None
            if page >= PAGES_MAX:
                return rows, "GITLAB_INVENTORY_TOO_MANY"
            page += 1

    def group_id(self, group):
        """최상위 그룹의 숫자 ID(읽지 못하면 실행 실패)"""
        response = self._send("/groups/" + quote(group, safe=""), None)
        if response.status_code != 200:
            raise CoverageError("GITLAB_INVENTORY_GROUP_UNAVAILABLE")
        try:
            gid = response.json().get("id")
        except (ValueError, RecursionError, AttributeError):
            gid = None
        if type(gid) is not int or gid <= 0:
            raise CoverageError("GITLAB_INVENTORY_INVALID_RESPONSE")
        return gid

    def record(self, operation, path, row, owner):
        """목록 행 하나의 관측(ID가 없거나 틀리면 None)"""
        kind, prefix = LISTS[operation]
        tid = row.get("id") if isinstance(row, dict) else None
        if type(tid) is not int or tid <= 0:
            return None
        created = _fact("created_at", row.get("created_at")) if "created_at" in row else None
        facts = [MetadataFact(name="token_type", value=kind), *owner,
                 *(_fact(name, row.get(name)) for name in ("name", "title", "expires_at", "last_used_at", "scopes",
                                                           "access_level", "user_id", "username", "usage_type") if name in row)]
        if created is not None:
            facts.append(created)
        state, normalized, basis = _state(row, kind, self.stamp)
        generated = created.value if created is not None and created.state == "PRESENT" else None
        return EntityObservation(
            scope=self.spec.scopes[0],
            identity=EntityIdentity(provider="gitlab", origin=self.spec.origin,
                                    kind="public_key" if prefix in PUBLIC_KEYS else "credential", object_id=f"{prefix}:{tid}"),
            provenance=MetadataProvenance(operation=operation, observed_at=self.stamp, resource_id=path,
                                          provider_generated_at=generated, contract_version=CONTRACT),
            facts=facts, provider_state=state, normalized_state=normalized, state_basis=basis)

    def collect(self):
        """
        모든 목록의 관측을 self.records에, 감사를 켰으면 토큰 관련 감사 이벤트를 self.events에 모은다(요청 예산이 다 되면 읽은
        데까지 — 까닭 REQUEST_BUDGET_EXCEEDED)
        """
        audit = self.spec.options.include_audit_events
        try:
            self._collect()
        except _Stop as stop:
            self.reasons.append(stop.code)
            if audit:
                self.audit_status, self.audit_reasons = "PARTIAL", [stop.code]
            return
        if audit and (self.free or self.no_audit):
            # 그 요금제에 없어 부르지 않았다: 토큰 목록과 함께면 요청하지 않은 감사(실행을 일부 완료로 만들지 않는다 — 다시 해도
            # 풀리지 않는다), 감사만이면 읽은 것이 없어 지원 안 함. 토큰 보고의 완전성은 그대로
            self.audit_status, self.audit_reasons = ("NOT_REQUESTED" if self.lists else "UNSUPPORTED"), [PREMIUM_FEATURE]
        elif audit:
            try:
                self.audit()
            except _Stop as stop:
                self.audit_reasons.append(stop.code)

    def audit(self):
        """
        기간 안의 토큰 관련 감사 이벤트: 그룹, 그다음 프로젝트마다. 그룹의 감사 API가 401·403·404면 audit_refusal의 까닭으로 감사
        전체가 FAILED(인증 실패·권한 거절) 또는 UNKNOWN(원인 미확인)이고, 프로젝트 하나의 거절은 그 까닭으로 PARTIAL. 토큰과 상관없는
        이벤트는 싣지 않고, 사람 이름·이메일·IP·메시지는 남기지 않는다
        """
        days = self.spec.options.audit_lookback_days
        start = timestamp((datetime.fromisoformat(self.stamp) - timedelta(days=days)).isoformat())
        self.window = (start, self.stamp)
        seen = set()
        for index, path in enumerate([f"/groups/{self.gid}/audit_events",
                                      *(f"/projects/{pid}/audit_events" for pid in self.projects)]):
            rows, reason = self.rows(path, {"created_after": start, "created_before": self.stamp})
            refused = collect_call.audit_refusal(self.refused, self.owner) if self.refused else None
            reason = refused or reason
            if reason:
                self.audit_reasons.append(reason)
                if index == 0 and refused:
                    self.audit_status = "UNKNOWN" if refused == collect_call.AUDIT_UNCONFIRMED else "FAILED"
                    return
            self.audit_received += len(rows)
            for row in rows:
                event = self.event(path, row)
                if event is False:
                    self.audit_reasons.append("GITLAB_AUDIT_EVENT_INVALID")
                elif event is not None and event.event_id not in seen:
                    if len(self.records) + len(self.events) >= self.limit:
                        self.audit_reasons.append("GITLAB_INVENTORY_TOO_MANY")
                        return
                    seen.add(event.event_id)
                    self.events.append(event)

    def event(self, path, row):
        """
        감사 이벤트 하나: 토큰 관련이면 ProviderEvent(대상 종류가 토큰이면 발급 목록의 같은 객체 ID로 잇는다), 토큰과 상관없으면
        None, 모양이 틀리면 False
        """
        if not isinstance(row, dict) or type(row.get("id")) is not int or row["id"] <= 0:
            return False
        details = row.get("details") if isinstance(row.get("details"), dict) else {}
        name = row.get("event_name") if "event_name" in row else details.get("event_name")
        name = name if isinstance(name, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,127}", name) else None
        kind = details.get("target_type")
        if not (name and _TOKEN_EVENT.search(name)) and kind not in _TARGETS:
            return None
        try:
            occurred = timestamp(row.get("created_at"))
        except (ValueError, TypeError):
            return False
        if occurred is None:
            return False
        number = details.get("target_id")
        number = int(number) if isinstance(number, str) and number.isdecimal() and len(number) <= 18 else number
        target = (EntityIdentity(provider="gitlab", origin=self.spec.origin, kind="credential",
                                 object_id=f"{_TARGETS[kind]}:{number}")
                  if kind in _TARGETS and type(number) is int and 0 < number < 10 ** 19 else None)
        facts = ([_fact("event_name", name)] if name else []) + [
            _fact(key, row[key]) for key in ("author_id", "entity_type", "entity_id") if key in row]
        if "target_type" in details:
            facts.append(_fact("target_type", kind))
        return ProviderEvent(
            scope=self.spec.scopes[0], purpose="usage",
            provenance=MetadataProvenance(operation=AUDIT, observed_at=self.stamp, resource_id=path,
                                          provider_generated_at=occurred, contract_version=CONTRACT),
            event_id=f"audit_event:{row['id']}", event_type=name or "token_event", occurred_at=occurred, target=target,
            match_basis="AUDIT_REFERENCE" if target else "UNKNOWN", confidence="EXACT" if target else "UNKNOWN", facts=facts)

    def _below_premium(self, gid) -> bool:
        """GitLab.com 최상위 그룹의 요금제가 Premium 미만으로 읽혔는가(읽지 못하면 False — 지금처럼 모든 목록을 부른다)"""
        if self.spec.edition != "cloud":
            return False
        response = self._send(f"/namespaces/{gid}", None)
        try:
            plan = response.json().get("plan") if response.status_code == 200 else None
        except (ValueError, AttributeError):
            plan = None
        return isinstance(plan, str) and plan.strip().lower() in BELOW_PREMIUM

    def _self_managed_free(self) -> bool:
        """
        자체 운영이 CE·Free로 읽혔는가(GET /version의 plan — 19.6부터, 또는 enterprise false). 감사 이벤트 API가 없는 판이라 부르지
        않는다(그룹·프로젝트 액세스 토큰은 자체 운영 Free에도 있다). 읽지 못하면 False — 지금처럼 감사를 부른다
        """
        if self.spec.edition == "cloud":
            return False
        response = self._send("/version", None)
        try:
            body = response.json() if response.status_code == 200 else {}
        except (ValueError, AttributeError):
            body = {}
        plan = body.get("plan") if isinstance(body, dict) else None
        return (isinstance(plan, str) and plan.strip().lower() in BELOW_PREMIUM) or (
            isinstance(body, dict) and not isinstance(plan, str) and body.get("enterprise") is False)

    def _collect(self):
        gid = self.gid = self.group_id(self.spec.scopes[0].id)
        # GitLab.com Free에는 그룹·프로젝트 액세스 토큰·회사 계정·감사 이벤트가 없다: 부르지 않고(빠진 목록이 아니다) 배포 토큰만 읽는다
        self.free = self._below_premium(gid)
        self.no_audit = self.spec.options.include_audit_events and self._self_managed_free()
        if not self.lists and (self.free or self.no_audit):
            return  # 감사만인데 그 요금제에 감사가 없다(collect가 감사 보고를 지원 안 함으로 낸다)
        # 감사만이면 프로젝트 목록의 빠진 까닭은 감사 보고의 것이다(프로젝트 감사 이벤트를 읽지 못한다)
        missing = self.reasons if self.lists else self.audit_reasons
        group = [MetadataFact(name="group_id", value=gid)]
        lists = [*([] if self.free else [("gitlab.group_access_tokens", f"/groups/{gid}/access_tokens", group)]),
                 ("gitlab.group_deploy_tokens", f"/groups/{gid}/deploy_tokens", group)]
        if self.spec.edition == "cloud" and not self.free:  # 회사 계정 목록은 GitLab.com 최상위 그룹(Premium 이상)에만 있다
            lists += [("gitlab.enterprise_personal_access_tokens", f"/groups/{gid}/manage/personal_access_tokens", group),
                      ("gitlab.enterprise_ssh_keys", f"/groups/{gid}/manage/ssh_keys", group)]
        projects, reason = self.rows(f"/groups/{gid}/projects", {"include_subgroups": "true", "simple": "true"})
        if reason:
            missing.append(reason)
        for project in projects:
            pid = project.get("id") if isinstance(project, dict) else None
            if type(pid) is not int or pid <= 0:
                missing.append("GITLAB_INVENTORY_INVALID_RESPONSE")
                continue
            self.projects.append(pid)
            owner = [MetadataFact(name="project_id", value=pid),
                     _fact("path_with_namespace", project.get("path_with_namespace"))]
            lists += [*([] if self.free else [("gitlab.project_access_tokens", f"/projects/{pid}/access_tokens", owner)]),
                      ("gitlab.project_deploy_tokens", f"/projects/{pid}/deploy_tokens", owner)]
        if not self.lists:
            # 감사만: 토큰 목록은 읽지 않는다. 그룹 액세스 토큰 목록 첫 쪽의 답만 감사 거절을 나눌 Owner 근거로 본다(행은 싣지 않는다)
            code = self._send(f"/groups/{gid}/access_tokens", {"per_page": 1, "page": 1}).status_code
            self.owner = True if code == 200 else False if code in (401, 403) else None
            return
        seen = set()
        if self.values is not None:
            self.value_lists(gid, group)
        for operation, path, owner in lists:
            rows, reason = self.rows(path)
            if operation == "gitlab.group_access_tokens":
                self.owner = True if reason is None else False if self.refused in (401, 403) else None
            if reason:
                self.reasons.append(reason)
            self.received += len(rows)
            for row in rows:
                item = self.record(operation, path, row, owner)
                if item is None:
                    self.reasons.append("GITLAB_INVENTORY_INVALID_RESPONSE")
                elif item.identity.object_id not in seen:
                    if len(self.records) >= self.limit:
                        self.reasons.append("GITLAB_INVENTORY_TOO_MANY")
                        return
                    seen.add(item.identity.object_id)
                    self.records.append(item)


def _value_lists(self, gid, group):
    """
    토큰 값 읽기를 승인한 연결만: 그룹의 러너 등록 토큰, 프로젝트마다 러너 등록 토큰·파이프라인 트리거·오류 추적 클라이언트 키.
    값은 _value_match로 지문만 남기고, 거절·없음은 그 목록의 보고만 PARTIAL로 만든다(토큰 목록의 실행 상태는 그대로)
    """
    self.runner_registration("gitlab.group_runner_registration", f"/groups/{gid}", gid, group)
    for pid in self.projects:
        owner = [MetadataFact(name="project_id", value=pid)]
        self.runner_registration("gitlab.project_runner_registration", f"/projects/{pid}", pid, owner)
        path = f"/projects/{pid}/triggers"
        rows, reason = self.rows(path)
        if reason:
            self.value_reasons["gitlab.pipeline_triggers"].append(reason)
        for row in rows:
            token = row.get("token") if isinstance(row, dict) else None
            # 남이 만든 트리거는 앞 네 글자만 온다(값 전체가 아니다 — 견주지 않는다)
            if isinstance(token, str) and len(token) > 4 and type(row.get("id")) is int and row["id"] > 0:
                self.value_record("gitlab.pipeline_triggers", path, row["id"], token, "ACTIVE", owner)
        path = f"/projects/{pid}/error_tracking/client_keys"
        rows, reason = self.rows(path)
        if reason:
            self.value_reasons["gitlab.error_tracking_client_keys"].append(reason)
        for row in rows:
            key = row.get("public_key") if isinstance(row, dict) else None
            if isinstance(key, str) and key and type(row.get("id")) is int and row["id"] > 0 and type(row.get("active")) is bool:
                self.value_record("gitlab.error_tracking_client_keys", path, row["id"], key,
                                  "ACTIVE" if row["active"] else "INACTIVE", owner)


def _runner_registration(self, operation, path, number, owner):
    """프로젝트·그룹 하나의 러너 등록 토큰(runners_token — Owner·관리자에게만 오는 칸, 없으면 판정할 것이 없다)"""
    response = self._send(path, None)
    if response.status_code != 200:
        self.value_reasons[operation].append("GITLAB_INVENTORY_ACCESS_DENIED" if response.status_code in (401, 403)
                                             else "GITLAB_INVENTORY_REQUEST_FAILED")
        return
    try:
        token = response.json().get("runners_token")
    except (ValueError, RecursionError, AttributeError):
        self.value_reasons[operation].append("GITLAB_INVENTORY_INVALID_RESPONSE")
        return
    if not isinstance(token, str) or not token:
        self.value_reasons[operation].append("GITLAB_RUNNERS_TOKEN_NOT_RETURNED")
        return
    self.value_record(operation, path, number, token, "ACTIVE", owner)


def _value_record(self, operation, path, number, value, state, owner):
    """값 하나를 설치 키 지문으로만 바꾼 관측(원문은 이 함수 밖으로 나가지 않는다)"""
    from cremore.engine.coverage.metadata_model import MetadataValueMatch
    from cremore.engine.coverage.vault_hasher_engine import hash_value

    kind, prefix = VALUE_LISTS[operation]
    object_id = f"{prefix}:{number}"
    found = [item for item in hash_value(self.values["engine"], value.encode("utf-8"), {"reference": object_id},
                                          max_bytes=VALUE_MAX_BYTES) if item.evidence == "VALUE" and item.fingerprint]
    typed = [item for item in found if item.credential_type != "OPAQUE_VALUE"]
    chosen = typed[0] if len(typed) == 1 else next((item for item in found if item.credential_type == "OPAQUE_VALUE"), None)
    if chosen is None or len(self.records) >= self.limit:
        self.value_reasons[operation].append("GITLAB_TOKEN_VALUE_NOT_FINGERPRINTED" if chosen is None else "GITLAB_INVENTORY_TOO_MANY")
        return
    self.records.append(EntityObservation(
        scope=self.spec.scopes[0],
        identity=EntityIdentity(provider="gitlab", origin=self.spec.origin, kind="credential", object_id=object_id),
        provenance=MetadataProvenance(operation=operation, observed_at=self.stamp, resource_id=path, contract_version=CONTRACT),
        facts=[MetadataFact(name="token_type", value=kind), *owner],
        provider_state=state, normalized_state=state, state_basis="PROVIDER_REPORTED",
        value_match=MetadataValueMatch(
            evidence="VALUE", reference=object_id, credential_type=chosen.credential_type, fingerprint=chosen.fingerprint,
            key_id=self.values["key_id"], material_kind="credential", engine_digest=self.values["engine_digest"],
            policy_digest=self.values["policy_digest"], read_at=self.stamp)))


_Run.value_lists = _value_lists
_Run.runner_registration = _runner_registration
_Run.value_record = _value_record


class _Stop(Exception):
    """요청 예산이 다 됐다 — 읽은 데까지 PARTIAL로 낸다"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def collect_pages(spec, *, secrets, checkpoint, check, read_records=None, client=None, now=None, value_context=None):
    """
    발급 목록을 읽어 마지막 페이지 하나로 낸다(토큰 관측 + 실행 보고 한 줄, 감사를 켰으면 토큰 관련 감사 이벤트 + 감사 보고 한 줄 —
    감사만 켠 수집은 감사 쪽만)

    Args:
        spec: 수집 spec
        secrets: 풀린 자격증명 (token — 연결의 수집용 토큰)
        checkpoint: 이어 읽을 위치(이 수집은 늘 비어 있어야 한다 — 끝 페이지 하나만 낸다)
        check: 취소·lease 확인 함수
        read_records: 쓰지 않는다
        client: HTTP 클라이언트(없으면 만든다)
        now: 관측 시각(시험용)
        value_context: 값 지문 맥락(engine·key_id·engine_digest·policy_digest — 토큰 값 읽기를 승인한 연결만 쓴다)

    Yields:
        MetadataPage: COMPLETE(모든 목록을 읽음) 또는 PARTIAL(빠진 목록의 까닭)
    """
    if not isinstance(spec, MetadataConnectionSpec):
        spec = MetadataConnectionSpec.model_validate(spec)
    validate_spec(spec)
    token = secrets.get("token")  # 수집 토큰(문자열) 또는 OAuth 접근 토큰(oauth_engine.AccessToken — 부르면 지금 값)
    if not callable(token) and (not isinstance(token, str) or not token):
        raise CoverageError("GITLAB_COLLECT_TOKEN_REQUIRED")
    if checkpoint:
        raise CoverageError("GITLAB_INVENTORY_CHECKPOINT_MISMATCH")
    stamp = timestamp((now() if callable(now) else now or datetime.now(UTC)).isoformat())
    own = client is None
    if own:
        client = create_client(timeout=spec.options.timeout_seconds, follow_redirects=False)  # 회사 송신 프록시(HTTPS_PROXY·NO_PROXY)를 따른다
    if spec.options.include_values and not (value_context and value_context.get("key_id")):
        raise CoverageError("GITLAB_VALUE_CONTEXT_REQUIRED")
    run = _Run(spec, token, client, Pacer(spec, check), stamp, value_context)
    try:
        run.collect()
    finally:
        if own:
            client.close()
    reasons = list(dict.fromkeys(run.reasons))
    status = "PARTIAL" if reasons else "COMPLETE"
    # 감사만 켠 수집은 토큰 보고를 내지 않는다(읽지 않은 목록을 "0개 완전"으로 남기지 않는다)
    records = [*run.records, _report(spec, stamp, REPORT, status, reasons, run.pages, run.received, len(run.records))] if run.lists else []
    if run.values is not None and run.lists:
        # 값 목록은 목록마다 따로 보고: 빠짐없이 읽은 목록만 COMPLETE 보고를 낸다(그 목록에서 사라진 값만 "사라짐"으로 판정된다).
        # 거절·칸 없음으로 빠진 목록은 보고를 내지 않는다 — 부분 보고는 실행 전체를 일부 완료로 만들어 토큰 목록의 완전성까지 잃는다
        for operation, missing in run.value_reasons.items():
            if not missing:
                saved = sum(1 for record in run.records if record.provenance.operation == operation)
                records.append(_report(spec, stamp, operation, "COMPLETE", [], 0, saved, saved))
    if spec.options.include_audit_events:
        audit_reasons = list(dict.fromkeys(run.audit_reasons))
        audit = run.audit_status or ("PARTIAL" if audit_reasons else "COMPLETE")
        records += [*run.events, _report(spec, stamp, AUDIT, audit, audit_reasons, 0, run.audit_received, len(run.events),
                                         window=run.window)]
        if audit not in ("UNSUPPORTED", "NOT_REQUESTED"):
            reasons = list(dict.fromkeys(reasons + audit_reasons))
            status = "PARTIAL" if reasons else "COMPLETE"
    if not all(validate_record(spec, record) for record in records):
        raise CoverageError("GITLAB_INVENTORY_INVALID_RECORD")
    check()
    yield MetadataPage(records=records, status=status, reasons=reasons)


def _report(spec, stamp, operation, status, reasons, pages, received, saved, *, window=(None, None)):
    """실행 보고 한 줄(토큰 목록 REPORT, 감사 이벤트 AUDIT — 감사는 용도 usage와 읽은 기간)"""
    return OperationReport(
        scope=spec.scopes[0], purpose="usage" if operation == AUDIT else "issuer_inventory",
        provenance=MetadataProvenance(operation=operation, observed_at=stamp, resource_id="", contract_version=CONTRACT),
        status=status, reasons=reasons, pages=pages, received_records=received, saved_records=saved,
        proves_completeness=status == "COMPLETE", record_quality=RecordQuality(records=saved, identified=saved),
        shape="array", native_schema_version="v4", report_type=operation, collection_mode="inventory",
        window_start=window[0], window_end=window[1])

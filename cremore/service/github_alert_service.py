"""
GitHub secret scanning 경고 읽기: 지금 소유자의 승인 확인과 함께 쓰는 요청 예산

1. 승인 고정(approval): 콘텐츠 연결과 그것을 가진 SaaS·클라우드 연결의 승인·자격증명을 판(pin)으로 묶는다
    1-1. 경고 값 대조(github_secret_scanning_values)는 SaaS·클라우드 연결의 노출 계획이 값 읽기를 켰을 때만 허용한다
2. 읽기(read): 요청마다 작업과 승인 판을 다시 확인하고, 자격증명을 열기 전에 첫 요청을 예산에서 미리 뺀다
"""

import logging

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

import hashlib
import json
from contextlib import contextmanager

from cremore.engine.collector.collector_base_engine import (
    CollectorError,
    RequestBudget,
    guard_requests,
    request_pacing,
)
from cremore.engine.github.host_engine import normalize_host
from cremore.engine.github.repository_source_engine import GITHUB_NAME_RE, validate_config
from cremore.engine.github.secret_scanning_sync import MAX_PAGES, run, unavailable
from cremore.engine.onboarding.connection_store import ProviderConnectionStore, active_plans
from cremore.engine.scanning.scope_engine import auth_revision
from cremore.engine.secretstore.secret_resolver_engine import SecretRefError, inject_secret
from cremore.engine.source.connection_checker import job_payload_for


def approval(repo, connection_id):
    """
    소스, 그것을 가진 SaaS·클라우드 연결의 승인, 자격증명을 판으로 고정한다

    자식 연결의 설정만으로는 값 대조를 허용하지 못한다.

    Args:
        repo: Repository
        connection_id: GitHub 콘텐츠 연결 ID

    Returns:
        tuple: (소스 연결, 승인 판, 값 대조 허용 여부), 승인이 없거나 범위가 틀리면 CollectorError
    """
    source = repo.get_connection(connection_id) if connection_id else None
    if source is None or source.provider != "github":
        raise CollectorError("GITHUB_ALERT_SOURCE_REQUIRED")
    validate_config(source.config)
    names = ("org",) if source.config.get("org") else ("owner", "repo")
    if any(not isinstance(source.config.get(name), str)
           or not GITHUB_NAME_RE.fullmatch(source.config[name]) or source.config[name] in (".", "..") for name in names):
        raise CollectorError("GITHUB_ALERT_SCOPE_INVALID")
    store = ProviderConnectionStore(repo)
    parent = store.parent_of("content", source.id)
    owner = store.get(parent) if parent else None
    links = [link for link in store.children(parent)
             if link["kind"] == "content" and str(link["child_id"]) == str(source.id)
             and link["purpose"] == "exposure"] if parent else []
    values = source.config.get("github_secret_scanning_values") is True
    # 1-1. 값 대조: SaaS·클라우드 연결의 노출 계획(value_match)과 자격증명·조직·호스트가 모두 맞아야 한다
    if values:
        plan = (active_plans(owner).get("exposure") or {}) if owner else {}
        slots = links[0].get("secret_slots") or {} if len(links) == 1 else {}
        role = slots.get("secret_ref")
        target = owner.get("target") or {} if owner else {}
        organization = target.get("organization")
        scope_owned = (source.config.get("org") == organization if source.config.get("org") else
                       source.config.get("owner") == organization and bool(source.config.get("repo")))
        if (source.status != "ACTIVE" or (source.credential_evidence or {}).get("revoked_at")
                or not owner or owner["status"] != "ACTIVE" or owner["provider"] != "github"
                or "exposure" not in owner.get("purposes", []) or plan.get("value_match") is not True
                or not role or owner.get("secret_refs", {}).get(role) != source.secret_ref or not source.secret_ref
                or not organization or not scope_owned
                or normalize_host(source.config.get("github_host")) != normalize_host(target.get("host"))):
            raise CollectorError("GITHUB_ALERT_VALUE_APPROVAL_REQUIRED")
    pin = (auth_revision("source", source), source.status, json.dumps(source.config, sort_keys=True),
           str(owner["id"]) if owner else None, owner["revision"] if owner else None,
           json.dumps(links, sort_keys=True, default=str))
    return source, pin, values


def read(worker, job, *, resolver_for, http_client_factory, request_budget=None):
    """
    secret scanning 경고 읽기 한 번 (작업자의 secret-scanning 작업)

    요청마다 작업 유효성과 승인 판을 다시 확인하고 리다이렉트를 따라가지 않는다. 연 자격증명은 끝나면 지운다.

    Args:
        worker: 작업자
        job: secret-scanning 작업
        resolver_for: 작업에 맞는 비밀 해석기를 돌려주는 함수
        http_client_factory: HTTP 클라이언트 생성기
        request_budget: 함께 쓰는 요청 예산 (없으면 MAX_PAGES + 2)

    Returns:
        dict: 경고 보고서, 비밀을 열 수 없으면 unavailable 보고서
    """
    worker.runtime.validate(job)
    source, pin, values = approval(worker.repo, job.connection_id)
    payload = {"provider": "github", **job_payload_for(source), "secret_ref": source.secret_ref}
    context = None
    if values:
        engine = worker.orchestrator.engine
        key = engine.config.fingerprint_key
        context = {"engine": engine, "key_id": hashlib.sha256(key).hexdigest() if key else "",
                   "engine_digest": engine.detection_digest,
                   "policy_digest": worker.orchestrator.coverage_policy_digest}
        from cremore.engine.github.alert_link_engine import value_evidence
        value_evidence(context)
    budget = request_budget if request_budget is not None else RequestBudget(MAX_PAGES + 2)

    def current():
        """작업이 아직 유효하고 승인 판이 그대로인지 확인한다 (어긋나면 CollectorError)"""
        worker.runtime.validate(job)
        if approval(worker.repo, source.id)[1] != pin:
            raise CollectorError("GITHUB_ALERT_APPROVAL_CHANGED")

    current()
    budget.consume()  # 자격증명을 열기 전에 첫 바깥 요청을 예산에서 미리 뺀다
    current()
    first = True

    class Client:
        """요청마다 current()와 요청 예산을 거치는 HTTP 클라이언트 감싸기 (리다이렉트는 따라가지 않는다)"""

        def __init__(self):
            self.client = http_client_factory()

        def __enter__(self):
            return self

        def __exit__(self, *_):
            self.close()

        def close(self):
            """감싼 HTTP 클라이언트를 닫는다"""
            self.client.close()

        @contextmanager
        def stream(self, method, url, **kwargs):
            """요청 전후로 승인 판을 확인한다. 첫 요청은 미리 뺀 예산을 쓰고, 이후 요청마다 예산을 깎는다"""
            nonlocal first
            current()
            if first:
                first = False
            else:
                budget.consume()
            current()
            kwargs["follow_redirects"] = False
            try:
                with self.client.stream(method, url, **kwargs) as response:
                    yield response
            finally:
                current()

    with guard_requests(current, pacing=request_pacing()):
        try:
            resolved = inject_secret("github", payload, resolver_for(job), github_client_factory=Client)
        except SecretRefError:
            logger.debug("read: handled with a fallback", exc_info=True, extra=STACK_ONLY)
            current()
            return unavailable(payload)
        current()
        try:
            return run(resolved, http_client_factory=Client, value_context=context,
                       before_attempt=current, current=current)
        finally:
            resolved.clear()
            current()

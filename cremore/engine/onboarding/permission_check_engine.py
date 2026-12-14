"""SaaS·클라우드 권한 확인 계약과 실행.

1. 답을 선언된 권한·고정 사유 코드로 제한한다.
2. 확인에 필요한 자격증명과 요청 예산을 동일한 기준으로 제공한다.
3. 세션과 저장된 연결이 같은 권한 결과를 얻는다.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field

from cremore.engine.onboarding import connection_catalog_engine as catalog
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)
_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,80}")
_SUBJECT = re.compile(r"[^\x00-\x1f\x7f]{1,256}")
_FIELD = re.compile(r"[a-z][a-z0-9_]{0,63}")
_SSO_URL = re.compile(r"https://[\x21-\x7e]{1,2040}")
MAX_ITEMS = 2000


class CheckPending(Exception):
    """현재 구간을 저장했고 다음 작업 임대에서 계속 확인한다."""

    code = "ONBOARDING_CHECK_PENDING"


@dataclass
class CheckContext:
    """SaaS·클라우드 확인이 쓸 수 있는 것 (저장소의 쓰기 도구는 받지 않는다)"""

    repo: object
    settings: object
    http_client: object
    aws_role_checker: object = None
    aws_sessions: object = None
    children: list = field(default_factory=list)
    # 확인하는 동안 SaaS·클라우드가 최신으로 두는 상태(예: AWS 계정의 스캐너 검증)를 쓰는 fenced 쓰기(작업 임대)
    write: object = None
    # 한 확인의 목적들이 함께 쓴다: 모든 목적에 필요한 답은 한 번만 묻는다
    memo: dict = field(default_factory=dict)
    before_request: object = None
    continuation: dict | None = None
    save_checkpoint: object = None
    # 이 작업 구간을 멈출 시각(time.monotonic) — 긴 목록은 이때 자리를 저장하고 다음 구간에 잇는다(CheckPending)
    deadline: float | None = None
    scope_key: str = ""
    # SaaS·클라우드 I/O 뒤, 결과를 게시하는 같은 fenced 트랜잭션에서 로컬 승인 상태를 잠가 재확인한다.
    before_publish: object = None


def error_code(exc) -> str:
    """예외의 고정 코드 (없으면 예외 이름)

    Args:
        exc: SaaS·클라우드 점검 중 발생한 예외.

    Returns:
        str: 검증한 고정 코드 또는 최대 80자의 예외 클래스 이름.
    """
    code = getattr(exc, "code", None)
    return code if isinstance(code, str) and _CODE.fullmatch(code) else type(exc).__name__.upper()[:80]


def clean(items, permissions) -> list[dict]:
    """
    SaaS·클라우드의 답을 목적이 선언한 권한으로 거른다

    답하지 않은 권한은 NOT_REPORTED(NOT_CHECKED)로 채운다. detail·subject는 정해진 모양일 때만 남긴다.

    Args:
        items: SaaS·클라우드 모듈의 답 (MAX_ITEMS개까지 본다)
        permissions: 목적이 선언한 권한 목록

    Returns:
        list[dict]: {"permission", "status", 있으면 "detail"·"subject"·"sso_url"(승인 주소)·"found"(확인이 찾은 계획 값)}
    """
    known = {permission["id"] for permission in permissions}
    out = []
    for item in list(items or [])[:MAX_ITEMS]:
        if not isinstance(item, dict) or item.get("permission") not in known:
            continue
        status = item.get("status")
        if status not in catalog.CHECK_STATUSES:
            continue
        row = {"permission": item["permission"], "status": status}
        detail = item.get("detail")
        if isinstance(detail, str) and _CODE.fullmatch(detail):
            row["detail"] = detail
        subject = item.get("subject")
        if isinstance(subject, str) and _SUBJECT.fullmatch(subject):
            row["subject"] = subject
        # 서비스가 승인하러 가라고 준 https 주소(예: GitHub SSO 승인) — 호스트는 SaaS·클라우드 모듈이 이미 그 연결의 것으로 걸렀다
        sso_url = item.get("sso_url")
        if isinstance(sso_url, str) and _SSO_URL.fullmatch(sso_url):
            row["sso_url"] = sso_url
        found = item.get("found")
        # 확인이 찾은 계획 값(칸 10개, 칸마다 값 20개까지) — 세션이 비운 칸을 채우거나 화면이 고르게 한다
        if (isinstance(found, dict) and 0 < len(found) <= 10
                and all(isinstance(name, str) and _FIELD.fullmatch(name) and isinstance(values, list) and 0 < len(values) <= 20
                        and all(isinstance(value, str) and _SUBJECT.fullmatch(value) for value in values)
                        for name, values in found.items())):
            row["found"] = {name: list(values) for name, values in found.items()}
        out.append(row)
    answered = {row["permission"] for row in out}
    out.extend({"permission": permission, "status": "NOT_REPORTED", "detail": "NOT_CHECKED"}
               for permission in sorted(known - answered))
    return out


def summary(items) -> str:
    """
    권한 답들의 요약 상태

    Args:
        items: clean의 결과

    Returns:
        str: MISSING·ERROR·NOT_REPORTED 가운데 먼저 있는 것, 모두 아니면 PASSED
    """
    statuses = {item["status"] for item in items}
    for status in ("MISSING", "ERROR", "NOT_REPORTED"):
        if status in statuses:
            return status
    return "PASSED"


def open_secrets(worker, record) -> dict:
    """
    이 확인을 위해 작업자에서만 여는 자격증명 봉투 (다 쓰면 호출자가 지운다)

    격리 배포이거나 v3 봉인이면 연결 레코드에 묶인 해석기로 연다.

    Args:
        worker: 작업자
        record: SaaS·클라우드 연결 레코드

    Returns:
        dict: 역할 -> 열린 봉투, 열 수 없으면 ValueError(CREDENTIAL_UNAVAILABLE 등)
    """
    resolver = getattr(worker, "metadata_secret_resolver", None)
    if resolver is not None and (getattr(getattr(worker, "settings", None), "isolated_deployment", False)
                                or any(str(ref).startswith("sealed:v3:")
                                       for ref in (record.get("secret_refs") or {}).values())):
        from cremore.engine.secretstore.isolation_key_engine import binding_for_record

        resolver = resolver.bound(binding_for_record(record))
    out = {}
    for role, ref in (record.get("secret_refs") or {}).items():
        if resolver is None:
            raise ValueError("SECRET_RESOLVER_UNAVAILABLE")
        try:
            data = resolver.resolve(ref)
        except Exception:  # noqa: BLE001 -- 해석기 오류에 값이 실릴 수 있어 코드만 내보낸다
            raise CredentialUnavailableError("CREDENTIAL_UNAVAILABLE") from None
        if not isinstance(data, dict):
            raise CredentialUnavailableError("CREDENTIAL_UNAVAILABLE")
        out[role] = data
    return out


def extra_budget(record) -> int:
    """
    SaaS·클라우드 모듈이 이 확인에 더 필요하다고 답한 호출 수

    마법사 확인(onboarding_session_service)과 저장된 연결 다시 확인이 기본 상한에 더한다.

    Args:
        record: SaaS·클라우드 연결 레코드나 초안 후보

    Returns:
        int: 더 필요한 호출 수, SaaS·클라우드 모듈에 check_budget이 없으면 0 (음수는 0)

    Examples:
        AWS 계정 1개·인벤토리 리전 1개 -> 28
    """
    budget = getattr(catalog.module(record["provider"]), "check_budget", None)
    return max(0, int(budget(record))) if callable(budget) else 0


class CredentialUnavailableError(ValueError):
    """고정 코드를 가진 사용할 수 없음 오류"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def evaluate(record, secrets, context, *, error=None):
    """
    초안과 저장된 연결에 똑같이 쓰는 읽기 전용 권한 확인

    Args:
        record: SaaS·클라우드 연결 레코드 (또는 초안)
        secrets: 열린 자격증명 봉투 (열지 못했으면 None, 그때는 모든 권한이 ERROR)
        context: CheckContext
        error: 자격증명을 열지 못한 코드

    Returns:
        dict: 목적 -> {"status": 요약, "items": 권한 답(대상이 여럿이면 target_id)}
    """
    from cremore.engine.onboarding.onboarding_model import check_digest
    from cremore.engine.onboarding.target_engine import records_of

    module = catalog.module(record["provider"])
    results = {}
    for purpose in record["purposes"]:
        combined = []
        for root in records_of(record, purpose):
            permissions = catalog.permissions_for(root["provider"], purpose, root["auth_method"], root["target"])
            scope_key = purpose + ":" + check_digest(root)
            if context is not None:
                context.scope_key = scope_key
            if secrets is None:
                items = [{"permission": p["id"], "status": "ERROR", "detail": error} for p in permissions]
            else:
                try:
                    items = clean(module.check(root, purpose, secrets, context), permissions)
                except CheckPending:
                    raise
                except Exception as exc:  # SaaS·클라우드 예외 문구는 남기지 않는다
                    logger.debug("evaluate: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                    items = [{"permission": p["id"], "status": "ERROR", "detail": error_code(exc)} for p in permissions]
            combined.extend({**item, **({"target_id": root["target_id"]} if root.get("target_id") else {})}
                            for item in items)
        results[purpose] = {"status": summary(combined), "items": combined}
    return results


def provider_answer(module, data, action, secrets, context, candidate=None):
    """
    SaaS·클라우드 모듈에 묻기만 한다(DB 없음). 연결 마법사의 작업자 실행(run)이 쓴다

    Args:
        module: SaaS·클라우드 onboarding 모듈
        data: 세션 데이터 (SaaS·클라우드·인증 방식·대상)
        action: authenticate·discover·inspect
        secrets: 열린 자격증명 봉투
        context: CheckContext
        candidate: inspect의 연결 후보

    Returns:
        dict: authenticate는 모듈의 답, discover는 {"roots", "completeness", "cursor"}, inspect는 {"results"}
    """
    if action == "authenticate":
        return module.authenticate(data, secrets, context)
    if action == "discover":
        answer = module.discover(data, secrets, context)
        return {"roots": answer[0], "completeness": answer[1], "cursor": answer[2] if len(answer) == 3 else None}
    if action == "inspect":
        return {"results": evaluate(candidate, secrets, context)}
    from cremore.engine.onboarding.onboarding_model import OnboardingError

    raise OnboardingError("ONBOARDING_ACTION_INVALID")


class GuardedClient:
    """요청마다 before를 먼저 부르는 HTTP 클라이언트 감싸기 (닫기는 ExitStack이 맡는다, 마법사 작업자)"""

    def __init__(self, client, before):
        self.client, self._before = client, before

    def request(self, *args, **kwargs):
        """외부 요청 전에 세션 취소·수명 검사를 실행한다.

        Args:
            args: HTTP 클라이언트에 전달할 위치 인자.
            kwargs: HTTP 클라이언트에 전달할 요청 옵션.

        Returns:
            Response: 기존 클라이언트의 응답.
        """
        self._before()
        return self.client.request(*args, **kwargs)

    def stream(self, *args, **kwargs):
        """스트림을 열기 전에도 일반 요청과 같은 세션 검사를 적용한다.

        Args:
            args: HTTP 클라이언트에 전달할 위치 인자.
            kwargs: HTTP 클라이언트에 전달할 요청 옵션.

        Returns:
            ContextManager: 호출자가 응답 스트림을 닫는 컨텍스트.
        """
        self._before()
        return self.client.stream(*args, **kwargs)

    def build_request(self, *args, **kwargs):
        """요청을 만들기만 한다(보내는 send가 세션 검사를 한다 — git 능력 알림처럼 build_request·send로 부르는 쪽)"""
        return self.client.build_request(*args, **kwargs)

    def send(self, *args, **kwargs):
        """만든 요청을 보내기 전에 일반 요청과 같은 세션 검사를 적용한다"""
        self._before()
        return self.client.send(*args, **kwargs)

    def close(self):
        """공유 클라이언트를 일찍 닫지 않고 수명 관리를 바깥 ExitStack에 맡긴다.

        Returns:
            None: 실제 클라이언트에는 영향을 주지 않는다.
        """

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()

"""
SaaS·클라우드 연결 레코드의 오류, 입력 필드 검사, 점검 다이제스트
"""

from __future__ import annotations

import inspect
import logging
import re

from cremore.engine.onboarding import connection_catalog_engine as catalog
from cremore.utils.failure import FailureReason
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

DISPLAY_TEXT = re.compile(r"[^\x00-\x1f\x7f]{1,120}")


def by_method(function, *args, method):
    """
    SaaS·클라우드 모듈의 대상 정리(target·auth_context)를 부른다. 인증 방식마다 받는 대상이 다른 모듈(키워드 ``method``를 받는
    함수)에만 인증 방식을 넘긴다.

    Args:
        function: 모듈 함수
        *args: (provider, edition, values)
        method: 인증 방식 ID

    Returns:
        함수의 결과
    """
    return function(*args, method=method) if "method" in inspect.signature(function).parameters else function(*args)


_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~-]{0,255}")


_PATH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._~-]{0,255}(?:/[A-Za-z0-9][A-Za-z0-9._~-]{0,255}){0,20}")


_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}")


# 탭·줄바꿈·캐리지 리턴을 뺀 제어 문자
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


# 목록 필드의 항목 하나: 이름·ID·경로 (앞뒤 슬래시는 그대로 둔다)
LIST_ITEM = re.compile(r"/?[A-Za-z0-9._~@+=:-]{1,256}(?:/[A-Za-z0-9._~@+=:-]{1,256}){0,40}/?")


_BOUND_LIST_ITEM = re.compile(r"[A-Za-z0-9._~@+=:/|%-]{1,2048}")


_ASCII_ITEM = re.compile(r"[\x21-\x7e]{1,600}")


MAX_LIST = 500


class OnboardingError(ValueError):
    """마법사가 보여 줄 수 있는 고정 오류 코드 (``reason``는 대응하는 실패 분류)"""

    def __init__(self, code: str, reason: FailureReason = FailureReason.INVALID):
        super().__init__(code)
        self.code, self.reason = code, reason


def refuse_plain_http(settings, values) -> None:
    """
    격리 설치는 자격이 평문으로 오가는 연결을 받지 않는다: 평문 확인(``connection_catalog_engine.PLAIN_HTTP_FIELDS``)이나 ``http://`` 주소가 있으면
    봉인·연결 확인 전에 거절한다

    SaaS·클라우드 모듈이 주소를 정규화하기 전의 입력으로 본다(http 주소가 "확인 칸을 체크하세요"로 돌아가지 않게).

    Args:
        settings: 설정 (isolated_deployment)
        values: 칸 검사를 지난 연결 대상 또는 인증 전 맥락

    Raises:
        OnboardingError: ISOLATED_PLAIN_HTTP_REFUSED
    """
    # 한계: 대상의 http:// 값은 모두 연결 주소로 본다, 주소가 아닌 http 칸(예: 송신 프록시)이 대상에 생기면 그 칸을 여기서 뺀다
    if getattr(settings, "isolated_deployment", False) and (
            any(values.get(name) in (True, "yes") for name in catalog.PLAIN_HTTP_FIELDS)
            or any(isinstance(value, str) and value.lower().startswith("http://") for value in values.values())):
        raise OnboardingError("ISOLATED_PLAIN_HTTP_REFUSED")


# 작업자가 쓸 때 바꾸는 봉투(GitLab OAuth 토큰 쌍 — 갱신할 때마다 봉인 참조가 새로 생긴다). 점검 근거는 바뀌지 않는 앱 Secret과
# 대상에 묶는다: 갱신마다 근거가 낡으면 저장한 확인이 버려지고 연결이 "다시 확인"으로 보인다(다시 연결은 새 확인과 함께 저장된다)
_RENEWED_ROLES = {"oauth_user": "credential"}


def check_digest(record) -> str:
    """
    접근 점검 근거를 edition·자격증명·대상·요청한 계획에 묶는 digest

    Args:
        record: SaaS·클라우드 연결 레코드

    Returns:
        str: SHA-256 16진수
    """
    import hashlib
    import json

    from cremore.engine.onboarding.access_plan_engine import access_plan

    refs = {role: ref for role, ref in record["secret_refs"].items() if role != _RENEWED_ROLES.get(record["auth_method"])}
    subject = [record["provider"], record["edition"], record["auth_method"], refs,
               sorted(record["purposes"]), record["target"],
               {p: access_plan(plan, record=record, purpose=p) for p, plan in (record.get("checks") or {}).get("requested_plans", {}).items()}]
    # 기능을 하나라도 멈추기 전까지는 예전 점검 근거가 그대로 유효하도록, 멈춘 용도가 있을 때만 넣는다
    if record.get("disabled_purposes"):
        subject.append(sorted(record["disabled_purposes"]))
    return hashlib.sha256(json.dumps(subject, sort_keys=True, default=str).encode()).hexdigest()


def field_value(field, value):
    """
    대상·계획 필드 하나를 종류(kind)에 맞춰 모양만 검사 (의미는 SaaS·클라우드가 확인한다)

    Args:
        field: descriptor의 필드 정의 (name·kind·options·min·max·item_kind 등)
        value: 입력값

    Returns:
        검사한 값: 목록은 순서를 지킨 채 중복을 빼고, 문자열은 앞뒤 공백을 떼고, url 하나는 https_base로 정규화한다
        (목록 안의 url은 그대로)

    Raises:
        OnboardingError: FIELD_INVALID:<필드 이름>
    """
    kind = field.get("kind", "text")
    if kind == "bool":
        if not isinstance(value, bool):
            raise OnboardingError(f"FIELD_INVALID:{field['name']}")
        return value
    if kind == "number":
        if type(value) is not int or not field.get("min", 0) <= value <= field.get("max", 10_000_000):
            raise OnboardingError(f"FIELD_INVALID:{field['name']}")
        return value
    if kind == "list":
        values = value if isinstance(value, list) else [v for v in re.split(r"[\s,]+", str(value or "")) if v]
        if len(values) > MAX_LIST or any(not isinstance(v, str) for v in values):
            raise OnboardingError(f"FIELD_INVALID:{field['name']}")
        item_kind = field.get("item_kind")
        if item_kind in ("text", "host"):  # host: 화면이 칩마다 호스트 꼴을 먼저 본다 — 정규화는 SaaS·클라우드가 한다
            return list(dict.fromkeys(field_value({"name": field["name"], "kind": "text"}, item) for item in values))
        pattern = (_ASCII_ITEM if field.get("item") == "ascii" else
                   _BOUND_LIST_ITEM if field.get("binding") is True else LIST_ITEM)
        if item_kind == "url":
            from cremore.engine.source.source_config_checker import https_base

            try:
                for item in values:
                    https_base(item)  # 승인한 URL을 정규화하지 않고 검사만 한다
            except ValueError:
                logger.debug("field_value: handled exception", exc_info=True, extra=STACK_ONLY)
                raise OnboardingError(f"FIELD_INVALID:{field['name']}") from None
        elif any(not pattern.fullmatch(v) for v in values):
            raise OnboardingError(f"FIELD_INVALID:{field['name']}")
        return list(dict.fromkeys(values))
    if kind == "choices":
        allowed = [option["id"] for option in field.get("options") or []]
        if not isinstance(value, list) or any(v not in allowed for v in value):
            raise OnboardingError(f"FIELD_INVALID:{field['name']}")
        return [v for v in allowed if v in value]
    if kind == "multiline":
        # 공개 인증서 같은 블록. 무엇이어야 하는지는 SaaS·클라우드가 확인한다
        if not isinstance(value, str) or len(value) > 16384 or _CONTROL.search(value):
            raise OnboardingError(f"FIELD_INVALID:{field['name']}")
        return value.strip()
    if not isinstance(value, str):
        raise OnboardingError(f"FIELD_INVALID:{field['name']}")
    value = value.strip()
    if kind == "choice":
        if value not in [option["id"] for option in field.get("options") or []]:
            raise OnboardingError(f"FIELD_INVALID:{field['name']}")
        return value
    pattern = {"name": _NAME, "id": _ID, "url": None, "text": DISPLAY_TEXT}.get(kind, _PATH)
    if kind == "url":
        from cremore.engine.source.source_config_checker import https_base

        try:
            return https_base(value)
        except ValueError:
            logger.debug("field_value: handled exception", exc_info=True, extra=STACK_ONLY)
            raise OnboardingError(f"FIELD_INVALID:{field['name']}") from None
    if pattern is None or not pattern.fullmatch(value):
        raise OnboardingError(f"FIELD_INVALID:{field['name']}")
    return value


def validated_fields(fields, given, edition=None, *, what="TARGET", target=None):
    """
    ``given``에서 선언된 필드만 검사해 꺼냄 (모르는 이름은 거절, 필수 필드는 있어야 한다)

    ``when``이 있는 필드는 대상이 그 값 중 하나일 때만 적용한다: 계획 필드는 연결의 ``target``과, 대상 필드는 ``when``
    없이 먼저 받은 대상 필드와 맞춰 본다(``project``보다 ``scope``가 먼저). 적용되지 않는 필드에 값이 있어도 거절한다.

    Args:
        fields: descriptor의 필드 정의 목록
        given: 입력 dict
        edition: 연결의 edition (필드의 editions로 거른다)
        what: 오류 코드 앞부분 (예: 'TARGET')
        target: 계획 필드의 when을 맞춰 볼 연결 대상 (없으면 지금까지 검사한 값)

    Returns:
        dict: 검사한 필드 값 (값이 비었고 default가 있으면 기본값)

    Raises:
        OnboardingError: <what>_INVALID·<what>_FIELD_REQUIRED·<what>_FIELD_UNKNOWN 또는 FIELD_INVALID
    """
    if not isinstance(given, dict):
        raise OnboardingError(f"{what}_INVALID")
    wanted = [field for field in fields if not field.get("editions") or edition in field["editions"]]
    out = {}
    for field in sorted(wanted, key=lambda item: "when" in item):
        if field.get("when") and not catalog.applies(field, target if target is not None else out):
            continue
        value = given.get(field["name"])
        if value == [] and field.get("reject_empty"):
            raise OnboardingError(f"{what}_FIELD_REQUIRED:{field['name']}")
        if value in (None, "", []):
            if field.get("required"):
                raise OnboardingError(f"{what}_FIELD_REQUIRED:{field['name']}")
            if "default" in field:
                out[field["name"]] = (field.get("edition_defaults") or {}).get(edition, field["default"])
            continue
        out[field["name"]] = field_value(field, value)
    unknown = set(given) - {field["name"] for field in wanted}
    unused = {name for name in set(given) - unknown - set(out) if given.get(name) not in (None, "", [])}
    if unknown or unused:
        raise OnboardingError(f"{what}_FIELD_UNKNOWN:{min(unknown | unused)}")
    return out

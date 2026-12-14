"""
이 설치가 더한 탐지 규칙

1. 규칙 본문 검사: 요청이 정할 수 있는 칸만 받아 기존 규칙 위에 덮고, 모델 검사와 규칙 검사(이름·정규식·키워드 등)를
   모두 통과해야 한다. 판과 바꾼 사람은 서버가 정한다
2. 규칙 만들기·수정(고칠 때마다 판을 올리고 이름 중복은 거절)·삭제, 표본이나 고정 예제로 시험 (시험은 아무것도 저장하지 않는다)
"""

from __future__ import annotations

from urllib.parse import urlsplit

from pydantic import ValidationError

from cremore.engine.detection.custom_rule_engine import (
    FIXTURE_DEFAULT_EXPECTED,
    FIXTURES,
    RuleError,
    evaluate_rule_sample,
    rule_credential_type,
    validate_rule,
)
from cremore.engine.model.domain_model import CustomRule
from cremore.engine.store.settings_store import locked_record
from cremore.service.service_error import ServiceError, parse_uuid
from cremore.utils.failure import FailureReason
from cremore.utils.time_format import isoformat

# 요청이 정할 수 있는 칸. 판과 바꾼 사람은 서버가 정한다
RULE_FIELDS = tuple(f for f in CustomRule.model_fields if f not in ("id", "created_at", "updated_at", "revision", "updated_by", "credential_type"))


# 시험 표본의 최대 크기(UTF-8 64KiB)
MAX_SAMPLE = 64 * 1024


def _present_rule(r) -> dict:
    """
    규칙 하나의 공개 모양

    Args:
        r: CustomRule

    Returns:
        dict: 규칙 칸과 credential_type(이름을 바꿔도 유지되는 유형), 시각은 ISO 문자열
    """
    return {
        "id": str(r.id),
        "name": r.name,
        "description": r.description,
        "enabled": r.enabled,
        "rule_type": r.rule_type,
        "purpose": r.purpose,
        "keywords": list(r.keywords),
        "pattern": r.pattern,
        "severity": r.severity,
        "credential_kind": r.credential_kind,
        # 저장된 고정 헤더·Basic 값·본문·URL 경로/쿼리는 비밀일 수 있다. 목록에는 목적지 이름과 방법만 낸다.
        "verification": _verification_summary(r.verification),
        "revision": r.revision,
        "scope_accounts": [],
        "scope_sources": list(r.scope_sources),
        "include_globs": list(r.include_globs),
        "exclude_globs": list(r.exclude_globs),
        "exclude_words": list(r.exclude_words),
        "provider_candidates": list(r.provider_candidates),
        "content_kinds": list(r.content_kinds),
        "category": r.category,
        "credential_type": rule_credential_type(r),
        "updated_by": r.updated_by,
        "responsible_team_candidate": r.responsible_team_candidate,
        "fixture_tests": list(r.fixture_tests),
        "exception_reason": r.exception_reason,
        "review_due_at": r.review_due_at,
        "created_at": isoformat(r.created_at) or "",
        "updated_at": isoformat(r.updated_at) or "",
    }


def _verification_summary(spec: dict | None) -> dict | None:
    if spec is None:
        return None
    parsed = urlsplit(spec["url"])
    host = parsed.hostname or ""
    return {"configured": True, "method": spec["method"],
            "url": f"https://{host}{':' + str(parsed.port) if parsed.port else ''}"}


def _rule_from_body(body: dict, *, base: CustomRule | None = None) -> CustomRule:
    """
    대시보드가 보낸 본문으로 검사를 마친 규칙 (모르는 키는 버린다)

    Args:
        body: 요청 본문의 규칙
        base: 고치는 기존 규칙 (없으면 새 규칙)

    Returns:
        CustomRule: 판은 기존 규칙의 것(새 규칙은 1), 바꾼 사람은 비어 있다
    """
    if not isinstance(body, dict):
        raise ServiceError(FailureReason.INVALID, "rule must be an object")
    data = base.model_dump() if base is not None else {}
    data.update({k: body[k] for k in RULE_FIELDS if k in body})
    data.pop("id", None)
    data.pop("created_at", None)
    data.pop("updated_at", None)
    data.pop("updated_by", None)
    try:
        rule = CustomRule(**{k: v for k, v in data.items() if k != "revision"},
                          revision=(base.revision if base is not None else 1))
    except ValidationError as exc:
        raise ServiceError(FailureReason.INVALID, f"rule is invalid: {exc.errors()[0].get('msg', 'validation error')}")
    rule.name = rule.name.strip()
    # DB에 닿기 전에 저장할 문자열을 모두 검사한다 (중첩된 고정 예제 칸 포함)
    pending = [rule.model_dump()]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            pending.extend(value.keys())
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, str):
            try:
                value.encode("utf-8")
            except UnicodeEncodeError:
                raise ServiceError(FailureReason.INVALID, "rule fields must contain valid Unicode") from None
            if "\x00" in value:
                raise ServiceError(FailureReason.INVALID, "rule fields must not contain NUL characters")
    try:
        validate_rule(rule)
    except RuleError as exc:
        raise ServiceError(FailureReason.INVALID, str(exc))
    return rule


def _company_host(repo, rule: CustomRule) -> None:
    """확인 요청의 호스트는 환경 설정 "회사 서버 주소" 안이어야 한다(없으면 VERIFY_HOST_NOT_ALLOWED)"""
    from cremore.engine.detection.custom_rule_verifier_engine import host_of
    from cremore.engine.scanning.verification_switch_store import allowed_hosts

    if rule.verification is None:
        return
    host, listed = host_of(rule.verification).lower(), allowed_hosts(repo)
    if host not in listed and host.split(":")[0] not in listed:
        raise ServiceError(FailureReason.INVALID, "VERIFY_HOST_NOT_ALLOWED: the check address host must be listed in the "
                                                  "company server addresses")


# 시험 보내기 값의 최대 길이
MAX_TEST_VALUE = 4096
# 확인 결과 → 화면 표시(credential_record_service.DISPLAYS)
_TEST_RESULT = {"verified": "ACTIVE", "rejected": "AUTH_FAILED", "indeterminate": "CHECK_FAILED"}


def test_verification(repo, body: dict) -> dict:
    """
    사내 룰의 확인 요청을 시험 값으로 한 번 보내 판정만 본다(값·응답은 저장하지 않고 로그에도 남기지 않는다)

    Args:
        repo: Repository
        body: {"verification": 확인 요청, "value": 시험 값(4096자까지)}

    Returns:
        dict: result(ACTIVE·AUTH_FAILED·INACTIVE·CHECK_FAILED)·code(판정 코드 — HTTP_401·PROVIDER_UNREACHABLE 등)·host
    """
    from cremore.engine.detection.custom_rule_verifier_engine import INACTIVE_CODE, send, validate
    from cremore.engine.scanning.verification_switch_store import allowed_hosts

    value = (body or {}).get("value")
    if not isinstance(value, str) or not value or len(value) > MAX_TEST_VALUE or "\x00" in value:
        raise ServiceError(FailureReason.INVALID, "value must be a test value of 1 to 4096 characters")
    try:
        spec = validate((body or {}).get("verification"))
    except ValueError as exc:
        raise ServiceError(FailureReason.INVALID, str(exc)) from None
    if spec is None:
        raise ServiceError(FailureReason.INVALID, "verification is required")
    _company_host(repo, CustomRule(name="test", pattern="x", verification=spec))
    found = send(spec, value, allowed_hosts(repo))
    shown = "INACTIVE" if found.error_code == INACTIVE_CODE else _TEST_RESULT.get(found.state.value, "CHECK_FAILED")
    return {"result": shown, "code": found.error_code, "host": found.called_host}


def list_rules(repo) -> list[dict]:
    """
    이 설치의 탐지 규칙 전부

    Args:
        repo: Repository

    Returns:
        list[dict]: 규칙마다 공개 모양
    """
    return [_present_rule(r) for r in repo.list_rules()]


def create_rule(repo, body: dict, actor: str) -> dict:
    """
    탐지 규칙을 만든다

    Args:
        repo: Repository
        body: 규칙 본문
        actor: 만든 사람

    Returns:
        dict: 만든 규칙의 공개 모양 (같은 이름이 있으면 409)
    """
    if not isinstance(body, dict):
        raise ServiceError(FailureReason.INVALID, "rule must be an object")
    copy_id = body.get("copy_verification_from")
    copy_revision = body.get("copy_verification_revision")
    if copy_id is not None and ("verification" in body or type(copy_revision) is not int or copy_revision < 1):
        raise ServiceError(FailureReason.INVALID, "copy verification requires a source revision and no replacement")
    if copy_id is None and copy_revision is not None:
        raise ServiceError(FailureReason.INVALID, "copy verification source is required")
    try:
        with locked_record(repo, "custom-rules") as bound:
            supplied = body
            if copy_id is not None:
                source = bound.get_rule(parse_uuid(copy_id, "copy_verification_from"))
                if source is None:
                    raise ServiceError(FailureReason.NOT_FOUND, "rule not found")
                if source.revision != copy_revision:
                    raise ServiceError(FailureReason.CONFLICT, "RULE_CHANGED: reload the rule before copying")
                if source.verification is None:
                    raise ServiceError(FailureReason.INVALID, "source rule has no check request")
                # 고정 인증값은 목록·브라우저를 거치지 않고 같은 잠금 안에서 새 규칙에 옮긴다.
                supplied = {**body, "verification": source.verification}
            rule = _rule_from_body(supplied)
            _company_host(bound, rule)
            rule.updated_by = actor
            return _present_rule(bound.create_rule(rule))
    except ValueError as exc:
        raise ServiceError(FailureReason.CONFLICT, str(exc))


def update_rule(repo, rule_id, body: dict, actor: str) -> dict:
    """
    탐지 규칙을 고친다 (고칠 때마다 새 판)

    Args:
        repo: Repository
        rule_id: 규칙 ID
        body: 바꿀 칸
        actor: 고친 사람

    Returns:
        dict: 고친 규칙의 공개 모양
    """
    if not isinstance(body, dict):
        raise ServiceError(FailureReason.INVALID, "rule must be an object")
    expected = body.get("expected_revision")
    if "expected_revision" in body and (type(expected) is not int or expected < 1):
        raise ServiceError(FailureReason.INVALID, "expected_revision must be a positive integer")
    # 병합·판 올리기·이름 중복 검사가 만들기·삭제와 같은 잠금을 쓴다
    with locked_record(repo, "custom-rules") as bound:
        current = bound.get_rule(rule_id)
        if current is None:
            raise ServiceError(FailureReason.NOT_FOUND, "rule not found")
        if expected is not None and expected != current.revision:
            raise ServiceError(FailureReason.CONFLICT, "RULE_CHANGED: reload the rule before saving")
        rule = _rule_from_body(body, base=current)
        if rule.verification != current.verification:
            _company_host(bound, rule)
        changes = {k: getattr(rule, k) for k in RULE_FIELDS}
        changes.update(revision=current.revision + 1, updated_by=actor)
        if rule.name != current.name and any(r.name == rule.name for r in bound.list_rules()):
            raise ServiceError(FailureReason.CONFLICT, f"RULE_NAME_TAKEN: rule {rule.name!r} already exists")
        return _present_rule(bound.update_rule(current.id, **changes))


def delete_rule(repo, rule_id, *, expected_revision: int | None = None) -> None:
    """
    탐지 규칙을 지운다 (없으면 404)

    Args:
        repo: Repository
        rule_id: 규칙 ID
        expected_revision: 삭제 확인 시 확인한 버전
    """
    with locked_record(repo, "custom-rules") as bound:
        if expected_revision is not None:
            current = bound.get_rule(rule_id)
            if current is not None and expected_revision != current.revision:
                raise ServiceError(FailureReason.CONFLICT, "RULE_CHANGED: reload the rule before deleting")
        if not bound.delete_rule(rule_id):
            raise ServiceError(FailureReason.NOT_FOUND, "rule not found")


def test_rule(repo, rule_id: str, rule_body, fixture_id, sample) -> dict:
    """
    규칙 초안을 운영자 표본이나 합성 고정 예제에 돌려 본다 (아무것도 저장하지 않고 표본도 남기지 않는다)

    Args:
        repo: Repository
        rule_id: 바탕이 될 규칙 ID, "new"면 새 규칙
        rule_body: 요청 본문의 rule (없으면 {})
        fixture_id: 고정 예제 ID (있으면 표본 대신)
        sample: 표본 문자열 (64KiB까지)

    Returns:
        dict: 고정 예제면 {"id", "matched", "expected", "passed"}, 표본이면 {"matched"}
    """
    base = repo.get_rule(parse_uuid(rule_id, "rule_id")) if rule_id != "new" else None
    rule = _rule_from_body(rule_body, base=base)
    if fixture_id is not None:
        if not isinstance(fixture_id, str) or fixture_id not in FIXTURES:
            raise ServiceError(FailureReason.INVALID, f"unknown fixture {fixture_id!r}")
        expected = next((bool(f.get("expected")) for f in rule.fixture_tests if f.get("id") == fixture_id),
                        FIXTURE_DEFAULT_EXPECTED[fixture_id])
        matched = evaluate_rule_sample(rule, FIXTURES[fixture_id]).matched
        return {"id": fixture_id, "matched": matched, "expected": expected, "passed": matched == expected}
    if not isinstance(sample, str):
        raise ServiceError(FailureReason.INVALID, "sample must be a string of at most 64 KiB")
    try:
        sample_bytes = sample.encode("utf-8")
    except UnicodeEncodeError:
        raise ServiceError(FailureReason.INVALID, "sample must contain valid Unicode") from None
    if len(sample_bytes) > MAX_SAMPLE:
        raise ServiceError(FailureReason.INVALID, "sample must be a string of at most 64 KiB")
    return {"matched": evaluate_rule_sample(rule, sample).matched}

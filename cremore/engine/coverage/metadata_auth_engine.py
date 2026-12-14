"""worker 쪽 비밀 참조 해석(인증 자료는 checkpoint에 넣지 않는다)"""

import logging
from collections.abc import Mapping
from contextlib import contextmanager

from cremore.engine.coverage.coverage_store import CoverageError
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)


def _resolve_slots(spec, resolver, optional=frozenset()):
    """
    연결의 비밀 참조를 모두 풀어 slot 값으로

    참조는 worker만 푼다. 평문은 작업 상태에 들어가지 않는다. SaaS·클라우드가 선택으로 선언한 역할
    (optional_secret_roles)은 풀지 못하면 빼고, adapter는 그 역할이 필요한 읽기만 실패시킨다.
    필수 slot을 풀지 못하면(해석기가 없을 때 포함) METADATA_SECRET_UNAVAILABLE로 거절한다.

    Args:
        spec: secret_refs를 가진 연결 spec
        resolver: 비밀 저장소 해석기
        optional: 없어도 되는 slot 이름

    Returns:
        dict[str, str]: {slot: 값}
    """
    result = {}
    for slot, ref in spec.secret_refs.items():
        value = _resolve_slot(slot, ref, resolver)
        if value is None:
            if slot in optional:
                continue
            raise CoverageError("METADATA_SECRET_UNAVAILABLE")
        result[slot] = value
    return result


def _resolve_slot(slot, ref, resolver):
    """참조 하나를 풀어 slot 값을 꺼냄(GitHub App 환경변수 이름도 별칭으로 받음). 못 풀면 None"""
    aliases = {"app_id": "GITHUB_APP_ID", "installation_id": "GITHUB_APP_INSTALLATION_ID",
               "private_key": "GITHUB_APP_PRIVATE_KEY_BASE64"}
    if resolver is None:
        raise CoverageError("METADATA_SECRET_UNAVAILABLE")
    try:
        data = resolver.resolve(ref)
        value = data.get(slot) or data.get(aliases.get(slot, ""))
        if slot not in aliases:
            value = value or data.get("token")
    except Exception as exc:  # 백엔드 진단 문구에 비밀이 있을 수 있어 문구는 남기지 않는다(STACK_ONLY).
        logger.debug("_resolve_slot: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        value = None
    # GitLab OAuth 접근 토큰(oauth_engine.AccessToken)은 부르면 지금 값이다(쓸 때 갱신 — 값을 미리 꺼내 두지 않는다)
    return value if callable(value) or isinstance(value, str) and value and len(value) <= 1048576 else None


class _DeferredSlots(Mapping):
    """
    필요할 때 여는 slot 묶음(지연 해석)

    수집기가 그 역할이 필요한 요청을 예약했을 때만 역할을 연다. 열기 전후로 check(취소·lease·연결 revision
    확인)를 부른다.
    """

    def __init__(self, spec, resolver, optional, check):
        self.references, self.resolver = spec.secret_refs, resolver
        self.optional, self.check = optional, check
        self.values = {}

    def __iter__(self):
        return iter(self.references)

    def __len__(self):
        return len(self.references)

    def __contains__(self, slot):
        return slot in self.references

    def __getitem__(self, slot):
        if slot not in self.references:
            raise KeyError(slot)
        if slot not in self.values:
            self.check()
            try:
                value = _resolve_slot(slot, self.references[slot], self.resolver)
            finally:
                self.check()
            if value is None:
                if slot in self.optional:
                    raise KeyError(slot)
                raise CoverageError("METADATA_SECRET_UNAVAILABLE")
            self.values[slot] = value
        return self.values[slot]

    def resolved_items(self):
        """
        지금까지 연 slot과 값

        Returns:
            ItemsView: (slot, 값) 쌍
        """
        return self.values.items()

    def clear(self):
        """연 값과 참조·해석기를 모두 버림"""
        self.values.clear()
        self.references = {}
        self.resolver = None


@contextmanager
def resolved_slots(spec, resolver, optional=frozenset(), *, lazy=False, check=None):
    """
    블록 동안 연결의 인증 자료를 열어 두고, 계획·순회가 실패해도 끝나면 버림

    Args:
        spec: secret_refs를 가진 연결 spec
        resolver: 비밀 저장소 해석기
        optional: 없어도 되는 slot 이름
        lazy: True면 필요할 때 여는 _DeferredSlots, False면 지금 모두 풂
        check: 지연 해석 전후에 부를 확인 함수

    Returns:
        Iterator[Mapping[str, str]]: {slot: 값}
    """
    values = _DeferredSlots(spec, resolver, optional, check) if lazy else _resolve_slots(spec, resolver, optional)
    try:
        yield values
    finally:
        values.clear()

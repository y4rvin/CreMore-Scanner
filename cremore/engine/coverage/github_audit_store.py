"""GitHub 감사 로그 cursor의 연속성 저장(자격증명 Export 할당량 상태와 별개)"""
import hashlib
import json
from copy import deepcopy

from cremore.engine.coverage.coverage_error import CoverageError
from cremore.engine.store.settings_store import locked_settings


def applicable(spec):
    """
    연결이 enterprise 범위 감사 이벤트를 읽는지

    Args:
        spec: MetadataConnectionSpec

    Returns:
        bool: GitHub enterprise 모드에서 감사 이벤트를 켜고 조직 범위가 아니면 True
    """
    return (spec.provider == "github" and spec.options.mode == "enterprise"
            and spec.options.include_audit_events and spec.options.audit_scope != "organization")


def key_for(connection_id, spec, stream):
    """
    감사 cursor의 setting 키

    origin·scope·audit_scope·stream의 digest를 붙여 범위가 바뀌면 이전 cursor를 이어 쓰지 않게 한다.

    Args:
        connection_id: 연결 ID
        spec: MetadataConnectionSpec
        stream: 'audit' 또는 'git_audit'

    Returns:
        str: 'github-audit-cursor:<연결 ID>:<stream>:<sha256>'
    """
    scope = [spec.origin, [(item.kind, item.id) for item in spec.scopes], spec.options.audit_scope, stream]
    digest = hashlib.sha256(json.dumps(scope, sort_keys=True).encode()).hexdigest()
    return f"github-audit-cursor:{connection_id}:{stream}:{digest}"


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


class AuditState:
    """
    감사 cursor의 compare-and-swap(이미 있는 setting 부모 행의 잠금 아래)

    레코드 저장은 worker 트랜잭션이 맡고, 이 객체는 cursor만 읽기 시점과 비교해 바꾼다.
    """
    def __init__(self, repo, connection_id, spec, *, expected=None):
        """
        현재 cursor를 읽어 두고 비교 기준 digest를 정함

        잠금 부모 행이 없으면 claim_slot으로 먼저 만든다(locked_settings는 이미 있는 행만 잠근다).

        Args:
            repo: 저장소
            connection_id: 연결 ID
            spec: MetadataConnectionSpec
            expected: 작업 상태에 남긴 stream별 기준 digest (없으면 지금 읽은 값의 digest)
        """
        self.keys = {stream: key_for(connection_id, spec, stream) for stream in ("audit", "git_audit")}
        self.lock = f"github-audit-cursor:{connection_id}:lock"
        if repo.get_setting(self.lock) is None:
            repo.claim_slot(self.lock, 0, "github-audit")
        self.original = {stream: deepcopy((repo.get_setting(key) or {}).get("value") or {})
                         for stream, key in self.keys.items()}
        self.expected = expected if expected is not None else {
            stream: _digest(value) for stream, value in self.original.items()}

    def save(self, repo, state):
        """
        새 cursor를 저장

        잠금 아래에서 현재 cursor가 기준 digest와 다르면(다른 실행이 먼저 바꿈) GITHUB_AUDIT_CURSOR_CONFLICT로 거절한다.

        Args:
            repo: 저장소
            state: {stream: 새 cursor 값}
        """
        with locked_settings(repo, setting_key=self.lock) as bound:
            for stream in state:
                key = self.keys[stream]
                current = (bound.get_setting(key) or {}).get("value") or {}
                if _digest(current) != self.expected[stream]:
                    raise CoverageError("GITHUB_AUDIT_CURSOR_CONFLICT")
            for stream, value in state.items():
                bound.put_setting(self.keys[stream], value, "github-audit")

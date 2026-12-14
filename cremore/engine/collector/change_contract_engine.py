"""
루트 아래 변경 내용 계약: 변경 피드(``changes_since``)와 큐 알림(``queue_changes``)이 돌려주는 값

SaaS·클라우드 라이브러리도 import할 수 있게 순수 코드로 둔다.
소스 모듈은 고객 큐에서 자기 알림을 읽는 ``queue_changes(body, attributes, roots)``를 둘 수 있다
(cremore.service.trigger_service). 알림이 움직인 루트에 대해 ``{resource_id: Changes}``, 자기 알림이지만
``roots`` 아래 읽을 것이 없으면(다른 브랜치, 폴더 생성) ``{}``, 자기 알림이 아니면 None을 돌려준다.
``roots`` 밖 리소스에 대한 알림은 ``CollectorError("EVENT_OUT_OF_SCOPE")``를 올린다.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Changes:
    """루트 하나의 변경: 새 head와 다시 읽을 경로"""

    head: str
    # SaaS·클라우드가 정확히 알려 준 바뀐 경로. None이면 알 수 없으므로 루트 전체를 읽는다
    paths: list[str] | None = field(default_factory=list)
    # 이력이 다시 쓰였거나 이전 커서가 없어짐: 루트를 처음부터 읽는다
    rewritten: bool = False
    # 루트 전체를 읽는 이유(기록에 남는 고정 코드)
    reason: str | None = None
    # 경로가 삭제되거나 이름이 바뀜. 정확한 경로의 부재를 확인하는 수집기만 이 값을 쓴다
    removals: bool = False


def pushed(root, ref, default_branch=None) -> bool:
    """
    ``ref``로의 push가 ``root``가 읽는 브랜치를 움직였는지

    ref가 없는 루트는 기본 브랜치를 읽는다. 알림이 기본 브랜치를 알려 주지 않으면 어느 브랜치 push든 해당으로 본다
    (다시 읽어도 새로 찾는 것이 없을 뿐이다).

    Args:
        root: 스캔 루트 (ref 키가 있을 수 있다)
        ref: push된 ref (예: 'refs/heads/main')
        default_branch: 알림이 알려 준 기본 브랜치 (없으면 None)

    Returns:
        bool: 루트의 브랜치가 움직였으면 True, 태그·다른 이름공간이면 False

    Examples:
        pushed({"ref": "main"}, "refs/heads/main") -> True
        pushed({}, "refs/tags/v1", "main") -> False
    """
    if not isinstance(ref, str) or (ref.startswith("refs/") and not ref.startswith("refs/heads/")):
        return False  # 태그나 다른 이름공간은 브랜치를 움직이지 않는다
    wanted = (root.get("ref") or "").removeprefix("refs/heads/")
    if wanted in ("", "HEAD"):
        wanted = (default_branch or "").removeprefix("refs/heads/")
        if not wanted:
            return True
    return ref.removeprefix("refs/heads/") == wanted


def reread(root, head, *, rewritten=False, reason):
    """
    코드 push 한 번의 변경: 루트 전체를 다시 읽음(캐시한 blob은 다시 쓴다), 강제 push 뒤면 처음부터 읽음

    push 알림의 파일 목록은 개수 상한이 있어 믿지 않는다.

    Args:
        root: 스캔 루트 (resource_id)
        head: push 뒤 head (문자열이 아니면 ""로 둔다)
        rewritten: 강제 push로 이력이 다시 쓰였는지
        reason: 전체를 읽는 이유 코드

    Returns:
        dict: {resource_id: Changes(paths=None)}
    """
    return {root["resource_id"]: Changes(head=head if isinstance(head, str) else "", paths=None,
                                         rewritten=bool(rewritten), reason=reason)}

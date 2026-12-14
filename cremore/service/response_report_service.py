"""연락·주석·감사 문구의 비밀 검사와 주소 비교."""
from __future__ import annotations

import hmac


def credential_types(orchestrator, text):
    """
    자유 문구를 이 설치의 규칙으로 메모리에서 살펴 들어 있는 자격증명 종류를 찾는다 (밖에서 검증하지 않는다)

    Args:
        orchestrator: 스캔 오케스트레이터 (탐지 엔진)
        text: 살펴볼 문구

    Returns:
        list[str]: 찾은 자격증명 종류 (정렬), 문구가 비면 빈 목록
    """
    from cremore.engine.detection.detection_model import DetectorInput, ResourceRef

    if not text:
        return []
    orchestrator.refresh_rules()
    found = orchestrator.engine.scan(DetectorInput(data=text.encode("utf-8"),
        resource=ResourceRef(source_type="inline"), verify=False))
    return sorted({d.credential_type for d in found})


def same_address(email, assigned_to) -> bool:
    """
    연락 주소가 담당자 주소와 같은지

    둘 다 ASCII여야 하고 연락 주소처럼 소문자로 상수 시간 비교한다. 유니코드 대소문자 접기를 쓰면 켈빈 기호(U+212A)가
    K를 대신할 수 있다. 연락 기록이 같은 규칙으로 주소를 비교한다.

    Args:
        email: 연락 이메일
        assigned_to: 요청을 보낸 주소

    Returns:
        bool: 같은 주소면 True

    Examples:
        ('Kim@Example.com', 'kim@example.com') -> True
    """
    return (isinstance(email, str) and isinstance(assigned_to, str) and bool(email) and email.isascii()
            and assigned_to.isascii() and hmac.compare_digest(email.lower().encode(), assigned_to.lower().encode()))

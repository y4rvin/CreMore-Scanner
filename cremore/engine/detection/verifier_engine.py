"""
자격증명 검증

검증은 발견한 자격증명이 지금 인증되는지 발급 SaaS·클라우드에 묻는다. 후보 재료를 호스트 밖으로 보내는 유일한 단계라
**기본으로 꺼져 있고**, 검증기마다 SaaS·클라우드 자신의 API 문서를 보고 만들었다.

검증은 탐지 경계 안에서, 결과를 가리기 전에 원본 일치에 대해 돈다. 결과는
``SanitizedDetection.extra_safe_data['verification_state']``에 남기며 비밀은 절대 남기지 않는다.
"""

from __future__ import annotations

import enum
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol

from cremore.config import (
    DETECTION_VERIFIER_TIMEOUT_SECONDS,
)


class VerificationState(str, enum.Enum):
    """검증 결과 상태"""

    #: SaaS·클라우드가 지금 인증된다고 확인했다
    VERIFIED = "verified"
    #: SaaS·클라우드가 자격증명을 거절했다
    REJECTED = "rejected"
    #: SaaS·클라우드가 실제 자격증명이지만 만료됐다고 했다(AWS ExpiredToken): 거절된 값이 아니라 끝난 것
    EXPIRED = "expired"
    #: SaaS·클라우드가 인증은 받았지만 정책·SSO가 사용을 제한한다
    RESTRICTED = "restricted"
    #: 일시적이거나 모호한 응답이라 지금 쓸 수 있는지 정하지 못했다
    INDETERMINATE = "indeterminate"
    #: 이 자격증명 유형의 검증기가 없거나 건너뛰었다
    UNSUPPORTED = "unsupported"
    #: 검증이 꺼져 있거나 이 스캔에서 요청하지 않았다
    NOT_ATTEMPTED = "not_attempted"
    #: 예전 판이 자동 검증에서 뺀 기록. 새로 만들지 않고 저장된 행을 읽을 때만 본다
    EXCLUDED = "excluded"


@dataclass
class VerificationResult:
    """검증 결과 하나"""

    state: VerificationState
    #: 검증 중에 알게 된 비밀 아닌 사실(범위·소유자·계정 등)
    facts: dict[str, str] = field(default_factory=dict)
    #: 확인을 마치지 못했을 때의 안전한 오류 코드(SaaS·클라우드 원문은 절대 넣지 않는다)
    error_code: str = ""
    #: 결과 시각. 엔진이 캐시에서 다시 쓸 때도 그대로 둔다
    checked_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    #: 이번에 실제로 요청을 보낸 호스트(감사 기록용, 사실로 저장하지 않는다). 보내지 않았거나 캐시로 답했으면 ""
    called_host: str = ""


#: facts["restriction"] 값: 서버에서 앱·웹사이트·IP 제한 없이 받아 줬다, 또는 걸려 있는 제한의 종류
RESTRICTIONS = frozenset({"none_observed", "referrer", "ip", "android_app", "ios_app", "api"})


@dataclass(frozen=True)
class VerifierConfig:
    """검증 설정 (SaaS·클라우드에 연락하는 기능은 모두 기본 꺼짐)"""

    #: 주 스위치. False면 엔진은 SaaS·클라우드에 절대 연락하지 않는다
    enabled: bool = False
    #: 요청당 제한 시간(초). 검증기는 모두 문서화된 고정 SaaS·클라우드 URL만 부르며, 스캔한 콘텐츠에서 엔드포인트를 가져오지
    #: 않는다
    timeout: float = DETECTION_VERIFIER_TIMEOUT_SECONDS
    #: 자격증명이 검증되면 그것으로 읽기 전용 호출을 몇 번 해 닿을 수 있는 범위를 기록한다(SaaS·클라우드가 권한을 숨기는
    #: 유형만, 예: GitHub fine-grained PAT). 기본 꺼짐
    probe_capabilities: bool = False
    #: 호스트 범위 자격증명(GitHub 토큰)을 찾은 호스트가 거절하면 운영자가 등록한 다른 호스트에도 시도한다. 토큰을 서버
    #: 하나에 더 보내므로 기본 꺼짐. Enterprise 호스트가 등록돼 있을 때 GitHub 밖에서 찾은, 호스트가 모호한 토큰을
    #: 시도하려 해도 필요하다. 출처가 없다고 github.com인 것은 아니다
    cross_host: bool = False
    #: 이 설치가 아는 모든 GitHub 호스트의 호스트 이름(등록한 연결에서). ""는 github.com이다. 한 호스트의 거절이
    #: 결정적인지, cross_host가 켜졌을 때 어디서 다시 시도할지 정하는 데 쓴다
    known_github_hosts: tuple[str, ...] = ()
    #: 이 설치가 등록한 GitLab 연결의 호스트("gitlab.com" 포함). 자체 GitLab이 있으면 GitLab 밖에서 찾은 토큰을
    #: gitlab.com에 보내지 않는다(어느 서버의 토큰인지 모른다)
    known_gitlab_hosts: tuple[str, ...] = ()
    #: 무료 확인 호출이 없는 서비스의 과금되는 확인 호출(키마다 한 번). 관리자 스위치, 기본 켬
    billable: bool = True
    # (자격증명 종류, 지문)으로 과금 확인 호출을 이미 했는지 저장소에서 보는 콜백(엔진은 DB를 보지 않는다). 없으면
    # 키마다 한 번을 지킬 수 없어 과금 호출을 하지 않는다. 직렬화하지 않는다
    billable_checked: Callable[[str, str], bool] | None = field(default=None, repr=False, compare=False)
    #: 확인이 곧 로그인·데이터 읽기·토큰 발급인 확인(ServiceCheck.intrusive). 관리자 스위치, 기본 꺼짐
    intrusive: bool = False
    #: 회사가 등록한 확인 허용 주소(호스트[:포트]). 검사한 내용 속 주소로 키를 보낼 때 이 안만
    allowed_hosts: frozenset[str] = frozenset()
    # worker 전용 콜백으로, 지금 SaaS·클라우드가 소유한 연결에 묶인다. 직렬화하지 않는다.
    # 식별은 자격증명이 인증된다고 주장하지 않고 사실만 보탤 수 있다
    issuer_lookup: Callable | None = field(default=None, repr=False, compare=False)
    # 선택적 발급자 조회의 요청 예산을 잡는 worker 전용 함수. 직렬화하지 않는다
    spend_request: Callable[[], None] | None = field(default=None, repr=False, compare=False)
    #: 확인을 이 프로세스에서 하지 않을 때 넣는 빈 dict(api의 배포물 검사). 있으면 엔진은 검증기가 있는 탐지를
    #: SaaS·클라우드에 묻지 않고 (탐지기 ID, 지문) -> (비밀, 식별자, 문맥)을 여기 모은다. 작업자가
    #: DetectionEngine.finish_verification으로 같은 검증기·결과 칸으로 확인한다. 메모리에만 두고 직렬화하지 않는다
    deferred: dict | None = field(default=None, repr=False, compare=False)


class Verifier(Protocol):
    """
    자격증명 유형 하나를 그 SaaS·클라우드에 검증

    verify(secret, identifier, config, client, context)는 SaaS·클라우드의 답을 VerificationResult로 돌려준다(비밀은 결과에 넣지 않는다).
    구현마다 같은 입력·결과 계약을 지키도록 verify 메서드에도 계약을 명시한다.

    verify의 인자:
        secret: 검증할 비밀 (메모리 안에서만 쓰고 결과·로그에 남기지 않는다)
        identifier: 비밀 아닌 절반 (예: AWS access key id), 없으면 ""
        config: 검증 설정 (제한 시간·닿는 범위 확인·교차 호스트 여부)
        client: 주입한 HTTP 클라이언트 (시험용, 없으면 None)
        context: 검증기가 쓰는 출처 정보 (예: GitHub 호스트, 함께 묶인 AWS 세션 토큰), 없으면 None

    verify의 반환:
        VerificationResult: 상태(VERIFIED·REJECTED 등)와 비밀 아닌 사실, 확인을 못 마쳤으면 안전한 오류 코드
    """

    def verify(
        self,
        *,
        secret: str,
        identifier: str,
        config: VerifierConfig,
        client: object | None = None,
        context: dict | None = None,
    ) -> VerificationResult:
        """자격증명을 검증하고 비밀값을 제외한 상태와 근거를 반환한다.

        Args:
            secret: 메모리 안에서 검증할 비밀값. 결과와 로그에는 남기지 않는다.
            identifier: 비밀이 아닌 식별자. 없는 유형이면 빈 문자열.
            config: 요청 제한 시간과 검증 범위 정책.
            client: 주입한 HTTP 클라이언트. 없으면 구현의 기본 클라이언트를 쓴다.
            context: 출처 호스트나 함께 발견된 세션 토큰 등 검증 문맥.

        Returns:
            VerificationResult: 검증 상태, 비밀이 아닌 사실, 완료하지 못했을 때의 안전한 오류 코드.
        """
        ...


# 탐지기 ID -> 검증기 인스턴스. register()가 채운다
_REGISTRY: dict[str, Verifier] = {}


def register(detector_id: str, verifier: Verifier) -> None:
    """
    탐지기 ID에 검증기를 등록 (같은 ID면 바꾼다)

    Args:
        detector_id: 탐지기 ID
        verifier: 검증기
    """
    _REGISTRY[detector_id] = verifier


def unregister(detector_id: str) -> None:
    """
    탐지기 ID의 검증기를 뺌 (없으면 아무것도 하지 않는다 — 사내 룰의 확인 요청을 지웠을 때)

    Args:
        detector_id: 탐지기 ID
    """
    _REGISTRY.pop(detector_id, None)


def verifier_for(detector_id: str) -> Verifier | None:
    """
    탐지기 ID의 검증기

    Args:
        detector_id: 탐지기 ID

    Returns:
        Verifier | None: 등록된 검증기, 없으면 None
    """
    return _REGISTRY.get(detector_id)




__all__ = [
    "RESTRICTIONS",
    "VerificationResult",
    "VerificationState",
    "Verifier",
    "VerifierConfig",
    "register",
    "unregister",
    "verifier_for",
]

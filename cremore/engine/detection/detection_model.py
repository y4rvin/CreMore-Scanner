"""
탐지 엔진의 도메인 모델

플랫폼의 탐지 경계가 만드는 필드를 그대로 따른다. 원문 비밀은 절대 ``SanitizedDetection``을 넘지 않는다: 일치한 값은
엔진을 떠나기 전에 지문으로 바꾸고 가린 힌트로 줄인다.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class PatternRole(enum.IntEnum):
    """탐지기의 표현식 하나가 일치에 참여하는 방식"""

    #: 일치하는 SECRET 표현식은 모두 후보를 만든다
    SECRET = 0
    #: 여러 부분으로 된 자격증명의 비밀 아닌 절반. 같은 창 안에서도 일치해야 하며 보고할 식별자를 준다
    IDENTIFIER = 1
    #: 같은 창 안에서 일치해야 하지만 비밀도 식별자도 아니다
    REQUIRED = 2
    #: 배포 메타데이터(예: 엔드포인트 호스트)를 찾는다. 일치 여부를 좌우하지 않는다
    CONTEXT = 3
    #: 후보의 비밀 전체와 처음부터 끝까지 일치하면 그 후보를 버린다
    NEGATIVE = 4


@dataclass(frozen=True)
class CatalogEntry:
    """
    탐지기 하나를 설명하는 안전한(비밀 아닌) 메타데이터

    ``source_url``은 탐지기를 만든 근거인 SaaS·클라우드 문서, ``provenance``는 그 근거의 종류(내장 SaaS·클라우드 문서 또는 운영자가
    만든 규칙)다.
    """

    id: str
    name: str
    provider: str
    credential_type: str
    description: str = ""
    keywords: tuple[str, ...] = ()
    match_strategy: str = ""
    source_url: str = ""
    provenance: str = "provider-documentation"
    custom: bool = False
    # 수동 일치만으로 얼마나 믿는지: "high"는 스스로 드러나는 고유 형식(접두사·체크섬·검증기), "medium"은 근처
    # 이름표에만 기대는 값, "low"는 일반적인 모양. 검증이 돌면 실제 결과가 이 값을 대신한다
    confidence: str = "high"
    default_enabled: bool = True


@dataclass(frozen=True)
class PatternDef:
    """탐지기에 속한 표현식 하나와 그 역할·캡처 그룹 대응"""

    expr: str
    role: PatternRole = PatternRole.SECRET
    name: str = ""
    # 이름 그룹 형식: secret_group이 있으면 표현식이 자격증명 전체를 담고 이 그룹들이 그 부분을 가리킨다. 비어 있으면
    # 값은 캡처 그룹 1(그룹이 없으면 일치 전체)이다
    secret_group: str = ""
    identifier_group: str = ""
    fingerprint_groups: tuple[str, ...] = ()
    # 자격증명이 그룹 1이 아니라 일치 전체다(그룹 1에 scheme·접두사 같은 고정 이름표를 잡는 표현식용)
    whole_match: bool = False
    # Explicit numeric capture for imported catalogs; None preserves named/first-group behavior.
    secret_group_index: int | None = None


@dataclass(frozen=True)
class Definition:
    """탐지기: 카탈로그 메타데이터와 그것을 찾는 표현식"""

    catalog: CatalogEntry
    patterns: tuple[PatternDef, ...]
    span: int = 0
    detector_name: str = ""
    # 정규식으로 표현할 수 없는 형식 검증(예: base32 체크섬, Luhn)을 위해 일치한 원본 바이트에 적용하는 선택적 판정 함수
    validate: object | None = None  # Callable[[bytes], bool] | None
    # 값의 바이트가 아니라 값이 어떻게 소개되는지에 달린 판단을 위한 선택적 판정 함수 (줄에서 비밀 앞의 텍스트, 비밀)
    context_validate: object | None = None  # Callable[[bytes, bytes], bool] | None
    # 이 탐지기를 돌릴 ResourceRef.source_type (비어 있으면 모든 소스). 문서·메시지 전용 휴리스틱을 코드 저장소에 돌리지
    # 않으려는 것이다. 비어 있지 않을 때만 detection_digest에 들어가므로 기존 탐지기의 digest는 바뀌지 않는다
    sources: tuple[str, ...] = ()
    # 지문을 내기 전에 일치한 비밀을 정규화하는 선택적 함수 (bytes -> bytes): 퍼센트 디코딩·따옴표/중괄호 해제 등. 그래야
    # URL 인코딩·이스케이프된 연결 문자열 비밀번호도 금고의 평문 값과 같은 지문이 된다. 가린 줄은 원본 구간을 그대로
    # 가리고, 이 함수는 지문·검증에만 쓴다. None이 아닐 때만 detection_digest에 들어간다
    normalize: object | None = None  # Callable[[bytes], bytes] | None
    # Declarative content/path filters. Included in the cache identity; contains no secret values.
    match_policy: dict | None = None


@dataclass
class ResourceRef:
    """스캔한 콘텐츠의 출처"""

    source_type: str = ""
    resource: str = ""
    location: str = ""
    account_id: str = ""
    region: str = ""
    resource_arn: str = ""
    version_id: str = ""
    revision: str = ""
    size: int = 0
    metadata: dict[str, str] = field(default_factory=dict)


@dataclass
class DetectorInput:
    """스캔할 콘텐츠 한 단위"""

    data: bytes
    resource: ResourceRef = field(default_factory=ResourceRef)
    #: None이면 엔진 기본값, 명시적 False면 수동 스캔만 한다
    verify: bool | None = None
    #: 스캔별 검증 설정(스캔 시작 때 대시보드 스위치에서 읽은 탐침·교차 호스트 설정). None이면 엔진 기본값
    verify_config: object | None = None
    # Disjoint extracted members; offsets refer to data, names are relative paths.
    segments: tuple[tuple[int, int, str], ...] = ()


@dataclass
class SanitizedDetection:
    """
    비밀 재료를 모두 뺀 탐지 결과

    ``identifier``(비밀 아닌 절반, 예: AWS access key id)는 검증을 위해 메모리에만 두고 직렬화하지 않는다. 저장할 수 있는
    것은 가린 형태인 ``identifier_hint``다.
    """

    detector_name: str
    credential_type: str
    fingerprint: str
    provider: str = ""
    identifier: str = ""  # 직렬화하지 않는다
    identifier_hint: str = ""
    line_number: int | None = None
    redacted_line: str = ""
    confidence: str = "high"
    engine_verified: bool | None = None
    decoder_type: str = ""
    material_kind: str = ""
    extra_safe_data: dict[str, str] = field(default_factory=dict)
    start_byte: int | None = None
    end_byte: int | None = None
    source_member: str = ""
    span_kind: str = "exact"

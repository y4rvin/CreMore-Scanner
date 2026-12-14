"""
Azure AI 서비스(Cognitive Services) 구독 키 탐지 규칙

1. 옛 형식 구독 키는 앞머리 없는 32자리 16진수라 모양만으로는 해시·UUID와 구분되지 않는다. 그래서 키를 싣는 머리글 이름
   (Ocp-Apim-Subscription-Key)이나 구독 키 이름표가 값 바로 앞에 붙어 있을 때만 잡는다
2. 배포한 앱(컴파일한 바이너리)에서는 이름표가 값 옆에 남지 않는다. 그래서 값 앞뒤 1 KiB 안에 머리글 이름이나 Azure AI
   서비스 주소(api.cognitive.microsofttranslator.com·*.cognitiveservices.azure.com·*.api.cognitive.microsoft.com)가 있으면
   따로 잡는다(낮은 신뢰도). 이름표가 바로 앞에 있는 값은 1의 규칙이 잡으므로 두 번 내지 않는다
3. 일치는 패턴 후보일 뿐이다. 키가 지금 살아 있는지, 어느 리소스·지역의 키인지는 보지 않는다
한계: 주변에 이름표도 주소도 없는 키, 다른 이름표(예: api-key 머리글의 Azure OpenAI 키), 84자 새 형식 키는 잡지 않는다
"""

from __future__ import annotations

import re

from cremore.engine.detection.detection_model import Definition, PatternDef, PatternRole

RULE_ID = "azure-ai-services-key-context-v1"
ENDPOINT_RULE_ID = "azure-ai-services-key-endpoint-v1"
CREDENTIAL_TYPE = "AZURE_AI_SERVICES_KEY"
# 키 확인(key_verifier_engine)이 부르는 전역 토큰 발급 호스트, 지역 리소스는 <지역>.이 앞에 붙는다
GLOBAL_HOST = "api.cognitive.microsoft.com"
REGION = re.compile(r"[a-z]{4,30}[0-9]?")
_WINDOW = 1024
_NEARBY = (
    re.compile(rb"(?i)ocp-apim-subscription-region[\"'`]?[ \t]{0,8}[:=,][ \t]{0,8}[\"'`]?([A-Za-z0-9]{4,31})"),
    re.compile(rb"(?i)(?:^|[^A-Za-z0-9_])region[\"'`]?[ \t]{0,8}[:=][ \t]{0,8}[\"'`]?([A-Za-z0-9]{4,31})"),
    re.compile(rb"(?i)(?:^|[^A-Za-z0-9.-])([a-z0-9]{4,31})\.api\.cognitive\.microsoft\.com"),
)

# 이름표와 값 사이: 따옴표·쉼표·콜론·등호·괄호·공백만(다른 글자를 넘지 않는다)
_LABEL = r"(?i:ocp-apim-subscription-key|subscription[_-]?key)"
_GAP = r'''["'`]?[ \t]{0,8}[:=,)]?[ \t]{0,8}(?:\r?\n[ \t]{0,32})?["'`(]?'''
_LABELED = re.compile((_LABEL + _GAP + r"\Z").encode())
# 키를 싣는 머리글과 Azure AI 서비스 주소(https://learn.microsoft.com/azure/ai-services/authentication ,
# https://learn.microsoft.com/azure/ai-services/translator/text-translation/reference/v3/reference)
_ENDPOINT = (r"(?i)ocp-apim-subscription-key|microsofttranslator\.com|cognitiveservices\.azure\.com"
             r"|api\.cognitive\.microsoft\.com")


def _not_labeled(prefix: bytes, secret: bytes) -> bool:
    """이름표가 바로 앞에 붙은 값은 이름표 규칙의 몫이다(같은 키를 두 번 내지 않는다)"""
    return not _LABELED.search(prefix)


def region_context(view: bytes, start: int, end: int, _secret: str) -> dict[str, str]:
    """
    키 앞뒤 1 KiB에서 읽은 Azure 지역 (키 확인이 지역 엔드포인트를 고르는 데 쓴다)

    Args:
        view: 스캔한 원문
        start: 키 시작 위치
        end: 키 끝 위치
        _secret: 키 (쓰지 않는다)

    Returns:
        dict[str, str]: {"azure_region": 지역 또는 "global"}, 못 찾으면 빈 dict
    """
    around = view[max(0, start - _WINDOW):start] + b" " + view[end:end + _WINDOW]
    for pattern in _NEARBY:
        for found in pattern.finditer(around):
            region = found.group(1).decode("ascii").lower()
            if REGION.fullmatch(region):
                return {"azure_region": region}
    return {}


def definitions() -> list[Definition]:
    """
    Azure 규칙 2개

    Returns:
        list[Definition]: 이름표가 붙은 32자리 16진수 구독 키 규칙, 머리글·서비스 주소 가까이의 32자리 16진수 규칙
    """
    from dataclasses import replace

    from cremore.engine.detection.rule_catalog_engine import regex_detector
    from cremore.engine.detection.value_checker import min_entropy

    near = regex_detector(
        ENDPOINT_RULE_ID, "Azure AI services key near endpoint", "azure", CREDENTIAL_TYPE,
        ("ocp-apim-subscription-key", "microsofttranslator", "cognitiveservices", "api.cognitive"),
        r"(?:^|[^0-9A-Za-z_-])(?P<secret>[0-9a-fA-F]{32})(?:$|[^0-9A-Za-z_-])",
        "https://learn.microsoft.com/en-us/purview/sit-defn-azure-cognitive-service-key",
        description="A 32-hex value within 1 KiB of the Ocp-Apim-Subscription-Key header name or an Azure AI services "
                    "endpoint, as left in built apps. A nearby hash can also match; values right after a key label "
                    "belong to the labeled rule.",
        match_strategy="bounded hex value with a nearby header name or service endpoint",
        span=1024,
        confidence="low",
        validate=min_entropy(3.0),
    )
    near = replace(near, context_validate=_not_labeled,
                   patterns=(*near.patterns, PatternDef(role=PatternRole.REQUIRED, expr=_ENDPOINT)))
    return [near, regex_detector(
        RULE_ID, "Azure AI services subscription key", "azure", CREDENTIAL_TYPE,
        ("ocp-apim-subscription-key", "subscriptionkey", "subscription_key", "subscription-key"),
        rf"{_LABEL}{_GAP}(?P<secret>[0-9a-fA-F]{{32}})(?:$|[^0-9A-Za-z_-])",
        "https://learn.microsoft.com/azure/ai-services/authentication",
        description="A 32-hex Azure AI services key directly after its header name or a subscription-key label. "
                    "Unlabeled keys and other key formats are not matched.",
        match_strategy="adjacent label and bounded hex value",
        confidence="medium",
        validate=min_entropy(3.0),
    )]

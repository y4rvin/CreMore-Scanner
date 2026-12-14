"""
Azure AI 서비스(Cognitive Services·Translator) 키 확인

키를 ``Ocp-Apim-Subscription-Key`` 머리글에 실어 토큰 발급 엔드포인트(``sts/v1.0/issueToken``)에 한 번 보낸다. 200이면
키가 지금 인증된다. 돌려받은 10분짜리 접근 토큰은 읽지 않고 버린다.

1. 지역: 탐지가 키 앞뒤 1 KiB 안의 ``Ocp-Apim-Subscription-Region``·``region`` 이름표나
   ``<지역>.api.cognitive.microsoft.com`` 주소에서 읽어 검증 문맥에 넣는다(detection_rule_engine.region_context — 지역 이름
   모양만 받는다). 없으면 전역 엔드포인트
2. 401은 무효·지역 틀림·로컬 인증 꺼짐을 구별하지 못한다. 그래서 지역을 알았을 때만 무효로 보고, 전역에서 받은 401은
   결론 없음이다(지역 리소스 키일 수 있다)
한계: Azure 키에는 앱·웹사이트 제한이 없지만 네트워크 규칙은 있을 수 있다. 이 호출로는 그 여부를 알 수 없어 제한 사실을
남기지 않는다

문서: https://learn.microsoft.com/azure/ai-services/authentication,
https://learn.microsoft.com/en-us/azure/ai-services/disable-local-auth
"""

from __future__ import annotations

import re

from cremore.engine.azure.detection_rule_engine import GLOBAL_HOST
from cremore.engine.azure.detection_rule_engine import REGION as _REGION
from cremore.engine.detection.service_check_engine import (
    Reply,
    Request,
    ServiceCheck,
    register_checks,
    result,
)
from cremore.engine.detection.verifier_engine import VerificationState

# 같은 자격증명 종류의 탐지기: 이름표 규칙과 주변 주소 규칙(배포물 검사가 더한다)
DETECTOR_IDS = ("azure-ai-services-key-context-v1", "azure-ai-services-key-endpoint-v1")
_KEY = re.compile(r"[0-9a-fA-F]{32}|[A-Za-z0-9]{84}")


def _request(secret: str, context: dict, _config):
    """토큰 발급 요청 (지역을 알면 그 지역, 아니면 전역)"""
    if not _KEY.fullmatch(secret):
        return result(VerificationState.UNSUPPORTED, "AZURE_KEY_FORMAT")
    region = str(context.get("azure_region") or "")
    host = f"{region}.{GLOBAL_HOST}" if _REGION.fullmatch(region) and region != "global" else GLOBAL_HOST
    return Request("POST", f"https://{host}/sts/v1.0/issueToken", {"Ocp-Apim-Subscription-Key": secret})


def _read(reply: Reply):
    """200은 유효(본문의 토큰은 읽지 않는다), 401은 지역을 알 때만 무효"""
    if reply.status == 200:
        return result(VerificationState.VERIFIED, owner_kind="azure_ai_resource")
    if reply.status == 401:
        if _REGION.fullmatch(str(reply.context.get("azure_region") or "")):
            return result(VerificationState.REJECTED, "HTTP_401")
        return result(VerificationState.INDETERMINATE, "AZURE_REGION_UNKNOWN")
    return result(VerificationState.INDETERMINATE, f"HTTP_{reply.status}")


CHECKS = (ServiceCheck("azure", DETECTOR_IDS, (GLOBAL_HOST,), _request, _read,
                       "https://learn.microsoft.com/azure/ai-services/authentication"),)


def register_all() -> None:
    """Azure AI 서비스 키 탐지기에 검증기를 등록"""
    register_checks(CHECKS)

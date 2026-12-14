"""
AWS 연결이 S3를 읽는 주소: 인터페이스 VPC 엔드포인트 주소, FIPS·IPv6 겸용 주소

AWS 연결 노출 탐지 계획의 두 칸(s3_endpoint_url·s3_endpoint_variant)을 계정 세션 S3 client의 인자로 바꾼다. 범위 작업
payload의 s3_endpoint에도 같은 두 칸이 실리고, 작업자가 client를 만들 때 여기서 다시 검사한다.

- 주소는 amazonaws.com의 S3 주소만 받는다(인터페이스 엔드포인트 bucket.vpce-….s3[-fips].<리전>.vpce.amazonaws.com, 리전
  주소 s3[-fips][.dualstack].<리전>.amazonaws.com). VPC 콘솔이 보여 주는 '*.vpce-…'나 'vpce-…'를 붙여 넣으면 버킷용
  'bucket.vpce-…'로 바꾼다(https://docs.aws.amazon.com/AmazonS3/latest/userguide/privatelink-interface-endpoints.html).
  서명 리전은 주소의 리전이다
- 주소를 적으면 SDK가 FIPS·IPv6 겸용 설정을 쓰지 않는다(https://docs.aws.amazon.com/sdkref/latest/guide/feature-endpoints.html
  — 사용자 지정 주소가 이긴다). 그래서 주소와 기본이 아닌 주소 종류를 함께 고르면 거절한다(FIPS 엔드포인트는 s3-fips 주소로 적는다)

한계: 중국 파티션(amazonaws.com.cn) 주소는 받지 않는다(확인 못 함(추정) — 기본 주소로 읽는다). 주소를 적으면 그 리전의
버킷만 읽힌다고 본다(다른 리전 버킷이 엔드포인트로 읽히는지 확인 못 함(추정)).
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from cremore.engine.aws.onboarding_contract_model import REGION

VARIANTS = {"standard": {}, "fips": {"use_fips_endpoint": True}, "dualstack": {"use_dualstack_endpoint": True},
            "fips_dualstack": {"use_fips_endpoint": True, "use_dualstack_endpoint": True}}
_ID = r"vpce-[a-z0-9]+(?:-[a-z0-9]+)*"
_HOST = re.compile(rf"(?:bucket\.{_ID}\.s3(?:-fips)?\.(?P<vpce>{REGION.pattern})\.vpce"
                   rf"|s3(?:-fips)?(?:\.dualstack)?\.(?P<regional>{REGION.pattern}))\.amazonaws\.com")


def endpoint_url(value) -> str:
    """
    S3 주소를 'https://호스트'로 (scheme이 없으면 https, 443은 지움, '*.vpce-'·'vpce-'는 'bucket.vpce-'로)

    Raises:
        ValueError: AWS_S3_ENDPOINT_INVALID — https 밖의 scheme, 경로·질의·사용자 정보·다른 포트, amazonaws.com의 S3 주소가 아님

    Examples:
        endpoint_url("*.vpce-0a1b-xy.s3.us-east-1.vpce.amazonaws.com") -> "https://bucket.vpce-0a1b-xy.s3.us-east-1.vpce.amazonaws.com"
        endpoint_url("https://s3-fips.us-gov-west-1.amazonaws.com/") -> "https://s3-fips.us-gov-west-1.amazonaws.com"
    """
    text = str(value or "").strip().rstrip("/")
    try:
        parts = urlsplit(text if "://" in text else "https://" + text)
        port = parts.port
    except ValueError:
        raise ValueError("AWS_S3_ENDPOINT_INVALID") from None
    host = (parts.hostname or "").lower()
    if host.startswith("*."):
        host = "bucket." + host[2:]
    elif host.startswith("vpce-"):
        host = "bucket." + host
    if (parts.scheme.lower() != "https" or parts.username is not None or parts.password is not None or parts.path
            or parts.query or parts.fragment or port not in (None, 443) or not _HOST.fullmatch(host)):
        raise ValueError("AWS_S3_ENDPOINT_INVALID")
    return "https://" + host


def client_options(plan) -> dict:
    """
    계획(또는 작업 payload의 s3_endpoint)의 두 칸 → 계정 세션 S3 client 인자

    Args:
        plan: s3_endpoint_url·s3_endpoint_variant를 가진 dict (없거나 비면 기본 주소)

    Returns:
        dict: 주소를 적었으면 {"endpoint_url", "region"}(서명 리전은 주소의 리전), 주소 종류를 골랐으면
            {"use_fips_endpoint"·"use_dualstack_endpoint": True}, 기본이면 {}

    Raises:
        ValueError: AWS_S3_ENDPOINT_INVALID — 주소가 틀림, 모르는 주소 종류, 주소와 기본이 아닌 주소 종류를 함께 고름
    """
    plan = plan if isinstance(plan, dict) else {}
    variant = plan.get("s3_endpoint_variant") or "standard"
    if not isinstance(variant, str) or variant not in VARIANTS:
        raise ValueError("AWS_S3_ENDPOINT_INVALID")
    if not plan.get("s3_endpoint_url"):
        return dict(VARIANTS[variant])
    if variant != "standard":
        raise ValueError("AWS_S3_ENDPOINT_INVALID")
    url = endpoint_url(plan["s3_endpoint_url"])
    match = _HOST.fullmatch(urlsplit(url).hostname)
    return {"endpoint_url": url, "region": match["vpce"] or match["regional"]}

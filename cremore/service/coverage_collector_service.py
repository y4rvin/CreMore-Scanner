"""
고객 측 AWS 수집 (cremore-coverage): 승인된 범위를 고객 환경에서 읽고 지문과 메타데이터만 CreMore에 보낸다

1. 입력 확인: CreMore API 주소는 HTTPS(로컬 주소만 HTTP), 수집기 토큰과 32바이트 이상 지문 키
2. 연결 설정 받기: 수집 범위(spec)·사용자 규칙·꺼 둔 탐지기, 서버와 같은 탐지 계약인지 확인
3. 실행 시작 후 AWS 계정이 범위의 계정인지 확인하고 IAM·CloudTrail을 읽는다
    3-1. 초기화에 실패하면 실행을 FAILED로 끝낸다
4. 묶음(MAX_BATCH) 단위로 올리고 실행을 끝낸다

값은 이 프로세스에서 지문으로만 바꾸고, 요청 본문에는 지문만 담는다. 시작 UUID·묶음·종료 요청은 멱등이라
응답을 잃으면 같은 요청을 다시 보낸다(새 실행을 만들지 않는다).
"""

from __future__ import annotations

import uuid
from urllib.parse import urlsplit

from cremore.config import (
    COLLECTOR_CLI_HTTP_TIMEOUT_SECONDS,
    COVERAGE_COLLECTOR_API_PATH,
)
from cremore.engine.aws import sdk_client_engine as aws_sdk
from cremore.engine.aws.inventory_sync import collect_iam, collect_usage
from cremore.engine.coverage.collector_api_engine import detection_engine, requester
from cremore.engine.coverage.coverage_model import MAX_BATCH, ConnectionSpec
from cremore.utils.http_client import create_client


def execute(api_url, connection_id, collector_token, fingerprint_key, *, client=None, aws_session=None):
    """
    고객 환경에서 수집 연결 하나를 한 번 실행

    Args:
        api_url: CreMore API 주소 (HTTPS, 로컬 주소만 HTTP, 예: 'https://cremore.example')
        connection_id: 수집 연결 ID
        collector_token: 이 연결의 수집기 토큰 (CREMORE_COLLECTOR_TOKEN)
        fingerprint_key: 지문 키 (32바이트 이상, FINGERPRINT_KEY를 16진수로 읽은 값)
        client: CreMore API에 쓸 HTTP 클라이언트 (없으면 새로 만들고 끝나면 닫는다)
        aws_session: AWS 세션 (없으면 boto3 기본 세션)

    Returns:
        dict: {"run_id", "status", "items": 항목 수, "reasons"}
    """
    # 1. 입력 확인
    parsed = urlsplit(api_url)
    if (parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1"))) or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("HTTPS_API_URL_REQUIRED")
    if len(fingerprint_key) < 32 or not collector_token:
        raise ValueError("COLLECTOR_AND_FINGERPRINT_KEYS_REQUIRED")
    cid = str(uuid.UUID(str(connection_id)))
    own_client = client is None
    client = client or create_client(timeout=COLLECTOR_CLI_HTTP_TIMEOUT_SECONDS, follow_redirects=False)
    base = api_url.rstrip("/") + COVERAGE_COLLECTOR_API_PATH + cid

    request = requester(client, base, collector_token)

    try:
        # 2. 연결 설정 받기와 탐지 계약 확인
        config = request("GET")
        spec = ConnectionSpec.model_validate(config["spec"])
        _engine, contract = detection_engine(config, fingerprint_key)  # 서버와 같은 탐지 계약인지 확인
        if not spec.provider.startswith("aws_"):
            raise ValueError("CUSTOMER_COLLECTION_REQUIRES_AWS")
        # 3. 실행 시작 후 계정 확인과 읽기
        run = request("POST", "/runs", {"revision": config["revision"], "request_id": str(uuid.uuid4()), "contract": contract})
        try:
            if aws_session is None:
                aws_session = aws_sdk.session()
            if aws_session.client("sts").get_caller_identity()["Account"] != spec.account_id:
                raise ValueError("AWS_ACCOUNT_MISMATCH")
            if spec.provider == "aws_iam":
                from cremore.engine.aws.readonly_operation_checker import (
                    INVENTORY_OPERATIONS,
                    readonly_client,
                )

                def client_for(service, region):
                    """리전별 AWS 클라이언트: 인벤토리 읽기 작업만 허용한 읽기 전용 감싸기로 돌려준다"""
                    operations = INVENTORY_OPERATIONS
                    return readonly_client(aws_session.client(service, region_name=region), service, operations)
                # 소유자 찾기에는 서버에만 있는 발견이 필요하므로 여기서는 후보를 만들지 않는다
                result = collect_iam(spec, readonly_client(aws_session.client("iam"), "iam"), fingerprint_key=fingerprint_key,
                                     client_for=client_for)
            else:  # aws_cloudtrail
                if spec.cloudtrail_source == "s3_history":
                    raise ValueError("AWS_TRAIL_REQUIRES_SERVER_COLLECTION")
                result = collect_usage(spec, lambda region: aws_session.client("cloudtrail", region_name=region),
                    s3_client=aws_session.client("s3", region_name=spec.regions[0]) if spec.cloudtrail_source == "s3" else None,
                    fingerprint_key=fingerprint_key)
        except Exception:
            # 3-1. 초기화에 실패하면 실행을 FAILED로 끝낸다
            request("POST", f"/runs/{run['id']}/finish", {"batch_count": 0, "item_count": 0, "status": "FAILED",
                                                         "reasons": ["COLLECTOR_INITIALIZATION_FAILED"]})
            raise
        # 4. 묶음 단위로 올리고 실행을 끝낸다
        count = 0
        for start in range(0, len(result.items), MAX_BATCH):
            request("PUT", f"/runs/{run['id']}/batches", {"index": count, "items": [item.model_dump() for item in result.items[start:start + MAX_BATCH]]})
            count += 1
        finish = {"batch_count": count, "item_count": len(result.items), "status": result.status,
                  "reasons": sorted(result.reasons)}
        saved = request("POST", f"/runs/{run['id']}/finish", finish)
        return {"run_id": run["id"], "status": saved.get("status", result.status), "items": len(result.items),
                "reasons": sorted(saved.get("reasons", result.reasons))}
    finally:
        if own_client:
            client.close()

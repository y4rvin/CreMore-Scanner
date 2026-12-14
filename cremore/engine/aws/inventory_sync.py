"""
예산 안의 AWS 읽기 전용 인벤토리 함수

IAM(collect_iam)·CloudTrail(collect_usage) 수집을 이 모듈 이름으로 내보낸다.
"""
from __future__ import annotations

from cremore.engine.aws.cloudtrail_usage_sync import (
    collect_usage,  # noqa: F401 -- 공개 수집 import를 유지한다
)
from cremore.engine.aws.inventory_collection_sync import (
    collect_iam,  # noqa: F401 -- 공개 수집 import를 유지한다
)

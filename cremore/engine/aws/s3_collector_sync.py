"""
AWS S3 수집기

버킷(선택적으로 prefix 아래)의 객체를 나열하고 읽어 스캔에 넘긴다. boto3 S3 client는 호출자가 주입한다. 버킷의 퍼블릭
액세스 차단 설정을 읽을 수 있으면 도달 범위로 기록해 위험 모델이 노출을 점수 매기게 한다.

1. 퍼블릭 액세스 차단 설정으로 노출 범위를 정한다(internal·unknown)
2. 정확한 키가 주어지면(재스캔) 나열하지 않고 그 키만 읽는다
3. 이어 하는 실행은 cursor 이전의 이전 실패 키를 작업마다 한 번 다시 읽는다
4. 승인한 prefix마다 나열하고 읽는다(제외 prefix가 우선, 델타 기준 시각 이전 객체는 건너뜀)
5. 이어 한 나열이 끝나면 cursor 뒤에서 보지 못한 감시 키와 cursor 이전의 확인 대상을 정한다
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
from collections.abc import Iterator
from datetime import UTC, datetime

from cremore.config import (
    AWS_S3_CHUNK_BYTES,
    AWS_S3_CHUNK_KEY_LIMIT,
    AWS_S3_CHUNK_OVERLAP_BYTES,
    AWS_S3_FAILED_KEY_LIMIT,
    AWS_S3_MAX_OBJECT_BYTES,
    AWS_S3_READ_CONCURRENCY,
    AWS_S3_REMOVAL_CHECK_LIMIT,
    COLLECTOR_MAX_REQUESTS,
)
from cremore.config import COLLECTOR_MAX_OBJECT_BYTES as DEFAULT_MAX_OBJECT_BYTES
from cremore.engine.collector.collector_base_engine import (
    CollectedObject,
    CollectorError,
    RequestBudget,
)
from cremore.engine.detection.detection_model import ResourceRef
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 이어 하는 실행은 cursor 이전(포함)의 감시 키를 최대 이만큼만 HEAD한다(confirm_before_start). 시작 위치는 실행 ID로
# 정하며, 나머지는 다음 전체 실행이나 다른 이어 하는 실행을 기다린다
MAX_REMOVAL_CHECKS = AWS_S3_REMOVAL_CHECK_LIMIT


class S3Collector:
    """S3 버킷 하나의 승인 범위를 읽는 수집기"""

    authoritative_listing = True
    # 지연 GET은 스캔의 미리 읽기 스레드(cremore.engine.collector.prefetch_engine)에서 겹쳐 돈다. GET이 건드리는 카운터와
    # 실패 집합은 모두 ``_lock`` 안에서 바꾼다
    read_concurrency = AWS_S3_READ_CONCURRENCY
    counts_read_failures = True

    def __init__(
        self,
        client,
        bucket: str,
        *,
        prefix: str = "",
        region: str = "",
        account_id: str = "",
        partition: str = "aws",
        max_object_bytes: int = DEFAULT_MAX_OBJECT_BYTES,
        max_requests: int = COLLECTOR_MAX_REQUESTS,
        prefixes: list[str] | None = None,
        excluded_prefixes: list[str] | None = None,
        keys: list[str] | None = None,
        request_budget: RequestBudget | None = None,
        watermark_since: datetime | str | None = None,
        failed_keys: list[str] | None = None,
        lazy: bool = False,
        watched_keys: list[str] | None = None,
        start_after: str = "",
        key_after: str | None = None,
        key_until: str | None = None,
    ) -> None:
        """
        S3 수집기 구성

        Args:
            client: 읽기 전용 S3 client
            bucket: 버킷 이름
            prefix: 기본 prefix (prefixes가 없을 때)
            region: 버킷 리전
            account_id: 계정 ID
            partition: AWS 파티션 ('aws'·'aws-cn'·'aws-us-gov'·'aws-eusc')
            max_object_bytes: 객체 최대 크기 (넘으면 실패로 센다)
            max_requests: 요청 예산 (request_budget이 없을 때)
            prefixes: 승인한 포함 prefix 목록
            excluded_prefixes: 제외 prefix 목록
            keys: 정확한 키 목록 (재스캔, 나열하지 않음)
            request_budget: 함께 쓰는 요청 예산
            watermark_since: 델타 기준 시각 (이보다 오래된 객체는 건너뜀)
            failed_keys: 이전에 실패한 키 (다시 읽는다)
            lazy: True면 본문을 처음 읽을 때 GET
            watched_keys: 저장된 노출이 있는 감시 키
            start_after: 이어 하는 실행의 cursor (이 키 다음부터 나열)
            key_after: 버킷 전체를 나눈 키 구간 조각의 앞 경계(이 키 다음부터, 없으면 처음부터 — 커서가 아니라 범위다)
            key_until: 그 조각의 뒤 경계(이 키까지, 없으면 끝까지)

        Raises:
            ValueError: max_object_bytes가 0 이하이거나, 파티션을 모르거나, watermark_since가 ISO 시각이 아닐 때
        """
        if max_object_bytes <= 0:
            raise ValueError("max_object_bytes must be positive")
        if partition not in ("aws", "aws-cn", "aws-us-gov", "aws-eusc"):
            raise ValueError("AWS_PARTITION_UNAVAILABLE")
        self.client = client
        self.bucket = bucket
        self.prefix = prefix
        self.region = region
        self.account_id = account_id
        self.partition = partition
        self.max_object_bytes = max_object_bytes
        self.request_budget = request_budget or RequestBudget(max_requests)
        # 승인 범위: 포함 키 prefix 여러 개(각각 따로 나열), 제외 prefix(제외가 우선), 또는 정확한 키(재스캔: 그것만
        # 읽고 나열하지 않는다)
        self.prefixes = list(prefixes or [])
        self.excluded_prefixes = list(excluded_prefixes or [])
        self.keys = list(keys or [])
        self.watermark_since = _timestamp(watermark_since) if watermark_since is not None else None
        if watermark_since is not None and self.watermark_since is None:
            raise ValueError("watermark_since must be an ISO timestamp")
        self.retry_keys = frozenset(failed_keys or [])
        self.failed_keys: set[str] = set(self.retry_keys)
        # failed_keys 중 보관(archive) 상태로 거절된 키: 실패가 아니라 건너뜀으로 알린다. ``unarchived``: 여기서 다른
        # 이유로 실패한 키로, 이전 시도의 보관 거절이 더는 유효하지 않다(읽기에 성공하면 실패 목록에서도 빠진다)
        self.archived_keys: set[str] = set()
        self.unarchived: set[str] = set()
        self.retry_overflow = False
        # 작업이 start_after 이전(포함)의 실패 키를 이미 모두 다시 읽었으면 False: 그 키들은 failed_keys에 남고 다시 읽지
        # 않는다(그 뒤에 이어 하는 시도에서 cremore.service.scan_runtime_service가 정한다)
        self.retry_before_start = True
        self.lazy = lazy
        self.start_after = start_after
        self.key_after, self.key_until = key_after, key_until
        self.missing_keys = set(watched_keys or [])
        self.confirmed_missing_keys: set[str] = set()
        # 델타 기준 시각보다 오래된 키도 저장된 노출을 다시 관측하려면 정확한 revision 비교가 필요하다
        self._watched = frozenset(watched_keys or [])
        self.unchanged_locations: set[str] = set()
        self.unchanged_revisions: dict[str, str] = {}
        self.listing_complete = False
        # 끝까지 돈 이어 하기 나열이 이름을 대지 않은 start_after 뒤의 감시 키. 승인한 prefix는 모두 StartAfter부터
        # 나열하므로 cursor 뒤의 승인 키에 대해 그 나열은 완전하다. cursor 이전(포함)의 키는 404(GET의
        # confirmed_missing_keys)나 confirm_before_start의 HEAD로만 정해진다
        self.missing_after_start: set[str] = set()
        # 그런 나열이 이름을 대지도 다시 읽지도 않은 start_after 이전(포함)의 승인 감시 키(정렬): confirm_before_start가
        # 확인한다
        self.unseen_before_start: list[str] = []
        self.last_key = ""
        # 정확한 키는 나열하지 않는다. 델타 실행은 바뀌지 않은 탐지를 일부러 빼므로 예전의 본 노출 대조를 지원할 수 없다
        self.authoritative_listing = not self.keys and self.watermark_since is None
        # 나열됐지만 읽지 못한 객체(권한·일시 오류)
        self.failed_objects = 0
        self.skipped_archived = 0
        self.skipped_unchanged = 0
        # 크기 상한(max_object_bytes)을 넘어 통째로 받지 않은 객체(읽기 실패가 아니다 — 다시 시도하지 않는다). 그 가운데
        # AWS_S3_MAX_OBJECT_BYTES 이하는 범위 GET 조각(read_chunks)으로 받을 수 있는 키라 chunk_keys에 남긴다
        # 한계: 탐지 엔진의 조각 검사와 아직 잇지 않았다 — 지금은 크기 초과로 세기만 한다
        self.skipped_oversize = 0
        self.chunk_keys: list[str] = []
        # 부른 S3 API 수(목록 쪽 + 객체 읽기)
        self.requests = 0
        # 공개 정책을 막지 않는 버킷의 버킷 정책(_exposure가 읽는다)
        self._public_policy: str | None = None
        self._lock = threading.Lock()

    def _request(self) -> None:
        """요청 예산을 하나 쓰고 부른 S3 API 수를 셈"""
        self.request_budget.consume()
        with self._lock:
            self.requests += 1

    def _failed(self, key, counter="failed_objects"):
        """
        읽지 못한 키를 실패(보관 상태면 건너뜀)로 세고 재시도 목록에 담음

        목록이 가득 차면 새 키는 담지 못하고 retry_overflow만 켠다.
        """
        with self._lock:
            setattr(self, counter, getattr(self, counter) + 1)
            if key in self.failed_keys or len(self.failed_keys) < AWS_S3_FAILED_KEY_LIMIT:
                self.failed_keys.add(key)
                if counter == "skipped_archived":
                    self.archived_keys.add(key)
                    self.unarchived.discard(key)
                else:
                    self.archived_keys.discard(key)
                    self.unarchived.add(key)
            else:
                self.retry_overflow = True

    def _exposure(self) -> str:
        """
        퍼블릭 액세스가 완전히 막혀 있으면 internal, 아니면 unknown. 공개 정책을 막지 않는 버킷(RestrictPublicBuckets가 꺼짐)은
        버킷 정책을 한 번 읽어 두고, 그 정책이 조건 없이 누구나 읽게 한 객체는 _object가 public으로 매긴다

        한계: 계정 단위 공개 차단(수집 역할에 권한이 없다)과 객체·버킷 ACL은 보지 않는다 — 계정 단위로 막힌 버킷도 public으로 보일 수 있다
        """
        get_pab = getattr(self.client, "get_public_access_block", None)
        if get_pab is None:
            return "unknown"
        self._request()
        try:
            cfg = get_pab(Bucket=self.bucket).get("PublicAccessBlockConfiguration", {})
        except Exception as exc:  # 퍼블릭 액세스 조회 실패는 공개도 비공개도 증명하지 않는다
            logger.debug("S3Collector._exposure: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            if error_code(exc) != "NoSuchPublicAccessBlockConfiguration":
                return "unknown"
            cfg = {}  # 버킷에 공개 차단 설정이 없다: 정책이 그대로 효력이 있다
        if cfg and all(cfg.get(k) for k in (
            "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"
        )):
            return "internal"
        if not cfg.get("RestrictPublicBuckets"):
            self._public_policy = self._bucket_policy()
        return "unknown"

    def _key_exposure(self, key: str, exposure: str) -> str:
        """버킷 정책이 이 객체를 조건 없이 누구나 읽게 하면 public, 아니면 버킷의 노출 범위 그대로"""
        if exposure == "unknown" and self._public_policy:
            from cremore.engine.aws.s3_policy_context_engine import anonymous_read

            if anonymous_read(self._public_policy, self.partition, self.bucket, key):
                return "public"
        return exposure

    def _bucket_policy(self) -> str | None:
        """버킷 정책 JSON(없거나 읽지 못하면 None — 공개를 증명하지 못한다)"""
        get_policy = getattr(self.client, "get_bucket_policy", None)
        if get_policy is None:
            return None
        self._request()
        try:
            policy = get_policy(Bucket=self.bucket).get("Policy")
        except Exception as exc:  # NoSuchBucketPolicy·거절: 정책으로 공개를 증명하지 못한다
            logger.debug("S3Collector._bucket_policy: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            return None
        return policy if isinstance(policy, str) and len(policy) <= 1 << 20 else None

    def collect(self) -> Iterator[CollectedObject]:
        """
        승인 범위의 객체를 나열하고 읽어 내줌

        Returns:
            Iterator[CollectedObject]: 수집한 객체 (lazy면 본문은 처음 읽을 때 GET)

        Raises:
            CollectorError: 나열이 실패하거나(S3_LIST_FAILED) 쪽 넘김이 불완전하거나(S3_LIST_INCOMPLETE) 요청 예산을
                넘을 때
        """
        # 1. 노출 범위
        exposure = self._exposure()
        # 2. 정확한 키만 읽는 재스캔
        if self.keys:
            for key in self.keys:
                if not self._excluded(key):
                    obj = self._object(key, {}, exposure)
                    # 나열 메타데이터가 없으면 정확한 키 읽기는 지연 수집기의 바이트 예산에 쓸 안전한 크기 추정이 없다
                    if obj.read() is not None:
                        yield obj
            return
        # 3. 이어 하는 뒷부분도 이전 실패를 작업마다 한 번 다시 시도한다. cursor는 커밋한 진행 위치일 뿐 그 앞의 모든
        # 객체를 읽었다는 증거가 아니다
        if self.start_after and self.retry_before_start:
            for key in sorted(self.retry_keys):
                if key <= self.start_after and self._approved(key):
                    obj = self._object(key, {}, exposure)
                    if obj.read() is not None:
                        yield obj
        # 4. 승인 prefix마다 나열과 읽기
        for prefix in (self.prefixes or [self.prefix]):
            yield from self._list(prefix, exposure)
        self.listing_complete = not self.start_after
        # 5. 이어 한 나열이 끝난 뒤의 감시 키 정리
        if self.start_after:
            self.missing_after_start = {
                key for key in self.missing_keys if key > self.start_after and self._approved(key)}
            read_again = self.retry_keys if self.retry_before_start else frozenset()
            self.unseen_before_start = sorted(
                key for key in self.missing_keys
                if key <= self.start_after and key not in read_again and self._approved(key))

    def confirm_before_start(self, run_id: str) -> None:
        """
        실행이 나열한 것을 커밋한 뒤 ``unseen_before_start``를 최대 MAX_REMOVAL_CHECKS개 HEAD

        이전 실패가 없는 키(열린 노출)를 먼저, 그다음 이전 실패 키를 보며, 각각 ``run_id`` 다이제스트가 고른 위치부터
        시작한다. 후보가 한도보다 많으면 실행마다 다른 키를 확인하게 된다. 404만 키가 없다고 확정하며, 거절이나 그 밖의
        답은 아무것도 정하지 않는다. 예산을 다 쓰면 한도처럼 그때까지 확정한 것으로 끝내고, 남은 키는 다음 전체 실행이나
        다른 이어 하는 실행을 기다린다.

        Args:
            run_id: 실행 ID (확인 시작 위치를 정한다)
        """
        from cremore.engine.aws.scanner_identity_engine import is_login_required

        exposures = [key for key in self.unseen_before_start if key not in self.retry_keys]
        failures = [key for key in self.unseen_before_start if key in self.retry_keys]
        keys = (_rotated(exposures, run_id) + _rotated(failures, run_id))[:MAX_REMOVAL_CHECKS]
        self.unseen_before_start = []
        for key in keys:
            try:
                self._request()
            except CollectorError as exc:
                logger.debug("confirm_before_start: operation could not complete", exc_info=True, extra=STACK_ONLY)
                if exc.code.startswith("BUDGET_"):
                    return
                raise
            try:
                self.client.head_object(Bucket=self.bucket, Key=key)
            except Exception as exc:  # SDK와 주입한 client는 서로 다른 오류 클래스를 낸다
                logger.warning("confirm_before_start: operation could not complete", exc_info=True, extra=STACK_ONLY)
                if is_login_required(exc):
                    raise
                if error_code(exc) in ("NoSuchKey", "NotFound", "404"):
                    with self._lock:
                        self.confirmed_missing_keys.add(key)

    def _excluded(self, key: str) -> bool:
        """키가 제외 prefix 아래인지"""
        return any(key.startswith(p) for p in self.excluded_prefixes)

    def _approved(self, key: str) -> bool:
        """키가 제외되지 않았고 승인한 prefix 아래이며 이 조각의 키 구간 안인지"""
        return (not self._excluded(key) and any(key.startswith(p) for p in (self.prefixes or [self.prefix]))
                and self._in_range(key))

    def _in_range(self, key: str) -> bool:
        """키가 이 조각의 (앞 경계, 뒤 경계] 안인지(나누지 않은 루트는 늘 참)"""
        return (self.key_after is None or key > self.key_after) and (self.key_until is None or key <= self.key_until)

    @property
    def skipped_objects(self) -> int:
        """
        건너뛴 객체 수

        Returns:
            int: 보관(archive) 상태라 읽지 않은 객체 수
        """
        return self.skipped_archived

    def _object(self, key: str, listed: dict, exposure: str, modified: str = "") -> CollectedObject:
        """객체 하나의 수집 항목(본문은 처음 읽을 때 GET)"""
        exposure = self._key_exposure(key, exposure)
        resource = ResourceRef(
                source_type="s3",
                resource=self.bucket,
                location=key,
                resource_arn=f"arn:{self.partition}:s3:::{self.bucket}/{key}",
                account_id=self.account_id,
                region=self.region,
                size=int(listed.get("Size", 0) or 0),
                revision=object_revision(listed, modified),
                metadata={"exposure": exposure, "root_id": self.bucket,
                          "last_modified": modified,
                          "etag": str(listed.get("ETag") or "")},
        )
        return CollectedObject(resource, None, loader=lambda: self._get(key, resource))

    def _list(self, prefix: str, exposure: str) -> Iterator[CollectedObject]:
        """prefix 하나를 나열하며 읽을 객체를 내줌"""
        token: str | None = None
        while True:
            kwargs = {"Bucket": self.bucket}
            if prefix:
                kwargs["Prefix"] = prefix
            if token:
                kwargs["ContinuationToken"] = token
            elif self.start_after or self.key_after:
                # 커서와 조각의 앞 경계 가운데 뒤쪽부터
                kwargs["StartAfter"] = max(self.start_after, self.key_after or "")
            self._request()
            try:
                page = self.client.list_objects_v2(**kwargs)
            except Exception as exc:
                # 자격증명 없음·AccessDenied·NoSuchBucket 등: 범위를 나열하지 못했으므로 이 실행을 깨끗한 빈 실행으로
                # 읽으면 안 된다
                logger.warning("_list: operation could not complete", exc_info=True, extra=STACK_ONLY)
                raise CollectorError("S3_LIST_FAILED", error_code(exc)) from exc
            for obj in page.get("Contents", []):
                key = obj.get("Key", "")
                size = int(obj.get("Size", 0) or 0)
                if key and self.key_until is not None and key > self.key_until:
                    return  # 이 조각의 끝: 나열은 키 순서라 뒤는 다음 조각의 것이다
                if not key or self._excluded(key):
                    continue
                self.missing_keys.discard(key)
                if size > self.max_object_bytes:
                    with self._lock:
                        self.skipped_oversize += 1
                        if size <= AWS_S3_MAX_OBJECT_BYTES and len(self.chunk_keys) < AWS_S3_CHUNK_KEY_LIMIT:
                            self.chunk_keys.append(key)
                    continue
                modified = _timestamp(obj.get("LastModified"))
                if (self.watermark_since is not None and modified is not None
                        and modified < self.watermark_since and key not in self.retry_keys):
                    self.skipped_unchanged += 1
                    if key in self._watched:
                        self.unchanged_locations.add(key)
                        self.unchanged_revisions[key] = object_revision(obj, modified.isoformat())
                    continue
                collected = self._object(
                    key, obj, exposure, modified.isoformat() if modified is not None else "")
                if self.lazy or collected.read() is not None:
                    yield collected
                self.last_key = key
            if not page.get("IsTruncated"):
                return
            next_token = page.get("NextContinuationToken")
            if not next_token or next_token == token:
                raise CollectorError("S3_LIST_INCOMPLETE", "invalid continuation token")
            token = next_token

    def read_chunks(self, key: str, size: int, *, chunk: int = AWS_S3_CHUNK_BYTES,
                    overlap: int = AWS_S3_CHUNK_OVERLAP_BYTES) -> Iterator[tuple[int, bytes]]:
        """
        큰 객체를 범위 GET 조각으로 받는다(조각마다 요청 하나, 앞 조각 끝 overlap 바이트를 다시 받아 경계에 걸친 값도 한 조각 안에 든다)

        Args:
            key: 객체 키
            size: 객체 크기(나열한 값, AWS_S3_MAX_OBJECT_BYTES 이하)
            chunk: 조각 크기
            overlap: 겹치는 바이트

        Returns:
            Iterator[tuple[int, bytes]]: (조각 시작 위치, 바이트)

        Raises:
            ValueError: 크기가 상한을 넘거나 겹침이 조각보다 크거나 같을 때
        """
        if size > AWS_S3_MAX_OBJECT_BYTES or not 0 <= overlap < chunk:
            raise ValueError("S3_CHUNK_RANGE_INVALID")
        start = 0
        while start < size:
            end = min(size, start + chunk) - 1
            self._request()
            body = self.client.get_object(Bucket=self.bucket, Key=key, Range=f"bytes={start}-{end}")["Body"]
            try:
                data = body.read(end - start + 1)
            finally:
                close = getattr(body, "close", None)
                if close:
                    close()
            yield start, data
            if end + 1 >= size:
                return
            start = end + 1 - overlap

    def _get(self, key: str, resource: ResourceRef) -> bytes | None:
        """객체 본문 GET(크기 한도 안). 실패는 failed_keys로, 사라진 객체는 confirmed_missing_keys로 남김"""
        self._request()
        body = None
        try:
            resp = self.client.get_object(Bucket=self.bucket, Key=key)
            body = resp["Body"]
            # 나열된 크기로 실패했던 재시도 키나 나열 뒤 커진 객체: 본문을 읽기 전에 GET이 알린 크기로 거절한다
            if int(resp.get("ContentLength") or 0) > self.max_object_bytes:
                self._failed(key)
                return None
            data = body.read(self.max_object_bytes + 1)
            if len(data) > self.max_object_bytes:
                self._failed(key)
                return None
            # GET 메타데이터는 ListObjectsV2 뒤에 객체가 바뀌었어도 실제로 읽은 바이트를 설명하므로 객체마다 HEAD할
            # 필요가 없다
            observed = {"ETag": resp.get("ETag"), "Size": resp.get("ContentLength", len(data)),
                        "LastModified": resp.get("LastModified")}
            modified = _iso(observed["LastModified"])
            resource.revision = object_revision(observed, modified)
            resource.version_id = str(resp.get("VersionId") or "")
            resource.size = len(data)
            if observed["LastModified"] is not None:
                resource.metadata["last_modified"] = modified
            else:
                # 나열 때의 값은 읽은 바이트보다 이를 수 있다(나열 뒤에 바뀐 객체) — 값이 있던 시각의 근거로 쓰지 않는다
                resource.metadata.pop("last_modified", None)
            if observed["ETag"] is not None:
                resource.metadata["etag"] = str(observed["ETag"])
            with self._lock:
                self.failed_keys.discard(key)
                self.archived_keys.discard(key)
            return data
        except Exception as exc:  # SDK와 주입한 client는 서로 다른 오류 클래스를 낸다
            logger.warning("_get: operation could not complete", exc_info=True, extra=STACK_ONLY)
            from cremore.engine.aws.scanner_identity_engine import is_login_required

            if is_login_required(exc):
                raise  # 만료된 로그인은 루트 전체를 멈춘다. 읽지 못한 객체 하나가 아니다
            if error_code(exc) in ("NoSuchKey", "NotFound", "404"):
                # 읽을 수 없는 것이 아니라 사라졌다: 실행이 실패가 아니라 제거로 정리한다(cremore.service.scan_runtime_service)
                with self._lock:
                    self.confirmed_missing_keys.add(key)
                    self.failed_keys.discard(key)
                    self.archived_keys.discard(key)
                return None
            # InvalidObjectState에는 Intelligent-Tiering 보관 접근도 포함된다. GLACIER_IR은 바로 읽을 수 있으므로 이름만으로
            # 빼면 안 된다
            self._failed(key, "skipped_archived" if error_code(exc) == "InvalidObjectState" else "failed_objects")
            return None
        finally:
            close = getattr(body, "close", None)
            if close:
                try:
                    close()
                except Exception as error:  # 최선 노력의 close가 결과를 바꾸거나 자격증명이 실린 오류를 남기면 안 된다
                    logger.debug("S3Collector._get: %s ignored", type(error).__name__, exc_info=True, extra=STACK_ONLY)


def _rotated(keys: list[str], seed: str) -> list[str]:
    """``seed`` 다이제스트가 고른 위치부터 한 바퀴 돈 순서의 ``keys``"""
    if not keys:
        return keys
    start = int.from_bytes(hashlib.sha256(seed.encode()).digest()[:8], "big") % len(keys)
    return keys[start:] + keys[:start]


def _timestamp(value) -> datetime | None:
    """UTC datetime으로(시간대가 없으면 UTC로 본다), 읽을 수 없으면 None"""
    try:
        parsed = value if isinstance(value, datetime) else datetime.fromisoformat(str(value))
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    except (TypeError, ValueError, OverflowError):
        logger.debug("_timestamp: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return None


def _iso(value) -> str:
    """시각을 UTC ISO 문자열로 (읽을 수 없으면 빈 문자열)"""
    timestamp = _timestamp(value)
    return timestamp.isoformat() if timestamp is not None else ""


def object_revision(metadata: dict, modified: str | None = None) -> str:
    """객체 revision 문자열([ETag, 크기, 수정 시각] JSON), ETag나 시각이 없으면 빈 문자열

    Args:
        metadata: S3 객체의 ETag·크기 등 응답 메타데이터.
        modified: 객체의 수정 시각.

    Returns:
        str: ETag·크기·수정 시각을 담은 JSON revision. ETag나 수정 시각이 없으면 빈 문자열.
    """
    if modified is None:
        modified = _iso(metadata.get("LastModified"))
    etag = metadata.get("ETag")
    if not etag or not modified:
        return ""
    return json.dumps([str(etag), int(metadata.get("Size", 0) or 0), modified], separators=(",", ":"))

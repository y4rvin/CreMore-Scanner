"""
AWS S3 예전 객체 버전 수집기

버전 관리를 켠 버킷은 덮어쓰거나 지운 객체의 예전 버전을 남긴다. 그 버전에 남은 자격증명도 버킷을 읽을 수 있는
사람에게 노출이다. 지금 버전은 지금 내용의 검사가 읽고, 이 수집기는 지금 버전이 아닌 버전만 읽는다. 버전이 많을 수
있으므로 실행마다 정해진 양만 읽고 진행(나열 위치)을 돌려준다(루트 상태의 history).

1. 노출 범위와 버전 관리 상태를 읽음 (버전 관리를 켠 적이 없으면 예전 버전이 없다)
2. 지난 실행에서 읽지 못한 버전을 먼저 다시 읽음 (정해진 횟수까지)
3. 승인한 prefix마다 ListObjectVersions를 쪽 단위로 이어 나열하고, 지금 버전이 아닌 승인 범위의 버전을 지연 읽기로
   내보냄 (보관 등급은 읽지 않는다, 같은 버전은 내용 캐시가 다시 받지 않는다)
4. 끝까지 나열했으면 다음 훑기는 처음부터 (새로 생긴 예전 버전만 내려받는다)

이력 노출은 키마다 하나다(판 표지 HISTORY_VERSION, 마지막으로 본 버전 ID는 metadata의 history_ref). 버전이 지워져도
거두지 않는다: 한 번 노출된 값의 조치는 키 교체다.

문서: https://docs.aws.amazon.com/AmazonS3/latest/API/API_ListObjectVersions.html
"""

from __future__ import annotations

import hashlib
import logging
import time
from collections.abc import Iterator

from cremore.config import (
    AWS_S3_HISTORY_VERSIONS_PER_RUN,
    HISTORY_READ_ATTEMPTS,
    HISTORY_RETRY_BYTES,
    HISTORY_RETRY_LIMIT,
)
from cremore.engine.aws.s3_collector_sync import S3Collector, _iso, object_revision
from cremore.engine.collector.collector_base_engine import (
    CollectedObject,
    CollectorError,
    retry_list,
)
from cremore.engine.detection.detection_model import ResourceRef
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 이력 노출의 판 표지 (지금 버전의 행은 버전 ID를 판으로 쓴다)
HISTORY_VERSION = "history"
_PAGE = 1000
# 읽지 않는 보관 등급 (GET이 InvalidObjectState로 거절한다)
_ARCHIVED = frozenset({"GLACIER", "DEEP_ARCHIVE"})
_GONE = ("NoSuchVersion", "NoSuchKey", "NotFound", "404")


class S3HistoryCollector(S3Collector):
    """S3 버킷 하나의 예전 객체 버전을 진행 상태에서 이어 읽는 수집기"""

    authoritative_listing = False

    def __init__(self, client, bucket: str, *, history_state: dict | None = None, seconds: int | None = None,
                 **kwargs) -> None:
        """
        Args:
            client: 읽기 전용 S3 client
            bucket: 버킷 이름
            history_state: 지난 실행이 돌려준 진행 ({"cursor": {prefix, key, version}, "retry": 다시 읽을 버전}),
                처음이면 None
            seconds: 실행의 시간 예산 (절반을 넘기면 새 쪽을 더 나열하지 않는다)
            그 밖: S3Collector와 같다
        """
        super().__init__(client, bucket, **kwargs)
        # 이 수집기의 나열은 지금 버전의 부재를 증명하지 않는다(기반 클래스가 인스턴스에 True로 둔다)
        self.authoritative_listing = False
        state = history_state or {}
        self.cursor = dict(state.get("cursor") or {})
        self.retry = [list(item) for item in state.get("retry") or [] if isinstance(item, list) and len(item) == 4]
        # 다시 읽을 차례인 버전은 나열에서 다시 내지 않는다(횟수가 처음으로 돌아가지 않게)
        self._retrying = {(item[0], item[1]) for item in self.retry}
        self.seconds = seconds
        # S3에는 GitHub 같은 시간당 한도가 없다: 미루는 실행이 없다
        self.history_deferred = False
        self._unread: list[list] = []
        self._pending = 0

    @property
    def history_caught_up(self) -> bool:
        """
        끝까지 나열했고 다시 읽을 버전도 남지 않았는지 (지연 읽기가 끝난 뒤에 본다)

        다시 읽을 버전이 남으면 곧 다시 실행하지만, 나열을 마친 훑기는 그 버전만 다시 읽고 다시 나열하지 않는다(cursor의
        complete): 계속 실패하는 버전은 정한 횟수 뒤 빠지고, 새 훑기는 하루 뒤에 처음부터다.
        """
        return bool(self.cursor.get("complete")) and not self.history_progress()["retry"]

    def history_progress(self) -> dict:
        """다음 실행이 이어 갈 진행 (다시 읽을 버전은 키·버전마다 하나, 횟수·개수·크기 상한 안에서만)"""
        latest: dict[tuple[str, str], list] = {}
        for item in self.retry + self._unread:
            latest[(item[0], item[1])] = item
        retry = retry_list(list(latest.values()), HISTORY_READ_ATTEMPTS, HISTORY_RETRY_LIMIT, HISTORY_RETRY_BYTES)
        return {"cursor": self.cursor, "retry": retry}

    def _keys(self, started: float, read: int) -> int:
        """
        이번에 나열할 쪽의 크기 (남은 요청 몫·시간 안에서, 실행 상한에 닿았으면 0)

        쪽에는 지금 버전·삭제 표시도 들어가므로 실행 상한으로 쪽을 줄이지 않는다: 상한은 쪽 안에서 멈춘다.
        """
        if read >= AWS_S3_HISTORY_VERSIONS_PER_RUN or (self.seconds and time.monotonic() - started >= self.seconds / 2):
            return 0
        # 한계: 캐시가 답한 지연 읽기는 요청을 쓰지 않는데도 남은 몫에서 빼 둔다(작은 예산에서 일찍 멈출 뿐이다)
        with self._lock:
            left = self.request_budget.limit - self.request_budget.used - self._pending
        return max(0, min(_PAGE, left - 2))

    def _versioned(self) -> bool:
        """버전 관리를 켠 적이 있는지 (읽지 못하면 나열해 본다)"""
        self._request()
        try:
            status = self.client.get_bucket_versioning(Bucket=self.bucket).get("Status")
        except Exception as exc:  # 권한이 없거나 주입한 client에 없는 호출: 나열이 답한다
            logger.debug("S3HistoryCollector._versioned: %s handled with a fallback", type(exc).__name__,
                         exc_info=True, extra=STACK_ONLY)
            return True
        return status in ("Enabled", "Suspended")

    def collect(self) -> Iterator[CollectedObject]:
        """
        진행에서 이어 예전 버전을 나열하고 지연 읽기로 내보냄

        Returns:
            Iterator[CollectedObject]: 키와 버전마다 하나

        Raises:
            CollectorError: 나열이 실패하거나(S3_LIST_FAILED) 쪽 넘김이 불완전할 때(S3_LIST_INCOMPLETE)
        """
        started = time.monotonic()
        # 1. 노출 범위와 버전 관리
        exposure = self._exposure()
        if not self._versioned():
            # 버전 관리를 켠 적이 없다(끈 채 다시 만든 버킷이면 남은 다시 읽기도 버린다)
            self.cursor, self.retry = {"complete": True}, []
            return
        # 2. 지난 실행에서 읽지 못한 버전
        read = 0
        while self.retry and self._keys(started, read):
            key, version, revision, tries = self.retry.pop(0)
            if self._approved(key):
                read += 1
                yield self._version(key, version, revision, 0, exposure, tries)
        if self.cursor.get("complete"):
            if self.retry or self._retrying:
                return  # 나열을 마친 훑기의 다시 읽기만 하는 실행
            self.cursor = {}  # 새 훑기(하루 뒤)
        # 3. prefix마다 쪽 단위로 이어 나열
        prefixes = self.prefixes or [self.prefix]
        index = int(self.cursor.get("prefix", 0) or 0)
        while index < len(prefixes) and (size := self._keys(started, read)):
            kwargs = {"Bucket": self.bucket, "MaxKeys": size}
            if prefixes[index]:
                kwargs["Prefix"] = prefixes[index]
            if self.cursor.get("key"):
                kwargs["KeyMarker"] = self.cursor["key"]
                if self.cursor.get("version"):
                    kwargs["VersionIdMarker"] = self.cursor["version"]
            self._request()
            try:
                page = self.client.list_object_versions(**kwargs)
            except Exception as exc:
                logger.warning("S3HistoryCollector: listing could not complete", exc_info=True, extra=STACK_ONLY)
                raise CollectorError("S3_LIST_FAILED", error_code(exc)) from exc
            for item in page.get("Versions") or []:
                key, version = str(item.get("Key") or ""), str(item.get("VersionId") or "")
                if (item.get("IsLatest") or not key or not version or not self._approved(key)
                        or (key, version) in self._retrying):
                    continue  # 지금 버전은 지금 내용의 검사가 읽는다
                length = int(item.get("Size", 0) or 0)
                if length > self.max_object_bytes:
                    self._count("skipped_oversize")  # 크기 상한을 넘은 예전 버전(읽기 실패가 아니다)
                    continue
                if item.get("StorageClass") in _ARCHIVED:
                    self._count("skipped_archived")
                    continue
                read += 1
                yield self._version(key, version, object_revision(item, _iso(item.get("LastModified"))), length,
                                    exposure, 0)
                if read >= AWS_S3_HISTORY_VERSIONS_PER_RUN:
                    # 쪽 안에서 실행 상한에 닿았다: 낸 버전 바로 뒤에서 잇는다(앞의 항목은 냈거나 건너뛴 것이다)
                    self.cursor = {"prefix": index, "key": key, "version": version}
                    break
            if read >= AWS_S3_HISTORY_VERSIONS_PER_RUN:
                break
            if page.get("IsTruncated"):
                key, version = page.get("NextKeyMarker"), page.get("NextVersionIdMarker")
                if not key or (key == self.cursor.get("key") and (version or "") == self.cursor.get("version", "")):
                    raise CollectorError("S3_LIST_INCOMPLETE", "invalid version marker")
                self.cursor = {"prefix": index, "key": key, "version": version or ""}
            else:
                index += 1
                self.cursor = {"prefix": index}
        # 4. 끝까지 나열했으면 이 훑기는 끝났다 (다음 훑기는 처음부터)
        if index >= len(prefixes):
            self.cursor = {"complete": True}

    def _count(self, counter: str) -> None:
        with self._lock:
            setattr(self, counter, getattr(self, counter) + 1)

    def _version(self, key: str, version: str, revision: str, size: int, exposure: str,
                 tries: int) -> CollectedObject:
        """예전 버전 하나의 수집 항목 (본문은 처음 읽을 때 그 버전을 GET)"""
        exposure = self._key_exposure(key, exposure)
        # 버전 관리를 멈춘 동안의 "null" 버전은 덮어쓰면 내용이 바뀐다: 판에 내용(revision)을 붙여 서로 다른 판으로 본다
        history_ref = version if version != "null" else f"null:{hashlib.sha256(revision.encode()).hexdigest()[:16]}"
        ref = ResourceRef(
            source_type="s3", resource=self.bucket, location=key,
            resource_arn=f"arn:{self.partition}:s3:::{self.bucket}/{key}",
            account_id=self.account_id, region=self.region, size=size, revision=revision,
            version_id=HISTORY_VERSION,
            metadata={"exposure": exposure, "root_id": self.bucket, "history": "version", "history_ref": history_ref},
        )
        with self._lock:
            self._pending += 1
        return CollectedObject(ref, None, loader=lambda: self._get_version(ref, version, tries))

    def _get_version(self, ref: ResourceRef, version: str, tries: int) -> bytes | None:
        """그 버전의 본문 GET(크기 한도 안). 일시 오류는 다음 실행이 다시 읽는다"""
        with self._lock:
            self._pending -= 1
        self._request()
        body = None
        try:
            resp = self.client.get_object(Bucket=self.bucket, Key=ref.location, VersionId=version)
            body = resp["Body"]
            if int(resp.get("ContentLength") or 0) > self.max_object_bytes:
                self._count("failed_objects")
                return None
            data = body.read(self.max_object_bytes + 1)
            if len(data) > self.max_object_bytes:
                self._count("failed_objects")
                return None
            ref.size = len(data)
            return data
        except Exception as exc:  # SDK와 주입한 client는 서로 다른 오류 클래스를 낸다
            logger.warning("S3HistoryCollector: version read could not complete", exc_info=True, extra=STACK_ONLY)
            from cremore.engine.aws.scanner_identity_engine import is_login_required

            if is_login_required(exc):
                raise  # 만료된 로그인은 루트 전체를 멈춘다
            label = error_code(exc)
            if label in _GONE:
                return None  # 나열 뒤에 지워진 버전: 읽을 것이 없다
            if label == "InvalidObjectState":
                self._count("skipped_archived")
                return None
            self._count("failed_objects")
            with self._lock:
                self._unread.append([ref.location, version, ref.revision, tries + 1])
            return None
        finally:
            close = getattr(body, "close", None)
            if close:
                try:
                    close()
                except Exception as error:  # 최선 노력의 close가 결과를 바꾸면 안 된다
                    logger.debug("S3HistoryCollector: %s ignored", type(error).__name__, exc_info=True,
                                 extra=STACK_ONLY)

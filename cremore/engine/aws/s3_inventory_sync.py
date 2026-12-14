"""
켰을 때만 쓰는 S3 Inventory 가속(버킷이나 인벤토리를 설정하지 않는다)

명시적으로 설정한 manifest 위치의 CSV 보고서만 지원한다. 순서 없는 보고서는 비공개 임시 디렉터리 안에서 실행마다
쓰는 크기 제한 SQLite 파일로 비교한다. 그 파일에는 민감한 객체 이름과 revision 메타데이터만 있고 객체 본문은 없으며,
실패한 실행에서도 지운다. 인벤토리는 늦게 만든 스냅샷이라 지금 없다는 증거가 아니다: 알려진 finding 경로만 지금
HEAD해 확인한 뒤에야 삭제로 확정한다.

1. 현재·이전 manifest를 읽고 확인한다(버킷·형식·스키마·데이터 파일 경로)
2. 두 보고서를 SQLite 표로 읽는다(크기·행·시간 한도 안)
3. 현재 보고서에 없거나 삭제 표시된 감시 finding 경로를 HEAD로 확인한다
4. 새로 생기거나 바뀐 객체와 이전 실패·지금 있는 finding 경로를 S3Collector로 읽는다
"""

from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import logging
import os
import re
import sqlite3
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import unquote

from cremore.config import (
    AWS_S3_INVENTORY_COMPRESSED_MAX_BYTES,
    AWS_S3_INVENTORY_EXPANDED_MAX_BYTES,
    AWS_S3_INVENTORY_MANIFEST_MAX_BYTES,
    AWS_S3_INVENTORY_MAX_FILES,
    AWS_S3_INVENTORY_MAX_ROWS,
    AWS_S3_INVENTORY_SQLITE_MAX_BYTES,
    AWS_S3_INVENTORY_WRITE_BATCH,
)
from cremore.config import COLLECTOR_MAX_OBJECT_BYTES as DEFAULT_MAX_OBJECT_BYTES
from cremore.config import S3_INVENTORY_MAX_SECONDS as MAX_SECONDS
from cremore.engine.aws.s3_collector_sync import S3Collector, object_revision
from cremore.engine.collector.collector_base_engine import (
    CollectorError,
    RequestBudget,
    RequestBudgetExceeded,
)
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

MAX_MANIFEST_BYTES = AWS_S3_INVENTORY_MANIFEST_MAX_BYTES
MAX_COMPRESSED_BYTES = AWS_S3_INVENTORY_COMPRESSED_MAX_BYTES
MAX_EXPANDED_BYTES = AWS_S3_INVENTORY_EXPANDED_MAX_BYTES
MAX_FILES = AWS_S3_INVENTORY_MAX_FILES
MAX_ROWS = AWS_S3_INVENTORY_MAX_ROWS
MAX_SQLITE_BYTES = AWS_S3_INVENTORY_SQLITE_MAX_BYTES
_BATCH = AWS_S3_INVENTORY_WRITE_BATCH
# 보고서 두 판을 비교하는 임시 SQLite 작업 파일의 쿼리. 앱 DB가 아니라 이 수집 한 번만 쓰고 지우는 파일이라
# utils.Database(PostgreSQL)를 거치지 않는다. {table}은 아래 두 테이블 이름 가운데 하나만 들어간다
OBJECT_TABLES = ("current_objects", "prior_objects")
# 긴 객체 키와 버전 ID를 같은 B-tree 페이지에 담는다. max_page_count는 실제 페이지 크기로 계산한다.
SQLITE_PRAGMA_QUERIES = ("PRAGMA page_size=16384", "PRAGMA journal_mode=OFF",
                         "PRAGMA temp_store=MEMORY", "PRAGMA cache_size=-8192")
PAGE_SIZE_QUERY = "PRAGMA page_size"
MAX_PAGE_COUNT_QUERY = "PRAGMA max_page_count={pages}"
CREATE_OBJECTS_QUERY = "CREATE TABLE {table} (key TEXT PRIMARY KEY, revision TEXT NOT NULL, deleted INTEGER NOT NULL) WITHOUT ROWID"
INSERT_OBJECTS_QUERY = "INSERT INTO {table} VALUES (?,?,?)"
CREATE_WATCHED_QUERY = "CREATE TABLE watched (key TEXT PRIMARY KEY) WITHOUT ROWID"
INSERT_WATCHED_QUERY = "INSERT INTO watched VALUES (?)"
SELECT_MISSING_FINDINGS_QUERY = (
    "SELECT w.key FROM watched w LEFT JOIN current_objects c ON c.key=w.key "
    "WHERE c.key IS NULL OR c.deleted=1"
)
CREATE_WORK_QUERY = "CREATE TABLE work (key TEXT PRIMARY KEY, revision TEXT NOT NULL) WITHOUT ROWID"
INSERT_CHANGED_WORK_QUERY = (
    "INSERT INTO work SELECT c.key,c.revision FROM current_objects c "
    "LEFT JOIN prior_objects p ON p.key=c.key "
    "WHERE c.deleted=0 AND (p.key IS NULL OR p.deleted=1 OR p.revision!=c.revision)"
)
INSERT_EXTRA_WORK_QUERY = "INSERT OR IGNORE INTO work VALUES (?, '')"
COUNT_UNCHANGED_QUERY = (
    "SELECT COUNT(*) FROM current_objects c WHERE c.deleted=0 "
    "AND NOT EXISTS (SELECT 1 FROM work w WHERE w.key=c.key)"
)
SELECT_WORK_QUERY = "SELECT key,revision FROM work ORDER BY key"
_BAD_PERCENT = re.compile(r"%(?![0-9a-fA-F]{2})")
_MD5 = re.compile(r"[0-9a-fA-F]{32}\Z")


def _bucket_name(value: str) -> str:
    """버킷 이름(ARN이면 이름 부분, 형식이 아니면 빈 문자열)"""
    if value.startswith("arn:"):
        matched = re.fullmatch(r"arn:aws(?:-[a-z]+)*:s3:::([^:/]+)", value)
        return matched[1] if matched else ""
    return value


class _Counted(io.RawIOBase):
    """CSV 버퍼링 전에 압축·전개 스트림의 크기를 제한하는 래퍼(압축 스트림은 MD5도 계산)"""

    def __init__(self, source, owner, *, compressed=False, expected=None):
        self.source, self.owner = source, owner
        self.compressed, self.expected = compressed, expected
        self.total = 0
        self.digest = hashlib.md5(usedforsecurity=False)

    def readable(self):
        """
        RawIOBase 규약: 읽을 수 있는 스트림인지

        Returns:
            bool: 항상 True
        """
        return True

    def readinto(self, buffer):
        """
        원본에서 한 번에 64KiB까지 읽어 buffer를 채움

        읽을 때마다 압축·전개 크기와 실행 시간 한도를 확인한다.

        Args:
            buffer: 채울 쓰기 가능한 바이트 버퍼

        Returns:
            int: 채운 바이트 수 (0이면 끝)

        Raises:
            CollectorError: 스트림이 bytes를 주지 않거나, 압축·전개 크기나 시간 한도를 넘을 때
        """
        self.owner._check_time()
        data = self.source.read(min(len(buffer), 64 << 10))
        if not isinstance(data, bytes):
            raise CollectorError("INVENTORY_INVALID_STREAM")
        self.total += len(data)
        if self.compressed:
            self.owner._compressed += len(data)
            self.digest.update(data)
            if self.owner._compressed > MAX_COMPRESSED_BYTES or (
                self.expected is not None and self.total > self.expected
            ):
                raise CollectorError("INVENTORY_COMPRESSED_LIMIT")
        else:
            self.owner._expanded += len(data)
            if self.owner._expanded > MAX_EXPANDED_BYTES:
                raise CollectorError("INVENTORY_EXPANDED_LIMIT")
        buffer[:len(data)] = data
        return len(data)


class S3InventoryCollector:
    """S3 Inventory 보고서로 바뀐 객체만 골라 읽는 수집기"""

    # 스냅샷·델타는 예전의 연결 전체 대조를 일으키면 안 된다
    authoritative_listing = False

    def __init__(
        self, client, bucket: str, *, manifest_bucket: str, manifest_key: str,
        prior_manifest_key: str | None = None, prefixes: list[str] | None = None,
        excluded_prefixes: list[str] | None = None, known_finding_keys=(), failed_keys=(),
        region: str = "", account_id: str = "", max_object_bytes: int = DEFAULT_MAX_OBJECT_BYTES,
        partition: str = "aws",
        request_budget: RequestBudget | None = None,
    ):
        """
        S3 Inventory 수집기 구성

        Args:
            client: 읽기 전용 S3 client
            bucket: 원본 버킷
            manifest_bucket: 보고서가 있는 대상 버킷
            manifest_key: 현재 manifest 키 (<설정>/<날짜>/manifest.json)
            prior_manifest_key: 이전 manifest 키 (같은 설정이어야 함, 없으면 전체를 새것으로 본다)
            prefixes: 승인한 포함 prefix 목록
            excluded_prefixes: 제외 prefix 목록
            known_finding_keys: 저장된 finding이 있는 키
            failed_keys: 이전에 실패한 키
            region: 버킷 리전
            account_id: 계정 ID
            max_object_bytes: 객체 최대 크기
            partition: AWS 파티션
            request_budget: 함께 쓰는 요청 예산

        Raises:
            ValueError: 버킷·객체 한도·파티션·manifest 경로가 잘못됐거나 이전 manifest가 다른 설정일 때
        """
        if not bucket or not manifest_bucket or max_object_bytes <= 0:
            raise ValueError("inventory requires source/destination buckets and a positive object limit")
        if partition not in ("aws", "aws-cn", "aws-us-gov", "aws-eusc"):
            raise ValueError("AWS_PARTITION_UNAVAILABLE")
        self.client, self.bucket = client, bucket
        self.manifest_bucket, self.manifest_key = manifest_bucket, manifest_key
        self.prior_manifest_key = prior_manifest_key
        self._report_prefix = self._manifest_prefix(manifest_key)
        if prior_manifest_key and self._manifest_prefix(prior_manifest_key) != self._report_prefix:
            raise ValueError("prior manifest must belong to the same inventory configuration")
        self.prefixes, self.excluded_prefixes = list(prefixes or []), list(excluded_prefixes or [])
        self.known_finding_keys = {key for key in known_finding_keys if self._selected(key)}
        self.failed_keys = {key for key in failed_keys if self._selected(key)}
        self.region, self.account_id = region, account_id
        self.partition = partition
        self.max_object_bytes = max_object_bytes
        self.request_budget = request_budget or RequestBudget()
        self.failed_objects = self.skipped_archived = self.skipped_unchanged = 0
        self.inventory_complete = False
        self.manifest_timestamp: str | None = None
        self.missing_finding_keys: set[str] = set()
        self.confirmed_missing_keys: set[str] = set()
        self._current_finding_keys: set[str] = set()
        self._requests = self._source_requests = 0
        self._compressed = self._expanded = self._rows = 0
        self._active_child = None
        self._deadline = 0.0

    @staticmethod
    def _manifest_prefix(key):
        """manifest 키의 인벤토리 설정 prefix(<설정>/<날짜>/manifest.json 모양만)"""
        parts = key.split("/")
        if len(parts) < 3 or parts[-1] != "manifest.json" or any(p in ("", ".", "..") for p in parts):
            raise ValueError("inventory manifest must use its existing configuration/date/manifest.json path")
        return "/".join(parts[:-2]) + "/"

    def _selected(self, key):
        """승인 범위(포함 prefix 안, 제외 prefix 밖)의 키인지"""
        return (isinstance(key, str) and bool(key) and len(key.encode("utf-8")) <= 1024
                and (not self.prefixes or any(key.startswith(p) for p in self.prefixes))
                and not any(key.startswith(p) for p in self.excluded_prefixes))

    @property
    def requests(self):
        """
        지금까지 부른 요청 수

        Returns:
            int: manifest·보고서·원본 객체 읽기 수(진행 중인 하위 수집기 포함)
        """
        return self._requests + self._source_requests + (self._active_child.requests if self._active_child else 0)

    @property
    def skipped_objects(self):
        """
        건너뛴 객체 수

        Returns:
            int: 보관(archive) 상태라 읽지 않은 객체 수
        """
        return self.skipped_archived

    def _check_time(self):
        """실행 시간 한도(MAX_SECONDS)를 넘었으면 INVENTORY_TIME_LIMIT로 중단"""
        if time.monotonic() > self._deadline:
            raise CollectorError("INVENTORY_TIME_LIMIT")

    def _request(self):
        """시간 한도를 확인하고 요청 예산을 하나 씀"""
        self._check_time()
        self.request_budget.consume()
        self._requests += 1

    def _manifest(self, key):
        """manifest 하나를 읽고 확인(버킷·CSV·버전·스키마·데이터 파일 경로·크기·체크섬)"""
        self._request()
        response = self.client.get_object(Bucket=self.manifest_bucket, Key=key)
        body = response["Body"]
        try:
            if int(response.get("ContentLength", 0)) > MAX_MANIFEST_BYTES:
                raise CollectorError("INVENTORY_MANIFEST_LIMIT")
            data = body.read(MAX_MANIFEST_BYTES + 1)
            if len(data) > MAX_MANIFEST_BYTES:
                raise CollectorError("INVENTORY_MANIFEST_LIMIT")
            manifest = json.loads(data)
        finally:
            body.close()
        if not isinstance(manifest, dict):
            raise CollectorError("INVENTORY_INVALID_MANIFEST")
        if (_bucket_name(str(manifest.get("sourceBucket", ""))) != self.bucket
                or _bucket_name(str(manifest.get("destinationBucket", ""))) != self.manifest_bucket):
            raise CollectorError("INVENTORY_BUCKET_MISMATCH")
        if manifest.get("fileFormat") != "CSV":
            raise CollectorError("INVENTORY_UNSUPPORTED_FORMAT", "CSV_REQUIRED")
        if manifest.get("version") != "2016-11-30":
            raise CollectorError("INVENTORY_UNSUPPORTED_MANIFEST_VERSION")
        schema = [part.strip() for part in str(manifest.get("fileSchema", "")).split(",")]
        required = {"Bucket", "Key", "Size", "LastModifiedDate", "ETag"}
        versions = {"VersionId", "IsLatest", "IsDeleteMarker"}
        if (len(schema) != len(set(schema)) or not required.issubset(schema)
                or (versions.intersection(schema) and not versions.issubset(schema))):
            raise CollectorError("INVENTORY_UNSUPPORTED_SCHEMA")
        timestamp = datetime.fromtimestamp(int(manifest["creationTimestamp"]) / 1000, UTC)
        if timestamp > datetime.now(UTC):
            raise CollectorError("INVENTORY_FUTURE_MANIFEST")
        files = manifest.get("files")
        if not isinstance(files, list) or len(files) > MAX_FILES:
            raise CollectorError("INVENTORY_FILE_LIMIT")
        seen = set()
        for item in files:
            name = item.get("key", "")
            if (not isinstance(name, str) or not name.startswith(self._report_prefix + "data/")
                    or any(p in ("", ".", "..") for p in name.split("/"))
                    or not name.endswith((".csv", ".csv.gz")) or name in seen):
                raise CollectorError("INVENTORY_UNTRUSTED_DATA_KEY")
            seen.add(name)
            if not isinstance(item.get("size"), int) or item["size"] < 0:
                raise CollectorError("INVENTORY_INVALID_FILE_SIZE")
            checksum = item.get("MD5checksum")
            if checksum is not None and not _MD5.fullmatch(str(checksum)):
                raise CollectorError("INVENTORY_INVALID_CHECKSUM")
        return manifest, schema, timestamp

    def _rows_from_file(self, item, schema):
        """보고서 데이터 파일 하나의 행(크기·행 수·체크섬을 확인한다)"""
        self._request()
        response = self.client.get_object(Bucket=self.manifest_bucket, Key=item["key"])
        body = response["Body"]
        try:
            if response.get("ContentLength") is not None and int(response["ContentLength"]) != item["size"]:
                raise CollectorError("INVENTORY_FILE_SIZE_MISMATCH")
            counted = _Counted(body, self, compressed=True, expected=item["size"])
            with io.BufferedReader(counted) as compressed:
                decoded = gzip.GzipFile(fileobj=compressed, mode="rb") if item["key"].endswith(".gz") else compressed
                try:
                    with io.TextIOWrapper(io.BufferedReader(_Counted(decoded, self)), encoding="utf-8", newline="") as text:
                        for row in csv.reader(text, strict=True):
                            self._rows += 1
                            if self._rows > MAX_ROWS:
                                raise CollectorError("INVENTORY_ROW_LIMIT")
                            if len(row) != len(schema):
                                raise CollectorError("INVENTORY_ROW_SCHEMA_MISMATCH")
                            yield dict(zip(schema, row))
                finally:
                    if decoded is not compressed:
                        decoded.close()
            if counted.total != item["size"]:
                raise CollectorError("INVENTORY_FILE_SIZE_MISMATCH")
            if item.get("MD5checksum") and counted.digest.hexdigest() != item["MD5checksum"].lower():
                raise CollectorError("INVENTORY_CHECKSUM_MISMATCH")
        finally:
            body.close()

    def _read_report(self, db, table, manifest, schema):
        """보고서 하나를 SQLite 표로 읽음(최신 버전, 승인 범위의 키만)"""
        batch = []
        for item in manifest["files"]:
            for row in self._rows_from_file(item, schema):
                if row["Bucket"] != self.bucket:
                    raise CollectorError("INVENTORY_ROW_BUCKET_MISMATCH")
                encoded = row["Key"]
                if _BAD_PERCENT.search(encoded):
                    raise CollectorError("INVENTORY_INVALID_KEY_ENCODING")
                key = unquote(encoded, encoding="utf-8", errors="strict")
                if not key or len(key.encode("utf-8")) > 1024:
                    raise CollectorError("INVENTORY_INVALID_KEY")
                deleted = False
                if "IsLatest" in row:
                    if row["IsLatest"] not in ("true", "false") or row["IsDeleteMarker"] not in ("true", "false"):
                        raise CollectorError("INVENTORY_INVALID_VERSION_FLAGS")
                    if row["IsLatest"] == "false":
                        continue
                    deleted = row["IsDeleteMarker"] == "true"
                if not self._selected(key):
                    continue
                revision = ""
                if not deleted:
                    size = int(row["Size"])
                    if size < 0:
                        raise CollectorError("INVENTORY_INVALID_OBJECT_SIZE")
                    revision = object_revision({"ETag": row["ETag"], "Size": size, "LastModified": row["LastModifiedDate"]})
                    if not revision:
                        raise CollectorError("INVENTORY_INVALID_REVISION")
                    version = row.get("VersionId")
                    if version and version != "null":
                        revision = json.dumps(["version", version], separators=(",", ":"))
                batch.append((key, revision, int(deleted)))
                if len(batch) >= _BATCH:
                    db.executemany(INSERT_OBJECTS_QUERY.format(table=table), batch)
                    batch.clear()
        if batch:
            db.executemany(INSERT_OBJECTS_QUERY.format(table=table), batch)

    def confirm_missing(self):
        """
        확인한 늦은 스냅샷에 없는 finding 경로만 HEAD로 확인

        404만 없음으로 확정하고, 그 밖의 답은 실패 키로 남긴다. 한 번만 확인하고 다음부터는 그 결과를 돌려준다.

        Returns:
            set[str]: 없다고 확정한 키

        Raises:
            ValueError: 인벤토리를 끝까지 읽기 전일 때
        """
        if not self.inventory_complete:
            raise ValueError("inventory must complete before checking absence")
        return set(self.confirmed_missing_keys)

    def _confirm_missing(self):
        """현재 보고서에 없는 감시 키를 HEAD로 대조한다."""
        for key in sorted(self.missing_finding_keys):
            if not self._selected(key):
                continue
            self._request()
            try:
                self.client.head_object(Bucket=self.bucket, Key=key)
                self._current_finding_keys.add(key)
            except Exception as exc:  # SDK와 주입한 client는 서로 다른 오류 유형을 낸다
                logger.debug("S3InventoryCollector.confirm_missing: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                if error_code(exc) in ("NoSuchKey", "NotFound", "404"):
                    self.confirmed_missing_keys.add(key)
                    self.failed_keys.discard(key)
                else:
                    self.failed_objects += 1
                    self.failed_keys.add(key)

    def collect(self):
        """
        S3 Inventory 보고서로 바뀐 객체를 읽어 내줌

        Returns:
            Iterator[CollectedObject]: 수집한 객체 (inventory_revision·inventory_timestamp 메타데이터 포함)

        Raises:
            CollectorError: 보고서나 한도 문제일 때 (안전한 라벨만 담는다)
            RequestBudgetExceeded: 요청 예산을 넘을 때
        """
        self.inventory_complete = False
        self.manifest_timestamp = None
        self._deadline = time.monotonic() + MAX_SECONDS
        try:
            # 1. 현재·이전 manifest
            current, current_schema, current_time = self._manifest(self.manifest_key)
            previous = self._manifest(self.prior_manifest_key) if self.prior_manifest_key else None
            if previous is not None and previous[2] > current_time:
                raise CollectorError("INVENTORY_MANIFEST_ORDER")
            # 2. 두 보고서를 SQLite 표로
            # 한계: 실행마다 디스크 한도가 있다. 더 큰 보고서는 인벤토리를 나눠 설정한다
            with tempfile.TemporaryDirectory(prefix="cremore-inventory-") as directory:
                os.chmod(directory, 0o700)
                path = Path(directory) / "revisions.sqlite3"
                db = sqlite3.connect(path)
                try:
                    os.chmod(path, 0o600)
                    # 결과가 나오기 전에도 긴 JOIN·COUNT의 실행 시간을 제한한다.
                    db.set_progress_handler(lambda: time.monotonic() > self._deadline, 1000)
                    for pragma in SQLITE_PRAGMA_QUERIES:
                        db.execute(pragma)
                    page_size = db.execute(PAGE_SIZE_QUERY).fetchone()[0]
                    db.execute(MAX_PAGE_COUNT_QUERY.format(pages=max(1, MAX_SQLITE_BYTES // page_size)))
                    for table in OBJECT_TABLES:
                        db.execute(CREATE_OBJECTS_QUERY.format(table=table))
                    if previous is not None:
                        self._read_report(db, "prior_objects", previous[0], previous[1])
                    self._read_report(db, "current_objects", current, current_schema)
                    # 3. 보고서에 없거나 삭제 표시된 감시 finding 경로 확인
                    db.execute(CREATE_WATCHED_QUERY)
                    db.executemany(INSERT_WATCHED_QUERY, ((key,) for key in self.known_finding_keys))
                    self.missing_finding_keys = {row[0] for row in db.execute(SELECT_MISSING_FINDINGS_QUERY)}
                    self._confirm_missing()
                    timestamp = current_time.isoformat()
                    # 4. 새로 생기거나 바뀐 객체와 이전 실패·지금 있는 finding 경로 읽기
                    db.execute(CREATE_WORK_QUERY)
                    db.execute(INSERT_CHANGED_WORK_QUERY)
                    db.executemany(INSERT_EXTRA_WORK_QUERY, (
                        (key,) for key in (self.failed_keys | self._current_finding_keys) - self.confirmed_missing_keys
                        if self._selected(key)
                    ))
                    self.skipped_unchanged = db.execute(COUNT_UNCHANGED_QUERY).fetchone()[0]
                    cursor = db.execute(SELECT_WORK_QUERY)
                    while batch := cursor.fetchmany(_BATCH):
                        self._check_time()
                        revisions = dict(batch)
                        child = S3Collector(
                            self.client, self.bucket, keys=list(revisions), region=self.region,
                            account_id=self.account_id, excluded_prefixes=self.excluded_prefixes,
                            partition=self.partition,
                            max_object_bytes=self.max_object_bytes, request_budget=self.request_budget,
                        )
                        self._active_child = child
                        try:
                            for obj in child.collect():
                                self._check_time()
                                if self._selected(obj.resource.location):
                                    obj.resource.metadata["inventory_revision"] = revisions[obj.resource.location]
                                    obj.resource.metadata["inventory_timestamp"] = timestamp
                                    self.failed_keys.discard(obj.resource.location)
                                    yield obj
                        finally:
                            self._source_requests += child.requests
                            self.failed_objects += child.failed_objects
                            self.skipped_archived += child.skipped_archived
                            self.failed_keys.update(child.failed_keys)
                            # GET의 404(보고서 뒤에 지워짐)는 정확한 제거이며 이 실행의 결과와 함께 정리한다
                            self.confirmed_missing_keys.update(child.confirmed_missing_keys)
                            self._active_child = None
                except sqlite3.OperationalError as exc:
                    code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
                    if code == sqlite3.SQLITE_FULL:
                        raise CollectorError("INVENTORY_SQLITE_LIMIT") from None
                    if code == sqlite3.SQLITE_INTERRUPT:
                        self._check_time()
                    raise
                finally:
                    db.close()
            self._check_time()  # 빈 결과와 마지막 묶음도 성공을 기록하기 직전에 확인한다.
            self.manifest_timestamp = timestamp
            self.inventory_complete = True
        except (CollectorError, RequestBudgetExceeded):
            raise
        except Exception as exc:
            logger.warning("collect: operation could not complete", exc_info=True, extra=STACK_ONLY)
            raise CollectorError("INVENTORY_INVALID_REPORT", error_code(exc)) from None

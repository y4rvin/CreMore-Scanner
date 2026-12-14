"""
S3 인벤토리 보고서로 버킷 전체 나열을 키 구간 조각으로 나눌 경계 찾기

보고서는 경계 몇 개를 고르는 데만 쓴다. 읽는 객체는 늘 나열이 정한다: 조각은 (앞 경계, 뒤 경계] 구간이고 첫 조각은 처음부터,
마지막 조각은 끝까지라 구간들의 합이 키 공간 전체다. 그래서 보고서가 늦거나 경계 키가 지워져도 같은 객체를 읽는다.

1. 버킷의 인벤토리 설정(ListBucketInventoryConfigurations — s3:GetInventoryConfiguration) 가운데 켜진 CSV 설정
2. 그 설정의 최신 보고서 <대상 접두어>/<원본 버킷>/<설정 ID>/<YYYY-MM-DDTHH-MMZ>/manifest.json
   (https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-inventory-location.html)
3. 데이터 파일 몇 개의 앞부분 키를 표본으로 읽어 분위수를 경계로(조각 수는 보고서 압축 크기로 어림)
4. 보고서가 없으면 나열 쪽(1,000개)을 예산 안에서 읽어 AWS_S3_KEY_RANGE_LISTING_PART_KEYS개마다 경계를 둔다. 객체가 그보다
   적으면 나누지 않는다

권한이 없거나 나열도 읽지 못하면 경계 없음 — 지금처럼 나열 하나로 읽는다(막지 않는다).

한계: 표본은 데이터 파일마다 앞부분만이라 경계가 고르지 않을 수 있다(읽는 객체는 같고 빨라지는 정도만 다르다).
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import math
import re
from urllib.parse import unquote

from cremore.config import (
    AWS_S3_INVENTORY_MANIFEST_MAX_BYTES,
    AWS_S3_KEY_RANGE_LISTING_PART_KEYS,
    AWS_S3_KEY_RANGE_MAX_PARTS,
    AWS_S3_KEY_RANGE_REPORT_BYTES_PER_PART,
    AWS_S3_KEY_RANGE_SAMPLE_FILES,
    AWS_S3_KEY_RANGE_SAMPLE_ROWS,
)
from cremore.engine.collector.collector_base_engine import CollectorError
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}-\d{2}Z/")
_MAX_PAGES = 50  # 설정 목록·보고서 날짜 목록의 쪽 상한(매일 보고서 수십 년치)


def boundaries(client, bucket: str, budget) -> list[str]:
    """
    버킷 전체 나열을 나눌 경계 키(정렬, 겹침 없음). 경계 k개는 조각 k+1개

    Args:
        client: 읽기 전용 S3 client (계정 세션)
        bucket: 원본 버킷
        budget: 요청마다 하나씩 쓰는 요청 예산

    Returns:
        list[str]: 경계 키, 보고서도 없고 나열로도 나눌 만큼 크지 않거나 읽지 못하면 빈 목록
    """
    try:
        try:
            for config in _configurations(client, bucket, budget):
                found = _from_report(client, bucket, config, budget)
                if found is not None:
                    return found
        except CollectorError:
            raise
        except Exception:  # 권한 없음·보고서 없음·모양이 다름: 나열 쪽으로 나눈다
            logger.debug("boundaries: inventory report unavailable", exc_info=True, extra=STACK_ONLY)
        return from_listing(client, bucket, budget)
    except CollectorError as exc:
        if not exc.code.startswith("BUDGET_"):
            raise
        logger.debug("boundaries: request budget ran out", exc_info=True, extra=STACK_ONLY)
    except Exception:  # 권한 없음·보고서 없음·모양이 다름: 나열 하나로 읽는다
        logger.debug("boundaries: inventory report unavailable", exc_info=True, extra=STACK_ONLY)
    return []


def from_listing(client, bucket: str, budget, *, part_keys: int = AWS_S3_KEY_RANGE_LISTING_PART_KEYS) -> list[str]:
    """
    나열 쪽을 읽으며 part_keys개마다 그 키를 경계로(조각은 (앞 경계, 뒤 경계] — 첫 조각은 처음부터, 마지막은 끝까지라 합이 전체)

    예산이 다하면 그때까지의 경계로 멈춘다(마지막 조각이 나머지 전부). 객체가 part_keys개 이하면 나누지 않는다.

    Args:
        client: 읽기 전용 S3 client
        bucket: 버킷
        budget: 요청마다 하나씩 쓰는 요청 예산
        part_keys: 조각 하나의 키 수

    Returns:
        list[str]: 경계 키(정렬, 최대 AWS_S3_KEY_RANGE_MAX_PARTS - 1개)
    """
    found, seen, token = [], 0, None
    try:
        while len(found) < AWS_S3_KEY_RANGE_MAX_PARTS - 1:
            budget.consume()
            page = client.list_objects_v2(Bucket=bucket, **({"ContinuationToken": token} if token else {}))
            for obj in page.get("Contents", []):
                seen += 1
                if seen % part_keys == 0 and len(found) < AWS_S3_KEY_RANGE_MAX_PARTS - 1:
                    found.append(obj["Key"])
            token = page.get("NextContinuationToken")
            if not page.get("IsTruncated") or not token:
                # 끝까지 읽었다: 마지막 키가 경계면 뒤 조각이 비므로 뺀다
                return found[:-1] if found and seen % part_keys == 0 else found
    except CollectorError as exc:
        if not exc.code.startswith("BUDGET_"):
            raise
        logger.debug("from_listing: request budget ran out", exc_info=True, extra=STACK_ONLY)
    return found


def quantiles(keys, parts: int) -> list[str]:
    """
    표본 키의 분위수 경계(겹침 없이 정렬)

    Examples:
        quantiles(["a", "b", "c", "d"], 2) -> ["c"]
        quantiles(["a"], 4) -> []
    """
    keys = sorted(set(keys))
    parts = min(parts, len(keys))
    return list(dict.fromkeys(keys[(i * len(keys)) // parts] for i in range(1, parts))) if parts > 1 else []


def _configurations(client, bucket, budget):
    """켜진 CSV·현재 판 설정(필터 없는 것과 매일 만드는 것 먼저)"""
    found, token = [], None
    for _ in range(_MAX_PAGES):
        budget.consume()
        page = client.list_bucket_inventory_configurations(Bucket=bucket, **({"ContinuationToken": token} if token else {}))
        found += [c for c in page.get("InventoryConfigurationList") or [] if isinstance(c, dict)]
        token = page.get("NextContinuationToken") if page.get("IsTruncated") else None
        if not token:
            break
    usable = [c for c in found if c.get("IsEnabled") is True and c.get("IncludedObjectVersions") == "Current"
              and ((c.get("Destination") or {}).get("S3BucketDestination") or {}).get("Format") == "CSV"
              and isinstance(c.get("Id"), str) and c["Id"]]
    return sorted(usable, key=lambda c: (bool(c.get("Filter")), (c.get("Schedule") or {}).get("Frequency") != "Daily", c["Id"]))


def _from_report(client, bucket, config, budget):
    """설정 하나의 최신 보고서에서 경계(보고서를 쓸 수 없으면 None)"""
    destination = config["Destination"]["S3BucketDestination"]
    target = str(destination.get("Bucket") or "").rsplit(":", 1)[-1]
    root = "/".join(part for part in (str(destination.get("Prefix") or "").strip("/"), bucket, config["Id"]) if part) + "/"
    stamps, token = [], None
    for _ in range(_MAX_PAGES):
        budget.consume()
        page = client.list_objects_v2(Bucket=target, Prefix=root, Delimiter="/", **({"ContinuationToken": token} if token else {}))
        stamps += [p["Prefix"] for p in page.get("CommonPrefixes") or []
                   if isinstance(p, dict) and _STAMP.fullmatch(str(p.get("Prefix", ""))[len(root):])]
        token = page.get("NextContinuationToken") if page.get("IsTruncated") else None
        if not token:
            break
    if not stamps:
        return None
    budget.consume()
    response = client.get_object(Bucket=target, Key=max(stamps) + "manifest.json")
    try:
        manifest = json.loads(response["Body"].read(AWS_S3_INVENTORY_MANIFEST_MAX_BYTES + 1))
    finally:
        response["Body"].close()
    schema = [part.strip() for part in str(manifest.get("fileSchema", "")).split(",")]
    files = [f for f in manifest.get("files") or [] if isinstance(f, dict) and isinstance(f.get("size"), int)
             and str(f.get("key", "")).startswith(root) and str(f["key"]).endswith((".csv", ".csv.gz"))]
    if manifest.get("fileFormat") != "CSV" or "Key" not in schema or not files:
        return None
    parts = min(AWS_S3_KEY_RANGE_MAX_PARTS, max(1, math.ceil(sum(f["size"] for f in files) / AWS_S3_KEY_RANGE_REPORT_BYTES_PER_PART)))
    if parts == 1:
        return []
    step = max(1, len(files) // AWS_S3_KEY_RANGE_SAMPLE_FILES)
    keys = []
    for item in files[::step][:AWS_S3_KEY_RANGE_SAMPLE_FILES]:
        keys += _sample(client, target, item["key"], schema.index("Key"), budget)
    return quantiles(keys, parts)


def _sample(client, target, key, column, budget):
    """데이터 파일 하나의 앞부분 키(URL 인코딩을 푼다)"""
    budget.consume()
    body = client.get_object(Bucket=target, Key=key)["Body"]
    try:
        raw = io.BufferedReader(body) if hasattr(body, "readinto") else io.BytesIO(body.read())
        stream = gzip.GzipFile(fileobj=raw, mode="rb") if key.endswith(".gz") else raw
        out = []
        for row in csv.reader(io.TextIOWrapper(stream, encoding="utf-8", newline="")):
            if len(row) > column and row[column]:
                out.append(unquote(row[column]))
            if len(out) >= AWS_S3_KEY_RANGE_SAMPLE_ROWS:
                break
        return out
    finally:
        body.close()

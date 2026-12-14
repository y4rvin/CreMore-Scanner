"""승인한 조직 trail의 계정·리전별 로그를 읽고 이전 관리 이벤트를 Event History로 보완한다."""

from __future__ import annotations

import gzip
import io
import json
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

from cremore.config import AWS_CLOUDTRAIL_REGION_CONCURRENCY
from cremore.engine.aws import cloudtrail_history_sync as history
from cremore.engine.aws.cloudtrail_usage_sync import _read_body, event_observations
from cremore.engine.coverage.coverage_model import MAX_BATCH

DAY = timedelta(days=1)
FILE_LIMIT = 50 * 1024 * 1024
_FILE = re.compile(r"(\d{4}/\d{2}/\d{2})/[^/]+\.json(?:\.gz)?$")


def _directory(prefix, account, region):
    return f"{prefix.rstrip('/')}/{account}/CloudTrail/{region}/"


def check_trail_access(client, bucket, prefix, account, region):
    """목록과, 파일이 있으면 그 파일 한 바이트로 버킷·KMS의 실제 읽기 권한을 확인한다."""
    directory = _directory(prefix, account, region)
    result = client.list_objects_v2(Bucket=bucket, Prefix=directory, MaxKeys=1)
    for obj in result.get("Contents", []):
        key = obj["Key"]
        if key.startswith(directory) and _FILE.fullmatch(key[len(directory):]):
            response = client.get_object(Bucket=bucket, Key=key, Range="bytes=0-0")
            try:
                response["Body"].read(1)
            finally:
                response["Body"].close()


def prepare(state, spec, now, *, new_job):
    """완료한 다음 회차는 하루 겹쳐 갱신하고, 미완료 회차는 저장한 파일과 페이지부터 재개한다."""
    if "trail_round" in state:
        for row in state["regions"].values():
            if new_job:
                for name in ("recent", "backfill"):
                    if row[name]["failed"]:
                        row[name].update(done=False, failed=False, reasons=[])
        if not new_job or not all(
                row[name]["done"] for row in state["regions"].values() for name in ("recent", "backfill")):
            return
        end = now.astimezone(UTC)
        start = end - timedelta(days=spec.window_days)
        since = max(start, datetime.fromisoformat(state["window_end"]) - DAY)
        state.update(window_start=start.isoformat(), window_end=end.isoformat())
    else:
        end = datetime.fromisoformat(state["window_end"])
        since = datetime.fromisoformat(state["window_start"])
    window_start_day = state["window_start"][:10]
    state["trail_round"] = since.isoformat()
    for row in state["regions"].values():
        row.update(recent=history._window(since, end), backfill=history._window(since, since),
                   trail_after="", trail_first=None, trail_finished=False)
        row["trail_issue_days"] = {reason: day for reason, day in row.get("trail_issue_days", {}).items()
                                   if day >= window_start_day}
        row["recent"]["reasons"] = sorted(row["trail_issue_days"])
    history._summarize(state)


def _fetch(client, bucket, obj, fingerprint_tokens):
    """I/O 스레드는 지정된 파일만 받고 제한된 크기의 이벤트를 돌려준다. 저장과 승인 확인은 조정자가 한다."""
    if type(obj.get("Size")) is not int or not 0 <= obj["Size"] <= FILE_LIMIT:
        return [], "LOG_SIZE_LIMIT"
    response = client.get_object(Bucket=bucket, Key=obj["Key"])
    try:
        raw = _read_body(response["Body"], FILE_LIMIT, lambda: None)
    except ValueError as exc:
        if exc.args == ("LOG_SIZE_LIMIT",):
            return [], "LOG_SIZE_LIMIT"
        raise
    # 네트워크 읽기 오류는 진행 위치를 옮기지 않고 재시도한다. 여기서부터는 받은 파일의 형식 오류다.
    try:
        # 이전 설치의 확장과, 별도 승인된 세션 지문 계산은 기존 메모리 내 파서를 사용한다.
        if not fingerprint_tokens:
            try:
                from cremore_scan import cloudtrail_records
            except ImportError:
                cloudtrail_records = None
            if cloudtrail_records:
                return json.loads(cloudtrail_records(raw, obj["Key"].endswith(".gz"))), None
        if obj["Key"].endswith(".gz"):
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                raw = stream.read(FILE_LIMIT + 1)
        if len(raw) > FILE_LIMIT:
            return [], "LOG_SIZE_LIMIT"
        records = json.loads(raw)["Records"]
        if not isinstance(records, list):
            return [], "CLOUDTRAIL_LOG_READ_FAILED"
        return records, None
    except (ValueError, OSError, EOFError, TypeError, KeyError, RecursionError) as exc:
        return [], "LOG_SIZE_LIMIT" if exc.args == ("LOG_SIZE_LIMIT",) else "CLOUDTRAIL_LOG_READ_FAILED"


def _finish_listing(state, region, since, end):
    row = state["regions"][region]
    first = datetime.fromisoformat(row["trail_first"]) if row["trail_first"] else end
    if row["trail_first"]:
        # 다음 회차에 S3의 시작일을 다시 오늘로 밀면 매번 Event History를 재조회하게 된다.
        first = min(first, datetime.fromisoformat(row.get("trail_cutover") or row["trail_first"]))
        row["trail_cutover"] = first.isoformat()
    start = max(since, first)
    row["recent"]["start"] = start.isoformat()
    history._complete_window(row, "recent")
    row["backfill"] = history._window(since, max(since, min(end, first + DAY)))
    row["trail_finished"] = True


def collect_trail_page(spec, state, s3_factory, *, checkpoint, save, fingerprint_key, request_budget=None):
    """리전 하나의 파일을 제한된 수만 병렬로 읽고 파일마다 재개 위치와 관측을 커밋한다."""
    regions = list(state["regions"])
    for offset in range(len(regions)):
        index = (state["next_region"] + offset) % len(regions)
        region = regions[index]
        if not state["regions"][region]["trail_finished"]:
            break
    else:
        return None
    state["next_region"] = (index + 1) % len(regions)
    row = state["regions"][region]
    since = datetime.fromisoformat(state["trail_round"])
    end = datetime.fromisoformat(state["window_end"])
    directory = _directory(spec.trail_prefixes[0], spec.account_id, region)
    after = row["trail_after"] or directory + since.strftime("%Y/%m/%d/")
    budget = spec.max_requests if request_budget is None else request_budget
    if budget < 2:
        return {"done": False, "status": state["status"], "reasons": state["reasons"]}
    width = min(AWS_CLOUDTRAIL_REGION_CONCURRENCY, spec.max_records, budget - 1)
    checkpoint()
    client = s3_factory(region)
    row["recent"]["requests"] += 1
    state["requests"] += 1
    page = client.list_objects_v2(Bucket=spec.trail_bucket, Prefix=directory, StartAfter=after, MaxKeys=width)
    objects = page.get("Contents", [])
    if (not isinstance(objects, list) or len(objects) > width or page.get("IsTruncated") and not objects):
        raise ValueError("CLOUDTRAIL_LOG_LIST_MALFORMED")
    entries = []
    finished = not page.get("IsTruncated")
    for obj in objects:
        key = obj.get("Key") if isinstance(obj, dict) else None
        if not isinstance(key, str) or not key.startswith(directory) or key <= after:
            raise ValueError("CLOUDTRAIL_LOG_OUTSIDE_SCOPE")
        after = key
        match = _FILE.fullmatch(key[len(directory):])
        if match:
            day = datetime.strptime(match[1], "%Y/%m/%d").replace(tzinfo=UTC)
            if day > end:
                finished = True
                break
            entries.append((obj, day))
    with ThreadPoolExecutor(max_workers=width) as pool:
        jobs = []
        for obj, day in entries:
            checkpoint()
            jobs.append((obj["Key"], day, pool.submit(_fetch, client, spec.trail_bucket, obj, spec.cloudtrail_session_token_fingerprints)))
        for key, day, job in jobs:
            records, reason = job.result()
            checkpoint()
            row = state["regions"][region]
            reasons = set()
            if spec.cloudtrail_session_token_fingerprints and (not fingerprint_key or len(fingerprint_key) < 32):
                reasons.add("FINGERPRINT_KEY_REQUIRED")
                fingerprint_key = None
            if reason:
                reasons.add(reason)
            items = []
            for position, record in enumerate(records):
                if position % MAX_BATCH == 0:
                    checkpoint()
                if isinstance(record, dict) and record.get("awsRegion", region) != region:
                    reasons.add("CLOUDTRAIL_LOG_OUTSIDE_SCOPE")
                    continue
                try:
                    items.extend(event_observations(record, spec, region=region, source="TRAIL_S3",
                        event_id="", start=datetime.fromisoformat(state["window_start"]), end=end,
                        fingerprint_key=fingerprint_key, reasons=reasons))
                except (TypeError, ValueError, RecursionError):
                    reasons.add("EVENT_METADATA_MALFORMED")
                if len(items) >= MAX_BATCH:
                    checkpoint()
                    save(items[:MAX_BATCH], state)
                    items = items[MAX_BATCH:]
            row = state["regions"][region]
            if not row["trail_first"] and not reason:
                row["trail_first"] = day.isoformat()
            row["trail_after"] = key
            state["events_read"] += len(records)
            state["requests"] += 1
            row["recent"]["requests"] += 1
            row["recent"]["events_read"] += len(records)
            issue_days = row["trail_issue_days"]
            for code in reasons:
                issue_days[code] = max(issue_days.get(code, ""), day.date().isoformat())
            row["recent"]["reasons"] = sorted(issue_days)
            state["last_committed_at"] = datetime.now(UTC).isoformat()
            history._summarize(state)
            save(items, state)
    if finished:
        _finish_listing(state, region, since, end)
    elif objects:
        state["regions"][region]["trail_after"] = after
    history._summarize(state)
    save([], state)
    return {"done": False, "status": state["status"], "reasons": state["reasons"]}

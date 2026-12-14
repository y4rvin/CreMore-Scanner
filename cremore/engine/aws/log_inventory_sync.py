"""
승인한 기존 로그 원본에 대한 고정된 공개 필드 조회(세션 대장이 아니다)

1. 원본 확인: 리소스 ARN 모양, 기간(window_days), 원본에 맞는 client
2. 조회
    2-1. Athena: 새로 실행하지 않는다. 운영자가 이미 끝낸 SELECT가 고정 쿼리와 똑같을 때만 그 결과를 읽는다
    2-2. CloudTrail Lake·CloudWatch Logs: 고정 쿼리를 시작하고 끝날 때까지(횟수·시간 한도 안) 기다린다
3. 결과 행마다 허용된 열만 이벤트 모양으로 되돌려 event_observations로 관측을 만든다

스칼라 신원·시각 필드만 고르며, 쪽·호출마다 승인을 다시 확인한다.
"""
from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from time import monotonic, sleep

from cremore.config import AWS_LOG_QUERY_MAX_POLLS as MAX_POLLS
from cremore.config import AWS_LOG_QUERY_MAX_SECONDS as MAX_SECONDS
from cremore.config import (
    AWS_LOG_QUERY_PAGE_SIZE,
    AWS_LOG_QUERY_POLL_SECONDS,
)
from cremore.engine.aws.cloudtrail_usage_sync import event_observations
from cremore.engine.coverage.collection_budget_engine import CollectionLimitError

OPERATIONS = {"log_queries": "COLLECT_LOG_QUERIES"}
SERVICES = {"log_queries": "cloudtrail"}
# 스칼라 신원·시각 사실만 고른다. 요청·응답 JSON 전체나 비밀이 담긴 열은 고르지 않는다
FIELDS = {
    "event_id": "eventID", "event_time": "eventTime", "event_name": "eventName", "event_source": "eventSource",
    "event_region": "awsRegion", "recipient": "recipientAccountId", "category": "eventCategory", "error": "errorCode",
    "caller_key": "userIdentity.accessKeyId", "caller_arn": "userIdentity.arn",
    "issuer_arn": "userIdentity.sessionContext.sessionIssuer.arn",
    "creation": "userIdentity.sessionContext.attributes.creationDate",
    "issued_key": "responseElements.credentials.accessKeyId", "expiration": "responseElements.credentials.expiration",
    "created_key": "responseElements.accessKey.accessKeyId", "assumed_arn": "responseElements.assumedRoleUser.arn",
    "federated_arn": "responseElements.federatedUser.arn", "role_arn": "requestParameters.roleArn",
    "session_name": "requestParameters.roleSessionName", "source_identity": "responseElements.sourceIdentity",
}


def _literal(text):
    """SQL 문자열 리터럴(작은따옴표를 겹쳐 이스케이프)"""
    return "'" + text.replace("'", "''") + "'"


def _expression(path, kind):
    """필드 경로의 SQL 식(요청·응답 필드는 Athena면 json_extract_scalar, Lake면 element_at)"""
    root, _, rest = path.partition(".")
    if root not in {"requestParameters", "responseElements"}:
        return path
    if kind == "ATHENA":
        return f"json_extract_scalar({root}, '$.{rest}')"
    member, _, nested = rest.partition(".")
    value = f"element_at({root}, '{member}')"
    return f"json_extract_scalar({value}, '$.{nested}')" if nested else value


def _projection(kind):
    """고정 공개 필드를 SELECT 목록으로 (원본 종류마다 필드 경로 식이 다름)"""
    return ", ".join(f"{_expression(path, kind)} AS {alias}" for alias, path in FIELDS.items())


def _sql(spec, source, start, end, limit):
    """고정 공개 필드 SELECT(이 계정·리전·기간·행 수로 제한)"""
    if source.kind == "ATHENA":
        if not all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", part) for part in (source.database, source.table)):
            raise ValueError("INVALID_QUERY_TABLE")
        table = f'"{source.database}"."{source.table}"'
        time_field = "from_iso8601_timestamp(eventTime)"
        def time_value(stamp):
            return f"from_iso8601_timestamp({_literal(stamp.isoformat())})"
    else:
        table = source.resource_arn.rsplit("/", 1)[-1]
        if not re.fullmatch(r"[a-f0-9-]{36}", table):
            raise ValueError("INVALID_EVENT_DATA_STORE")
        time_field = "eventTime"
        def time_value(stamp):
            return _literal(stamp.strftime("%Y-%m-%d %H:%M:%S"))
    regions = ", ".join(_literal(region) for region in spec.regions)
    return (f"SELECT {_projection(source.kind)} FROM {table} WHERE recipientAccountId = {_literal(spec.account_id)}"
            f" AND awsRegion IN ({regions}) AND {time_field} >= {time_value(start)}"
            f" AND {time_field} <= {time_value(end)} LIMIT {limit}")


def _poll(run, client, source, query_id, deadline):
    """쿼리가 끝날 때까지 확인(MAX_POLLS·시간 한도 안, 매번 승인 확인)"""
    lake = source.kind == "CLOUDTRAIL_LAKE"
    for attempt in range(MAX_POLLS):
        run.check()
        if monotonic() >= deadline:
            raise CollectionLimitError("LOG_QUERY_TIME_LIMIT")
        if not run.approved(source.resource_arn):
            raise ValueError("QUERY_SCOPE_CHANGED")
        response = run.call(client.get_query_results, **({"QueryId": query_id, "MaxQueryResults": AWS_LOG_QUERY_PAGE_SIZE,
                    "EventDataStoreOwnerAccountId": run.account} if lake else {"queryId": query_id}))
        status = response.get("QueryStatus" if lake else "status")
        if status == ("FINISHED" if lake else "Complete"):
            return response
        if status not in ({"QUEUED", "RUNNING"} if lake else {"Scheduled", "Running"}):
            raise ValueError("LOG_QUERY_FAILED")
        if attempt + 1 < MAX_POLLS:
            sleep(AWS_LOG_QUERY_POLL_SECONDS)
    raise CollectionLimitError("LOG_QUERY_POLL_LIMIT")


def _pairs(row, kind):
    """결과 행을 허용된 열 이름 -> 값으로 바꿈(모르는 열·중복 열은 거절, @ptr는 건너뜀)"""
    if not isinstance(row, list) or len(row) > len(FIELDS) + 1:
        raise ValueError("INVALID_QUERY_ROW")
    values = {}
    for cell in row:
        if not isinstance(cell, dict):
            raise TypeError("INVALID_QUERY_CELL")
        pairs = [(cell.get("field"), cell.get("value"))] if kind == "CLOUDWATCH_LOGS" else cell.items()
        for name, value in pairs:
            if name == "@ptr":
                continue
            if name not in FIELDS or name in values:
                raise ValueError("UNAPPROVED_QUERY_COLUMN")
            values[name] = value
    return values


def _observe(run, source, query_id, values, region, start, end):
    """허용된 값을 이벤트 레코드 모양으로 되돌려 관측으로 추가(행 크기 한도 안)"""
    size = 0
    record = {}
    for alias, value in values.items():
        if alias not in FIELDS or value is not None and not isinstance(value, str):
            raise ValueError("INVALID_QUERY_VALUE")
        if not value:
            continue
        size += len(value.encode("utf-8"))
        if size > min(run.spec.max_value_bytes, 16384) or len(value) > 2048:
            raise ValueError("QUERY_ROW_SIZE_LIMIT")
        if alias == "event_time" and source.kind == "CLOUDTRAIL_LAKE":
            stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))  # noqa: FURB162
            value = (stamp.replace(tzinfo=UTC) if stamp.tzinfo is None else stamp).isoformat()
        parts = FIELDS[alias].split(".")
        node = record
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = value
    for item in event_observations(record, run.spec, event_id=values.get("event_id", ""), region=region,
                                   source=source.kind, start=start, end=end):
        item.reference = source.kind.lower() + "/" + item.session.event_id
        item.session.source_arn = source.resource_arn
        item.session.query_id = query_id
        run.check()
        before = len(run.out.items)
        run.out.add(item)
        run.op.records += len(run.out.items) - before


def _athena(run, client, source, region, start, end, limit, deadline):
    """운영자가 끝낸 Athena SELECT가 고정 쿼리와 똑같을 때만 그 결과를 읽음(새 실행·S3 쓰기 없음)"""
    if not run.approved(source.resource_arn):
        raise ValueError("QUERY_SCOPE_CHANGED")
    execution = run.call(client.get_query_execution, QueryExecutionId=source.query_id)["QueryExecution"]
    if (execution.get("QueryExecutionId") != source.query_id or execution.get("WorkGroup") != source.resource_arn.rsplit("/", 1)[-1]
            or execution.get("Status", {}).get("State") != "SUCCEEDED"
            or execution.get("ResultConfiguration", {}).get("OutputLocation") != source.output_uri
            or execution.get("StatementType") != "DML" or execution.get("SubstatementType") != "SELECT"):
        raise ValueError("ATHENA_QUERY_SCOPE_MISMATCH")
    query = execution.get("Query", "")
    if not isinstance(query, str) or len(query) > 10000:
        raise ValueError("ATHENA_QUERY_SIZE_LIMIT")
    # 고정 projection·문법과 전부 같고, 이미 끝난 기간이 이 실행의 승인 범위 안일 때만 받는다
    windows = re.findall(r"eventTime\) (?:>=|<=) from_iso8601_timestamp\('([^']{1,40})'\)", query)
    if len(windows) != 2:
        raise ValueError("ATHENA_QUERY_NOT_ALLOWLISTED")
    query_start, query_end = (datetime.fromisoformat(value) for value in windows)
    if (query_start.tzinfo is None or query_end.tzinfo is None or not start <= query_start <= query_end <= end
            or query != _sql(run.spec, source, query_start, query_end, limit)):
        raise ValueError("ATHENA_QUERY_NOT_ALLOWLISTED")
    token, seen, count = None, set(), 0
    while True:
        run.check()
        if monotonic() >= deadline:
            raise CollectionLimitError("LOG_QUERY_TIME_LIMIT")
        if not run.approved(source.resource_arn):
            raise ValueError("QUERY_SCOPE_CHANGED")
        response = run.call(client.get_query_results, QueryExecutionId=source.query_id, MaxResults=AWS_LOG_QUERY_PAGE_SIZE,
                            **({"NextToken": token} if token else {}))
        result = response["ResultSet"]
        columns = [column["Name"] for column in result["ResultSetMetadata"]["ColumnInfo"]]
        if columns != list(FIELDS):
            raise ValueError("UNAPPROVED_QUERY_COLUMNS")
        rows = result["Rows"]
        if not isinstance(rows, list) or len(rows) > AWS_LOG_QUERY_PAGE_SIZE:
            raise ValueError("QUERY_PAGE_SIZE_LIMIT")
        for row in rows:
            cells = row["Data"]
            if len(cells) != len(columns):
                raise ValueError("INVALID_QUERY_ROW")
            values = [cell.get("VarCharValue", "") for cell in cells]
            if not token and count == 0 and values == columns:
                continue
            count += 1
            if count > limit:
                raise CollectionLimitError("LOG_QUERY_ROW_LIMIT")
            run.row(_observe, run, source, source.query_id, dict(zip(columns, values, strict=True)),
                    region, query_start, query_end)
        token = response.get("NextToken")
        if not token:
            break
        if not isinstance(token, str) or len(token) > 1024 or token in seen:
            raise ValueError("QUERY_PAGINATION_INVALID")
        seen.add(token)
    if count >= limit:
        run.op.fail(run.out, "LOG_QUERY_ROW_LIMIT")


def _source(run, source, region, now):
    """로그 원본 하나의 조회"""
    # 1. 원본 확인
    resource = source.resource_arn.split(":", 5)[5]
    pattern = {"CLOUDTRAIL_LAKE": r"eventdatastore/[a-f0-9-]{36}",
               "CLOUDWATCH_LOGS": r"log-group:[A-Za-z0-9_./#-]{1,512}",
               "ATHENA": r"workgroup/[A-Za-z0-9._-]{1,128}"}[source.kind]
    if not re.fullmatch(pattern, resource):
        raise ValueError("INVALID_LOG_SOURCE_RESOURCE")
    end = datetime.fromisoformat(now) if isinstance(now, str) else now
    if end.tzinfo is None:
        raise ValueError("QUERY_TIMEZONE_REQUIRED")
    end = end.astimezone(UTC).replace(microsecond=0)
    start = end - timedelta(days=run.spec.window_days)
    limit = min(run.spec.max_records, AWS_LOG_QUERY_PAGE_SIZE)
    service = {"CLOUDTRAIL_LAKE": "cloudtrail", "CLOUDWATCH_LOGS": "logs", "ATHENA": "athena"}[source.kind]
    client = run.client_for(service, region)
    deadline = monotonic() + MAX_SECONDS
    # 2-1. Athena는 이미 끝난 결과만
    if source.kind == "ATHENA":
        _athena(run, client, source, region, start, end, limit, deadline)
        return
    # 2-2. CloudTrail Lake·CloudWatch Logs 쿼리 시작과 대기
    if not run.approved(source.resource_arn):
        raise ValueError("QUERY_SCOPE_CHANGED")
    lake = source.kind == "CLOUDTRAIL_LAKE"
    if lake:
        response = run.call(client.start_query, QueryStatement=_sql(run.spec, source, start, end, limit),
                            EventDataStoreOwnerAccountId=run.account)
        if response.get("EventDataStoreOwnerAccountId", run.account) != run.account:
            raise ValueError("QUERY_ACCOUNT_MISMATCH")
        query_id = response["QueryId"]
    else:
        projection = ", ".join(f"{path} as {alias}" for alias, path in FIELDS.items())
        regions = ", ".join(_literal(value) for value in run.spec.regions)
        query = (f"fields {projection} | filter recipientAccountId = {_literal(run.account)}"
                 f" and awsRegion in [{regions}] | limit {limit}")
        query_id = run.call(client.start_query, logGroupIdentifiers=[source.resource_arn],
                            startTime=int(start.timestamp()), endTime=int(end.timestamp()), queryString=query,
                            limit=limit)["queryId"]
    if not isinstance(query_id, str) or not re.fullmatch(r"[A-Za-z0-9-]{1,128}", query_id):
        raise ValueError("INVALID_QUERY_ID")
    response = _poll(run, client, source, query_id, deadline)
    # 3. 결과 행마다 관측
    count, seen = 0, set()
    while True:
        rows = response.get("QueryResultRows" if lake else "results")
        if not isinstance(rows, list) or len(rows) > AWS_LOG_QUERY_PAGE_SIZE:
            raise ValueError("QUERY_PAGE_SIZE_LIMIT")
        for row in rows:
            run.check()
            if monotonic() >= deadline:
                raise CollectionLimitError("LOG_QUERY_TIME_LIMIT")
            count += 1
            if count > limit:
                raise CollectionLimitError("LOG_QUERY_ROW_LIMIT")
            run.row(lambda row=row: _observe(run, source, query_id, _pairs(row, source.kind), region, start, end))
        token = response.get("NextToken" if lake else "nextToken")
        if not token:
            break
        if not isinstance(token, str) or len(token) > 1024 or token in seen:
            raise ValueError("QUERY_PAGINATION_INVALID")
        seen.add(token)
        if not run.approved(source.resource_arn):
            raise ValueError("QUERY_SCOPE_CHANGED")
        response = run.call(client.get_query_results, **({"QueryId": query_id, "NextToken": token,
                    "MaxQueryResults": AWS_LOG_QUERY_PAGE_SIZE, "EventDataStoreOwnerAccountId": run.account} if lake
                    else {"queryId": query_id, "nextToken": token}))
        if response.get("QueryStatus" if lake else "status") != ("FINISHED" if lake else "Complete"):
            raise ValueError("QUERY_RESULTS_NOT_COMPLETE")
    if count >= limit:
        run.op.fail(run.out, "LOG_QUERY_ROW_LIMIT")


def _collect(run, client, region, now):
    """이 리전의 승인한 로그 원본마다 조회"""
    if "log_queries" not in run.spec.resource_inventories:
        return
    for source in run.spec.log_query_sources:
        if source.resource_arn.split(":", 5)[3] == region and run.approved(source.resource_arn):
            run.listing(lambda source=source: _source(run, source, region, now))


COLLECTORS = {"log_queries": _collect}

"""
제품 밖 GitHub 메타데이터 수집: 확인(check)·수집(collect)·내보내기(export)·연결 설정 받기(config)·제출(submit)

1. 운영자 PC에서 제품의 GitHub 어댑터를 그대로 돌린다(같은 작업 그래프·예산·체크포인트·레코드 계약). 그래서 모은 것은
   작업자가 저장했을 것과 같다
2. 실행 디렉터리에 records.jsonl·checkpoint.json(SaaS·클라우드 체크포인트와 그것이 덮는 레코드 수)·run.json을 남긴다
   (비밀은 쓰지 않는다)
3. ``export``는 고유 보기를 출력하고, ``config``는 연결의 spec과 계약을 받아 온다
4. ``submit``은 끝난 실행을 schema 2 수집기 API로 CreMore 연결에 보내고, 서버가 같은 레코드 검증을 다시 한다

별도 계약이 아니다: 자기만의 출력 형식이 없다. 비밀은 파일이나 환경변수에서 읽고 실행 디렉터리에 절대 쓰지 않는다.
SaaS·클라우드 digest는 제품의 지문 키가 필요하므로 여기서는 거절한다.

    python -m cremore.main_github_collector check --spec spec.json --app-id Iv23... --private-key-file app.pem
    python -m cremore.main_github_collector collect --spec spec.json --out run1 --private-key-file app.pem
    python -m cremore.main_github_collector export --out run1
    CREMORE_COLLECTOR_TOKEN=... python -m cremore.main_github_collector config --api-url https://cremore.example --connection-id <id> --output spec.json
    CREMORE_COLLECTOR_TOKEN=... python -m cremore.main_github_collector submit --spec spec.json --out run1 --api-url https://cremore.example
"""

from __future__ import annotations

import json
import time
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from pydantic import TypeAdapter

from cremore.config import (
    COLLECTOR_CLI_HTTP_TIMEOUT_SECONDS,
    GITHUB_COLLECTOR_BATCH_MAX_BYTES,
    GITHUB_COLLECTOR_BATCH_OVERHEAD_BYTES,
    GITHUB_COLLECTOR_RETRY_DEFAULT_SECONDS,
    collector_token,
)
from cremore.engine.coverage.coverage_model import MAX_BATCH, digest
from cremore.engine.coverage.metadata_model import (
    MetadataBatch,
    MetadataRecord,
)
from cremore.engine.github.app_auth_engine import (
    GitHubAppTokenSource,
)
from cremore.engine.github.collector_api_engine import requester as _api
from cremore.engine.github.collector_run_store import (
    CONFIG_KEYS,
    CliError,
    append_records,
    load_spec,
    local_secrets,
    prepare_directory,
    write_json,
)
from cremore.engine.github.collector_run_store import keep as _keep
from cremore.engine.github.collector_run_store import read_json as _read_json
from cremore.engine.github.collector_run_store import records as _records
from cremore.engine.github.host_engine import api_base, normalize_host
from cremore.engine.github.metadata import metadata_adapter_engine as adapter
from cremore.utils.http_client import create_client

TERMINAL = ("COMPLETE", "PARTIAL", "FAILED")
_RECORD = TypeAdapter(MetadataRecord)


def _now():
    """지금 UTC 시각 (초 단위 ISO 문자열)"""
    return datetime.now(UTC).replace(microsecond=0).isoformat()


# -- spec과 로컬 비밀 -----------------------------------------------------------------


def _online_identity(spec, secrets, *, client):
    """
    spec의 호스트에 App JWT로 GET /app 한 번 (``check --online``이 하는 유일한 요청)

    Args:
        spec: MetadataConnectionSpec
        secrets: local_secrets 결과
        client: HTTP 클라이언트

    Returns:
        dict: App의 id·slug·name·owner
    """
    # identity()는 App만 읽는다. 토큰 소스가 설치 ID를 요구하지만 여기서는 쓰지 않는다
    source = GitHubAppTokenSource(lambda: client, secrets["app_id"], secrets.get("installation_id") or "1",
                                  secrets["private_key"], base_url=api_base(normalize_host(spec.origin)),
                                  close_client=False)
    app = source.identity()
    return {key: app[key] for key in ("id", "slug", "name", "owner")}


# -- 실행 디렉터리 -----------------------------------------------------------------------


def collect(spec, secrets, directory, *, wait=True, sleep=time.sleep, transport=None, broker=None, now=None):
    """
    ``directory``에 수집한다 (체크포인트에서 이어 간다)

    레코드는 그것을 덮는 체크포인트를 바꾸기 전에 덧붙이고 디스크에 내려 쓴다. 그래서 중단돼도 쪽을 잃거나 두 번 담지
    않고 많아야 한 쪽을 다시 읽는다. 레코드에 인증 값이 보이면 PROVIDER_AUTH_VALUE_IN_METADATA로 멈춘다.

    Args:
        spec: MetadataConnectionSpec
        secrets: local_secrets 결과
        directory: 실행 디렉터리
        wait: 속도 제한에서 기다릴지 (False면 WAITING으로 돌려준다)
        sleep: 기다리는 함수
        transport: HTTP 전송 (선택)
        broker: 토큰 중개 (선택)
        now: 지금 시각 (선택)

    Returns:
        dict: run.json 내용 (COMPLETE·PARTIAL·FAILED, wait=False면 WAITING일 수도 있다)
    """
    directory = prepare_directory(directory)
    run = _read_json(directory / "run.json") or {}
    spec_digest = digest(spec.model_dump())
    if run.get("status") in TERMINAL:
        raise CliError("GITHUB_CLI_RUN_ALREADY_FINISHED")
    if run and run.get("spec_digest") != spec_digest:
        raise CliError("GITHUB_CLI_SPEC_CHANGED")
    run = {"request_id": str(uuid.uuid4()), "started_at": _now(), **run, "spec_digest": spec_digest}
    write_json(directory / "run.json", run)
    saved = _read_json(directory / "checkpoint.json") or {"provider": {}, "records": 0}
    committed = _keep(directory, saved["records"])
    secret_values = [value for slot, value in secrets.items() if slot not in ("app_id", "installation_id") and len(value) >= 8]
    while True:
        pages = adapter.collect_pages(spec, secrets=secrets, checkpoint=saved["provider"], check=lambda: None,
                                      read_records=(lambda: iter(committed)) if saved["provider"] else None,
                                      transport=transport, broker=broker, now=now)
        waiting = None
        for page in pages:
            rows = [json.loads(record.model_dump_json()) for record in page.records]
            encoded = json.dumps(rows)
            if any(value in encoded for value in secret_values):
                raise CliError("PROVIDER_AUTH_VALUE_IN_METADATA")
            append_records(directory, rows)
            committed.extend(rows)
            saved = {"provider": page.checkpoint, "records": len(committed)}
            write_json(directory / "checkpoint.json", saved)
            if page.status == "WAITING":
                waiting = page
                break
            if page.status in TERMINAL:
                run.update(status=page.status, reasons=page.reasons, finished_at=_now(), record_count=len(committed))
                run.pop("retry_after_seconds", None)
                write_json(directory / "run.json", run)
                return run
        if waiting is None:
            raise CliError("GITHUB_CLI_TERMINAL_REPORT_REQUIRED")
        pages.close()
        run.update(status="WAITING", reasons=waiting.reasons, retry_after_seconds=waiting.retry_after_seconds)
        write_json(directory / "run.json", run)
        if not wait:
            return run
        sleep(waiting.retry_after_seconds or GITHUB_COLLECTOR_RETRY_DEFAULT_SECONDS)


def export(directory):
    """
    실행 디렉터리의 고유 보기 (조직, Enterprise 인벤토리, 감사 로그 연결)

    Args:
        directory: 실행 디렉터리

    Returns:
        dict: 고유 보기 (체크포인트가 덮는 레코드만 쓴다)
    """
    saved = _read_json(Path(directory) / "checkpoint.json")
    if saved is None:
        raise CliError("GITHUB_CLI_RUN_NOT_FOUND")
    return adapter.native_snapshots(_records(directory, saved["records"]))


# -- 제품의 수집기 API ------------------------------------------------------------------


def config(api_url, connection_id, token, *, client):
    """
    연결의 spec(비밀 참조 없이)·판·인증 자리·계약을 받아 온다

    Args:
        api_url: CreMore API 주소 (예: 'https://cremore.example')
        connection_id: 수집 연결 ID
        token: 수집기 토큰 (CREMORE_COLLECTOR_TOKEN)
        client: HTTP 클라이언트

    Returns:
        dict: CONFIG_KEYS 중 응답에 있는 값
    """
    value = _api(api_url, connection_id, token, client)("GET")
    return {key: value[key] for key in CONFIG_KEYS if key in value}


def _batches(records):
    """레코드를 MAX_BATCH개·약 2 MB 이하 묶음으로 나눈다"""
    pending, size = [], GITHUB_COLLECTOR_BATCH_OVERHEAD_BYTES
    for record in records:
        count = len(record.model_dump_json().encode()) + 1
        if pending and (len(pending) == MAX_BATCH or size + count > GITHUB_COLLECTOR_BATCH_MAX_BYTES):
            yield pending
            pending, size = [], GITHUB_COLLECTOR_BATCH_OVERHEAD_BYTES
        pending.append(record)
        size += count
    if pending:
        yield pending


def submit(directory, spec_config, api_url, token, *, client, connection_id=None):
    """
    끝난 실행 디렉터리를 설정한 연결의 실행 하나로 보낸다 (시작 → 묶음들 → 종료)

    Args:
        directory: 실행 디렉터리
        spec_config: config가 저장한 설정 (contract·revision·connection_id 필수)
        api_url: CreMore API 주소
        token: 수집기 토큰
        client: HTTP 클라이언트
        connection_id: 보낼 연결 ID (없으면 spec_config의 것)

    Returns:
        dict: 서버의 종료 응답
    """
    directory = Path(directory)
    run = _read_json(directory / "run.json") or {}
    if run.get("status") not in TERMINAL:
        raise CliError("GITHUB_CLI_RUN_NOT_FINISHED")
    if not spec_config or not {"contract", "revision", "connection_id"} <= set(spec_config):
        raise CliError("GITHUB_CLI_SUBMIT_NEEDS_THE_CONNECTION_CONFIG")
    request = _api(api_url, connection_id or spec_config["connection_id"], token, client)
    records = [_RECORD.validate_python(row) for row in _records(directory, run["record_count"])]
    started = request("POST", "/runs", {"revision": spec_config["revision"], "request_id": run["request_id"],
                                        "contract": spec_config["contract"]})
    batches = list(_batches(records))
    for index, items in enumerate(batches):
        body = MetadataBatch(index=index, items=items).model_dump(mode="json")
        request("PUT", f"/runs/{started['id']}/batches", body)
    finished = request("POST", f"/runs/{started['id']}/finish", {
        "batch_count": len(batches), "item_count": len(records), "status": run["status"],
        "reasons": run.get("reasons") or []})
    run["submitted"] = {"run_id": started["id"], "status": finished.get("status"), "at": _now()}
    write_json(directory / "run.json", run)
    return finished


def check_command(spec_path, *, app_id=None, private_key_file=None, installation_id=None, audit_token_file=None,
                  online=False, client=None) -> dict:
    """
    check 명령: 명세와 App 키(spec이 감사 로그를 읽으면 감사 PAT까지)를 확인하고, online이면 GitHub에 App 신원을 물음

    Args:
        spec_path: 명세 JSON 파일
        app_id: App ID 또는 Client ID (없으면 GITHUB_APP_ID)
        private_key_file: App의 .pem 파일 (없으면 GITHUB_APP_PRIVATE_KEY_BASE64)
        installation_id: 설치 ID (선택)
        audit_token_file: 감사 로그 PAT 파일
        online: GitHub에 실제로 물어 볼지
        client: GitHub에 쓸 HTTP 클라이언트 (online일 때 필요)

    Returns:
        dict: ok·provider·mode·scopes(kind:id)·sources·audit, online이면 app
    """
    spec, _config = load_spec(spec_path)
    secrets = local_secrets(spec, app_id=app_id, private_key_file=private_key_file,
                            installation_id=installation_id, audit_token_file=audit_token_file)
    result = {"ok": True, "provider": spec.provider, "mode": spec.options.mode,
              "scopes": [f"{scope.kind}:{scope.id}" for scope in spec.scopes],
              "sources": list(spec.options.sources), "audit": spec.options.include_audit_events}
    if online:
        result["app"] = _online_identity(spec, secrets, client=client)
    return result


def collect_command(spec_path, directory, *, app_id=None, private_key_file=None, installation_id=None,
                    audit_token_file=None, wait=True) -> dict:
    """
    collect 명령: 명세와 로컬 비밀로 수집을 실행 디렉터리에 이어서 함

    Args:
        spec_path: 명세 JSON 파일
        directory: 실행 디렉터리 (--out)
        app_id: App ID 또는 Client ID (없으면 GITHUB_APP_ID)
        private_key_file: App의 .pem 파일 (없으면 GITHUB_APP_PRIVATE_KEY_BASE64)
        installation_id: 설치 ID (선택)
        audit_token_file: 감사 로그 PAT 파일
        wait: 속도 제한에서 기다릴지 (False면 status WAITING으로 멈춘다)

    Returns:
        dict: collect의 실행 요약
    """
    spec, _config = load_spec(spec_path)
    secrets = local_secrets(spec, app_id=app_id, private_key_file=private_key_file,
                            installation_id=installation_id, audit_token_file=audit_token_file)
    return collect(spec, secrets, directory, wait=wait)


def export_command(directory, output=None) -> dict:
    """
    export 명령: 끝난 실행의 고유 보기를 돌려주거나 파일에 씀

    Args:
        directory: 실행 디렉터리 (--out)
        output: 쓸 파일 (없으면 보기를 그대로 돌려준다)

    Returns:
        dict: 보기, output이 있으면 {ok, output}
    """
    result = export(directory)
    if output:
        write_json(output, result)
        return {"ok": True, "output": output}
    return result


def config_command(api_url, connection_id, output, *, client) -> dict:
    """
    config 명령: CreMore 연결의 spec과 계약을 받아 파일에 씀 (수집기 토큰은 CREMORE_COLLECTOR_TOKEN)

    Args:
        api_url: CreMore API 주소
        connection_id: 연결 ID
        output: 쓸 파일
        client: CreMore API에 쓸 HTTP 클라이언트

    Returns:
        dict: ok·output·revision
    """
    result = config(api_url, connection_id, collector_token(), client=client)
    write_json(output, result)
    return {"ok": True, "output": output, "revision": result.get("revision")}


def submit_command(spec_path, directory, api_url, *, client) -> dict:
    """
    submit 명령: 끝난 실행을 CreMore 연결에 제출 (수집기 토큰은 CREMORE_COLLECTOR_TOKEN)

    Args:
        spec_path: 명세 JSON 파일 (config로 받은 것)
        directory: 실행 디렉터리 (--out)
        api_url: CreMore API 주소
        client: CreMore API에 쓸 HTTP 클라이언트

    Returns:
        dict: submit의 제출 결과
    """
    _spec, spec_config = load_spec(spec_path)
    return submit(directory, spec_config, api_url, collector_token(), client=client)


@contextmanager
def command_client(client, *, required: bool):
    """명령이 소유한 HTTP 클라이언트만 생성하고 종료한다.

    Args:
        client: 호출자가 주입한 클라이언트 또는 None.
        required: 해당 명령에 HTTP 연결이 필요한지.

    Yields:
        object: 명령이 사용할 클라이언트. 오프라인 명령이면 None일 수 있다.
    """
    own = None
    try:
        if client is None and required:
            own = client = create_client(timeout=COLLECTOR_CLI_HTTP_TIMEOUT_SECONDS, follow_redirects=False)
        yield client
    finally:
        if own is not None:
            own.close()

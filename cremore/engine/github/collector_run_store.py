"""GitHub 고객 측 수집기의 실행 파일.

1. 명세와 로컬 비밀을 읽고 검증한다.
2. 기록을 먼저 내려 쓰고 체크포인트를 원자적으로 교체한다.
3. 재개 시 체크포인트 밖의 마지막 기록을 버린다.
"""
import base64
import json
import os
import re
from pathlib import Path

from pydantic import ValidationError

from cremore.config import github_app_id, github_app_private_key_base64
from cremore.engine.coverage.metadata_model import PLACEHOLDER_REF, MetadataConnectionSpec
from cremore.engine.github.app_auth_engine import GitHubAuthError, app_assertion, app_issuer
from cremore.engine.github.metadata import metadata_adapter_engine as adapter

CONFIG_KEYS = {"connection_id", "revision", "spec", "auth_slots", "contract", "limitations", "value_contract", "rules", "disabled_detectors"}
_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,95}")


class CliError(Exception):
    """운영자에게 보일 안전한 코드 (응답 본문·토큰·키는 절대 담지 않는다)"""


def error_code(exc):
    """
    예외를 운영자에게 보일 코드로 바꿈 (코드 모양이 아니면 GITHUB_CLI_FAILED)

    Args:
        exc: 예외

    Returns:
        str: 대문자 코드

    Examples:
        ValueError("github_spec_invalid") -> 'GITHUB_SPEC_INVALID'
        ValueError("bad value: x") -> 'GITHUB_CLI_FAILED'
    """
    text = str(exc).upper()
    return text if _CODE.fullmatch(text) else "GITHUB_CLI_FAILED"


def read_json(path):
    """JSON 파일 내용, 파일이 없으면 None

    Args:
        path: UTF-8 JSON 파일 경로.

    Returns:
        object | None: 해석한 JSON 값. 파일이 없으면 None이며 다른 읽기·구문 오류는 전파한다.
    """
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


def write_json(path, value):
    """
    파일을 통째로 바꾼다: 중단돼도 옛 파일이나 새 파일이 남고 절반만 쓴 파일은 남지 않는다

    Args:
        path: 파일 경로
        value: JSON으로 쓸 값
    """
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True, indent=1), encoding="utf-8")
    os.replace(temporary, path)


def load_spec(path):
    """
    spec 파일 읽기: 평범한 spec이나 ``config``가 저장한 것(제품의 spec·판·계약)

    Args:
        path: spec 파일 경로

    Returns:
        tuple: (MetadataConnectionSpec, config가 저장한 설정 또는 None). SaaS·클라우드 digest를 켠 spec은 거절한다
    """
    data = read_json(path)
    if data is None:
        raise CliError("GITHUB_CLI_SPEC_NOT_FOUND")
    config = None
    if isinstance(data, dict) and "spec" in data and set(data) <= CONFIG_KEYS:
        config, spec = data, dict(data["spec"])
        # 제품은 비밀 참조를 돌려주지 않는다. 설정이 이름 붙인 자리는 여기서 채운다
        spec["secret_refs"] = {slot: PLACEHOLDER_REF for slot in data.get("auth_slots") or ("app_id", "private_key")}
        data = spec
    try:
        spec = MetadataConnectionSpec.model_validate(data)
        adapter.validate_spec(spec)
    except (ValidationError, ValueError) as exc:
        raise CliError(error_code(exc) if not isinstance(exc, ValidationError) else "GITHUB_CLI_SPEC_INVALID") from None
    if spec.options.include_provider_hashes:
        raise CliError("GITHUB_CLI_PROVIDER_DIGESTS_NEED_THE_PRODUCT_KEY")
    return spec, config


def local_secrets(spec, *, app_id=None, private_key_file=None, installation_id=None, audit_token_file=None):
    """
    App ID(또는 Client ID)와 App의 PEM 키, spec이 Enterprise 감사 로그를 읽으면 감사 PAT

    Args:
        spec: MetadataConnectionSpec
        app_id: App ID 또는 Client ID (없으면 GITHUB_APP_ID)
        private_key_file: App의 .pem 파일 (없으면 GITHUB_APP_PRIVATE_KEY_BASE64, 64 KiB까지)
        installation_id: 설치 ID (선택)
        audit_token_file: 감사 로그 PAT 파일 (spec에 audit_token 자리가 있으면 필수)

    Returns:
        dict: app_id·private_key(Base64 PEM)와 있으면 installation_id·audit_token
    """
    try:
        issuer = app_issuer(app_id or github_app_id())
        if private_key_file:
            pem = Path(private_key_file).read_bytes()
            if len(pem) > 64 << 10:
                raise CliError("GITHUB_CLI_PRIVATE_KEY_FILE_TOO_LARGE")
            key = base64.b64encode(pem).decode()
        else:
            key = github_app_private_key_base64()
        app_assertion(issuer, key)  # PEM을 풀고 한 번 서명해 본다. 만든 JWT는 버린다
    except GitHubAuthError as exc:
        raise CliError(exc.code) from None
    secrets = {"app_id": issuer, "private_key": key}
    if installation_id:
        secrets["installation_id"] = str(installation_id)
    if "audit_token" in spec.secret_refs:
        if not audit_token_file:
            raise CliError("GITHUB_CLI_AUDIT_TOKEN_FILE_REQUIRED")
        secrets["audit_token"] = Path(audit_token_file).read_text(encoding="utf-8").strip()
    return secrets


def records(directory, limit=None):
    """실행 디렉터리의 레코드 (limit개까지)

    Args:
        directory: records.jsonl이 있는 수집 실행 폴더.
        limit: 읽을 최대 레코드 수. None이면 파일 끝까지 읽는다.

    Returns:
        list: 파일 순서의 JSON 레코드. 파일이 없으면 빈 목록.
    """
    path = Path(directory) / "records.jsonl"
    if not path.exists():
        return []
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            if limit is not None and len(rows) >= limit:
                break
            rows.append(json.loads(line))
    return rows


def keep(directory, count):
    """마지막 체크포인트 뒤에 중단 전까지 쓴 레코드를 버린다 (그것들은 다시 읽힌다)

    Args:
        directory: records.jsonl이 있는 수집 실행 폴더.
        count: 마지막 체크포인트가 확인한 레코드 수.

    Returns:
        list: 파일에 남긴 앞쪽 레코드. 체크포인트 뒤의 레코드는 파일에서 제거한다.
    """
    path = Path(directory) / "records.jsonl"
    rows = records(directory, count)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.writelines(json.dumps(row, sort_keys=True) + "\n" for row in rows)
    return rows


def prepare_directory(directory):
    """수집 실행 폴더가 없으면 만든다.

    Args:
        directory: 수집 실행 파일을 보관할 폴더 경로.

    Returns:
        Path: 필요하면 부모와 함께 생성한 실행 폴더 경로.
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    return directory

def append_records(directory, rows):
    """체크포인트를 갱신하기 전에 레코드를 디스크에 내려 쓴다.

    Args:
        directory: records.jsonl을 보관하는 수집 실행 폴더.
        rows: JSONL 끝에 추가할 관측 레코드 목록.
    """
    with (Path(directory) / "records.jsonl").open("a", encoding="utf-8", newline="\n") as handle:
        handle.writelines(json.dumps(row, sort_keys=True) + "\n" for row in rows)
        handle.flush()
        os.fsync(handle.fileno())

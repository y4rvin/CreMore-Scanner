"""
버킷의 INVENTORY 스캔이 읽을 기존 S3 Inventory 보고서 지정

Inventory 실행은 버킷을 나열하지 않고 AWS가 이미 쓰는 보고서를 읽는다. CreMore는 버킷에 Inventory를 설정하거나 보고서를
만들지 않으며, 보고서를 가리키는 값을 받아 읽기만 한다.

지정은 연결·버킷마다 하는 설치 설정이며, 바꿀 때마다 누가 바꿨는지 남는다. ``SCAN_INVENTORY_MANIFESTS``는 여전히 쓸 수
있고 설정보다 앞선다: 지정을 구성에 고정하려는 설치는 거기 두고, 대시보드는 그 지정을 고칠 수 있는 척하지 않고 고정됨으로
보여 준다.

여기서는 아무것도 만들지 않는다. 지정은 정확한 버킷·키에 보고서가 있다는 주장이며, 없으면 스캔은 나열로 대체하지 않고
실패한다. 조용히 대체하면 보고서 크기에 맞춘 예산으로 버킷 전체를 읽게 되기 때문이다.
"""

from __future__ import annotations

import json
import logging
import re
import uuid as _uuid

from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

KEY = "inventory_manifests"
# 설치 하나의 지정 한도 (설정 행이 큰 payload가 되지 않게)
MAX_BINDINGS = 10_000
MAX_SERIALIZED_BYTES = 4 << 20
MAX_KEY_BYTES = 1024

_BUCKET = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class ManifestBindingError(ValueError):
    """대시보드가 번역할 수 있는 고정 코드 (원래 값은 담지 않는다)"""


def _identity(value) -> str:
    """지정이 속한 ``<연결 uuid>/<버킷>`` 쌍을 정규화 (형식이 틀리면 MANIFEST_IDENTITY_INVALID)"""
    try:
        connection, bucket = str(value).split("/", 1)
        connection = str(_uuid.UUID(connection))
    except (ValueError, AttributeError, TypeError):
        logger.debug("_identity: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ManifestBindingError("MANIFEST_IDENTITY_INVALID") from None
    if not _BUCKET.fullmatch(bucket):
        raise ManifestBindingError("MANIFEST_IDENTITY_INVALID")
    return f"{connection}/{bucket}"


def _pointer(value) -> dict:
    """
    읽을 정확한 보고서 객체 (그 밖은 받지 않는다)

    ``manifest_bucket``·``manifest_key``만 받는다: 다른 필드는 URL을 넣을 자리가 될 수 있는데, 이 값은 HTTP로 가져오지
    않는다.
    """
    if (not isinstance(value, dict) or set(value) != {"manifest_bucket", "manifest_key"}
            or not isinstance(value["manifest_bucket"], str)
            or not _BUCKET.fullmatch(value["manifest_bucket"])):
        raise ManifestBindingError("MANIFEST_POINTER_INVALID")
    key = value["manifest_key"]
    if (not isinstance(key, str) or not key or len(key.encode()) > MAX_KEY_BYTES
            or _CONTROL.search(key) or "://" in key
            or not key.endswith("/manifest.json")
            or any(part in ("", ".", "..") for part in key.split("/"))):
        raise ManifestBindingError("MANIFEST_KEY_INVALID")
    return {"manifest_bucket": value["manifest_bucket"], "manifest_key": key}


def normalize(values) -> dict:
    """
    지정 전체를 검사 (PUT 요청이나 환경 변수가 주는 그대로)

    Args:
        values: {"<연결 uuid>/<버킷>": {"manifest_bucket", "manifest_key"}}

    Returns:
        dict: 정규화한 지정

    Raises:
        ManifestBindingError: MANIFEST_BINDINGS_INVALID·MANIFEST_IDENTITY_INVALID·MANIFEST_IDENTITY_REPEATED·
            MANIFEST_POINTER_INVALID·MANIFEST_KEY_INVALID
    """
    if not isinstance(values, dict) or len(values) > MAX_BINDINGS:
        raise ManifestBindingError("MANIFEST_BINDINGS_INVALID")
    out: dict[str, dict] = {}
    for identity, pointer in values.items():
        normalized = _identity(identity)
        if normalized in out:
            raise ManifestBindingError("MANIFEST_IDENTITY_REPEATED")
        out[normalized] = _pointer(pointer)
    return out


def pinned(settings) -> dict | None:
    """
    구성(SCAN_INVENTORY_MANIFESTS)이 고정한 지정

    Args:
        settings: 설정

    Returns:
        dict | None: 고정한 지정, 없으면 None

    Raises:
        ManifestBindingError: MANIFEST_BINDINGS_TOO_LARGE·MANIFEST_BINDINGS_INVALID 또는 지정 검사 오류
    """
    raw = getattr(settings, "scan_inventory_manifests", "") or "{}"
    if len(raw.encode()) > MAX_SERIALIZED_BYTES:
        raise ManifestBindingError("MANIFEST_BINDINGS_TOO_LARGE")
    try:
        values = json.loads(raw)
    except (ValueError, TypeError):
        logger.debug("pinned: handled exception", exc_info=True, extra=STACK_ONLY)
        raise ManifestBindingError("MANIFEST_BINDINGS_INVALID") from None
    return normalize(values) or None


def _stored(repo) -> dict:
    """
    관리자가 저장한 지정 (더 이상 검사를 통과하지 못하는 지정은 뺀다)

    이름이 버킷 이름 규칙에 더 맞지 않는 버킷에서 보고서를 읽으려 하지 않는다. 그런 스캔은 INVENTORY_NOT_CONFIGURED를
    보고한다.

    Args:
        repo: 저장소

    Returns:
        dict: 검사를 통과한 지정
    """
    _record = repo.get_setting(KEY) or {}
    saved = (_record.get("value") or {}).get("bindings") or {}
    out: dict[str, dict] = {}
    if isinstance(saved, dict):
        for identity, pointer in list(saved.items())[:MAX_BINDINGS]:
            try:
                out[_identity(identity)] = _pointer(pointer)
            except ManifestBindingError as exc:
                logger.debug("stored: %s ignored", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                continue
    return out


def _record(repo) -> dict:
    """
    저장한 지정과 마지막으로 바꾼 사람·시각

    Args:
        repo: 저장소

    Returns:
        dict: bindings·updated_by·updated_at
    """
    saved = repo.get_setting(KEY) or {}
    return {"bindings": _stored(repo), "updated_by": saved.get("updated_by") or None,
            "updated_at": saved.get("updated_at")}


def bindings(settings, repo) -> dict:
    """
    스캔이 쓰는 지정 (구성이 고정한 것이 있으면 그것, 아니면 관리자가 저장한 것)

    Args:
        settings: 설정
        repo: 저장소

    Returns:
        dict: 지정
    """
    fixed = pinned(settings)
    return fixed if fixed is not None else _stored(repo)


def config(settings, repo) -> dict:
    """
    대시보드에 보여 줄 지금 쓰는 지정과 고칠 수 있는지 여부

    Args:
        settings: 설정
        repo: 저장소

    Returns:
        dict: bindings·locked·updated_by·updated_at (고정이면 바꾼 사람·시각은 None)
    """
    current = _record(repo)
    fixed = pinned(settings)
    return {"bindings": fixed if fixed is not None else current["bindings"],
            "locked": fixed is not None,
            "updated_by": None if fixed is not None else current["updated_by"],
            "updated_at": None if fixed is not None else current["updated_at"]}

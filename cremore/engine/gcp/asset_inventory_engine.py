"""조직의 Cloud Asset 키 자원과 Cloud Logging 생성 근거."""

from __future__ import annotations

import re
from datetime import datetime

from cremore.engine.gcp.service_account_engine import EMAIL, KEY_ID, PROJECT, GcpError

ASSET_API = "https://cloudasset.googleapis.com/v1/"
LOG_URL = "https://logging.googleapis.com/v2/entries:list"
ORGANIZATION = re.compile(r"[1-9][0-9]{0,19}")
ASSET_TYPE = "iam.googleapis.com/ServiceAccountKey"
CREATE_KEY = "google.iam.admin.v1.CreateServiceAccountKey"


def asset_params(page_size, cursor=""):
    """키 자원만 요청하는 Cloud Asset 목록 옵션."""
    return {"assetTypes": ASSET_TYPE, "contentType": "RESOURCE", "pageSize": min(page_size, 100),
            **({"pageToken": cursor} if cursor else {})}


def account_path(organization, asset):
    """같은 조직의 서비스 계정 키 자원을 IAM의 서비스 계정 경로로 좁힌다."""
    if (not isinstance(asset, dict) or asset.get("assetType") != ASSET_TYPE
            or f"organizations/{organization}" not in (asset.get("ancestors") or [])):
        raise GcpError("GCP_ASSET_SCOPE_MISMATCH")
    parts = str(asset.get("name") or "").split("/")
    if (len(parts) != 9 or parts[:4] != ["", "", "iam.googleapis.com", "projects"]
            or parts[5] != "serviceAccounts" or parts[7] != "keys" or not KEY_ID.fullmatch(parts[8])
            or not (PROJECT.fullmatch(parts[4]) or ORGANIZATION.fullmatch(parts[4]))
            or not (EMAIL.fullmatch(parts[6]) or re.fullmatch(r"[0-9]{6,32}", parts[6]))):
        raise GcpError("GCP_ASSET_SCOPE_MISMATCH")
    return "/".join(parts[3:7])


def creator_query(scope, key_name=None):
    """고른 조직 또는 프로젝트에서 키 생성의 관리 감사 기록만 묻는다."""
    parent = f"{scope.kind}s/{scope.id}"
    predicate = f'log_id("cloudaudit.googleapis.com/activity") AND protoPayload.methodName="{CREATE_KEY}"'
    if key_name:
        predicate += f' AND protoPayload.response.name="{key_name}"'
    return {"resourceNames": [parent], "filter": predicate, "pageSize": 10}


def creator(body, key_name):
    """키 이름이 정확히 같은 유일한 성공 감사 행의 호출자만 남긴다."""
    found = set()
    entries = body.get("entries", [])
    if not isinstance(entries, list) or body.get("nextPageToken"):
        return {}
    for row in entries:
        if not isinstance(row, dict):
            continue
        payload = row.get("protoPayload")
        if not isinstance(payload, dict) or payload.get("methodName") != CREATE_KEY:
            continue
        status, response, principal = (payload.get(key) or {} for key in ("status", "response", "authenticationInfo"))
        if not all(isinstance(item, dict) for item in (status, response, principal)):
            continue
        if status.get("code", 0) != 0 or response.get("name") != key_name:
            continue
        email, subject = principal.get("principalEmail"), principal.get("principalSubject")
        email = email if isinstance(email, str) and re.fullmatch(r"[^\s@]{1,128}@[^\s@]{1,190}", email) else ""
        subject = subject if isinstance(subject, str) and subject.startswith("principal://") and len(subject) <= 512 else ""
        if email or subject:
            try:
                stamp = datetime.fromisoformat(row.get("timestamp", ""))
            except (ValueError, TypeError):
                continue
            if stamp.tzinfo is not None:
                found.add((email, subject, stamp.isoformat()))
    if len(found) != 1:
        return {}
    email, subject, stamp = found.pop()
    return {"creator": {key: value for key, value in (("email", email), ("subject", subject)) if value},
            **({"created_at_from_audit": stamp} if stamp else {})}

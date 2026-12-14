"""
찾은 Google API 키의 제한 전체를 회사 GCP 연결로 읽기 (API Keys API, 읽기 전용 두 번)

1. ``keys.lookupKey``: 키 문자열 → 그 키의 리소스 이름(``projects/<번호>/locations/global/keys/<ID>``). 연결 신원이 키가 있는
   프로젝트에서 ``apikeys.keys.lookup`` 권한을 가져야 한다(역할 API 키 뷰어 ``roles/serviceusage.apiKeysViewer``)
2. ``keys.get``: 그 이름의 제한(웹사이트·IP·Android·iOS 중 하나와 허용 API 목록). 응답에 키 값은 없다(``apikeys.keys.get``)
3. 사실: 제한(없으면 ``none_observed``), 허용 API(서비스 이름을 쉼표로, 비었으면 ``*`` — 모든 API), 프로젝트, 표시 이름
권한이 없거나(403) 다른 회사 프로젝트의 키(404)면 아무 사실도 주지 않는다 — 키만으로 본 확인이 그대로 남는다.

키 값은 lookupKey의 쿼리로만 간다(문서가 정한 자리). 요청 URL은 로그에 쓰지 않고 예외는 종류만 남긴다.
문서: https://docs.cloud.google.com/api-keys/docs/reference/rest/v2/keys/lookupKey,
https://docs.cloud.google.com/api-keys/docs/reference/rest/v2/projects.locations.keys/get,
https://docs.cloud.google.com/api-keys/docs/reference/rest/v2/projects.locations.keys
"""

from __future__ import annotations

import logging
import re
from urllib.parse import quote

from cremore.utils.http_client import bounded_request
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

HOST = "apikeys.googleapis.com"
API = f"https://{HOST}/v2/"
MAX_RESPONSE_BYTES = 1 << 20
_NAME = re.compile(r"projects/([0-9]{1,20})/locations/global/keys/[A-Za-z0-9_-]{1,100}")
_SERVICE = re.compile(r"[a-z0-9.-]{1,100}")
# 제한 칸 → 사실 restriction 값(한 키에 하나만 걸린다)
_CLIENT = {"browserKeyRestrictions": "referrer", "serverKeyRestrictions": "ip",
           "androidKeyRestrictions": "android_app", "iosKeyRestrictions": "ios_app"}


def _get(client, url, token, timeout, params=None):
    """GET 한 번 (응답 상한, 리다이렉트 따르지 않음). 전송 실패는 None"""
    try:
        return bounded_request(client, "GET", url, headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
                               params=params, timeout=timeout, follow_redirects=False, max_response_bytes=MAX_RESPONSE_BYTES)
    except Exception as exc:  # 키가 실린 요청을 드러내지 않는다
        logger.debug("api_key_restriction: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        return None


def _json(response):
    try:
        body = response.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def facts_of(key: dict) -> dict:
    """
    keys.get 응답의 제한을 검증 사실로

    Args:
        key: Key 리소스 JSON

    Returns:
        dict: restriction·scopes·owner_id·owner_kind(·owner_name), 이름이 틀리면 {}

    Examples:
        {"name": "projects/1/locations/global/keys/k", "restrictions": {}} -> restriction none_observed, scopes "*"
    """
    name = _NAME.fullmatch(str(key.get("name") or ""))
    if name is None:
        return {}
    restrictions = key.get("restrictions") if isinstance(key.get("restrictions"), dict) else {}
    client = next((value for field, value in _CLIENT.items() if restrictions.get(field)), "none_observed")
    targets = restrictions.get("apiTargets") if isinstance(restrictions.get("apiTargets"), list) else []
    services = sorted({str(t.get("service")).lower() for t in targets
                       if isinstance(t, dict) and _SERVICE.fullmatch(str(t.get("service") or "").lower())})
    display = key.get("displayName")
    return {"restriction": client, "scopes": ", ".join(services) if services else "*",
            "owner_id": f"projects/{name.group(1)}", "owner_kind": "gcp_project",
            **({"owner_name": display[:63]} if isinstance(display, str) and display else {})}


def read(client, token: str, secret: str, timeout: float) -> tuple[str, dict]:
    """
    찾은 키의 제한 전체 (lookupKey → keys.get)

    Args:
        client: HTTP 클라이언트
        token: 연결 신원의 접근 토큰
        secret: 찾은 키 (lookupKey 쿼리로만 보낸다)
        timeout: 요청 시간 제한(초)

    Returns:
        tuple[str, dict]: ("FOUND", 사실) / ("DENIED", {}) 권한 없음·다른 프로젝트·API 꺼짐 / ("UNAVAILABLE", {}) 그 밖
    """
    found = _get(client, API + "keys:lookupKey", token, timeout, params={"keyString": secret})
    if found is None:
        return "UNAVAILABLE", {}
    if found.status_code in (403, 404):
        return "DENIED", {}
    name = str(_json(found).get("name") or "") if found.status_code == 200 else ""
    if not _NAME.fullmatch(name):
        return "UNAVAILABLE", {}
    got = _get(client, API + quote(name, safe="/"), token, timeout)
    if got is None or got.status_code != 200:
        return ("DENIED" if got is not None and got.status_code in (403, 404) else "UNAVAILABLE"), {}
    facts = facts_of(_json(got))
    return ("FOUND", facts) if facts else ("UNAVAILABLE", {})

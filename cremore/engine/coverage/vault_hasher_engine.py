"""
수집한 서비스 값을 지문 관측으로 바꾸는 수동 projection(외부 검증 호출 없음)

비밀 바이트는 API 관측이 되지 않는다. 원문은 메모리에서만 다루고 HMAC 지문과 AWS 키 ID만 남긴다.

1. 크기 초과·빈 값·UTF-8이 아닌 값은 UNRESOLVED로 남김
2. 한 값 안에 AWS 키 쌍 후보가 여럿이거나 짝 없는 비밀 키가 있으면 어느 쌍인지 입증할 수 없어 UNRESOLVED
3. 탐지 결과를 VALUE 관측으로 바꿈(AWS 키 ID는 IDENTIFIER, 완전한 ASIA 세션은 세션 지문 포함)
4. AWS 키 ID가 없는 값은 짧은 문자열도 OPAQUE_VALUE 지문으로 남겨 기존 탐지 결과와 비교
    4-1. PEM 개인키는 JSON escape가 아니라 탐지기 경계로 다시 지문을 만든다
"""

import json
import logging
import re

from cremore.config import COVERAGE_VALUE_SCALAR_LIMIT, COVERAGE_VALUE_SCALAR_MAX_CHARS
from cremore.engine.coverage.coverage_model import Observation
from cremore.engine.detection.detection_model import DetectorInput, ResourceRef
from cremore.engine.detection.fingerprint_engine import fingerprint
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_AWS_ID = re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_AWS_SECRET = re.compile(r"(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])")


def hash_value(engine, value: bytes, location: dict, *, max_bytes: int) -> list[Observation]:
    """
    수집한 값 하나를 지문 관측 목록으로 바꿈

    탐지는 검증 없이(verify=False) 한다. 설치 지문 키가 없거나 32바이트보다 짧으면 FINGERPRINT_KEY_REQUIRED다.

    Args:
        engine: 탐지 엔진 (config.fingerprint_key로 지문을 만든다)
        value: 수집 서비스에서 읽은 값
        location: Observation의 위치 필드 (예: {'reference': ..., 'account_id': ..., 'region': ...})
        max_bytes: 값 크기 상한 (넘으면 VALUE_TOO_LARGE)

    Returns:
        list[Observation]: VALUE·IDENTIFIER 관측, 아무것도 만들지 못했으면 UNRESOLVED(UNRECOGNIZED_MATERIAL)
    """
    def unresolved(reason):
        return [Observation(**location, evidence="UNRESOLVED", reason=reason)]

    if not engine.config.fingerprint_key or len(engine.config.fingerprint_key) < 32:
        raise ValueError("FINGERPRINT_KEY_REQUIRED")
    # 1. 크기·빈 값·인코딩
    if len(value) > max_bytes:
        return unresolved("VALUE_TOO_LARGE")
    if not value:
        return unresolved("EMPTY_VALUE")
    try:
        value.decode("utf-8")
    except UnicodeDecodeError:
        logger.debug("hash_value: handled exception", exc_info=True, extra=STACK_ONLY)
        return unresolved("UNSUPPORTED_BINARY")
    # 2. AWS 키 쌍을 입증할 수 있는지
    ids = {m.decode("ascii") for m in _AWS_ID.findall(value)}
    # 노출 탐지 엔진은 가까운 AWS 필드를 쌍으로 묶는다. 수집한 객체 하나에 후보 키가 여럿이면
    # 어느 쌍을 의도해 저장했는지 입증할 수 없다.
    if len(ids) > 1:
        return unresolved("AMBIGUOUS_AWS_PAIRS")
    if ids and len(_AWS_SECRET.findall(value.decode("utf-8"))) > 1:
        return unresolved("AMBIGUOUS_AWS_PAIRS")
    try:
        parsed = json.loads(value)
    except (ValueError, RecursionError):
        parsed = None
    if parsed is not None and ids:
        def count_secrets(node):
            if isinstance(node, dict):
                return sum(int("secret" in key.lower() and isinstance(item, str)) + count_secrets(item)
                           for key, item in node.items())
            if isinstance(node, list):
                return sum(count_secrets(item) for item in node)
            return 0
        if count_secrets(parsed) > 1:
            return unresolved("AMBIGUOUS_AWS_PAIRS")
        def has_pair(node):
            if isinstance(node, dict):
                strings = [item for item in node.values() if isinstance(item, str)]
                local = any(_AWS_ID.search(item.encode()) for item in strings) and any(_AWS_SECRET.search(item) for item in strings)
                return local or any(has_pair(item) for item in node.values())
            if isinstance(node, list):
                return any(has_pair(item) for item in node)
            return isinstance(node, str) and bool(_AWS_ID.search(node.encode()) and _AWS_SECRET.search(node))
        if _AWS_SECRET.search(value.decode("utf-8")) and not has_pair(parsed):
            return unresolved("UNPAIRED_AWS_MATERIAL")
    # 3. 탐지 결과를 VALUE·IDENTIFIER 관측으로
    detections = engine.scan(DetectorInput(data=value, resource=ResourceRef(source_type="vault"), verify=False))
    result = []
    for detected in detections:
        if detected.credential_type == "AWS_ACCESS_KEY_ID":
            # 아래에서 IDENTIFIER로 다룬다. 비밀값 일치로 보지 않는다.
            continue
        # 식별자는 일부러 AWS 키 ID로만 제한한다. 탐지기의 임의 식별자에는 고객의 비공개 값이 들어 있을 수 있다.
        identifier = detected.identifier if _AWS_ID.fullmatch(detected.identifier.encode()) else ""
        session_fingerprint = None
        if (identifier.startswith("ASIA") and detected.credential_type == "AWS_ACCESS_KEY"
                and detected.extra_safe_data.get("aws_session_material") == "COMPLETE"):
            session_fingerprint = detected.extra_safe_data.get("aws_session_fingerprint")
        result.append(Observation(**location, evidence="VALUE", credential_type=detected.credential_type,
                                  fingerprint=detected.fingerprint, identifier=identifier,
                                  provider_digest=(detected.extra_safe_data.get("issuer_comparison") or {}).get("github_token_digest"),
                                  session_fingerprint=session_fingerprint))
    paired_ids = {item.identifier for item in result if item.credential_type == "AWS_ACCESS_KEY"}
    result.extend(Observation(**location, evidence="IDENTIFIER", credential_type="AWS_ACCESS_KEY", identifier=key)
                  for key in sorted(ids - paired_ids))
    if not detections.complete:
        result.extend(unresolved("DETECTION_LIMIT"))
    if ids - paired_ids or any(d.credential_type == "AWS_SECRET_ACCESS_KEY" for d in detections):
        result.extend(unresolved("UNPAIRED_AWS_MATERIAL"))
    # 4. AWS 키 ID가 없는 값의 문자열 지문
    if not ids:
        # 이름표 없는 수집 문자열도 이미 아는 노출·발급 비밀(예: 맨 API 키)과 같을 수 있다. 그래도 새 자격증명
        # 유형이 되거나 발급자를 입증하거나 미해결 범위를 지우지 않는다.
        # 일반 대입(GENERIC_PASSWORD) 캡처에는 디코딩한 값이 아니라 JSON escape 표기가 들어 있을 수 있다.
        known = {item.fingerprint for item in result if item.fingerprint and item.credential_type != "GENERIC_PASSWORD"}
        generic = {item.fingerprint for item in result if item.credential_type == "GENERIC_PASSWORD"}
        if parsed is None:
            result.extend(Observation(**location, evidence="VALUE", credential_type="OPAQUE_VALUE", fingerprint=value)
                          for value in sorted(generic - known))
            known.update(generic)
        # 길이는 비밀 여부의 근거가 아니다. 사용자 규칙으로 탐지한 짧은 비밀번호도 같은 값이면 연결한다.
        # JSON 숫자·불리언처럼 보이는 단일 비밀은 재직렬화하지 않고 저장된 원래 바이트로 비교한다.
        root = parsed if isinstance(parsed, (dict, list, str)) else value.decode("utf-8")
        pending, visited = [root], 0
        while pending:
            node = pending.pop()
            visited += 1
            if visited > COVERAGE_VALUE_SCALAR_LIMIT:
                result.extend(unresolved("VALUE_SCALAR_LIMIT"))
                break
            if isinstance(node, dict):
                pending.extend(node.values())
            elif isinstance(node, list):
                pending.extend(node)
            elif isinstance(node, str) and 0 < len(node) <= COVERAGE_VALUE_SCALAR_MAX_CHARS:
                try:
                    candidate = fingerprint(node.encode("utf-8"), key=engine.config.fingerprint_key)
                except UnicodeEncodeError:
                    logger.debug("hash_value: handled exception", exc_info=True, extra=STACK_ONLY)
                    result.extend(unresolved("UNSUPPORTED_TEXT"))
                    continue
                if candidate not in known:
                    result.append(Observation(**location, evidence="VALUE", credential_type="OPAQUE_VALUE", fingerprint=candidate))
                    known.add(candidate)
                if "-----BEGIN " in node and (parsed is not None or "\r\n" in node):
                    # 4-1. PEM 일치는 JSON escape나 필드 끝 줄바꿈이 아니라 탐지기 경계로 비교한다.
                    pem_views = {node, node.replace("\r\n", "\n")} if parsed is not None else {node.replace("\r\n", "\n")}
                    for pem in pem_views:
                        detected_keys = engine.scan(DetectorInput(data=pem.encode("utf-8"),
                                                                 resource=ResourceRef(source_type="vault"), verify=False))
                        if not detected_keys.complete:
                            result.extend(unresolved("DETECTION_LIMIT"))
                        for detected in detected_keys:
                            if detected.extra_safe_data.get("catalog_id") != "private-key-v1" or detected.fingerprint in known:
                                continue
                            result.append(Observation(**location, evidence="VALUE", credential_type="OPAQUE_VALUE",
                                                      fingerprint=detected.fingerprint))
                            known.add(detected.fingerprint)
    # 이름표 없는 문자열 지문(OPAQUE_VALUE)도 값 대조를 끝낸다(SaaS·클라우드·주인은 정하지 않는다)
    if not result:
        result.extend(unresolved("UNRECOGNIZED_MATERIAL"))
    return result

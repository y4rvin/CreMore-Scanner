"""
승인된 소비자 설정의 저장 값 HMAC과 메타데이터(발급 근거로 쓰지 않는다)

Amplify(amplify_values): 승인된 앱마다 읽는다
    1. 앱·브랜치의 Basic 인증과 환경 변수
    2. 브랜치에 걸린 웹훅 URL

값은 HMAC 지문만 남긴다. 항목마다 호출 앞뒤로 승인 범위(ARN)를 다시 확인하고,
바뀌었으면 그 항목 읽기를 멈춘다(CONSUMER_SCOPE_CHANGED).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import re
from urllib.parse import urlsplit

from cremore.config import (
    AWS_AMPLIFY_PAGE_SIZE,
)
from cremore.engine.coverage.coverage_model import safe_label
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

OPERATIONS = {
    "amplify_values": "READ_AMPLIFY_VALUES",
}
SERVICES = {"amplify_values": "amplify"}


def _prefix(run, service, region):
    """계정·서비스·리전의 ARN 접두사 (파티션은 리전으로 정함)"""
    from cremore.engine.aws.inventory_value_engine import partition
    return f"arn:{partition(region)}:{service}:{region}:{run.account}:"


def _id(*parts):
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


def _require(run, *arns):
    """항목 읽기 앞뒤로 부름: 승인 범위가 바뀌었으면 CONSUMER_SCOPE_CHANGED로 그 항목을 멈춤"""
    run.check()
    if not all(run.approved(arn) for arn in arns):
        raise ValueError("CONSUMER_SCOPE_CHANGED")


def _status(value):
    """값 상태: ABSENT(없음)·INVALID(문자열 아님)·REDACTED(가려서 돌려준 값)·AVAILABLE"""
    if value is None or value == "":
        return "ABSENT"
    if not isinstance(value, str):
        return "INVALID"
    if (re.search(r"\*{3,}|[•●]{3,}", value)
            or value.strip().lower().strip("[]<>{}()") in {"redacted", "masked", "hidden", "sensitive"}):
        return "REDACTED"
    return "AVAILABLE"


def _context(run, arn, region, kind, identifier, *, parent="", **metadata):
    """값 없이 부모·상태만 남기는 맥락 행"""
    run.check()
    run.add(reference=arn, region=region, evidence="RESOURCE", credential_type=kind,
            identifier=identifier, aws_resource={"parent_arn": parent, **metadata})


def _stored(run, arn, region, kind, identifier, value, *, parent):
    """값은 HMAC 지문으로만 남기는 VALUE 행"""
    value_hash, _ = run.value(value)
    run.check()
    run.add(reference=arn, region=region, evidence="VALUE", credential_type=kind,
            identifier=identifier, fingerprint=value_hash,
            aws_resource={"parent_arn": parent, "value_status": "AVAILABLE"})


def _amplify_fields(run, data, arn, region, parent, kind):
    """Amplify 앱·브랜치의 Basic 인증과 환경 변수: 맥락 행과, 읽을 수 있는 값의 지문"""
    _require(run, arn, parent)
    encoded = data.get("basicAuthCredentials")
    status = _status(encoded)
    password = None
    if status == "AVAILABLE":
        try:
            if len(encoded) > 2000:
                raise ValueError("INVALID_BASIC_AUTH")
            decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
            username, separator, password = decoded.partition(":")
            if not username or not separator:
                raise ValueError("INVALID_BASIC_AUTH")
            status = _status(password)
        except (ValueError, UnicodeError, binascii.Error):
            logger.debug("_amplify_fields: operation could not complete", exc_info=True, extra=STACK_ONLY)
            status = "INVALID"
    enabled = data.get("enableBasicAuth")
    if not isinstance(enabled, bool):
        enabled = None
    _context(run, arn, region, kind, _id(arn, "basic"), parent=parent,
             key_type="BASIC_AUTH", value_status=status, enabled=enabled)
    if status == "AVAILABLE":
        _stored(run, arn, region, "AWS_AMPLIFY_BASIC_AUTH", _id(arn, "password"), password,
                parent=parent, key_type="PASSWORD")
        # 범용 HTTP_BASIC_AUTH 탐지기는 디코딩한 값이 아니라 base64 덩어리를 해시하므로 그 형태도 남긴다
        _stored(run, arn, region, "AWS_AMPLIFY_BASIC_AUTH", _id(arn, "basic"), encoded,
                parent=parent, key_type="BASIC_AUTH_BASE64")
    elif status != "ABSENT" or enabled:
        run.op.fail(run.out, "AMPLIFY_BASIC_AUTH_" + status)
    environment = data.get("environmentVariables")
    if not isinstance(environment, dict):
        _context(run, arn, region, kind, _id(arn, "environment"), parent=parent,
                 key_type="ENVIRONMENT", value_status="ABSENT" if environment is None else "INVALID")
        run.op.fail(run.out, "AMPLIFY_ENVIRONMENT_ABSENT" if environment is None else "AMPLIFY_ENVIRONMENT_INVALID")
        return
    for name, value in environment.items():
        def variable(name=name, value=value):
            if not isinstance(name, str) or not 1 <= len(name) <= 255:
                raise ValueError("INVALID_ENVIRONMENT_NAME")
            safe_label(name)
            _require(run, arn, parent)
            status = _status(value)
            _context(run, arn, region, kind, _id(arn, "env", name), parent=parent,
                     name=name, key_type="ENVIRONMENT", value_status=status)
            if status == "AVAILABLE":
                _stored(run, arn, region, "AWS_AMPLIFY_ENVIRONMENT_VALUE", _id(arn, "env", name),
                        value, parent=parent, key_type="ENVIRONMENT")
            else:
                run.op.fail(run.out, "AMPLIFY_ENVIRONMENT_" + status)
        run.row(variable)


def _amplify_branches(run, client, region, app_arn, app_id):
    """앱의 승인된 브랜치마다 Basic 인증·환경 변수를 읽음 (목록과 상세의 ARN·이름이 같아야 함)"""
    _require(run, app_arn)
    for listed in run.pages(client.list_branches, "branches", "nextToken", "nextToken", appId=app_id, maxResults=AWS_AMPLIFY_PAGE_SIZE):
        def branch(listed=listed):
            name, arn = listed.get("branchName"), listed.get("branchArn")
            if not isinstance(name, str) or not 1 <= len(name) <= 255 or arn != app_arn + "/branches/" + name:
                raise ValueError("AMPLIFY_BRANCH_MISMATCH")
            if not run.approved(arn):
                return
            _require(run, app_arn, arn)
            detail = run.call(client.get_branch, appId=app_id, branchName=name)["branch"]
            _require(run, app_arn, arn)
            if detail.get("branchArn") != arn or detail.get("branchName") != name:
                raise ValueError("AMPLIFY_BRANCH_MISMATCH")
            _amplify_fields(run, detail, arn, region, app_arn, "AWS_AMPLIFY_BRANCH")
        run.row(branch)


def _amplify_webhooks(run, client, region, app_arn, app_id):
    """앱의 승인된 브랜치에 걸린 웹훅 URL을 읽음 (https이고 계정 정보가 없는 URL만 값으로 남김)"""
    _require(run, app_arn)
    prefix = _prefix(run, "amplify", region) + "webhooks/"
    for listed in run.pages(client.list_webhooks, "webhooks", "nextToken", "nextToken", appId=app_id, maxResults=AWS_AMPLIFY_PAGE_SIZE):
        def webhook(listed=listed):
            webhook_id, arn, branch = listed.get("webhookId"), listed.get("webhookArn"), listed.get("branchName")
            if (not isinstance(webhook_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,255}", webhook_id)
                    or arn != prefix + webhook_id or listed.get("appId", app_id) != app_id
                    or not isinstance(branch, str) or not 1 <= len(branch) <= 255):
                raise ValueError("AMPLIFY_WEBHOOK_MISMATCH")
            branch_arn = app_arn + "/branches/" + branch
            if not run.approved(branch_arn):
                return
            _require(run, app_arn, branch_arn)
            detail = run.call(client.get_webhook, webhookId=webhook_id)["webhook"]
            _require(run, app_arn, branch_arn)
            if (detail.get("webhookArn") != arn or detail.get("webhookId") != webhook_id
                    or detail.get("appId", app_id) != app_id or detail.get("branchName") != branch):
                raise ValueError("AMPLIFY_WEBHOOK_MISMATCH")
            value = detail.get("webhookUrl")
            status = _status(value)
            if status == "AVAILABLE":
                parsed = urlsplit(value)
                if (len(value) > 1000 or parsed.scheme != "https" or not parsed.hostname
                        or parsed.username is not None or parsed.password is not None):
                    status = "INVALID"
            _context(run, arn, region, "AWS_AMPLIFY_WEBHOOK_CONTEXT", _id(arn), parent=branch_arn,
                     value_status=status)
            if status == "AVAILABLE":
                _stored(run, arn, region, "AWS_AMPLIFY_WEBHOOK", _id(arn), value, parent=branch_arn)
            else:
                run.op.fail(run.out, "AMPLIFY_WEBHOOK_" + status)
        run.row(webhook)


def _amplify(run, client, region, now):
    """승인된 Amplify 앱마다 필드·브랜치·웹훅을 읽음"""
    prefix = _prefix(run, "amplify", region) + "apps/"
    for arn in run.spec.service_resource_arns:
        if not arn.startswith(prefix) or not re.fullmatch(r"d[a-z0-9]{1,19}", arn[len(prefix):]):
            continue
        def app(arn=arn):
            _require(run, arn)
            app_id = arn[len(prefix):]
            detail = run.call(client.get_app, appId=app_id)["app"]
            _require(run, arn)
            if detail.get("appArn") != arn or detail.get("appId") != app_id:
                raise ValueError("AMPLIFY_APP_MISMATCH")
            _amplify_fields(run, detail, arn, region, arn, "AWS_AMPLIFY_APP")
            run.listing(lambda: _amplify_branches(run, client, region, arn, app_id))
            run.listing(lambda: _amplify_webhooks(run, client, region, arn, app_id))
        run.row(app)


COLLECTORS = {"amplify_values": _amplify}

"""
예산 안의 IAM 인벤토리(발급·자격증명 보고서·작업 근거를 따로 남긴다)

1. IAM 사용자를 나열하고 사용자마다 액세스 키와 (켰으면) SSH 공개 키·서명 인증서를 남긴다
2. (켰으면) 자격증명 보고서로 사용자·root 상태를 남긴다
3. (켰으면) 액세스 키마다 마지막 사용과 사용자·그룹 정책 요약을 붙인다
4. (켰으면) 같은 연결의 다른 서비스 인벤토리(resource_inventory_sync)
5. (켰으면) 인벤토리에 없는 노출 AKIA 키의 소유자 조회
6. (켰으면) 중앙 root 감사(root_audit_engine)
7. 한도에 걸렸으면 끝내지 못한 작업에 그 사유를 남기고, 작업마다 OPERATION 관측을 남긴다

비밀 값은 가져오지 않는다. 거절·실패·잘못된 행은 사유 코드로 남겨 부분 수집으로 다루며 빈 목록이나 삭제 근거로
쓰지 않는다. SaaS·클라우드 응답 본문·오류 문구는 저장하지 않는다.
"""
from __future__ import annotations

import csv
import hashlib
import io
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime

from botocore.exceptions import ClientError
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cremore.config import (
    AWS_CREDENTIAL_REPORT_POLL_SECONDS,
    AWS_CREDENTIAL_REPORT_WAIT_SECONDS,
    AWS_IAM_INVENTORY_PAGE_SIZE,
    AWS_IAM_OWNER_LOOKUP_LIMIT,
)
from cremore.engine.aws.investigation.key_usage_engine import normalize_last_used
from cremore.engine.coverage.collection_budget_engine import CollectionLimitError, iso
from cremore.engine.coverage.coverage_model import (
    AWSResource,
    IAMPolicySummary,
    Observation,
    in_scope,
)
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

_FLAGS = ("password_enabled", "mfa_active", "access_key_1_active", "access_key_2_active",
          "cert_1_active", "cert_2_active")
_SENTINELS = {"": "NOT_RETURNED", "N/A": "NOT_APPLICABLE", "no_information": "NO_INFORMATION",
              "not_supported": "NOT_SUPPORTED"}
_DENIED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}


@dataclass
class InventoryOperation:
    """작업 하나의 요청·레코드·완료·실패 집계(OPERATION 보고용)"""

    name: str
    requested: bool = True
    requests: int = 0
    records: int = 0
    completed: int = 0
    failures: int = 0
    reason: str | None = None
    lookup_results: list[dict] = field(default_factory=list)

    def track(self, fn):
        """
        요청 수를 세도록 호출 함수를 감쌈

        Args:
            fn: 세어 둘 호출 함수 (예: client.list_users)

        Returns:
            Callable: 부를 때마다 requests를 1 올리고 fn의 결과를 돌려주는 함수
        """
        def call(**kwargs):
            self.requests += 1
            return fn(**kwargs)
        return call

    def fail(self, out, reason):
        """
        실패 하나를 기록하고 부분 수집 사유에 더함

        Args:
            out: 수집 결과 (Collection)
            reason: 사유 코드 (예: 'IAM_USER_LIST_FAILED', 보고에는 첫 사유만 남는다)
        """
        self.failures += 1
        self.reason = self.reason or reason
        out.reasons.add(reason)

    def report(self):
        """
        OPERATION 관측에 담을 작업 보고

        Returns:
            dict: name·status·requests·records·reason
                (status는 NOT_REQUESTED·COMPLETE·PARTIAL·FAILED)
        """
        status = "COMPLETE"
        if not self.requested:
            status = "NOT_REQUESTED"
        elif self.failures:
            status = "PARTIAL" if self.completed or self.records else "FAILED"
        result = {"name": self.name, "status": status, "requests": self.requests,
                  "records": self.records, "reason": self.reason}
        if self.name == "LOOKUP_ACCESS_KEY_OWNERS":
            result["lookup_results"] = self.lookup_results
        return result


def inventory_failure(exc, fallback):
    """거절 오류면 fallback의 _FAILED를 _DENIED로 바꾼 코드, 아니면 fallback

    Args:
        exc: SDK 호출에서 발생한 예외.
        fallback: 권한 거절 외의 오류에 쓸 고정 실패 코드.

    Returns:
        str: 권한 거절이면 _FAILED 접미사를 _DENIED로 바꾼 코드, 아니면 fallback.
    """
    return fallback.removesuffix("_FAILED") + "_DENIED" if error_code(exc) in _DENIED else fallback


def iam_pages(out, op, fn, field, **kwargs):
    """IAM 쪽 응답의 모양(목록·IsTruncated·Marker)을 확인하며 쪽을 넘김

    Args:
        out: 공유 요청·페이지 예산과 수집 결과를 가진 Collection.
        op: 이 IAM 작업의 요청·완료 수 보고.
        fn: 페이지 하나를 요청할 SDK 함수.
        field: 응답의 항목 목록 필드 이름.
        **kwargs: 첫 요청부터 전달할 조회 조건.

    Returns:
        Iterator: 응답 형식과 페이지 토큰을 검증한 IAM 목록 항목 반복자.
    """
    def checked(**params):
        response = fn(**params)
        if (not isinstance(response, dict) or not isinstance(response.get(field), list)
                or not isinstance(response.get("IsTruncated", False), bool)
                or (response.get("Marker") is not None and not isinstance(response["Marker"], str))):
            raise ValueError("INVALID_IAM_PAGE")
        return response
    return out.pages(op.track(checked), field, **kwargs)


def time_text(value):
    """SaaS·클라우드 시각을 ISO 문자열로 바꿈 (시간대가 없거나 40자를 넘으면 거절)

    Args:
        value: datetime 또는 SaaS·클라우드 응답의 ISO 시각 문자열.

    Returns:
        str: 시간대가 있는 40자 이하 ISO 문자열. 파싱·시간대 조건이 맞지 않으면 ValueError.
    """
    text = iso(value)
    if not isinstance(text, str) or len(text) > 40:
        raise ValueError("INVALID_TIME")
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError("TIMEZONE_REQUIRED")
    return text


def _report_field(value, *, timestamp=False, region=False):
    """자격증명 보고서 칸 하나의 (값, 상태): 표지 값(N/A·no_information 등)과 잘못된 값은 빈 값과 그 상태"""
    if value is None:
        return "", "NOT_RETURNED"
    if value in _SENTINELS:
        return "", _SENTINELS[value]
    try:
        if timestamp:
            return time_text(value), "AVAILABLE"
        pattern = r"[a-z][a-z0-9-]{0,63}" if region else r"[A-Za-z0-9][A-Za-z0-9.-]{0,127}"
        if not re.fullmatch(pattern, value):
            raise ValueError("INVALID_REPORT_FIELD")
        return value, "AVAILABLE"
    except (TypeError, ValueError):
        logger.debug("_report_field: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return "", "INVALID"


def _report_metadata(row, generated_at):
    """보고서 행 하나의 메타데이터(비밀번호·키 두 개·인증서 두 개)와 잘못된 칸이 있는지"""
    report = {"generated_at": generated_at, "field_status": {}, "access_keys": [], "certificates": []}
    columns = {"user_created_at": "user_creation_time", "password_last_used_at": "password_last_used",
               "password_last_changed_at": "password_last_changed", "password_next_rotation_at": "password_next_rotation"}
    for name, column in columns.items():
        report[name], report["field_status"][name] = _report_field(row.get(column), timestamp=True)
    for name in ("password_enabled", "mfa_active"):
        report["field_status"][name] = _flag_state(row.get(name))
    for slot in (1, 2):
        key = {"slot": slot, "active": {"true": True, "false": False}.get(row.get(f"access_key_{slot}_active")),
               "field_status": {"active": _flag_state(row.get(f"access_key_{slot}_active"))}}
        columns = {"last_rotated_at": "last_rotated", "last_used_at": "last_used_date",
                   "last_used_region": "last_used_region", "last_used_service": "last_used_service"}
        for name, suffix in columns.items():
            key[name], key["field_status"][name] = _report_field(
                row.get(f"access_key_{slot}_{suffix}"), timestamp=name.endswith("_at"), region=name.endswith("region"))
        report["access_keys"].append(key)
        rotated, state = _report_field(row.get(f"cert_{slot}_last_rotated"), timestamp=True)
        report["certificates"].append({"slot": slot,
            "active": {"true": True, "false": False}.get(row.get(f"cert_{slot}_active")),
            "last_rotated_at": rotated, "field_status": {
                "active": _flag_state(row.get(f"cert_{slot}_active")), "last_rotated_at": state}})
    invalid = any(status == "INVALID" for status in report["field_status"].values())
    invalid |= any("INVALID" in entry["field_status"].values() for entry in report["access_keys"] + report["certificates"])
    invalid |= any(row.get(name) not in (None, "true", "false", *_SENTINELS) for name in _FLAGS)
    return report, invalid


def _flag_state(value):
    """보고서의 true/false 칸 상태: AVAILABLE·NOT_RETURNED·표지 값의 상태·INVALID"""
    if value in ("true", "false"):
        return "AVAILABLE"
    return "NOT_RETURNED" if value is None else _SENTINELS.get(value, "INVALID")


def credential_report(out, client, op):
    """자격증명 보고서를 받아 행마다 USER_STATUS·ROOT_STATUS 관측을 남김(아직 만드는 중이면 PENDING 사유)

    Args:
        out: 관측과 부분 수집 사유를 누적할 Collection.
        client: IAM 읽기 클라이언트.
        op: 자격증명 보고서 작업의 요청·관측·완료 수 보고.
    """
    try:
        generated = out.call(op.track(client.generate_credential_report))
        # 처음 요청하면 AWS가 보고서를 몇 초 동안 만들어, 첫 수집이 늘 일부 완료로 끝났다. 정한 시간 안에서
        # 다시 물어 완성되면 읽는다(요청 예산·취소 확인은 매번 적용된다)
        deadline = time.monotonic() + AWS_CREDENTIAL_REPORT_WAIT_SECONDS
        while generated.get("State") in ("STARTED", "INPROGRESS") and time.monotonic() < deadline:
            out.checkpoint()
            time.sleep(AWS_CREDENTIAL_REPORT_POLL_SECONDS)
            generated = out.call(op.track(client.generate_credential_report))
        if generated.get("State") not in ("STARTED", "INPROGRESS", "COMPLETE"):
            raise ValueError("INVALID_REPORT_STATE")
        if generated.get("State") != "COMPLETE":
            op.fail(out, "CREDENTIAL_REPORT_PENDING")
            return
        response = out.call(op.track(client.get_credential_report))
        raw = response["Content"]
        if not isinstance(raw, bytes):
            raise TypeError("INVALID_REPORT_CONTENT")
        if len(raw) > out.spec.max_value_bytes:
            raise CollectionLimitError("REPORT_SIZE_LIMIT")
        generated_at = time_text(response.get("GeneratedTime"))
        rows = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
        if (not rows.fieldnames or not {"user", "arn"}.issubset(rows.fieldnames)
                or len(set(rows.fieldnames)) != len(rows.fieldnames)):
            raise ValueError("INVALID_REPORT_COLUMNS")
        root_seen = False
        seen = set()
        for row in rows:
            out.checkpoint()
            try:
                root = row.get("user") == "<root_account>"
                arn = row["arn"]
                if (not isinstance(row.get("user"), str) or not row["user"]
                        or (root != arn.endswith(":root"))):
                    raise ValueError("INVALID_REPORT_PRINCIPAL")
                if arn in seen:
                    op.fail(out, "CREDENTIAL_REPORT_DUPLICATE_PRINCIPAL")
                    continue
                report, invalid = _report_metadata(row, generated_at)
                item = Observation(reference=arn, account_id=out.spec.account_id,
                    principal_arn=arn, evidence="ROOT_STATUS" if root else "USER_STATUS",
                    created_at=generated_at if root else report["user_created_at"], iam_report=report,
                    **{key: {"true": True, "false": False}.get(row.get(key)) for key in _FLAGS})
                if not in_scope(out.spec, item) or (not root and arn.rsplit("/", 1)[-1] != row["user"]):
                    raise ValueError("REPORT_SCOPE_MISMATCH")
                out.add(item)
                seen.add(arn)
                root_seen |= root
                op.records += 1
                if invalid:
                    op.fail(out, "CREDENTIAL_REPORT_INVALID_FIELD")
            except CollectionLimitError:
                raise
            except Exception as error:  # 잘못된 SaaS·클라우드 행은 인벤토리에도 오류에도 넣지 않는다
                logger.debug("credential_report: %s handled with a fallback", type(error).__name__, exc_info=True, extra=STACK_ONLY)
                op.fail(out, "CREDENTIAL_REPORT_INVALID_ROW")
        if not root_seen:
            op.fail(out, "ROOT_REPORT_ROW_MISSING")
        if not op.failures:
            op.completed += 1
    except CollectionLimitError:
        raise
    except Exception as exc:  # SaaS·클라우드 내용이 오류 문구가 되면 안 된다
        logger.debug("credential_report: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        op.fail(out, inventory_failure(exc, "CREDENTIAL_REPORT_FAILED"))


def _principal_parameters(user):
    """목록 호출에 붙일 UserName 인자 (user가 None이면 root라 없음)"""
    return {"UserName": user["UserName"]} if user is not None else {}


def _principal_matches(row, user, location):
    """목록 행이 조회한 주체(사용자 또는 root)의 것인지"""
    if user is not None:
        return row.get("UserName", user["UserName"]) == user["UserName"]
    return row.get("UserName") in (None, "", "root", "<root_account>", location["account_id"])


def user_credentials(out, client, user, location, op):
    """사용자 하나(user가 None이면 root)의 액세스 키 발급 관측

    Args:
        out: 액세스 키 관측을 누적할 Collection.
        client: IAM 읽기 클라이언트.
        user: UserName 등을 가진 IAM 사용자 응답. None이면 root 사용자.
        location: 관측에 넣을 reference·principal_arn·account_id 등의 위치 필드.
        op: 이 발급 목록 작업의 요청·관측 수 보고.
    """
    fallback = "IAM_KEY_LIST_FAILED"
    try:
        for key in iam_pages(out, op, client.list_access_keys, "AccessKeyMetadata", **_principal_parameters(user), MaxItems=AWS_IAM_INVENTORY_PAGE_SIZE):
            try:
                if not _principal_matches(key, user, location):
                    raise ValueError("KEY_OWNER_MISMATCH")
                if key["Status"] not in ("Active", "Inactive"):
                    raise ValueError("INVALID_KEY_STATUS")
                item = Observation(**location, evidence="ISSUED", credential_type="AWS_ACCESS_KEY",
                    identifier=key["AccessKeyId"], state=key["Status"], created_at=iso(key.get("CreateDate")))
                out.add(item)
                op.records += 1
            except CollectionLimitError:
                raise
            except Exception as error:  # 정상 키는 남기고 잘못된 행은 미완료로 분류한다
                logger.debug("user_credentials: %s handled with a fallback", type(error).__name__, exc_info=True, extra=STACK_ONLY)
                op.fail(out, fallback.removesuffix("_FAILED") + "_INVALID_ROW")
        op.completed += 1
    except CollectionLimitError:
        raise
    except Exception as exc:  # 사용자 하나가 거절돼도 다른 사용자·원본을 막지 않는다
        logger.debug("user_credentials: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        reason = inventory_failure(exc, fallback)
        op.fail(out, reason)
        out.unresolved(location, reason)


def service_credentials(out, client, user, location, op):
    """CodeCommit·Keyspaces 등 서비스별 자격증명의 공개 ID·상태를 읽는다."""
    try:
        rows = iam_pages(out, op, client.list_service_specific_credentials, "ServiceSpecificCredentials",
                         UserName=user["UserName"], MaxItems=AWS_IAM_INVENTORY_PAGE_SIZE)
        for row in rows:
            # Bedrock 장기 키처럼 만료가 있는 자격은 Expired로도 온다(ServiceSpecificCredentialMetadata)
            if (not isinstance(row, dict) or not _principal_matches(row, user, location)
                    or row.get("Status") not in ("Active", "Inactive", "Expired")):
                op.fail(out, "IAM_SERVICE_CREDENTIAL_ROW_INVALID")
                continue
            try:
                item = Observation(**location, evidence="ISSUED", credential_type="AWS_SERVICE_SPECIFIC_CREDENTIAL",
                                   identifier=row["ServiceSpecificCredentialId"], state=row["Status"],
                                   service=row["ServiceName"], created_at=iso(row.get("CreateDate")),
                                   expires_at=iso(row.get("ExpirationDate")),
                                   service_user_name=str(row.get("ServiceUserName") or ""),
                                   service_credential_alias=str(row.get("ServiceCredentialAlias") or ""))
            except (KeyError, TypeError, ValueError):
                logger.debug("IAM service credential metadata invalid", exc_info=True, extra=STACK_ONLY)
                op.fail(out, "IAM_SERVICE_CREDENTIAL_ROW_INVALID")
                continue
            out.add(item)
            op.records += 1
        op.completed += 1
    except CollectionLimitError:
        raise
    except Exception as exc:
        logger.debug("IAM service credential listing failed", exc_info=True, extra=STACK_ONLY)
        op.fail(out, inventory_failure(exc, "IAM_SERVICE_CREDENTIAL_LIST_FAILED"))


def public_credentials(out, client, user, location, op, *, ssh):
    """사용자 하나(user가 None이면 root)의 SSH 공개 키나 서명 인증서 발급 관측과 공개 키 지문

    Args:
        out: 공개 키·인증서 관측을 누적할 Collection.
        client: IAM 읽기 클라이언트.
        user: UserName 등을 가진 IAM 사용자 응답. None이면 root 사용자.
        location: 관측에 넣을 reference·principal_arn·account_id 등의 위치 필드.
        op: 이 발급 목록 작업의 요청·관측 수 보고.
        ssh: True이면 SSH 공개 키, False이면 서명 인증서를 읽는다.
    """
    from cremore.engine.detection.public_key_engine import MAX_KEY_BYTES, ssh_public_key_evidence

    fallback = "IAM_SSH_KEYS_FAILED" if ssh else "IAM_SIGNING_CERTIFICATES_FAILED"
    id_field = "SSHPublicKeyId" if ssh else "CertificateId"
    try:
        method = client.list_ssh_public_keys if ssh else client.list_signing_certificates
        field = "SSHPublicKeys" if ssh else "Certificates"
        for row in iam_pages(out, op, method, field, **_principal_parameters(user), MaxItems=AWS_IAM_INVENTORY_PAGE_SIZE):
            try:
                # IAM은 유효 기간이 지난 키·인증서를 Expired로 표시한다(SSHPublicKeyMetadata, SigningCertificate)
                if not _principal_matches(row, user, location) or row["Status"] not in ("Active", "Inactive", "Expired"):
                    raise ValueError("INVALID_PUBLIC_KEY_METADATA")
                item = Observation(**location, evidence="ISSUED",
                    credential_type="AWS_SSH_PUBLIC_KEY" if ssh else "AWS_SIGNING_CERTIFICATE",
                    identifier=row[id_field], state=row["Status"], created_at=iso(row.get("UploadDate")))
                # 본문 읽기가 거절돼도 발급 행은 남기되, 키가 같다고 주장하지 않는다
                try:
                    if ssh:
                        public = out.call(op.track(client.get_ssh_public_key), UserName=user["UserName"],
                                          SSHPublicKeyId=item.identifier, Encoding="SSH")["SSHPublicKey"]
                        if public["UserName"] != user["UserName"] or public[id_field] != item.identifier:
                            raise ValueError("PUBLIC_KEY_OWNER_MISMATCH")
                        evidence = ssh_public_key_evidence(public["SSHPublicKeyBody"])
                        if not evidence:
                            raise ValueError("INVALID_PUBLIC_KEY")
                    else:
                        body = row["CertificateBody"]
                        if not isinstance(body, str) or not 1 <= len(body) <= MAX_KEY_BYTES:
                            raise ValueError("INVALID_PUBLIC_CERTIFICATE")
                        certificate = x509.load_pem_x509_certificate(body.encode("ascii"))
                        if b"".join(certificate.public_bytes(Encoding.PEM).split()) != "".join(body.split()).encode("ascii"):
                            raise ValueError("INVALID_PUBLIC_CERTIFICATE")
                        spki = certificate.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
                        evidence = {"spki_sha256": hashlib.sha256(spki).hexdigest()}
                        # 인증서 자체의 유효 기간: IAM은 서명 인증서의 만료를 돌려주지 않는다
                        item = item.model_copy(update={
                            "expires_at": certificate.not_valid_after_utc.isoformat(),
                            "aws_resource": AWSResource(not_before=certificate.not_valid_before_utc.isoformat(),
                                                        subject=certificate.subject.rfc4514_string()[:512],
                                                        issuer=certificate.issuer.rfc4514_string()[:512])})
                    item = Observation.model_validate(item.model_dump() | {
                        "public_key_spki_sha256": evidence["spki_sha256"],
                        "public_key_ssh_sha256": evidence.get("ssh_sha256", "")})
                except CollectionLimitError:
                    logger.debug("public_credentials: operation could not complete", exc_info=True, extra=STACK_ONLY)
                    out.add(item)
                    op.records += 1
                    raise
                except Exception as exc:  # 메타데이터는 남기고 SaaS·클라우드 본문·오류는 저장하지 않는다
                    logger.debug("public_credentials: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                    op.fail(out, inventory_failure(exc, fallback.removesuffix("_FAILED") + "_BODY_FAILED"))
                out.add(item)
                op.records += 1
            except CollectionLimitError:
                raise
            except Exception as error:  # 잘못된 행이 다른 자격증명을 무효로 만들지 않는다
                logger.debug("public_credentials: %s handled with a fallback", type(error).__name__, exc_info=True, extra=STACK_ONLY)
                op.fail(out, fallback.removesuffix("_FAILED") + "_INVALID_ROW")
        op.completed += 1
    except CollectionLimitError:
        raise
    except Exception as exc:  # 나열이 거절되면 미완료일 뿐 삭제 근거가 아니다
        logger.debug("public_credentials: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        reason = inventory_failure(exc, fallback)
        op.fail(out, reason)
        out.unresolved(location, reason)






MAX_OWNER_LOOKUPS = AWS_IAM_OWNER_LOOKUP_LIMIT


def owner_lookup(out, client, sts, op, candidates, users_by_name, account_partition):
    """인벤토리에 없는 노출 AKIA ID를 이 계정의 어느 IAM 주체가 가졌는지 조회

    보내는 것은 키 ID뿐이고 비밀은 보내지 않는다. sts:GetAccessKeyInfo가 소유 계정을 알려 주고, 이 계정의 키만
    iam:GetAccessKeyLastUsed에 물어 그 UserName으로 소유 IAM 사용자를 안다. IAM이 사용자에 묶지 않는 키는 사용자가
    돌아오지 않는다. AWS 문서상 그런 키는 IAM 사용자나 root 사용자의 것뿐이므로, 그 답은 root 키 후보로만 남기고
    나열된 키로 다루지 않는다.

    Args:
        out: 키 소유 근거와 부분 수집 사유를 누적할 Collection.
        client: IAM 사용자·키 사용 정보 조회 클라이언트.
        sts: 키 ID의 소유 계정을 조회할 STS 클라이언트. 없으면 조회 불가 사유를 남긴다.
        op: 키 소유 조회의 요청·관측 수 보고.
        candidates: 노출된 액세스 키 ID 후보. None이면 후보 조회를 사용할 수 없는 상태.
        users_by_name: 이미 나열한 IAM 사용자 이름에서 ARN으로의 매핑.
        account_partition: 관측 ARN에 사용할 AWS 파티션.
    """
    from cremore.engine.aws.investigation.key_usage_engine import normalize_last_used

    if candidates is None or sts is None:
        op.fail(out, "KEY_OWNER_LOOKUP_UNAVAILABLE")
        return
    listed = {item.identifier for item in out.items if item.evidence == "ISSUED" and item.credential_type == "AWS_ACCESS_KEY"}
    pending = sorted({key for key in candidates if re.fullmatch(r"AKIA[A-Z0-9]{16}", key)} - listed)
    if len(pending) > MAX_OWNER_LOOKUPS:
        op.fail(out, "KEY_OWNER_LOOKUP_LIMIT")
    account = out.spec.account_id
    for key_id in pending[:MAX_OWNER_LOOKUPS]:
        try:
            try:
                owner_account = out.call(op.track(sts.get_access_key_info), AccessKeyId=key_id).get("Account")
            except ClientError as exc:
                # 요청 입력은 이 후보 ID 하나뿐이다: 거절은 그 키 하나의 모름이지 IAM 목록 실패나 폐기 근거가 아니다
                if (exc.operation_name != "GetAccessKeyInfo" or error_code(exc) != "ValidationError"
                        or exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") != 400):
                    raise
                op.lookup_results.append({"identifier": key_id, "outcome": "UNRESOLVED",
                                          "reason": "KEY_OWNER_IDENTIFIER_REJECTED"})
                continue
            if not isinstance(owner_account, str) or not re.fullmatch(r"[0-9]+", owner_account):
                raise ValueError("KEY_OWNER_ACCOUNT_INVALID")
            # 가짜 후보에 STS가 계정 ID 범위 밖 숫자를 줄 수 있다: 자르거나 채워 실제 주인으로 추정하지 않는다
            if len(owner_account) != 12:
                op.lookup_results.append({"identifier": key_id, "outcome": "UNRESOLVED",
                                          "reason": "KEY_OWNER_ACCOUNT_UNUSABLE"})
                continue
            if owner_account != account:
                op.lookup_results.append({"identifier": key_id, "outcome": "OTHER_ACCOUNT", "reason": None})
                continue  # 다른 계정의 키: 그 계정의 연결이 답한다
            answer = out.call(op.track(client.get_access_key_last_used), AccessKeyId=key_id)
            used = normalize_last_used(answer["AccessKeyLastUsed"])
            user = answer.get("UserName")
            if user:
                arn = users_by_name.get(user) or out.call(op.track(client.get_user), UserName=user)["User"]["Arn"]
                if not isinstance(arn, str) or arn.rsplit("/", 1)[-1] != user or f":iam::{account}:user/" not in arn:
                    raise ValueError("KEY_OWNER_MISMATCH")
                item = Observation(reference=arn, principal_arn=arn, account_id=account, evidence="KEY_OWNER",
                                   credential_type="AWS_ACCESS_KEY", identifier=key_id, state="OBSERVED",
                                   last_used_at=iso(used.at))
            else:
                item = Observation(reference=f"arn:{account_partition}:iam::{account}:root", account_id=account,
                                   evidence="KEY_OWNER", credential_type="AWS_ACCESS_KEY", identifier=key_id,
                                   state="OBSERVED", last_used_at=iso(used.at), reason="OWNER_USER_NOT_RETURNED")
            out.add(item)
            op.records += 1
            op.lookup_results.append({"identifier": key_id, "outcome": "OWNER_OBSERVED", "reason": None})
        except CollectionLimitError:
            raise
        except Exception as exc:  # 답이 없는 조회는 모름이며 "이 계정 것이 아님"이 아니다
            logger.debug("owner_lookup: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            op.fail(out, inventory_failure(exc, "KEY_OWNER_LOOKUP_FAILED"))
    op.completed += 1



def last_used(out, client, op, checked_at):
    """발급된 액세스 키마다 마지막 사용(서비스·리전·시각)을 붙임

    Args:
        out: 발급된 액세스 키 관측을 가진 Collection. 사용 정보를 해당 관측에 덧붙인다.
        client: IAM GetAccessKeyLastUsed 클라이언트.
        op: 마지막 사용 조회의 요청·관측 수 보고.
        checked_at: 사용 정보 확인 시각의 ISO 문자열.
    """
    for index, item in enumerate(out.items):
        if item.evidence != "ISSUED" or item.credential_type != "AWS_ACCESS_KEY":
            continue
        try:
            response = out.call(op.track(client.get_access_key_last_used), AccessKeyId=item.identifier)
            if response.get("UserName", item.principal_arn.rsplit("/", 1)[-1]) != item.principal_arn.rsplit("/", 1)[-1]:
                raise ValueError("LAST_USED_OWNER_MISMATCH")
            used = normalize_last_used(response["AccessKeyLastUsed"])
            metadata = {"status": "AVAILABLE" if used.at else "NO_INFORMATION", "checked_at": checked_at,
                        "service": used.service, "region": used.region}
            last_used_at = iso(used.at)
            op.completed += 1
            op.records += 1
        except CollectionLimitError:
            raise
        except Exception as exc:  # 보강에 실패해도 알려진 발급 키를 지우지 않는다
            logger.debug("last_used: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            reason = inventory_failure(exc, "IAM_LAST_USED_FAILED")
            op.fail(out, reason)
            metadata = {"status": "DENIED" if error_code(exc) in _DENIED else "FAILED",
                        "checked_at": checked_at, "reason": reason}
            last_used_at = ""
        out.items[index] = Observation.model_validate(item.model_dump() | {
            "last_used_at": last_used_at, "iam_last_used": metadata})


def identity_policies(out, client, op, checked_at):
    """발급 키의 사용자·그룹 정책을 한 번씩 읽어 요약한다. 실효 권한 판정은 하지 않는다.

    Args:
        out: 발급 관측과 공유 요청 예산·승인 checkpoint를 가진 Collection.
        client: 승인된 계정의 읽기 전용 IAM client.
        op: 정책 조회 작업의 요청·관측·완료 보고.
        checked_at: 정책을 조회한 시각의 ISO 문자열.
    """
    from cremore.engine.aws.investigation.identity_policy_sync import collect_identity_policies

    interrupted = None

    class BudgetedIAM:
        def __getattr__(self, name):
            def call(**kwargs):
                nonlocal interrupted
                if interrupted is not None:
                    raise interrupted
                # 정책 엔진은 SaaS·클라우드 실패를 결과에 담는다. 예산·lease·승인 취소는 그 경계 밖으로 다시 올린다.
                try:
                    out.charge()
                except Exception as exc:
                    interrupted = exc
                    raise
                try:
                    return op.track(getattr(client, name))(**kwargs)
                finally:
                    try:
                        out.checkpoint()
                    except Exception as exc:
                        interrupted = exc
                        raise
            return call

    by_principal = {}
    for index, item in enumerate(out.items):
        if item.evidence != "ISSUED" or item.credential_type != "AWS_ACCESS_KEY":
            continue
        if item.principal_arn not in by_principal:
            snapshot = collect_identity_policies(BudgetedIAM(), item.principal_arn)
            if interrupted is not None:
                raise interrupted
            summary, errors = snapshot.get("summary") or {}, snapshot.get("errors") or []
            status = snapshot["collection_status"]
            if status == "FAILED" and errors and all(e["error_code"] in _DENIED for e in errors):
                status = "DENIED"
            reason = "IAM_POLICY_READ_DENIED" if status == "DENIED" else "IAM_POLICY_READ_FAILED" if errors else None
            names = list(dict.fromkeys(p["name"] for p in snapshot.get("policies") or []))
            try:
                evidence = IAMPolicySummary(status=status, checked_at=checked_at, policy_names=names[:100],
                    allow_actions=summary.get("allowed_actions", []), deny_statements=summary.get("deny_statements", 0),
                    conditional_statements=summary.get("conditional_statements", 0),
                    permissions_boundary=summary.get("permissions_boundary", False),
                    truncated=len(names) > 100 or bool(snapshot.get("statements_truncated") or summary.get("allowed_actions_truncated")
                        or any(s.get("truncated") for p in snapshot.get("policies", []) for s in p["statements"])),
                    reason=reason)
            except ValueError:
                logger.debug("identity_policies: invalid policy summary", exc_info=True, extra=STACK_ONLY)
                reason = "IAM_POLICY_RESPONSE_INVALID"
                evidence = IAMPolicySummary(status="FAILED", checked_at=checked_at, reason=reason)
            by_principal[item.principal_arn] = evidence
            if reason:
                op.fail(out, reason)
            else:
                op.completed += 1
            op.records += 1
        out.items[index] = item.model_copy(update={"iam_policies": by_principal[item.principal_arn]})

"""
IAM 사용자 키 밖의 예산 안 AWS 인벤토리: 공개키·인증서·서비스 키

목록마다 IAM 연결이 명시적으로 고른 것(``ConnectionSpec.resource_inventories``·``service_key_values``)이며, IAM 실행과
같은 스캐너 세션·요청 예산·checkpoint로 읽는다. 공개 재료는 SPKI·SSH SHA-256 지문으로만 남긴다. 서비스 키 값은
메모리에서 읽어, 노출 engine이 같은 바이트에 계산하는 설치 키 HMAC(``cremore.engine.detection.fingerprint_engine``)으로만
남긴다. 응답에 담긴 그 밖의 것(인증서 본문·CRL 데이터·세션 정책·키 값)은 남기지 않으며, 거절·실패한 목록은 부재가
아니라 미완료 수집 근거다.
"""
from __future__ import annotations

import functools
import hashlib
import logging
import re

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from cremore.config import (
    AWS_ACM_CERTIFICATE_PAGE_SIZE,
    AWS_API_GATEWAY_KEY_PAGE_SIZE,
    AWS_APPSYNC_PAGE_SIZE,
    AWS_CLOUDFRONT_PUBLIC_KEY_PAGE_SIZE,
    AWS_COGNITO_PAGE_SIZE,
    AWS_IAM_INVENTORY_PAGE_SIZE,
    AWS_IOT_CERTIFICATE_PAGE_SIZE,
    AWS_LOCATION_KEY_PAGE_SIZE,
)
from cremore.engine.aws import consumer_inventory_sync as consumer_inventory
from cremore.engine.aws import database_inventory_sync as database_inventory
from cremore.engine.aws import ivs_metadata_sync as service_metadata
from cremore.engine.aws import log_inventory_sync as log_inventory
from cremore.engine.aws.iam_inventory_sync import InventoryOperation, inventory_failure
from cremore.engine.aws.inventory_value_engine import partition, timestamp_text
from cremore.engine.coverage.collection_budget_engine import CollectionLimitError
from cremore.engine.coverage.coverage_model import AWS_GLOBAL_INVENTORIES, AWSResource, Observation
from cremore.engine.detection.fingerprint_engine import fingerprint
from cremore.engine.detection.public_key_engine import MAX_KEY_BYTES, ssh_public_key_evidence
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 모든 키 유형을 묻지 않으면 ACM은 RSA_2048(또는 RSA_1024/RSA_2048) 인증서만 나열한다
# (https://docs.aws.amazon.com/acm/latest/APIReference/API_Filters.html)
ACM_KEY_TYPES = ("RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1")
# GetCertificate는 발급된 적 있는 인증서에만 답한다
_ACM_READABLE = {"ISSUED", "EXPIRED", "REVOKED", "INACTIVE"}
_PEM_CERT = "-----BEGIN CERTIFICATE-----"
# 선택지마다 보고하는 작업 이름(CollectionOperation 이름)
OPERATIONS = {
    "roles_anywhere": "LIST_ROLES_ANYWHERE", "ec2_key_pairs": "DESCRIBE_EC2_KEY_PAIRS",
    "iam_server_certificates": "LIST_SERVER_CERTIFICATES",
    "cloudfront_public_keys": "LIST_CLOUDFRONT_PUBLIC_KEYS", "iot_certificates": "LIST_IOT_CERTIFICATES",
    "acm_certificates": "LIST_ACM_CERTIFICATES",
    "api_gateway": "GET_API_GATEWAY_KEYS", "appsync": "LIST_APPSYNC_API_KEYS",
    "cognito_client_secrets": "LIST_COGNITO_CLIENT_SECRETS", "location": "LIST_LOCATION_KEYS",
    "appsync_events": "LIST_APPSYNC_EVENT_API_KEYS",
}
# 선택지마다 읽는 SDK client
SERVICES = {
    "roles_anywhere": "rolesanywhere", "ec2_key_pairs": "ec2",
    "iam_server_certificates": "iam", "cloudfront_public_keys": "cloudfront", "iot_certificates": "iot",
    "acm_certificates": "acm", "api_gateway": "apigateway",
    "appsync": "appsync", "cognito_client_secrets": "cognito-idp", "location": "location",
    "appsync_events": "appsync",
}


@functools.lru_cache(maxsize=128)
def _offered_regions(service: str, partition_name: str) -> frozenset:
    """SDK 엔드포인트 목록에서 이 서비스가 있는 리전"""
    import boto3

    return frozenset(boto3.session.Session().get_available_regions(service, partition_name=partition_name))


def not_offered(exc, service: str, region: str | None) -> bool:
    """
    그 리전에 이 서비스가 없어 연결하지 못한 것인지

    연결 실패(EndpointConnectionError, 프록시를 거치면 ProxyConnectionError)이고 SDK 엔드포인트 목록에도 그 리전이
    없을 때만 그렇다고 본다. 목록이 낡아 실제로는
    서비스가 있는 리전이면 호출이 성공하므로 건너뛰지 않는다. 서비스가 없는 리전에는 읽을 것이 없다.

    Args:
        exc: 호출이 올린 예외
        service: SDK 서비스 이름 (예: 'iot')
        region: 리전 (전역 호출이면 None)

    Returns:
        bool: 서비스가 없는 리전이면 True

    Examples:
        IoT를 ap-northeast-3(오사카)에서 부를 때의 EndpointConnectionError -> True
    """
    from botocore.exceptions import EndpointConnectionError, ProxyConnectionError

    return (region is not None and isinstance(exc, (EndpointConnectionError, ProxyConnectionError))
            and region not in _offered_regions(service, partition(region)))




def _text(value, limit=256):
    return value[:limit] if isinstance(value, str) else ""




def _identifier(value: str) -> str:
    """식별자에 쓸 수 없는 문자를 '.'으로 바꾸고 128자로 자름"""
    return re.sub(r"[^A-Za-z0-9_+=,.@-]", ".", value)[:128]


def certificates(pem):
    """
    PEM 덩어리 속 모든 인증서의 지문과 유효 기간·주체

    인증서 말고 다른 것(개인키, 뒤따르는 데이터)이 있는 묶음은 통째로 거절한다.

    Args:
        pem: PEM 문자열 (인증서 20개까지)

    Returns:
        list[tuple]: [(spki_sha256, not_before, not_after, subject, issuer)], 거절하면 []
    """
    if not isinstance(pem, str) or not 1 <= len(pem) <= MAX_KEY_BYTES or "PRIVATE KEY" in pem:
        return []
    try:
        loaded = x509.load_pem_x509_certificates(pem.encode("ascii"))
    except (ValueError, TypeError, UnicodeError):
        logger.debug("certificates: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return []
    if not loaded or len(loaded) != pem.count(_PEM_CERT) or len(loaded) > 20:
        return []
    out = []
    for certificate in loaded:
        spki = certificate.public_key().public_bytes(serialization.Encoding.DER,
                                                     serialization.PublicFormat.SubjectPublicKeyInfo)
        out.append((hashlib.sha256(spki).hexdigest(), certificate.not_valid_before_utc.isoformat(),
                    certificate.not_valid_after_utc.isoformat(), certificate.subject.rfc4514_string()[:512],
                    certificate.issuer.rfc4514_string()[:512]))
    return out


def public_key_digest(pem):
    """
    PEM 공개키 하나의 SPKI SHA-256

    Args:
        pem: PEM 공개키 문자열 (개인키가 섞이면 거절)

    Returns:
        str: 16진수 지문, 읽을 수 없으면 빈 문자열
    """
    if not isinstance(pem, str) or not 1 <= len(pem) <= MAX_KEY_BYTES or "PRIVATE KEY" in pem:
        return ""
    try:
        public = serialization.load_pem_public_key(pem.strip().encode("ascii"))
    except (ValueError, TypeError, UnicodeError):
        logger.debug("public_key_digest: operation could not complete", exc_info=True, extra=STACK_ONLY)
        return ""
    return hashlib.sha256(public.public_bytes(serialization.Encoding.DER,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


class _Run:
    """선택지 하나의 읽기: 공용 예산(Collection), 그 작업 보고, 지문 키"""

    def __init__(self, out, op, key, account, *, client_for=None):
        self.out, self.op, self.key, self.account = out, op, key, account
        self.spec, self.client_for = out.spec, client_for

    def check(self):
        """수집의 취소·시간·요청 예산을 현재 시점에 다시 확인한다.

        Args:
            없음.

        Returns:
            None: 수집을 계속할 수 있을 때 반환한다. 한도 도달 시 예외가 전파된다.
        """
        self.out.checkpoint()

    def approved(self, arn):
        """승인한 리소스 ARN이고 이 계정·고른 리전 것인지

        Args:
            arn: 요청하려는 리소스 ARN.

        Returns:
            bool: 승인 목록에 있고 현재 계정과 선택한 리전에 속하는 ARN이면 True.
        """
        if not isinstance(arn, str) or arn not in self.spec.service_resource_arns:
            return False
        parts = arn.split(":", 5)
        return len(parts) == 6 and parts[3] in self.spec.regions and parts[4] == self.account

    def call(self, fn, **kwargs):
        """SaaS·클라우드 호출을 작업 보고에 기록하고 성공·실패 뒤 예산을 확인한다.

        Args:
            fn: 호출할 SDK 함수.
            **kwargs: SDK 함수에 전달할 이름 있는 인자.

        Returns:
            object: SaaS·클라우드 호출의 원래 응답.
        """
        try:
            return self.out.call(self.op.track(fn), **kwargs)
        finally:
            self.check()

    def pages(self, fn, field, token_in, token_out, **kwargs):
        """쪽별 예산 확인과 응답 형식 검사를 붙여 목록 조회를 위임한다.

        Args:
            fn: 다음 페이지를 요청할 SDK 함수.
            field: 응답에서 항목 목록을 담는 필드 이름.
            token_in: 다음 페이지 토큰을 넣는 요청 필드 이름.
            token_out: 다음 페이지 토큰을 읽는 응답 필드 이름.
            **kwargs: 첫 요청부터 전달할 조회 조건.

        Returns:
            Iterator: 수집기의 페이지 순회 규칙에 따라 반환되는 항목 반복자.
        """
        def checked(**params):
            response = fn(**params)
            self.check()
            if not isinstance(response, dict) or not isinstance(response.get(field, []), list):
                raise TypeError("INVALID_PAGE")
            return response
        return self.out.pages(self.op.track(checked), field, token_in=token_in, token_out=token_out, **kwargs)

    def add(self, **fields):
        """리소스 관측을 수집기에 넣고 실제 추가된 행 수만 보고에 누적한다.

        Args:
            **fields: Observation 필드. aws_resource가 있으면 AWSResource로 변환한다.

        Returns:
            None: 수집 결과와 작업의 records 수를 갱신한다.
        """
        resource = fields.pop("aws_resource", None)
        item = Observation(account_id=self.account, **fields,
                           aws_resource=AWSResource(**resource) if resource is not None else None)
        before = len(self.out.items)
        self.out.add(item)
        self.op.records += len(self.out.items) - before

    def row(self, fn, *args):
        """SaaS·클라우드 행 하나: 잘못됐거나 거절된 행은 미완료 근거일 뿐 다른 행을 멈추지 않는다

        Args:
            fn: SaaS·클라우드 행 하나를 처리할 함수.
            *args: 행 처리 함수에 전달할 위치 인자.
        """
        try:
            fn(*args)
        except CollectionLimitError:
            raise
        except Exception as exc:  # SaaS·클라우드 내용이 오류 문구가 되지 않는다
            logger.debug("_Run.row: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            denied = inventory_failure(exc, "X_FAILED") == "X_DENIED"
            self.op.fail(self.out, self.op.name + ("_DENIED" if denied else "_ROW_INVALID"))

    def listing(self, fn):
        """서비스가 읽는 여러 목록 중 하나: 실패는 미완료 근거이고 다른 목록은 계속 돈다

        Args:
            fn: 서비스의 목록 하나를 읽고 관측에 넣는 인자 없는 함수.
        """
        try:
            fn()
        except CollectionLimitError:
            raise
        except Exception as exc:  # SaaS·클라우드 내용이 오류 문구가 되지 않는다
            logger.debug("_Run.listing: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
            self.op.fail(self.out, inventory_failure(exc, self.op.name + "_FAILED"))

    def value(self, value):
        """SaaS·클라우드가 돌려준 값의 (keyed HMAC, 키 ID). 값 자체는 호출자가 버린다

        Args:
            value: 메모리에서만 지문을 계산할 비밀 문자열.

        Returns:
            tuple[str, str]: 설치 키로 계산한 HMAC 지문과 그 키의 SHA-256 식별자. 길이·형식이 틀리면 TypeError.
        """
        if (not isinstance(value, str) or not 1 <= len(value.encode("utf-8"))
                <= min(self.spec.max_value_bytes, 65536)):
            raise TypeError("INVALID_VALUE")
        return fingerprint(value.encode("utf-8"), key=self.key), hashlib.sha256(self.key).hexdigest()


def _state(enabled=None, expires="", now=None):
    """만료·켜짐 여부로 정한 상태: Expired·Active·Inactive·UNKNOWN"""
    if expires and now and expires <= now:
        return "Expired"
    return "UNKNOWN" if enabled is None else "Active" if enabled else "Inactive"


def _roles_anywhere(run, client, region, now):
    # 서로 독립인 목록 네 개: 하나가 거절돼도(예: ListCrls) 다른 것을 가리지 않는다
    run.listing(lambda: _trust_anchors(run, client, region))
    run.listing(lambda: _profiles(run, client, region))
    run.listing(lambda: _crls(run, client, region))
    run.listing(lambda: _subjects(run, client, region, now))


def _trust_anchors(run, client, region):
    for anchor in run.pages(client.list_trust_anchors, "trustAnchors", "nextToken", "nextToken"):
        def trust_anchor(anchor=anchor):
            source = anchor.get("source") or {}
            source_type = source.get("sourceType") or ""
            data = (source.get("sourceData") or {}).get("x509CertificateData") if source_type == "CERTIFICATE_BUNDLE" else None
            base = {"reference": anchor["trustAnchorArn"], "region": region, "evidence": "ISSUED",
                    "credential_type": "AWS_ROLES_ANYWHERE_TRUST_ANCHOR", "created_at": timestamp_text(anchor.get("createdAt")),
                    "state": _state(anchor.get("enabled"))}
            resource = {"name": _text(anchor.get("name")), "enabled": anchor.get("enabled"), "source_type": source_type,
                        "parent_arn": _text((source.get("sourceData") or {}).get("acmPcaArn"), 2048)}
            found = certificates(data) if data else []
            if data and not found:
                run.op.fail(run.out, "ROLES_ANYWHERE_TRUST_ANCHOR_CERTIFICATE_INVALID")
            if not found:  # AWS Private CA 앵커는 인증서가 아니라 CA의 ARN을 담는다
                run.add(**base, identifier=_identifier(anchor["trustAnchorId"]), aws_resource=resource)
            for index, (spki, not_before, not_after, subject, issuer) in enumerate(found):
                suffix = f"-{index + 1}" if len(found) > 1 else ""
                run.add(**base, identifier=_identifier(anchor["trustAnchorId"] + suffix),
                        public_key_spki_sha256=spki, expires_at=not_after,
                        aws_resource={**resource, "not_before": not_before, "subject": subject, "issuer": issuer})
        run.row(trust_anchor)


def _crls(run, client, region):
    for crl in run.pages(client.list_crls, "crls", "nextToken", "nextToken"):
        run.row(lambda crl=crl: run.add(
            reference=crl["crlArn"], region=region, evidence="RESOURCE", credential_type="AWS_ROLES_ANYWHERE_CRL",
            identifier=_identifier(crl["crlId"]), created_at=timestamp_text(crl.get("createdAt")), state=_state(crl.get("enabled")),
            aws_resource={"name": _text(crl.get("name")), "enabled": crl.get("enabled"),
                          "parent_arn": _text(crl.get("trustAnchorArn"), 2048)}))


def _profiles(run, client, region):
    for profile in run.pages(client.list_profiles, "profiles", "nextToken", "nextToken"):
        run.row(lambda profile=profile: run.add(
            reference=profile["profileArn"], region=region, evidence="RESOURCE", credential_type="AWS_ROLES_ANYWHERE_PROFILE",
            identifier=_identifier(profile["profileId"]), created_at=timestamp_text(profile.get("createdAt")),
            state=_state(profile.get("enabled")),
            aws_resource={"name": _text(profile.get("name")), "enabled": profile.get("enabled"),
                          "role_arns": [arn for arn in profile.get("roleArns") or [] if isinstance(arn, str)][:250],
                          "scopes": [arn for arn in profile.get("managedPolicyArns") or [] if isinstance(arn, str)][:100]}))


def _subjects(run, client, region, now):
    for subject in run.pages(client.list_subjects, "subjects", "nextToken", "nextToken"):
        def observed(subject=subject):
            detail = run.call(client.get_subject, subjectId=subject["subjectId"])["subject"]
            if detail.get("subjectId", subject["subjectId"]) != subject["subjectId"]:
                raise ValueError("SUBJECT_MISMATCH")
            for credential in detail.get("credentials") or []:
                pem = credential.get("x509CertificateData")
                found = certificates(pem)
                if len(found) != 1 or not re.fullmatch(
                        r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*", pem):
                    run.op.fail(run.out, "ROLES_ANYWHERE_SUBJECT_CERTIFICATE_INVALID")
                    continue
                spki, not_before, not_after, name, issuer = found[0]
                run.add(reference=subject["subjectArn"], region=region, evidence="ISSUED",
                        credential_type="AWS_ROLES_ANYWHERE_CERTIFICATE",
                        identifier=_identifier(subject["subjectId"] + "-" + spki[:16]), public_key_spki_sha256=spki,
                        expires_at=not_after, last_used_at=timestamp_text(credential.get("seenAt")),
                        state="Expired" if not_after <= now else _state(credential.get("enabled")),
                        aws_resource={"subject": name, "issuer": issuer, "not_before": not_before,
                                      "enabled": credential.get("enabled"),
                                      "status": "FAILED" if credential.get("failed") is True else ""})
        run.row(observed)


def _ec2(run, client, region, now):
    response = run.call(client.describe_key_pairs, IncludePublicKey=True)
    for pair in response.get("KeyPairs") or []:
        def key_pair(pair=pair):
            evidence = ssh_public_key_evidence(pair.get("PublicKey") or "")
            if not evidence:
                run.op.fail(run.out, "EC2_KEY_PAIR_PUBLIC_KEY_INVALID")
            run.add(reference=f"arn:{partition(region)}:ec2:{region}:{run.account}:key-pair/{pair['KeyPairId']}",
                    region=region, evidence="ISSUED", credential_type="AWS_EC2_KEY_PAIR",
                    identifier=_identifier(pair["KeyPairId"]), created_at=timestamp_text(pair.get("CreateTime")), state="Active",
                    public_key_spki_sha256=evidence.get("spki_sha256", ""), public_key_ssh_sha256=evidence.get("ssh_sha256", ""),
                    aws_resource={"name": _text(pair.get("KeyName")), "key_type": _text(pair.get("KeyType"), 64)})
        run.row(key_pair)


def _server_certificates(run, client, region, now):
    for meta in run.pages(client.list_server_certificates, "ServerCertificateMetadataList", "Marker", "Marker", MaxItems=AWS_IAM_INVENTORY_PAGE_SIZE):
        def certificate(meta=meta):
            body = run.call(client.get_server_certificate, ServerCertificateName=meta["ServerCertificateName"])
            body = body["ServerCertificate"]
            if body["ServerCertificateMetadata"]["Arn"] != meta["Arn"]:
                raise ValueError("SERVER_CERTIFICATE_MISMATCH")
            # 말단 인증서만 본다: 체인은 이 인증서를 서명한 CA들이지 이 인증서의 키가 아니다
            found = certificates(body.get("CertificateBody"))
            if len(found) != 1:
                run.op.fail(run.out, "SERVER_CERTIFICATE_BODY_INVALID")
            spki, not_before, _, subject, issuer = found[0] if len(found) == 1 else ("", "", "", "", "")
            expires = timestamp_text(meta.get("Expiration"))
            run.add(reference=meta["Arn"], evidence="ISSUED", credential_type="AWS_IAM_SERVER_CERTIFICATE",
                    identifier=_identifier(meta["ServerCertificateId"]), created_at=timestamp_text(meta.get("UploadDate")),
                    expires_at=expires, state=_state(True, expires, now), public_key_spki_sha256=spki,
                    aws_resource={"name": _text(meta.get("ServerCertificateName")), "not_before": not_before,
                                  "subject": subject, "issuer": issuer})
        run.row(certificate)


def _cloudfront(run, client, region, now, account_partition):
    marker, seen = None, set()
    while True:
        response = run.call(client.list_public_keys, **({"Marker": marker} if marker else {}), MaxItems=AWS_CLOUDFRONT_PUBLIC_KEY_PAGE_SIZE)
        listing = response["PublicKeyList"]
        for summary in listing.get("Items") or []:
            run.row(lambda summary=summary: run.add(
                reference=f"arn:{account_partition}:cloudfront::{run.account}:public-key/{summary['Id']}",
                evidence="ISSUED", credential_type="AWS_CLOUDFRONT_PUBLIC_KEY", identifier=_identifier(summary["Id"]),
                created_at=timestamp_text(summary.get("CreatedTime")), state="Active",
                public_key_spki_sha256=public_key_digest(summary.get("EncodedKey")) or _bad(run, "CLOUDFRONT_PUBLIC_KEY_INVALID"),
                aws_resource={"name": _text(summary.get("Name"))}))
        marker = listing.get("NextMarker")
        if not marker:
            return
        if marker in seen:
            raise CollectionLimitError("PAGINATION_LOOP")
        seen.add(marker)


def _bad(run, reason):
    """실패 사유를 남기고 빈 지문을 돌려줌"""
    run.op.fail(run.out, reason)
    return ""


_IOT_STATES = {"ACTIVE": "Active", "INACTIVE": "Inactive", "REVOKED": "Revoked", "REGISTER_INACTIVE": "Inactive",
               "PENDING_TRANSFER": "Inactive", "PENDING_ACTIVATION": "Inactive"}


def _iot(run, client, region, now):
    for summary in run.pages(client.list_certificates, "certificates", "marker", "nextMarker", pageSize=AWS_IOT_CERTIFICATE_PAGE_SIZE):
        def certificate(summary=summary):
            detail = run.call(client.describe_certificate, certificateId=summary["certificateId"])["certificateDescription"]
            if detail["certificateArn"] != summary["certificateArn"]:
                raise ValueError("IOT_CERTIFICATE_MISMATCH")
            found = certificates(detail.get("certificatePem"))
            if len(found) != 1:
                run.op.fail(run.out, "IOT_CERTIFICATE_BODY_INVALID")
            spki, not_before, not_after, subject, issuer = found[0] if len(found) == 1 else ("", "", "", "", "")
            status = str(detail.get("status") or summary.get("status") or "")
            expires = timestamp_text((detail.get("validity") or {}).get("notAfter")) or not_after
            run.add(reference=summary["certificateArn"], region=region, evidence="ISSUED", credential_type="AWS_IOT_CERTIFICATE",
                    identifier=_identifier(summary["certificateId"]), created_at=timestamp_text(summary.get("creationDate")),
                    expires_at=expires, public_key_spki_sha256=spki,
                    state="Expired" if expires and expires <= now and status == "ACTIVE" else _IOT_STATES.get(status, "UNKNOWN"),
                    aws_resource={"status": status if re.fullmatch(r"[A-Z_]{1,40}", status) else "",
                                  "not_before": timestamp_text((detail.get("validity") or {}).get("notBefore")) or not_before,
                                  "subject": subject, "issuer": issuer})
        run.row(certificate)


_ACM_STATES = {"ISSUED": "Active", "EXPIRED": "Expired", "REVOKED": "Revoked", "INACTIVE": "Inactive"}


def _acm(run, client, region, now):
    for summary in run.pages(client.list_certificates, "CertificateSummaryList", "NextToken", "NextToken",
                             Includes={"keyTypes": list(ACM_KEY_TYPES)}, MaxItems=AWS_ACM_CERTIFICATE_PAGE_SIZE):
        def certificate(summary=summary):
            status = str(summary.get("Status") or "")
            spki = not_before = subject = issuer = ""
            if status in _ACM_READABLE:
                found = certificates(run.call(client.get_certificate, CertificateArn=summary["CertificateArn"]).get("Certificate"))
                if len(found) != 1:
                    run.op.fail(run.out, "ACM_CERTIFICATE_BODY_INVALID")
                else:
                    spki, not_before, _, subject, issuer = found[0]
            run.add(reference=summary["CertificateArn"], region=region, evidence="ISSUED", credential_type="AWS_ACM_CERTIFICATE",
                    identifier=_identifier(summary["CertificateArn"].rsplit("/", 1)[-1]), created_at=timestamp_text(summary.get("CreatedAt")),
                    expires_at=timestamp_text(summary.get("NotAfter")), public_key_spki_sha256=spki,
                    state=_ACM_STATES.get(status, "UNKNOWN"),
                    aws_resource={"name": _text(summary.get("DomainName")), "status": status if re.fullmatch(r"[A-Z_]{1,40}", status) else "",
                                  "key_type": _text(summary.get("KeyAlgorithm"), 64).replace(" ", "_"),
                                  "not_before": timestamp_text(summary.get("NotBefore")) or not_before, "subject": subject,
                                  "issuer": issuer, "exported": summary.get("Exported") if isinstance(summary.get("Exported"), bool) else None})
        run.row(certificate)




def _api_gateway(run, client, region, now):
    for key in run.pages(client.get_api_keys, "items", "position", "position", includeValues=True, limit=AWS_API_GATEWAY_KEY_PAGE_SIZE):
        def api_key(key=key):
            digest, key_id = run.value(key.get("value"))
            run.add(reference=f"arn:{partition(region)}:apigateway:{region}::/apikeys/{key['id']}", region=region,
                    evidence="ISSUED", credential_type="AWS_API_GATEWAY_API_KEY", identifier=_identifier(key["id"]),
                    created_at=timestamp_text(key.get("createdDate")), state=_state(key.get("enabled")),
                    issuer_value_fingerprint=digest, issuer_value_key_id=key_id,
                    aws_resource={"name": _text(key.get("name")), "enabled": key.get("enabled"),
                                  "scopes": [stage for stage in key.get("stageKeys") or [] if isinstance(stage, str)][:100]})
        run.row(api_key)


def _appsync(run, client, region, now):
    for api in run.pages(client.list_graphql_apis, "graphqlApis", "nextToken", "nextToken", maxResults=AWS_APPSYNC_PAGE_SIZE):
        _appsync_keys(run, client, region, now, api["apiId"], api["arn"], api.get("name"))


def _appsync_keys(run, client, region, now, api_id, api_arn, name):
    for key in run.pages(client.list_api_keys, "apiKeys", "nextToken", "nextToken", apiId=api_id, maxResults=AWS_APPSYNC_PAGE_SIZE):
        def api_key(key=key):
            # Amplify가 배포한 AppSync client는 ListApiKeys.id를 GraphQLAPIKeyOutput과 대조한다(id가 곧 키 값이다)
            value = key.pop("id", None)
            digest, key_id = run.value(value)
            public = "appsync-" + fingerprint(b"aws-appsync-api-key-public-id-v1\0" + value.encode("utf-8"),
                                              key=run.key)[:32]
            expires = timestamp_text(key.get("expires"))
            run.add(reference=f"{api_arn}/apikeys/{public}", region=region, evidence="ISSUED",
                    credential_type="AWS_APPSYNC_API_KEY", identifier=public, expires_at=expires,
                    state=_state(True, expires, now), issuer_value_fingerprint=digest, issuer_value_key_id=key_id,
                    aws_resource={"name": _text(name), "parent_arn": api_arn})
        run.row(api_key)


def _appsync_events(run, client, region, now):
    for api in run.pages(client.list_apis, "apis", "nextToken", "nextToken", maxResults=AWS_APPSYNC_PAGE_SIZE):
        # 예전 연결은 적은 Event API만 읽는다. 적지 않은 연결은 범위 리전의 Event API 전체(값 대조 동의, IAM이 범위를 정함)
        if run.out.spec.appsync_event_apis and api.get("apiId") not in run.out.spec.appsync_event_apis:
            continue
        expected = f"arn:{partition(region)}:appsync:{region}:{run.account}:apis/{api['apiId']}"
        if api.get("apiArn") != expected:
            run.op.fail(run.out, "APPSYNC_EVENT_API_SCOPE_MISMATCH")
            continue
        run.listing(lambda api=api, expected=expected: _appsync_keys(run, client, region, now, api["apiId"], expected, api.get("name")))


def _cognito(run, client, region, now):
    for pool in run.pages(client.list_user_pools, "UserPools", "NextToken", "NextToken", MaxResults=AWS_COGNITO_PAGE_SIZE):
        pool_arn = f"arn:{partition(region)}:cognito-idp:{region}:{run.account}:userpool/{pool['Id']}"
        for summary in run.pages(client.list_user_pool_clients, "UserPoolClients", "NextToken", "NextToken",
                                 UserPoolId=pool["Id"], MaxResults=AWS_COGNITO_PAGE_SIZE):
            def app_client(summary=summary, pool=pool, pool_arn=pool_arn):
                detail = run.call(client.describe_user_pool_client, UserPoolId=pool["Id"],
                                  ClientId=summary["ClientId"])["UserPoolClient"]
                if detail["ClientId"] != summary["ClientId"] or detail.get("UserPoolId", pool["Id"]) != pool["Id"]:
                    raise ValueError("COGNITO_CLIENT_MISMATCH")
                if not detail.get("ClientSecret"):
                    return  # 공개 앱 클라이언트에는 나열할 시크릿이 없다
                # 클라이언트 설정은 개별 토큰의 권한이 아니다. OAuth가 켜진 설정이 명시한 범위만 보존한다.
                scopes = (detail.get("AllowedOAuthScopes") or []) if detail.get("AllowedOAuthFlowsUserPoolClient") is True else []
                if not isinstance(scopes, list) or any(not isinstance(scope, str) for scope in scopes):
                    raise ValueError("COGNITO_SCOPES_INVALID")
                digest, key_id = run.value(detail["ClientSecret"])
                run.add(reference=f"{pool_arn}/client/{summary['ClientId']}", region=region, evidence="ISSUED",
                        credential_type="AWS_COGNITO_CLIENT_SECRET", identifier=_identifier(summary["ClientId"]),
                        created_at=timestamp_text(detail.get("CreationDate")),
                        issuer_value_fingerprint=digest, issuer_value_key_id=key_id,
                        aws_resource={"name": _text(detail.get("ClientName")), "parent_arn": pool_arn,
                                      "scopes": scopes[:100]})
            run.row(app_client)






def _location(run, client, region, now):
    for entry in run.pages(client.list_keys, "Entries", "NextToken", "NextToken", MaxResults=AWS_LOCATION_KEY_PAGE_SIZE):
        def api_key(entry=entry):
            detail = run.call(client.describe_key, KeyName=entry["KeyName"])
            if detail["KeyName"] != entry["KeyName"]:
                raise ValueError("LOCATION_KEY_MISMATCH")
            digest, key_id = run.value(detail.get("Key"))
            expires = timestamp_text(detail.get("ExpireTime"))
            restrictions = detail.get("Restrictions") or {}
            run.add(reference=detail["KeyArn"], region=region, evidence="ISSUED", credential_type="AWS_LOCATION_API_KEY",
                    identifier=_identifier(entry["KeyName"]), created_at=timestamp_text(detail.get("CreateTime")), expires_at=expires,
                    state=_state(True, expires, now), issuer_value_fingerprint=digest, issuer_value_key_id=key_id,
                    aws_resource={"name": _text(entry["KeyName"]),
                                  "scopes": [action for action in restrictions.get("AllowActions") or []
                                             if isinstance(action, str)][:100]})
        run.row(api_key)


_COLLECTORS = {"roles_anywhere": _roles_anywhere, "ec2_key_pairs": _ec2,
               "iam_server_certificates": _server_certificates, "cloudfront_public_keys": _cloudfront,
               "iot_certificates": _iot, "acm_certificates": _acm,
               "api_gateway": _api_gateway, "appsync": _appsync, "cognito_client_secrets": _cognito,
               "appsync_events": _appsync_events,
               "location": _location}

for _module in (consumer_inventory, database_inventory, log_inventory, service_metadata):
    _COLLECTORS.update(_module.COLLECTORS)
    SERVICES.update(_module.SERVICES)
    OPERATIONS.update(_module.OPERATIONS)


def choices(spec):
    """
    명세가 고른 인벤토리 중 수집기가 있는 것

    Args:
        spec: 수집 명세 (resource_inventories·service_key_values)

    Returns:
        list[str]: 선택지 이름 목록
    """
    selected = [choice for choice in (*spec.resource_inventories, *spec.service_key_values) if choice in _COLLECTORS]
    return selected


def operations(spec):
    """
    고른 인벤토리마다의 작업 집계

    Args:
        spec: 수집 명세

    Returns:
        dict: 선택지 -> InventoryOperation
    """
    return {choice: InventoryOperation(OPERATIONS[choice]) for choice in choices(spec)}


def collect_resources(out, client_for, ops, *, fingerprint_key=None, now, account_partition="aws", track=None):
    """
    고른 인벤토리를 모두 ``out``에 읽어 넣음

    ``client_for(service, region)``는 읽기 전용 client를 준다(전역 서비스는 region None). ``track(op)``는
    CollectionLimit이 어느 작업을 멈췄는지 알 수 있게 지금 작업을 알린다. 서비스 키 값은 32바이트 이상의 지문 키가
    있어야 읽는다.

    Args:
        out: 실행의 Collection
        client_for: (service, region) -> 읽기 전용 client
        ops: operations 결과
        fingerprint_key: 값 지문 키
        now: 기준 시각 (ISO 문자열)
        account_partition: 계정 파티션 (CloudFront ARN에 씀)
        track: 지금 작업을 알리는 함수 (없으면 알리지 않음)
    """
    spec = out.spec
    values = set(spec.service_key_values)
    for choice, op in ops.items():
        if track is not None:
            track(op)
        if choice in values and (not fingerprint_key or len(fingerprint_key) < 32):
            op.fail(out, "FINGERPRINT_KEY_REQUIRED")
            continue
        run = _Run(out, op, fingerprint_key, spec.account_id, client_for=client_for)
        regions = [None] if choice in AWS_GLOBAL_INVENTORIES else spec.regions
        for region in regions:
            try:
                client = client_for(SERVICES[choice], region)
                if choice == "cloudfront_public_keys":
                    _cloudfront(run, client, region, now, account_partition)
                else:
                    _COLLECTORS[choice](run, client, region, now)
                op.completed += 1
            except CollectionLimitError:
                raise
            except Exception as exc:  # 리전이나 서비스 하나가 거절돼도 다른 것을 가리지 않는다
                logger.debug("collect_resources: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
                if not_offered(exc, SERVICES[choice], region):
                    op.completed += 1  # 그 리전에는 이 서비스가 없어 읽을 것이 없다(부분 수집이 아니다)
                    continue
                op.fail(out, inventory_failure(exc, op.name + "_FAILED"))

"""
EC2 서버 안 키 검사 수집기(따로 켜는 기능 — Systems Manager Run Command)

계정·리전 하나(EC2_SERVERS 루트)의 서버에서 서버 검사 스택이 만든 고정 문서(AWS_SERVER_SCAN_DOCUMENT)를 돌려, 문서가 정한
위치의 설정 파일만 읽어 온다. 문서는 아무것도 바꾸지 않고 파일 내용을 압축해 CreMore 공개 키로 봉인한 뒤 표준 출력으로 내며,
Systems Manager가 그 출력을 같은 계정의 출력 버킷에 올린다(인스턴스 자신의 자격으로 —
https://docs.aws.amazon.com/systems-manager/latest/userguide/running-commands-console.html). 수집기는 출력을 읽어 열고 풀고
바로 지운다. 내용은 메모리에서 탐지 엔진으로만 간다(다른 콘텐츠 소스와 같다).

1. 지난 출력 쓸기: 실패·중단한 실행이 남긴 오래된 출력(AWS_SERVER_SCAN_SWEEP_SECONDS, 모든 판)을 먼저 지운다
2. 서버 찾기: ec2:DescribeInstances(상태·태그·이름)와 ssm:DescribeInstanceInformation(에이전트 등록·연결·플랫폼)
3. 검사할 수 없는 서버는 실패가 아니라 '읽지 않음'으로 센다(SERVER_NOT_MANAGED·SERVER_STOPPED·SERVER_OFFLINE·
   SERVER_PLATFORM_UNSUPPORTED)
4. 문서 고정: 그 계정의 Command 문서인지, 내용이 템플릿 그대로인지 보고(pinned_document), 출력 버킷이 같은 스택이 만든
   그대로인지 본 뒤(check_output_bucket — 스택 태그·판 관리·버킷 정책의 두 거부 문장) 그 판 번호와 내용 해시로만 보낸다.
   보낸 시도는 바로 루트 상태에 남긴다(record_attempt — 뒤에 실패해도 다음 증분 실행이 곧바로 다시 보내지 않게)
5. 검사할 서버마다 명령 하나(순서는 실행마다 섞는다 — 예산이 모자라도 늘 같은 서버가 빠지지 않는다). 명령 ID를 그 서버만
   알므로 다른 서버가 출력 자리를 짐작해 덮어쓰지 못한다
6. ListCommandInvocations(이 문서·이 실행 시작 뒤로 거른 쪽 나눔 — 서버 수가 많아도 쪽마다 50)로 끝날 때까지 기다리고(간격은
   늘려 가며, 요청이 막히면 다음 차례에 다시), 끝난 서버마다 그 플랫폼 단계의 정확한 출력 키만 읽는다. 다른 객체·두 번째 판·
   지움 표시가 있으면 변조로 보고 그 서버는 실패로 센다(출력 버킷은 버전을 남긴다)
7. 실행이 어떻게 끝나든(닫힘·오류·예산 초과·시간 초과) 아직 읽지 않은 명령의 출력 자리를 판까지 지운다

출력 꼴(문서 v1, 봉인 v2): 첫 줄 ``CREMORE-SERVER-SCAN-SEALED 2 <인스턴스 ID> <감싼 묶음 base64>``, 다음 줄부터 암호문 base64.
봉인 안의 서버 시각이 이번 실행 시각에서 AWS_SERVER_SCAN_CLOCK_SKEW_SECONDS 밖이면 지난 출력으로 보고
읽지 않는다. 연 안쪽은 gzip으로 묶은 ``CREMORE-SERVER-SCAN 1 <os>``, 파일마다 ``F <경로 base64> <크기>`` 다음 줄에 내용 base64, 건너뛴
파일은 ``S <경로 base64|-> <사유> [수]``, 끝 줄 ``END <파일 수> <바이트>``. 문서가 도구가 없거나 암호화하지 못해 멈추면
``CREMORE-SERVER-SCAN-ERROR <사유> <도구>`` 한 줄(평문은 없다).

노출 위치는 ``<인스턴스 ID>:<서버 안 절대 경로>``이고 리소스는 ``<계정>/<리전>``이다(화면에는 ``ec2:<계정>/<리전>/<인스턴스>:<경로>``).
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import hashlib
import hmac
import json
import logging
import random
import re
import time
import zlib
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

from cremore.config import (
    AWS_SERVER_SCAN_CLOCK_SKEW_SECONDS,
    AWS_SERVER_SCAN_DECODED_MAX_BYTES,
    AWS_SERVER_SCAN_DELIVERY_SECONDS,
    AWS_SERVER_SCAN_DOCUMENT,
    AWS_SERVER_SCAN_KEY_PREFIX,
    AWS_SERVER_SCAN_MAX_FILES,
    AWS_SERVER_SCAN_MAX_MISSES,
    AWS_SERVER_SCAN_MAX_PATH_BYTES,
    AWS_SERVER_SCAN_MAX_SKIPPED,
    AWS_SERVER_SCAN_OUTPUT_MAX_BYTES,
    AWS_SERVER_SCAN_POLL_MAX_SECONDS,
    AWS_SERVER_SCAN_POLL_SECONDS,
    AWS_SERVER_SCAN_SEND_RETRIES,
    AWS_SERVER_SCAN_SWEEP_SECONDS,
    AWS_SERVER_SCAN_TAG,
    AWS_SERVER_SCAN_WAIT_SECONDS,
)
from cremore.engine.aws.account_access_checker import AccessBlockedError
from cremore.engine.aws.readonly_operation_checker import SERVER_SCAN_BUCKET
from cremore.engine.collector.collector_base_engine import (
    CollectedObject,
    CollectorError,
    check_request_guard,
)
from cremore.engine.detection.detection_model import ResourceRef
from cremore.utils.failure import error_code
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

SOURCE_TYPE = "ec2"
HEADER = b"CREMORE-SERVER-SCAN 1"
SEALED = b"CREMORE-SERVER-SCAN-SEALED 2"
ERROR_HEADER = b"CREMORE-SERVER-SCAN-ERROR"
STACK_TAG = "aws:cloudformation:stack-id"
LOGICAL_TAG = "aws:cloudformation:logical-id"
BUCKET_LOGICAL_ID = "ServerScanOutputBucket"
# 서버 검사 스택이 리전마다 만드는 출력 버킷: cremore-server-scan-<계정 ID>-<리전>
OUTPUT_BUCKET = SERVER_SCAN_BUCKET
# 명령이 끝난 상태(ListCommandInvocations Status — https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_GetCommandInvocation.html)
_DONE = {"Success", "Cancelled", "TimedOut", "Failed"}
_TIMED_OUT = {"TimedOut"}
# 요청이 막혔다는 오류 코드(SSM·EC2·S3)
_THROTTLED = {"ThrottlingException", "Throttling", "TooManyRequestsException", "RequestLimitExceeded", "SlowDown",
              "RequestThrottled"}
# 문서가 건너뛴 파일의 사유 -> 읽지 않음 사유
_SKIPPED = {"TOO_LARGE": "SERVER_FILE_TOO_LARGE", "UNREADABLE": "SERVER_FILE_UNREADABLE",
            "FILE_LIMIT": "SERVER_FILE_LIMIT", "TOTAL_LIMIT": "SERVER_FILE_LIMIT", "NAME_NEWLINE": "SERVER_FILE_NAME_UNSUPPORTED",
            "LIST_ERROR": "SERVER_LIST_INCOMPLETE"}
# 플랫폼 -> 문서에서 그 플랫폼이 도는 단계의 출력 자리(<접두사>/<명령>/<서버>/ 아래 — 실측한 키 모양)
_STEPS = {"Linux": "awsrunShellScript/scanLinux", "Windows": "awsrunPowerShellScript/scanWindows"}
# 주인 실마리로 남기는 인스턴스 태그(대소문자 무시, 앞에서 찾으면 멈춘다)
_OWNER_TAGS = ("owner", "team", "createdby", "created-by", "contact", "maintainer")
# 서버 순서를 섞는 난수(실행마다 다른 순서 — 예산이 모자랄 때 늘 같은 서버가 빠지지 않게)
_RANDOM = random.SystemRandom()


def output_bucket(account_id: str, region: str) -> str:
    """계정·리전의 서버 검사 출력 버킷 이름(서버는 자기 리전 버킷에 올린다 — S3 게이트웨이 엔드포인트는 같은 리전만 닿는다)"""
    return f"cremore-server-scan-{account_id}-{region}"


def is_output_bucket(name: str, account_id: str) -> bool:
    """CreMore가 만든 그 계정의 서버 검사 출력 버킷인지(S3 검사 목록에서 뺀다 — 암호문만 있고 읽기도 막혀 있다)"""
    found = OUTPUT_BUCKET.fullmatch(str(name or ""))
    return bool(found and found.group(1) == str(account_id))


class OutputError(ValueError):
    """서버 출력을 풀 수 없음(code는 읽지 않음·실패 사유)"""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


@dataclass
class Decoded:
    """풀어 낸 서버 출력: 읽은 파일, 건너뛴 파일(사유별 수와 경로), 나열 오류 수, 끝 줄까지 읽었는지"""

    files: list[tuple[str, bytes]] = field(default_factory=list)
    skipped: Counter = field(default_factory=Counter)
    skipped_paths: set[str] = field(default_factory=set)
    list_errors: int = 0
    ended: bool = False


def derive_key(passphrase: bytes) -> tuple[bytes, bytes]:
    """
    ``openssl enc -aes-256-cbc -md sha256 -nosalt -pass``와 같은 키·IV(EVP_BytesToKey, SHA-256, 소금 없음, 한 번)

    Examples:
        derive_key(b"x") -> (SHA256(b"x"), SHA256(SHA256(b"x") + b"x")[:16])
    """
    first = hashlib.sha256(passphrase).digest()
    return first, hashlib.sha256(first + passphrase).digest()[:16]


def open_output(text: bytes, keys, instance_id: str, *, window: tuple[float, float] | None = None) -> bytes:
    """
    서버가 CreMore 공개 키로 봉인한 출력을 엶(출력 버킷·SSM 명령 기록·서버의 출력 사본에는 암호문만 있다 — 봉인은 읽기
    기밀성을 지킨다. 공개 키는 누구나 쓸 수 있으므로 위조는 명령 ID·출력 판·서버 묶음으로 막는다)

    꼴: 첫 줄 ``CREMORE-SERVER-SCAN-SEALED 2 <인스턴스 ID> <감싼 묶음 base64>``, 다음 줄부터 암호문 base64. 감싼 묶음은
    RSA-OAEP(SHA-256)로 감싼 ``<암호 문구 hex 64> <암호문 SHA-256 hex> <인스턴스 ID> <서버 시각 유닉스 초>``이고, 암호문은
    그 암호 문구에서 derive_key로 얻은 키·IV의 AES-256-CBC다. 서버는 비밀을 명령줄에 싣지 않는다(파이프와 셸 내장 명령으로만
    넘긴다).

    Args:
        text: 표준 출력 그대로
        keys: CreMore 개인 키(지금 키와 교체 전 키 — 차례로 해 본다)
        instance_id: 명령을 보낸 서버(출력에 묶인 서버가 다르면 변조)
        window: (가장 이른, 가장 늦은) 유닉스 초 — 서버 시각이 이 밖이면 지난 출력(None이면 보지 않는다)

    Returns:
        bytes: 풀기 전의 gzip 묶음

    Raises:
        OutputError: 도구가 없거나 암호화하지 못해 문서가 멈췄으면 SERVER_SCAN_TOOLS_MISSING, 에이전트가 인스턴스 ID를 주지
            않았으면 SERVER_SCAN_AGENT_OUTDATED, 봉인한 꼴이 아니거나(평문 출력 포함) 어떤 키로도 열리지 않으면
            SERVER_OUTPUT_INVALID, 다른 서버에 묶였거나 암호문 요약이 맞지 않으면 SERVER_OUTPUT_TAMPERED, 서버 시각이
            window 밖이면 SERVER_OUTPUT_STALE
    """
    from cryptography.hazmat.primitives import hashes, padding
    from cryptography.hazmat.primitives.asymmetric import padding as asymmetric
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    stripped = text.strip()
    if stripped.startswith(ERROR_HEADER):
        raise OutputError("SERVER_SCAN_TOOLS_MISSING")
    head, _, body = stripped.partition(b"\n")
    parts = head.split(b" ")
    if len(parts) != 4 or b" ".join(parts[:2]) != SEALED:
        raise OutputError("SERVER_OUTPUT_INVALID")
    bound, wrapped_b64 = parts[2], parts[3]
    if bound == b"-":
        raise OutputError("SERVER_SCAN_AGENT_OUTDATED")
    if bound.decode("ascii", "replace") != instance_id:
        raise OutputError("SERVER_OUTPUT_TAMPERED")
    try:
        wrapped = base64.b64decode(wrapped_b64, validate=True)
        cipher_text = base64.b64decode(b"".join(body.split()), validate=True)
    except (ValueError, binascii.Error):
        raise OutputError("SERVER_OUTPUT_INVALID") from None
    if not cipher_text or len(cipher_text) % 16:
        raise OutputError("SERVER_OUTPUT_INVALID")
    material = b""
    for key in keys:
        try:
            material = key.decrypt(wrapped, asymmetric.OAEP(mgf=asymmetric.MGF1(hashes.SHA256()),
                                                            algorithm=hashes.SHA256(), label=None))
            break
        except ValueError:
            continue
    fields = material.split(b" ")
    if (len(fields) != 4 or not re.fullmatch(rb"[0-9a-f]{64}", fields[0]) or not re.fullmatch(rb"[0-9a-f]{64}", fields[1])
            or not re.fullmatch(rb"[0-9]{1,12}", fields[3])):
        raise OutputError("SERVER_OUTPUT_INVALID")
    passphrase, digest, inner, sealed_at = fields
    if inner != bound or not hmac.compare_digest(hashlib.sha256(cipher_text).hexdigest().encode(), digest):
        raise OutputError("SERVER_OUTPUT_TAMPERED")
    if window is not None and not window[0] <= int(sealed_at) <= window[1]:
        raise OutputError("SERVER_OUTPUT_STALE")
    key, iv = derive_key(passphrase)
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    try:
        return unpadder.update(decryptor.update(cipher_text) + decryptor.finalize()) + unpadder.finalize()
    except ValueError:
        raise OutputError("SERVER_OUTPUT_INVALID") from None


def decode_output(packed: bytes, *, limit: int = AWS_SERVER_SCAN_DECODED_MAX_BYTES) -> Decoded:
    """
    문서 출력(봉인을 연 gzip 묶음)을 파일 목록으로 풂

    Args:
        packed: open_output이 돌려준 gzip 묶음
        limit: 풀어 낸 글의 최대 바이트(넘으면 SERVER_OUTPUT_INVALID — 압축 폭탄 방지)

    Returns:
        Decoded: 읽은 파일(서버 안 경로, 내용), 건너뛴 파일의 사유별 수와 경로, 나열 오류 수(``S - LIST_ERROR <수>``),
            끝 줄까지 읽었는지

    Raises:
        OutputError: 꼴이 틀렸거나 너무 크거나 상한(파일 수 AWS_SERVER_SCAN_MAX_FILES·경로 길이·건너뛴 줄 수)을 넘거나
            끝 줄의 합계가 읽은 것과 다르면 SERVER_OUTPUT_INVALID

    Examples:
        decode_output(gzip(b"CREMORE-SERVER-SCAN 1 linux\\nF L2EvLmVudg== 3\\nYWJj\\nEND 1 3\\n"))
          -> Decoded(files=[("/a/.env", b"abc")], ended=True)
    """
    try:
        inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
        plain = inflater.decompress(packed, limit + 1)
    except zlib.error:
        logger.debug("decode_output: output is not the document's format", exc_info=True, extra=STACK_ONLY)
        raise OutputError("SERVER_OUTPUT_INVALID") from None
    if len(plain) > limit or inflater.unconsumed_tail:
        raise OutputError("SERVER_OUTPUT_INVALID")
    lines = plain.split(b"\n")
    if not lines or not lines[0].startswith(HEADER):
        raise OutputError("SERVER_OUTPUT_INVALID")
    out, index, total = Decoded(), 1, 0
    try:
        while index < len(lines):
            parts = lines[index].split(b" ")
            index += 1
            if parts[0] == b"F" and len(parts) >= 3 and index < len(lines):
                body = lines[index]
                index += 1
                if len(out.files) >= AWS_SERVER_SCAN_MAX_FILES:
                    raise OutputError("SERVER_OUTPUT_INVALID")
                data = base64.b64decode(body, validate=True)
                if int(parts[2]) != len(data):
                    raise OutputError("SERVER_OUTPUT_INVALID")
                out.files.append((_path(parts[1]), data))
                total += len(data)
            elif parts[0] == b"S" and parts[1:3] == [b"-", b"LIST_ERROR"] and len(parts) == 4:
                errors = int(parts[3])
                if errors < 1:
                    raise OutputError("SERVER_OUTPUT_INVALID")
                out.list_errors += errors
                out.skipped["SERVER_LIST_INCOMPLETE"] += errors
            elif parts[0] == b"S" and len(parts) >= 3:
                if sum(out.skipped.values()) >= AWS_SERVER_SCAN_MAX_SKIPPED:
                    raise OutputError("SERVER_OUTPUT_INVALID")
                reason = parts[2].decode("ascii", "replace")
                out.skipped[_SKIPPED.get(reason, "SERVER_FILE_UNREADABLE")] += 1
                if parts[1] != b"-":
                    out.skipped_paths.add(_path(parts[1]))
            elif parts[0] == b"END":
                # 끝 줄의 파일 수·바이트는 실은 것과 같아야 한다(잘리거나 섞인 출력을 읽은 것으로 보지 않는다)
                if len(parts) < 3 or (int(parts[1]), int(parts[2])) != (len(out.files), total):
                    raise OutputError("SERVER_OUTPUT_INVALID")
                out.ended = True
                break
    except (binascii.Error, ValueError, UnicodeDecodeError) as exc:
        if isinstance(exc, OutputError):
            raise
        raise OutputError("SERVER_OUTPUT_INVALID") from None
    return out


def _path(encoded: bytes) -> str:
    """base64로 실은 서버 안 경로(UTF-8이 아니면 대체 문자로, 길이 상한을 넘으면 틀린 꼴)"""
    raw = base64.b64decode(encoded, validate=True)
    if not raw or len(raw) > AWS_SERVER_SCAN_MAX_PATH_BYTES or b"\n" in raw:
        raise OutputError("SERVER_OUTPUT_INVALID")
    return raw.decode("utf-8", "replace")


def _windows(path: str) -> bool:
    return bool(re.match(r"[A-Za-z]:[\\/]", path))


def under(path: str, base: str) -> bool:
    """
    서버 안 경로가 base이거나 그 아래인지(경로 경계 기준 — /etc는 /etcd를 덮지 않는다). 윈도우 경로는 대소문자와 / \\ 를
    가리지 않는다

    Examples:
        under("/etc/app/.env", "/etc") -> True;  under("/etcd/.env", "/etc") -> False
        under("c:\\\\Profiles\\\\a\\\\.env", "C:\\\\profiles") -> True
    """
    if _windows(base) or _windows(path):
        path, base, sep = path.replace("/", "\\").casefold(), base.replace("/", "\\").casefold(), "\\"
    else:
        sep = "/"
    base = base.rstrip(sep)
    return path == base or path.startswith(base + sep)


def _tags(instance: dict) -> dict:
    return {str(t.get("Key")): str(t.get("Value") or "") for t in instance.get("Tags") or [] if t.get("Key")}


def owner_hint(tags: dict) -> str:
    """
    인스턴스 태그에서 주인 실마리(Owner·Team·CreatedBy… 첫 값)

    Examples:
        owner_hint({"Name": "web", "Team": "game-server"}) -> "Team=game-server"
    """
    lowered = {key.lower(): key for key in tags}
    for name in _OWNER_TAGS:
        if name in lowered and tags[lowered[name]]:
            key = lowered[name]
            return f"{key}={tags[key]}"[:200]
    return ""


def _reraise_blocked(exc: Exception) -> None:
    """계정 접근이 막힌 것(AccessBlockedError)은 삼키거나 바꾸지 않고 그대로 올린다"""
    if isinstance(exc, AccessBlockedError):
        raise exc


class _Throttled(Exception):
    """요청이 막힘(다음 차례에 다시 묻는다)"""


@dataclass(frozen=True)
class PinnedDocument:
    """보내도 되는 문서 판: 판 번호, 내용 해시(SHA-256 hex), 그 문서를 만든 스택(aws:cloudformation:stack-id)"""

    version: str
    digest: str
    stack_id: str


def pinned_document(ssm, account_id: str, public_keys, request=lambda: None) -> PinnedDocument:
    """
    그 리전의 고정 문서를 확인하고 보낼 판을 돌려줌

    DescribeDocument로 그 계정이 가진 쓸 수 있는 Command 문서인지 보고, 그 판의 내용(GetDocument)이 서버 검사 스택이 그린
    그대로인지(server_scan_document_engine.check — ExtraPaths 꼴·CreMore 공개 키까지) 본다. 판은 바뀌지 않으므로 이 판 번호와
    해시로 보내면 확인한 내용만 돈다(누가 뒤에 문서를 고쳐도 새 판이 생길 뿐이다).

    Args:
        ssm: 서버 검사 역할 ssm client(그 리전)
        account_id: 계정 ID
        public_keys: CreMore 공개 키(base64 DER)
        request: 요청 하나마다 부르는 함수(요청 예산)

    Returns:
        PinnedDocument: 판 번호·내용 해시·만든 스택

    Raises:
        CollectorError: 문서가 없거나 그 계정의 쓸 수 있는 Command 문서가 아니거나 스택 태그가 없으면
            SERVER_SCAN_DOCUMENT_MISSING, 내용이 템플릿과 다르면 SERVER_SCAN_DOCUMENT_CHANGED, 공개 키만 CreMore 것이
            아니면 SERVER_SCAN_KEY_MISMATCH, 거절이면 SERVER_SCAN_ACCESS_DENIED
    """
    from cremore.engine.aws.server_scan_document_engine import check

    def call(operation, **kwargs):
        request()
        try:
            return getattr(ssm, operation)(Name=AWS_SERVER_SCAN_DOCUMENT, **kwargs)
        except Exception as exc:
            _reraise_blocked(exc)
            code = error_code(exc)
            logger.warning("pinned_document: operation could not complete", exc_info=True, extra=STACK_ONLY)
            # 역할은 스택이 만든(aws:cloudformation 태그가 있는) 문서만 볼 수 있다: 문서가 없거나 사람이 만든 같은 이름 문서,
            # 또는 ServerScanRegions 밖의 리전이면 거절로 온다(실측)
            if code in ("InvalidDocument", "InvalidDocumentVersion") or (
                    operation == "describe_document" and _access_code(exc, "") == "SERVER_SCAN_ACCESS_DENIED"):
                raise CollectorError("SERVER_SCAN_DOCUMENT_MISSING", code) from exc
            raise CollectorError(_access_code(exc, "SERVER_COMMAND_FAILED"), code) from exc

    document = call("describe_document").get("Document") or {}
    version, digest = str(document.get("DocumentVersion") or ""), str(document.get("Hash") or "")
    stack_id = next((str(tag.get("Value")) for tag in document.get("Tags") or [] if tag.get("Key") == STACK_TAG), "")
    if (str(document.get("Owner")) != account_id or document.get("DocumentType") != "Command"
            or document.get("Status") != "Active" or document.get("HashType") != "Sha256" or not stack_id
            or not re.fullmatch(r"[1-9][0-9]{0,9}", version) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise CollectorError("SERVER_SCAN_DOCUMENT_MISSING", "document is not this account's command document")
    content = call("get_document", DocumentVersion=version, DocumentFormat="JSON").get("Content")
    problem = check(str(content or ""), public_keys)
    if problem:
        raise CollectorError(problem, "document content")
    return PinnedDocument(version, digest, stack_id)


def bucket_policy_statements(bucket: str, account_id: str, partition: str) -> dict[str, dict]:
    """
    서버 검사 스택의 출력 버킷 정책에서 CreMore가 기대는 두 거부 문장(server-scan.yaml과 같다 — 시험이 템플릿과 대조한다)

    Returns:
        dict: {Sid: 문장} — OnlyServersWrite(인스턴스 자격·기본 호스트 관리 역할 밖의 쓰기 거부),
            OnlyCreMoreReads(CreMoreServerScan 밖의 읽기·나열·지우기 거부)
    """
    arn, roles = f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:iam::{account_id}:role"
    return {
        "OnlyServersWrite": {
            "Effect": "Deny", "Principal": "*", "Action": "s3:PutObject", "Resource": f"{arn}/*",
            "Condition": {"Null": {"ec2:SourceInstanceARN": "true"}, "ArnNotEquals": {
                "aws:PrincipalArn": f"{roles}/service-role/AWSSystemsManagerDefaultEC2InstanceManagementRole"}}},
        "OnlyCreMoreReads": {
            "Effect": "Deny", "Principal": "*",
            "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:ListBucket",
                       "s3:ListBucketVersions"],
            "Resource": [arn, f"{arn}/*"],
            "Condition": {"ArnNotEquals": {"aws:PrincipalArn": f"{roles}/CreMoreServerScan"}}},
    }


def _canonical(value):
    """정책 값의 꼴 차이(값 하나·목록, 순서, 키의 대소문자, Principal \"*\"·{"AWS": \"*\"})를 지운 비교용 값"""
    if isinstance(value, dict):
        if set(value) == {"AWS"}:
            return _canonical(value["AWS"])
        return tuple(sorted((str(key).lower(), _canonical(item)) for key, item in value.items()))
    items = value if isinstance(value, list) else [value]
    return tuple(sorted({("true" if item is True else "false" if item is False else str(item)) for item in items}))


def _same_statement(found: dict, expected: dict) -> bool:
    return _canonical({k: v for k, v in found.items() if k != "Sid"}) == _canonical(expected)


def check_output_bucket(s3, bucket: str, stack_id: str, request=lambda: None) -> None:
    """
    출력 버킷이 문서와 같은 스택이 만든 그대로인지: 버킷의 aws:cloudformation:stack-id 태그가 문서의 것과 같고 논리 ID가
    ServerScanOutputBucket인지(사람이 먼저 만든 같은 이름 버킷에는 그 태그가 없다), 판 관리가 켜져 있는지(두 번째 쓰기를
    잡는다), 버킷 정책에 두 거부 문장(bucket_policy_statements)이 그대로 있는지 — 같은 계정이 스택을 통째로 본떠 만든 버킷이나
    정책을 느슨하게 고친 버킷에는 보내지 않는다

    Raises:
        CollectorError: 다르면 SERVER_SCAN_BUCKET_MISMATCH, 거절이면 SERVER_SCAN_ACCESS_DENIED
    """
    parts = str(stack_id).split(":")
    partition, account_id = (parts[1], parts[4]) if len(parts) > 5 and parts[0] == "arn" else ("aws", "")

    def call(operation):
        request()
        try:
            return getattr(s3, operation)(Bucket=bucket)
        except Exception as exc:
            _reraise_blocked(exc)
            code = error_code(exc)
            logger.warning("check_output_bucket: operation could not complete", exc_info=True, extra=STACK_ONLY)
            if code in ("NoSuchTagSet", "NoSuchBucket", "NoSuchBucketPolicy"):
                raise CollectorError("SERVER_SCAN_BUCKET_MISMATCH", code) from exc
            raise CollectorError(_access_code(exc, "SERVER_OUTPUT_UNREADABLE"), code) from exc

    tags = {str(tag.get("Key")): str(tag.get("Value")) for tag in call("get_bucket_tagging").get("TagSet") or []}
    if not tags.get(STACK_TAG) or tags.get(STACK_TAG) != stack_id or tags.get(LOGICAL_TAG) != BUCKET_LOGICAL_ID:
        raise CollectorError("SERVER_SCAN_BUCKET_MISMATCH", "bucket was not made by the document's stack")
    if call("get_bucket_versioning").get("Status") != "Enabled":
        raise CollectorError("SERVER_SCAN_BUCKET_MISMATCH", "bucket versioning is not enabled")
    try:
        statements = json.loads(str(call("get_bucket_policy").get("Policy") or "")).get("Statement") or []
    except (ValueError, AttributeError):
        statements = []
    found = {str(s.get("Sid")): s for s in (statements if isinstance(statements, list) else [statements]) if isinstance(s, dict)}
    for sid, expected in bucket_policy_statements(bucket, account_id, partition).items():
        if sid not in found or not _same_statement(found[sid], expected):
            raise CollectorError("SERVER_SCAN_BUCKET_MISMATCH", f"bucket policy statement {sid} differs")


def _location_key(location: str) -> str:
    """루트 상태에 남기는 위치 표시(경로 원문은 남기지 않는다)"""
    return hashlib.sha256(location.encode("utf-8")).hexdigest()[:24]


class ServerScanCollector:
    """
    계정·리전 하나의 서버 검사 수집기

    Args:
        clients: 서비스 이름('ssm'·'ec2'·'s3') -> 서버 검사 역할 client(SERVER_SCAN_OPERATIONS만)
        account_id: 계정 ID
        region: 리전
        partition: AWS 파티션
        root_id: 루트 리소스 ID(``<계정>/<리전>``)
        bucket: 출력 버킷(서버 검사 스택이 만든 것)
        tagged: True면 태그(AWS_SERVER_SCAN_TAG=true) 붙은 서버만
        excluded_paths: 뺄 것 — ``i-…``(서버), ``i-…:<경로>``(그 서버의 경로 아래), ``/…``·``C:\\…``(모든 서버의 경로 아래)
        exact_paths: 다시 검사할 노출 위치(그 서버만 돌리고 그 위치만 내준다)
        max_object_bytes: 파일 하나의 크기 상한
        request_budget: 실행의 요청 예산
        seconds: 실행의 시간 예산(초, 없으면 AWS_SERVER_SCAN_WAIT_SECONDS)
        run_label: 이 실행의 이름(출력 접두사 — 실행마다 다르다)
        sleep: 기다리는 함수(시험에서 바꾼다)
        clock: 단조 시계(시험에서 바꾼다)
        now: 지금 시각(UTC, 지난 출력 쓸기·기다릴 명령 거르기 — 시험에서 바꾼다)
        shuffle: 서버 순서를 섞는 함수(시험에서 바꾼다)
        keys: 출력을 여는 CreMore 키(server_scan_key_store.ScanKey — 지금 키, 교체 전 키)
        full_scan_only: True면 아무 서버에도 보내지 않는다(증분 실행 — server_source_engine이 정한다)
        state: 루트가 지난 실행에서 남긴 상태(durable_state — 마지막 서버 검사 시각, 한 번 보이지 않은 위치, 마지막 시도 시각과
            이어진 실패 수)

    ``record_attempt``(작업자가 넣는다 — 없으면 남기지 않는다): 서버에 보낸 직후 {last_attempt, attempt_failures}로 불러, 결과와
    상관없이 따로 저장하게 한다. 실행이 끝까지 가면 durable_state의 attempt_failures가 0으로 돌아간다.

    노출 닫기: 실행이 끝까지 가면 ``listing_complete``가 참이 되고 ``listed_paths``가 아직 있다고 볼 위치를 답한다. 종료됐거나
    사라진 서버의 위치와, 끝까지 읽었고 상한으로 건너뛴 파일·나열 오류가 없는 서버에서 보이지 않은 경로만 '보이지 않음'이다.
    보이지 않음이 두 번 이어져야(그 사이 그 서버를 읽지 못한 실행은 세지 않는다) 없다고 답한다 — 한 번의 잘못된 나열로 노출이
    닫히지 않는다. 멈춘·연결 끊긴·실패한 서버와 뺀 서버의 노출은 근거가 없으니 그대로 둔다(scan_root_service가
    CONFIRMS_REMOVALS로 반영하고, durable_state를 루트 상태로 남긴다).
    """

    authoritative_listing = False

    def __init__(self, clients: Callable[[str], object], *, account_id: str, region: str, partition: str, root_id: str,
                 bucket: str, tagged: bool = False, excluded_paths=(), exact_paths=None, max_object_bytes: int,
                 request_budget=None, seconds=None, run_label: str, sleep=time.sleep, clock=time.monotonic,
                 now=lambda: dt.datetime.now(dt.UTC), shuffle=_RANDOM.shuffle, keys=(), full_scan_only=False, state=None):
        self.clients, self.account_id, self.region, self.partition = clients, account_id, region, partition
        self.root_id, self.bucket, self.tagged = root_id, bucket, tagged
        self.excluded = [str(p) for p in excluded_paths or []]
        self.exact = None if exact_paths is None else {str(p) for p in exact_paths}
        self.max_object_bytes, self.request_budget = max_object_bytes, request_budget
        self.wait = min(AWS_SERVER_SCAN_WAIT_SECONDS, int(seconds)) if seconds else AWS_SERVER_SCAN_WAIT_SECONDS
        self.prefix = f"{AWS_SERVER_SCAN_KEY_PREFIX}{run_label}"
        self.sleep, self.clock, self.now, self.shuffle = sleep, clock, now, shuffle
        self.keys, self.full_scan_only = list(keys), full_scan_only
        state = state if isinstance(state, dict) else {}
        self._last_scan = state.get("last_server_scan")
        self._prev_misses = {str(item) for item in state.get("misses") or [] if isinstance(item, str)}
        self._last_attempt = state.get("last_attempt")
        failures = state.get("attempt_failures")
        self._failures = failures if isinstance(failures, int) and failures > 0 else 0
        self._recorded = False
        self._window_start: float | None = None
        self.record_attempt: Callable[[dict], None] | None = None
        self._misses: set[str] = set()
        self._evaluated = False
        self.listing_complete = False
        self._existing: set[str] = set()  # 종료되지 않은 서버(태그와 상관없이 모두)
        self._read: dict[str, set[str]] = {}  # 끝까지 읽은 서버 -> 그 서버에서 보인 경로(읽은 것과 건너뛴 것)
        self.failed_objects = 0
        self.skipped_objects = 0
        self.unread = Counter()
        self.servers = Counter()  # 찾은 서버의 상태별 수(검사함·건너뜀)

    @property
    def listed_paths(self) -> _Present:
        """아직 있다고 볼 노출 위치(listing_complete일 때만 뜻이 있다)"""
        return _Present(self)

    @property
    def durable_state(self) -> dict:
        """
        루트 상태로 남길 것(실행이 완전하지 않아도 남는다): 마지막으로 서버에 보낸 시각, 한 번 보이지 않은 위치 표시

        Returns:
            dict: last_server_scan(ISO 8601 또는 None), misses(위치 표시 목록 — 이번 실행이 나열을 쓰지 않았으면 지난 것 그대로)
        """
        misses = self._misses if self._evaluated else self._prev_misses
        return {"last_server_scan": self._last_scan, "misses": sorted(misses)[:AWS_SERVER_SCAN_MAX_MISSES],
                "last_attempt": self._last_attempt, "attempt_failures": self._failures}

    def _attempted(self, started: dt.datetime) -> None:
        """서버에 보낸 시도를 한 번 남김(이어진 실패 수를 미리 하나 올린다 — 끝까지 가면 0으로 돌아간다)"""
        if self._recorded:
            return
        self._recorded = True
        self._last_attempt, self._failures = started.isoformat(), self._failures + 1
        if self.record_attempt is not None:
            try:
                self.record_attempt({"last_attempt": self._last_attempt, "attempt_failures": self._failures})
            except Exception:  # 남기지 못해도 검사는 잇는다(다음 증분 실행이 하루 한도로만 거른다)
                logger.warning("_attempted: server scan attempt was not recorded", exc_info=True, extra=STACK_ONLY)

    def present(self, location: str) -> bool:
        """노출 위치가 아직 있다고 볼지(두 번 이어 보이지 않아야 없다)"""
        self._evaluated = True
        iid, _, path = str(location).partition(":")
        if not iid.startswith("i-"):
            return True
        key = _location_key(str(location))
        if iid in self._existing:
            seen = self._read.get(iid)
            if seen is None:  # 이번에 그 서버를 읽지 못했다: 지난 표시를 그대로 둔다
                if key in self._prev_misses:
                    self._misses.add(key)
                return True
            if path in seen:
                return True
        if key in self._prev_misses:
            return False
        self._misses.add(key)
        return True

    @property
    def unread_reasons(self) -> dict:
        """읽지 못한 것의 사유 코드별 수(검사 기록 화면) — 서버 단위 사유와 파일 단위 사유"""
        return dict(self.unread)

    def _request(self):
        if self.request_budget is not None:
            self.request_budget.consume()

    # 1. 지난 출력 쓸기
    def _sweep(self) -> None:
        """실패·중단한 실행이 남긴 오래된 출력을 판까지 지운다(같은 버킷의 다른 실행 몫은 나이로 남긴다)"""
        s3, cutoff = self.clients("s3"), self.now() - dt.timedelta(seconds=AWS_SERVER_SCAN_SWEEP_SECONDS)
        for key, version, modified, _marker in self._versions(s3, AWS_SERVER_SCAN_KEY_PREFIX, budget=True):
            if isinstance(modified, dt.datetime) and modified < cutoff:
                self._delete(s3, key, version)

    # 2. 서버 찾기
    def _instances(self) -> dict:
        """리전의 EC2 인스턴스(종료된 것 제외, 태그와 상관없이 모두): {ID: 인스턴스}"""
        ec2 = self.clients("ec2")
        filters = [{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}]
        found, token = {}, None
        while True:
            self._request()
            try:
                page = ec2.describe_instances(Filters=filters, MaxResults=1000, **({"NextToken": token} if token else {}))
            except Exception as exc:
                _reraise_blocked(exc)
                logger.warning("_instances: operation could not complete", exc_info=True, extra=STACK_ONLY)
                raise CollectorError(_access_code(exc, "SERVER_LIST_FAILED"), error_code(exc)) from exc
            for reservation in page.get("Reservations") or []:
                for instance in reservation.get("Instances") or []:
                    if str(instance.get("InstanceId", "")).startswith("i-"):
                        found[instance["InstanceId"]] = instance
            token = page.get("NextToken")
            if not token:
                return found

    def _managed(self) -> dict:
        """Systems Manager에 등록된 서버: {ID: {PingStatus, PlatformType}}"""
        ssm = self.clients("ssm")
        found, token = {}, None
        while True:
            self._request()
            try:
                page = ssm.describe_instance_information(MaxResults=50, **({"NextToken": token} if token else {}))
            except Exception as exc:
                _reraise_blocked(exc)
                logger.warning("_managed: operation could not complete", exc_info=True, extra=STACK_ONLY)
                raise CollectorError(_access_code(exc, "SERVER_LIST_FAILED"), error_code(exc)) from exc
            for item in page.get("InstanceInformationList") or []:
                found[str(item.get("InstanceId", ""))] = item
            token = page.get("NextToken")
            if not token:
                return found

    def _excluded(self, iid: str, path: str = "") -> bool:
        """범위에서 뺀 서버이거나 뺀 경로 아래인지(경로 경계 기준)"""
        for entry in self.excluded:
            if entry == iid:
                return True
            if entry.startswith("i-"):
                server, _, base = entry.partition(":")
                if server == iid and path and base and under(path, base):
                    return True
            elif path and under(path, entry):
                return True
        return False

    def _targets(self) -> tuple[list[str], dict, dict]:
        """검사할 서버 ID(섞은 순서), 인스턴스 정보, 서버별 플랫폼. 검사할 수 없는 서버는 읽지 않음으로 센다"""
        instances, managed = self._instances(), self._managed()
        self._existing = set(instances)
        wanted = None if self.exact is None else {location.split(":", 1)[0] for location in self.exact}
        targets, platforms = [], {}
        for iid in sorted(instances):
            if self._excluded(iid) or (wanted is not None and iid not in wanted):
                continue
            if self.tagged and _tags(instances[iid]).get(AWS_SERVER_SCAN_TAG) != "true":
                continue
            state = str((instances[iid].get("State") or {}).get("Name", ""))
            info = managed.get(iid)
            if state != "running":
                reason = "SERVER_STOPPED"
            elif info is None:
                reason = "SERVER_NOT_MANAGED"
            elif info.get("PingStatus") != "Online":
                reason = "SERVER_OFFLINE"
            elif info.get("PlatformType") not in _STEPS:
                reason = "SERVER_PLATFORM_UNSUPPORTED"
            else:
                targets.append(iid)
                platforms[iid] = info["PlatformType"]
                continue
            self.unread[reason] += 1
            self.servers[reason] += 1
        self.shuffle(targets)
        return targets, instances, platforms

    # 3. 문서 고정
    def _document(self) -> PinnedDocument:
        """보낼 문서 판(pinned_document)과 출력 버킷이 같은 스택의 것인지(check_output_bucket)"""
        pinned = pinned_document(self.clients("ssm"), self.account_id, [key.public for key in self.keys], self._request)
        check_output_bucket(self.clients("s3"), self.bucket, pinned.stack_id, self._request)
        return pinned

    # 4. 명령 보내기
    def _send_one(self, iid: str, pinned: PinnedDocument) -> str | None:
        """서버 하나에 고정 판을 보냄: 명령 ID(서버가 받지 않으면 None — 읽지 않음으로 센다)"""
        ssm = self.clients("ssm")
        for attempt in range(AWS_SERVER_SCAN_SEND_RETRIES + 1):
            self._request()
            try:
                response = ssm.send_command(
                    DocumentName=AWS_SERVER_SCAN_DOCUMENT, DocumentVersion=pinned.version, DocumentHash=pinned.digest,
                    DocumentHashType="Sha256", InstanceIds=[iid], TimeoutSeconds=AWS_SERVER_SCAN_DELIVERY_SECONDS,
                    MaxConcurrency="100%", MaxErrors="100%", OutputS3BucketName=self.bucket,
                    OutputS3KeyPrefix=self.prefix, Comment="CreMore server scan (read-only)")
                return str(response["Command"]["CommandId"])
            except Exception as exc:
                _reraise_blocked(exc)
                code = error_code(exc)
                logger.warning("_send_one: operation could not complete", exc_info=True, extra=STACK_ONLY)
                if code in _THROTTLED and attempt < AWS_SERVER_SCAN_SEND_RETRIES:
                    self.sleep(AWS_SERVER_SCAN_POLL_SECONDS * (2 ** attempt))
                    continue
                if code in ("InvalidInstanceId", "UnsupportedPlatformType"):
                    self.unread["SERVER_OFFLINE"] += 1
                    self.servers["SERVER_OFFLINE"] += 1
                    return None
                if code in _THROTTLED:
                    self._count_failure("SERVER_COMMAND_FAILED")
                    return None
                if code in ("InvalidDocument", "InvalidDocumentVersion"):
                    raise CollectorError("SERVER_SCAN_DOCUMENT_MISSING", code) from exc
                raise CollectorError(_access_code(exc, "SERVER_COMMAND_FAILED"), code) from exc
        return None

    # 5. 기다리기
    def _statuses(self, since: str) -> dict[str, str]:
        """
        이 문서로 since 뒤에 보낸 명령의 상태: {명령 ID: Status}(쪽마다 50 — 서버마다 묻지 않는다, 요청이 막히면 _Throttled)
        """
        ssm, out, token = self.clients("ssm"), {}, None
        filters = [{"key": "DocumentName", "value": AWS_SERVER_SCAN_DOCUMENT}, {"key": "InvokedAfter", "value": since}]
        while True:
            self._request()
            try:
                page = ssm.list_command_invocations(Filters=filters, MaxResults=50, **({"NextToken": token} if token else {}))
            except Exception as exc:
                _reraise_blocked(exc)
                if error_code(exc) in _THROTTLED:
                    raise _Throttled() from exc
                logger.warning("_statuses: operation could not complete", exc_info=True, extra=STACK_ONLY)
                raise CollectorError(_access_code(exc, "SERVER_COMMAND_FAILED"), error_code(exc)) from exc
            for row in page.get("CommandInvocations") or []:
                out[str(row.get("CommandId", ""))] = str(row.get("Status", ""))
            token = page.get("NextToken")
            if not token:
                return out

    def collect(self) -> Iterator[CollectedObject]:
        """
        서버를 찾아 문서를 돌리고, 끝난 서버마다 읽은 파일을 객체로 내줌

        Returns:
            Iterator[CollectedObject]: 파일마다 하나(내용은 이미 메모리에 있다)

        Raises:
            CollectorError: 서버 목록을 읽지 못했거나(SERVER_LIST_FAILED·SERVER_SCAN_ACCESS_DENIED), 문서가 없거나 바뀌었거나
                (SERVER_SCAN_DOCUMENT_MISSING·SERVER_SCAN_DOCUMENT_CHANGED·SERVER_SCAN_KEY_MISMATCH), 출력 버킷이 그 스택의
                것이 아니거나(SERVER_SCAN_BUCKET_MISMATCH), 명령을 보내지 못했을 때
            AccessBlockedError: 계정 접근이 막혔을 때(그대로 올린다)
        """
        if self.full_scan_only:
            # 건너뛴 것으로 센다: 이 실행이 루트를 '다 읽었다'(전체 검사 시각)로 남기지 않게
            self.unread["SERVER_SCAN_FULL_SCAN_ONLY"] += 1
            self.skipped_objects += 1
            return
        started = self.now()
        self._sweep()
        targets, instances, platforms = self._targets()
        if not targets:
            self._last_scan = started.isoformat()
            self.listing_complete = True
            return
        pinned = self._document()
        since = (started - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self._window_start = started.timestamp() - AWS_SERVER_SCAN_CLOCK_SKEW_SECONDS
        pending = {}  # 서버 ID -> 명령 ID(아직 출력을 읽지 않은 것)
        try:
            for iid in targets:
                check_request_guard()
                command_id = self._send_one(iid, pinned)
                if command_id:
                    pending[iid] = command_id
            self._last_scan = started.isoformat()
            if pending:
                self._attempted(started)
            deadline, delay = self.clock() + self.wait, AWS_SERVER_SCAN_POLL_SECONDS
            while pending:
                check_request_guard()
                self.sleep(delay)
                try:
                    statuses, throttled = self._statuses(since), False
                except _Throttled:
                    statuses, throttled = {}, True  # 다음 차례에 다시 묻는다
                finished = {iid: statuses[cmd] for iid, cmd in pending.items() if statuses.get(cmd) in _DONE}
                for iid, status in finished.items():
                    yield from self._finish(iid, pending.pop(iid), status, instances.get(iid) or {}, platforms[iid])
                if pending and self.clock() >= deadline:
                    for iid in list(pending):
                        self._fail(iid, pending.pop(iid), platforms[iid], "SERVER_COMMAND_TIMED_OUT")
                    break
                delay = (AWS_SERVER_SCAN_POLL_SECONDS if finished and not throttled
                         else min(delay * 2, AWS_SERVER_SCAN_POLL_MAX_SECONDS))
            self.listing_complete = True
            self._failures = 0
        finally:
            if pending:  # 보내던 중 멈췄어도 보낸 것은 시도다
                self._attempted(started)
            # 닫힘·오류·예산 초과로 끝나도 읽지 않은 명령의 출력 자리를 지운다(예산과 상관없이 — 사본을 남기지 않는다)
            for iid, command_id in pending.items():
                self._discard(command_id, iid)

    # 6. 출력 읽기
    def _finish(self, iid: str, command_id: str, status: str, instance: dict, platform: str) -> Iterator[CollectedObject]:
        """끝난 서버 하나의 출력을 읽고 지운 뒤 파일 객체를 내줌(실패면 사유만 센다)"""
        try:
            stdout = self._take_output(command_id, iid, platform, retry=status == "Success")
        except _Tampered:
            self._count_failure("SERVER_OUTPUT_TAMPERED")
            return
        if status != "Success":
            reason = "SERVER_COMMAND_TIMED_OUT" if status in _TIMED_OUT else "SERVER_COMMAND_FAILED"
            if stdout is not None and stdout.strip().startswith(ERROR_HEADER):
                reason = "SERVER_SCAN_TOOLS_MISSING"
            self._count_failure(reason)
            return
        if stdout is None:
            self._count_failure("SERVER_OUTPUT_MISSING")
            return
        try:
            window = (self._window_start or 0.0, self.now().timestamp() + AWS_SERVER_SCAN_CLOCK_SKEW_SECONDS)
            decoded = decode_output(open_output(stdout, [key.private for key in self.keys], iid, window=window))
        except OutputError as exc:
            if exc.code == "SERVER_SCAN_AGENT_OUTDATED":  # 실패가 아니라 그 서버를 읽지 못한 것
                self.unread[exc.code] += 1
                self.servers[exc.code] += 1
            else:
                self._count_failure(exc.code)
            return
        self.unread.update(decoded.skipped)
        if decoded.ended and not decoded.list_errors and not decoded.skipped.get("SERVER_FILE_LIMIT"):
            # 끝까지 읽었고 나열 오류·상한으로 건너뛴 파일이 없다: 이 서버에서 보이지 않은 경로는 '보이지 않음'이다
            self._read[iid] = {path for path, _data in decoded.files} | decoded.skipped_paths
        self.skipped_objects += sum(decoded.skipped.values())
        if not decoded.ended:
            self.unread["SERVER_OUTPUT_INCOMPLETE"] += 1
        self.servers["SCANNED"] += 1
        tags = _tags(instance)
        seen = set()
        for path, data in decoded.files:
            location = f"{iid}:{path}"
            if location in seen or self._excluded(iid, path) or (self.exact is not None and location not in self.exact):
                continue
            seen.add(location)
            if len(data) > self.max_object_bytes:
                self.unread["SERVER_FILE_TOO_LARGE"] += 1
                self.skipped_objects += 1
                continue
            resource = ResourceRef(
                source_type=SOURCE_TYPE, resource=self.root_id, location=location,
                resource_arn=f"arn:{self.partition}:ec2:{self.region}:{self.account_id}:instance/{iid}",
                account_id=self.account_id, region=self.region, size=len(data),
                metadata={"exposure": "internal", "root_id": self.root_id, "instance_id": iid, "platform": platform,
                          **({"instance_name": tags["Name"][:200]} if tags.get("Name") else {}),
                          **({"owner_hint": hint} if (hint := owner_hint(tags)) else {})})
            yield CollectedObject(resource, data)

    def _fail(self, iid: str, command_id: str, platform: str, reason: str) -> None:
        """기다리다 끝나지 않은 서버: 출력 자리를 지우고 실패로 센다"""
        self._discard(command_id, iid)
        self._count_failure(reason)

    def _count_failure(self, reason: str) -> None:
        self.failed_objects += 1
        self.unread[reason] += 1
        self.servers[reason] += 1

    def _take_output(self, command_id: str, iid: str, platform: str, *, retry: bool = False) -> bytes | None:
        """
        서버 하나의 명령 출력(그 플랫폼 단계의 표준 출력)을 읽고 그 명령의 출력 객체를 판까지 모두 지움

        출력 자리는 ``<접두사>/<명령>/<서버>/<플러그인>/<단계>/stdout``이다(실측 — 문서 두 단계 중 그 플랫폼 단계만 돈다).
        그 단계의 stdout·stderr 말고 다른 객체가 있거나, 같은 자리에 판이 둘 이상이거나 지움 표시가 있으면 누가 끼워 넣거나
        덮어쓴 것이다(서버 에이전트는 자리마다 한 번 올린다): 읽지 않고 변조(_Tampered)로 본다.

        Returns:
            bytes | None: 표준 출력(상한을 넘으면 그 앞까지 — 풀기에서 틀린 꼴이 된다), 없으면 None

        Raises:
            _Tampered: 정한 자리 밖의 객체·두 번째 판·지움 표시가 있을 때
        """
        s3 = self.clients("s3")
        base = f"{self.prefix}/{command_id}/"
        stdout = f"{base}{iid}/{_STEPS[platform]}/stdout"
        expected = {stdout, f"{base}{iid}/{_STEPS[platform]}/stderr"}
        found = self._versions(s3, base, budget=True)
        if retry and not any(key == stdout for key, _v, _m, _d in found):
            # 올리기가 끝남 알림보다 늦을 수 있다: 한 번 더 본다
            self.sleep(AWS_SERVER_SCAN_POLL_SECONDS)
            found = self._versions(s3, base, budget=True)
        try:
            keys = Counter(key for key, _v, _m, _d in found)
            if set(keys) - expected or any(count > 1 for count in keys.values()) or any(marker for *_rest, marker in found):
                raise _Tampered()
            version = next((v for key, v, _m, _d in found if key == stdout), None)
            if version is None:
                return None
            self._request()
            try:
                body = s3.get_object(Bucket=self.bucket, Key=stdout, VersionId=version)["Body"]
            except Exception as exc:
                _reraise_blocked(exc)
                logger.warning("_take_output: operation could not complete", exc_info=True, extra=STACK_ONLY)
                if _access_code(exc, "") == "SERVER_SCAN_ACCESS_DENIED":
                    raise CollectorError("SERVER_SCAN_ACCESS_DENIED", error_code(exc)) from exc
                return None
            try:
                return body.read(AWS_SERVER_SCAN_OUTPUT_MAX_BYTES + 1)
            finally:
                body.close()
        finally:
            # 출력은 남기지 않는다(버킷 수명 규칙 하루와 다음 실행의 쓸기가 못 지운 것의 뒷받침)
            for key, version, _modified, _marker in found:
                self._delete(s3, key, version)

    def _discard(self, command_id: str, iid: str) -> None:
        """읽지 않을 명령의 출력 자리를 판까지 지운다(예산을 쓰지 않는다 — 실패해도 실행을 멈추지 않는다)"""
        s3 = self.clients("s3")
        try:
            found = self._versions(s3, f"{self.prefix}/{command_id}/", budget=False)
        except CollectorError:
            logger.warning("_discard: output listing failed", exc_info=True, extra=STACK_ONLY)
            self.unread["SERVER_OUTPUT_NOT_REMOVED"] += 1
            return
        for key, version, _modified, _marker in found:
            self._delete(s3, key, version)

    def _delete(self, s3, key: str, version) -> None:
        try:
            s3.delete_object(Bucket=self.bucket, Key=key, VersionId=str(version or "null"))
        except Exception as exc:  # 지우지 못한 출력은 다음 실행의 쓸기와 버킷 수명 규칙이 지운다
            _reraise_blocked(exc)
            logger.warning("_delete: output object was not removed", exc_info=True, extra=STACK_ONLY)
            self.unread["SERVER_OUTPUT_NOT_REMOVED"] += 1

    def _versions(self, s3, prefix: str, *, budget: bool) -> list[tuple[str, str | None, dt.datetime | None, bool]]:
        """
        접두사 아래 모든 판과 지움 표시: [(키, 판 ID, 고친 시각, 지움 표시인지)]

        Raises:
            CollectorError: 나열이 거절되거나 실패하면 SERVER_SCAN_ACCESS_DENIED·SERVER_OUTPUT_UNREADABLE
        """
        out, marker = [], {}
        while True:
            if budget:
                self._request()
            try:
                page = s3.list_object_versions(Bucket=self.bucket, Prefix=prefix, **marker)
            except Exception as exc:
                _reraise_blocked(exc)
                logger.warning("_versions: operation could not complete", exc_info=True, extra=STACK_ONLY)
                raise CollectorError(_access_code(exc, "SERVER_OUTPUT_UNREADABLE"), error_code(exc)) from exc
            for item in page.get("Versions") or []:
                if str(item.get("Key", "")).startswith(prefix):
                    out.append((str(item["Key"]), item.get("VersionId"), item.get("LastModified"), False))
            for item in page.get("DeleteMarkers") or []:
                if str(item.get("Key", "")).startswith(prefix):
                    out.append((str(item["Key"]), item.get("VersionId"), item.get("LastModified"), True))
            if not page.get("IsTruncated"):
                return out
            marker = {"KeyMarker": page.get("NextKeyMarker"), "VersionIdMarker": page.get("NextVersionIdMarker")}


class _Present:
    """노출 위치가 아직 있다고 볼 수 있는지(``in``) — 수집기의 present로 묻는다"""

    def __init__(self, collector: ServerScanCollector):
        self.collector = collector

    def __contains__(self, location) -> bool:
        return self.collector.present(str(location))


class _Tampered(Exception):
    """명령 출력 자리에 정한 것 밖의 객체·두 번째 판·지움 표시가 있음"""


def _access_code(exc, fallback: str) -> str:
    """AWS 권한 거절이면 SERVER_SCAN_ACCESS_DENIED, 아니면 fallback"""
    return "SERVER_SCAN_ACCESS_DENIED" if error_code(exc) in (
        "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "ReadOnlyViolation") else fallback

"""
문서 추출 계약: 추출 한도·결과, 내용으로 파일 종류 판별, 텍스트·바이너리 문자열 읽기

메모리에서만 처리하고 SaaS·클라우드·DB 모듈을 import하지 않는다(파서 자식 스크립트도 이 모듈을 형제 모듈로 불러온다).
"""

import math
import re
from dataclasses import dataclass

EXTRACTOR_EPOCH = 10  # 10: 배포물 안 LZ4·zstd·Unity 번들을 푼다. 9: 미디어 본문을 넘기고 압축된 PNG 글 칸을 푼다
FRAME_HEADER_BYTES = 1024 * 1024

# 같은 바이트를 다시 시도해 결과가 달라질 수 있는 것은 파서가 시간이 모자랐거나 돌지 못했을 때뿐이다.
# 다른 사유는 (객체 바이트, 추출 캐시 digest)에 대해 결정적이라 다시 읽어도 더 볼 수 없다.
RETRYABLE_REASONS = frozenset({"PARSE_TIMEOUT", "PARSER_UNAVAILABLE"})


def public_reasons(value):
    """
    coverage에 남길 사유별 개수만 걸러 냄(파서 출력은 내보내지 않는다)

    Args:
        value: 사유 코드 -> 개수

    Returns:
        dict: 대문자 사유 코드(숫자 포함 — GIT_HISTORY_PROTOCOL_V2_MISSING)와 양의 정수 개수만 최대 64개, dict가 아니면 {}

    Examples:
        {"PARSE_TIMEOUT": 2, "bad key": 1} -> {"PARSE_TIMEOUT": 2}
    """
    if not isinstance(value, dict):
        return {}
    return {key: count for key, count in list(value.items())[:64]
            if isinstance(key, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", key)
            and type(count) is int and 0 < count <= 2**53 - 1}


@dataclass(frozen=True)
class ExtractionLimits:
    """문서 하나를 추출할 때의 한도(바이트·개수·페이지·깊이·시간·메모리), 모두 양수"""

    input_bytes: int = 50 * 1024 * 1024
    expanded_bytes: int = 64 * 1024 * 1024
    member_bytes: int = 16 * 1024 * 1024
    text_bytes: int = 16 * 1024 * 1024
    members: int = 512
    pages: int = 500
    depth: int = 3
    seconds: float = 15.0
    memory_bytes: int = 512 * 1024 * 1024

    def __post_init__(self):
        if any(not math.isfinite(value) or value <= 0 for value in vars(self).values()):
            raise ValueError("extraction limits must be positive")


DEFAULT_LIMITS = ExtractionLimits()


@dataclass(frozen=True)
class ExtractionResult:
    """추출 결과: 탐지기에 넣을 UTF-8, 형식, 완전한지, 불완전하면 그 사유"""

    # 스캐너 내부 입력이다. finding·작업·API 출력에 직렬화하지 않는다
    data: bytes = b""
    format: str = "unknown"
    complete: bool = False
    reason: str = "UNSUPPORTED_FORMAT"
    # Extracted-text offsets and member paths. These are not raw archive offsets.
    segments: tuple[tuple[int, int, str], ...] = ()


# 이미지·오디오·비디오·글꼴·PSD: OCR이나 디코딩 없이는 볼 텍스트가 없다.
# 짧은 ASCII 서명은 다음 구조 바이트까지 포함해, "ID3"·"OTTO"·"wOFF"·"8BPS"로 시작하기만 하는 텍스트는 텍스트로 남긴다.
MEDIA_MAGIC = (
    b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a",
    b"II*\x00", b"MM\x00*", b"\x00\x00\x01\x00",
    b"ID3\x02", b"ID3\x03", b"ID3\x04", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2",  # MP3
    b"\x1a\x45\xdf\xa3", b"OggS\x00", b"fLaC\x00", b"fLaC\x80",  # MKV/WebM, Ogg, FLAC
    b"MThd\x00\x00\x00\x06", b"OTTO\x00", b"8BPS\x00\x01", b"8BPS\x00\x02",  # MIDI, OTF, PSD
    *(woff + flavor for woff in (b"wOFF", b"wOF2")  # WOFF/WOFF2와 그 안의 글꼴 종류
      for flavor in (b"\x00\x01\x00\x00", b"OTTO", b"true")),
)
# 실행 파일·Java 클래스·SQLite DB는 출력 가능한 문자열로 읽는다
BINARY_MAGIC = (
    b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf", b"SQLite format 3\x00",
)
# 7z·RAR·zstd·LZ4·Unix compress(.Z)·LZMA-alone 스트림: 이 리더가 열지 않는 컨테이너
UNSUPPORTED_MAGIC = (b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x28\xb5\x2f\xfd",
                     b"\x04\x22\x4d\x18", b"\x1f\x9d", b"\x5d\x00\x00")
HWP3_MAGIC = (b"HWP Document File", b"\x1a\x01\x02\x03\x04\x05")  # 0-17바이트와 24-30바이트
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


PLAIN_KINDS = frozenset({"text", "binary", "hwp3"})
_CONTROL = r"[\x00-\x07\x0b\x0e-\x1f]"
_BYTE_CONTROL = re.compile(_CONTROL.encode("ascii"))
# strings()는 모든 바이트를 한 번 분류하고(출력 가능한 ASCII·탭 -> 1, NUL -> 2, 그 밖 -> 0) 그 사본에서
# C 속도 검색으로 연속 구간을 찾는다: 큰 바이너리에서 정규식보다 몇 배 빠르고 찾는 구간은 같다.
_BYTE_CLASSES = bytes(1 if b == 9 or 32 <= b <= 126 else 2 if b == 0 else 0 for b in range(256))
_ASCII_RUNS = (b"\x01" * 8, re.compile(rb"\x01+"), 1)
_UTF16_RUNS = (b"\x01\x02" * 8, re.compile(rb"(?:\x01\x02)+"), 2)  # 낮은 바이트만 남긴다
_HIGH_BYTES = bytes(range(128, 256))
_CONTROL_LINES = bytes(10 if b < 8 or b == 11 or 14 <= b < 32 else b for b in range(256))
# 출력 가능한 구간으로는 닿을 수 없는 내용. 바이너리 어디서든(자체 압축 풀림 아카이브, 포함된 PDF, 암호화
# 덩어리) 보이면 그 내용을 깨끗하다고 인증하지 않고 문자열 결과를 불완전으로 둔다.
_ENCRYPTED_SIGNATURES = re.compile(rb"Salted__|\x00GITCRYPT\x00")
# gzip 멤버는 10바이트 헤더 전체가 맞아야 한다(예약 플래그 비트 0, 알려진 XFL·OS 바이트).
# 3바이트 magic만으로는 무작위 데이터에서 약 16 MiB마다 한 번 나온다.
_EMBEDDED_SIGNATURES = re.compile(rb"PK\x03\x04|%PDF-|\x1f\x8b\x08[\x00-\x1f][\x00-\xff]{4}[\x00\x02\x04]"
                                  rb"[\x00-\x0d\xff]|7z\xbc\xaf\x27\x1c|Rar!\x1a\x07|BZh[1-9]1AY&SY"
                                  rb"|\xfd7zXZ\x00|\x28\xb5\x2f\xfd")
_CONTROL_BYTES = bytes(b for b in range(32) if b not in (8, 9, 10, 12, 13))


def media(data: bytes) -> bool:
    """
    미디어(이미지·오디오·비디오·글꼴·PSD) 바이트인지

    Args:
        data: 객체 바이트

    Returns:
        bool: 알려진 미디어 서명이면 True

    Examples:
        b"GIF89a..." -> True
        b"BMW config" -> False
    """
    if data.startswith(MEDIA_MAGIC):
        return True
    if data.startswith(b"RIFF") and data[8:12] in (b"WEBP", b"WAVE", b"AVI "):
        return True
    # ISO BMFF(MP4·MOV·3GP·M4A·HEIC·AVIF): 작은 big-endian 박스 크기 뒤에 "ftyp"
    if data[4:8] == b"ftyp" and data[:2] == b"\x00\x00":
        return True
    # BMP는 "BM"만이 아니라 파일 헤더가 맞아야 한다: "BMW config" 같은 텍스트는 텍스트로 남는다
    return (len(data) >= 18 and data.startswith(b"BM") and data[6:10] == b"\x00\x00\x00\x00"
            and int.from_bytes(data[14:18], "little") in (12, 40, 52, 56, 64, 108, 124))


def _portable_executable(data: bytes) -> bool:
    # "MZ"로 시작하는 보통 텍스트도 있다. PE 파일은 오프셋 60에서 "PE\0\0" 헤더를 가리킨다
    if not data.startswith(b"MZ") or len(data) < 64:
        return False
    offset = int.from_bytes(data[60:64], "little")
    return data[offset:offset + 4] == b"PE\x00\x00"


def pdf_offset(data: bytes) -> int:
    """
    PDF 헤더가 시작하는 위치

    PDF 리더는 처음 1024바이트 안에서 헤더 앞의 BOM·공백·NUL을 받아들인다. 그 앞에 다른 것이 있으면("%PDF-"를
    언급하는 텍스트, 파일과 함께 저장된 HTTP 헤더) PDF 리더가 버릴 내용이므로 그런 바이트는 PDF가 아니다.

    Args:
        data: 객체 바이트

    Returns:
        int: 헤더 시작 오프셋, PDF가 아니면 -1

    Examples:
        b"%PDF-1.7 ..." -> 0
        b"see %PDF-1.7" -> -1
    """
    start = data.find(b"%PDF-", 0, 1024)
    if start > 0 and data[:start].removeprefix(b"\xef\xbb\xbf").strip(b"\x00 \t\r\n\x0b\x0c"):
        return -1
    return start


def kind(data: bytes, suffix: str = "") -> str:
    """
    바이트 내용으로 파일 종류를 정함

    Args:
        data: 객체 바이트
        suffix: 파일 확장자 (해석에 쓰지 않는다)

    Returns:
        str: image·pdf·zip·ole·rtf·gzip·bzip2·xz·tar·hwp3·binary·unsupported·text 중 하나

    Examples:
        b"%PDF-1.4 ..." -> "pdf"
        b"hello" -> "text"
    """
    if media(data):
        return "image"  # 모든 미디어 종류, 소비하는 쪽은 건너뛴 미디어로 센다
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(ZIP_MAGIC):
        return "zip"
    if data.startswith(OLE_MAGIC):
        return "ole"
    if data.lstrip().startswith(b"{\\rtf"):
        return "rtf"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"BZh"):
        return "bzip2"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    if data.startswith(HWP3_MAGIC[0]) and data[24:30] == HWP3_MAGIC[1]:
        return "hwp3"  # HWP 5는 OLE 파일이다. 오프셋 0의 이 서명은 HWP 3 이하다
    if data.startswith(BINARY_MAGIC) or _portable_executable(data):
        return "binary"
    if data.startswith(UNSUPPORTED_MAGIC):
        return "unsupported"
    # 오프셋 0에서 시작하는 모든 컨테이너를 본 뒤에만: ZIP 안에 저장된 PDF는 PDF가 아니다
    if pdf_offset(data) > 0:
        return "pdf"
    # 파일 이름·MIME 표시는 해석을 바꾸지 않는다: 이름을 바꿔도 내용 주소 캐시가 그대로 맞는다.
    # 알아볼 수 있는 텍스트는 프로그램이 Office 확장자를 붙였어도 텍스트로 둔다(예: .doc로 저장한 HTML).
    return "text"


def _runs(data: bytes, *kinds):
    """분류한 사본에서 찾은 연속 구간을 원래 바이트로 내줌"""
    classes = data.translate(_BYTE_CLASSES)
    for first, rest, step in kinds:
        position = 0
        while (start := classes.find(first, position)) >= 0:
            position = rest.match(classes, start).end()
            yield data[start:position:step]


def _joined(runs, limit: int) -> bytes:
    """구간을 줄바꿈으로 이어 붙이고 `limit`을 넘으면 멈춤(TEXT_LIMIT은 호출한 쪽이 알린다)"""
    output = bytearray()
    for run in runs:
        if output:
            output += b"\n"
        output += run
        if len(output) > limit:
            break
    return bytes(output)


def strings(data: bytes, limit: int, label: str = "binary") -> ExtractionResult:
    """
    텍스트가 아닌 바이트의 출력 가능한 구간, strings(1)처럼 ASCII 다음 UTF-16LE

    탭을 포함해 8자 이상인 구간을 줄바꿈으로 잇는다. 압축·인코딩된 부분은 풀지 않는다: 아카이브·PDF·암호화를
    보이는 바이트가 있으면 결과를 불완전으로 둔다.

    Args:
        data: 객체 바이트
        limit: 출력 상한(바이트)
        label: 결과 형식 이름

    Returns:
        ExtractionResult: 이어 붙인 구간, 상한을 넘으면 잘라서 불완전(내용 사유 또는 TEXT_LIMIT)
    """
    gap = _unreadable(data)
    output = _joined(_runs(data, _ASCII_RUNS, _UTF16_RUNS), limit)
    if len(output) > limit:
        return ExtractionResult(output[:limit], label, False, gap or "TEXT_LIMIT")
    return ExtractionResult(output, label, not gap, gap)


def _unreadable(data: bytes) -> str:
    """문자열·옛 인코딩 텍스트로 읽은 바이트를 깨끗하다고 인증할 수 없는 사유, 없으면 빈 문자열"""
    if _ENCRYPTED_SIGNATURES.search(data):
        return "ENCRYPTED_DOCUMENT"
    return "EMBEDDED_CONTENT" if _EMBEDDED_SIGNATURES.search(data) else ""


def _text_content(data: bytes, limit: int) -> ExtractionResult:
    """
    엄격하게 디코딩한 텍스트, 텍스트로 디코딩되지 않는 바이트(NUL, 많은 제어 바이트)는 strings로 읽음

    Args:
        data: 객체 바이트
        limit: 출력 상한(바이트)

    Returns:
        ExtractionResult: UTF-8 텍스트
    """
    bom = data.startswith((b"\xff\xfe", b"\xfe\xff", b"\x00\x00\xfe\xff"))
    try:
        if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
            text = data.decode("utf-32")
        elif bom:
            text = data.decode("utf-16")
        else:
            text = data.decode("utf-8-sig")
    except UnicodeError:
        # 옛 인코딩 텍스트에는 NUL이 없고 제어 바이트가 적다(끝의 DOS Ctrl-Z, 터미널 색). 그 밖에 디코딩되지 않는
        # 것은 바이너리다. 옛 텍스트 안의 바이너리 내용(저장한 HTTP 헤더 뒤의 PDF)은 결과를 여전히 불완전으로 둔다.
        if (b"\x00" in data
                or 16 * (len(data) - len(data.translate(None, _CONTROL_BYTES))) > len(data)):
            return strings(data, limit)
        output, gap = _legacy_text(data), _unreadable(data)
    else:
        output, gap = text.encode("utf-8"), ""
        del text
    if _BYTE_CONTROL.search(output):  # UTF-8은 모든 제어 문자를 1바이트로 둔다
        # 제어 문자가 섞인 텍스트는 통째로 읽고 제어 문자는 줄바꿈으로 바꾼다.
        # UTF-8 안의 UTF-16LE 텍스트는 한 줄에 한 글자로 풀리므로 그 구간을 덧붙인다. UTF-16/32로 디코딩했으면
        # 이미 그 텍스트다.
        output = output.translate(_CONTROL_LINES)
        if (not bom and b"\x00" in data and len(output) <= limit
                and (runs := _joined(_runs(data, _UTF16_RUNS), limit - len(output) - 1))):
            output += b"\n" + runs
    return ExtractionResult(output, "text", not gap, gap)


def _legacy_text(data: bytes) -> bytes:
    """UTF가 아닌 텍스트를 UTF-8로: CP949(한국어, EUC-KR), 안 되면 실패하지 않는 latin-1"""
    try:
        korean = data.decode("cp949")
    except UnicodeError:
        return data.decode("latin-1").encode("utf-8")
    # CP949의 뒷 바이트는 ASCII 글자일 수 있다. 확장 음절을 쓰는 한국어가 그렇지만, 뒤 글자를 삼키는 cp1252
    # 바이트도 그렇게 읽힌다("\xa0ghp_..." -> "쟥hp_..."). ASCII 바이트가 사라졌으면 latin-1로 읽은 것도 붙인다.
    if korean.encode("ascii", "ignore") == data.translate(None, _HIGH_BYTES):
        return korean.encode("utf-8")
    return korean.encode("utf-8") + b"\n" + data.decode("latin-1").encode("utf-8")


def _hwp3(data: bytes, limit: int) -> ExtractionResult:
    """HWP 3 이하 문서를 문자열로 읽음(암호·압축 본문이면 사유와 함께)"""
    # 30바이트 서명 뒤의 문서 정보 블록(LibreOffice hwpfilter HWPInfo::Read): 오프셋 126의 워드가 0이 아니면
    # 암호, 154번째 바이트가 0이 아니면 압축된 본문이다.
    if len(data) < 158:
        return ExtractionResult(format="hwp3-strings", reason="MALFORMED_DOCUMENT")
    if data[126:128] != b"\x00\x00":
        return ExtractionResult(format="hwp3-strings", reason="ENCRYPTED_DOCUMENT")
    result = strings(data, limit, "hwp3-strings")
    if data[154] and result.complete:
        return ExtractionResult(result.data, result.format, False, "EMBEDDED_CONTENT")
    return result


def plain_content(data: bytes, file_kind: str, limit: int) -> ExtractionResult:
    """
    PLAIN_KINDS 읽기: 디코딩한 텍스트, 또는 바이너리 바이트의 출력 가능한 문자열

    Args:
        data: 객체 바이트
        file_kind: text·hwp3·binary
        limit: 출력 상한(바이트)

    Returns:
        ExtractionResult: 추출 결과
    """
    if file_kind == "text":
        return _text_content(data, limit)
    if file_kind == "hwp3":
        return _hwp3(data, limit)
    return strings(data, limit)

"""
격리된 파서 프로세스의 문서 리더: 모든 스트림을 메모리에서만 처리한다

1. parse가 문서 전체에 한도 하나를 적용하는 Reader를 만들어 read를 부른다
2. read가 바이트 내용으로 종류를 정하고(kind) 종류별 리더(pdf·zip·ole·rtf·tar·압축)로 보낸다
3. 컨테이너 멤버는 깊이를 하나 늘려 다시 read한다
4. 한도·손상·미지원은 예외 대신 사유 코드로 남기고, 사유가 없을 때만 완전한 결과가 된다

컨테이너 리더는 중첩 문서 전체에 예산 하나(멤버 수·펼친 바이트·텍스트·페이지·깊이)를 적용한다.
"""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)
# 파서 자식 스크립트도 이 모듈을 형제 import로 읽으므로 제품 모듈(cremore.utils.logger → cremore.config)을
# 불러오지 않는다. cremore.utils.logger.STACK_ONLY와 같은 표시다(포매터는 stack_only 속성만 본다)
STACK_ONLY = {"stack_only": True}

if __package__:
    from cremore.engine.extraction.extraction_contract_engine import (
        PLAIN_KINDS,
        ExtractionResult,
        kind,
        plain_content,
    )
else:  # 고정된 parser_worker_engine.py·parser_server_engine.py 스크립트: 보통의 형제 import(sys.path를 고치지 않는다)
    from extraction_contract_engine import (
        PLAIN_KINDS,
        ExtractionResult,
        kind,
        plain_content,
    )

# 매크로·포함 객체·메일 첨부를 담는 복합 파일 저장소: 원래 파일의 출력 가능한 문자열로는 읽을 수 없다


# BIFF8 레코드 유형(MS-XLS): 공유 문자열 표, 8224바이트보다 긴 레코드를 이어 가는 레코드, 메모·텍스트 상자의
# 텍스트(TxO), 수식의 문자열 결과


if __package__:
    from cremore.engine.extraction import (
        document_container_engine,
        document_legacy_engine,
        document_pdf_engine,
    )
    from cremore.engine.extraction.document_reader_model import (
        LimitReachedError,
    )
else:
    import document_container_engine
    import document_legacy_engine
    import document_pdf_engine
    from document_reader_model import LimitReachedError

class Reader:
    """
    문서 하나와 그 안의 중첩 문서를 읽어 텍스트를 모으는 리더

    멤버 수·펼친 바이트·텍스트·페이지·깊이 한도를 문서 전체에 하나로 적용한다. 불완전하면 첫 사유를 ``reason``에 남긴다.

    Args:
        limits: ExtractionLimits
    """

    def __init__(self, limits):
        self.limits = limits
        self.output = bytearray()
        self.expanded = 0
        self.members = 0
        self.pages = 0
        self.reason = ""
        self.format = "unknown"
        self.segments = []
        self.member_path = ''

    def partial(self, reason):
        """
        불완전 사유를 남김(처음 것만)

        Args:
            reason: 사유 코드 (예: 'ENCRYPTED_DOCUMENT')
        """
        if not self.reason:
            self.reason = reason

    def stop(self, reason):
        """
        사유를 남기고 LimitReached로 읽기를 멈춤

        Args:
            reason: 한도 사유 코드 (예: 'TEXT_LIMIT')
        """
        self.partial(reason)
        raise LimitReachedError

    def text(self, value):
        """
        출력에 텍스트를 덧붙임, 텍스트 한도를 넘으면 남는 만큼만 넣고 멈춤(TEXT_LIMIT)

        Args:
            value: str 또는 UTF-8 bytes
        """
        raw = value.encode("utf-8") if isinstance(value, str) else value
        remaining = self.limits.text_bytes - len(self.output)
        if len(raw) > remaining:
            self.output.extend(raw[:remaining])
            self.stop("TEXT_LIMIT")
        self.output.extend(raw)

    def member(self, size):
        """
        컨테이너 멤버 하나를 셈: 개수·멤버 크기·펼친 바이트 합계 한도를 확인

        Args:
            size: 멤버의 펼친 크기(바이트)
        """
        self.members += 1
        if self.members > self.limits.members:
            self.stop("MEMBER_LIMIT")
        if size < 0 or size > self.limits.member_bytes:
            self.stop("MEMBER_SIZE_LIMIT")
        self.expanded += size
        if self.expanded > self.limits.expanded_bytes:
            self.stop("EXPANSION_LIMIT")

    def page(self):
        """PDF 페이지 하나를 셈, 페이지 한도를 넘으면 멈춤(PAGE_LIMIT)"""
        self.pages += 1
        if self.pages > self.limits.pages:
            self.stop("PAGE_LIMIT")

    def read(self, data, suffix="", depth=0, member=None):
        """Keep member evidence isolated, including partially extracted members."""
        previous = self.member_path
        if member is not None:
            path = previous + '!/' + member if previous else member
            if len(path.encode('utf-8')) > 512 or any(ord(c) < 32 for c in path):
                self.partial('MEMBER_PATH_LIMIT')
                return
            self.member_path = path
        start, count = len(self.output), len(self.segments)
        try:
            self._read(data, suffix, depth)
        finally:
            if len(self.segments) == count and len(self.output) > start:
                self.segments.append((start, len(self.output), self.member_path))
            self.member_path = previous

    def _read(self, data, suffix="", depth=0):
        """
        바이트를 종류에 맞는 리더로 읽음(중첩 문서는 깊이를 하나 늘려 다시 부른다)

        Args:
            data: 문서 바이트
            suffix: 확장자 (해석에는 쓰지 않는다)
            depth: 중첩 깊이 (0이면 결과 형식을 정한다)
        """
        if depth > self.limits.depth:
            self.stop("DEPTH_LIMIT")
        file_kind = kind(data, suffix)
        if depth == 0:
            self.format = file_kind
        if file_kind in PLAIN_KINDS:
            self.plain(plain_content(data, file_kind, self.limits.text_bytes))
        elif file_kind == "pdf":
            self.pdf(data)
        elif file_kind == "zip":
            self.zip(data, depth)
        elif file_kind == "ole":
            self.ole(data, depth)
        elif file_kind == "rtf":
            self.rtf(data)
        elif file_kind in ("gzip", "bzip2", "xz"):
            raw = self.inflate(data, file_kind)
            self.read(raw, ".tar" if suffix == ".tgz" else "", depth + 1)
        elif file_kind == "tar":
            self.tar(data, depth)
        else:
            self.partial("MEDIA_FORMAT" if file_kind == "image" else "UNSUPPORTED_FORMAT")
        self.text("\n")

    def plain(self, result):
        """
        PLAIN_KINDS 결과를 출력에 넣고 불완전하면 그 사유를 남김

        Args:
            result: ExtractionResult
        """
        if not result.complete:
            self.partial(result.reason)
        self.text(result.data)

    def inflate(self, data, encoding):
        """압축 스트림 하나를 멤버·펼친 바이트 한도 안에서 풂

        Args:
            data: 압축된 바이트
            encoding: deflate·gzip·bzip2·xz

        Returns:
            bytes: 푼 바이트
        """
        return document_container_engine.inflate(self, data, encoding)

    def xml(self, data):
        """XML을 DTD·엔티티·외부 참조 없이 읽어 텍스트와 링크·대체 텍스트 속성을 출력에 넣음

        Args:
            data: XML 바이트

        Returns:
            Element: 루트 요소
        """
        return document_container_engine.xml(self, data)

    def is_image(self, data):
        """내용으로 본 종류가 이미지인지(확장자는 보지 않는다)"""
        return kind(data) == "image"

    def zip(self, data, depth):
        """ZIP 컨테이너(OOXML·HWPX·ODF 문서 포함)의 멤버를 읽음

        암호화·심볼릭 링크·경로 탈출 멤버는 읽지 않고 사유만 남긴다. 문서 패키지면 XML 부분과 관계 파일을 확인한다.

        Args:
            data: ZIP 바이트
            depth: 중첩 깊이
        """
        return document_container_engine.zip(self, data, depth)

    def relationships(self, root, name, names):
        """OPC 관계 파일이 가리키는 내부 패키지 부분이 모두 있는지 확인(없으면 MISSING_PACKAGE_MEMBER)

        Args:
            root: 관계 파일의 루트 요소
            name: 관계 파일 경로 (예: 'word/_rels/document.xml.rels')
            names: 패키지 멤버 이름 집합
        """
        return document_container_engine.relationships(self, root, name, names)

    def tar(self, data, depth):
        """tar 멤버를 읽음(일반 파일만, 특수·경로 탈출 멤버는 사유만 남긴다)

        Args:
            data: tar 바이트
            depth: 중첩 깊이
        """
        return document_container_engine.tar(self, data, depth)

    def pdf(self, data):
        """PDF 페이지 텍스트·주석·링크를 읽음

        암호화·포함 파일·그래픽 내용·텍스트 없는 페이지는 불완전 사유로 남긴다.

        Args:
            data: PDF 바이트
        """
        return document_pdf_engine.pdf(self, data)

    def rtf(self, data):
        """RTF 텍스트를 읽음(머리글·각주 같은 보조 본문 포함)

        Args:
            data: RTF 바이트
        """
        return document_pdf_engine.rtf(self, data)

    def ole(self, data, depth):
        """OLE 복합 파일을 읽음: HWP 5·Word 97–2003은 전용 리더로, 그 밖(XLS·PPT 등)은 스트림별 출력 가능한 문자열로

        Args:
            data: OLE 바이트
            depth: 중첩 깊이
        """
        return document_legacy_engine.ole(self, data, depth)

    @staticmethod
    def ppt_objects(data):
        """PowerPoint Document 스트림에 ExOleObjStg 레코드(0x1011)가 있는지: 압축 저장된 포함 객체나 VBA 프로젝트(MS-PPT)

        Args:
            data: 스트림 바이트

        Returns:
            bool: 객체가 있거나, 레코드가 너무 손상됐거나 많아 인증할 수 없으면 True
        """
        return document_legacy_engine.ppt_objects(data)

    @staticmethod
    def legacy_encrypted(document):
        """암호화된 옛 XLS·PPT인지

        Args:
            document: 연 OLE 파일

        Returns:
            bool: 암호화 표시가 있으면 True
        """
        return document_legacy_engine.legacy_encrypted(document)

    def ole_stream(self, document, name, *, stored=False):
        """OLE 스트림 하나를 읽음(디렉터리 크기와 다르면 InvalidDocumentError)

        Args:
            document: 연 OLE 파일
            name: 스트림 이름
            stored: 펼치지 않고 저장된 그대로만 읽는지

        Returns:
            bytes: 스트림 바이트
        """
        return document_legacy_engine.ole_stream(self, document, name, stored=stored)

    def hwp(self, document, entries):
        """HWP 5 문서의 본문 구역 텍스트를 읽음

        판 5.0이 아니면 UNSUPPORTED_HWP_VERSION, 암호·배포용·DRM 같은 보호 플래그면 ENCRYPTED_DOCUMENT,
        구역·문단 구조가 맞지 않으면 InvalidDocumentError.

        Args:
            document: 연 OLE 파일
            entries: 스트림 이름 목록
        """
        return document_legacy_engine.hwp(self, document, entries)

    @staticmethod
    def hwp_records(raw):
        """HWP 레코드를 (태그, 본문)으로 차례로 내줌(크기 칸이 0xFFF면 다음 4바이트가 실제 크기)

        Args:
            raw: 레코드 스트림 바이트

        Returns:
            Iterator[tuple]: (태그 id, 레코드 본문)
        """
        return document_legacy_engine.hwp_records(raw)

    def hwp_text(self, data):
        """HWP 문단 텍스트(UTF-16LE)를 읽음: 인라인·확장 컨트롤은 건너뛰고 탭·줄바꿈·하이픈은 글자로 바꿈

        Args:
            data: HWPTAG_PARA_TEXT 레코드 본문
        """
        return document_legacy_engine.hwp_text(self, data)

    def doc(self, document, entries):
        """MS-DOC Fib/Clx/PlcPcd로 Word 97–2003 텍스트를 읽음(보조 본문 포함)

        Args:
            document: 연 OLE 파일
            entries: 스트림 이름 목록
        """
        return document_legacy_engine.doc(self, document, entries)


def parse(data, suffix, limits):
    """
    문서 하나를 읽어 추출 결과를 만듦(파서 자식 프로세스가 부른다)

    예외 문구에 비밀 문서 텍스트가 실릴 수 있어 로그에는 스택과 예외 종류만 남긴다.

    Args:
        data: 문서 바이트
        suffix: 확장자
        limits: ExtractionLimits

    Returns:
        ExtractionResult: 모은 텍스트(공백뿐이면 빈 값)·형식·완전성·첫 사유
    """
    # 1. 문서 전체에 한도 하나를 적용하는 리더
    reader = Reader(limits)
    # 2. 읽기: 한도·손상·미지원은 예외로 끝내지 않고 사유 코드로 남긴다
    try:
        reader.read(data, suffix)
    except LimitReachedError as exc:
        logger.debug("parse: %s ignored", type(exc).__name__, exc_info=True)
    except ImportError:
        reader.partial("PARSER_UNAVAILABLE")
    except MemoryError:
        reader.partial("PARSER_RESOURCE_LIMIT")
    except Exception as exc:  # 파서 예외는 비밀 문서 텍스트를 인용할 수 있다
        logger.debug("parse: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        reader.partial("MALFORMED_DOCUMENT")
    # 3. 공백뿐인 결과는 비운다
    data = bytes(reader.output)
    if not data.strip():
        data = b""
    return ExtractionResult(data, reader.format, not reader.reason, reader.reason,
                            tuple(reader.segments) if data else ())

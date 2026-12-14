"""같은 Reader 예산과 출력 상태로 PDF·RTF 형식을 읽는다.

1. 호출자가 넘긴 리더의 제한을 사용한다.
2. 중첩 문서는 같은 리더로 되돌려 전체 예산을 공유한다.
"""

from __future__ import annotations

import io
import re

if __package__:
    from cremore.engine.extraction.extraction_contract_engine import (
        pdf_offset,
    )
else:  # 고정된 parser_worker_engine.py·parser_server_engine.py 스크립트: 보통의 형제 import(sys.path를 고치지 않는다)
    from extraction_contract_engine import (
        pdf_offset,
    )


if __package__:
    from cremore.engine.extraction.document_reader_model import (
        InvalidDocumentError,
    )
else:
    from document_reader_model import InvalidDocumentError


def pdf(self, data):
    """
    PDF 페이지 텍스트·주석·링크를 읽음

    암호화·포함 파일·그래픽 내용·텍스트 없는 페이지는 불완전 사유로 남긴다.

    Args:
        data: PDF 바이트
    """
    from pypdf import PdfReader

    # PDF 안의 오프셋은 헤더부터 센다(헤더 앞에 붙은 군더더기 바이트는 뺀다)
    start = pdf_offset(data)
    reader = PdfReader(io.BytesIO(data[start:] if start > 0 else data), strict=True)
    if reader.is_encrypted:
        self.partial("ENCRYPTED_DOCUMENT")
        return
    root = reader.trailer["/Root"]
    names = root.get("/Names", {})
    names = names.get_object() if hasattr(names, "get_object") else names
    if names.get("/EmbeddedFiles") or root.get("/AF"):
        self.partial("EMBEDDED_CONTENT")
    for page in reader.pages:
        self.page()
        # get_data도 파서 작업이다: 합계 크기를 알기 전, 압축을 푸는 동안 프로세스 메모리·시간 한도가
        # 걸린다.
        content = page.get_contents()
        if content is not None:
            self.member(len(content.get_data()))
        text = page.extract_text() or ""
        if not text.strip():
            self.partial("NO_EXTRACTABLE_TEXT")
        # 리소스 사전만 보고 이미지 픽셀은 디코딩하지 않는다
        resources = page.get("/Resources", {})
        resources = resources.get_object() if hasattr(resources, "get_object") else resources
        if resources.get("/XObject"):
            self.partial("PDF_GRAPHICS_CONTENT")
        self.text(text)
        self.text("\n")
        for annotation in page.get("/Annots", []):
            annotation = annotation.get_object()
            for key in ("/Contents", "/T", "/V"):
                value = annotation.get(key)
                if isinstance(value, str):
                    self.text(value + "\n")
            action = annotation.get("/A")
            action = action.get_object() if hasattr(action, "get_object") else action
            if action and isinstance(action.get("/URI"), str):
                self.text(action["/URI"] + "\n")
    if self.pages == 0:
        self.partial("NO_EXTRACTABLE_TEXT")


def rtf(self, data):
    """
    RTF 텍스트를 읽음(머리글·각주 같은 보조 본문 포함)

    Args:
        data: RTF 바이트
    """
    from striprtf import striprtf

    source = data.decode("latin1")
    # 잘린 RTF를 깨끗하다고 받아들이지 않도록 그룹 균형을 확인한다
    level = 0
    for token in re.finditer(r"\\(?:[a-zA-Z]+-?\d* ?|[^a-zA-Z])|[{}]", source):
        value = token.group()
        if value == "{":
            level += 1
        elif value == "}":
            level -= 1
            if level < 0:
                raise InvalidDocumentError
        elif re.match(r"\\(?:object|objdata|pict|bin)\b", value):
            self.partial("EMBEDDED_CONTENT")
        elif value == r"\*":
            # 라이브러리는 확장 destination을 무시한다. 본문을 다 읽었어도 그 텍스트가 없다고
            # 인증하지 않는다.
            self.partial("RTF_EXTENSION_CONTENT")
    if level:
        self.partial("MALFORMED_DOCUMENT")
    # striprtf는 보통 보조 본문을 버린다. 한 번 쓰고 끝나는 이 전용 파서 프로세스에서는 머리글·각주도
    # 검사하도록 그 텍스트를 넣는다.
    include = {"header", "headerl", "headerr", "headerf", "footer", "footerl",
               "footerr", "footerf", "footnote", "annotation", "comment", "shptxt",
               "dptxbxtext", "info", "title", "subject", "author", "keywords",
               "doccomm", "operator", "company", "manager", "category"}
    previous = striprtf.destinations
    try:
        striprtf.destinations = previous - include
        text = striprtf.rtf_to_text(source, errors="strict")
        if re.search(r"[\ud800-\udfff]", text):
            text = text.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
        self.text(text)
    finally:
        striprtf.destinations = previous

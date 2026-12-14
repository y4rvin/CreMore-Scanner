"""같은 Reader 예산과 출력 상태로 컨테이너·XML 형식을 읽는다.

1. 호출자가 넘긴 리더의 제한을 사용한다.
2. 중첩 문서는 같은 리더로 되돌려 전체 예산을 공유한다.
"""

from __future__ import annotations

import bz2
import io
import lzma
import posixpath
import tarfile
import zipfile
import zlib
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

if __package__:
    from cremore.engine.extraction.document_reader_model import (
        InvalidDocumentError,
    )
else:  # 격리 파서 스크립트는 sys.path를 바꾸지 않고 형제 모듈을 읽는다.
    from document_reader_model import InvalidDocumentError


def inflate(self, data, encoding):
    """
    압축 스트림 하나를 멤버·펼친 바이트 한도 안에서 풂

    Args:
        data: 압축된 바이트
        encoding: deflate·gzip·bzip2·xz

    Returns:
        bytes: 푼 바이트
    """
    cap = min(self.limits.member_bytes, self.limits.expanded_bytes - self.expanded)
    if cap <= 0:
        self.stop("EXPANSION_LIMIT")
    if encoding in ("deflate", "gzip"):
        decoder = zlib.decompressobj(-15 if encoding == "deflate" else 31)
    elif encoding == "bzip2":
        decoder = bz2.BZ2Decompressor()
    else:
        decoder = lzma.LZMADecompressor(memlimit=self.limits.memory_bytes // 4)
    result = decoder.decompress(data, max_length=cap + 1)
    if len(result) > cap or not decoder.eof:
        self.stop("EXPANSION_LIMIT")
    # 이어 붙인 압축 스트림을 깨끗한 첫 스트림 하나로 조용히 다루지 않는다. 첫 스트림에서 찾은 것은
    # 여전히 발견의 근거가 된다.
    if decoder.unused_data:
        self.partial("TRAILING_COMPRESSED_DATA")
    self.member(len(result))
    return result


def xml(self, data):
    """
    XML을 DTD·엔티티·외부 참조 없이 읽어 텍스트·속성 값·주석·처리 지시를 출력에 넣음

    Args:
        data: XML 바이트

    Returns:
        Element: 루트 요소
    """
    from defusedxml.ElementTree import iterparse

    # 주석·처리 지시에도 비밀을 숨길 수 있다. 뿌리 요소 밖에 있는 것까지 받으려고 iterparse의 comment·pi 사건으로 모은다
    # (트리에는 넣지 않는다). 읽지 않고 넘기면 "다 읽음"으로 남아 그 안의 키를 놓친다.
    parsed = iterparse(io.BytesIO(data), events=("comment", "pi"), forbid_dtd=True, forbid_entities=True, forbid_external=True)
    notes = [node.text for _, node in parsed if node.text]
    root = parsed.root
    for note in notes:
        self.text("\n" + note + "\n")
    # 반복 순회로 이웃한 Word·HWP 구간을 붙여 두고 깊이 중첩된 XML에서 Python 재귀를 피한다.
    # 줄바꿈은 구조 경계에서만 넣는다.
    boundaries = {"p", "br", "tr", "row", "c", "si", "table-row", "table-cell"}
    seen = set()
    stack = [(root, False)]
    while stack:
        node, closing = stack.pop()
        local = node.tag.rsplit("}", 1)[-1]
        if closing:
            if local in boundaries:
                self.text("\n")
            if node.tail:
                self.text(node.tail)
            continue
        # 속성 값에도 비밀이 있을 수 있다(링크·대체 텍스트만이 아니다). 텍스트로 검사만 하고, 주소를 가져오거나
        # 메타데이터로 저장하지 않는다.
        # 한계: 16자보다 짧은 값과 같은 부분에서 이미 낸 값은 넣지 않는다(w:val·rsid 같은 짧은 값이 글자 한도를 채우지 않게).
        # 16자보다 짧은 비밀은 속성 안에서는 찾지 못한다
        for value in node.attrib.values():
            if len(value) >= 16 and value not in seen:
                seen.add(value)
                self.text("\n" + value + "\n")
        if node.text:
            self.text(node.text)
        stack.append((node, True))
        stack.extend((child, False) for child in reversed(node))
    return root


def zip(self, data, depth):
    """
    ZIP 컨테이너(OOXML·HWPX·ODF 문서 포함)의 멤버를 읽음

    암호화·심볼릭 링크·경로 탈출 멤버는 읽지 않고 사유만 남긴다. 문서 패키지면 XML 부분과 관계 파일을 확인한다.

    Args:
        data: ZIP 바이트
        depth: 중첩 깊이
    """
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = archive.infolist()
        if len(entries) > self.limits.members - self.members:
            self.stop("MEMBER_LIMIT")
        names = {info.filename for info in entries}
        if len(names) != len(entries):
            self.partial("DUPLICATE_MEMBERS")
        document = None
        if "word/document.xml" in names:
            document = "docx"
        elif "ppt/presentation.xml" in names:
            document = "pptx"
        elif "xl/workbook.xml" in names:
            document = "xlsx"
        elif "Contents/content.hpf" in names or "Contents/section0.xml" in names:
            document = "hwpx"
        elif "content.xml" in names and "META-INF/manifest.xml" in names:
            document = "odf"
        elif "[Content_Types].xml" in names:
            document = "ooxml"
            self.partial("MISSING_DOCUMENT_BODY")
        if depth == 0 and document:
            self.format = document
        for info in entries:
            if info.is_dir():
                self.member(0)
                continue
            self.member(info.file_size)
            if info.flag_bits & 1:
                self.partial("ENCRYPTED_DOCUMENT")
                continue
            mode = info.external_attr >> 16
            if mode & 0o170000 == 0o120000:
                self.partial("ARCHIVE_SPECIAL_MEMBER")
                continue
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in PurePosixPath(name).parts:
                self.partial("ARCHIVE_SPECIAL_MEMBER")
                continue
            with archive.open(info) as stream:
                raw = stream.read(min(self.limits.member_bytes, info.file_size) + 1)
            if len(raw) != info.file_size:
                raise InvalidDocumentError
            lower = name.lower()
            if document and lower.endswith((".xml", ".rels", ".hpf")):
                # ODF manifest의 암호화 정보는 메타데이터이지 읽을 수 있는 내용이 아니다
                if b"encryption-data" in raw:
                    self.partial("ENCRYPTED_DOCUMENT")
                start = len(self.output)
                root = self.xml(raw)
                path = self.member_path + '!/' + name if self.member_path else name
                if len(path.encode('utf-8')) <= 512 and not any(ord(c) < 32 for c in path):
                    self.segments.append((start, len(self.output), path))
                else:
                    self.partial('MEMBER_PATH_LIMIT')
                if lower.endswith(".rels"):
                    self.relationships(root, name, names)
                self.text("\n")
            elif document:
                if lower == "mimetype" or lower.startswith(("docprops/thumbnail", "preview/", "thumbnails/")):
                    # 이미지인 렌더링 미리보기는 본문의 중복이라 읽지 않는다. 글자로 된 것(키를 숨길 수 있다)은 다른 멤버처럼 읽는다
                    if self.is_image(raw):
                        continue
                    self.read(raw, PurePosixPath(name).suffix.lower(), depth + 1)
                    continue
                if lower.endswith((".bin", ".odttf", ".ttf", ".woff", ".dat")):
                    self.partial("EMBEDDED_CONTENT")
                else:
                    self.read(raw, PurePosixPath(name).suffix.lower(), depth + 1, member=name)
            else:
                self.read(raw, PurePosixPath(name).suffix.lower(), depth + 1, member=name)


def relationships(self, root, name, names):
    """
    OPC 관계 파일이 가리키는 내부 패키지 부분이 모두 있는지 확인(없으면 MISSING_PACKAGE_MEMBER)

    Args:
        root: 관계 파일의 루트 요소
        name: 관계 파일 경로 (예: 'word/_rels/document.xml.rels')
        names: 패키지 멤버 이름 집합
    """
    # OPC 관계 파일은 필요한 내부 패키지 부분을 선언한다. 하나라도 없으면 나머지 XML이 온전해도 불완전이다.
    base = posixpath.dirname(posixpath.dirname(name))
    for relation in root:
        target = relation.get("Target", "")
        if relation.get("TargetMode") == "External" or not target:
            continue
        target = unquote(urlsplit(target).path)
        target = posixpath.normpath(posixpath.join(base, target)).lstrip("/")
        if target not in names:
            self.partial("MISSING_PACKAGE_MEMBER")


def tar(self, data, depth):
    """
    tar 멤버를 읽음(일반 파일만, 특수·경로 탈출 멤버는 사유만 남긴다)

    Args:
        data: tar 바이트
        depth: 중첩 깊이
    """
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as archive:
        for entry in archive:
            self.member(entry.size)
            if entry.isdir():
                continue
            if not entry.isfile():
                self.partial("ARCHIVE_SPECIAL_MEMBER")
                continue
            name = entry.name.replace("\\", "/")
            if name.startswith("/") or ".." in PurePosixPath(name).parts:
                self.partial("ARCHIVE_SPECIAL_MEMBER")
                continue
            stream = archive.extractfile(entry)
            if stream is None:
                raise InvalidDocumentError
            with stream:
                raw = stream.read(entry.size + 1)
            if len(raw) != entry.size:
                raise InvalidDocumentError
            self.read(raw, PurePosixPath(name).suffix.lower(), depth + 1, member=name)

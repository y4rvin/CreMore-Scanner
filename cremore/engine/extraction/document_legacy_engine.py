"""같은 Reader 예산과 출력 상태로 OLE·레거시 Office·HWP 형식을 읽는다.

1. 호출자가 넘긴 리더의 제한을 사용한다.
2. 중첩 문서는 같은 리더로 되돌려 전체 예산을 공유한다.
"""

from __future__ import annotations

import io
import re
import struct

if __package__:
    from cremore.engine.extraction.extraction_contract_engine import (
        strings,
    )
else:  # 고정된 parser_worker_engine.py·parser_server_engine.py 스크립트: 보통의 형제 import(sys.path를 고치지 않는다)
    from extraction_contract_engine import (
        strings,
    )


if __package__:
    from cremore.engine.extraction.document_reader_model import (
        InvalidDocumentError,
    )
else:
    from document_reader_model import InvalidDocumentError


OLE_EMBEDDED = frozenset({"_VBA_PROJECT_CUR", "_VBA_PROJECT", "Macros", "VBA", "ObjectPool"})


_SST, _CONTINUE, _TXO, _STRING = 0x00FC, 0x003C, 0x01B6, 0x0207


def shared_strings(stream):
    """
    BIFF8 통합 문서 스트림의 텍스트를 다시 이어 붙이고, 그 바이트를 0으로 지운 스트림을 만듦

    공유 문자열 표(SST, MS-XLS 2.4.265)는 서로 다른 셀 텍스트를 모두 담는다. 8224바이트를 넘으면 CONTINUE 레코드로
    이어지고, 거기서 잘린 문자열은 남은 글자의 폭을 알리는 1바이트 플래그 뒤에 이어진다(MS-XLS 2.5.293, xlrd가
    읽는 방식). 원래 바이트로 읽으면 그 레코드 헤더와 플래그가 문자열의 출력 가능한 구간을 둘로 가른다.
    메모·텍스트 상자(TxO, 2.4.329)와 수식의 문자열 결과(String, 2.4.268)도 같은 방식으로 이어지므로 그 텍스트도
    다시 잇는다(``_continued``). SST·TxO·String이 없는 스트림은 바뀌지 않고 돌아온다.

    Args:
        stream: Workbook(또는 Book) 스트림 바이트

    Returns:
        tuple | None: (줄바꿈으로 이은 8비트 문자열, UTF-16 글자가 있는 문자열을 UTF-16 줄바꿈으로 이은 UTF-16LE,
            읽은 바이트를 0으로 지운 스트림, 디코딩했어야 할 바이트가 남았는지), 모두 출력 가능 구간 읽기용.
            표를 해석할 수 없으면 None
    """
    narrow, wide, rest, left = bytearray(), bytearray(), bytearray(stream), False
    position, end = 0, len(stream)
    while position + 4 <= end:
        record, size = struct.unpack_from("<HH", stream, position)
        if record == _SST:
            break
        position += 4 + size
    else:
        position = None
    if position is not None:
        start, segments, offsets = position, [], []
        while position + 4 <= end:
            record, size = struct.unpack_from("<HH", stream, position)
            if segments and record != _CONTINUE:
                break
            segments.append(stream[position + 4:position + 4 + size])
            offsets.append(position + 4)
            position += 4 + size
        try:
            index, stop = _table(segments, narrow, wide)
        except (IndexError, ValueError, struct.error):
            return None
        # 선언한 문자열 뒤의 바이트는 디코딩하지 않았다: 원래 바이트 읽기에 남는데 거기서는 CONTINUE 레코드로
        # 잘린 문자열이 여전히 갈라지므로 표를 인증하지 않는다.
        read = min(offsets[index] + stop, end)
        rest[start:read] = bytes(read - start)
        left = read < min(position, end)
    if not _continued(stream, rest, narrow, wide):
        left = True
    return narrow, wide, rest, left


def _continued(stream, rest, narrow, wide):
    """
    TxO 텍스트와 String 결과를 `narrow`나 `wide`에 덧붙이고 `rest`에서 그 바이트를 0으로 지움

    텍스트는 String 레코드 안(글자 수와 폭 플래그 뒤)이나 TxO 뒤의 CONTINUE 레코드(글자 수는 TxO의 오프셋 10)에서
    시작해, 각각 폭 플래그로 시작하는 CONTINUE 레코드로 이어진다. 하나라도 해석하지 못하면 False이고 그 바이트는
    원래 바이트 읽기에 남는다.
    """
    records, position, end = [], 0, len(stream)
    while position + 4 <= end:
        record, size = struct.unpack_from("<HH", stream, position)
        records.append((record, position + 4, min(position + 4 + size, end)))
        position += 4 + size
    parsed = True
    for index, (record, start, stop) in enumerate(records):
        if record not in (_TXO, _STRING):
            continue
        try:
            if record == _TXO:
                count, pieces, following = struct.unpack_from("<H", stream, start + 10)[0], [], index + 1
            else:
                count, flag = struct.unpack_from("<HB", stream, start)
                pieces, following = [(flag & 0x01, start, start + 3, stop)], index + 1
            parts, cleared = [], []
            for is_wide, cut, first, last in pieces:
                take = min(count, (last - first) // (2 if is_wide else 1))
                parts.append((is_wide, stream[first:first + take * (2 if is_wide else 1)]))
                cleared.append((cut, first + take * (2 if is_wide else 1)))
                count -= take
            while count:
                kind, first, last = records[following]  # IndexError: 텍스트 도중에 스트림이 끝남
                if kind != _CONTINUE or first >= last:
                    raise ValueError
                is_wide, width = stream[first] & 0x01, 2 if stream[first] & 0x01 else 1
                take = min(count, (last - first - 1) // width)
                if not take:
                    raise ValueError
                parts.append((is_wide, stream[first + 1:first + 1 + take * width]))
                cleared.append((first, first + 1 + take * width))
                count, following = count - take, following + 1
        except (IndexError, ValueError, struct.error):
            parsed = False
            continue
        if not any(raw for _part_wide, raw in parts):
            continue
        if any(part_wide for part_wide, _raw in parts):
            for part_wide, raw in parts:
                wide += raw if part_wide else raw.decode("latin-1").encode("utf-16-le")
            wide += b"\n\x00"
        else:
            for _part_wide, raw in parts:
                narrow += raw
            narrow += b"\n"
        for begin, finish in cleared:
            rest[begin:finish] = bytes(finish - begin)
    return parsed


def _table(segments, narrow, wide):
    """공유 문자열을 하나씩 `narrow`나 `wide`에 덧붙이고, 읽기가 멈춘 세그먼트와 오프셋을 돌려줌"""
    if len(segments[0]) < 8:
        raise ValueError
    unique = struct.unpack_from("<I", segments[0], 4)[0]
    index, data, position = 0, segments[0], 8
    for walked in range(unique):
        # Excel은 문자열마다 한 벌만 두므로 실제 표에는 6바이트 미만 문자열이 최대 약 131K개다. 그보다 훨씬 많이
        # 도는 표는 조작한 중복이며, 디코딩해 봐야 파싱 시간 한도만 쓴다.
        if walked & 0xFFFF == 0xFFFF and 6 * walked - sum(map(len, segments[:index])) - position > 400_000:
            raise ValueError
        if position >= len(data):
            if index + 1 == len(segments):
                break  # 선언보다 문자열이 적고 모든 바이트를 읽었다
            index, position = index + 1, 0
            data = segments[index]
        count, flags = struct.unpack_from("<HB", data, position)
        position += 3
        runs = phonetic = 0
        if flags & 0x08:
            runs = struct.unpack_from("<H", data, position)[0]
            position += 2
        if flags & 0x04:
            phonetic = struct.unpack_from("<I", data, position)[0]
            position += 4
        is_wide, parts = flags & 0x01, []
        while True:
            width = 2 if is_wide else 1
            take = min(count, (len(data) - position) // width)
            parts.append((is_wide, data[position:position + take * width]))
            position, count = position + take * width, count - take
            if not count:
                break
            if position != len(data):  # 잘린 곳 앞에 글자 반쪽
                raise ValueError
            index += 1
            data = segments[index]
            is_wide, position = data[0] & 0x01, 1
        if any(part_wide for part_wide, _raw in parts):
            for part_wide, raw in parts:
                wide += raw if part_wide else raw.decode("latin-1").encode("utf-16-le")
            wide += b"\n\x00"
        else:
            for _part_wide, raw in parts:
                narrow += raw
            narrow += b"\n"
        # 서식 구간과 발음 데이터는 플래그 바이트 없이 잘린 곳을 넘어 이어진다
        skip = 4 * runs + phonetic
        while skip > len(data) - position:
            skip -= len(data) - position
            index, position = index + 1, 0
            data = segments[index]
        position += skip
    return index, position


def ole(self, data, depth):
    """
    OLE 복합 파일을 읽음: HWP 5·Word 97–2003은 전용 리더로, 그 밖(XLS·PPT 등)은 스트림별 출력 가능한 문자열로

    Args:
        data: OLE 바이트
        depth: 중첩 깊이
    """
    import olefile

    with olefile.OleFileIO(io.BytesIO(data), raise_defects=olefile.DEFECT_INCORRECT) as document:
        entries = document.listdir()
        if len(entries) > self.limits.members - self.members:
            self.stop("MEMBER_LIMIT")
        if document.exists("EncryptedPackage") or document.exists("EncryptionInfo"):
            self.partial("ENCRYPTED_DOCUMENT")
            return
        if document.exists("FileHeader"):
            if depth == 0:
                self.format = "hwp5"
            self.hwp(document, entries)
        elif document.exists("WordDocument"):
            if depth == 0:
                self.format = "doc"
            self.doc(document, entries)
        elif self.legacy_encrypted(document):
            self.partial("ENCRYPTED_DOCUMENT")
        else:
            # XLS·PPT 등 복합 파일: 원래 파일이 아니라 저장된 스트림별로 출력 가능한 문자열을 읽는다(스트림의
            # 섹터는 붙어 있지 않을 수 있어 구간이 섹터 경계에서 끊길 수 있다). 통합 문서의 공유 문자열은
            # 레코드를 넘어 다시 잇는다. 텍스트를 일반 구간으로 두는 것은 통합 문서와 포함 객체 없는
            # 프레젠테이션뿐이고, 설치 파일·그림·메일 등은 압축된 스트림을 쓴다.
            if depth == 0:
                self.format = "ole-strings"
            results, objects, parsed = [], False, True
            # 온전한 파일의 스트림 합계는 파일보다 클 수 없다: 서로 겹치는 체인은 스트림마다 파일을 다시
            # 읽게 만든다.
            try:
                if sum(document.get_size(entry) for entry in entries) > len(data):
                    results = None
            except (OSError, IndexError, ValueError, struct.error):
                results = None
            for entry in entries if results is not None else ():
                name = "/".join(entry).lower()
                try:
                    if not document.get_size(entry):
                        continue  # 읽을 것이 없다(빈 스트림에 섹터 0을 주는 프로그램이 있다)
                    stream = self.ole_stream(document, entry, stored=True)
                except (OSError, InvalidDocumentError, IndexError, ValueError, struct.error):
                    results = None  # 체인을 읽을 수 없는 스트림
                    break
                if name == "powerpoint document":
                    objects = self.ppt_objects(stream)
                elif name in ("workbook", "book"):
                    decoded = shared_strings(stream)
                    if decoded is None:
                        parsed = False
                    else:
                        narrow, wide, stream, left = decoded
                        parsed = parsed and not left
                        results.append(strings(narrow, self.limits.text_bytes, "ole-strings"))
                        results.append(strings(wide, self.limits.text_bytes, "ole-strings"))
                        del narrow, wide
                results.append(strings(stream, self.limits.text_bytes, "ole-strings"))
                del stream
            if results is None:
                # 손상된 디렉터리: 원래 파일의 문자열을 읽고 완전하다고 인증하지 않는다
                self.partial("MALFORMED_DOCUMENT")
                self.plain(strings(data, self.limits.text_bytes, "ole-strings"))
                return
            if any(part in OLE_EMBEDDED or part.startswith(("MBD", "__attach_version1.0_"))
                   for entry in entries for part in entry):
                self.partial("EMBEDDED_CONTENT")
            elif not (document.exists("Workbook") or document.exists("Book")
                      or (document.exists("PowerPoint Document") and not objects)):
                self.partial("EMBEDDED_CONTENT" if any(result.data for result in results)
                             else "UNSUPPORTED_OLE_FORMAT")
            elif not parsed:
                self.partial("MALFORMED_DOCUMENT")  # 원래 문자열은 아래에서 그대로 읽는다
            for result in results:
                self.plain(result)
                self.text("\n")


def ppt_objects(data):
    """
    PowerPoint Document 스트림에 ExOleObjStg 레코드(0x1011)가 있는지: 압축 저장된 포함 객체나 VBA 프로젝트(MS-PPT)

    Args:
        data: 스트림 바이트

    Returns:
        bool: 객체가 있거나, 레코드가 너무 손상됐거나 많아 인증할 수 없으면 True
    """
    ranges, records = [(0, len(data))], 0
    while ranges:
        position, end = ranges.pop()
        while position + 8 <= end:
            version, record, size = struct.unpack_from("<HHI", data, position)
            body, records = position + 8, records + 1
            if record == 0x1011 or body + size > end or records > 1_000_000:
                return True  # 객체, 또는 인증하기에 너무 손상됐거나 많은 레코드
            if version & 0x0F == 0x0F:  # 컨테이너: 그 안의 레코드도 돈다
                ranges.append((body, body + size))
            position = body + size
    return False


def legacy_encrypted(document):
    """
    암호화된 옛 XLS·PPT인지

    Args:
        document: 연 OLE 파일

    Returns:
        bool: 암호화 표시가 있으면 True
    """
    # 암호화된 XLS는 BOF와 선택적 WriteProtect 뒤, 통합 문서 첫 레코드들 사이에 FilePass 레코드(0x002F)가
    # 있다(MS-XLS). 암호화된 PPT는 CurrentUserAtom headerToken에 표시한다(MS-PPT). 둘 다 문자열로는
    # 아무것도 읽지 못한다.
    for name in ("Workbook", "Book"):
        if document.exists(name):
            with document.openstream(name) as stream:
                for _ in range(3):
                    head = stream.read(4)
                    if len(head) < 4:
                        break
                    record, size = struct.unpack("<HH", head)
                    if record == 0x002F:
                        return True
                    stream.read(size)
    if document.exists("Current User"):
        with document.openstream("Current User") as stream:
            return stream.read(16)[12:16] == b"\xdf\xc4\xd1\xf3"
    return False


def ole_stream(self, document, name, *, stored=False):
    """
    OLE 스트림 하나를 읽음(디렉터리 크기와 다르면 InvalidDocumentError)

    Args:
        document: 연 OLE 파일
        name: 스트림 이름
        stored: 펼치지 않고 저장된 그대로만 읽는지

    Returns:
        bytes: 스트림 바이트
    """
    size = document.get_size(name)
    # 디렉터리 크기를 파일과 맞춰 본 뒤 펼치지 않고 저장된 그대로만 읽는 스트림: 멤버로는 세지만 멤버·펼친
    # 바이트 한도에는 넣지 않는다.
    self.member(0 if stored else size)
    with document.openstream(name) as stream:
        data = stream.read(size + 1)
    if len(data) != size:
        raise InvalidDocumentError
    return data


def hwp(self, document, entries):
    """
    HWP 5 문서의 본문 구역 텍스트를 읽음

    판 5.0이 아니면 UNSUPPORTED_HWP_VERSION, 암호·배포용·DRM 같은 보호 플래그면 ENCRYPTED_DOCUMENT,
    구역·문단 구조가 맞지 않으면 InvalidDocumentError.

    Args:
        document: 연 OLE 파일
        entries: 스트림 이름 목록
    """
    header = self.ole_stream(document, "FileHeader")
    if len(header) < 40 or not header.startswith(b"HWP Document File"):
        raise InvalidDocumentError
    if header[35] != 5 or header[34] != 0:
        self.partial("UNSUPPORTED_HWP_VERSION")
        return
    flags = struct.unpack_from("<I", header, 36)[0]
    if flags & ((1 << 1) | (1 << 2) | (1 << 4) | (1 << 8) | (1 << 10)):
        self.partial("ENCRYPTED_DOCUMENT")
        return
    sections = [name for name in entries if len(name) == 2 and name[0] == "BodyText"
                and re.fullmatch(r"Section\d+", name[1])]
    if not sections:
        raise InvalidDocumentError
    info = self.ole_stream(document, "DocInfo")
    if flags & 1:
        info = self.inflate(info, "deflate")
    expected_sections = None
    for tag, record in self.hwp_records(info):
        if tag == 16:  # HWPTAG_DOCUMENT_PROPERTIES
            if len(record) < 30:
                raise InvalidDocumentError
            expected_sections = struct.unpack_from("<H", record)[0]
            break
    if expected_sections is None or sorted(int(name[1][7:]) for name in sections) != list(range(expected_sections)):
        raise InvalidDocumentError
    for name in sorted(sections, key=lambda value: int(value[1][7:])):
        raw = self.ole_stream(document, name)
        if flags & 1:
            raw = self.inflate(raw, "deflate")
        expected_chars = None
        for tag, record in self.hwp_records(raw):
            if tag == 66:  # HWPTAG_PARA_HEADER
                if expected_chars is not None or len(record) < 22:
                    raise InvalidDocumentError
                expected_chars = struct.unpack_from("<I", record)[0] & 0x7FFFFFFF
            elif tag == 67:  # HWPTAG_PARA_TEXT
                if expected_chars != len(record) // 2:
                    raise InvalidDocumentError
                self.hwp_text(record)
                expected_chars = None
        if expected_chars is not None:
            raise InvalidDocumentError
    if any(name[0] in {"BinData", "Scripts"} for name in entries):
        self.partial("EMBEDDED_CONTENT")


def hwp_records(raw):
    """
    HWP 레코드를 (태그, 본문)으로 차례로 내줌(크기 칸이 0xFFF면 다음 4바이트가 실제 크기)

    Args:
        raw: 레코드 스트림 바이트

    Returns:
        Iterator[tuple]: (태그 id, 레코드 본문)
    """
    offset = 0
    while offset < len(raw):
        if offset + 4 > len(raw):
            raise InvalidDocumentError
        header = struct.unpack_from("<I", raw, offset)[0]
        offset += 4
        size = header >> 20
        if size == 0xFFF:
            if offset + 4 > len(raw):
                raise InvalidDocumentError
            size = struct.unpack_from("<I", raw, offset)[0]
            offset += 4
        if offset + size > len(raw):
            raise InvalidDocumentError
        yield header & 0x3FF, raw[offset:offset + size]
        offset += size


def hwp_text(self, data):
    """
    HWP 문단 텍스트(UTF-16LE)를 읽음: 인라인·확장 컨트롤은 건너뛰고 탭·줄바꿈·하이픈은 글자로 바꿈

    Args:
        data: HWPTAG_PARA_TEXT 레코드 본문
    """
    if len(data) % 2:
        raise InvalidDocumentError
    pos = 0
    run = bytearray()
    while pos < len(data):
        code = struct.unpack_from("<H", data, pos)[0]
        if code >= 32:
            run.extend(data[pos:pos + 2])
            pos += 2
            continue
        if run:
            self.text(run.decode("utf-16-le"))
            run.clear()
        # 한컴 v5 표 6: 인라인·확장 컨트롤은 WCHAR 8개를 차지한다
        if 1 <= code <= 9 or 11 <= code <= 12 or 14 <= code <= 23:
            if pos + 16 > len(data) or struct.unpack_from("<H", data, pos + 14)[0] != code:
                raise InvalidDocumentError
            pos += 16
            if code == 9:
                self.text("\t")
        else:
            pos += 2
            self.text("\n" if code in (10, 13) else ("-" if code == 24 else " "))
    if run:
        self.text(run.decode("utf-16-le"))
    self.text("\n")


def doc(self, document, entries):
    """
    MS-DOC Fib/Clx/PlcPcd로 Word 97–2003 텍스트를 읽음(보조 본문 포함)

    Args:
        document: 연 OLE 파일
        entries: 스트림 이름 목록
    """
    word = self.ole_stream(document, "WordDocument")
    if len(word) < 34 or word[:2] != b"\xec\xa5":
        raise InvalidDocumentError
    version, flags = struct.unpack_from("<H", word, 2)[0], struct.unpack_from("<H", word, 10)[0]
    if flags & (0x0100 | 0x8000):
        self.partial("ENCRYPTED_DOCUMENT")
        return
    if version not in {0x00C1, 0x00D9, 0x0101, 0x010C, 0x0112}:
        self.partial("UNSUPPORTED_DOC_VERSION")
        return
    pos = 32
    expected_chars = 0
    for size in (2, 4):  # FibRgW, FibRgLw
        if pos + 2 > len(word):
            raise InvalidDocumentError
        count = struct.unpack_from("<H", word, pos)[0]
        if size == 4:
            if count < 11 or pos + 2 + count * size > len(word):
                raise InvalidDocumentError
            stories = struct.unpack_from("<11I", word, pos + 2)
            expected_chars = sum(stories[index] for index in (3, 4, 5, 7, 8, 9, 10))
        pos += 2 + count * size
    if pos + 2 > len(word):
        raise InvalidDocumentError
    count = struct.unpack_from("<H", word, pos)[0]
    pos += 2
    if count < 34 or pos + count * 8 > len(word):
        raise InvalidDocumentError
    offset, size = struct.unpack_from("<II", word, pos + 33 * 8)
    table = self.ole_stream(document, "1Table" if flags & 0x0200 else "0Table")
    if not size or offset + size > len(table):
        raise InvalidDocumentError
    clx = table[offset:offset + size]
    pos = 0
    while pos < len(clx) and clx[pos] == 1:  # 선택적 Prc 서식 레코드
        if pos + 3 > len(clx):
            raise InvalidDocumentError
        pos += 3 + struct.unpack_from("<H", clx, pos + 1)[0]
    if pos + 5 > len(clx) or clx[pos] != 2:
        raise InvalidDocumentError
    size = struct.unpack_from("<I", clx, pos + 1)[0]
    pieces = clx[pos + 5:pos + 5 + size]
    if len(pieces) != size or size < 4 or (size - 4) % 12:
        raise InvalidDocumentError
    count = (size - 4) // 12
    first_cp, last_cp = struct.unpack_from("<I", pieces, 0)[0], struct.unpack_from("<I", pieces, count * 4)[0]
    if first_cp or not expected_chars <= last_cp <= expected_chars + 1:
        raise InvalidDocumentError
    if count > self.limits.members * 1024:
        self.stop("MEMBER_LIMIT")
    for index in range(count):
        first, last = struct.unpack_from("<II", pieces, index * 4)
        if last < first:
            raise InvalidDocumentError
        fc = struct.unpack_from("<I", pieces, (count + 1) * 4 + index * 8 + 2)[0]
        compressed = bool(fc & 0x40000000)
        if fc & 0x80000000:
            raise InvalidDocumentError
        start = (fc & 0x3FFFFFFF) // (2 if compressed else 1)
        length = (last - first) * (1 if compressed else 2)
        if start + length > len(word):
            raise InvalidDocumentError
        text = word[start:start + length].decode("cp1252" if compressed else "utf-16-le")
        # Word 본문 구분자·셀 표시는 논리적 텍스트 경계다
        self.text("".join("\n" if ord(char) < 32 and char != "\t" else char for char in text))
    if any(name[0] in {"Data", "ObjectPool", "Macros", "VBA"} for name in entries):
        self.partial("EMBEDDED_CONTENT")

"""
배포물 안 미디어: 글자가 들어갈 수 없는 본문(픽셀·소리·영상 데이터) 자리를 찾음

1. 머리 서명으로 형식을 정한다(PNG·JPEG·OGG Vorbis/Opus·RIFF WAVE/WEBP/AVI·MP4 계열·MP3)
2. 형식 구조를 처음부터 따라가며 본문 자리 (시작, 끝)를 모은다. 그 밖(머리·메타데이터 칸·끝에 덧붙은 바이트)은 호출한
   쪽이 바이너리 규칙으로 읽는다
3. 끝 표시가 있는 형식(PNG IEND·JPEG EOI·RIFF 크기)은 끝 표시 전에 구조가 어긋나면 None — 호출한 쪽이 파일 전체를 읽는다.
   끝 표시가 없는 형식(OGG·MP4·MP3)은 처음 어긋난 자리부터 끝까지가 덧붙은 바이트다
4. 압축된 글 칸(PNG zTXt, 압축한 iTXt)은 따로 돌려준다(호출한 쪽이 풀어 읽는다)
"""

from __future__ import annotations

import re

_BLOCK = 64 << 10
_SCAN = 1 << 20
_MARKER = re.compile(rb"\xff[^\x00\xd0-\xd7]")  # 엔트로피 데이터 안의 FF는 00이나 RST(D0~D7)가 뒤따른다


class Source:
    """seek 가능한 항목을 자리로 바로 가서 조금씩 읽음(64 KiB 덩어리 하나를 기억한다)"""

    def __init__(self, stream, size: int):
        self.stream, self.size, self.start, self.data = stream, size, 0, b""

    def at(self, position: int, count: int) -> bytes:
        offset = position - self.start
        if 0 <= offset and offset + count <= len(self.data):
            return self.data[offset:offset + count]
        self.stream.seek(position)
        self.start, self.data = position, _read(self.stream, max(count, _BLOCK))
        return self.data[:count]

    def marker(self, position: int):
        """position부터 처음 나오는 JPEG 표시(FF 뒤 00·RST가 아닌 바이트)의 자리, 끝까지 없으면 None"""
        while position < self.size:
            self.stream.seek(position)
            block = _read(self.stream, _SCAN)
            found = _MARKER.search(block)
            if found:
                return position + found.start()
            if len(block) < 2:
                return None
            position += len(block) - 1  # 덩어리 끝의 FF는 다음 덩어리에서 다시 본다
        return None


def _read(stream, count):
    parts, total = [], 0
    while total < count and (data := stream.read(count - total)):
        parts.append(data)
        total += len(data)
    return b"".join(parts)


def kind(head: bytes) -> str | None:
    """
    본문 자리를 찾을 수 있는 미디어 형식

    Args:
        head: 항목 앞 바이트(8 KiB)

    Returns:
        str | None: png·jpeg·ogg·riff·mp4·mp3, 아니면 None(바이너리 규칙으로 끝까지)

    Examples:
        b"\\x89PNG\\r\\n\\x1a\\n..." -> "png"
    """
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith(b"OggS\x00"):
        return "ogg"
    if head.startswith(b"RIFF") and head[8:12] in _RIFF_BODY:
        return "riff"
    if head[4:8] == b"ftyp" and head[:2] == b"\x00\x00":
        return "mp4"
    if head.startswith(b"ID3") or _frame(head[:4]):
        return "mp3"
    return None


def body_ranges(name: str, source: Source):
    """
    본문 자리와 압축된 글 칸

    Args:
        name: kind()가 정한 형식
        source: 항목 읽개

    Returns:
        tuple | None: ([(본문 시작, 끝)], [(압축된 글 시작, 끝)]) — 자리 순서, 겹치지 않음.
            구조를 확실히 읽지 못하면 None
    """
    return _WALKERS[name](source)


def _join(bodies, start, end):
    """본문 칸 사이가 형식의 칸 머리뿐이면(이어진 IDAT·소리 페이지) 하나로 잇는다"""
    if bodies and bodies[-1][2]:
        bodies[-1] = (bodies[-1][0], end, True)
    else:
        bodies.append((start, end, True))


def _cut(bodies):
    if bodies:
        bodies[-1] = (*bodies[-1][:2], False)


def _ranges(bodies):
    return [(start, end) for start, end, _ in bodies if end > start]


def _png(source):
    # 칸: 길이(4, big-endian, 2^31-1 이하) · 종류(ASCII 글자 4) · 데이터 · CRC(4). IHDR가 처음, IEND가 끝
    position, bodies, texts = 8, [], []
    while position + 12 <= source.size:
        head = source.at(position, 8)
        length, name = int.from_bytes(head[:4], "big"), head[4:8]
        if length > 0x7FFFFFFF or not name.isalpha() or position + 12 + length > source.size:
            return None
        if position == 8 and (name != b"IHDR" or length != 13):
            return None
        data = position + 8
        if name in (b"IDAT", b"fdAT"):
            _join(bodies, data, data + length)
        else:
            _cut(bodies)
            if name in (b"zTXt", b"iTXt"):
                start = _compressed_text(source, name, data, length)
                if start is not None:
                    texts.append((start, data + length))
        position = data + length + 4
        if name == b"IEND":
            return _ranges(bodies), texts
    return None


def _compressed_text(source, name, data, length):
    """zTXt(키워드 NUL 방식 0 압축 글)·iTXt(키워드 NUL 압축 표시 1 방식 0 언어 NUL 번역 키워드 NUL 글)의 압축 글 시작"""
    head = source.at(data, min(length, 4096))
    keyword = head.find(b"\x00", 0, 80)
    if keyword < 1:
        return None
    if name == b"zTXt":
        return data + keyword + 2 if head[keyword + 1:keyword + 2] == b"\x00" else None
    if head[keyword + 1:keyword + 3] != b"\x01\x00":
        return None  # 압축하지 않은 iTXt는 그대로 읽는다
    language = head.find(b"\x00", keyword + 3)
    translated = head.find(b"\x00", language + 1) if language >= 0 else -1
    return data + translated + 1 if translated >= 0 else None


def _jpeg(source):
    # 표시 = FF + 00·FF가 아닌 바이트(앞에 FF 채움 가능). SOI·EOI·RST·TEM은 길이 없음, 나머지는 길이(2, 자기 포함).
    # SOS 뒤 엔트로피 데이터는 다음 표시(RST 제외)까지
    position, bodies = 2, []
    while position + 2 <= source.size:
        mark = source.at(position, 2)
        if mark[0] != 0xFF:
            return None
        if mark[1] == 0xFF:
            position += 1
            continue
        code = mark[1]
        position += 2
        if code == 0xD9:
            return bodies, []
        if code in (0x00, 0xD8):
            return None
        if code == 0x01 or 0xD0 <= code <= 0xD7:
            continue
        length = int.from_bytes(source.at(position, 2), "big")
        if length < 2 or position + length > source.size:
            return None
        position += length
        if code == 0xDA:
            end = source.marker(position)
            if end is None:
                return None
            if end > position:
                bodies.append((position, end))
            position = end
    return None


def _ogg(source):
    # 페이지: "OggS" 판 0 · 표시(1) · granule(8, little-endian) · serial(4) · 순번(4) · CRC(4) · 칸 수(1) · 칸 길이들.
    # Vorbis·Opus는 머리 패킷이 있는 페이지의 granule이 0(이어지는 머리 페이지는 -1)이고 소리 패킷은 새 페이지에서 시작한다
    position, bodies, codecs = 0, [], {}
    while position + 27 <= source.size:
        head = source.at(position, 27)
        if head[:5] != b"OggS\x00":
            break
        table = source.at(position + 27, head[26])
        payload = position + 27 + head[26]
        length = sum(table)
        if len(table) < head[26] or payload + length > source.size:
            break
        serial, flags = head[14:18], head[5]
        granule = int.from_bytes(head[6:14], "little", signed=True)
        if flags & 0x02:
            first = source.at(payload, 8)
            codecs[serial] = first.startswith((b"\x01vorbis", b"OpusHead"))
        if codecs.get(serial) and not flags & 0x02 and granule not in (0, -1) and length:
            _join(bodies, payload, payload + length)
        else:
            _cut(bodies)
        position = payload + length
    return (_ranges(bodies), []) if position else None


# WAVE의 소리 표본, WebP의 이미지 비트스트림(VP8·VP8L·알파). AVI는 'movi'에 글 스트림도 들 수 있어 넘기지 않는다
_RIFF_BODY = {b"WAVE": (b"data",), b"WEBP": (b"VP8 ", b"VP8L", b"ALPH")}


def _riff(source):
    # "RIFF" 크기(4, little-endian, 형식 이름부터) 형식 이름 · 칸(이름 4 · 크기 4 · 데이터 · 홀수면 채움 1)
    head = source.at(0, 12)
    end = 8 + int.from_bytes(head[4:8], "little")
    if end > source.size:
        return None
    position, bodies = 12, []
    body = _RIFF_BODY[head[8:12]]
    while position + 8 <= end:
        chunk = source.at(position, 8)
        name, size = chunk[:4], int.from_bytes(chunk[4:8], "little")
        if any(byte < 32 or byte > 126 for byte in name) or position + 8 + size > end:
            return None
        if size and name in body:
            bodies.append((position + 8, position + 8 + size))
        position += 8 + size + (size & 1)
    return (bodies, []) if end <= position <= end + 1 else None


def _boxes(source, start, end):
    """[start, end) 안의 상자 (종류, 내용 시작, 끝). 상자 크기가 어긋나면 ValueError"""
    position = start
    while position + 8 <= end:
        head = source.at(position, 16)
        size, name, header = int.from_bytes(head[:4], "big"), head[4:8], 8
        if size == 1:
            size, header = int.from_bytes(head[8:16], "big"), 16
        elif size == 0:
            size = end - position
        if size < header or position + size > end:
            raise ValueError(position)
        yield name, position + header, position + size
        position += size


def _handlers(source, start, end):
    """moov 안 트랙마다 처리기 종류(trak/mdia/hdlr의 handler_type)"""
    found = []
    for name, data, stop in _boxes(source, start, end):
        if name == b"trak":
            for inner, inner_data, inner_stop in _boxes(source, data, stop):
                if inner == b"mdia":
                    found += [source.at(at + 8, 4) for kind_, at, _ in _boxes(source, inner_data, inner_stop)
                              if kind_ == b"hdlr"]
    return found


def _mp4(source):
    # 상자: 크기(4, big-endian, 머리 포함; 1이면 뒤 8바이트가 크기, 0이면 파일 끝까지) · 종류(4). mdat가 미디어 데이터.
    # mdat에는 자막 같은 글 트랙의 표본도 들 수 있어, 모든 트랙이 영상·소리(vide·soun)일 때만 넘긴다
    position, bodies, movie = 0, [], None
    while position + 8 <= source.size:
        head = source.at(position, 16)
        size, name, header = int.from_bytes(head[:4], "big"), head[4:8], 8
        if any(byte < 32 or byte > 126 for byte in name):
            break
        if size == 1:
            size, header = int.from_bytes(head[8:16], "big"), 16
        elif size == 0:
            size = source.size - position
        if size < header or position + size > source.size:
            break
        if name == b"mdat" and size > header:
            bodies.append((position + header, position + size))
        elif name == b"moov":
            movie = (position + header, position + size)
        position += size
    if not position or movie is None:
        return None
    try:
        handlers = _handlers(source, *movie)
    except ValueError:
        return None
    return (bodies if handlers and all(kind_ in (b"vide", b"soun") for kind_ in handlers) else [], [])


# MPEG 오디오 프레임 머리: 동기 11비트 · 판(2) · 층(2) · 보호(1) · 비트율 번호(4) · 표본율 번호(2) · 채움(1) …
_BITRATES = {
    (True, 1): (32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448),
    (True, 2): (32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384),
    (True, 3): (32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320),
    (False, 1): (32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256),
    (False, 2): (8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160),
    (False, 3): (8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160),
}
_RATES = {3: (44100, 48000, 32000), 2: (22050, 24000, 16000), 0: (11025, 12000, 8000)}


def _frame(head):
    """프레임 길이(머리 포함), 프레임 머리가 아니면 0"""
    if len(head) < 4 or head[0] != 0xFF or head[1] & 0xE0 != 0xE0:
        return 0
    version, layer = (head[1] >> 3) & 3, 4 - ((head[1] >> 1) & 3)
    index, rate = head[2] >> 4, (head[2] >> 2) & 3
    if version == 1 or layer == 4 or index in (0, 15) or rate == 3:
        return 0
    first = version == 3
    bitrate, sample = _BITRATES[(first, layer)][index - 1] * 1000, _RATES[version][rate]
    pad = (head[2] >> 1) & 1
    if layer == 1:
        return (12 * bitrate // sample + pad) * 4
    return (144 if first or layer == 2 else 72) * bitrate // sample + pad


def _mp3(source):
    # 앞 ID3v2 태그("ID3" 판 2~4 · 표시 · 동기 안전 크기 4, 판 4의 꼬리 표시면 +10) 뒤 프레임이 끝까지 이어진다
    position = 0
    head = source.at(0, 10)
    if head[:3] == b"ID3":
        if len(head) < 10 or head[3] not in (2, 3, 4) or any(byte & 0x80 for byte in head[6:10]):
            return None
        size = 0
        for byte in head[6:10]:
            size = size << 7 | byte
        position = 10 + size + (10 if head[3] == 4 and head[5] & 0x10 else 0)
    start, shape = position, None
    while position + 4 <= source.size:
        frame = source.at(position, 4)
        length = _frame(frame)
        # 판·층과 표본율이 첫 프레임과 같아야 프레임으로 본다(덧붙은 바이트가 우연히 머리처럼 보이는 것을 막음)
        shape = shape or (frame[1] & 0x1E, frame[2] & 0x0C)
        if not length or position + length > source.size or (frame[1] & 0x1E, frame[2] & 0x0C) != shape:
            break
        position += length
    return ([(start, position)], []) if position > start else None


_WALKERS = {"png": _png, "jpeg": _jpeg, "ogg": _ogg, "riff": _riff, "mp4": _mp4, "mp3": _mp3}

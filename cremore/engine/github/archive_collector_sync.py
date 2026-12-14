"""
고정한 커밋의 GitHub tarball을 저장소 파일로 풀어 놓거나 보관하지 않고 스트림으로 읽음

읽기(리다이렉트·크기·시간 한도·blob SHA 대조)는 GitLab과 함께 쓰는 engine/source/archive_stream_engine이다. 여기는 GitHub가
믿는 호스트(API와 codeload의 https 443, 또는 Enterprise Server 자신의 주소 — 적은 포트, 없으면 443)만 정한다. 한도를 넘거나
읽지 못하면 ArchiveUnavailableError를 올리고, 호출자는 같은 커밋에 고정한 blob API로 읽는다.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator

from cremore.config import GITHUB_ARCHIVE_DOWNLOAD_HOST, GITHUB_PUBLIC_API_HOST
from cremore.engine.github.host_engine import endpoint
from cremore.engine.source import archive_stream_engine as stream
from cremore.engine.source.archive_stream_engine import ArchiveUnavailableError

__all__ = ["TRUSTED_HOSTS", "ArchiveUnavailableError", "archive_blobs"]

TRUSTED_HOSTS = frozenset({GITHUB_PUBLIC_API_HOST, GITHUB_ARCHIVE_DOWNLOAD_HOST})


def archive_blobs(
    client, url: str, headers: dict, entries: dict[str, dict], max_object_bytes: int,
    request: Callable[[], None], *, hosts=TRUSTED_HOSTS,
) -> Iterator[tuple[str, bytes]]:
    """
    고정한 트리의 Git blob SHA·크기와 맞는 일반 파일 멤버만 내보냄 (요청·리다이렉트는 hosts의 https — 적은 포트, 없으면 443에만)

    Args:
        client: build_request·send를 가진 HTTP 클라이언트
        url: 커밋 SHA로 고정한 tarball URL
        headers: 요청 헤더 (Authorization 포함)
        entries: 경로별 트리 항목 (sha·size)
        max_object_bytes: 객체 하나의 최대 크기
        request: 요청마다 먼저 부르는 함수 (속도 조절·예산)
        hosts: 요청·리다이렉트를 허용하는 주소(호스트, 443이 아니면 호스트:포트 — host_engine.normalize_host 꼴)

    Returns:
        Iterator[tuple[str, bytes]]: (경로, 내용)
    """
    return stream.archive_blobs(client, url, headers, entries, max_object_bytes, request,
                                origins={("https", *endpoint(host)) for host in hosts})

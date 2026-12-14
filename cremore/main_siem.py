"""
SIEM 내보내기 진입점 (cremore-siem): 따로 켜는 프로세스. 수집기를 돌리지 않고 SaaS·클라우드 자격증명을 읽지 않는다

1. 인자 읽기
2. --list-sinks면 설치된 출력 어댑터 이름만 출력
3. 아니면 목적지 설정 파일로 대기열 전달
"""

from __future__ import annotations

import argparse

from cremore.config import DatabaseUrlError, siem_database_url, siem_heartbeat_file, siem_isolated
from cremore.service import siem_service
from cremore.utils.logger import configure_logging


def run(argv=None) -> int:
    """
    SIEM 내보내기 실행

    Args:
        argv: 명령행 인자 (없으면 sys.argv)

    Returns:
        int: 종료 코드
    """
    # 1. 인자 읽기
    parser = argparse.ArgumentParser(
        description="Separate, opt-in SIEM exporter. Does not run collectors or read source credentials.")
    parser.add_argument("--config", help="Path to SIEM destination JSON; credentials use environment references")
    parser.add_argument("--once", action="store_true", help="Process at most one batch per destination, then exit")
    parser.add_argument("--list-sinks", action="store_true",
                        help="List installed adapter names without importing plugins")
    args = parser.parse_args(argv)
    configure_logging()
    # 2. 출력 어댑터 목록
    if args.list_sinks:
        return siem_service.list_sinks()
    if not args.config:
        parser.error("--config is required for delivery")
    # 3. 대기열 전달: 주소가 없거나 비밀번호가 비었거나 자리표시면 한 줄로 멈춘다
    try:
        database_url = siem_database_url()
    except DatabaseUrlError as exc:
        parser.exit(1, f"{exc}\n")
    return siem_service.export(
        args.config, database_url=database_url, isolated=siem_isolated(),
        heartbeat=siem_heartbeat_file(), once=args.once)


if __name__ == "__main__":
    raise SystemExit(run())

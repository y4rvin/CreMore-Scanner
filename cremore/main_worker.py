"""
작업자 진입점 (cremore-worker): 대기열의 스캔·수집 작업을 처리한다

1. 설정 읽기
2. 시작 준비(설정 점검·DB·스키마)
3. 작업자 조립과 실행
"""

from __future__ import annotations

from cremore.config import get_settings
from cremore.service import worker_process_service
from cremore.utils.logger import configure_logging


def run() -> None:
    """작업자 실행 역할(WORKER_EXECUTION_ROLE)에 맞춰 작업 루프를 돈다"""
    configure_logging()
    # 1. 설정 읽기
    settings = get_settings("worker")
    # 2. 시작 준비
    repo = worker_process_service.prepare(settings)
    # 3. 작업자 조립과 실행
    worker_process_service.serve(settings, repo, worker_process_service.build_worker(settings, repo))


if __name__ == "__main__":
    run()

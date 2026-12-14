"""
도입 전 점검 진입점(설치 스크립트가 관리 서버 컨테이너에서 한 번 돌린다)

    docker compose run --rm --no-deps -T api python -m cremore.main_preflight

1. 이 서버의 설정(Settings — api 컨테이너의 env·/run/secrets 그대로)을 읽는다
2. preflight_service.run으로 DB·회사 CA·수집 쪽 서버 인증서·나가는 길에 닿아 본다
3. 항목마다 한 줄 "<상태> <코드> <대상>"을 쓰고, FAIL이 있으면 1로 끝난다
"""

from __future__ import annotations

import sys

from cremore.config import Settings
from cremore.service import preflight_service


def run() -> None:
    """진입점: 점검 결과를 줄마다 쓰고 FAIL이 있으면 1"""
    items = preflight_service.run(Settings())
    for item in items:
        print(" ".join(part for part in (item["state"], item["code"], item["target"]) if part))
        if item.get("hint"):
            print(f"  -> {item['hint']}")  # 고칠 방법(설치 스크립트가 점검 줄 아래에 그대로 옮긴다)
    sys.exit(1 if any(item["state"] == "FAIL" for item in items) else 0)


if __name__ == "__main__":
    run()

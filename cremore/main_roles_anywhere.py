"""
IAM Roles Anywhere credential_process 진입점 (python -m cremore.main_roles_anywhere --config ...)
Kubernetes initContainer는 서명 도우미를 받는다 (--fetch-helper <자리> --url <https> --sha256 <해시>)

1. 인자(--config) 읽기
2. 도우미로 임시 자격증명 받기
3. 성공하면 SDK가 읽을 JSON을 표준 출력에, 실패하면 고정 코드를 표준 오류에 쓰기

AWS SDK가 운영자가 고정한 AWS config의 credential_process로 부른다. 표준 출력에는 SDK가 읽을 임시 자격증명 JSON만,
실패하면 표준 오류에 고정 코드만 쓴다. 대시보드 요청으로 명령이나 도우미 경로를 바꾸는 길은 없다.
"""

from __future__ import annotations

import argparse
import json
import sys

from cremore.engine.aws.roles_anywhere_engine import RolesAnywhereError, credentials, fetch_helper


def run(argv=None) -> int:
    """
    도우미로 임시 자격증명을 받아 출력

    Args:
        argv: 명령행 인자 (없으면 sys.argv)

    Returns:
        int: 종료 코드 (0 성공, 1 실패)
    """
    # 1. 인자 읽기
    parser = argparse.ArgumentParser(description="CreMore Roles Anywhere credential_process bridge")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--config")
    mode.add_argument("--fetch-helper", metavar="PATH", help="download the AWS signing helper to PATH and verify --sha256")
    parser.add_argument("--url", default="")
    parser.add_argument("--sha256", default="")
    args = parser.parse_args(argv)
    if args.fetch_helper:
        try:
            fetch_helper(args.fetch_helper, args.url, args.sha256)
        except RolesAnywhereError as exc:
            print(exc.code, file=sys.stderr)
            return 1
        print("AWS_HELPER_VERIFIED", file=sys.stderr)
        return 0
    # 2. 임시 자격증명 받기
    try:
        value = credentials(args.config)
    except RolesAnywhereError as exc:
        print(exc.code, file=sys.stderr)
        return 1
    # 3. SDK가 읽을 JSON만 표준 출력에 쓴다
    print(json.dumps(value, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(run())

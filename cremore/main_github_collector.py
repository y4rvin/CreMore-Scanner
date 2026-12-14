"""
GitHub 메타데이터 수집기 진입점 (python -m cremore.main_github_collector)

1. 하위 명령과 인자 읽기
2. 명령 실행: check(명세·App 키 확인) · collect(수집) · export(내보내기) · config(연결 설정 받기) · submit(제출)
3. 결과 JSON을 표준 출력에, 오류 코드를 표준 오류에 쓴다

    python -m cremore.main_github_collector check --spec spec.json --app-id Iv23... --private-key-file app.pem
    python -m cremore.main_github_collector collect --spec spec.json --out run1 --private-key-file app.pem
    python -m cremore.main_github_collector export --out run1
    CREMORE_COLLECTOR_TOKEN=... python -m cremore.main_github_collector config --api-url https://cremore.example --connection-id <id> --output spec.json
    CREMORE_COLLECTOR_TOKEN=... python -m cremore.main_github_collector submit --spec spec.json --out run1 --api-url https://cremore.example
"""

from __future__ import annotations

import argparse
import json
import sys

from cremore.engine.github.app_auth_engine import GitHubAuthError
from cremore.engine.github.collector_run_store import error_code
from cremore.service import github_collector_service as service


def _parser():
    """하위 명령(check·collect·export·config·submit)과 그 인자 정의"""
    parser = argparse.ArgumentParser(prog="python -m cremore.main_github_collector",
                                     description="GitHub metadata collection with the product's own adapter.")
    commands = parser.add_subparsers(dest="command", required=True)

    def secrets_args(command):
        command.add_argument("--app-id", help="App ID or Client ID (default: GITHUB_APP_ID)")
        command.add_argument("--private-key-file", help="the App's .pem (default: GITHUB_APP_PRIVATE_KEY_BASE64)")
        command.add_argument("--installation-id")
        command.add_argument("--audit-token-file", help="classic PAT (read:audit_log) for the Enterprise audit log")

    check = commands.add_parser("check", help="validate a spec and the App key offline; --online confirms the App")
    check.add_argument("--spec", required=True)
    check.add_argument("--online", action="store_true", help="GET /app with the App JWT (one request)")
    secrets_args(check)
    run = commands.add_parser("collect", help="collect into a directory, resuming from its checkpoint")
    run.add_argument("--spec", required=True)
    run.add_argument("--out", required=True)
    run.add_argument("--no-wait", action="store_true", help="stop at a rate limit instead of sleeping")
    secrets_args(run)
    view = commands.add_parser("export", help="print the native view of a run directory")
    view.add_argument("--out", required=True)
    view.add_argument("--output", help="write it to this file instead of stdout")
    fetch = commands.add_parser("config", help="save a connection's spec and contract (CREMORE_COLLECTOR_TOKEN)")
    fetch.add_argument("--api-url", required=True)
    fetch.add_argument("--connection-id", required=True)
    fetch.add_argument("--output", required=True)
    send = commands.add_parser("submit", help="send a finished run to the connection (CREMORE_COLLECTOR_TOKEN)")
    send.add_argument("--spec", required=True, help="the file config saved")
    send.add_argument("--out", required=True)
    send.add_argument("--api-url", required=True)
    return parser


def run(argv=None, *, client=None, stdout=sys.stdout, stderr=sys.stderr):
    """
    GitHub 메타데이터 수집기 명령 하나 실행

    Args:
        argv: 명령행 인자 (없으면 sys.argv, 예: ['collect', '--spec', 'spec.json', '--out', 'run1'])
        client: CreMore API(config·submit)와 GitHub(check --online)에 쓸 HTTP 클라이언트
            (없으면 필요한 명령에서만 새로 만들고 끝나면 닫는다)
        stdout: 결과 JSON을 쓸 곳
        stderr: 오류 코드 JSON을 쓸 곳

    Returns:
        int: 종료 코드. 0 성공, 2 오류, 3 속도 제한에서 멈춤(status WAITING, 같은 --out으로 다시 collect하면 이어서 수집)
    """
    # 1. 하위 명령과 인자 읽기
    args = _parser().parse_args(argv)
    try:
        # 2. 명령 실행
        with service.command_client(client, required=(args.command in ("config", "submit")
                                    or args.command == "check" and args.online)) as command_client:
            if args.command == "check":
                result = service.check_command(args.spec, app_id=args.app_id, private_key_file=args.private_key_file,
                                               installation_id=args.installation_id, audit_token_file=args.audit_token_file,
                                               online=args.online, client=command_client)
            elif args.command == "collect":
                result = service.collect_command(args.spec, args.out, app_id=args.app_id,
                                                 private_key_file=args.private_key_file,
                                                 installation_id=args.installation_id,
                                                 audit_token_file=args.audit_token_file, wait=not args.no_wait)
            elif args.command == "export":
                result = service.export_command(args.out, args.output)
            elif args.command == "config":
                result = service.config_command(args.api_url, args.connection_id, args.output, client=command_client)
            else:
                result = service.submit_command(args.spec, args.out, args.api_url, client=command_client)
    except service.CliError as exc:
        # 오류는 안전한 코드만 표준 오류에 쓴다 (응답 본문·토큰·키는 싣지 않는다)
        stderr.write(json.dumps({"error": str(exc)}) + "\n")
        return 2
    except GitHubAuthError as exc:
        stderr.write(json.dumps({"error": exc.code}) + "\n")
        return 2
    except ValueError as exc:
        stderr.write(json.dumps({"error": error_code(exc)}) + "\n")
        return 2
    # 3. 결과 JSON은 표준 출력에 쓴다 (오류 코드는 위에서 표준 오류에 썼다)
    stdout.write(json.dumps(result, sort_keys=True, default=str) + "\n")
    return 3 if isinstance(result, dict) and result.get("status") == "WAITING" else 0


if __name__ == "__main__":
    sys.exit(run())

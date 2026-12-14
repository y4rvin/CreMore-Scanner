"""
설치 값 채우기 진입점 (``docker compose -f deploy/compose/setup.yml run --rm setup``)

1. 인자 읽기: 프로젝트 폴더(기본 /project), ``--backup <폴더>``·``--role <서버>``
2. 프로젝트 폴더 확인: 읽을 수 있고 docker-compose.yml이 있는 CreMore 폴더인지
3. 터미널에서 돌리면 설치 질문을 묻는다(비밀은 보이지 않게, 틀린 답은 다시 묻는다). 터미널이 아니면(CI·자동화) 묻지 않는다
4. --identity request|install|check면 서버 기본 신원(AWS IAM Roles Anywhere)만 하고 끝낸다(identity_setup_service)
5. setup_service로 키 파일·``.env``를 채우거나(--backup이면 키를 복사하고) 한 일의 이름만 알린다

무엇을 어떻게 채우는지는 cremore.service.setup_service에 있다. 사람이 정해야 해서 멈추면 그 이유를 보이고 1로 끝난다.
"""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import sys
from pathlib import Path

from cremore.config import COMPOSE_FILE, SETUP_PROJECT_DIR
from cremore.service import setup_service
from cremore.utils.logger import STACK_ONLY, configure_logging

logger = logging.getLogger(__name__)


def _parser() -> argparse.ArgumentParser:
    """명령행 인자 정의"""
    parser = argparse.ArgumentParser(prog="cremore-setup")
    parser.add_argument("project", nargs="?", default=SETUP_PROJECT_DIR, help="CreMore folder (default /project)")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--backup", metavar="FOLDER",
                        help="copy secrets/ to FOLDER, owned by the folder owner (relative to the CreMore folder)")
    action.add_argument("--role", choices=("management",),
                        help="split servers: ask only this server's questions (management also makes the keys)")
    action.add_argument("--identity", choices=("request", "install", "check"),
                        help="AWS server identity (IAM Roles Anywhere): request = keys and CSRs, install = place the signed "
                             "certificates, check = what is left and how to fix it")
    parser.add_argument("--domain", default="", help="--identity request: company domain (SAN spiffe://<domain>/cremore/<role>)")
    parser.add_argument("--install-name", default="", help="--identity request: CN cremore-<role>.<install name> (default: domain)")
    parser.add_argument("--region", default="", help="--identity request: AWS region of Roles Anywhere")
    parser.add_argument("--organization-id", default="", help="--identity request: AWS Organizations ID (o-...)")
    parser.add_argument("--test-ca", action="store_true", help="--identity request: demo only - sign with a test CA made here")
    return parser


def _ask(name: str, label: str, secret: bool) -> str:
    """터미널에서 답 하나를 받음 (빈 답·입력 끝은 건너뜀, 틀리면 다시 묻는다). 비밀은 화면에 보이지 않고 다시 찍지 않는다"""
    prompt = f"{name}: {label}: " if name.isupper() else f"{label}: "
    while True:
        try:
            raw = (getpass.getpass if secret else input)(prompt)
        except EOFError:
            return ""
        if not raw.strip():
            return ""
        try:
            setup_service.answer(name, raw)
            return raw.strip()
        except ValueError as exc:
            print(exc)


def _identity(project: Path, args) -> int:
    """--identity request|install|check: 한 일·다음 명령을 줄마다 쓴다. check는 남은 일이 있으면 1"""
    from cremore.service import identity_setup_service as identity

    try:
        if args.identity == "request":
            lines = identity.request(project, domain=args.domain, install_name=args.install_name, region=args.region,
                                     organization_id=args.organization_id, test_ca=args.test_ca)
        elif args.identity == "install":
            lines = identity.install(project)
        else:
            lines = identity.check_lines(project)
    except identity.IdentityError as exc:
        logger.debug("identity setup requires operator input", exc_info=True, extra=STACK_ONLY)
        print(str(exc))
        return 1
    print("\n".join(lines))
    return 1 if args.identity == "check" and any(line.startswith(("FAIL ", "TODO ")) for line in lines) else 0


def run() -> None:
    """진입점: 인자로 받은 프로젝트 폴더(기본 /project)를 채우거나(--backup이면 키를 복사하고) 한 일의 이름만 알린다"""
    configure_logging()
    # 1. 인자 읽기
    args = _parser().parse_args()
    project = Path(args.project)
    # 2. 프로젝트 폴더 확인
    try:
        os.listdir(project)
    except PermissionError:
        logger.debug("setup project is not readable", exc_info=True, extra=STACK_ONLY)
        # SELinux(RHEL·Fedora)는 컨테이너가 홈 폴더(user_home_t)를 읽지 못하게 한다. 그러면 아래 검사가 "폴더가 아님"으로 보인다
        sys.exit(f"cannot read {project} (permission denied). On SELinux hosts (RHEL, Fedora) label the CreMore folder "
                 "for containers first: chcon -Rt container_file_t .")
    except OSError as exc:  # 없는 폴더 등은 바로 아래 검사가 알린다
        logger.debug("run: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
    if not (project / COMPOSE_FILE).exists():
        sys.exit(f"{project} is not the CreMore folder (docker-compose.yml not found)")
    # 3. 서버 기본 신원(따로 도는 명령)
    if args.identity:
        sys.exit(_identity(project, args))
    # 4. 채우기 또는 백업
    try:
        if args.backup:
            copied = setup_service.backup(project, Path(args.backup))
        else:
            interactive = sys.stdin.isatty() and sys.stdout.isatty()
            ask = _ask if interactive else None
            done = setup_service.setup(project, ask=ask, role=args.role or "")
    except setup_service.SetupError as exc:
        logger.debug("setup requires operator input", exc_info=True, extra=STACK_ONLY)
        sys.exit(str(exc))
    if args.backup:
        print(f"copied to {args.backup}: " + ", ".join(copied))
        print("move it to storage apart from database backups, then delete this copy")
        return
    print("done: " + ", ".join(done) if done else "nothing to do: every key is already in secrets/")
    print("back up secrets/ apart from database backups (losing FINGERPRINT_KEY or SEALING_KEY loses stored data)")
    print("found keys are sent once to the service that issued them to check they are live; "
          "turn this off in console Settings > Exposed credential check")
    for line in setup_service.exposure_notes(project):
        print(line)
    print("next: docker compose up -d")


if __name__ == "__main__":
    run()

"""
설치 값 채우기와 키 백업 (``cremore-setup``, cremore.main_setup이 부른다)

1인 설치의 키를 무작위로 만들어 ``secrets/``에 키마다 파일 하나로 둔다. 사람이 키를 만들 명령을 OS마다 따로 칠 필요가
없고, 키가 ``.env``·환경변수·``docker inspect``에 남지 않는다(Compose가 컨테이너의 /run/secrets에 파일로 넣는다).
1. ``.env``가 없으면 ``.env.example``을 복사한다. ``.env``에는 설정만 둔다
2. ``secrets/``에 POSTGRES_PASSWORD·FINGERPRINT_KEY·SEALING_KEY·AUDIT_CHAIN_KEY 파일을 만든다. 값이 있는 파일은
   절대 바꾸지 않는다
3. 예전 설치의 ``.env``에 있던 키(POSTGRES_PASSWORD·FINGERPRINT_KEY·SEALING_KEY)는 그 파일로 옮기고
   ``.env``에서 지운다. 파일과 ``.env``의 값이 다르면 아무것도 바꾸지 않고 멈춘다. DB 비밀번호 파일(POSTGRES_PASSWORD,
   있으면 SIEM_POSTGRES_PASSWORD)이 비었거나 CHANGE_ME 같은 자리표시여도 멈춘다(database_password_problems)
4. SEALING_KEY·AUDIT_CHAIN_KEY는 처음 설치할 때(FINGERPRINT_KEY를 새로 만들 때)만 따로 만든다. 지문 키가 새어도 저장된
   자격증명을 열거나 감사 체인을 위조할 수 없다. 예전 설치는 빈 파일로 두어 지금처럼 지문 키에서 만든다(나누려면 keys
   reseal·keys split-audit)
5. Linux(프로젝트 폴더 주인이 root가 아님)면 비어 있는 CREMORE_UID·CREMORE_GID를 그 주인으로 채운다
6. 키 파일은 0600, 폴더는 0700으로 컨테이너가 도는 사용자(폴더 주인, root면 이미지 사용자)에게 준다. 이미 있던 파일(백업에서
   되돌린 사본 등)도 같다. 한 일에는 이름만 담는다
7. 터미널에서 돌리면(ask를 받으면) 설치 질문(cremore.service.setup_question_service)을 묻고 ``.env``에 쓴다.
   비밀은 화면에 보이지 않게 받는다. 빈 답은 건너뛴다(나중에 다시 돌린다). 이미 있는 값은 먼저 그대로 둘지 묻는다
8. 콘솔·API를 연 주소(CREMORE_BIND_ADDRESS — 질문의 답이나 손으로 적은 값)가 루프백 밖이면 HTTPS 앞단(Caddy 오버레이)을 켠다
   (front_door). 평문 포트는 루프백에 남는다

백업(backup)은 키를 만들지 않고 ``secrets/``의 키 파일을 다른 폴더에 복사해 설치 폴더 주인에게 준다(0600).
rootless Docker·Podman이나 sudo로 만든 폴더에서는 키 파일이 컨테이너 사용자의 것이라 운영자가 바로 읽지 못한다.
setup 컨테이너는 root로 돌아 그 파일을 읽고, rootless에서는 컨테이너의 root가 운영자 자신이다.

FINGERPRINT_KEY는 회전 명령(keys rotate-fingerprint)으로만 바꾼다. ``secrets/``는 DB 백업과 다른 곳에 백업한다.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit

from cremore.config import (
    COMPOSE_FILE,
    ENV_FILE,
    IMAGE_USER_ID,
    SETUP_SECRETS_DIR,
    client_certificate_login,
    database_password_problem,
)
from cremore.engine.operations.env_file_engine import (
    drop,
    fill,
    initial_text,
    put,
    read_key,
    read_text,
    values,
)
from cremore.service import setup_question_service as questions
from cremore.utils.private_file import give_to, private_folder, write_private

# 따옴표 없이 써도 Compose·설정 읽기가 같은 값으로 읽는 글자
PLAIN_VALUE = re.compile(r"[A-Za-z0-9._:/@+=-]+")

# 키 파일 이름 -> 예전 .env 이름, 값을 만드는 방법
KEYS = {
    "POSTGRES_PASSWORD": ("POSTGRES_PASSWORD", lambda: secrets.token_urlsafe(32)),
    "FINGERPRINT_KEY": ("FINGERPRINT_KEY", lambda: secrets.token_hex(32)),
}
# 등록 토큰을 만드는 기능은 없다.
# 서버를 나눌 때 api·worker가 DB TLS를 믿는 사설 CA(PEM). 비어 있으면 시스템 신뢰
OPTIONAL = ("PRIVATE_CA",)
# SIEM 내보내기 DB 역할의 비밀번호 파일(DB 관리자가 넣는다, setup은 만들지 않고 있으면 점검만). 컨테이너에는 POSTGRES_PASSWORD로 붙는다
SIEM_DATABASE_PASSWORD_FILE = "SIEM_POSTGRES_PASSWORD"
# 이 중 하나라도 정한 설치는 봉인 키를 이미 다른 곳에서 받는다
SEALING_SOURCES = ("SEALING_KEY", "SEALING_PASSPHRASE", "SEALING_KMS_KEY_ID", "SEALING_KEY_CIPHERTEXT")
# 백업하는 키 파일
BACKUP_KEYS = ("POSTGRES_PASSWORD", "FINGERPRINT_KEY", "SEALING_KEY", "AUDIT_CHAIN_KEY", "FINGERPRINT_KEY_PREVIOUS",
               "SEALING_PASSPHRASE_SALT", "AUDIT_CHAIN_KEY_PREVIOUS", "AUDIT_COLLECTOR_KEY_PREVIOUS")
# 콘솔·API를 루프백 밖에 열 때 켜는 HTTPS 앞단(Caddy 오버레이)
PUBLIC_OVERLAY = "deploy/compose/reverse-proxy/compose.public.yml"
# 콘솔을 루프백 밖에 열면 설치 끝에 다시 찍는 경고(설치 문서와 같은 문장)
EXPOSURE_WARNING = "CreMore 콘솔과 API에는 로그인이 없습니다. 사내망 밖(인터넷)에 열지 마세요."


class SetupError(ValueError):
    """사람이 정해야 해서 아무것도 바꾸지 않고 멈춘 이유 (문구는 그대로 화면에 보인다)"""




def setting_value(name: str, raw: str) -> str:
    """
    사람이 넣은 설정 값을 ``.env`` 한 줄의 값으로 바꿈

    Args:
        name: 설정 이름
        raw: 넣은 값 (앞뒤 공백은 뺀다)

    Returns:
        str: 쓸 값. 글자가 섞이면 작은따옴표로 감싼다

    Raises:
        ValueError: 줄바꿈·작은따옴표가 있거나 모양이 틀릴 때(issuer·주소는 https만, 승인 수는 1~5 등)

    Examples:
        setting_value("SLACK_CLIENT_SECRET", "a#b") -> "'a#b'"
    """
    return quoted(questions.answer(name, raw))


def quoted(value: str) -> str:
    """검사한 값을 .env 한 줄의 값으로(글자가 섞이면 작은따옴표로 감싼다)"""
    return value if PLAIN_VALUE.fullmatch(value) else f"'{value}'"


def answer(name: str, raw: str) -> str:
    """터미널 답 하나를 검사(틀리면 ValueError, 문구에 값을 넣지 않는다). 정리한 원문을 돌려준다"""
    return questions.answer(name, raw)


def setup(project: Path, *, ask: Callable[[str, str, bool], str] | None = None,
          role: str = "") -> list[str]:
    """
    프로젝트 폴더의 ``secrets/``와 ``.env``(있으면 ``.env.public``)를 채움

    Args:
        project: 저장소 루트 (docker-compose.yml이 있는 폴더)
        ask: (이름, 보일 말, 비밀인지) -> 사람이 넣은 답(빈 값이면 건너뜀). 없으면 묻지 않는다(터미널이 아닐 때)
        role: ""(한 대) 또는 management(서버를 나눈 관리 서버: 관리 서버 몫만 묻는다). 키는 둘 다 만든다

    Returns:
        list[str]: 한 일 (파일 이름과 키 이름만)

    Raises:
        SetupError: 키 파일과 .env의 값이 다를 때 (아무것도 바꾸지 않는다)
    """
    if role not in ("", "management"):
        raise SetupError("unknown setup role")
    owner = project.stat()
    env = project / ENV_FILE
    text = initial_text(project)
    old = values(text)
    uid, gid = _run_user(owner, old)
    folder = project / SETUP_SECRETS_DIR

    # 1. 옮길 값을 먼저 모두 확인한다: 다르면 어느 쪽이 맞는지 사람이 정한다
    # 봉인 키를 먼저 쓴다: 지문 키를 쓴 뒤 멈췄다가 다시 돌려도 첫 설치의 봉인 키가 빠지지 않는다
    keys = {"SEALING_KEY": ("SEALING_KEY", None), "AUDIT_CHAIN_KEY": ("AUDIT_CHAIN_KEY", None),
            **KEYS}
    conflicts = [name for name, (old_name, _) in keys.items()
                 if read_key(folder / name) and old.get(old_name) and read_key(folder / name) != old[old_name]]
    if conflicts:
        raise SetupError("secrets/ and .env hold different values for: " + ", ".join(conflicts)
                         + ". Keep the right one (secrets/<name>) and delete the other line from .env, then run setup again")
    if problems := database_password_problems(folder, old):
        raise SetupError("database password files: " + ", ".join(problems) + ". Put the real password there "
                         "(new install: delete secrets/POSTGRES_PASSWORD so setup makes one), then run setup again")

    done = []

    # 2. 키 파일 (값이 있는 파일은 그대로, .env에 있던 값은 옮기고, 없으면 만든다)
    private_folder(folder, uid, gid)
    fresh = not read_key(folder / "FINGERPRINT_KEY") and not old.get("FINGERPRINT_KEY")
    sealing_elsewhere = any(old.get(name) for name in SEALING_SOURCES)
    moved = set()
    for name, (old_name, make) in keys.items():
        path = folder / name
        if read_key(path):
            if old.get(old_name):  # 같은 값이 .env에도 남아 있다(앞선 실행이 지우기 전에 멈춤)
                moved.add(old_name)
            continue
        if old.get(old_name):
            value, how = old[old_name], f"secrets/{name} (moved from .env {old_name})"
            moved.add(old_name)
        elif make is not None:
            value, how = make(), f"secrets/{name}"
        elif fresh and (name == "AUDIT_CHAIN_KEY" or not sealing_elsewhere):
            # 첫 설치: 봉인 키·감사 체인 키를 지문 키와 따로 만든다
            value, how = secrets.token_hex(32), f"secrets/{name}"
        elif path.exists():
            continue
        else:
            # 예전 설치: Compose가 찾을 빈 파일. 봉인 키는 지금처럼 정한 곳(또는 지문 키)에서 온다
            value, how = "", f"secrets/{name} (empty: sealing stays as configured)"
        write_private(path, value + ("\n" if value else ""), uid, gid)
        done.append(how)
    for name in OPTIONAL:
        if not (folder / name).exists():
            write_private(folder / name, "", uid, gid)
            done.append(f"secrets/{name} (empty: put a private CA here when servers are split)")
    # 이미 있던 키 파일(백업에서 되돌린 사본·DB 관리자가 넣은 파일)도 컨테이너 사용자에게 0600으로 준다: root 0600이면 컨테이너가 읽지 못한다
    for path in folder.iterdir():
        if path.is_file() and not path.is_symlink():
            path.chmod(0o600)
            give_to(path, uid, gid)

    # 3. .env에는 설정만 남긴다 (키를 파일에 쓴 뒤에 지워, 중간에 멈춰도 값이 사라지지 않는다)
    text = drop(text, moved)
    makers = {}
    if owner.st_uid != 0:
        # Linux: 컨테이너가 이 사용자로 돌아야 ~/.aws와 키 파일을 읽는다. Windows Docker Desktop은 필요 없다(주인이 root로 보인다)
        makers = {"CREMORE_UID": lambda: str(owner.st_uid), "CREMORE_GID": lambda: str(owner.st_gid)}
    text, added = fill(text, makers)
    if ask is not None:
        text, asked, notes = _ask(text, role, ask, folder)
        added += asked
        done += notes
    text, opened = front_door(text)
    added += [name for name in opened if name not in added]
    if added or moved or not env.exists():
        write_private(env, text, owner.st_uid, owner.st_gid)
    done += [f".env {name}" for name in added] + [f".env {name} removed (now in secrets/)" for name in sorted(moved)]
    return done


def database_password_problems(folder: Path, old: dict[str, str]) -> list[str]:
    """
    setup이 볼 수 있는 DB 비밀번호 파일 점검: 설치 DB 로그인(secrets/POSTGRES_PASSWORD — 없으면 setup이 만든다, 옛 .env 값은
    옮길 값으로 본다)과 SIEM 내보내기 역할(secrets/SIEM_POSTGRES_PASSWORD — 있을 때만, DB 관리자가 넣는다. .env의
    SIEM_DATABASE_URL이 클라이언트 인증서로 로그인하면 빈 파일도 받는다)

    Args:
        folder: secrets/ 폴더
        old: 지금 .env 값

    Returns:
        list[str]: `secrets/<이름> <코드>`(DATABASE_PASSWORD_REQUIRED·DATABASE_PASSWORD_PLACEHOLDER). 값은 담지 않는다
    """
    found = []
    current = read_key(folder / "POSTGRES_PASSWORD") or old.get("POSTGRES_PASSWORD", "")
    if current and (code := database_password_problem(current)):
        found.append(f"secrets/POSTGRES_PASSWORD {code}")
    siem = folder / SIEM_DATABASE_PASSWORD_FILE
    given = read_key(siem) if siem.exists() else ""
    if siem.exists() and (given or not client_certificate_login(old.get("SIEM_DATABASE_URL", ""))) \
            and (code := database_password_problem(given)):
        found.append(f"secrets/{SIEM_DATABASE_PASSWORD_FILE} {code}")
    return found


def front_door(text: str) -> tuple[str, list[str]]:
    """
    콘솔·API를 연 주소(CREMORE_BIND_ADDRESS)에 맞춰 HTTPS 앞단(Caddy 오버레이)을 켜거나 끈다

    루프백 밖이면: COMPOSE_FILE에 오버레이를 더하고(없으면 이 서버의 Compose 파일과 함께, 경로 구분은 COMPOSE_PATH_SEPARATOR),
    PUBLIC_TLS가 비었으면 internal(Caddy 내부 CA), CREMORE_TRUSTED_PROXY_HOPS=1. 평문 3100·18080은 루프백에 남는다.
    루프백이면: 오버레이가 COMPOSE_FILE에 있을 때만 빼고 앞단 수를 0으로 되돌린다.

    Args:
        text: .env 글

    Returns:
        tuple: (새 .env 글, 바꾼 이름)

    Raises:
        SetupError: 주소가 IP 하나가 아니거나 0.0.0.0·::일 때, PUBLIC_TLS가 internal·files가 아닐 때(acme는 인터넷에서 80/443이
            닿아야 해 사내 콘솔에 쓰지 않는다)
    """
    current = values(text)
    bind = current.get("CREMORE_BIND_ADDRESS", "").strip() or "127.0.0.1"
    if problem := questions.bind_problem(bind):
        raise SetupError(problem)
    listed = current.get("COMPOSE_FILE", "")
    separator = ";" if ";" in listed else ":"
    files = [name for name in listed.split(separator) if name] or [_compose_base(current)]
    changes = {}
    if ipaddress.ip_address(bind).is_loopback:
        if PUBLIC_OVERLAY not in files:
            return text, []
        files.remove(PUBLIC_OVERLAY)
        changes["CREMORE_TRUSTED_PROXY_HOPS"] = "0"
    else:
        tls = current.get("PUBLIC_TLS", "").strip()
        if tls not in ("", "internal", "files"):
            raise SetupError("PUBLIC_TLS must be internal (Caddy's own CA) or files (company certificate) for the console address")
        if not tls:
            changes["PUBLIC_TLS"] = "internal"
        if current.get("CREMORE_TRUSTED_PROXY_HOPS", "").strip() != "1":
            changes["CREMORE_TRUSTED_PROXY_HOPS"] = "1"
        if PUBLIC_OVERLAY not in files:
            files.append(PUBLIC_OVERLAY)
            if separator == ":" and not current.get("COMPOSE_PATH_SEPARATOR"):
                changes["COMPOSE_PATH_SEPARATOR"] = ":"
    if files != [name for name in listed.split(separator) if name]:
        changes["COMPOSE_FILE"] = separator.join(files)
    return put(text, {name: quoted(value) for name, value in changes.items()}), list(changes)


def _compose_base(current: dict[str, str]) -> str:
    """COMPOSE_FILE이 없을 때 이 서버의 Compose 파일(설치 스크립트와 같은 판단): 회사 PostgreSQL이면 관리 역할 파일, 아니면 루트 파일"""
    host = urlsplit(current.get("CREMORE_DATABASE_URL", "")).hostname or ""
    return "compose.management.yml" if host not in ("", "db") else COMPOSE_FILE


def exposure_notes(project: Path) -> list[str]:
    """
    설치가 끝난 뒤 알릴 말: 콘솔을 루프백 밖에 열었으면 인터넷에 열지 말라는 경고와 인증서 경고 안내(값은 담지 않는다)

    Args:
        project: 저장소 루트

    Returns:
        list[str]: 알릴 줄(루프백이면 빈 목록)
    """
    path = project / ENV_FILE
    current = values(read_text(path)) if path.is_file() else {}
    try:
        if ipaddress.ip_address(current.get("CREMORE_BIND_ADDRESS", "").strip() or "127.0.0.1").is_loopback:
            return []
    except ValueError:
        return []
    lines = [EXPOSURE_WARNING]
    if current.get("PUBLIC_TLS", "").strip() != "files":
        lines.append("처음 한 번 브라우저가 인증서 경고를 냅니다 — 없애려면 docs/onboarding/onprem.md")
    return lines


def _ask(text: str, role: str, ask, folder: Path) -> tuple[str, list[str], list[str]]:
    """설치 질문을 묻고 .env 글·바꾼 이름·알릴 말을 돌려준다(값은 돌려주지 않는다)"""
    flow = questions.plan(role, values(text), ask, folder)
    text = put(text, {name: quoted(value) for name, value in flow.env.items()})
    return text, list(flow.env), flow.notes


def _run_user(owner: os.stat_result, old: dict[str, str]) -> tuple[int, int]:
    """컨테이너가 도는 사용자: .env의 CREMORE_UID·CREMORE_GID, 없으면 Linux는 폴더 주인, 주인이 root면 이미지 기본 사용자"""
    uid, gid = (owner.st_uid, owner.st_gid) if owner.st_uid != 0 else (IMAGE_USER_ID, IMAGE_USER_ID)
    for name in ("CREMORE_UID", "CREMORE_GID"):
        value = old.get(name, "")
        if value and (not re.fullmatch(r"[0-9]{1,10}", value) or int(value) >= 2**32 - 1):
            raise SetupError("CREMORE_UID and CREMORE_GID must be numeric OS user/group IDs")
    uid, gid = int(old.get("CREMORE_UID") or uid), int(old.get("CREMORE_GID") or gid)
    if uid == 0 or gid == 0:
        # 컨테이너가 root 사용자나 root 그룹으로 돌게 된다(키 파일·볼륨을 root에게 준다)
        raise SetupError("CREMORE_UID and CREMORE_GID must not be 0 (root). "
                         "Set the non-root user and group the containers run as, or leave them empty")
    return uid, gid


def backup(project: Path, dest: Path) -> list[str]:
    """
    secrets/의 키 파일을 dest에 복사해 설치 폴더 주인에게 줌 (파일 0600, 폴더 0700)

    이미 있는 파일은 덮어쓰지 않는다(다른 때의 백업을 지우지 않게). 예전 설치의 빈 SEALING_KEY도 복사한다(비어 있다는
    것이 곧 지문 키에서 봉인 키를 만든다는 뜻이다).

    Args:
        project: 저장소 루트
        dest: 복사할 폴더 (상대 경로면 저장소 루트 기준)

    Returns:
        list[str]: 복사한 파일 이름

    Raises:
        SetupError: 키 파일이 없거나, dest가 secrets/ 안이거나, dest에 같은 이름의 파일이 있을 때 (아무것도 복사하지 않는다)
    """
    folder = project / SETUP_SECRETS_DIR
    names = [name for name in BACKUP_KEYS if (folder / name).is_file()]
    if not names:
        raise SetupError("no key files in secrets/ (run setup first)")
    dest = dest if dest.is_absolute() else project / dest
    if dest.resolve() == folder.resolve() or folder.resolve() in dest.resolve().parents:
        raise SetupError("choose a backup folder outside secrets/")
    if taken := [name for name in names if (dest / name).exists()]:
        raise SetupError(f"{dest} already has {', '.join(taken)}; choose an empty folder (nothing was copied)")
    owner = project.stat()
    private_folder(dest, owner.st_uid, owner.st_gid, parents=True)
    for name in names:
        private_folder((dest / name).parent, owner.st_uid, owner.st_gid)
        write_private(dest / name, read_text(folder / name), owner.st_uid, owner.st_gid)
    # 키 이름과 버전만(값 없음). cremore admin keys backup-confirm --manifest가 지금 키와 같은지 본다
    from cremore.service.key_rotation_service import file_version

    manifest = {"keys": {Path(name).name: file_version(read_text(folder / name)) for name in names}}
    write_private(dest / "manifest.json", json.dumps(manifest, indent=2) + "\n", owner.st_uid, owner.st_gid)
    return names

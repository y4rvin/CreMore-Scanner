"""
설정된 자격증명 근원 보고: 밀려난 현재 근원과 이전 opener까지 포함

자격증명 근원은 여러 방식으로 설정할 수 있는데, 작업을 마친 운영자도 그것이 적용됐는지 확인할 방법이 없다.
"SEALING_KMS_KEY_ID를 설정했다"와 "마스터가 KMS에 있다"는 다른 말이고, 그 차이는 누군가 .env를 복사할 때에야 드러난다.
그래서 이 모듈은 실행 중인 프로세스에 실제로 참인 것을 시작할 때 받은 설정에서 읽어 보고한다. 규칙은 둘이다.

*비밀은 보고하지 않는다.* 값은 설정됨·안 됨의 참거짓뿐이다. 예외는 봉인 키 식별자 하나로, 마스터에 대한 HKDF
출력이며 어느 키가 없는지 알리는 오류에 이미 찍힌다.

*볼 수 없는 것에 대해 말하지 않는다.* 이 프로세스가 받지 않는 비밀은 목록에 없다. 가진 것의 일부만 조용히 나열하는
목록은 자기가 말할 수 있는 부분을 밝히는 목록보다 나쁘다.

두 번째 규칙 때문에 질문은 "디스크에 있는가"가 아니라 ``held_here``다. 환경변수는 환경변수일 뿐이고, .env·운영자
셸·비밀 관리자 중 어디서 왔는지 이 프로세스는 볼 수 없다. 키 파일(/run/secrets, cremore.config.secret_source)에서 읽은
값만 FILE로 구분한다. 말할 수 있는 것은 설치가 값 자체를 가지는지, 아니면 다른 것이 없으면 쓸모없는 참조만 가지는지다.
"""

from __future__ import annotations

import logging

from cremore.config import secret_source
from cremore.engine.secretstore.sealing_key_engine import sealing_keys
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 저장된 연결 자격증명을 봉인하는 마스터가 오는 곳, 좋은 것부터. 순서는
# cremore.engine.secretstore.sealing_key_engine.sealing_keys와 같다.
KMS = "KMS"
PASSPHRASE = "PASSPHRASE"
ENVIRONMENT = "ENVIRONMENT"
FILE = "FILE"
FINGERPRINT_KEY = "FINGERPRINT_KEY"
SCOPED_PUBLIC_KEY = "SCOPED_PUBLIC_KEY"


def sealing_root(settings) -> str:
    """
    이 프로세스의 봉인 마스터 근원

    Args:
        settings: 설정

    Returns:
        str: SCOPED_PUBLIC_KEY(격리 설치)·KMS·PASSPHRASE·FILE(키 파일)·ENVIRONMENT·FINGERPRINT_KEY(아무것도 설정하지 않음) 중 하나
    """
    if settings.isolated_deployment:
        return SCOPED_PUBLIC_KEY
    if settings.sealing_key_ciphertext.strip():
        return KMS
    if settings.sealing_passphrase.strip():
        return PASSPHRASE
    if settings.sealing_key.strip():
        return secret_source("SEALING_KEY")
    return FINGERPRINT_KEY


def _item(name, where, held_here, rotatable, reason):
    """보고 항목 하나. ``held_here``는 설치가 값을 가리키는 참조만이 아니라 값 자체를 가진다는 뜻"""
    return {"name": name, "where": where, "held_here": held_here, "rotatable": rotatable, "reason": reason}


def local_credentials(settings) -> dict:
    """
    설정된 자격증명 재료를 보고(디스크 보관이나 위치를 짐작하지 않는다)

    Args:
        settings: 설정

    Returns:
        dict: basis·disk_persistence(UNKNOWN)·sealing(root·held_here·key_id·openers·unreachable)·items·reasons
    """
    if settings.isolated_deployment:
        return {
            "basis": "PROCESS_CONFIGURATION", "disk_persistence": "UNKNOWN",
            "sealing": {"root": "SCOPED_PUBLIC_KEY", "held_here": bool(settings.sealing_private_keys_file),
                        "key_id": None, "openers": None, "unreachable": None},
            "items": [
                _item("connector public recipient policy", "FILE", False, True,
                      "deployment-owned purpose/provider/authority groups select public encryption keys"),
                _item("connector private keys", "FILE", bool(settings.sealing_private_keys_file), True,
                      "a configured private-key file grants this process decryption of its assigned groups"),
                _item("CONTROL_SEALING_KEY", ENVIRONMENT, bool(settings.control_sealing_key), True,
                      "opens only control and unfinished OAuth/App setup secrets"),
                _item("FINGERPRINT_KEY", ENVIRONMENT, bool(settings.fingerprint_key), False,
                      "retained for fingerprint compatibility; never used to open connector envelopes"),
            ],
            "reasons": ["RECIPIENT_GROUP_IS_THE_DECRYPTION_BOUNDARY", "DEPLOYMENT_PERMISSIONS_NOT_ATTESTED"],
        }
    root = sealing_root(settings)
    held_here = root in (PASSPHRASE, FILE, ENVIRONMENT, FINGERPRINT_KEY)

    items = [_item(
        "sealing master", root, held_here,
        root != FINGERPRINT_KEY,
        {
            KMS: "SEALING_KEY_CIPHERTEXT: configuration contains ciphertext; opening it needs kms:Decrypt and uses process memory",
            PASSPHRASE: "SEALING_PASSPHRASE: configured passphrase derives the master in process memory; "
                        "this process cannot determine whether its source was persisted",
            FILE: "SEALING_KEY: the master itself is in this installation's key file (secrets/SEALING_KEY); "
                  "back it up apart from database backups",
            ENVIRONMENT: "SEALING_KEY: the master itself is in this installation's environment, "
                         "wherever that environment got it",
            FINGERPRINT_KEY: "no sealing source set, so the master is derived from FINGERPRINT_KEY, "
                             "which cannot rotate without orphaning every stored fingerprint",
        }[root])]

    # 설정은 밀려난 현재 근원과 이전 근원을 opener로 둔다. 현재 근원이 원격이어도 설정된 로컬 값은 남는다.
    for name, where in (("SEALING_KEY", secret_source("SEALING_KEY")), ("SEALING_PASSPHRASE", PASSPHRASE),
                        ("SEALING_KEY_CIPHERTEXT", KMS), ("SEALING_KEY_PREVIOUS", ENVIRONMENT),
                        ("SEALING_PASSPHRASE_PREVIOUS", PASSPHRASE),
                        ("SEALING_KEY_CIPHERTEXT_PREVIOUS", KMS)):
        if not getattr(settings, name.lower(), "").strip() or (not name.endswith("_PREVIOUS") and where == root):
            continue
        local = where in (FILE, ENVIRONMENT, PASSPHRASE)
        items.append(_item(name, where, local, True,
                           "configured opening material remains available for older credentials; disk persistence is unknown"
                           if local else "configured external opener; resolved material is used in process memory"))

    items.append(_item(
        "FINGERPRINT_KEY", secret_source("FINGERPRINT_KEY"), True, False,
        "keys stored fingerprints; rotate it only with `keys rotate-fingerprint`, which re-keys records under a new key version"))

    if settings.database_url.strip():
        items.append(_item(
            "DATABASE_URL", ENVIRONMENT, True, False,
            "configured database connection string; it may contain credentials and does not establish network locality"))
    if settings.postgres_password:
        items.append(_item(
            "POSTGRES_PASSWORD", secret_source("POSTGRES_PASSWORD"), True, False,
            "database password added to DATABASE_URL when the URL has none"))

    reasons = sorted({
        item["name"].upper().replace(" ", "_") + "_HELD_HERE"
        for item in items if item["held_here"] and item["rotatable"]
    })
    if root == FINGERPRINT_KEY:
        reasons.append("SEALING_MASTER_CANNOT_ROTATE")

    # 키 이름을 알려면 키를 풀어야 하고, KMS 근원이면 밖으로 호출한다. 상태 화면이므로 닿지 않는 저장소는 요청을
    # 실패시키거나, 더 나쁘게 봉인 키가 아예 없는 설치처럼 보이게 하지 않고 닿지 않는다고 그대로 알린다.
    key_id, openers, unreachable = None, None, None
    try:
        keys = sealing_keys(settings)
        key_id, openers = keys.current_id, len(keys.known_ids())
    except Exception as exc:  # 예외 종류만 남기고 백엔드 문구는 남기지 않는다
        logger.debug("local_credentials: %s handled with a fallback", type(exc).__name__, exc_info=True, extra=STACK_ONLY)
        unreachable = type(exc).__name__
        reasons.append("SEALING_ROOT_UNREACHABLE")

    return {
        "basis": "PROCESS_CONFIGURATION",
        "disk_persistence": "UNKNOWN",
        "sealing": {
            "root": root,
            "held_here": held_here,
            # 마스터도 마스터의 해시도 아닌, 마스터에 대한 HKDF 출력이다. 자격증명을 열지 못한 거절 오류가 이미
            # 이 값을 알린다.
            "key_id": key_id,
            "openers": openers,
            "unreachable": unreachable,
        },
        "items": items,
        "reasons": reasons,
    }

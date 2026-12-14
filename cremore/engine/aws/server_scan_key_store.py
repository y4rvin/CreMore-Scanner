"""
EC2 서버 검사 출력 암호화 키 쌍(AWS 연결에 하나 — 조직 StackSet으로 모든 계정에 같은 공개 키를 넣는다)

서버의 문서가 출력을 이 공개 키로 봉인해 출력 버킷·SSM 명령 기록·서버의 출력 사본에는 암호문만 남는다. 개인 키는 이 키
전용 봉인 묶음(AWS_SERVER_SCAN_BINDING — 격리 설치는 keys-provision이 만든 수집기 수신자 키)으로만 저장하고, 작업자가 수집할
때 메모리에서만 연다.

키 교체: ``rotate``가 새 키를 만들고 지금 키를 하나 남긴다(교체 전 키). 배포 안내가 새 공개 키를 보이고, 관리자가 서버 검사
스택의 ServerScanPublicKey를 갱신한다. 갱신 전 문서·출력도 교체 전 키로 읽는다. 다음 교체 때 교체 전 키는 사라진다.

값(``installation_settings`` 키 ``aws_server_scan_key``): ``{"current": {public, sealed, created_at}, "previous": {...}|null}``
— public은 SubjectPublicKeyInfo DER의 base64(RSA 3072, 공개 지수 65537 — 템플릿이 꼴을 고정한다).
"""

from __future__ import annotations

import base64
import datetime as dt
from dataclasses import dataclass

from cremore.engine.secretstore.isolation_key_engine import AWS_SERVER_SCAN_BINDING as BINDING

KEY = "aws_server_scan_key"
ACTOR = "system:server_scan"


@dataclass(frozen=True)
class ScanKey:
    """연 키 하나: 공개 키(base64 DER)와 개인 키"""

    public: str
    private: object


def _value(repo) -> dict:
    return (repo.get_setting(KEY) or {}).get("value") or {}


def _pair(settings, now) -> dict:
    """새 RSA 3072 키 쌍(개인 키는 봉인한 것만 돌려준다)"""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from cremore.engine.secretstore.sealing_engine import seal_fields
    from cremore.engine.secretstore.sealing_key_engine import credential_sealing_keys

    private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    der = private.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode("ascii")
    return {"public": base64.b64encode(der).decode("ascii"),
            "sealed": seal_fields(credential_sealing_keys(settings), {"private_key": pem}, binding=BINDING),
            "created_at": now.isoformat()}


def view(value: dict) -> dict:
    """
    화면·API에 보이는 모양(개인 키 없음)

    Returns:
        dict: public_key(없으면 None), created_at, previous_created_at(교체 전 키가 있으면)
    """
    current, previous = value.get("current") or {}, value.get("previous") or {}
    return {"public_key": current.get("public"), "created_at": current.get("created_at"),
            "previous_created_at": previous.get("created_at")}


def public_keys(repo) -> list[str]:
    """가진 공개 키(지금 키, 교체 전 키 차례 — 만들지 않는다)"""
    value = _value(repo)
    return [value[slot]["public"] for slot in ("current", "previous") if value.get(slot)]


def current(repo) -> dict:
    """지금 키의 공개 모양(만들지 않는다)"""
    return view(_value(repo))


def public_key(repo, settings, *, actor: str = ACTOR, now=None) -> str:
    """
    지금 공개 키(없으면 처음 한 번 만든다 — 배포 안내를 처음 만들 때)

    Args:
        repo: 저장소
        settings: 설정(봉인 키)
        actor: 처음 만들 때 기록에 남길 주체
        now: 지금 시각(시험)

    Returns:
        str: base64 DER 공개 키
    """
    from cremore.engine.store.installation_settings_engine import (
        locked_installation_settings,
        setting_changed,
    )

    found = _value(repo).get("current")
    if found:
        return found["public"]
    with locked_installation_settings(repo) as bound:
        value = _value(bound)
        if not value.get("current"):
            value = {"current": _pair(settings, now or dt.datetime.now(dt.UTC)), "previous": None}
            bound.put_setting(KEY, value, actor)
            setting_changed(bound, actor, KEY, {"public_key": "created"})
    return value["current"]["public"]


def rotate(repo, settings, actor: str, *, now=None) -> dict:
    """
    새 키로 바꾸고 지금 키를 교체 전 키로 남김(그 전 키는 버린다)

    Returns:
        dict: view(새 값)
    """
    from cremore.engine.store.installation_settings_engine import (
        locked_installation_settings,
        setting_changed,
    )

    with locked_installation_settings(repo) as bound:
        value = {"current": _pair(settings, now or dt.datetime.now(dt.UTC)), "previous": _value(bound).get("current")}
        bound.put_setting(KEY, value, actor)
        setting_changed(bound, actor, KEY, {"public_key": "replaced"})
    return view(value)


def keys(repo, settings) -> list[ScanKey]:
    """
    연 키(지금 키, 교체 전 키 차례) — 작업자가 수집할 때만

    Raises:
        SealedSecretError: 봉인을 열 수 없을 때(키 저장소 설정)
    """
    from cryptography.hazmat.primitives import serialization

    from cremore.engine.secretstore.sealing_engine import unseal
    from cremore.engine.secretstore.sealing_key_engine import credential_sealing_keys

    value, out = _value(repo), []
    for slot in ("current", "previous"):
        item = value.get(slot)
        if item:
            pem = unseal(credential_sealing_keys(settings), item["sealed"], binding=BINDING)["private_key"]
            out.append(ScanKey(item["public"], serialization.load_pem_private_key(pem.encode("ascii"), password=None)))
    return out

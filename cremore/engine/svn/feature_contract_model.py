"""
Subversion 연동 계약: 기능 → 자격 칸 → 권한

읽기 전용 계정 하나(account)로 노출 탐지(exposure)만 한다. 계정 칸은 로그인 방법마다 다르다(사용자 이름·암호, SSH 키, keytab,
클라이언트 인증서 + 송신 프록시 계정). 모두 선택 칸이고 들어온 칸으로 로그인 방법을 정한다(onboarding_engine.credential).
화면은 주소·서버 응답으로 알아챈 방법의 칸만 보인다(칸의 show — 비면 늘 보임, quiet면 "(선택)"을 붙이지 않는다).
파일 칸(file)은 화면이 파일을 읽어 넣는다(encoding base64면 바이너리). 사람 잇기 출처는 없다.
"""

from __future__ import annotations

FILE_MAX = 32 << 10  # 올리는 keytab·인증서 파일 상한(base64로 자격 칸 상한 64 KiB 안)


def _field(name, label, label_ko, kind="secret", **extra):
    return {"name": name, "label": label, "label_ko": label_ko, "kind": kind, "optional": True,
            **({"secret": True} if kind in ("secret", "multiline") else {}), **extra}


ACCOUNT_FIELDS = [
    _field("username", "User name", "사용자 이름", "text", quiet=True),
    _field("password", "Password", "암호", quiet=True),
    _field("ssh_key", "SSH private key", "SSH 개인 키", "multiline", show="ssh", quiet=True,
           file={"accept": "", "encoding": "text", "max": 16384}),
    # 키 암호는 키 바로 아래(키에 딸린 칸), SSH 암호는 그 아래 따로 한 줄(키의 대안) — 둘을 나란히 두지 않는다
    _field("ssh_key_passphrase", "Key passphrase", "키 암호", show="ssh", wide=True),
    _field("ssh_password", "Or SSH password", "또는 SSH 암호", show="ssh", quiet=True, wide=True),
    _field("keytab", "Keytab file", "keytab 파일", show="kerberos", quiet=True,
           file={"accept": ".keytab", "encoding": "base64", "max": FILE_MAX}),
    _field("principal", "Kerberos principal", "Kerberos 사용자", "text", show="kerberos",
           description="If empty, the principal in the keytab is used.", description_ko="비우면 keytab에 든 사용자를 씁니다."),
    _field("client_cert", "Client certificate (.p12, .pfx)", "클라이언트 인증서(.p12·.pfx)", show="client_cert", quiet=True,
           file={"accept": ".p12,.pfx", "encoding": "base64", "max": FILE_MAX}),
    _field("client_cert_password", "Certificate password", "인증서 암호", show="client_cert"),
    _field("proxy_username", "Proxy user name", "프록시 사용자 이름", "text", show="proxy", quiet=True),
    _field("proxy_password", "Proxy password", "프록시 암호", show="proxy", quiet=True),
]

CONTRACTS = [{
    "provider": "svn",
    "editions": [{"id": "server", "label": "Subversion server", "label_ko": "Subversion 서버"}],
    "credentials": [
        {"id": "account", "use": "read", "label": "Read-only account", "label_ko": "읽기 전용 계정",
         "fields": ACCOUNT_FIELDS},
    ],
    "features": [
        {"id": "exposure", "label": "Find exposed credentials in repository files", "label_ko": "저장소 파일에서 노출된 키·토큰 찾기",
         "permissions": [{"id": "repository_read", "label": "Read the repository", "label_ko": "저장소 읽기",
                          "credential": "account"}]},
    ],
    "key_owner": [],
}]

"""
스캔 때 연결의 ``secret_ref``를 비밀 데이터로 해석

연결은 CreMore가 봉인한 토큰(``sealed:v1:…``·``sealed:v2:…``·``sealed:v3:…``,
:mod:`cremore.engine.secretstore.sealing_engine` 참고)을 저장한다. 작업자는 수집기를 만들기 직전에 이것을 풀며,
원문은 스캔 동안 메모리에만 있고 저장소에 다시 쓰거나 API로 내보내지 않는다.
"""

from __future__ import annotations

import logging

from cremore.engine.secretstore.sealing_engine import SealedSecretError, is_sealed, unseal
from cremore.engine.source.source_contract_model import TOKEN_KINDS
from cremore.utils.logger import STACK_ONLY

logger = logging.getLogger(__name__)

# 로그인 방법이 적힌 계정 자격(실행 파일에 넘기는 읽기 전용 계정)의 방법과 칸
ACCOUNT_LOGINS = frozenset({"password", "anonymous", "ssh_key", "ssh_password", "kerberos", "client_cert"})
ACCOUNT_KEYS = frozenset({"login", "username", "password", "ssh_key", "keytab", "principal", "client_cert",
                          "client_cert_password", "proxy_username", "proxy_password"})


class SecretRefError(ValueError):
    """secret_ref를 해석할 수 없음 (오류 문구에 비밀 값은 싣지 않는다)"""


class SecretResolver:
    """봉인된 토큰을 여는 해석기"""

    def __init__(self, sealing_key=None, *, binding=None) -> None:
        """
        해석기를 만듦

        Args:
            sealing_key: SealingKeys 키 묶음 또는 마스터 하나의 바이트
            binding: 봉인에 묶인 값 (있으면 같은 binding으로만 연다)
        """
        self.sealing_key = sealing_key
        self.binding = binding

    def bound(self, binding):
        """
        같은 키에 binding만 바꾼 해석기

        Args:
            binding: 봉인에 묶인 값

        Returns:
            SecretResolver: 새 해석기
        """
        return SecretResolver(self.sealing_key, binding=binding)

    def resolve(self, ref: str, *, binding=None) -> dict:
        """
        봉인된 참조를 열어 비밀 데이터를 돌려줌

        Args:
            ref: secret_ref (sealed:… 형식만)
            binding: 이번에 쓸 binding (없으면 해석기의 것)

        Returns:
            dict: 비밀 데이터, 봉인 형식이 아니면 SecretRefError(SECRET_REF_NOT_SEALED)
        """
        if not is_sealed(ref):
            raise SecretRefError("SECRET_REF_NOT_SEALED")
        return unseal(self.sealing_key, ref, binding=binding or self.binding)


def inject_secret(
    kind: str,
    payload: dict,
    resolver: SecretResolver | None,
    *,
    github_client_factory=None,
    http_client_factory=None,
) -> dict:
    """
    작업 종류에 맞게 해석한 비밀을 합친 payload 사본을 돌려줌

    1. 해석할 필요가 없으면(secret_ref 없음·이미 token 있음·토큰으로 인증하지 않는 종류) payload를 그대로 돌려준다
    2. secret_ref를 열어 비밀 데이터를 얻는다
    3. GitHub App 비밀이면 읽기 전용 설치 토큰 SaaS·클라우드를, 사용자 이름·암호(password 칸)면 그 둘을, 아니면 token 필드를 고른다
    4. token(또는 username·password)을 합친 payload 사본을 돌려준다

    연결마다 토큰으로 인증하는 SaaS·클라우드 종류만 ``token``을 받는다. S3는 스캐너 자신의 AWS 신원을 쓰므로 여기서 비밀이
    필요 없다. ``secret_ref``가 없거나 이미 ``token``이 있는 payload는 그대로 돌려준다. GitHub App 비밀이면 읽기 전용
    설치 토큰 SaaS·클라우드를 만든다.

    Args:
        kind: 작업 종류
        payload: 작업 payload (secret_ref)
        resolver: 비밀 해석기 (없으면 그대로 돌려준다)
        github_client_factory: GitHub App 토큰을 받을 HTTP 클라이언트 생성기
        http_client_factory: HTTP 클라이언트 생성기

    Returns:
        dict: token을 합친 payload 사본, 해석할 수 없으면 SecretRefError
    """

    # 1. 해석할 필요가 있는 payload인지 확인
    ref = payload.get("secret_ref")
    if not ref or resolver is None or payload.get("token"):
        return payload
    if kind not in TOKEN_KINDS:
        return payload
    # 2. 봉인된 참조 열기
    try:
        data = resolver.resolve(ref)
    except SealedSecretError:
        logger.debug("inject_secret: handled exception", exc_info=True, extra=STACK_ONLY)
        raise SecretRefError("could not resolve secret_ref: SECRET_REF_RESOLUTION_FAILED") from None
    if not isinstance(data, dict):
        raise SecretRefError("SECRET_REF_DATA_INVALID")
    # 3. GitHub App이면 설치 토큰 SaaS·클라우드, 아니면 token 필드
    github = (
        kind in ("github", "github-org")
        or payload.get("provider") == "github"
        or payload.get("source_type") == "github"
    )
    app_fields = (
        data.get("GITHUB_APP_ID"),
        data.get("GITHUB_APP_INSTALLATION_ID"),
        data.get("GITHUB_APP_PRIVATE_KEY_BASE64"),
    )
    app_organization = payload.get("app_organization") or payload.get("org")
    token = None
    # Enterprise-owned Apps may be saved before an Organization installation
    # exists. Resolve that installation by Organization when its ID is absent.
    if github and app_fields[0] and app_fields[2] and (app_fields[1] or app_organization):
        if github_client_factory is None:
            raise SecretRefError("GitHub App authentication has no HTTP client")
        from cremore.engine.secretstore.provider_backend_engine import github_app_auth

        app_auth = github_app_auth()
        GitHubAppTokenSource, GitHubAuthError = app_auth.GitHubAppTokenSource, app_auth.GitHubAuthError

        # 설치 토큰은 연결 자신의 호스트에서 받는다. payload에는 이미 base_url = api_base(github_host)가 있으며,
        # 없으면 엔터프라이즈(GHES) App이 api.github.com에 토큰을 요청하게 된다.
        base_url = payload.get("base_url")
        host_kwargs = {"base_url": base_url} if base_url else {}
        try:
            # 스캔은 읽기만 한다: App이 무엇을 더 할 수 있든 토큰은 읽기 권한만 가진다
            token = GitHubAppTokenSource(github_client_factory, *app_fields, read_only=True,
                                        organization=app_organization, **host_kwargs)
        except GitHubAuthError as exc:
            logger.debug("inject_secret: handled exception", exc_info=True, extra=STACK_ONLY)
            raise SecretRefError(f"invalid GitHub App secret: {exc.code}") from exc
    if token is None and "secret_access_key" in data:
        # S3 호환 저장소의 접근 키 쌍: 토큰 대신 두 칸을 그대로 싣는다
        pair = {key: data.get(key) for key in ("access_key_id", "secret_access_key")}
        if any(not isinstance(v, str) or not 1 <= len(v) <= 256 or any(not ch.isprintable() or ch.isspace() for ch in v)
               for v in pair.values()):
            raise SecretRefError("SECRET_REF_TOKEN_INVALID")
        return {**payload, **pair}
    if token is None and "private_key" in data and "client_id" in data:
        # Microsoft 앱 등록(클라이언트 ID + 개인 키·인증서 PEM — Teams): 토큰 대신 두 칸을 그대로 싣는다
        client_id, key = data.get("client_id"), data.get("private_key")
        if (not isinstance(client_id, str) or not 1 <= len(client_id) <= 64
                or any(not ch.isprintable() or ch.isspace() for ch in client_id)
                or not isinstance(key, str) or not 1 <= len(key) <= 65536):
            raise SecretRefError("SECRET_REF_TOKEN_INVALID")
        return {**payload, "client_id": client_id, "private_key": key}
    if token is None and "login" in data:
        # 로그인 방법이 적힌 계정 자격(사용자 이름·암호, 로그인 없이, ssh 키, keytab, 클라이언트 인증서 + 송신 프록시 계정):
        # 정해진 이름의 글자 칸만, 줄바꿈은 키 본문(ssh_key)에만. 암호는 실행 파일에 stdin 한 줄로 넘긴다
        if data.get("login") not in ACCOUNT_LOGINS or set(data) - ACCOUNT_KEYS or any(
                not isinstance(value, str) or len(value) > 65536 or "\0" in value
                or (key != "ssh_key" and any(ch in value for ch in "\r\n")) for key, value in data.items()):
            raise SecretRefError("SECRET_REF_TOKEN_INVALID")
        return {**payload, "username": data.get("username", ""), "password": data.get("password", ""),
                "account": dict(data)}
    if token is None and "password" in data:
        # 사용자 이름·암호 자격(읽기 전용 계정): 암호는 실행 파일에 stdin 한 줄로 넘기므로 줄바꿈·NUL이 없어야 한다
        username, password = data.get("username"), data.get("password")
        if (not isinstance(username, str) or not 1 <= len(username) <= 256
                or any(not ch.isprintable() or ch.isspace() for ch in username)
                or not isinstance(password, str) or not 1 <= len(password) <= 1024
                or any(ch in password for ch in "\r\n\0")):
            raise SecretRefError("SECRET_REF_TOKEN_INVALID")
        return {**payload, "username": username, "password": password}
    if token is None:
        token = data.get("token") or data.get("access_token")
        # GitLab OAuth 접근 토큰(oauth_engine.AccessToken)은 부르면 지금 값이다 — 닫힌 호출이 부를 때마다 갱신을 본다
        if not callable(token) and (not isinstance(token, str) or not 1 <= len(token) <= 32768
                                    or any(not ch.isprintable() or ch.isspace() for ch in token)):
            raise SecretRefError("SECRET_REF_TOKEN_INVALID")
    if not token:
        raise SecretRefError("secret has no supported credential fields")
    # 4. token을 합친 사본(토큰과 함께 봉인한 사용자 이름 — Jenkins API 토큰의 Basic 인증 — 도 싣는다)
    merged = dict(payload)
    merged["token"] = token
    user = data.get("user")
    if user is not None:
        if not isinstance(user, str) or not 1 <= len(user) <= 256 or any(not ch.isprintable() or ch.isspace() or ch == ":"
                                                                         for ch in user):
            raise SecretRefError("SECRET_REF_TOKEN_INVALID")
        merged["user"] = user
    return merged

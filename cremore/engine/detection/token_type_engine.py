"""탐지기 유형 하나가 여러 토큰 종류를 잡을 때, 값의 앞 글자로 아는 실제 종류(발급 서비스가 부르는 이름).

1. 탐지기는 GitHub 토큰을 모두 GITHUB_TOKEN으로, Slack bot·user·설정 토큰을 모두 SLACK_OAUTH_TOKEN으로 낸다. 목록이 이
   유형을 그대로 보이면 같은 classic PAT가 발급 목록 행은 "PAT (classic)", 노출 행은 "GitHub token"으로 갈렸다.
2. 탐지 때는 값 전체로 종류를 정해 issuer_comparison.token_type에 남긴다(:func:`issuer_facts_for`).
3. 종류를 남기기 전의 탐지는 가린 값(앞 4글자)으로 한 종류만 맞을 때에만 정한다(:func:`hint_type`). OpenAI "sk-p…"처럼
   예전 키와 새 키가 같은 앞 글자를 쓰면 정하지 않는다.
"""

# 탐지기 유형 -> (앞 글자, 실제 유형) 순서대로. 실제 유형 None은 "탐지기 유형 그대로" — 그 앞 글자도 이 유형이 잡는다는 표시라
# 가린 값의 앞 글자가 둘 다에 맞으면 정하지 않는다. 앞 글자가 긴 것을 짧은 것보다 먼저 둔다
PREFIX_TYPES: dict[str, tuple[tuple[str, str | None], ...]] = {
    "GITHUB_TOKEN": (("github_pat_", "GITHUB_FINE_GRAINED_PAT"), ("ghp_", "GITHUB_CLASSIC_PAT"), ("gho_", "GITHUB_OAUTH_TOKEN"),
                     ("ghu_", "GITHUB_APP_USER_TOKEN"), ("ghs_", "GITHUB_APP_INSTALLATION_TOKEN"), ("ghr_", "GITHUB_REFRESH_TOKEN")),
    # Slack 메시지 후보 규칙(glpat-)은 파일 탐지(GITLAB_PERSONAL_ACCESS_TOKEN)와 같은 토큰
    "GITLAB_TOKEN": (("glpat-", "GITLAB_PERSONAL_ACCESS_TOKEN"),),
    # xoxe.xoxb-·xoxe.xoxp- 설정 access 토큰, xoxe- 설정 refresh 토큰
    "SLACK_OAUTH_TOKEN": (("xoxb-", "SLACK_BOT_TOKEN"), ("xoxp-", "SLACK_USER_TOKEN"),
                          ("xoxe.", "SLACK_CONFIG_ACCESS_TOKEN"), ("xoxe-", "SLACK_CONFIG_REFRESH_TOKEN")),
    # xoxa·xoxr 워크스페이스 앱 토큰, xoxs·xoxo는 레거시 토큰 그대로
    "SLACK_LEGACY_TOKEN": (("xoxa-", "SLACK_LEGACY_WORKSPACE_TOKEN"), ("xoxr-", "SLACK_LEGACY_WORKSPACE_TOKEN"),
                           ("xoxs-", None), ("xoxo-", None)),
    # 프로젝트·서비스 계정·관리자 키. 그 밖의 sk-는 예전 사용자 키(유형 그대로)
    "OPENAI_API_KEY": (("sk-proj-", "OPENAI_PROJECT_API_KEY"), ("sk-svcacct-", "OPENAI_SERVICE_ACCOUNT_KEY"),
                       ("sk-admin-", "OPENAI_ADMIN_KEY"), ("sk-", None)),
    "STRIPE_API_KEY": (("sk_", "STRIPE_SECRET_KEY"), ("rk_", "STRIPE_RESTRICTED_KEY")),
    # 키 ID 앞 글자: AKIA 장기 액세스 키, ASIA STS 임시 액세스 키. 키 쌍 탐지의 값은 시크릿이라 탐지 때는 정하지 않고
    # 가린 값(키 ID)으로만 정한다
    "AWS_ACCESS_KEY": (("AKIA", None), ("ASIA", "AWS_TEMPORARY_ACCESS_KEY")),
    "AWS_ACCESS_KEY_ID": (("AKIA", None), ("ASIA", "AWS_TEMPORARY_ACCESS_KEY_ID")),
}
# 탐지 때 값 전체로 정하는 유형(값이 곧 토큰인 것)
_VALUE_TYPES = tuple(code for code in PREFIX_TYPES if not code.startswith("AWS_"))
# mask_hint의 가림 문자
_DOT = "•"


def token_type(credential_type: str, value: str) -> str | None:
    """
    값 전체의 앞 글자로 아는 실제 유형

    Args:
        credential_type: 탐지기 유형 (예: 'GITHUB_TOKEN')
        value: 토큰 값 (메모리 안에서만 쓴다)

    Returns:
        str | None: 실제 유형 (예: 'GITHUB_CLASSIC_PAT'), 모르거나 탐지기 유형 그대로면 None
    """
    return next((code for prefix, code in PREFIX_TYPES.get(credential_type, ()) if value.startswith(prefix)), None)


def hint_type(credential_type: str, hint: str | None) -> str | None:
    """
    가린 값(앞 4글자)으로 한 종류만 맞을 때의 실제 유형

    Args:
        credential_type: 탐지기 유형
        hint: mask_hint로 가린 값 (예: 'ghp_••••2qR7')

    Returns:
        str | None: 실제 유형, 앞 글자가 없거나 둘 이상에 맞으면 None

    Examples:
        ('GITHUB_TOKEN', 'ghp_••••2qR7') -> 'GITHUB_CLASSIC_PAT'
        ('OPENAI_API_KEY', 'sk-p••••AbCd') -> None  # 프로젝트 키와 예전 키가 둘 다 sk-p로 시작할 수 있다
    """
    shown = (hint or "").split(_DOT, 1)[0] if _DOT in (hint or "") else ""
    if not shown:
        return None
    codes = {code for prefix, code in PREFIX_TYPES.get(credential_type, ()) if prefix.startswith(shown) or shown.startswith(prefix)}
    return codes.pop() if len(codes) == 1 else None


def issuer_facts_for(credential_type: str):
    """
    탐지 엔진의 issuer_comparison에 실제 유형(token_type)을 더하는 함수

    Args:
        credential_type: 탐지기 유형

    Returns:
        Callable: (facts, secret, match, key) -> None
    """
    def add(facts: dict, secret: bytes, match: bytes, key: bytes) -> None:
        found = token_type(credential_type, secret.decode("utf-8", "replace"))
        if found:
            facts["token_type"] = found

    return add


# 탐지 엔진이 유형마다 부르는 함수 (provider_detector_engine.ISSUER_FACTS에 더한다)
ISSUER_FACTS = {code: (issuer_facts_for(code),) for code in _VALUE_TYPES}

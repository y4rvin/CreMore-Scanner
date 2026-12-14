"""GitHub 수집 옵션의 입력 계약과 SaaS·클라우드 전용 조합 검사.

1. 저장소·사용자·키 지문의 형식과 중복을 검사한다.
2. 과거 Export 유형 이름을 현재 수집 이름으로 정규화한다.
3. GitHub가 아닌 SaaS·클라우드에 전용 옵션을 적용하지 못하게 한다.
"""

import re

GITHUB_EXPORT_TYPES = {"classic_pat": "classic_pat", "fine_grained_pat": "fine_grained_pat",
                       "oauth_app_user_token": "oauth_app_token", "github_app_user_token": "github_app_user_token",
                       "ssh_key": "ssh_key", "github_app_installation": "app_issuer", "federated_jti": "federated_jti"}


def github_allowlists(values, field_name):
    """
    GitHub 저장소(owner/name)·사용자 허용 목록의 형식과 중복(대소문자 무시) 검사

    Args:
        values: 허용 목록
        field_name: 검사할 필드 이름

    Returns:
        list[str]: 검사한 목록 그대로
    """
    login = r"[A-Za-z0-9][A-Za-z0-9-]{0,38}(?:_[A-Za-z0-9]{1,38})?"
    pattern = login + r"/[A-Za-z0-9_.-]{1,100}" if field_name == "github_repositories" else login
    if any(not re.fullmatch(pattern, value) or value.rsplit("/", 1)[-1] in {".", ".."} for value in values):
        raise ValueError("INVALID_GITHUB_ALLOWLIST")
    if len({value.casefold() for value in values}) != len(values):
        raise ValueError("DUPLICATE_GITHUB_ALLOWLIST")
    return values


def github_key_fingerprints(values):
    """
    GitHub App 키 지문(SHA-256 base64) 형식 검사, 중복 제거

    Args:
        values: 키 지문 목록

    Returns:
        list[str]: 중복을 뺀 지문
    """
    if any(not re.fullmatch(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=", value) for value in values):
        raise ValueError("GITHUB_APP_KEY_FINGERPRINT_INVALID")
    return list(dict.fromkeys(values))


def selected_github_inventory_types(values):
    """
    고른 GitHub 유형 (CreMore 이름). 처음 저장된 수집이 쓴 Export 이름은 CreMore 이름으로 읽는다

    Args:
        values: 고른 유형 이름

    Returns:
        list[str]: CreMore 이름으로 바꾸고 중복을 뺀 목록
    """
    allowed = {"fine_grained_pat", "classic_pat", "oauth_app_token", "github_app_user_token", "ssh_key",
               "deploy_key", "app_installation", "app_issuer", "federated_jti", "member_ssh_key",
               "member_signing_key"}
    values = [GITHUB_EXPORT_TYPES.get(value, value) for value in values]
    if any(value not in allowed for value in values):
        raise ValueError("GITHUB_INVENTORY_TYPE_INVALID")
    return list(dict.fromkeys(values))


def validate_provider_options(provider, options):
    """다른 SaaS·클라우드에서 GitHub 전용 옵션을 거절한다.

    Args:
        provider: 연결 SaaS·클라우드 식별자.
        options: 공개 메타데이터 모델이 이미 형식을 검사한 수집 옵션.

    Returns:
        None: 허용된 조합이면 정상 반환한다.

    Raises:
        ValueError: GitHub 전용 옵션을 다른 SaaS·클라우드에 지정한 경우.
    """
    if provider != "github" and (options.actions_run_days is not None
                                      or options.audit_scope != "both" or options.enterprise_only
                                      or not options.github_inventory or options.github_token_check
                                      or options.run_time_limit_minutes is not None
                                      or options.github_personal_account or options.github_repositories
                                      or options.github_users
                                      or options.mode == "personal"
                                       or options.github_app_key_fingerprints
                                       or options.github_inventory_types):
        raise ValueError("GITHUB_OPTIONS_NOT_SUPPORTED")

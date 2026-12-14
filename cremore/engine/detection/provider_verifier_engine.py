"""내장 SaaS·클라우드 검증기를 하위 registry에 등록한다.

1. AWS·GitHub 검증기와 요청 한 번으로 확인하는 서비스 검증기(Google·Azure·GitLab·Slack·Notion·연동 모듈이 없는 SaaS·
   Bedrock·Claude Platform on AWS·짝 값이 필요한 키)를 불러온다.
2. 동일 ID의 등록을 갱신해 반복 조립을 허용한다.
"""


def _modules():
    """검증기를 가진 모듈들 (함수 안에서 불러 탐지 엔진을 불러오는 때를 바꾸지 않는다)"""
    import cremore.engine.aws.detection.ai_key_verifier_engine as aws_ai
    import cremore.engine.aws.detection.ses_smtp_verifier_engine as aws_ses
    import cremore.engine.aws.detection.sts_verifier_engine as aws
    from cremore.engine.azure import key_verifier_engine as azure
    from cremore.engine.detection import company_host_verifier_engine as company
    from cremore.engine.detection import paired_verifier_engine as paired
    from cremore.engine.detection import saas_verifier_engine as saas
    from cremore.engine.detection import signed_value_verifier_engine as signed
    from cremore.engine.detection import ssh_key_verifier_engine as ssh_key
    from cremore.engine.gcp import api_key_verifier_engine as gcp
    from cremore.engine.github import token_verifier_engine as github
    from cremore.engine.gitlab import token_verifier_engine as gitlab
    from cremore.engine.notion import token_verifier_engine as notion
    from cremore.engine.slack import token_verifier_engine as slack

    return (aws, github, gcp, azure, gitlab, slack, notion, saas, aws_ai, paired, aws_ses, company, signed, ssh_key)


# 같은 토큰을 잡는 다른 규칙(기본 꺼진 내장 GitLab 규칙 등)은 이미 있는 검증기를 같이 쓴다: 규칙 → 그 검증기를 가진 규칙
SAME_VERIFIER = {
    "gitlab-feed-token-v1": "gitleaks-gitlab-feed-token-v1",
    "gitlab-session-cookie-v1": "gitleaks-gitlab-session-cookie-v1",
    "gitlab-feature-flags-client-token-v1": "gitleaks-gitlab-feature-flag-client-token-v1",
    "gitlab-oauth-app-secret-v1": "gitleaks-gitlab-oauth-app-secret-v1",
    "gitlab-ci-job-token-v1": "gitleaks-gitlab-cicd-job-token-v1",
    # JWT 모양이면 만료·서명(발급자 공개 키), 아니면 부르지 않는다
    "slack-message-jwt-v1": "gitleaks-jwt-v1",
    "gitlab-ci-job-jwt-v1": "gitleaks-jwt-v1",
    "gitlab-iam-oauth-jwt-v1": "gitleaks-jwt-v1",
    "slack-message-assignment-v1": "gitleaks-jwt-v1",
    # 일반 규칙(curl 머리글·일반 API 키·형식 없는 시크릿 이름표)도 값이 JWT일 때만
    "gitleaks-generic-api-key-v1": "gitleaks-jwt-v1",
    "idpw-secret-assignment-v1": "gitleaks-jwt-v1",
    # 접속 문자열의 DB 비밀번호(Slack 메시지)
    "slack-message-database-password-v1": "idpw-connection-uri-v1",
}


def load_default_verifiers() -> None:
    """내장 검증기를 등록 (여러 번 불러도 결과가 같다)"""
    from cremore.engine.detection.verifier_engine import register, verifier_for

    for module in _modules():
        module.register_all()
    for detector_id, source in SAME_VERIFIER.items():
        verifier = verifier_for(source)
        if verifier is not None:
            register(detector_id, verifier)
    # curl 머리글·Bearer 값은 JWT 확인 뒤 같은 curl 명령의 회사 주소 HEAD로 잇는다(company_host_verifier_engine.JwtOrCompanyHead)


def verification_services() -> dict[str, tuple[str, ...]]:
    """
    관리자가 고를 수 있는 확인 서비스와 그 서비스가 부르는 고정 호스트 (송신 허용 목록용, 등록 순서)

    Returns:
        dict[str, tuple[str, ...]]: 서비스 이름 → 호스트(중복 없이)
    """
    from cremore.config import AWS_STS_VERIFIER_HOST, GITHUB_PUBLIC_API_HOST

    services: dict[str, list[str]] = {"github": [GITHUB_PUBLIC_API_HOST], "aws": [AWS_STS_VERIFIER_HOST]}
    for module in _modules():
        for check in (*getattr(module, "CHECKS", ()), *getattr(module, "INTRUSIVE_CHECKS", ())):
            hosts = services.setdefault(check.service, [])
            hosts.extend(h for h in (*check.hosts, *check.regions) if h not in hosts)
    return {name: tuple(hosts) for name, hosts in services.items()}


def probed_services() -> frozenset[str]:
    """
    유효한 키로 권한·닿는 곳을 더 보는 서비스 (GitHub와 읽기 호출이 있는 서비스 검증기)

    Returns:
        frozenset[str]: 서비스 이름
    """
    return frozenset({"github"} | {check.service for module in _modules()
                                   for check in getattr(module, "CHECKS", ()) if check.probes})


# 탐지 룰의 "유효성 확인" 값: 확인한다, 로그인해서 확인이 켜져야, 유료 조회 허용이 켜져야, 회사 서버 주소가 있어야, 같은 파일에 짝이
# 있어야, 확인할 방법이 없다
SUPPORTED, LOGIN, BILLABLE, COMPANY_HOST, PAIR, UNSUPPORTED = (
    "SUPPORTED", "LOGIN", "BILLABLE", "COMPANY_HOST", "PAIR", "UNSUPPORTED")
# 확인이 어디로 가는지: 서비스(고정 호스트), 회사 서버, 값만으로(만료·체크섬·끝난 서비스), JWT 발급자 공개 키, SSH 서버
BY_SERVICE, BY_COMPANY, BY_VALUE, BY_JWT, BY_SSH = "SERVICE", "COMPANY", "VALUE", "JWT", "SSH"
_COMPANY_MODULE = "cremore.engine.detection.company_host_verifier_engine"
_PAIRED_MODULE = "cremore.engine.detection.paired_verifier_engine"
_VALUE_MODULE = "cremore.engine.detection.signed_value_verifier_engine"


def verification_support(detector_id: str) -> dict:
    """
    탐지 룰 하나의 유효성 확인 값(화면의 "유효성 확인" 열 — 켜고 끄는 단추는 없다)

    등록된 검증기의 모양으로 가른다: 없으면 미지원, 확인이 곧 로그인이면 로그인 필요, 과금이면 유료, 회사 서버 검증기면 회사
    서버 주소 필요, 짝 값 검증기(식별자 룰 포함)면 짝 필요, 나머지는 지원. 식별자 룰(키 ID만 잡는 룰 — 같은 파일의 비밀 값으로
    확인)은 identifier가 참이다

    Args:
        detector_id: 탐지 룰 ID

    Returns:
        dict: support(SUPPORTED·LOGIN·BILLABLE·COMPANY_HOST·PAIR·UNSUPPORTED)·identifier·by(SERVICE·COMPANY·VALUE·JWT·SSH, 미지원은
            "")·hosts(서비스 고정 호스트)

    Examples:
        verification_support("github-pat-v1")["support"] -> "SUPPORTED"
    """
    from cremore.engine.detection.paired_verifier_engine import (
        AwsPart,
        FromIdentifier,
        K8sTlsExpiry,
    )
    from cremore.engine.detection.saas_verifier_engine import RetiredService
    from cremore.engine.detection.service_check_engine import Fallback, ServiceCheck
    from cremore.engine.detection.verifier_engine import verifier_for

    verifier = verifier_for(detector_id)
    if verifier is None:
        return {"support": UNSUPPORTED, "identifier": False, "by": "", "hosts": []}
    identifier = isinstance(verifier, FromIdentifier) or (isinstance(verifier, AwsPart) and not verifier.secret_is_found)
    target = verifier._verifier() if isinstance(verifier, FromIdentifier) else verifier
    target = target.first if isinstance(target, Fallback) else target
    check = getattr(target, "check", None)
    check = check if isinstance(check, ServiceCheck) else None
    module = check.request.__module__ if check is not None else type(target).__module__
    hosts = list(dict.fromkeys((*check.hosts, *check.regions))) if check is not None else []
    by = (BY_COMPANY if module == _COMPANY_MODULE
          else BY_JWT if type(target).__name__ == "JwtCheck"
          else BY_SSH if type(target).__name__ == "SshKeyQuery"
          else BY_VALUE if module == _VALUE_MODULE or isinstance(target, RetiredService | K8sTlsExpiry)
          else BY_SERVICE)
    support = (LOGIN if getattr(verifier, "intrusive", False) else BILLABLE if getattr(verifier, "billable", False)
               else COMPANY_HOST if by == BY_COMPANY
               else PAIR if identifier or module == _PAIRED_MODULE and not isinstance(target, K8sTlsExpiry)
               else SUPPORTED)
    return {"support": support, "identifier": identifier, "by": by, "hosts": hosts}

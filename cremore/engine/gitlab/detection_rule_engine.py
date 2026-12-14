"""
GitLab 토큰 탐지 규칙(내장 규칙 목록에 더하는 정의)

1. GitLab이 문서·소스에 밝힌 토큰 앞머리(glpat-·glrt-·gldt-·glagent- 등)와 앞머리 없는 옛 토큰의 이름표 문맥을 찾는다
2. 일치는 패턴 후보일 뿐이다. 체크섬·서명·현재 유효성은 보지 않고, 길이 상한은 문서의 고정 길이가 아니라 검사 예산이다
3. 공유 규칙 목록(cremore.engine.detection.rule_catalog_engine)은 등록 표(provider_detector_engine)로만 이 모듈에 닿는다.
   이 모듈은 규칙을 만들 때만 규칙 목록의 도우미를 불러온다(규칙 목록이 이 모듈을 불러오는 중이라 맨 위에서 부르면 순환한다)
한계: 원본(CreMore)의 연결 인스턴스 문맥 판정(회사 GitLab 주소·사용자 지정 앞머리·작업 JWT 발급자 확인)은 옮기지 않았다.
그 문맥에 기대던 규칙(사용자 지정 앞머리 PAT·작업 JWT·IAM OAuth 토큰)은 모양만 보고 기본으로 꺼 둔다
"""

from __future__ import annotations

from dataclasses import replace

from cremore.engine.detection.detection_model import Definition, PatternDef, PatternRole

_BOUNDARY = r"[^A-Za-z0-9_-]"
# 앞머리 없는 옛 토큰 규칙이 받지 않는 값: 앞머리가 있는 토큰(그 규칙이 따로 잡는다)과 JWT
_KNOWN_PREFIXES = (b"glpat-", b"glrt-", b"glrtr-", b"glptt-", b"glcbt-", b"gldt-", b"glagent-")
# 끝이 늘 같은 마침표 줄임(예: "glpat-…20자." 뒤의 문장 끝)만 20자 옛 토큰 뒤에 올 수 있다
_PROSE_ENDING = r"(?:\.(?:[A-Za-z0-9]{1,8}|[A-Za-z0-9]{10,512})|\.{2,})(?:$|[^A-Za-z0-9_.-])"
_TAIL = r"(?:$|[^A-Za-z0-9_.-]|\.(?:$|[^A-Za-z0-9_.-]))"


def legacy_value(secret: bytes) -> bool:
    """
    앞머리 없는 옛 토큰 후보인지(앞머리가 있는 토큰·JWT는 그 규칙의 몫이라 받지 않는다)

    Args:
        secret: 일치한 값

    Returns:
        bool: 옛 토큰 후보면 True
    """
    return not secret.startswith(_KNOWN_PREFIXES) and not secret.startswith(b"eyJ")


def _with_legacy_ending(definition: Definition, prefix: str) -> Definition:
    """20자 옛 몸통 뒤에 문장 끝 마침표가 붙은 경우의 표현식을 더함(그 밖의 점 찍힌 문자열은 자르지 않는다)"""
    legacy = PatternDef(role=PatternRole.SECRET,
                        expr=rf"(?:^|{_BOUNDARY})(?P<secret>{prefix}[A-Za-z0-9_-]{{20}})" + _PROSE_ENDING,
                        secret_group="secret", fingerprint_groups=("secret",))
    return replace(definition, patterns=definition.patterns + (legacy,))


def definitions() -> list[Definition]:
    """
    GitLab 규칙 21개(규칙 목록이 시도하는 순서)

    Returns:
        list[Definition]: 기본으로 켠 것 7개, 끈 것 14개
    """
    from cremore.engine.detection.rule_catalog_engine import prefix_detector, regex_detector

    routable = r"[A-Za-z0-9_-]{27,512}(?:\.[0-9a-z]{2})?\.[0-9a-z]{9}"
    return [
        _with_legacy_ending(regex_detector(
            "gitlab-pat-v1", "GitLab personal access token", "gitlab", "GITLAB_PERSONAL_ACCESS_TOKEN", ("glpat-",),
            rf"(?:^|{_BOUNDARY})(?P<secret>glpat-(?:[A-Za-z0-9_-]{{20}}|{routable})){_TAIL}",
            "https://gitlab.com/gitlab-org/gitlab/-/blob/master/app/models/personal_access_token.rb",
            description="Legacy 20-character PAT or complete routable payload and checksum suffix. "
                        "Body bounds are a scan budget; detection does not validate the checksum or token.",
        ), "glpat-"),
        _with_legacy_ending(regex_detector(
            "gitlab-runner-token-v1", "GitLab runner authentication token", "gitlab", "GITLAB_RUNNER_TOKEN", ("glrt-",),
            rf"(?:^|{_BOUNDARY})(?P<secret>glrt-(?:(?:t[1-3]_)?[A-Za-z0-9_-]{{20}}|{routable})){_TAIL}",
            "https://gitlab.com/gitlab-org/gitlab/-/blob/master/app/models/ci/runner.rb",
            description="Legacy runner authentication token, optional partition prefix, or complete routable token. "
                        "Captures the entire value without asserting checksum or current validity.",
            default_enabled=False,
        ), "glrt-"),
        prefix_detector(
            "gitlab-pipeline-trigger-token-v1", "GitLab pipeline trigger token", "gitlab",
            "GITLAB_PIPELINE_TRIGGER_TOKEN", ("glptt-",), r"glptt-[0-9a-f]{40}",
            "https://docs.gitlab.com/ci/triggers/",
        ),
        prefix_detector(
            "gitlab-feed-token-v1", "GitLab feed token", "gitlab", "GITLAB_FEED_TOKEN",
            ("glft-",), r"glft-[A-Za-z0-9_-]{20}",
            "https://docs.gitlab.com/ee/security/token_overview.html", default_enabled=False,
        ),
        prefix_detector(
            "gitlab-oauth-app-secret-v1", "GitLab OAuth application secret", "gitlab", "GITLAB_OAUTH_SECRET",
            ("gloas-",), r"gloas-[A-Za-z0-9_-]{64}",
            "https://docs.gitlab.com/ee/security/token_overview.html", default_enabled=False,
        ),
        _with_legacy_ending(regex_detector(
            "gitlab-deploy-token-v1", "GitLab deploy token", "gitlab", "GITLAB_DEPLOY_TOKEN", ("gldt-",),
            rf"(?:^|{_BOUNDARY})(?P<secret>gldt-[A-Za-z0-9_-]{{20,512}}(?:(?:\.[0-9a-z]{{2}})?\.[0-9a-z]{{9}})?){_TAIL}",
            "https://gitlab.com/gitlab-org/gitlab/-/blob/master/app/models/deploy_token.rb",
            description="Documented deploy-token prefix with bounded friendly-token body, or the full routable token "
                        "(payload, version, length and checksum suffix). Only 20-character legacy tokens may precede a "
                        "single prose suffix or ellipsis; other dotted strings are not truncated.",
        ), "gldt-"),
        _with_legacy_ending(regex_detector(
            "gitlab-kubernetes-agent-token-v1", "GitLab Kubernetes agent token", "gitlab",
            "GITLAB_KUBERNETES_AGENT_TOKEN", ("glagent-",),
            rf"(?:^|{_BOUNDARY})(?P<secret>glagent-[A-Za-z0-9_-]{{20,512}}(?:(?:\.[0-9a-z]{{2}})?\.[0-9a-z]{{9}})?){_TAIL}",
            "https://gitlab.com/gitlab-org/gitlab/-/blob/master/app/models/clusters/agent_token.rb",
            description="Legacy cluster-agent token or full routable payload and checksum suffix. "
                        "Body bounds are a scan budget, not a validity check.",
        ), "glagent-"),
        prefix_detector(
            "gitlab-error-tracking-token-v1", "GitLab error tracking client key", "gitlab",
            "GITLAB_ERROR_TRACKING_TOKEN", ("glet_",), r"glet_[0-9a-f]{32}",
            "https://docs.gitlab.com/api/error_tracking/#list-all-project-client-keys",
            description="An integrated error tracking ingestion client key (public_key in the API). "
                        "It is not an asymmetric public key or proof of general GitLab API access.",
        ),
        regex_detector(
            "gitlab-registration-runner-token-v1", "GitLab registration-created runner authentication token",
            "gitlab", "GITLAB_RUNNER_TOKEN", ("glrtr-",),
            r"(?:^|[^A-Za-z0-9_.-])(?P<secret>glrtr-[A-Za-z0-9_-]{20,512}"
            r"(?:\.[0-9a-z]{2}\.[0-9a-z]{9})?)(?:$|[^A-Za-z0-9_.-])",
            "https://gitlab.com/gitlab-org/gitlab/-/blob/master/app/models/ci/runner.rb",
            description="Runner authentication token created via registration, not a registration token. "
                        "Includes routable bodies; bounds are a scan budget, not a validity check.",
            default_enabled=False,
        ),
        prefix_detector(
            "gitlab-ci-job-token-v1", "GitLab CI/CD job token", "gitlab", "GITLAB_CI_JOB_TOKEN",
            ("glcbt-",), r"glcbt-[A-Za-z0-9_-]{20,512}",
            "https://gitlab.com/gitlab-org/gitlab/-/blob/master/app/models/ci/build.rb",
            description="Documented legacy job-token prefix, including partition prefixes. "
                        "Bounded matching does not validate a job or cover JWT job tokens.",
            default_enabled=False,
        ),
        prefix_detector(
            "gitlab-incoming-mail-token-v1", "GitLab incoming mail token", "gitlab", "GITLAB_INCOMING_MAIL_TOKEN",
            ("glimt-",), r"glimt-[0-9a-z]{20,25}",
            "https://gitlab.com/gitlab-org/gitlab/-/blob/master/app/models/user.rb",
            description="Incoming mail token: GitLab encodes 16 random bytes as an unpadded base36 integer. "
                        "Detection does not establish mail access or current validity.",
            default_enabled=False,
        ),
        regex_detector(
            "gitlab-workspace-token-v1", "GitLab workspace token", "gitlab", "GITLAB_WORKSPACE_TOKEN", ("glwt-",),
            r"(?:^|[^A-Za-z0-9_.-])(?P<secret>glwt-[A-Za-z0-9_-]{20,512}"
            r"\.[0-9a-z]{2}\.[0-9a-z]{9})(?:$|[^A-Za-z0-9_.-])",
            "https://gitlab.com/gitlab-org/gitlab/-/blob/master/ee/app/models/remote_development/workspace_token.rb",
            description="Workspace routable token (18.2+): URL-safe payload, version, length and checksum. "
                        "Scan bounds do not verify the checksum.",
            default_enabled=False,
        ),
        prefix_detector(
            "gitlab-scim-token-v1", "GitLab SCIM access token", "gitlab", "GITLAB_SCIM_TOKEN",
            ("glsoat-",), r"glsoat-[A-Za-z0-9_-]{20,512}",
            "https://gitlab.com/gitlab-org/gitlab/-/blob/master/ee/app/models/scim_oauth_access_token.rb",
            description="Documented SCIM prefix with a bounded friendly-token body. "
                        "Bounds do not establish a fixed provider length or current validity.",
            default_enabled=False,
        ),
        prefix_detector(
            "gitlab-feature-flags-client-token-v1", "GitLab feature flags client token", "gitlab",
            "GITLAB_FEATURE_FLAGS_CLIENT_TOKEN", ("glffct-",), r"glffct-[A-Za-z0-9_-]{20,512}",
            "https://gitlab.com/gitlab-org/gitlab/-/blob/master/app/models/operations/feature_flags_client.rb",
            description="Documented feature-flags client prefix with bounded friendly-token body. "
                        "Client configuration identity is not token-generation identity.",
            default_enabled=False,
        ),
        regex_detector(
            "gitlab-custom-prefix-pat-v1", "GitLab access token (loose body)", "gitlab",
            "GITLAB_PERSONAL_ACCESS_TOKEN", ("glpat-",),
            r"(?:^|[^A-Za-z0-9_.-])(?P<secret>glpat-[A-Za-z0-9_-]{8,512}(?:\.[A-Za-z0-9_-]{1,64}){0,2})"
            r"(?:$|[^A-Za-z0-9_.-])",
            "https://docs.gitlab.com/api/settings/",
            description="A glpat- value whose body need not fit the documented legacy or routable forms. "
                        "The instance's own prefix setting is not read; this is a candidate only.",
            match_strategy="bounded prefix body", confidence="medium", default_enabled=False,
        ),
        regex_detector(
            "gitlab-legacy-runner-registration-token-v1", "GitLab legacy runner registration token", "gitlab",
            "GITLAB_RUNNER_REGISTRATION_TOKEN", ("registration-token", "registration_token", "runners_token"),
            r"(?:^|[^A-Za-z0-9_-])(?:--registration-token(?:[ \t]{1,16}|=[ \t]{0,16})|"
            r"(?i:(?:gitlab[_-])?(?:(?:project|group)[_-])?registration[_-]token|runners_token)"
            r"""["']?[ \t]{0,16}[:=][ \t]{0,16})["']?(?P<secret>[A-Za-z0-9_-]{8,512})"""
            r"""(?:$|["'\s,;}\]])""",
            "https://docs.gitlab.com/runner/register/",
            description="Legacy value in an explicit registration argument or label. Known runner authentication "
                        "prefixes are excluded; bounds are a scan budget.",
            match_strategy="explicit registration context", confidence="medium", validate=legacy_value,
        ),
        regex_detector(
            "gitlab-legacy-pipeline-trigger-token-v1", "GitLab legacy pipeline trigger token", "gitlab",
            "GITLAB_PIPELINE_TRIGGER_TOKEN", ("trigger",),
            r"(?:/api/v4/projects/[A-Za-z0-9_%.-]{1,256}/(?:ref/[A-Za-z0-9_%.-]{1,256}/)?"
            r"trigger/pipeline\?token=|(?:^|[^A-Za-z0-9_-])"
            r"(?i:(?:(?:gitlab|my)[_-])?(?:pipeline[_-])?trigger[_-]token)"
            r"""["']?[ \t]{0,16}[:=][ \t]{0,16}["']?)(?P<secret>[A-Za-z0-9_-]{8,512})"""
            r"""(?:$|["'\s&,;}\]])""",
            "https://docs.gitlab.com/ci/triggers/",
            description="Prefix-less trigger token in a trigger API query or explicit label. "
                        "Known job and prefixed tokens are excluded; context is not issuance proof.",
            match_strategy="explicit trigger context", confidence="medium", validate=legacy_value,
        ),
        regex_detector(
            "gitlab-ci-job-jwt-v1", "GitLab JWT CI/CD job token", "gitlab", "GITLAB_CI_JOB_TOKEN", ("glcbt-",),
            r"(?:^|[^A-Za-z0-9_.-])(?P<secret>glcbt-[A-Za-z0-9_-]{1,1000}\.(?:"
            + "|".join(r"[A-Za-z0-9_-]{1000}" * blocks + r"[A-Za-z0-9_-]{1,1000}" for blocks in range(6))
            + r")\.[A-Za-z0-9_-]{32,1000})(?:$|[^A-Za-z0-9_.-])",
            "https://docs.gitlab.com/development/authentication/",
            description="glcbt-prefixed three-part JWT shape. Structure only: the issuer, claims and signature "
                        "are not checked.",
            match_strategy="prefixed JWT shape", confidence="medium", default_enabled=False,
        ),
        regex_detector(
            "gitlab-session-cookie-v1", "GitLab session cookie", "gitlab", "GITLAB_SESSION_COOKIE",
            ("_gitlab_session",),
            r"""(?:^|[^A-Za-z0-9_])_gitlab_session["']?[ \t]{0,16}[:=][ \t]{0,16}["']?"""
            r"(?P<secret>[A-Za-z0-9_%-]{16,1000}[A-Za-z0-9_%-]{0,24})"
            r"""(?:$|["'\s,;}\]])""",
            "https://docs.gitlab.com/user/profile/#cookies-used-for-sign-in",
            description="Value of the documented _gitlab_session cookie. "
                        "Captures the value only; bounds are a scan budget, not an asserted cookie format.",
            match_strategy="explicit cookie name", confidence="medium", default_enabled=False,
        ),
        regex_detector(
            "gitlab-iam-oauth-jwt-v1", "GitLab IAM OAuth token", "gitlab", "GITLAB_IAM_OAUTH_TOKEN", ("gliamat-",),
            r"(?:^|[^A-Za-z0-9_.-])(?P<secret>gliamat-" + r"(?:[A-Za-z0-9_.-]{1000})?" * 8
            + r"[A-Za-z0-9_.-]{1,1000})(?:$|[^A-Za-z0-9_.-])",
            "https://gitlab.com/gitlab-org/gitlab/-/blob/v19.4.2-ee/lib/authn/tokens/iam_oauth_token.rb",
            description="gliamat-prefixed token body. Structure only: the issuer, audience and signature are not checked.",
            match_strategy="documented prefix and bounded body", confidence="medium", default_enabled=False,
        ),
        regex_detector(
            "gitlab-legacy-ci-job-token-v1", "GitLab CI job token", "gitlab", "GITLAB_CI_JOB_TOKEN",
            ("ci_job_token", "ci-job-token"),
            r"(?:^|[^A-Za-z0-9_-])(?i:(?:gitlab[_-])?ci[_-]job[_-]token)"
            r"""["']?[ \t]{0,16}[:=][ \t]{0,16}["']?(?P<secret>[A-Za-z0-9_-]{20,255})(?:$|["'\s,;}\]])""",
            "https://docs.gitlab.com/ci/jobs/ci_job_token/",
            description="Value under an explicit CI job token label; a candidate, not a live job.",
            match_strategy="explicit job token label", confidence="medium", validate=legacy_value,
            default_enabled=False,
        ),
    ]

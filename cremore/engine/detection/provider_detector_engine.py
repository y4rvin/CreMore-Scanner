"""
내장 SaaS·클라우드 탐지 모듈(AWS·GitHub·GitLab·GCP·Azure)의 등록: 공유 탐지 코드(규칙 목록·탐지 엔진)는 이 표로만 SaaS·클라우드 모듈에 닿는다

1. 규칙 목록(rule_catalog_engine)은 SaaS·클라우드 모듈의 표현식 조각·검증 함수와 SaaS·클라우드가 통째로 내는 규칙(RULE_DEFINITIONS)을,
   탐지 엔진(detection_engine)은 세션 묶기·발급자 비교 재료·문맥 보기·중복 결과 버리기(SHADOWS)를 읽는다
2. 규칙 ID나 자격증명 종류에 따라 하는 SaaS·클라우드 일은 아래 표에 함수로 적는다. 탐지 엔진은 그 표를 찾아 부르기만 한다
3. 검증 함수는 SaaS·클라우드 모듈에 그대로 있다. detection_digest에는 검증 함수의 모듈·이름이 들어가므로 옮기면 스캔 캐시가 바뀐다
한계: 탐지 엔진에 남은 SaaS·클라우드 분기는 세 가지다. AWS 액세스 키 세 조각(ID·비밀·세션 토큰)의 경계 검사·쌍 묶기·줄 가림·
구성요소 지문, GitHub 문맥 규칙(github_passive.RULES)의 값 꺼내기, GitHub 검증기에 넘기는 github_host 문맥. 앞의 둘은
후보 일치·가림·중복 판정 단계마다 끼어 있어 표로 빼면 한 SaaS·클라우드만 쓰는 끼움 자리가 단계마다 생긴다. 규칙 목록은 규칙
정의 자체(순서가 곧 엔진이 시도하는 순서)라 공유 파일에 남는다. SaaS·클라우드를 더하면 아래 표에 함수를 적고, 그 SaaS·클라우드가
이런 단계별 처리를 원하면 그때 끼움 자리를 만든다
"""

from cremore.engine.aws.detection import bedrock_token_engine as aws_bedrock
from cremore.engine.aws.detection import codecommit_credential_engine as aws_codecommit
from cremore.engine.aws.detection import service_context_engine as aws_service_context
from cremore.engine.aws.detection import sigv4_token_checker as aws_sigv4
from cremore.engine.aws.detection import sts_session_engine as aws_sts_session
from cremore.engine.azure import detection_rule_engine as azure_rules
from cremore.engine.detection import pair_context_engine as pair_context
from cremore.engine.detection import x_key_engine as x_key
from cremore.engine.detection.token_type_engine import ISSUER_FACTS as TOKEN_TYPE_FACTS
from cremore.engine.gcp import detection_rule_engine as gcp_rules
from cremore.engine.github import passive_detection_engine as github_passive
from cremore.engine.github import token_digest_engine as github_token_digest
from cremore.engine.gitlab import detection_rule_engine as gitlab_rules

# SaaS·클라우드가 통째로 내는 규칙 목록을 만드는 함수들: 규칙 목록 끝에 이 순서로 붙는다
RULE_DEFINITIONS = (gitlab_rules.definitions, gcp_rules.definitions, azure_rules.definitions)

# 자격증명 종류 또는 규칙 ID -> issuer_comparison에 사실을 더하는 함수들 (facts, secret, match, key).
# 탐지 엔진은 종류의 함수를 먼저, 규칙 ID의 함수를 다음에 부른다. 키 순서는 예전 분기 순서다
ISSUER_FACTS = {
    "GITHUB_TOKEN": (github_token_digest.issuer_facts,),
    "github-installation-token-stateless-v1": (github_passive.installation_issuer_facts,),
    "aws-codecommit-password-v1": (aws_codecommit.issuer_facts,),
    "aws-keyspaces-password-v1": (aws_codecommit.issuer_facts,),
    "AWS_BEDROCK_SHORT_TERM_API_KEY": (aws_bedrock.short_term_issuer_facts,),
    "AWS_CLAUDE_PLATFORM_SHORT_TERM_API_KEY": (aws_sigv4.claude_issuer_facts,),
    "AWS_RDS_AUTH_TOKEN": (aws_sigv4.rds_issuer_facts,),
    "AWS_S3_PRESIGNED_URL": (aws_sigv4.s3_issuer_facts,),
    "AWS_EKS_AUTH_TOKEN": (aws_sigv4.eks_issuer_facts,),
    "AWS_BEDROCK_API_KEY": (aws_bedrock.long_term_issuer_facts,),
    "AWS_AMAZON_BEDROCK_API_KEY_LONG_LIVED": (aws_bedrock.long_term_issuer_facts,),
    "AWS_CLOUDWATCH_LOGS_API_KEY": (aws_bedrock.cloudwatch_issuer_facts,),
    gcp_rules.CREDENTIAL_TYPE: (gcp_rules.issuer_facts,),
}
# 값 앞 글자로 아는 실제 토큰 종류(issuer_comparison.token_type): 유형마다 위 함수 뒤에 덧붙인다
ISSUER_FACTS.update({code: ISSUER_FACTS.get(code, ()) + functions for code, functions in TOKEN_TYPE_FACTS.items()})
# 자격증명 종류 -> (버릴 결과의 종류, 같은 키를 그 종류가 다른 표기로 낸 지문을 만드는 함수 (secret, key)): 같은 객체에서
# 이 종류의 결과와 지문(또는 그 표기의 지문)이 같은 그 종류의 결과를 버린다
SHADOWS = {gcp_rules.CREDENTIAL_TYPE: ("PRIVATE_KEY", gcp_rules.escaped_fingerprint)}
# 규칙 ID -> (issuer_comparison 키, 합치는 함수): 같은 지문의 모든 탐지·보기에서 모은 그 키의 값을 결과를 닫을 때 합친다
ISSUER_MERGES = {
    "aws-codecommit-password-v1": ("codecommit", aws_codecommit.combine),
    "aws-keyspaces-password-v1": ("codecommit", aws_codecommit.combine),
}
def _merged(*readers):
    """검증 문맥을 읽는 함수 여럿의 결과를 합친 함수"""
    return lambda view, start, end, secret: {name: value for read in readers for name, value in read(view, start, end, secret).items()}


# 자격증명 종류 -> 검증 문맥에 더할 값을 일치 주변에서 읽는 함수 (view, start, end, secret)
VERIFY_CONTEXTS = {"AWS_SSO_ACCESS_TOKEN": aws_service_context.sso_context,
                   "AWS_SSO_REFRESH_TOKEN": aws_service_context.sso_refresh_context,
                   azure_rules.CREDENTIAL_TYPE: azure_rules.region_context,
                   # Bedrock 장기 키·Claude Platform on AWS 키: 키 옆의 지역·워크스페이스 ID
                   **dict.fromkeys(("AWS_BEDROCK_API_KEY", "AWS_AMAZON_BEDROCK_API_KEY_LONG_LIVED",
                                    "AWS_CLAUDE_PLATFORM_API_KEY", "AWS_CLAUDE_PLATFORM_SHORT_TERM_API_KEY"),
                                   aws_service_context.ai_key_context),
                   # X 사용자 토큰: 키 옆의 짝 값 세 개(서명에 쓴다)
                   "TWITTER_ACCESS_TOKEN": x_key.user_context,
                   # 짝 값이 있어야 부를 수 있는 키: 키 옆의 짝(앱 ID·키 ID·이메일·지역 등)
                   **pair_context.CONTEXTS,
                   # 짝과 같은 객체의 만료 칸(SSO 클라이언트 등록 만료, Cafe24 접근 토큰 만료)을 함께
                   "AWS_SSO_CLIENT_SECRET": _merged(pair_context.CONTEXTS["AWS_SSO_CLIENT_SECRET"],
                                                    aws_service_context.sso_client_context),
                   "CAFE24_ACCESS_TOKEN": _merged(pair_context.CONTEXTS["CAFE24_ACCESS_TOKEN"], pair_context.cafe24_token_context)}
# 규칙 ID -> (보기 이름, 원문에서 디코딩 보기를 만드는 함수): 그 규칙이 엔진에 있을 때만 보기를 더한다
EXTRA_VIEWS = {"aws-appsync-event-api-key-v1": ("aws-appsync-event-header", aws_service_context.event_header_views)}

__all__ = ("EXTRA_VIEWS", "ISSUER_FACTS", "ISSUER_MERGES", "RULE_DEFINITIONS", "SHADOWS", "VERIFY_CONTEXTS",
           "aws_service_context", "aws_sigv4", "aws_sts_session", "github_passive")

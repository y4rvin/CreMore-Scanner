"""Slack 스레드 경고 구성.

1. 정제된 탐지 유형·등급으로 위험 이유와 조치 방법을 고른다.
2. 원문·작성자 텍스트·지문 없이 제목·필드·조치가 구분된 경고 카드를 만든다.
"""

from cremore.config import SLACK_CLIENT_URL, SLACK_DLP_CONSOLE_PATH, SLACK_DLP_MAX_WARNING_ITEMS
from cremore.engine.detection.korean_platform_rule_engine import (
    IDENTIFIER_TYPES,
    PUBLIC_CLIENT_TYPES,
)
from cremore.engine.slack import message_card_engine as card

_TYPE_NAMES = {"SLACK_OAUTH_TOKEN": "Slack OAuth token", "SLACK_APP_TOKEN": "Slack app-level token",
               "SLACK_WORKFLOW_TOKEN": "Slack workflow token", "SLACK_LEGACY_TOKEN": "Slack legacy token", "SLACK_SESSION_TOKEN": "Slack browser session token",
               "AWS_ACCESS_KEY": "AWS access key", "GITHUB_TOKEN": "GitHub token", "PRIVATE_KEY": "Private key",
               "OPENAI_API_KEY": "OpenAI API key", "GOOGLE_API_KEY": "Google API key",
               "GITLAB_TOKEN": "GitLab token", "NPM_TOKEN": "npm token", "STRIPE_API_KEY": "Stripe API key",
               "SENDGRID_API_KEY": "SendGrid API key", "TELEGRAM_BOT_TOKEN": "Telegram bot token",
               "JWT": "JWT", "BEARER_TOKEN": "Bearer token", "GENERIC_SECRET": "Secret (candidate)",
               "DATABASE_PASSWORD": "Database password", "GENERIC_PASSWORD": "Password (candidate)",
               "DB_CONNECTION_STRING": "Connection string (with password)",
               "DOCUMENT_PASSWORD": "Password in document (candidate)",
               "TOSS_PAYMENTS_SECRET_KEY": "Toss Payments secret key", "TOSS_PAYMENTS_CLIENT_KEY": "Toss Payments client key (public)",
               "NCP_IAM_ACCESS_KEY_ID": "NCP IAM access key ID", "NCP_IAM_SECRET_KEY": "NCP IAM secret key",
               "NHN_CLOUD_APPKEY": "NHN Cloud Appkey", "NHN_CLOUD_SECRET_KEY": "NHN Cloud SecretKey",
               "PORTONE_API_SECRET": "PortOne API secret", "PORTONE_WEBHOOK_SECRET": "PortOne webhook secret",
               "PORTONE_V1_API_KEY": "PortOne V1 API key ID", "PORTONE_V1_API_SECRET": "PortOne V1 API secret",
               "SOLAPI_API_KEY": "SOLAPI API key ID", "SOLAPI_API_SECRET": "SOLAPI API secret",
               "CHANNEL_TALK_ACCESS_KEY": "Channel Talk access key ID", "CHANNEL_TALK_ACCESS_SECRET": "Channel Talk access secret",
               "NAVER_CLIENT_ID": "NAVER Developers client ID", "NAVER_CLIENT_SECRET": "NAVER Developers client secret",
               "NAVER_CLOUD_API_KEY": "NCP API Gateway key", "NAVER_MAPS_CLIENT_ID": "NAVER Maps client ID (public)",
               "KAKAO_API_KEY": "Kakao REST API or admin key", "KAKAO_APP_KEY": "Kakao app key (public)",
               "KAKAO_ADMIN_KEY": "Kakao admin key", "KAKAO_OAUTH_CLIENT_SECRET": "Kakao OAuth client secret",
               "CAFE24_CLIENT_SECRET": "Cafe24 client secret", "CAFE24_ACCESS_TOKEN": "Cafe24 access token",
               "CAFE24_REFRESH_TOKEN": "Cafe24 refresh token", "SENDBIRD_API_TOKEN": "Sendbird Platform API token"}
_PROVIDER_NAMES = (("aws", "AWS"), ("github", "GitHub"), ("slack", "Slack"), ("openai", "OpenAI"),
                   ("google", "Google"), ("gitlab", "GitLab"), ("npm", "npm"), ("stripe", "Stripe"),
                   ("sendgrid", "SendGrid"), ("telegram", "Telegram"), ("database", "Database"),
                   ("generic", "SaaS·클라우드 미확인"), ("custom", "사용자 규칙"),
                   ("tosspayments", "토스페이먼츠"), ("naver_cloud", "NAVER Cloud"), ("naver", "NAVER"),
                   ("nhn_cloud", "NHN Cloud"), ("portone", "포트원"), ("solapi", "SOLAPI"),
                   ("channel_talk", "채널톡"), ("kakao", "Kakao"), ("cafe24", "카페24"), ("sendbird", "Sendbird"))
_ADDITIONAL_RISKS = {
    "openai": "OpenAI API 키는 권한에 따라 API 과금이나 프로젝트 리소스 접근에 악용될 수 있습니다.",
    "google": "Google API 키는 허용 API와 제한 설정에 따라 API 남용·과금에 악용될 수 있습니다.",
    "gitlab": "GitLab 토큰은 허용 범위에 따라 프로젝트·코드·파이프라인에 접근할 수 있습니다.",
    "npm": "npm 토큰에 게시 권한이 있다면 패키지 변조·악성 버전 배포에 악용될 수 있습니다.",
    "stripe": "Stripe 비밀·제한 키는 허용된 결제·고객 데이터 작업에 악용될 수 있습니다.",
    "sendgrid": "SendGrid 키에 발송 권한이 있다면 스팸·피싱 메일 발송에 악용될 수 있습니다.",
    "telegram": "Telegram 봇 토큰은 해당 봇의 제어와 접근 가능한 대화 처리에 악용될 수 있습니다.",
    "database": "연결 URI의 비밀번호는 접근 가능한 데이터베이스의 조회·변경에 악용될 수 있습니다.",
}
_GRADES = {"CRITICAL": "🔴 심각 · CRITICAL", "HIGH": "🟠 높음 · HIGH", "MEDIUM": "🟡 보통 · MEDIUM",
           "LOW": "🔵 낮음 · LOW", "INFO": "정보 · INFO", "UNKNOWN": "미확인"}


def warning_message(row, console_url=None):
    """사용자 본문을 인용하지 않는 고정 경고 템플릿을 구성한다.

    Args:
        row: 정제된 탐지·채널·스레드·Finding 메타데이터.
        console_url: 설치의 콘솔 주소. 없으면 기존처럼 Finding ID만 표시한다.

    Returns:
        dict: 게시·갱신용 Block Kit 카드와 접근성 대체 본문. 네트워크 호출이나 저장은 하지 않는다.
    """
    observations = row["detections"]
    identifier_types = IDENTIFIER_TYPES | PUBLIC_CLIENT_TYPES
    secrets = [item for item in observations if item["credential_type"] not in identifier_types]
    identifiers = [item for item in observations if item["credential_type"] in identifier_types]
    providers = {item.get("provider") for item in secrets}
    risks = []
    if "aws" in providers:
        risks.append("AWS 자격증명은 권한에 따라 클라우드 데이터 접근·리소스 변경·비용 발생에 악용될 수 있습니다.")
    if "github" in providers:
        risks.append("GitHub 토큰·개인키는 권한에 따라 비공개 코드 접근이나 저장소 변경에 악용될 수 있습니다.")
    if "slack" in providers:
        risks.append("Slack 토큰은 부여된 권한에 따라 메시지·워크스페이스 정보 접근 또는 봇 사칭에 악용될 수 있습니다.")
    risks.extend(reason for provider, reason in _ADDITIONAL_RISKS.items() if provider in providers)
    if not risks and secrets:
        risks.append("인증 정보가 노출되면 해당 계정의 권한으로 데이터 접근·변경에 악용될 수 있습니다.")
    if identifiers:
        risks.append("공개 클라이언트 키·식별자만으로 서버 비밀키 노출이나 인증 가능 여부를 단정하지 않습니다. "
                     "연관된 비밀값과 허용 도메인·앱 제한을 확인하세요.")
    actions = ("1. 서버 비밀값이 실제로 노출됐다면 발급 서비스에서 회수·재발급하고 연결된 서비스를 갱신하세요.\n"
               "2. 노출 메시지를 수정·삭제하고 사용·감사 로그를 확인하세요.\n"
               "3. 합성 값이나 오탐이면 CreMore에서 검토하세요.") if secrets else (
               "1. 공개 클라이언트 키인지 식별자인지 확인하고 연관된 서버 비밀값의 노출 여부를 검토하세요.\n"
               "2. 공개용 키의 허용 도메인·앱 제한을 확인하세요. 식별자만으로 비밀키 폐기를 권고하지 않습니다.\n"
               "3. 불필요한 노출 위치를 정리하고 합성 값이나 오탐이면 CreMore에서 검토하세요.")
    providers = {item.get("provider") for item in observations}
    types = sorted({item["credential_type"] for item in row["detections"]})[:SLACK_DLP_MAX_WARNING_ITEMS]
    text = "\n".join([
        "⚠️ CreMore · 크레덴셜 의심 값 탐지", "유형: " + ", ".join(types),
        "평가 등급: " + ", ".join(sorted({item["severity"] for item in row["detections"]})),
        "판단 근거: 인증 정보 형식과 일치했습니다. 실제 사용 가능 여부·권한은 검증하지 않았습니다.",
        "위험한 이유: " + " ".join(risks),
        "조치 방법: " + actions,
        "합성 테스트 값·오탐이라면 CreMore에서 검토하세요. CreMore는 자동 회수하지 않습니다.",
        (f"탐지 메시지: {SLACK_CLIENT_URL}/{row['team_id']}/{row['channel_id']}"
         f"?message_ts={row['message_ts']}"),
        ("CreMore: " + console_url.rstrip("/") + SLACK_DLP_CONSOLE_PATH) if console_url
        else "CreMore Finding: " + ", ".join(row["finding_ids"][:SLACK_DLP_MAX_WARNING_ITEMS]),
    ])
    severity = card.highest({item["severity"] for item in row["detections"]})
    issuers = " · ".join(name for code, name in _PROVIDER_NAMES if code in providers) or "기타"
    blocks = [{"type": "header", "text": card.plain("크레덴셜 노출 의심")},
              *card.fields([("평가 등급", _GRADES[severity]), ("검증 상태", "미검증 · 형식 일치"),
                            ("SaaS·클라우드", issuers), ("탐지 유형", " · ".join(_TYPE_NAMES.get(code, code) for code in types))]),
              {"type": "divider"}, card.fixed_section("위험한 이유", " ".join(risks)),
              card.fixed_section("조치 방법", actions),
              {"type": "context", "elements": [card.plain("사용 가능 여부·권한은 검증하지 않았습니다. 메시지 삭제는 토큰 회수가 아니며 자동 회수하지 않습니다.")]}]
    links = [{"type": "button", "text": card.plain("탐지 메시지 보기"),
              "url": f"{SLACK_CLIENT_URL}/{row['team_id']}/{row['channel_id']}?message_ts={row['message_ts']}",
              "action_id": "open_slack_detection"}]
    if console_url:
        links.append({"type": "button", "text": card.plain("CreMore에서 검토"),
                      "url": console_url.rstrip("/") + SLACK_DLP_CONSOLE_PATH, "action_id": "review_slack_detection",
                      "style": "primary"})
    blocks.append({"type": "actions", "elements": links})
    if not console_url:
        blocks.append({"type": "context", "elements": [card.plain("Finding · " + ", ".join(row["finding_ids"][:SLACK_DLP_MAX_WARNING_ITEMS]))]})
    return {**card.message(text, blocks, severity=severity, kicker="CreMore · Slack 실시간 보호"),
            "channel": row["channel_id"], "thread_ts": row["thread_ts"]}

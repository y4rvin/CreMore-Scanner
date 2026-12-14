/* API가 돌려주는 코드의 두 언어 이름. 여기 이름이 없는 코드는 화면에 탐지기 카탈로그가 있으면 그 이름으로,
 * 없으면 코드를 단어로 풀어 보인다.
 * 자격증명 유형(TYPES)은 한국어 화면에서도 발급 서비스가 부르는 영어 이름으로 쓴다 — AWS·OpenAI는 "AWS 액세스 키"처럼
 * 한국어로, GitHub은 "PAT (classic)"처럼 영어로 보여 섞였다. 서비스 이름이 아닌 일반 후보 유형
 * (비밀번호(후보)·개인 키 등)만 한국어로 둔다 */

import type { Say } from "@/console/text";

export const TYPES: Record<string, [string, string]> = {
  AWS_ACCESS_KEY: ["AWS access key", "AWS access key"],
  AWS_ACCESS_KEY_ID: ["AWS access key ID", "AWS access key ID"],
  AWS_SECRET_ACCESS_KEY: ["AWS secret access key", "AWS secret access key"],
  AWS_SESSION_TOKEN: ["AWS session token", "AWS session token"],
  AWS_SERVICE_CREDENTIAL: ["AWS service-specific credential", "AWS service-specific credential"],
  AWS_STS_SESSION: ["AWS STS session", "AWS STS session"],
  AWS_SSH_PUBLIC_KEY: ["IAM SSH public key", "IAM SSH public key"],
  AWS_SIGNING_CERTIFICATE: ["IAM signing certificate", "IAM signing certificate"],
  AWS_CODECOMMIT_PASSWORD: ["CodeCommit Git password", "CodeCommit Git password"],
  AWS_KEYSPACES_PASSWORD: ["Keyspaces service password", "Keyspaces service password"],
  AWS_BEDROCK_API_KEY: ["Bedrock long-term API key", "Bedrock long-term API key"],
  AWS_BEDROCK_SHORT_TERM_API_KEY: ["Bedrock short-term API key", "Bedrock short-term API key"],
  AWS_ROLES_ANYWHERE_TRUST_ANCHOR: ["Roles Anywhere trust anchor", "Roles Anywhere trust anchor"],
  AWS_ROLES_ANYWHERE_CERTIFICATE: ["Roles Anywhere client certificate", "Roles Anywhere client certificate"],
  AWS_ROLES_ANYWHERE_PROFILE: ["Roles Anywhere profile", "Roles Anywhere profile"],
  AWS_ROLES_ANYWHERE_CRL: ["Roles Anywhere CRL", "Roles Anywhere CRL"],
  AWS_EC2_KEY_PAIR: ["EC2 key pair", "EC2 key pair"],
  AWS_IAM_SERVER_CERTIFICATE: ["IAM server certificate", "IAM server certificate"],
  AWS_CLOUDFRONT_PUBLIC_KEY: ["CloudFront public key", "CloudFront public key"],
  AWS_IOT_CERTIFICATE: ["IoT certificate", "IoT certificate"],
  AWS_ACM_CERTIFICATE: ["ACM certificate", "ACM certificate"],
  AWS_API_GATEWAY_API_KEY: ["API Gateway API key", "API Gateway API key"],
  AWS_APPSYNC_API_KEY: ["AppSync API key", "AppSync API key"],
  AWS_COGNITO_CLIENT_SECRET: ["Cognito app client secret", "Cognito app client secret"],
  AWS_COGNITO_REFRESH_TOKEN: ["Cognito refresh token", "Cognito refresh token"],
  AWS_COGNITO_DEVICE_PASSWORD: ["Cognito device password", "Cognito device password"],
  AWS_CODEARTIFACT_AUTH_TOKEN: ["CodeArtifact authorization token", "CodeArtifact authorization token"],
  AWS_SSO_ACCESS_TOKEN: ["SSO access token", "SSO access token"],
  AWS_SSO_REFRESH_TOKEN: ["SSO refresh token", "SSO refresh token"],
  AWS_SSO_CLIENT_SECRET: ["SSO client secret", "SSO client secret"],
  AWS_SSO_AUTHORIZATION_CODE: ["SSO authorization code", "SSO authorization code"],
  AWS_SSO_DEVICE_CODE: ["SSO device code", "SSO device code"],
  AWS_CLOUDFRONT_SIGNED_URL: ["CloudFront signed URL", "CloudFront signed URL"],
  AWS_CLOUDFRONT_SIGNED_COOKIE: ["CloudFront signed cookie", "CloudFront signed cookie"],
  AWS_LOCATION_API_KEY: ["Amazon Location API key", "Amazon Location API key"],
  AWS_CLOUDWATCH_API_KEY: ["CloudWatch API key", "CloudWatch API key"],
  AWS_CLOUDWATCH_LOGS_API_KEY: ["CloudWatch Logs API key", "CloudWatch Logs API key"],
  AWS_CLAUDE_PLATFORM_API_KEY: ["Claude Platform on AWS API key", "Claude Platform on AWS API key"],
  AWS_CLAUDE_PLATFORM_SHORT_TERM_API_KEY: ["Claude Platform on AWS short-term API key", "Claude Platform on AWS short-term API key"],
  AWS_SES_SMTP_CREDENTIAL: ["SES SMTP credential", "SES SMTP credential"],
  AWS_RDS_AUTH_TOKEN: ["RDS IAM auth token", "RDS IAM auth token"],
  AWS_S3_PRESIGNED_URL: ["S3 presigned URL", "S3 presigned URL"],
  AWS_EKS_AUTH_TOKEN: ["EKS auth token", "EKS auth token"],
  AWS_ECR_AUTHORIZATION_TOKEN: ["ECR authorization token", "ECR authorization token"],
  AWS_ECR_PUBLIC_AUTHORIZATION_TOKEN: ["Public ECR Bearer token", "Public ECR Bearer token"],
  GITHUB_TOKEN: ["GitHub token", "GitHub token"],
  GITHUB_CLASSIC_PAT: ["PAT (classic)", "PAT (classic)"],
  GITHUB_FINE_GRAINED_PAT: ["Fine-grained PAT", "Fine-grained PAT"],
  GITHUB_SSO_AUTHORIZED_CREDENTIAL: ["SSO-authorized credential", "SSO-authorized credential"],
  GITHUB_SSH_KEY: ["User SSH key", "User SSH key"],
  GITHUB_DEPLOY_KEY: ["Deploy key", "Deploy key"],
  GITHUB_SSH_SIGNING_KEY: ["SSH signing key", "SSH signing key"],
  GITHUB_OAUTH_TOKEN: ["OAuth app access token", "OAuth app access token"],
  GITHUB_APP_USER_TOKEN: ["GitHub App user access token", "GitHub App user access token"],
  GITHUB_CLIENT_SECRET: ["OAuth or GitHub App client secret", "OAuth or GitHub App client secret"],
  GITHUB_APP_INSTALLATION: ["GitHub App installation", "GitHub App installation"],
  GITLAB_GROUP_ACCESS_TOKEN: ["GitLab group access token", "GitLab group access token"],
  GITLAB_PROJECT_ACCESS_TOKEN: ["GitLab project access token", "GitLab project access token"],
  GITLAB_GROUP_DEPLOY_TOKEN: ["GitLab group deploy token", "GitLab group deploy token"],
  GITLAB_PROJECT_DEPLOY_TOKEN: ["GitLab project deploy token", "GitLab project deploy token"],
  // 찾은 GitLab·Slack 키의 유형: 표에 없으면 탐지 룰 이름(영어, 같은 유형이면 뒤의 룰 — "GitLab access token (loose body)")이 한국어 화면에 보였다
  GITLAB_PAT: ["GitLab personal access token", "GitLab personal access token"],
  GITLAB_PAT_ROUTABLE: ["GitLab personal access token", "GitLab personal access token"],
  GITLAB_DEPLOY_TOKEN: ["GitLab deploy token", "GitLab deploy token"],
  GITLAB_CI_JOB_TOKEN: ["GitLab CI/CD job token", "GitLab CI/CD job token"],
  GITLAB_CICD_JOB_TOKEN: ["GitLab CI/CD job token", "GitLab CI/CD job token"],
  GITLAB_PIPELINE_TRIGGER_TOKEN: ["GitLab pipeline trigger token", "GitLab pipeline trigger token"],
  GITLAB_PTT: ["GitLab pipeline trigger token", "GitLab pipeline trigger token"],
  GITLAB_RUNNER_TOKEN: ["GitLab runner authentication token", "GitLab runner authentication token"],
  GITLAB_RUNNER_AUTHENTICATION_TOKEN: ["GitLab runner authentication token", "GitLab runner authentication token"],
  GITLAB_RUNNER_AUTHENTICATION_TOKEN_ROUTABLE: ["GitLab runner authentication token", "GitLab runner authentication token"],
  GITLAB_RUNNER_REGISTRATION_TOKEN: ["GitLab runner registration token", "GitLab runner registration token"],
  GITLAB_RRT: ["GitLab runner registration token", "GitLab runner registration token"],
  GITLAB_KUBERNETES_AGENT_TOKEN: ["GitLab Kubernetes agent token", "GitLab Kubernetes agent token"],
  GITLAB_FEED_TOKEN: ["GitLab feed token", "GitLab feed token"],
  GITLAB_OAUTH_SECRET: ["GitLab OAuth application secret", "GitLab OAuth application secret"],
  GITLAB_OAUTH_APP_SECRET: ["GitLab OAuth application secret", "GitLab OAuth application secret"],
  GITLAB_ERROR_TRACKING_TOKEN: ["GitLab error tracking client key", "GitLab error tracking client key"],
  GITLAB_FEATURE_FLAGS_CLIENT_TOKEN: ["GitLab feature flags client token", "GitLab feature flags client token"],
  GITLAB_FEATURE_FLAG_CLIENT_TOKEN: ["GitLab feature flags client token", "GitLab feature flags client token"],
  GITLAB_INCOMING_MAIL_TOKEN: ["GitLab incoming mail token", "GitLab incoming mail token"],
  GITLAB_WORKSPACE_TOKEN: ["GitLab workspace token", "GitLab workspace token"],
  GITLAB_SCIM_TOKEN: ["GitLab SCIM token", "GitLab SCIM token"],
  GITLAB_SESSION_COOKIE: ["GitLab session cookie", "GitLab session cookie"],
  GITLAB_IAM_OAUTH_TOKEN: ["GitLab IAM OAuth token", "GitLab IAM OAuth token"],
  SLACK_OAUTH_TOKEN: ["Slack OAuth token", "Slack OAuth token"],
  SLACK_BOT_TOKEN: ["Slack bot token", "Slack bot token"],
  SLACK_USER_TOKEN: ["Slack user token", "Slack user token"],
  SLACK_APP_TOKEN: ["Slack app-level token", "Slack app-level token"],
  SLACK_CONFIG_ACCESS_TOKEN: ["Slack configuration access token", "Slack configuration access token"],
  SLACK_CONFIG_REFRESH_TOKEN: ["Slack configuration refresh token", "Slack configuration refresh token"],
  SLACK_LEGACY_BOT_TOKEN: ["Slack legacy bot token", "Slack legacy bot token"],
  SLACK_LEGACY_WORKSPACE_TOKEN: ["Slack legacy workspace token", "Slack legacy workspace token"],
  SLACK_WEBHOOK_URL: ["Slack webhook URL", "Slack webhook URL"],
  // 탐지 규칙 이름은 "Twitter …"지만 서비스 이름·찾은 키 확인·환경 설정 글은 X — 유형도 X로
  TWITTER_ACCESS_TOKEN: ["X user token", "X user token"],
  TWITTER_ACCESS_SECRET: ["X user token secret", "X user token secret"],
  TWITTER_API_KEY: ["X API key", "X API key"],
  TWITTER_API_SECRET: ["X API secret", "X API secret"],
  TWITTER_BEARER_TOKEN: ["X bearer token", "X bearer token"],
  // 파일·저장소 탐지(GCP_API_KEY)와 Slack 메시지 탐지(GOOGLE_API_KEY)는 같은 Google API 키(AIza… — Firebase·Maps·Gemini, 같은 확인기)라
  // 한 이름으로. 서비스 계정 JSON 개인키는 다른 키라 따로
  GCP_API_KEY: ["Google API key", "Google API key"],
  GOOGLE_API_KEY: ["Google API key", "Google API key"],
  GCP_SERVICE_ACCOUNT_KEY: ["GCP service account key", "GCP service account key"],
  PRIVATE_KEY: ["개인 키", "Private key"],
  PUTTY_PRIVATE_KEY: ["PuTTY private key", "PuTTY private key"],
  RAILS_MASTER_KEY: ["Rails master key", "Rails master key"],
  DB_CONNECTION_STRING: ["연결 문자열(비밀번호 포함)", "Connection string (with password)"],
  // Slack 메시지 탐지에서 온 룰의 유형. 표에 없으면 탐지기 카탈로그의 룰 이름("Slack 메시지 · … 후보" — 서버가 한국어로 만든다)이
  // 영어 화면에도 유형 이름으로 보였다
  OPENAI_API_KEY: ["OpenAI API key", "OpenAI API key"],
  GITLAB_TOKEN: ["GitLab token", "GitLab token"],
  NPM_TOKEN: ["npm token", "npm token"],
  STRIPE_API_KEY: ["Stripe API key", "Stripe API key"],
  SENDGRID_API_KEY: ["SendGrid API key", "SendGrid API key"],
  TELEGRAM_BOT_TOKEN: ["Telegram bot token", "Telegram bot token"],
  SLACK_WORKFLOW_TOKEN: ["Slack workflow token", "Slack workflow token"],
  SLACK_LEGACY_TOKEN: ["Slack legacy token", "Slack legacy token"],
  SLACK_SESSION_TOKEN: ["Slack browser session token", "Slack browser session token"],
  JWT: ["JWT", "JWT"],
  BEARER_TOKEN: ["Bearer 토큰(후보)", "Bearer token (candidate)"],
  DATABASE_PASSWORD: ["DB 접속 주소 속 비밀번호", "Password in a database URI"],
  GENERIC_PASSWORD: ["비밀번호(후보)", "Password (candidate)"],
  GENERIC_SECRET: ["시크릿(후보)", "Secret (candidate)"],
  DOCUMENT_PASSWORD: ["문서 속 비밀번호(후보)", "Password in document (candidate)"],
  ISSUED_CREDENTIAL: ["발급 자격증명", "Issued credential"],
  OPAQUE_VALUE: ["비밀값", "Secret value"],
  // 탐지기 유형 하나가 여러 토큰 종류를 잡을 때 서버가 앞 글자로 가른 실제 유형(token_type_engine.PREFIX_TYPES)
  GITHUB_APP_INSTALLATION_TOKEN: ["GitHub App installation access token", "GitHub App installation access token"],
  GITHUB_REFRESH_TOKEN: ["GitHub App user refresh token", "GitHub App user refresh token"],
  // glpat-는 개인·프로젝트·그룹 액세스 토큰이 함께 쓰는 앞 글자라 탐지만으로는 셋을 가르지 못한다(발급 목록 행은 따로 안다)
  GITLAB_PERSONAL_ACCESS_TOKEN: ["GitLab access token", "GitLab access token"],
  // 유형 칸이 좁아 "GitLab enterprise user personal access token"은 잘렸다
  GITLAB_ENTERPRISE_PERSONAL_ACCESS_TOKEN: ["GitLab PAT (enterprise user)", "GitLab PAT (enterprise user)"],
  // Slack 발급 목록(승인된 앱·감사 로그)의 앱 설치 한 건: 그 워크스페이스에 봇·사용자 토큰을 낸 자리
  SLACK_APP_INSTALLATION: ["Slack app installation", "Slack app installation"],
  OPENAI_PROJECT_API_KEY: ["OpenAI project API key", "OpenAI project API key"],
  OPENAI_SERVICE_ACCOUNT_KEY: ["OpenAI service account key", "OpenAI service account key"],
  OPENAI_ADMIN_KEY: ["OpenAI admin key", "OpenAI admin key"],
  STRIPE_SECRET_KEY: ["Stripe secret key", "Stripe secret key"],
  STRIPE_RESTRICTED_KEY: ["Stripe restricted key", "Stripe restricted key"],
  AWS_TEMPORARY_ACCESS_KEY: ["AWS temporary access key (STS)", "AWS temporary access key (STS)"],
  AWS_TEMPORARY_ACCESS_KEY_ID: ["AWS temporary access key ID (STS)", "AWS temporary access key ID (STS)"],
};

/**
 * 자격증명 유형 코드의 이름
 *
 * @param type 자격증명 유형(예: "GITHUB_CLASSIC_PAT")
 * @param L 언어 선택 함수
 * @param catalog 탐지기 카탈로그의 유형→이름, 표에 없는 유형에 쓴다
 * @returns 이름, 사용자 규칙(CUSTOM_RULE_<SHA-256>)은 "조직 룰 일치", 그 밖은 코드를 단어로 푼 글
 * @example typeLabel("OPENAI_API_KEY", L) // "OpenAI API Key"
 */
export function typeLabel(type: string, L: Say, catalog?: Map<string, string>): string {
  const known = TYPES[type];
  if (known) return L(known[0], known[1]);
  const fromCatalog = catalog?.get(type);
  if (fromCatalog) return fromCatalog;
  if (/^CUSTOM_RULE_[0-9A-F]{64}$/.test(type)) return L("조직 룰 일치", "Organization rule match");
  return type.split("_").filter(Boolean).map(word => WORD_CASE[word.toLowerCase()] ?? word[0] + word.slice(1).toLowerCase()).join(" ") || L("자격증명", "Credential");
}

/**
 * 내장 탐지 룰의 이름. Slack 메시지에서 옮긴 룰은 서버가 "Slack 메시지 · <형식> 후보" 또는 "<형식> 후보"로 이름을 만든다 —
 * 영어 화면에서는 영어로. 다른 내장 룰 이름(영어)과 조직 룰 이름(사람이 쓴 것)은 받은 그대로
 *
 * @param name 서버가 준 룰 이름
 * @param L 언어 선택 함수
 * @returns 화면 언어의 이름
 */
export function ruleName(name: string, L: Say): string {
  const match = /^(Slack 메시지 · )?(.+) 후보$/.exec(name);
  return match ? L(name, `${match[1] ? "Slack message · " : ""}${match[2]} candidate`) : name;
}

// 코드를 단어로 풀 때 대문자 약어와 브랜드 표기(탐지 룰 이름을 만드는 서버 표와 같다)
const WORD_CASE: Record<string, string> = Object.fromEntries([
  ...["ad", "api", "aws", "ci", "cd", "gcp", "id", "jwt", "pat", "pgp", "sdk", "ssh", "url", "yaml", "oauth"].map(word => [word, word === "oauth" ? "OAuth" : word.toUpperCase()]),
  ["github", "GitHub"], ["gitlab", "GitLab"], ["openai", "OpenAI"], ["pypi", "PyPI"], ["npm", "npm"],
]);

/** 자격증명 종류별 이름 */
const KIND_LABEL: Record<"token" | "apikey" | "cloud" | "other", [string, string, string, string]> = {
  // 여럿(한국어), 여럿(영어), 하나(한국어), 하나(영어)
  token: ["액세스 토큰", "Access tokens", "액세스 토큰", "Access token"],
  apikey: ["API 키", "API keys", "API 키", "API key"],
  cloud: ["클라우드 키", "Cloud keys", "클라우드 키", "Cloud key"],
  other: ["기타", "Other", "기타", "Other"],
};

/**
 * 자격증명 종류의 이름
 *
 * @param kind 종류(token·apikey·cloud·other)
 * @param L 언어 선택 함수
 * @param one true면 하나를 가리키는 이름
 * @returns 종류 이름
 */
export function kindLabel(kind: keyof typeof KIND_LABEL, L: Say, one = false) {
  const words = KIND_LABEL[kind];
  return one ? L(words[2], words[3]) : L(words[0], words[1]);
}

/**
 * 노출 위치 공개 범위의 이름
 *
 * @param vis 공개 범위 코드(public·org·internal·private·unknown)
 * @param L 언어 선택 함수
 * @returns 이름, 모르는 코드면 그대로
 */
export function visLabel(vis: string, L: Say) {
  // 거르개·대시보드는 공개·비공개 두 묶음이다(visGroup). 위치 하나의 글은 조직 전체(로그인한 모든 사용자 — GitLab 내부 프로젝트)만 따로
  // 보인다: 구성원만 보는 곳보다 볼 수 있는 사람이 훨씬 많다
  return ({ public: L("공개", "Public"), org: L("내부(로그인한 모든 사용자)", "Internal (all signed-in users)"), internal: L("비공개", "Private"),
    private: L("비공개", "Private"), unknown: L("미확인", "Unknown") } as Record<string, string>)[vis] ?? vis;
}

/**
 * 작업한 주체의 이름: 로컬 운영자, CreMore 프로세스, 아니면 기록된 계정 이름
 *
 * @param actor 기록된 행위자(예: "scanner", "metadata-schedule", 사용자 UUID)
 * @param L 언어 선택 함수
 * @returns 이름, 값이 없으면 빈 문자열
 */
export function actorLabel(actor: string | null | undefined, L: Say) {
  if (!actor) return "";
  if (actor === "operator") return L("보안 담당자", "Security operator");
  if (actor === "scanner") return L("검사", "Scan");
  if (actor === "worker") return L("작업 서비스", "Worker");
  if (actor === "api") return L("CreMore API", "CreMore API");
  if (actor === "aws-inventory") return L("AWS 발급 목록 수집", "AWS inventory collection");
  if (/^[a-z0-9-]+-schedule$/.test(actor)) return L("예약 작업", "Scheduled job");
  if (actor.startsWith("system:")) return L("시스템", "System");
  // 이름 대신 남긴 UUID 참조는 앞 8자로 읽는다
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(actor)) return L(`사용자 ${actor.slice(0, 8)}`, `User ${actor.slice(0, 8)}`);
  // Okta 사용자 ID(00u + 17자)도 같은 모양으로 줄인다 — 화면 곳곳에 20자 ID가 그대로 보였다
  if (/^00u[0-9A-Za-z]{14,}$/.test(actor)) return L(`사용자 ${actor.slice(0, 8)}`, `User ${actor.slice(0, 8)}`);
  return actor;
}

/** GCP 인증서 연합(X.509)으로 접근 토큰을 받지 못한 까닭과 할 일 — 연동 화면의 인증 확인과 설치 진단이 같은 코드를 쓴다 */
export const GCP_X509_FAILURES: Record<string, [string, string]> = {
  GCP_X509_FEDERATION_UNSET: ["GCP 인증서 연합 설정이 없거나 모양이 맞지 않습니다. 설치 설정의 GCP_X509_AUDIENCE(신원 공급자 이름 //iam.googleapis.com/projects/…/providers/…)·GCP_X509_SERVICE_ACCOUNT(서비스 계정 이메일)와 수집 서버 인증서를 확인하세요.",
    "The GCP certificate federation settings are missing or malformed. Check GCP_X509_AUDIENCE (the provider name //iam.googleapis.com/projects/…/providers/…), GCP_X509_SERVICE_ACCOUNT (the service account email) and the collection certificate in the installation settings."],
  GCP_X509_CERTIFICATE_UNREADABLE: ["수집 서버가 인증서·개인 키 파일을 읽지 못했습니다. 설치 설정의 SERVER_IDENTITY_DIRECTORY에 수집 서버 인증서·키가 있고 읽을 수 있는지 확인하세요.",
    "The collection server could not read its certificate or private key. Check that the collection certificate and key are in SERVER_IDENTITY_DIRECTORY and readable."],
  GCP_X509_FEDERATION_REFUSED: ["GCP가 수집 서버의 인증서를 받지 않았습니다. 신원 공급자의 신뢰 저장소에 회사 CA를 넣고, GCP_X509_AUDIENCE가 그 신원 공급자 이름인지와 속성 조건이 수집 서버 인증서의 CN을 받는지 확인하세요.",
    "GCP did not accept the collection server's certificate. Add the company CA to the provider's trust store, and check that GCP_X509_AUDIENCE is that provider's name and the attribute condition accepts the collection CN."],
  GCP_X509_IMPERSONATION_REFUSED: ["GCP가 워크로드 ID 풀이 수집 서비스 계정으로 동작하는 것을 거절했습니다. 그 서비스 계정에서 워크로드 ID 풀의 주체에게 roles/iam.workloadIdentityUser를 주세요.",
    "GCP refused to let the pool act as the collection service account. On that service account, grant roles/iam.workloadIdentityUser to the workload identity pool principal."],
  GCP_X509_FEDERATION_UNAVAILABLE: ["GCP에 닿지 않았습니다. 송신 프록시에서 sts.mtls.googleapis.com·iamcredentials.googleapis.com을 열고 TLS 검사에서 빼세요.",
    "GCP could not be reached. Open sts.mtls.googleapis.com and iamcredentials.googleapis.com on the egress proxy and exclude them from TLS inspection."],
  GCP_X509_RESPONSE_INVALID: ["GCP의 답을 읽지 못했습니다. 송신 프록시가 sts.mtls.googleapis.com·iamcredentials.googleapis.com을 TLS 검사에서 뺐는지 확인하세요.",
    "GCP's answer could not be read. Check that the egress proxy excludes sts.mtls.googleapis.com and iamcredentials.googleapis.com from TLS inspection."],
};

/** AWS IAM Roles Anywhere로 임시 자격을 받지 못한 까닭과 할 일 — 수집 서버(서명 도우미)가 내는 코드,
 * 설치 진단(역할마다)과 연동 화면의 AWS 신원이 같은 표를 쓴다 */
export const AWS_ROLES_ANYWHERE_FAILURES: Record<string, [string, string]> = {
  AWS_ROLES_ANYWHERE_PATH_INVALID: ["Roles Anywhere 설정(AWS_ROLES_ANYWHERE_CONFIG)이나 그 안의 helper·certificate·private_key가 절대 경로가 아닙니다. 절대 경로로 고치거나 cremore-setup /project --identity install을 다시 돌리세요.",
    "The Roles Anywhere settings path (AWS_ROLES_ANYWHERE_CONFIG) or its helper, certificate or private_key is not an absolute path. Make them absolute or run cremore-setup /project --identity install again."],
  AWS_ROLES_ANYWHERE_FILE_INVALID: ["Roles Anywhere 설정이 가리키는 것이 파일이 아닙니다(폴더 등). 그 자리에 파일을 두거나 cremore-setup /project --identity install을 다시 돌리세요.",
    "A Roles Anywhere settings path is not a regular file (for example a folder). Put the file there or run cremore-setup /project --identity install again."],
  AWS_ROLES_ANYWHERE_FILE_PERMISSIONS: ["Roles Anywhere 파일의 주인·권한이 맞지 않습니다(다른 사용자가 고칠 수 있거나 개인 키를 읽을 수 있습니다). cremore-setup /project --identity install을 다시 돌려 주인·권한을 맞추세요.",
    "The owner or permissions of a Roles Anywhere file are wrong (other users can change it or read the private key). Run cremore-setup /project --identity install again to set them."],
  AWS_ROLES_ANYWHERE_CONFIG_INVALID: ["Roles Anywhere 설정 파일(AWS_ROLES_ANYWHERE_CONFIG의 roles-anywhere.json)이나 그 인증서·개인 키를 읽지 못했습니다(파일 없음·JSON 모양·PEM 형식). cremore-setup /project --identity install을 다시 돌리세요.",
    "The Roles Anywhere settings file (roles-anywhere.json at AWS_ROLES_ANYWHERE_CONFIG) or its certificate or private key could not be read (missing file, JSON shape or PEM format). Run cremore-setup /project --identity install again."],
  AWS_ROLES_ANYWHERE_TARGET_INVALID: ["roles-anywhere.json의 trust_anchor_arn·profile_arn·role_arn이 맞지 않습니다(셋은 같은 계정, Roles Anywhere 신뢰 앵커와 프로필은 같은 지역). 보안 계정 스택 출력의 TrustAnchorArn·CollectorProfileArn·CollectorBaseRoleArn을 그대로 넣으세요.",
    "trust_anchor_arn, profile_arn or role_arn in roles-anywhere.json is not valid (all three in one account, the trust anchor and profile in one Region). Enter TrustAnchorArn, CollectorProfileArn and CollectorBaseRoleArn from the security account stack outputs as they are."],
  AWS_ROLES_ANYWHERE_HELPER_INVALID: ["roles-anywhere.json의 helper_sha256이 SHA-256 16진수 64자가 아니거나 서명 도우미 파일이 너무 큽니다. AWS 안내 문서의 서명 도우미를 받아 cremore-setup /project --identity install을 다시 돌리세요.",
    "helper_sha256 in roles-anywhere.json is not a 64-character SHA-256 hex value, or the signing helper file is too large. Download the signing helper from the AWS guide and run cremore-setup /project --identity install again."],
  AWS_ROLES_ANYWHERE_HELPER_CHANGED: ["서명 도우미 파일이 확인한 파일과 다릅니다. AWS 안내 문서에서 이 서버 CPU에 맞는 aws_signing_helper를 다시 받아 표의 SHA-256과 대조한 뒤 cremore-setup /project --identity install을 다시 돌리세요.",
    "The signing helper file is not the verified file. Download aws_signing_helper for this server's CPU from the AWS guide again, compare it with the SHA-256 in its table, then run cremore-setup /project --identity install again."],
  AWS_ROLES_ANYWHERE_CERTIFICATE_INVALID: ["인증서나 개인 키를 쓰지 못했습니다(읽지 못함·형식·64KB 넘음). 인증서는 PEM(인증서 다음에 중간 CA)으로 두고, 설치 진단의 서버 인증서 줄(수집 서버 인증서·키 보관 서비스 인증서)에 나온 할 일을 하세요.",
    "The certificate or private key could not be used (unreadable, wrong format or over 64 KB). Keep the certificate as PEM (certificate first, then intermediate CAs) and do what the server certificate rows of the installation check (collection server, key storage) say."],
  AWS_ROLES_ANYWHERE_KEY_MISMATCH: ["개인 키가 인증서와 짝이 아닙니다. 이 서버의 지금 CSR을 회사 PKI 팀에 다시 보내 서명받은 인증서로 바꾸세요.",
    "The private key does not match the certificate. Send this server's current CSR to the company PKI team again and replace the certificate with the one they sign."],
  AWS_ROLES_ANYWHERE_CERTIFICATE_EXPIRED_OR_NOT_YET_VALID: ["인증서가 만료됐거나 아직 유효 기간 전입니다. 같은 CSR로 새 인증서를 받아 넣고 cremore-setup /project --identity install을 다시 돌리세요. 아직 유효 기간 전이면 서버 시계도 확인하세요.",
    "The certificate has expired or is not valid yet. Get a new certificate for the same CSR, put it in and run cremore-setup /project --identity install again. If it is not valid yet, also check the server clock."],
  AWS_ROLES_ANYWHERE_HELPER_TIMEOUT: ["서명 도우미가 제한 시간 안에 끝나지 않았습니다. 수집 서버에서 rolesanywhere.<지역>.amazonaws.com(443)으로 나가는 길을 여세요. 회사 송신 프록시만 열린 망이면 HTTPS_PROXY에 그 프록시를 두세요.",
    "The signing helper did not finish in time. Open the way out from the collection server to rolesanywhere.<region>.amazonaws.com (443). If only the company proxy is open, set it in HTTPS_PROXY."],
  AWS_ROLES_ANYWHERE_HELPER_OUTPUT_INVALID: ["서명 도우미의 답이 임시 자격 모양이 아니었습니다. 서명 도우미가 AWS 안내 문서의 파일인지 cremore-setup /project --identity check로 확인하고, 계속되면 수집 서버 로그를 확인하세요.",
    "The signing helper's answer was not temporary credentials. Check with cremore-setup /project --identity check that the helper is the file from the AWS guide; if it continues, check the collection server log."],
  AWS_ROLES_ANYWHERE_HELPER_FAILED: ["AWS가 수집 서버 인증서를 받지 않았거나 AWS에 닿지 않았습니다. 보안 계정 스택의 Roles Anywhere 신뢰 앵커에 이 인증서를 낸 회사 CA(CompanyCaBundle)가 있고 신뢰 앵커·프로필이 켜져 있는지, 역할 신뢰 정책이 이 인증서의 CN을 받는지 확인하고, rolesanywhere.<지역>.amazonaws.com(443)으로 나가는 길을 여세요.",
    "AWS did not accept the collection server's certificate, or AWS could not be reached. Check that the security account stack's trust anchor holds the company CA that issued this certificate (CompanyCaBundle), that the trust anchor and profile are enabled and that the role trust policy accepts this certificate's CN, and open the way out to rolesanywhere.<region>.amazonaws.com (443)."],
  AWS_ROLES_ANYWHERE_HELPER_UNAVAILABLE: ["서명 도우미를 실행하지 못했습니다. 이 서버 CPU(x86-64·Aarch64)에 맞는 aws_signing_helper를 AWS 안내 문서의 주소에서 받아 실행 권한(root 0555)으로 두세요.",
    "The signing helper could not be run. Download aws_signing_helper for this server's CPU (x86-64 or Aarch64) from the AWS guide and keep it executable (root 0555)."],
  AWS_ROLES_ANYWHERE_RENEWAL_FAILED: ["서버가 Roles Anywhere 임시 자격을 새로 받지 못했습니다. 운영 상태 현황의 설치 진단에서 AWS 서버 신원 줄에 나온 할 일을 하세요.",
    "The server could not get new Roles Anywhere temporary credentials. Do what the AWS server identity row of the installation check in Operations status says."],
  AWS_HELPER_DOWNLOAD_FAILED: ["서명 도우미를 받지 못했습니다. serverIdentity.signingHelper.url이 https 주소(AWS 공식 주소 또는 회사 미러)이고 sha256이 16진수 64자인지, 관리 구역의 송신 프록시와 networkPolicy.managementEgress가 그 주소로 나가게 하는지 확인하세요.",
    "The signing helper could not be downloaded. Check that serverIdentity.signingHelper.url is an https address (the AWS address or a company mirror), that sha256 is 64 hex characters, and that the management egress proxy and networkPolicy.managementEgress let it out to that address."],
  AWS_HELPER_UNVERIFIED: ["받은 서명 도우미의 SHA-256이 기대한 값과 다릅니다. AWS 안내 문서의 표에서 이 서버 CPU에 맞는 주소와 SHA-256을 함께 골라 다시 받으세요.",
    "The downloaded signing helper's SHA-256 is not the expected value. Pick the address and SHA-256 for this server's CPU together from the table in the AWS guide and download it again."],
};

/** 서버 기본 신원(GCP 인증서 연합·AWS Roles Anywhere)의 실패 문구 둘을 함께 — 연동 화면의 공유 문구 표가 SaaS·클라우드 이름 없이 쓴다 */
export const SERVER_IDENTITY_FAILURES: Record<string, [string, string]> = { ...GCP_X509_FAILURES, ...AWS_ROLES_ANYWHERE_FAILURES };

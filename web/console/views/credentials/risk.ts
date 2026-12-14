/* 자격증명 하나의 위험 규칙과 조치 가이드: 그 행이 가진 근거로 만든다
 * 근거가 없는 규칙도 빼지 않고 "근거 없음"으로 보인다. */

import { serviceName } from "@/console/logos";
import { awsPermissionEvidence, CREDENTIAL_REASONS, type CredentialRecord, ended, expiryPassed, expSoon, hasWrite, lastUseGap, locationCount, noExpiry, remediationStepIds, revoked, stale, targetReasons, timeLeft, worstVis } from "@/console/records";
import { DAY, fmtDay, fmtDT, groupNum, rel, time, type Say } from "@/console/text";
import { ISSUER_STATE, verifyLabel } from "@/console/ui";
import type { Locale } from "@/components/locale";
import guides from "@/console/views/credentials/guides.json";

/** 규칙의 축: 노출 정도, 악용 가능성, 판단 근거 없음 */
type Axis = "exposure" | "likelihood" | "unknown";
/** 규칙의 판단: 위험을 높임(bad · warn), 낮춤(good), 보류(unknown) */
type Tone = "bad" | "warn" | "good" | "unknown";
/** 규칙이 가리키는 조치 가이드 */
type Remedy = "revoke" | "cleanup" | "scope" | "rotate" | "unused";
/** 위험 규칙 하나: 축, 판단, 이름, 설명, 분류, 근거, 조치 가이드 */
export type Rule = { id: string; axis: Axis; tone: Tone; label: string; desc: string; cat: string; evidence: string; remedy: Remedy | null };

/* ---------- 위험도 기준의 조건과 판정 근거 (cremore/engine/risk/risk_score_engine.py) ---------- */

/** 위험도 기준의 요소 */
export type RiskCondition = "validity" | "exposure" | "privilege" | "credential_kind";
/** 규칙 하나: 요소마다 고른 하위 범주(비면 조건 없음)와 등급 */
export type RiskRule = { when: Record<RiskCondition, string[]>; level: string };
/** 판정 방식(둘 중 하나): 점수로, 조건 규칙으로 */
export type RiskMode = "score" | "rules";
/** 회사의 위험도 기준(탐지 상세 risk_criteria·설정 응답): 판정 방식, 요소 가중치(점)·하위 범주 반영 비율(%)·등급 기준 점수,
 * 위에서부터 보는 조건 규칙과 맞는 규칙이 없을 때의 등급 */
export type RiskCriteria = { mode: RiskMode; weights: Record<RiskCondition, number>; ratios: Record<RiskCondition, Record<string, number>>;
  thresholds: { critical: number; high: number; medium: number }; rules: RiskRule[]; default_level: string };

// 판정 방식 [이름, 한 줄 까닭] — 한국어·영어
export const RISK_MODE_TEXT: Record<RiskMode, [[string, string], [string, string]]> = {
  score: [["점수 합산", "Weighted score"], ["네 요소의 점수를 더해 위험 등급을 정합니다.", "The four factor scores add up to determine the risk level."]],
  rules: [["조건 규칙", "Condition rules"], ["위에서부터 처음 일치하는 규칙의 등급을 적용합니다.", "The first matching rule from the top determines the risk level."]],
};
// 요소와 하위 범주 [id, 한국어, 영어] — 서버 CONDITIONS와 같은 순서(시험이 대조)
export const RISK_CONDITIONS: { id: RiskCondition; label: [string, string]; choices: [string, string, string][] }[] = [
  { id: "validity", label: ["유효성", "Validity"], choices: [["active", "활성", "Active"], ["auth_failed", "거절됨", "Rejected"],
    ["inactive", "비활성", "Inactive"], ["unverified", "확인 실패", "Check failed"]] },
  { id: "exposure", label: ["노출 위치", "Exposure location"], choices: [["public", "공개", "Public"],
    ["organization", "조직 내부", "Organization"], ["private", "비공개", "Private"], ["unknown", "확인 실패", "Check failed"]] },
  { id: "privilege", label: ["권한 범위", "Permission scope"], choices: [["admin", "관리자·전체", "Admin or full"],
    ["write", "쓰기", "Write"], ["read", "읽기·제한", "Read or limited"], ["unknown", "확인 실패", "Check failed"]] },
  { id: "credential_kind", label: ["자격증명 유형", "Credential type"], choices: [["cloud", "클라우드 인프라", "Cloud infrastructure"],
    ["source", "소스코드·CI/CD", "Source code and CI/CD"], ["private_key", "개인 키·인증서", "Private key or certificate"],
    ["database", "DB 접속", "Database login"], ["payment", "결제·과금 API", "Payment or billed API"],
    ["custom", "자체 서비스", "In-house service"], ["saas", "협업·SaaS", "Collaboration and SaaS"], ["other", "그 밖", "Other"],
    ["identifier_only", "액세스 키 ID만 노출", "Only access key ID exposed"]] },
];

/**
 * 조건과 선택지의 화면 이름
 *
 * @param condition 조건 id
 * @param choice 선택지 id(없으면 조건 이름만)
 * @returns [조건 이름, 선택지 이름], 모르는 id는 그대로
 */
export function conditionText(condition: string, choice: string | undefined, L: Say): [string, string] {
  const spec = RISK_CONDITIONS.find(item => item.id === condition);
  const found = spec?.choices.find(item => item[0] === choice);
  return [spec ? L(...spec.label) : condition, found ? L(found[1], found[2]) : choice ?? ""];
}

/** 조건 규칙 칸 하나: 고른 하위 범주(없으면 조건 없음) */
export const ruleChoices = (rule: RiskRule, id: RiskCondition, L: Say) => rule.when[id]?.length
  ? rule.when[id].map(choice => conditionText(id, choice, L)[1]).join(" · ") : L("조건 없음", "No condition");

// 판정 근거 코드의 문구
const RISK_REASON: Record<string, [string, string]> = {
  verification_valid: ["발급 서비스가 지금 쓸 수 있다고 확인", "The issuer confirmed it works now"],
  verification_restricted: ["쓸 수 있지만 SSO·IP 정책 등으로 사용이 제한됨", "Works, but SSO, IP or other policy restricts its use"],
  verification_historical_valid: ["마지막 확인에서 쓸 수 있었음(뒤 확인은 확인 실패)", "Worked at the last conclusive check (later checks failed)"],
  verification_historical_restricted: ["마지막 확인에서 제한된 채 쓸 수 있었음(뒤 확인은 확인 실패)", "Worked with restrictions at the last conclusive check (later checks failed)"],
  verification_unknown: ["이번 확인의 답으로 판정하지 못함", "The response was inconclusive"],
  verification_not_attempted: ["유효성을 확인하지 않음", "Not checked"],
  verification_invalid: ["발급 서비스가 이 키로 인증을 거절", "The issuer refused this key"],
  verification_revoked: ["발급 서비스가 꺼짐·폐기·삭제를 알림", "The issuer reports it disabled, revoked or deleted"],
  verification_expired: ["발급 서비스 기준 만료", "Expired according to the issuer"],
  aws_root_principal: ["AWS 루트 계정으로 인증됨", "Authenticates as the AWS root principal"],
  scanner_self_token: ["CreMore가 이 위치를 읽는 데 쓰는 자격증명", "The credential CreMore uses to read this source"],
  aws_iam_privilege_escalation_allowed: ["시뮬레이션에서 권한 상승 동작 허용", "Simulation allows privilege escalation"],
  aws_iam_high_impact_actions_allowed: ["시뮬레이션에서 삭제·비밀 읽기·코드 변경 허용", "Simulation allows destructive, secret-reading or code-changing actions"],
  aws_iam_write_actions_allowed: ["시뮬레이션에서 쓰기·생성·실행 허용", "Simulation allows write, create or execute actions"],
  aws_iam_read_only_actions_allowed: ["시뮬레이션한 작업 중 읽기만 허용", "Only reads allowed among simulated actions"],
  aws_iam_no_high_impact_actions_allowed: ["시뮬레이션한 고위험 작업 허용 없음", "No simulated high-impact action allowed"],
  unrestricted_key_billable_ai_api: ["사용 제한 없는 키, 과금 AI API까지 열림", "No usage restriction, billed AI API included"],
  unrestricted_key_any_caller: ["사용 제한 없는 키(누구나 한도·청구를 씀)", "No usage restriction (anyone can spend its quota)"],
  github_limited_scope: ["제한된 GitHub 권한", "Limited GitHub scopes"],
  github_broad_or_admin_scope: ["저장소 쓰기·관리자 GitHub 권한", "Repository write or admin GitHub scope"],
  github_write_scope: ["GitHub 쓰기 권한", "GitHub write scope"],
  github_sensitive_scope: ["민감한 GitHub 기능 권한", "Sensitive GitHub feature scope"],
  github_scope_semantics_incomplete: ["해석 규칙이 없는 GitHub 권한 포함", "Includes GitHub scopes without a reviewed rule"],
  provider_admin_or_full_scope: ["발급 서비스가 알려 준 관리·전체 권한", "Admin or full access reported by the issuer"],
  provider_write_scope: ["발급 서비스가 알려 준 쓰기·관리 권한", "Write or manage access reported by the issuer"],
  provider_read_scope: ["발급 서비스가 알려 준 읽기 권한만", "Only read access reported by the issuer"],
  cloud_root_account: ["클라우드 루트 계정으로 인증됨", "Authenticates as the cloud account root"],
  provider_scope_semantics_not_implemented: ["이 서비스의 권한 해석 규칙 없음", "No rule reads this provider's permissions"],
  privilege_scope_unknown: ["권한 정보를 받지 못함", "No permission information"],
  direct_public_exposure: ["공개 위치에 노출", "In a public location"],
  inherited_public_exposure: ["상위 설정으로 공개된 위치에 노출", "Public through an inherited setting"],
  internal_plaintext_exposure: ["비공개 위치에 평문으로 노출", "Plaintext in a private location"],
  organization_wide_exposure: ["조직에 로그인한 누구나 보는 위치", "Anyone signed in to the organization can see it"],
  custom_rule_kind: ["사내 룰이 정한 유형", "Type set by the in-house rule"],
  exposure_unknown: ["공개 범위를 판정하지 못함", "Visibility undetermined"],
};
const RISK_MISSING: Record<string, [string, string]> = {
  exposure_not_observed: ["노출 위치의 공개 범위", "Visibility of the location"],
  provider_permission_interpretation_structure_insufficient: ["권한 정보", "Permission information"],
  provider_permission_interpreter_implementation_required: ["권한 해석 규칙", "A permission interpretation rule"],
  aws_secret_component_not_observed: ["AWS 시크릿 키 관측", "The AWS secret key"],
  aws_identifier_not_observed: ["AWS 키 ID 관측", "The AWS key ID"],
  provider_validity_not_confirmed: ["발급 서비스의 유효성 확인", "Validity from the issuer"],
};

/**
 * 판정 근거 코드를 읽는 사람의 말로
 *
 * @param reason 근거 코드 (예: 'internal_plaintext_exposure', 'credential_type_aws_access_key')
 * @param typeName 자격증명 종류 코드의 이름을 돌려주는 함수
 * @returns 표의 문구, 종류 근거는 "<종류> 유형", 모르는 코드는 '_'를 공백으로
 */
export function judgmentText(reason: string, L: Say, typeName: (type: string) => string) {
  const known = RISK_REASON[reason];
  if (known) return L(known[0], known[1]);
  if (reason.startsWith("credential_type_")) {
    const name = typeName(reason.slice(16).toUpperCase());
    return L(`${name} 유형`, `${name} type`);
  }
  return reason.replaceAll("_", " ");
}

/**
 * 판정에 빠진 근거 코드의 문구
 *
 * @param code 빠진 근거 코드 (대소문자 무관)
 * @param L 문구 고르기 함수
 * @returns 표의 문구, 없으면 '_'를 공백으로 바꾼 소문자 코드
 */
export function missingEvidence(code: string, L: Say) {
  const known = RISK_MISSING[code.toLowerCase()];
  return known ? L(known[0], known[1]) : code.toLowerCase().replaceAll("_", " ");
}

// 이전 판을 남기는 소스: git·SVN 이력과 페이지 이력
const VERSIONED = new Set(["github", "gitlab", "gitea", "forgejo", "bitbucket", "svn", "notion"]);

/**
 * 지워도 이전 판(git 이력·페이지 이력)에 값이 남는 노출인지 — 같은 GitHub라도 Actions 실행 로그·산출물은 git 이력이 아니다
 * (Actions 로그에 "이력 잔존"·"변경 이력 잔존"이 붙었다)
 *
 * @param e 노출 위치(소스 유형·위치)
 * @returns 이전 판을 남기는 소스(github·gitlab·svn·notion)의 저장소 파일·페이지면 true
 */
export function inHistory(e: { source_type: string; location?: string | null }) {
  return VERSIONED.has(e.source_type) && cleanupKind(e) !== "actions";
}

const ACCESS_BASIS: Record<string, [string, string]> = {
  GITHUB_REPOSITORY_COLLABORATORS: ["GitHub 저장소 협업자 목록", "GitHub repository collaborators"],
  AWS_S3_POLICY_ACL: ["AWS S3 정책·ACL", "AWS S3 policy and ACL"],
};

/**
 * 접근 가능한 사람 목록의 출처 문구
 *
 * @param basis 출처 코드 (예: 'GITHUB_REPOSITORY_COLLABORATORS')
 * @param L 문구 고르기 함수
 * @returns 표의 문구, 없으면 '코드 호스트 목록'
 */
export function accessBasis(basis: string | null | undefined, L: Say): string {
  return L(...(ACCESS_BASIS[basis ?? ""] ?? ["코드 호스트 목록", "Code host list"]));
}

// 발급 등록과 이은 근거 코드의 문구
const LINK_BASES: Record<string, [string, string]> = {
  PRIVATE_KEY_PUBLIC_KEY: ["개인키에서 계산한 공개 키 일치", "Public key derived from private key"],
  ENCRYPTED_OPENSSH_PUBLIC_HEADER: ["암호화 OpenSSH 공개 헤더 일치", "Encrypted OpenSSH public header match"],
  ENCRYPTED_OPENPGP_PUBLIC_HEADER: ["암호화 OpenPGP 공개 키 패킷 일치", "Encrypted OpenPGP public key packet match"],
  BEDROCK_SIGV4_SIGNER_ID: ["토큰이 주장하는 서명 키(미검증)", "Signer key claimed by the token (unverified)"],
  SIGV4_PRESIGNED_SIGNER_ID: ["토큰이 주장하는 SigV4 서명 키(미검증)", "Signer key claimed by the presigned token (unverified)"],
  IAM_ACCESS_KEY_LAST_USED: ["IAM 키 소유 계정 조회", "IAM key owning-account lookup"],
  GITHUB_APP_AUTHENTICATION: ["GitHub App 인증 관계", "GitHub App authentication link"],
  GITHUB_INSTALLATION_TOKEN_APP_ID: ["설치 토큰이 주장하는 App(미검증)", "App claimed by the installation token (unverified)"],
  GITHUB_TOKEN_CHECK_APP: ["토큰 확인 API의 App 연결", "App from GitHub's token check"],
  GITHUB_TOKEN_CHECK_USER: ["토큰 확인 API의 사용자 연결", "User from GitHub's token check"],
  GITHUB_VERIFIED_OWNER_EXPIRY: ["검증 응답의 소유 계정·만료 시각 일치", "Owner and expiry from verification match"],
  GITLAB_VERIFIED_TOKEN_ID: ["확인 응답의 토큰 ID 일치", "Token ID from verification match"],
  KUBECONFIG_PRIVATE_KEY_CERTIFICATE: ["kubeconfig 개인키·인증서 공개키 일치", "Kubeconfig private key and certificate binding"],
  VALUE_FINGERPRINT: ["비밀값 지문 일치", "Secret value fingerprint match"],
  PROVIDER_DIGEST: ["SaaS·클라우드가 준 해시 일치", "Provider hash match"],
  AUDIT_TOKEN_ID_BRIDGE: ["같은 감사 이벤트의 토큰 해시·발급 ID 연결", "Token hash and inventory ID joined by the same audit event"],
  PROVIDER_REPORTED_OWNER: ["발급 서비스가 보고한 같은 소유 계정", "Same owning account reported by the provider"],
  // 아래 SaaS·클라우드 관계는 근거 등급을 그대로 지닌다
  APP_KEY_FINGERPRINT_IMPORT: ["운영자 제출 App 공개키 지문 후보", "Operator-imported App public-key fingerprint candidate"],
  SECRET_SCANNING_VALUE: ["GitHub 비밀 검사 경고의 동일 값 후보", "Same-value candidate from a GitHub secret-scanning alert"],
};

/**
 * 발급 등록과 이은 근거의 문구
 *
 * 등록을 특정하는 근거는 인증 결과나 실제 권한과 따로 둔다.
 *
 * @param basis 연결 근거 코드 (예: 'VALUE_FINGERPRINT')
 * @param evidence 근거 등급 (VALUE · IDENTIFIER · OWNER, 그 밖에는 후보)
 * @param L 문구 고르기 함수
 * @returns 근거 문구
 */
export function linkBasis(basis: string | undefined, evidence: string | undefined, L: Say): string {
  if (basis && LINK_BASES[basis]) return L(...LINK_BASES[basis]);
  return evidence === "VALUE" ? L("값 일치", "Value match") : evidence === "IDENTIFIER" ? L("식별자 일치", "Identifier match")
    : evidence === "OWNER" ? L("같은 소유 계정", "Same owning account") : L("후보", "Candidate");
}

/**
 * 연결 근거가 입증하지 않는 것에 대한 주의 문구
 *
 * @param basis 연결 근거 코드
 * @param L 문구 고르기 함수
 * @returns 주의 문구, 따로 알릴 것이 없으면 null
 */
export function linkCaveat(basis: string | undefined, L: Say): string | null {
  if (basis === "PRIVATE_KEY_PUBLIC_KEY") return L("같은 공개 키가 다른 서비스에도 등록됐는지는 확인하지 않았습니다.",
    "Whether the same public key is registered with other services was not checked.");
  if (basis === "ENCRYPTED_OPENSSH_PUBLIC_HEADER") return L("공개 헤더만 연결했습니다. 인증은 확인하지 않았습니다.",
    "Only the public header is linked; authentication was not checked.");
  if (basis === "ENCRYPTED_OPENPGP_PUBLIC_HEADER") return L("평문 공개 키 패킷만 연결했습니다. 인증은 확인하지 않았습니다.",
    "Only the clear public key packet is linked; authentication was not checked.");
  if (basis === "BEDROCK_SIGV4_SIGNER_ID") return L("서명 미검증 · 신원 근거로 사용 불가. 토큰 안의 서명자 필드라 위조된 토큰도 같은 키를 주장할 수 있습니다.",
    "Signature not verified · not usable as identity evidence. It is the signer field inside the token, so a forged token can claim the same key.");
  if (basis === "SIGV4_PRESIGNED_SIGNER_ID") return L("서명 미검증 · 신원 근거로 사용 불가. 사전 서명 토큰 안의 서명자 필드라 위조된 토큰도 같은 키를 주장할 수 있습니다.",
    "Signature not verified · not usable as identity evidence. It is the signer field inside the presigned token, so a forged token can claim the same key.");
  if (basis === "GITHUB_VERIFIED_OWNER_EXPIRY") return L("GitHub가 알려 준 소유 계정과 초 단위 만료 시각이 같습니다. 값 일치는 아닙니다.",
    "Same owner and to-the-second expiry as GitHub reported; not a value match.");
  if (basis === "GITLAB_VERIFIED_TOKEN_ID") return L("찾은 토큰을 GitLab에 확인했을 때 알려 준 토큰 ID가 발급 목록의 토큰과 같습니다.",
    "The token ID GitLab reported for the found token is the listed token's ID.");
  if (basis === "IAM_ACCESS_KEY_LAST_USED") return L("키 ID로 소유 계정만 찾았습니다. IAM 사용자가 없으면 루트 키 후보입니다.",
    "Only the owning account was found from the key ID. With no IAM user returned, it is a root-key candidate.");
  if (basis === "APP_KEY_FINGERPRINT_IMPORT") return L("운영자가 제출한 App 공개키 지문과 일치한 후보입니다.",
    "A candidate matching an operator-imported App public-key fingerprint.");
  if (basis === "SECRET_SCANNING_VALUE") return L("GitHub 비밀 검사 경고의 값 지문과 같은 후보입니다.",
    "A candidate sharing the value fingerprint of a GitHub secret-scanning alert.");
  if (basis === "GITHUB_APP_AUTHENTICATION") return L("확인 시점에 해당 App으로 인증됐습니다.",
    "Authenticated as this App at the time of the check.");
  if (basis === "GITHUB_INSTALLATION_TOKEN_APP_ID") return L("서명 미검증 · 신원 근거로 사용 불가. 토큰 문자열의 App ID라 위조된 문자열도 같은 App을 주장할 수 있습니다.",
    "Signature not verified · not usable as identity evidence. It is the App ID in the token text, so a forged string can claim the same App.");
  if (basis === "GITHUB_TOKEN_CHECK_APP" || basis === "GITHUB_TOKEN_CHECK_USER") return L("GitHub의 Check a token이 이 토큰의 App·사용자로 답했습니다.",
    "GitHub's Check a token named this token's app and user.");
  if (basis?.startsWith("KUBECONFIG_")) return L("개인키와 클라이언트 인증서의 연결입니다.",
    "The private key is bound to a client certificate.");
  if (basis === "AUDIT_TOKEN_ID_BRIDGE") return L("같은 감사 이벤트의 토큰 해시와 ID로 연결했습니다(관측 당시 기준).",
    "Linked by the token hash and ID in the same audit event (as observed then).");
  if (basis === "PROVIDER_REPORTED_OWNER") return L("소유 계정만 같습니다. 같은 계정의 다른 자격증명과 구별하지 못합니다.",
    "Only the owner matches; it cannot be told apart from the owner's other credentials.");
  return null;
}

/** 연동 목록 이름 코드별 [한국어, 영어] 이름 */
const ISSUER_LIST_NAMES: Record<string, [string, string]> = {
  AWS_IAM_ACCESS_KEYS: ["IAM 액세스 키 목록", "IAM access key list"],
  AWS_IAM_SERVICE_CREDENTIALS: ["IAM 서비스 자격 증명 목록", "IAM service-specific credential list"],
  GITHUB_SECRET_SCANNING: ["GitHub 비밀 검사 경보", "GitHub secret scanning alert"],
  AWS_API_GATEWAY_API_KEYS: ["API Gateway 키 값 목록", "API Gateway key value list"],
  AWS_APPSYNC_API_KEYS: ["AppSync 키 값 목록", "AppSync key value list"],
  AWS_LOCATION_API_KEYS: ["Location 키 값 목록", "Location key value list"],
  AWS_IVS_STREAM_KEYS: ["IVS 스트림 키 값 목록", "IVS stream key value list"],
  GITLAB_DEPLOY_TOKENS: ["GitLab 배포 토큰 목록", "GitLab deploy token list"],
  GITLAB_TOKEN_VALUES: ["GitLab 토큰 값 목록", "GitLab token value list"],
};
/** 처음 본 시각 + 최대 수명 판정의 근거 시각 종류별 [한국어, 영어] 이름 */
const EVIDENCE_NAMES: Record<string, [string, string]> = {
  FIRST_SEEN: ["처음 본 지", "first seen"], SLACK_MESSAGE: ["Slack 메시지 올린 지", "Slack message posted"],
  FILE_MODIFIED: ["파일을 고친 지", "file changed"], REPOSITORY_PUSH: ["저장소 마지막 푸시 뒤", "last push to the repository"],
};

/**
 * 시간 길이를 가장 큰 단위 하나로(분·시간·일·개월) — "3일", "1시간"
 *
 * @param seconds 초
 * @param L 문구 고르기 함수
 */
function spanText(seconds: number, L: Say): string {
  const day = 86_400;
  const [n, ko, en] = seconds >= 60 * day ? [Math.floor(seconds / (30 * day)), "개월", "month"]
    : seconds >= day ? [Math.floor(seconds / day), "일", "day"]
    : seconds >= 3600 ? [Math.floor(seconds / 3600), "시간", "hour"] : [Math.max(1, Math.floor(seconds / 60)), "분", "minute"];
  return L(`${n}${ko}`, `${n} ${en}${n === 1 ? "" : "s"}`);
}

/** 한국어 목적격 조사: 마지막 글자에 받침이 있으면 "을", 없으면 "를" */
function objectParticle(word: string): string {
  const code = word.charCodeAt(word.length - 1) - 0xac00;
  return code >= 0 && code < 11172 && code % 28 === 0 ? "를" : "을";
}

/**
 * 기록 단계 판정(서비스에 묻지 않고 저장된 기록으로 본 유효성)의 까닭 한 줄
 *
 * @param v 자격증명의 유효성
 * @param L 문구 고르기 함수
 * @param now 기준 시각(밀리초)
 * @returns "처음 본 지 3일, 이 토큰은 최대 1시간"·"IAM 액세스 키 목록에서 비활성, 12-12 수집" 같은 문구, 기록 단계 판정이 아니면 null
 * @example recordStageBasis({ state: "inactive", basis: "ISSUER_LIST", reason: "ISSUER_LIST_STATE", issuer_list: "AWS_IAM_ACCESS_KEYS", at: "2026-12-12T00:00:00Z" }, L)
 */
export function recordStageBasis(v: CredentialRecord["verification"], L: Say, now = Date.now()): string | null {
  const day = (at?: string | null) => at ? `${at.slice(5, 7)}-${at.slice(8, 10)}` : "—";
  const list = v.issuer_list ? L(...(ISSUER_LIST_NAMES[v.issuer_list] ?? [v.issuer_list, v.issuer_list])) : "";
  if (v.basis === "MAX_LIFETIME" && v.lifetime) {
    const [ko, en] = EVIDENCE_NAMES[v.lifetime.evidence] ?? EVIDENCE_NAMES.FIRST_SEEN;
    const ago = spanText(Math.max(0, (now - Date.parse(v.lifetime.evidence_at)) / 1e3), L);
    const most = spanText(v.lifetime.max_lifetime_seconds, L);
    return L(`${ko} ${ago}, 이 토큰은 최대 ${most}`, `${en} ${ago} ago; this token lasts at most ${most}`);
  }
  if (v.basis === "ISSUER_LIST" && v.reason === "NOT_IN_LATEST_COMPLETE_LISTING")
    return L(`${list}에서 사라짐, 마지막으로 본 때 ${day(v.last_seen_at)}`, `Gone from the ${list}; last seen ${day(v.last_seen_at)}`);
  if (v.basis === "ISSUER_LIST") {
    const word = ISSUER_STATE[v.state](L);
    return v.state === "active"
      ? L(`${list}에서 ${word}, ${day(v.at)} 수집 · 서비스에 직접 묻지는 않음`, `${word} in the ${list}, collected ${day(v.at)} · not asked from the service`)
      : L(`${list}에서 ${word}, ${day(v.at)} 수집`, `${word} in the ${list}, collected ${day(v.at)}`);
  }
  // GitLab 트리거·러너 등록 토큰·오류 추적 키는 연결마다 관리자가 '토큰 값 읽기'를 승인해야 읽는다
  if (v.reason === "ISSUER_LIST_NOT_CONNECTED" && v.issuer_list === "GITLAB_TOKEN_VALUES")
    return L("GitLab 연결에서 '토큰 값 읽기'를 승인하면 판정됩니다", "Judged once 'Read token values' is approved on the GitLab connection");
  if (v.reason === "ISSUER_LIST_NOT_CONNECTED")
    return L(`${list}${objectParticle(list)} 모으는 연동이 있으면 판정됩니다`, `Judged once an integration collects the ${list}`);
  return null;
}

// 유효성 화면 표시(서버 display) 코드
type Display = NonNullable<CredentialRecord["verification"]["display"]>;
// 표시마다의 풍선 한 줄
const VALIDITY_TIP: Record<Display, [string, string]> = {
  ACTIVE: ["서비스가 이 키를 받았습니다", "The service accepted this key"],
  INACTIVE: ["서비스·발급 목록에서 꺼진 키입니다", "The service or its key list shows this key is off"],
  AUTH_FAILED: ["서비스가 이 키를 거절했습니다", "The service rejected this key"],
  EXPIRED: ["사용 기한이 지났습니다", "Its validity period has passed"],
  FORMAT_ERROR: ["키 모양이 이 서비스 규칙과 다릅니다", "The key does not follow this service's format"],
  IDENTIFIER_ONLY: ["비밀 값 없이 ID만 있어 확인할 수 없습니다", "Only the ID is exposed without its secret, so it cannot be checked"],
  PAIR_MISSING: ["비밀 값은 노출됐지만 확인에 필요한 ID·주소가 같은 파일에 없습니다", "The secret is exposed, but the ID or address needed to check it is not in the same file"],
  CHECK_FAILED: ["서비스가 답하지 않았습니다(다시 확인합니다)", "The service did not answer (it will be checked again)"],
  UNSUPPORTED: ["이 종류는 확인할 방법이 없습니다", "There is no way to check this kind of key"],
  CHECK_OFF: ["환경 설정에서 확인을 꺼 두었습니다. 켜면 확인합니다", "Checks are off in Settings. Turn them on to check it"],
  CHECK_PENDING: ["다음 검사에서 확인합니다", "The next scan will check it"],
};
// 표시의 기본 한 줄과 다른 까닭(서버 why)의 한 줄 — 할 일이 있으면 그것을 적는다
const VALIDITY_WHY: Record<string, [string, string]> = {
  LOGIN_CHECK_OFF: ["환경 설정에서 ‘로그인해서 확인’을 켜면 확인합니다", "Turn on ‘Check by signing in’ in Settings to check it"],
  PAID_CHECK_OFF: ["환경 설정에서 ‘유료 조회 허용’을 켜면 확인합니다", "Turn on ‘Allow paid lookups’ in Settings to check it"],
  HOST_NOT_LISTED: ["같은 파일의 서버 주소를 환경 설정 › 회사 서버 주소에서 승인하면 자동 확인합니다", "Approve the server address under Settings › Company server addresses to check it automatically"],
  EXCLUDED: ["예전 설정으로 확인에서 뺀 키입니다", "An earlier setting left this key out of checks"],
  SERVER_ERROR: ["서비스 서버에 오류가 났습니다(다시 확인합니다)", "The service had a server error (it will be checked again)"],
  OTHER_SERVER: ["다른 서버에서 만든 키일 수 있어 판정하지 못했습니다", "It may belong to another server, so it could not be decided"],
  KEY_FORMAT: ["값 모양이 확인 요청에 맞지 않아 판정하지 못했습니다", "The value does not fit the check request, so it could not be decided"],
  AMBIGUOUS: ["서비스의 답으로 판정하지 못했습니다(다시 확인합니다)", "The service's answer could not decide it (it will be checked again)"],
};
// 식별자 룰을 같은 파일의 비밀 값으로 확인한 결과(까닭 PAIR_CHECKED)
const PAIR_CHECKED_TIP: Partial<Record<Display, [string, string]>> = {
  ACTIVE: ["같은 파일의 비밀 값으로 확인해 서비스가 받았습니다", "Checked with the secret in the same file, and the service accepted it"],
  AUTH_FAILED: ["같은 파일의 비밀 값으로 확인해 서비스가 거절했습니다", "Checked with the secret in the same file, and the service rejected it"],
};

/**
 * 유효성 표시의 풍선 한 줄(목록 칩·상세 칩 아래)
 *
 * @param c 자격증명 유형과 검증 결과
 * @returns "다음 검사에서 확인합니다" 같은 한 문장, 서버 표시가 없으면 null
 */
export function validityTip(c: Pick<CredentialRecord, "verification" | "credential_type">, L: Say): string | null {
  const v = c.verification;
  if (!v.display) return null;
  if (v.why === "HOST_NOT_LISTED" && (c.credential_type === "DB_CONNECTION_STRING" || c.credential_type === "DATABASE_PASSWORD")) {
    return L("환경 설정에서 회사 서버 주소를 승인하고 ‘활성 여부 확인’과 ‘로그인해서 확인’을 켜세요.",
      "In Settings, approve the address under Company server addresses and turn on Activity check and Check by signing in.");
  }
  const tip = (v.why === "PAIR_CHECKED" ? PAIR_CHECKED_TIP[v.display] : VALIDITY_WHY[v.why ?? ""]) ?? VALIDITY_TIP[v.display];
  return L(...tip);
}

/**
 * 검증 결과의 근거 문구
 *
 * @param c 자격증명 행
 * @param L 문구 고르기 함수
 * @returns 발급 목록의 상태, 인증 확인 결과, 검증하지 않은 이유 같은 문구
 */
export function verifyBasis(c: CredentialRecord, L: Say): string {
  const service = serviceName(c.provider);
  const { state, basis, reason } = c.verification;
  const recorded = recordStageBasis(c.verification, L);
  if (recorded) return recorded;
  if (reason === "NOT_IN_LATEST_COMPLETE_LISTING" || reason === "ISSUER_REPORTED_ENDED_AFTER_VERIFICATION") return L(...CREDENTIAL_REASONS[reason]);
  if (!c.exposed && state === "unknown") return L("노출 없음 · 미검증", "Not exposed · not verified");
  if (basis === "ISSUER_REPORTED") return L(`${service} 발급 목록의 상태`, `State in the ${service} inventory`);
  if (basis === "LINKED_PAIR_ACTIVE_VERIFICATION") return L("같은 키 쌍의 인증 확인", "Authentication check of the same key pair");
  if (reason === "VERIFICATION_EXCLUDED") return L("예전 설정으로 자동 검증에서 뺀 기록", "Left out of automatic verification by an earlier setting");
  // 확인하지 않은 키: 서버 표시의 한 줄(확인 전 — 다음 검사에서 확인, 확인 안 함 — 켤 설정)
  if (reason === "NOT_REQUESTED") return validityTip(c, L) ?? L("환경 설정에서 확인을 꺼 두었습니다", "Checks are off in Settings");
  if (reason && /ONLY$/.test(reason)) return L("키 일부만 노출 · 검증 불가", "Only part of the key exposed · cannot verify");
  if (reason && reason.includes("NOT_SUPPORTED")) return L("검증 미지원 유형", "Type not verified");
  if (basis === "ACTIVE_VERIFICATION") {
    if (state === "active") return L(`${service} 인증 확인`, `${service} authentication check`);
    if (state === "failed") return L(`${service} 거절`, `${service} rejected it`);
    if (state === "expired") return L(`${service}에서 만료로 확인`, `${service} reports it expired`);
    return L(`${service} 확인 실패`, `${service} check failed`);
  }
  if (basis === "IAM_OWNER_LOOKUP") return L("소유 계정의 IAM 기록", "IAM record of the owning account");
  if (basis === "IAM_INVENTORY") return L("IAM 발급 목록", "IAM inventory");
  return L("검증 기록 없음", "Never verified");
}

/**
 * 권한 근거 한 줄: 권한 이름과 온 곳
 *
 * @param names 권한 이름들
 * @param basis 온 곳 (VERIFICATION 찾은 키의 확인 응답, INVENTORY 발급 목록)
 * @param L 문구 고르기 함수
 * @returns "권한: repo, admin:org (확인 응답에서)" — 온 곳을 모르면 괄호를 뺀다
 */
export function scopeLine(names: string[], basis: string | null | undefined, L: Say): string {
  const from = basis === "INVENTORY" ? L(" (발급 목록에서)", " (from the inventory)")
    : basis === "VERIFICATION" ? L(" (확인 응답에서)", " (from the check response)") : "";
  return L(`권한: ${names.join(", ")}${from}`, `Permissions: ${names.join(", ")}${from}`);
}

/**
 * 자격증명 행의 권한 근거 한 줄 (scopeLine) — 위험 규칙(rulesFor)의 권한 근거
 *
 * @param c 자격증명 행 (scopes·scopes_basis)
 * @param L 문구 고르기 함수
 */
function scopeBasis(c: CredentialRecord, L: Say): string {
  return scopeLine((c.scopes ?? []).map(scope => scope.name), c.scopes_basis, L);
}

/**
 * 마지막 사용 시각의 근거 문구
 *
 * @param c 자격증명 행
 * @param L 문구 고르기 함수
 * @returns 발급 목록·감사 로그 근거 문구, 마지막 사용이 없으면 usageGap의 문구
 */
export function usageBasis(c: CredentialRecord, L: Say): string {
  if (!c.last_used) return usageGap(c, L);
  if (c.last_used.basis === "ISSUER_REPORTED") return L(`${serviceName(c.provider)} 발급 목록의 마지막 사용 시각`, `Last use in the ${serviceName(c.provider)} inventory`);
  if (c.last_used.basis === "AUDIT_OBSERVED" || c.last_used.basis === "GITHUB_AUDIT") return L("수집한 감사 로그가 이 자격증명을 명시한 마지막 사용", "Last collected audit use explicitly naming this credential");
  return L(`${serviceName(c.provider)} 사용 기록`, `${serviceName(c.provider)} usage record`);
}

/**
 * 마지막 사용을 모르는 이유의 문구
 *
 * @param c 자격증명 행
 * @param L 문구 고르기 함수
 * @returns IAM 조회 상태, 발급 목록에 사용 기록 없음, 사용 기록 미연결 가운데 하나
 */
export function usageGap(c: CredentialRecord, L: Say): string {
  if (c.issued?.provider === "aws_iam" && c.issued.last_used_status === "NO_INFORMATION") return L("IAM 조회는 완료됐지만 마지막 사용 시각이 없습니다", "IAM lookup completed without a last-use timestamp");
  const reason = lastUseGap(c, L);
  if (reason) return reason;
  return c.issued ? L(`${serviceName(c.provider)} 발급 목록에 사용 기록 없음`, `No usage in the ${serviceName(c.provider)} inventory`)
    : L(`${serviceName(c.provider)} 사용 기록 미연결`, `${serviceName(c.provider)} usage logs not connected`);
}

/**
 * 자격증명 하나의 위험 규칙 목록
 *
 * 노출 범위, 유효성, 권한, 수명, 사용, 관리, 책임 분류마다 근거가 있는 규칙을 만들고, 근거가 없으면 unknown 규칙으로 남긴다.
 *
 * @param c 자격증명 행
 * @param L 문구 고르기 함수
 * @param locale 화면 언어 (날짜 표기)
 * @param now 기준 시각 (ms)
 * @returns 규칙 목록 (만든 순서)
 */
export function rulesFor(c: CredentialRecord, L: Say, locale: Locale, now = Date.now()): Rule[] {
  const rules: Rule[] = [];
  const iam = awsPermissionEvidence(c);
  const add = (axis: Axis, tone: Tone, label: string, desc: string, cat: string, evidence: string, remedy: Remedy | null) =>
    rules.push({ id: `${c.id}:${rules.length}`, axis, tone, label, desc, cat, evidence, remedy });
  const SCOPE = L("노출 범위", "Exposure scope"), VALID = L("유효성", "Validity"), PERM = L("권한", "Permissions"),
    LIFE = L("수명", "Lifetime"), USE = L("사용", "Usage"), MGMT = L("관리", "Management");
  const current = c.exposures.filter(e => e.current);
  const vis = worstVis(c);
  // 그 공개 범위의 노출 위치를 부르는 낱말(저장소·페이지·채널·작업·버킷·올린 파일) — Teams 채널·Jenkins 작업에도 "저장소"·"프로젝트"라고 했다
  const placeWords = (visibility: string, lang: "ko" | "en") => {
    const words = [...new Set(current.filter(e => e.visibility === visibility).map(e => PLACE_WORDS[cleanupKind(e)][lang === "ko" ? 0 : 1]))];
    return words.length ? words.join(lang === "ko" ? "·" : " or ") : lang === "ko" ? "위치" : "location";
  };
  const first = current.map(e => e.first_seen_at).filter(Boolean).sort()[0] ?? null;
  if (vis === "public") add("exposure", "bad", L("공개 위치에 노출", "Exposed in a public location"), L("로그인 없이 누구나 볼 수 있는 위치에서 값이 발견됐습니다. 이미 복사됐다고 보고 폐기해야 합니다.", "Found where anyone can see it without signing in. Assume it was copied and revoke it."), SCOPE, `${L("노출 탐지", "Exposure detection")} · ${fmtDT(first, locale)}`, "revoke");
  // 항목 이름도 공개·비공개 둘로 — 조직 전체 공유·그룹 내부는 비공개로 묶는다. 볼 수 있는 사람의 차이는 설명과 색(warn·good)으로
  if (vis === "org") add("exposure", "warn", L("비공개 위치에 노출", "Exposed in a private location"), L(`비공개지만 조직에 로그인한 사용자 누구나 볼 수 있는 ${placeWords("org", "ko")}에 값이 있습니다.`, `Private, but anyone signed in to the organization can see the ${placeWords("org", "en")} holding the value.`), SCOPE, L("노출 탐지 · 공유 설정 조회", "Exposure detection · sharing settings"), "cleanup");
  if (vis === "internal") add("exposure", "warn", L("비공개 위치에 노출", "Exposed in a private location"), L(`비공개지만 일부 구성원이 볼 수 있는 ${placeWords("internal", "ko")}에 값이 있습니다.`, `Private, but some members can see the ${placeWords("internal", "en")} holding the value.`), SCOPE, L("노출 탐지 · 위치 공개 범위", "Exposure detection · location visibility"), "cleanup");
  if (vis === "private") add("exposure", "good", L("비공개 위치에 노출", "Exposed in a private location"), L(`볼 수 있는 사람이 제한된 비공개 ${placeWords("private", "ko")}입니다.`, `A private ${placeWords("private", "en")}, so few people can see it.`), SCOPE, L("노출 탐지 · 위치 공개 범위", "Exposure detection · location visibility"), null);
  if (current.some(e => inHistory(e))) add("exposure", "warn", L("변경 이력 잔존", "Kept in change history"), L("파일이나 페이지에서 지워도 이전 커밋·페이지 기록으로 볼 수 있습니다.", "Deleting it from the file or page still leaves it in earlier commits or page history."), SCOPE, L("노출 탐지 · 이력을 보관하는 위치", "Exposure detection · a location that keeps history"), "cleanup");
  const locations = locationCount(c);
  if (locations > 1) add("exposure", "warn", L(`여러 위치에 노출 (${groupNum(locations)}곳)`, `Exposed in ${groupNum(locations)} places`), L("같은 값이 서로 다른 위치에서 발견됐습니다. 모두 정리해야 합니다.", "The same value was found in several places. Every one needs cleanup."), SCOPE, L("노출 탐지", "Exposure detection"), "cleanup");
  const verifyAt = c.verification.at ? ` · ${fmtDT(c.verification.at, locale)}` : "";
  if (c.verification.state === "active") add("likelihood", "bad", L("활성 상태 확인", "Confirmed active"),
    c.verification.basis === "ISSUER_REPORTED" ? L("발급 서비스가 관측 시점에 활성으로 보고했습니다. 인증 검증 결과는 아닙니다.", "The issuer reported active status at observation time; this is not an authentication check.")
      : L("확인 시점에 인증에 성공했습니다.", "Authentication succeeded at check time."),
    VALID, c.verification.basis === "ISSUER_REPORTED" ? verifyBasis(c, L) + verifyAt : `${L("확인 시점 결과", "Result at check time")} · ${fmtDT(c.verification.at, locale)}`, "revoke");
  if (c.verification.state === "revoked") add("likelihood", "good",
    c.verification.issuer_state === "DELETED" ? L("발급 서비스 기준 삭제", "Per issuer: deleted")
      : c.verification.basis === "ISSUER_REPORTED" ? verifyLabel("revoked", L, "ISSUER_REPORTED") : L("폐기 확인", "Revocation confirmed"),
    c.verification.basis === "ISSUER_REPORTED" ? L("발급 서비스가 해당 관측 시점의 종료 상태를 보고했습니다.", "The issuer reported an ended state at the observation time.")
      : L("발급 서비스에서 더 이상 인증되지 않습니다.", "The issuer no longer accepts it."), VALID, verifyBasis(c, L) + verifyAt, null);
  if (c.verification.state === "failed") add("likelihood", "good", L("거절됨", "Rejected"), L("발급 서비스에서 인증을 거절했습니다.", "The issuer rejected the authentication request."), VALID, verifyBasis(c, L) + verifyAt, null);
  if (c.verification.state === "inactive") add("likelihood", "good", L("비활성 상태", "Inactive"), L("발급 서비스에서 비활성으로 표시돼 있습니다.", "The issuer marks it inactive."), VALID, verifyBasis(c, L) + verifyAt, null);
  if (c.verification.state === "expired") add("likelihood", "good", L("만료", "Expired"), L("만료돼 더 이상 인증되지 않습니다.", "It has expired and no longer authenticates."), VALID, verifyBasis(c, L) + verifyAt, null);
  if (c.scopes?.length && hasWrite(c) && !revoked(c)) add("likelihood", "warn", L("쓰기·관리 권한 관측", "Write or admin scopes observed"), `${L("발급 서비스가 보고한 권한: ", "Issuer-reported scopes: ")}${c.scopes.filter(s => s.write).map(s => s.name).join(", ")}`, PERM, scopeBasis(c, L), "scope");
  if (c.scopes?.length && !hasWrite(c)) add("likelihood", "unknown", L("읽기 권한 관측", "Read scopes observed"), L("보고된 권한에서 쓰기 항목을 찾지 못했습니다.", "No write scope was found in the reported scopes."), PERM, scopeBasis(c, L), null);
  if (noExpiry(c)) add("likelihood", "warn", L("만료일 없음", "No expiry date"), L("직접 폐기하기 전까지 계속 쓸 수 있습니다.", "It keeps working until someone revokes it."), LIFE, L("발급 목록의 만료일 필드", "Expiry field in the issuance inventory"), "scope");
  if (expSoon(c, now)) {
    const left = timeLeft(c.expires_at, now)!;
    add("likelihood", "good", "hours" in left ? L(`${left.hours}시간 뒤 만료`, `Expires in ${left.hours} hour${left.hours === 1 ? "" : "s"}`)
      : L(`${left.days}일 뒤 만료`, `Expires in ${left.days} day${left.days === 1 ? "" : "s"}`),
      L("만료일이 가까워 노출 기간이 짧습니다.", "The expiry is close, which keeps the exposure window short."), LIFE, L("발급 목록의 만료일 필드", "Expiry field in the issuance inventory"), null);
  }
  // 지난 만료 시각은 기록의 날짜이지 발급처의 답이 아니다. 위의 검증 결과를 대신하지 않는다
  if (expiryPassed(c, now) && !ended(c)) add("likelihood", "good", L("만료 시각 지남", "Expiry time passed"),
    L("기록된 만료 시각이 지났습니다. 검증 결과가 있으면 그것을 따르세요.", "The recorded expiry time has passed. A verification result takes precedence."),
    LIFE, L("기록된 만료 시각", "Recorded expiry time"), null);
  const used = time(c.last_used?.at);
  if (used !== null && now - used < 7 * DAY) add("likelihood", "warn", L(`최근 사용 (${rel(c.last_used!.at, locale, now)})`, `Used recently (${rel(c.last_used!.at, locale, now)})`), L("최근에도 쓰이고 있어 폐기 전에 사용처를 확인해야 합니다.", "It is still in use, so find where before revoking it."), USE, usageBasis(c, L), "revoke");
  if (stale(c, now)) add("likelihood", "warn", L("90일 이상 미사용", "Unused for 90+ days"), L("오래 쓰이지 않았습니다. 폐기해도 영향이 적을 가능성이 큽니다.", "Unused for a long time. Revoking it is likely low impact."), USE, usageBasis(c, L),
    targetReasons(c, now).hit.includes("dormant") ? "unused" : "revoke");
  if (c.verification.state === "unknown" && c.exposed) add("unknown", "unknown", L("활성 여부 미확인", "Activity unknown"), L("검증하지 않았습니다. 비활성이라고 판단하지 마세요.", "Not verified. Do not treat it as inactive."), VALID, verifyBasis(c, L), null);
  if (iam.policyObserved) add("likelihood", iam.broadPolicy ? "warn" : "unknown",
    iam.broadPolicy ? L("전체 허용(*) IAM 정책", "Allow-all (*) IAM policy") : L("IAM 정책 관측", "IAM policies observed"),
    L("주체에 연결된 정책 · 실제 접근 권한 미평가", "Attached policies · effective access not evaluated"),
    PERM, `${iam.policies.join(", ") || L("연결 정책 없음", "No attached policies")}${iam.historical ? L(" · 과거 관측", " · historical") : iam.partial ? L(" · 부분 수집", " · partial") : ""}`, "scope");
  if (iam.simulationObserved) add("likelihood", iam.actions.some(a => a.risk !== "READ") ? "warn" : "unknown",
    L("정책 시뮬레이션 수집", "Policy simulation collected"),
    L("리소스 *와 요청 조건 없는 시뮬레이션입니다. 미평가 항목은 권한 상세에서 확인하세요.", "Simulation on resource * without request context. See permission details for what was not evaluated."),
    PERM, L(`시뮬레이션 결과${iam.partial ? " · 부분 수집" : ""}`, `Simulation results${iam.partial ? " · partial" : ""}`), "scope");
  if (!c.scopes?.length && !iam.policyObserved && !iam.simulationObserved) add("unknown", "unknown", L("권한 범위 미확인", "Permissions unknown"), L("발급 서비스에서 권한 정보를 받지 못했습니다.", "The issuer provided no permission info."), PERM, c.issued ? L("발급 목록에 권한 정보 없음", "No permission info in the inventory") : L("발급 목록 없음", "No issuance inventory"), null);
  if (!c.last_used && !ended(c)) add("unknown", "unknown", c.issued?.provider === "aws_iam" && c.issued.last_used_status === "NO_INFORMATION" ? L("마지막 사용 시각 없음", "No last-use timestamp") : L("마지막 사용 미확인", "Last use unknown"), usageGap(c, L), USE, usageGap(c, L), null);
  return rules;
}

type Pair = [string, string];
type Guide = { title: Pair; link: [string, string, string] | null; steps: Pair[] };

// 발급처별 폐기 가이드. {name}은 자격증명, {issuer}는 소유 계정, {hint}는 가린 값이다.
// JSON 배열은 string[]으로 추론되므로 Guide 모양으로 단언한다
const GUIDES = guides as unknown as { revoke: Record<string, Guide>; generic: Guide;
  cleanup: Record<ReturnType<typeof cleanupKind>, Pair[]>; scope: Pair[]; rotate: Pair[]; unused: Pair[] };
const { revoke: REVOKE, generic: GENERIC, cleanup: CLEANUP, scope: SCOPE_STEPS, rotate: ROTATE_STEPS, unused: UNUSED_STEPS } = GUIDES;

/** 조치 가이드 하나: 제목, 근거 규칙, 단계, 바로 가기 링크 */
export type RemedItem = { id: Remedy; title: string; rule: string; steps: string[]; link: [string, string] | null };

/**
 * 소스 유형에 맞는 정리 방식
 *
 * @param sourceType 소스 유형 (예: 'github')
 * @returns git(GitHub·GitLab·Gitea·Forgejo·Bitbucket), svn, doc(Notion), chat(Slack·Teams), build(Jenkins), bucket(그 밖 — Amazon S3와 S3 호환 저장소 등)
 */
export function locKind(sourceType: string): "git" | "svn" | "doc" | "chat" | "build" | "bucket" {
  // forgejo: Forgejo 연결의 gitea 원천은 화면에 그 카드로 온다(자격증명 목록 API)
  if (sourceType === "github" || sourceType === "gitlab" || sourceType === "gitea" || sourceType === "forgejo" || sourceType === "bitbucket") return "git";
  if (sourceType === "svn") return "svn";
  if (sourceType === "notion") return "doc";
  if (sourceType === "slack" || sourceType === "teams") return "chat";
  if (sourceType === "jenkins") return "build";
  return "bucket";
}

/**
 * 정리 안내의 종류: 위치 종류(locKind)에 더해 GitHub Actions 실행 로그·산출물(actions — 위치 접두 actions/runs·actions/artifacts,
 * github/actions_collector_sync.py)과 올린 배포물(upload)을 가른다 — Actions 로그에 git 이력 다시 쓰기,
 * 올린 배포물에 버킷 객체 삭제 안내가 나왔다
 *
 * @param e 노출 위치(소스 유형·위치)
 */
export function cleanupKind(e: { source_type: string; location?: string | null }): ReturnType<typeof locKind> | "actions" | "upload" {
  if (e.source_type === "inline") return "upload";
  if (e.source_type === "github" && /^\/?actions\/(runs|artifacts)\//.test(e.location ?? "")) return "actions";
  return locKind(e.source_type);
}

/** 정리 종류마다 그 위치를 부르는 낱말 [한국어, 영어] */
const PLACE_WORDS: Record<ReturnType<typeof cleanupKind>, [string, string]> = {
  git: ["저장소", "repository"], svn: ["저장소", "repository"], actions: ["저장소", "repository"], doc: ["페이지", "page"], chat: ["채널", "channel"],
  build: ["작업", "job"], bucket: ["버킷", "bucket"], upload: ["올린 파일", "uploaded file"],
};

/**
 * 자격증명에 필요한 조치 가이드 목록
 *
 * 검증 결과가 폐기·인증 실패·비활성·만료가 아니면 폐기, 현재 노출 위치가 있으면 정리,
 * 조치 대상의 만료 임박 사유가 있으면 만료 전 교체, 휴면·미사용 사유가 있으면 미사용 키 조치,
 * 쓰기 권한이 있거나 만료일이 없으면 권한 축소 가이드를 넣는다. 조치를 하면 그 항목이 사라진다.
 *
 * @param c 자격증명 행
 * @param L 문구 고르기 함수
 * @param locale 화면 언어(만료일 표기)
 * @param now 기준 시각 (ms)
 * @returns 조치 가이드 (폐기 · 정리 · 만료 전 교체 · 미사용 키 조치 · 권한 순)
 */
export function remediationFor(c: CredentialRecord, L: Say, locale: Locale, now = Date.now()): RemedItem[] {
  const pick = (pair: [string, string]) => L(pair[0], pair[1]);
  const ids = remediationStepIds(c, now);
  const items: RemedItem[] = [];
  if (ids.includes("revoke")) {
    const guide = REVOKE[c.provider] ?? GENERIC;
    items.push({ id: "revoke", title: pick(guide.title), rule: c.verification.state === "active" ? L("활성 상태 확인", "Confirmed active") : L("활성 여부 미확인", "Activity unknown"),
      steps: guide.steps.map(pick), link: guide.link ? [L(guide.link[0], guide.link[1]), guide.link[2]] : null });
  }
  const current = c.exposures.filter(e => e.current);
  if (ids.includes("cleanup")) {
    const kinds = Array.from(new Set(current.map(cleanupKind)));
    items.push({ id: "cleanup", title: L("노출 원본과 이력 정리", "Clean up the source and its history"),
      rule: worstVis(c) === "public" ? L("공개 위치에 노출", "Exposed in a public location")
        : current.some(e => inHistory(e)) ? L("변경 이력 잔존", "Kept in change history") : L("노출 위치에 남아 있음", "Still in the exposed location"),
      steps: kinds.flatMap(kind => CLEANUP[kind].map(pick)), link: null });
  }
  if (ids.includes("rotate")) {
    const left = timeLeft(c.expires_at, now);
    const day = fmtDay(c.expires_at, locale, undefined, now);
    items.push({ id: "rotate", title: L("만료 전 교체", "Rotate before expiry"),
      rule: left && "hours" in left ? L(`${left.hours}시간 뒤 만료(${day})`, `Expires in ${left.hours}h (${day})`)
        : L(`${left?.days ?? 0}일 뒤 만료(${day})`, `Expires in ${left?.days ?? 0} days (${day})`),
      steps: ROTATE_STEPS.map(pick), link: null });
  }
  if (ids.includes("unused")) {
    const used = time(c.last_used?.at);
    const days = (at: number) => Math.floor((now - at) / DAY);
    const created = time(c.created_at);
    items.push({ id: "unused", title: L("미사용 키 조치", "Act on unused key"),
      rule: used !== null ? L(`마지막 사용 ${days(used)}일 전`, `Last used ${days(used)} days ago`)
        : L(`사용 기록 없음 · 만든 지 ${created === null ? "—" : days(created)}일`, `Never used · created ${created === null ? "—" : days(created)} days ago`),
      steps: UNUSED_STEPS.map(pick), link: null });
  }
  if (ids.includes("scope")) items.push({ id: "scope", title: L("권한 축소·만료일 설정", "Reduce permissions and set an expiry"),
    rule: hasWrite(c) ? L("쓰기·관리 권한 보유", "Has write or admin access") : L("만료일 없음", "No expiry date"), steps: SCOPE_STEPS.map(pick), link: null });
  return items;
}

/**
 * 가이드 단계의 자리표시를 채움 (넣는 값은 HTML 이스케이프)
 *
 * @param step 단계 (HTML, {name}·{issuer}·{hint} 포함)
 * @param name 자격증명 이름
 * @param issuer 소유 계정
 * @param hint 가린 값
 * @returns 채운 단계 (넣은 값의 &·<·>·"·'는 이스케이프한다)
 */
export function fillSteps(step: string, name: string, issuer: string, hint: string) {
  const escape = (value: string) => value.replace(/[&<>"']/g, ch => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch]!));
  return step.replaceAll("{name}", escape(name)).replaceAll("{issuer}", escape(issuer)).replaceAll("{hint}", escape(hint));
}

/**
 * 가이드 단계를 복사용 일반 텍스트로 바꿈
 *
 * @param steps 단계 (HTML)
 * @param name 자격증명 이름
 * @param issuer 소유 계정
 * @param hint 가린 값
 * @returns '1. …' 형식의 줄들 (b·code 태그를 지우고 자리표시를 채운다)
 */
export function plainSteps(steps: string[], name: string, issuer: string, hint: string) {
  // 고정된 가이드는 b·code 서식만 쓴다. 결과는 복사용 일반 텍스트다
  return steps.map((step, index) => `${index + 1}. ${step.replaceAll("<b>", "").replaceAll("</b>", "")
    .replaceAll("<code>", "").replaceAll("</code>", "").replaceAll("{name}", name).replaceAll("{issuer}", issuer).replaceAll("{hint}", hint)}`).join("\n");
}

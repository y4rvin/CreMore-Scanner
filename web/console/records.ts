/* API가 내주는 자격증명 목록(GET /api/v1/credential-records)과 화면들이 행 하나에서 끌어내는 값 */

import type { Risk, Status, Verify } from "@/console/ui";
import type { CredentialIdentityPolicies, CredentialPotentialAccess } from "@/lib/dashboard-types";
import { DAY, time } from "@/console/text";
import type { SlackExposureView } from "@/console/slack-presentation";
import type { SourceLocation } from "@/lib/dashboard-types";

const HOUR = 3_600_000;

/** 자격증명 상태 이유 코드별 [한국어, 영어] 문구 */
export const CREDENTIAL_REASONS: Record<string, [string, string]> = {
  ISSUER_OBSERVATION_NOT_CURRENT: ["수집 시각·설정·승인 상태가 달라 현재 상태를 확인할 수 없습니다. 연동을 확인하고 다시 수집하세요", "Collection time, configuration or approval changed; check the integration and collect again to confirm the current state"],
  NOT_IN_LATEST_COMPLETE_LISTING: ["최근 완전 수집 목록에 없습니다", "Not in the latest complete listing"],
  ISSUER_REPORTED_ENDED_AFTER_VERIFICATION: ["인증 확인 이후 발급 서비스가 폐기·삭제를 보고했습니다", "The issuer reported revocation or deletion after the authentication check"],
  PROVIDER_STATE_UNKNOWN: ["SaaS·클라우드가 상태를 알려 주지 않았습니다", "The provider reported no state"],
  PROVIDER_DOES_NOT_LIST_EVERY_CREDENTIAL: ["이 SaaS·클라우드는 한 사용자의 자격증명을 모두 나열하지 않습니다", "This provider does not list every credential of a user"],
  NO_LAST_USE_REPORTED: ["SaaS·클라우드가 마지막 사용 시각을 알려 주지 않았습니다", "The provider reported no last use"],
  RECORDED_PROVIDER_EXPIRATION_ELAPSED: ["SaaS·클라우드가 보고한 만료 시각이 지났습니다", "The provider-reported expiration time has passed"],
};

/** 자격증명 분류 (개요 화면의 종류별 수) */
export type Kind = "token" | "apikey" | "cloud" | "other";
/** 노출 위치의 공개 범위 */
type Visibility = "public" | "org" | "internal" | "private" | "unknown";
/** 조치 단계의 상태 (na는 해당 없음) */
export type StepState = "open" | "progress" | "done" | "na";
/** 조치 단계: 폐기, 노출 정리, 권한 범위 */
export type StepId = "revoke" | "cleanup" | "scope" | "rotate" | "unused";

/** 노출 위치 하나 */
type Exposure = {
  exposure_id?: string;
  source_type: string; resource_name: string; location: string; line: number | null; snippet: string | null;
  visibility: Visibility; current: boolean; first_seen_at: string | null; last_seen_at: string | null;
  removal_pending?: boolean;
  /** 값이 자리 표시로 보이는 이유(낱말을 이은 값·mock 같은 말이 든 값). 탐지·위험도는 그대로다 */
  dummy_value?: "label_words" | "placeholder_word";
  /** 코드 호스트의 마지막 파일 수정자 또는 Slack 메시지 게시자. 소유 계정 · 담당자와 다르다. */
  author?: string | null;
  /** 저장된 표시 이름. resource_name/location의 정규 식별자는 바꾸지 않는다. */
  slack?: SlackExposureView;
  /** 원본 바로가기(상세와 같은 값) */
  source_location?: SourceLocation;
};

/** 마지막 담당자 연락: 채널, 문구 종류, 받는 사람 수, 회신 기한(날짜), 보낸 시각과 보낸 사람 */
export type Contact = { channel: "mail" | "slack"; template: "info" | "revoke" | "purpose" | "scope"; recipients: number; due_at: string; at: string; by: string; owner_contact?: boolean | null };

/** 발견의 처리 상태. */
export type HandlingState = "NEW" | "REVIEWING" | "RESOLVED" | "FALSE_POSITIVE" | "IGNORED" | "ACTION_REQUIRED";

/** 발급 목록이 수집한 IAM 정책 요약 */
type IAMPolicySummary = {
  status: "COMPLETE" | "PARTIAL" | "DENIED" | "FAILED"; checked_at: string;
  policy_names: string[]; allow_actions: string[]; deny_statements: number; conditional_statements: number;
  permissions_boundary: boolean; truncated: boolean; reason: string | null;
};

/** 발급 목록의 등록 하나: SaaS·클라우드, 출처, tenant, 객체 ID와 연결 근거 */
type IssuedSource = {
  inventory_scope?: { kind: "enterprise" | "organization"; id: string }; enterprise_entity_id?: string;
  entity_id: string | null; provider: string; origin: string; tenant: string; object_id: string; type?: string | null; observed_at: string | null;
  current?: boolean; match_basis?: string; last_used_status?: string; iam_policies?: IAMPolicySummary | null;
  reasons?: string[];
  creator?: { arn: string; at: string; event_id: string; region: string; source: string; current: boolean; run_id: string } | null;
  creator_status?: string; creator_name?: string | null;
  display_id?: string | null;
  null_reported?: ("created" | "last_used")[];
};

/** 조직 감사 이벤트로 본 조직 접근 신호: 승인 제거·부여, 후보·확인과 그 연결 근거 */
export type OrganizationAccessSignal = {
  connection_id: string; event_id: string; action: string; organization: string;
  occurred_at: string; observed_at: string; reflection_latency_seconds: number | null;
  authorization_state: "removed" | "granted"; confidence: "CANDIDATE" | "CONFIRMED";
  match_basis: "TOKEN_ID_KIND_UNCONFIRMED" | "AUDIT_TARGET_KIND" | "SSO_COMPLETE_LIST_TRANSITION";
};

type LocationSummary = { places: Record<string, number>; visibility: Partial<Record<Visibility, number>> };
export type SiteScope = "current" | "pending";

/** 자격증명 목록의 행 하나 */
export type CredentialRecord = {
  id: string; credential_id: string | null; finding_id: string | null; entity_id: string | null;
  provider: string; credential_type: string; category: string; kind: Kind; name: string | null; hint: string | null;
  exposed: boolean; status: Status | null; workflow_status: string | null; risk: Risk;
  /** 발급 목록에만 있는 행을 운영자가 예외로 정한 기록(노출 행의 예외는 탐지 결과에 있다) */
  exception?: { reason: string; by: string; at: string | null } | null;
  exposure_state?: "ACTIVE" | "REMOVED" | null; all_locations_removed?: boolean;
  exposure_sources?: string[]; exposure_visibilities?: Visibility[];
  location_summary?: LocationSummary; pending_location_summary?: LocationSummary;
  active_location_count?: number; removed_location_count?: number; removal_pending_location_count?: number;
  acknowledged_at: string | null; resolved_at: string | null;
  verification: { state: Verify; at: string | null; basis: string | null; reason: string | null; issuer_state?: "REVOKED" | "DELETED";
    /** 발급 서비스가 알려 준 사용 제한 */
    restriction?: "none_observed" | "referrer" | "ip" | "android_app" | "ios_app" | "api" | null;
    /** 무료 확인 호출이 없어 과금되는 확인 호출을 한 번 했다 */
    billable?: boolean;
    /** 화면 표시(서버 credential_record_service.display_verification — 노출 행만)와 까닭 코드 */
    display?: "ACTIVE" | "AUTH_FAILED" | "INACTIVE" | "EXPIRED" | "FORMAT_ERROR" | "IDENTIFIER_ONLY" | "PAIR_MISSING" | "CHECK_FAILED" | "UNSUPPORTED" | "CHECK_OFF" | "CHECK_PENDING";
    why?: string;
    previous_verification?: { state: Verify; at: string | null; basis: string | null; reason: string | null };
    /** 처음 본 시각 + 공식 최대 수명으로 본 만료(basis MAX_LIFETIME): 가장 이른 근거 시각·그 종류·수명(초) */
    lifetime?: { evidence_at: string; evidence: "FIRST_SEEN" | "SLACK_MESSAGE" | "FILE_MODIFIED" | "REPOSITORY_PUSH";
      max_lifetime_seconds: number; expired_at: string };
    /** 연동 목록 대조(basis ISSUER_LIST)의 목록, 또는 판정에 필요한데 이어지지 않은 목록(reason ISSUER_LIST_NOT_CONNECTED) */
    issuer_list?: string;
    /** 목록에서 사라진 키를 마지막으로 본 때 */
    last_seen_at?: string };
  organization_access_signals?: OrganizationAccessSignal[];
  owner: { name: string | null; team: string | null; basis: string; where?: string; email?: string | null;
    department?: string | null; title?: string | null; state?: string } | null;
  /** 첫 노출 저장소를 읽을 수 있는 사람 수 (코드 호스트가 나열한 대로) */
  access?: { count: number; truncated: boolean; basis: string | null; repository: string | null; collected_at: string | null } | null;
  issuer: { name: string; role: string | null; basis: string } | null;
  exposures: Exposure[]; exposure_count: number; location_count: number;
  /** 같은 AWS 키의 '키 ID만' 발견(목록에서 이 키 쌍 행에 접은 것). 키 ID만 보인 곳이라 위 노출 위치·공개 범위·위험도에 넣지 않는다 */
  same_key_id?: { finding_id: string; credential_id: string; credential_type: string; risk: Risk; workflow_status: string;
    active_location_count: number; exposures: Exposure[] }[];
  /** 노출 위치가 남아 있던 기간 [처음 발견, 제거 확인 또는 null] — 노출 현황 8주 추이가 쓴다(위치 개수 상한 없음) */
  exposure_periods?: [string, string | null][];
  first_seen_at: string | null; last_seen_at: string | null;
  created_at: string | null; expires_at: string | null; expiry: "date" | "none" | "unknown";
  last_used: { at: string; basis: string } | null;
  scopes: { name: string; write: boolean | null }[] | null;
  /** 권한 목록이 온 곳: 찾은 키의 확인 응답, 발급 목록(둘 다 있으면 더 넓은 쪽) */
  scopes_basis?: "VERIFICATION" | "INVENTORY" | null;
  aws_permissions?: { identity_policies?: CredentialIdentityPolicies; potential_access?: CredentialPotentialAccess } | null;
  /** 저장된 사용 조회가 본 이 키의 사용 주소 (서로 다른 주소, 최신순, 최대 5개). 키 자신의 계정에서 조회하지 않았으면 비어 있다 */
  recent_sources?: SourceAddress[];
  /** 그 조회가 읽은 모든 이벤트에서 본 서로 다른 주소 수, `recent_sources_more`면 최소값이다 */
  recent_sources_total?: number;
  recent_sources_more?: boolean;
  tags: string[]; stage: "review" | "action" | null;
  steps: Partial<Record<StepId, { status: StepState; comment: string; updated_by: string; updated_at: string }>>;
  contact: Contact | null; annotations_revision: number;
  issued: IssuedSource | null;
  /** 연결된 모든 등록. 서로 다른 토큰 세대라는 뜻은 아니다 */
  issued_sources?: IssuedSource[];
  /** 서명 키, 서명자라고 주장된 것, 소유 계정, 앱 연결은 관계일 뿐 같은 자격증명이 아니다 */
  related_sources?: (IssuedSource & { relation: "claimed_signer" | "owner" | "candidate_match" | "app_association" | "resource_association"
    | "signer" | "candidate" | "revocation";
    connection_id?: string; run_id?: string; created_at?: string; expires_at?: string;
    applicable?: boolean })[];
};

/**
 * 행의 발급 등록 목록
 *
 * 예전 응답에는 대표 등록(issued)만 있다. 명시한 빈 목록은 빈 목록으로 둔다.
 *
 * @param c 자격증명 행 (issued·issued_sources)
 * @returns issued_sources, 없으면 issued 하나 또는 빈 배열
 */
export const issuedSources = (c: Pick<CredentialRecord, "issued" | "issued_sources">): IssuedSource[] =>
  c.issued_sources ?? (c.issued ? [c.issued] : []);

/** An organization SSO approval alone does not prove a distinct, currently live token. */
// 화면 이름은 "SSO 승인 기록"("SSO 승인만"은 뜻이 와닿지 않았다). 풍선은 이 두 줄 하나로 칩·칸이 함께 쓴다
export const SSO_RECORD_TIP = (L: (ko: string, en: string) => string) => L("구성원이 토큰을 GitHub 조직에서 쓰려고 SSO 승인을 받은 기록입니다.\n토큰 자체는 파악하지 못해 현재 사용 가능 여부를 파악하지는 못합니다.",
  "A member authorized this token for SSO to use it in a GitHub organization.\nThe token itself was not identified, so whether it can be used now is not known.");
export const githubApprovalOnly = (c: CredentialRecord): boolean => {
  const sources = issuedSources(c);
  return c.provider === "github" && !c.exposed && sources.length > 0
    && sources.every(source => source.object_id.startsWith("sso:"));
};

/** 키를 쓴 주소 하나: 종류, 마지막 관측, 횟수 */
type SourceAddress = { address: string; kind: "IPV4" | "IPV6" | "HOSTNAME" | "AWS_INTERNAL"; last_seen_at: string | null; count: number };

/**
 * 키를 쓴 주소의 표시 문구
 *
 * CloudTrail은 AWS 서비스의 호출을 그 서비스의 host로 적는다. IP 주소가 아니다.
 *
 * @param address 주소 (IP, host 이름, AWS 서비스 host)
 * @param kind 주소 종류
 * @param L 문구 고르기 함수
 * @returns AWS_INTERNAL이면 'AWS 서비스 {host}', 그 밖에는 주소 그대로
 */
export const sourceLabel = (address: string, kind: string | undefined, L: (ko: string, en: string) => string) =>
  kind === "AWS_INTERNAL" ? L(`AWS 서비스 ${address}`, `AWS service ${address}`) : address;

/**
 * AWS IAM 발급 목록에서 온 액세스 키 행인지
 *
 * @param c 자격증명 행
 * @returns 발급 SaaS·클라우드가 aws_iam이고 종류가 액세스 키(AWS_ACCESS_KEY·AWS_ACCESS_KEY_ID)면 true
 */
export const issuedIAMKey = (c: CredentialRecord) =>
  c.issued?.provider === "aws_iam" && ["AWS_ACCESS_KEY", "AWS_ACCESS_KEY_ID"].includes(c.credential_type);

/**
 * IAM 액세스 키를 만든 주체의 표시 문구
 *
 * @param c 자격증명 행
 * @param L 문구 고르기 함수
 * @returns CloudTrail이 본 생성자 이름(과거 수집 근거면 그렇다고 앞에 붙인다), 생성자가 없으면 CloudTrail 수집 상태 문구,
 *   IAM 액세스 키가 아니면 null
 */
export function creatorLabel(c: CredentialRecord, L: (ko: string, en: string) => string): string | null {
  if (!issuedIAMKey(c)) return null;
  const creator = c.issued?.creator;
  if (creator) {
    const resource = creator.arn.replace(/^arn:[^:]+:(?:iam|sts)::\d{12}:/, "");
    const name = resource.startsWith("user/") ? resource.split("/").pop() || resource : resource === "root" ? L("루트 계정", "Root account") : resource;
    return `${creator.current ? "" : L("과거 수집 근거: ", "Historical evidence: ")}${name}`;
  }
  switch (c.issued?.creator_status) {
    case "RUNNING": return L("생성자 확인 중 · 저장된 메타데이터는 사용 가능", "Checking creator · saved metadata is available");
    case "BACKFILL_PENDING": return L("생성자 과거 이력 확인 중 · 최근 기록 사용 가능", "Checking creator history · recent records available");
    case "CONFLICT": return L("CloudTrail 생성자 근거 충돌", "Conflicting CloudTrail creator evidence");
    case "INCOMPLETE": return L("CloudTrail 조회 미완료·권한 또는 수집 상태 확인 필요", "CloudTrail lookup incomplete; check permissions and collection status");
    case "NOT_OBSERVED_IN_WINDOW": return L("조회한 리전·기간에서 생성자 미확인", "Creator not confirmed in the queried regions and time window");
    case "NOT_COLLECTED": return L("CloudTrail 연결됨 · 아직 미수집", "CloudTrail connected; not collected yet");
    default: return L("CloudTrail 미연결", "CloudTrail not connected");
  }
}

/**
 * IAM 키의 마지막 사용을 알 수 없는 이유
 *
 * @param c 자격증명 행
 * @param L 문구 고르기 함수
 * @returns 조회 상태가 NO_INFORMATION · DENIED · FAILED · NOT_REQUESTED · NOT_COLLECTED면 그 문구,
 *   그 밖이거나 IAM 발급 목록의 행이 아니면 null
 */
export function lastUseGap(c: CredentialRecord, L: (ko: string, en: string) => string): string | null {
  if (c.issued?.provider !== "aws_iam") return null;
  switch (c.issued.last_used_status) {
    case "NO_INFORMATION": return L("사용 기록 없음 (IAM 조회)", "No usage record (IAM lookup)");
    case "DENIED": return L("마지막 사용 조회 권한 부족", "Last-use lookup denied");
    case "FAILED": return L("마지막 사용 조회 실패", "Last-use lookup failed");
    case "NOT_REQUESTED": case "NOT_COLLECTED": return L("마지막 사용 미수집", "Last use not collected");
    default: return null;
  }
}

/**
 * 발급 목록이 수집한 IAM 정책의 요약 문구
 *
 * @param c 자격증명 행
 * @param L 문구 고르기 함수
 * @returns 정책 수 또는 조회 상태, 일부 조회·표시 한도·과거 관측이면 그 표시를 덧붙인다
 */
export function iamPolicyLabel(c: CredentialRecord, L: (ko: string, en: string) => string): string {
  const p = c.issued?.iam_policies;
  if (!p) return L("IAM 정책 미수집", "IAM policies not collected");
  let label = p.status === "DENIED" ? L("IAM 정책 조회 권한 부족", "IAM policy lookup denied")
    : p.status === "FAILED" ? L("IAM 정책 조회 실패", "IAM policy lookup failed")
    : p.policy_names.length ? L(`IAM 정책 ${p.policy_names.length}개`, `${p.policy_names.length} IAM ${p.policy_names.length === 1 ? "policy" : "policies"}`)
    : p.status === "COMPLETE" ? L("연결된 IAM 정책 없음", "No attached IAM policies")
    : L("IAM 정책 조회 일부 실패", "IAM policy lookup partly failed");
  if (p.status === "PARTIAL" && p.policy_names.length) label += L(" · 일부 조회", " · Partial lookup");
  if (p.truncated) label += L(" · 표시 한도 적용", " · Display limit reached");
  return c.issued?.current === false ? L("과거 관측: ", "Historical observation: ") + label : label;
}

/** GET credential-records 응답: 행과 완전한 목록인지 여부 */
export type RecordsResponse = {
  items: CredentialRecord[]; total: number; complete: boolean;
  generated_at: string;
};

/** 자격증명 목록 경로 */
export const RECORDS_PATH = "credential-records";

// 제거는 서버가 완전히 대조한 결과로만 정한다. 비었거나 일부인 위치 목록으로 판단하지 않는다
/**
 * 노출이 모두 제거된 행인지
 *
 * @param c 자격증명 행
 * @returns 노출이 있고 서버가 모든 위치를 제거로 대조했으면 true
 */
export const isRemoved = (c: CredentialRecord) => c.exposed && (c.exposure_state === "REMOVED" || c.all_locations_removed === true);
/**
 * 아직 노출된 행인지
 *
 * @param c 자격증명 행
 * @returns 노출이 있고 모두 제거된 것은 아니면 true
 */
const isExposed = (c: CredentialRecord) => c.exposed && !isRemoved(c);
/**
 * 화면·필터·집계가 함께 쓰는 현재 처리 상태. 서버의 판정을 우선하며 이전 응답에서도 수동 종료를 보존한다.
 *
 * @param c 자격증명 행
 * @returns 처리 상태, 탐지 결과가 없으면 null
 */
export const recordState = (c: CredentialRecord): HandlingState | null => {
  if (c.workflow_status === "FALSE_POSITIVE" || c.status === "fp") return "FALSE_POSITIVE";
  if (c.workflow_status === "IGNORED" || c.status === "ignored") return "IGNORED";
  if (c.workflow_status === "RESOLVED" || c.status === "done") return "RESOLVED";
  // 검토 중은 조치 중에 합친다. 서버는 review를 더 보내지 않지만 예전 응답도 같게 읽는다
  if (c.status === "action" || c.status === "review") return "ACTION_REQUIRED";
  return c.status === "pending" ? "NEW" : null;
};

/** 보고와 재검사로 완료를 확인한 조치인지 */
/**
 * 현재 처리 상태를 단계별 집계로 묶는다. 수동 해결의 근거를 대응 완료로 바꾸지는 않는다.
 *
 * @param c 자격증명 행
 * @returns 처리 단계, 탐지 결과가 없으면 null
 */
export const recordStatus = (c: CredentialRecord): Status | null => {
  const state = recordState(c);
  return state === null ? null : state === "FALSE_POSITIVE" ? "fp" : state === "IGNORED" ? "ignored"
    : state === "RESOLVED" ? "done" : state === "NEW" ? "pending"
      : state === "REVIEWING" ? "review" : "action";
};
/**
 * 목록 필터·배지와 같은 판정으로 처리 상태의 정렬 순서를 정한다.
 *
 * @param c 자격증명 행
 * @returns 처리 대기부터 종료 순으로 큰 숫자, 상태가 없으면 0
 */
export const recordStateOrder = (c: CredentialRecord): number => ({
  NEW: 5, REVIEWING: 4, ACTION_REQUIRED: 3,
  RESOLVED: 2, IGNORED: 1, FALSE_POSITIVE: 0,
}[recordState(c) ?? "FALSE_POSITIVE"]);
/**
 * 아직 노출됐고 완료·오탐·제외가 아닌 미해결 행인지
 *
 * @param c 자격증명 행
 * @returns 미해결이면 true
 */
export const isOpen = (c: CredentialRecord) => isExposed(c) && !["done", "fp", "ignored"].includes(recordStatus(c) ?? "");
/** 대응 상세에 집계하는 노출 이력. 모든 위치에서 제거된 기록도 포함한다. */
export const inResponseHistory = (c: CredentialRecord) => c.exposed && recordStatus(c) !== "fp";

/**
 * 노출 집계에 넣는 행인지 (아직 노출됐고 오탐이 아님)
 *
 * @param c 자격증명 행
 * @returns 집계에 넣으면 true
 */
export const countable = (c: CredentialRecord) => isExposed(c) && recordStatus(c) !== "fp";
/** 상세가 10곳으로 잘려도 위치 필터와 표는 요약에 있는 전체 위치를 쓴다. */
export function locationValues(c: CredentialRecord, field: "source_type" | "visibility", scope?: SiteScope): string[] {
  if (!scope) {
    const aggregate = field === "source_type" ? c.exposure_sources : c.exposure_visibilities;
    return [...new Set([...(aggregate ?? []), ...locationValues(c, field, "current"), ...locationValues(c, field, "pending")])];
  }
  const summary = scope === "pending" ? c.pending_location_summary : c.location_summary;
  if (summary) return Object.keys(field === "source_type" ? summary.places : summary.visibility);
  return [...new Set(c.exposures.filter(e => scope === "pending" ? e.removal_pending : e.current).map(e => e[field]))];
}

export function locationCount(c: CredentialRecord, scope: SiteScope = "current"): number {
  const pending = scope === "pending";
  const summary = pending ? c.pending_location_summary : c.location_summary;
  if (summary) return Object.values(summary.places).reduce((sum, n) => sum + n, 0);
  return (pending ? c.removal_pending_location_count : c.active_location_count)
    ?? c.exposures.filter(e => pending ? e.removal_pending : e.current).length;
}

/** 공개 노출은 제거가 확인될 때까지 대기 위치도 포함한다. */
export const publicNow = (c: CredentialRecord) => locationValues(c, "visibility").includes("public");
/**
 * 검증 결과가 폐기인지
 *
 * @param c 자격증명 행
 * @returns 검증 상태가 revoked면 true
 */
export const revoked = (c: CredentialRecord) => c.verification.state === "revoked";
/**
 * 검증 결과로 이미 끝난 자격증명인지 (폐기·비활성·만료)
 *
 * @param c 자격증명 행
 * @returns 검증 상태가 revoked·inactive·expired 중 하나면 true
 */
export const ended = (c: CredentialRecord) => ["revoked", "inactive", "expired"].includes(c.verification.state);
/**
 * 쓰기 권한이 있는 scope가 하나라도 있는지
 *
 * @param c 자격증명 행
 * @returns 쓰기 scope가 있으면 true
 */
export const hasWrite = (c: CredentialRecord) => Boolean(c.scopes?.some(scope => scope.write));

/**
 * AWS 권한 근거: IAM 정책과 잠재 권한 평가
 *
 * IAM 정책 근거는 토큰 scope와도, 실제 유효 권한과도 따로 둔다. 발급 목록의 정책이 저장된 조회보다 새롭거나 조회가
 * 없으면 발급 목록의 것을 쓴다.
 *
 * @param c 자격증명 행
 * @returns 정책 이름과 관측 여부·출처(fromInventory), 평가에서 허용된 작업(조건값 누락·조직 정책·권한 경계로 막힌 것은 뺀다),
 *   광범위 정책 여부, 과거 관측·부분 수집 여부
 */
export function awsPermissionEvidence(c: CredentialRecord) {
  const lookup = c.aws_permissions?.identity_policies;
  const inventory = c.issued?.provider === "aws_iam" ? c.issued.iam_policies : null;
  const read = (status?: string) => status === "COMPLETE" || status === "PARTIAL";
  const fromInventory = Boolean(read(inventory?.status) && (!read(lookup?.collection_status)
    || (time(inventory?.checked_at) ?? 0) > (time(lookup?.collected_at) ?? 0)));
  const policyObserved = fromInventory || read(lookup?.collection_status);
  const policies = fromInventory ? inventory!.policy_names : read(lookup?.collection_status) ? lookup!.policies.map(p => p.name) : [];
  const potential = c.aws_permissions?.potential_access;
  const simulationObserved = read(potential?.collection_status);
  const actions = simulationObserved ? potential!.actions.filter(a => a.decision === "ALLOWED"
    && !a.missing_context_values?.length && a.organizations_allowed !== false && a.permissions_boundary_allowed !== false) : [];
  return { policies, policyObserved, fromInventory, simulationObserved, actions,
    broadPolicy: Boolean(fromInventory ? inventory?.allow_actions?.includes("*") : lookup?.summary?.allow_all_policies?.length),
    historical: fromInventory && c.issued?.current === false,
    partial: (fromInventory ? inventory?.status : lookup?.collection_status) === "PARTIAL"
      || potential?.collection_status === "PARTIAL" };
}
/**
 * 만료일이 없는 행인지 (이미 끝났거나 오탐인 것은 뺀다)
 *
 * @param c 자격증명 행
 * @returns 만료일이 없고 끝나지도 오탐도 아니면 true
 */
export const noExpiry = (c: CredentialRecord) => c.expiry === "none" && !ended(c) && recordStatus(c) !== "fp";
/**
 * 만료까지 남은 시간
 *
 * @param value 만료 시각
 * @param now 기준 시각 (ms)
 * @returns 하루 미만이면 올림한 { hours }, 그 이상이면 내림한 { days }, 지났거나 모르면 null
 */
export function timeLeft(value: string | null, now = Date.now()): { hours: number } | { days: number } | null {
  const at = time(value);
  if (at === null || at <= now) return null;
  return at - now < DAY ? { hours: Math.ceil((at - now) / HOUR) } : { days: Math.floor((at - now) / DAY) };
}
/**
 * 30일 안에 만료되는 행인지 (이미 끝난 자격증명은 뺀다)
 *
 * @param c 자격증명 행
 * @param now 기준 시각 (ms, 기본은 지금)
 * @returns 만료 시각이 지금부터 30일 안이면 true
 */
export const expSoon = (c: CredentialRecord, now = Date.now()) => {
  const at = time(c.expires_at);
  return at !== null && at > now && at - now <= 30 * DAY && !ended(c);
};
/**
 * 기록된 만료 시각이 지났는지. 검증 결과와 따로 둔다: 발급처의 답이 아니라 기록의 날짜다
 *
 * @param c 자격증명 행
 * @param now 기준 시각 (ms, 기본은 지금)
 * @returns 기록된 만료 시각이 now 이전이면 true, 기록이 없으면 false
 */
export const expiryPassed = (c: CredentialRecord, now = Date.now()) => {
  const at = time(c.expires_at);
  return at !== null && at <= now;
};
/**
 * 관측한 STS 세션은 기록된 만료 전까지만 수집한 자격증명으로 센다. 목록도 그때만 그 세션을 단독 행으로 보여 준다
 * (cremore.service.credential_record_service). 다른 발급 종류는 항상 센다.
 *
 * @param c 자격증명 행
 * @param now 기준 시각 (ms, 기본은 지금)
 * @returns 세는 행이면 true
 */
export const liveIssued = (c: CredentialRecord, now = Date.now()) =>
  c.issued?.type !== "sts_session" || (time(c.expires_at) ?? -Infinity) > now;
/**
 * 90일 넘게 쓰이지 않은 행인지 (마지막 사용 기록이 있을 때만, 이미 끝난 자격증명은 뺀다)
 *
 * @param c 자격증명 행
 * @param now 기준 시각 (ms, 기본은 지금)
 * @returns 마지막 사용이 90일보다 오래됐으면 true
 */
export const stale = (c: CredentialRecord, now = Date.now()) => {
  const at = time(c.last_used?.at);
  return at !== null && now - at > 90 * DAY && !ended(c);
};
/** 조치 대상 사유: 노출 조치가 안 끝남 · 만료 임박(30일 안) · 휴면·미사용(90일) */
type TargetReason ="exposed" | "expiry" | "dormant";
/** 쓸 수 없는 키: 폐기·비활성·만료·인증 실패(서비스가 거절) — 조치 탭의 '키 폐기' 항목이 사라지는 기준과 같다 */
const DISABLED = ["revoked", "inactive", "expired", "failed"];
/**
 * 조치 가이드가 쓰는 노출·만료 임박·휴면 사유. 현황과 목록은 needReasons로 종결과 만료·비활성도 반영한다.
 *
 * 노출 조치가 끝난 상태 = 키 무력화 + 노출 위치 모두 제거, 운영자가 조치 완료·예외로 닫아도 끝으로 본다.
 * 노출된 적 있는 자격증명(오탐 제외)과 발급 목록에 있는 자격증명만 본다. 근거가 없는 사유는 '해당 없음'이 아니라 unknown(확인 불가)이다.
 * 퇴사자는 임직원 목록 연동이 없어 판정하지 않는다.
 */
export function targetReasons(c: CredentialRecord, now = Date.now()): { hit: TargetReason[]; unknown: TargetReason[] } {
  const issued = issuedSources(c);
  const status = recordStatus(c);
  const exposed = c.exposed && status !== "fp";
  if (githubApprovalOnly(c) || (!exposed && !issued.length)) return { hit: [], unknown: [] };
  const hit: TargetReason[] = [], unknown: TargetReason[] = [];
  const state = c.verification.state;
  const expires = time(c.expires_at);
  const disabled = DISABLED.includes(state) || (expires !== null && expires <= now);
  if (exposed && status !== "done" && status !== "ignored") {
    // 노출 위치가 남았거나, 다 지웠어도 키가 아직 살아 있다 / 위치는 다 지웠는데 키가 무력화됐는지 모른다(미확인)
    if (countable(c) || state === "active") hit.push("exposed");
    else if (!disabled) unknown.push("exposed");
  }
  if (disabled) return { hit, unknown };
  if (expires !== null && expires <= now + 30 * DAY) hit.push("expiry");
  else if (c.expiry === "unknown") unknown.push("expiry");
  const used = time(c.last_used?.at);
  if (used !== null) { if (used < now - 90 * DAY) hit.push("dormant"); }
  else if (issued.some(source => source.null_reported?.includes("last_used"))) {
    // 발급처가 '사용 기록 없음'으로 알렸다: 만든 지 90일이 지났으면 한 번도 안 쓴 휴면 키
    const created = time(c.created_at);
    if (created === null) unknown.push("dormant"); else if (created < now - 90 * DAY) hit.push("dormant");
  } else unknown.push("dormant");
  return { hit, unknown };
}

/** 상세 가이드와 최종 확인 대상을 같은 시점의 조건으로 정한다. */
export function remediationStepIds(c: CredentialRecord, now = Date.now()): StepId[] {
  const ids: StepId[] = [];
  if (!DISABLED.includes(c.verification.state) && !expiryPassed(c, now)) ids.push("revoke");
  if (c.exposed && c.exposures.some(e => e.current)) ids.push("cleanup");
  const { hit } = targetReasons(c, now);
  if (hit.includes("expiry")) ids.push("rotate");
  if (hit.includes("dormant")) ids.push("unused");
  if ((hasWrite(c) || noExpiry(c)) && !revoked(c) && recordStatus(c) !== "fp") ids.push("scope");
  return ids;
}

/** 제거 확인과 담당자의 종결은 별개다. 현재 조치가 없거나 ‘해당 없음’이 섞인 경우는 제외한다. */
export function awaitingConfirmation(c: CredentialRecord, now = Date.now()): boolean {
  if (!c.finding_id || !inResponseHistory(c) || githubApprovalOnly(c)
    || (c.workflow_status !== "OPEN" && c.workflow_status !== "ACKNOWLEDGED")
    || recordStatus(c) !== "action") return false;
  const ids = remediationStepIds(c, now);
  return ids.length > 0 && ids.every(id => c.steps[id]?.status === "done");
}

/** 발급처가 만료로 알렸거나 기록된 만료 시각이 지난 경우만 만료로 본다. */
const expired = (c: CredentialRecord, now: number) => c.verification.state === "expired" || expiryPassed(c, now);

/** 기본 인벤토리: 현재 노출은 만료 후에도, 미노출은 만료 확인 전까지(만료일 없음·미확인 포함) 센다. */
export const knownNow = (c: CredentialRecord, now = Date.now()) =>
  !githubApprovalOnly(c) && recordStatus(c) !== "fp" && (isExposed(c) || !expired(c, now));

/** 자격증명 목록 '조치 필요' 사유: 조치 대상 사유(노출·만료 임박·휴면)에 만료됨·비활성화를 더한다 */
type NeedReason = TargetReason | "expired" | "disabled";
/**
 * 자격증명 목록 '조치 필요 자격증명'의 사유: 노출 · 만료됨 · 30일 안 만료 · 비활성화 · 90일 넘게 미사용
 *
 * 현황과 목록 모두 현재 자격증명만 세고 처리한 항목은 제외한다.
 *
 * @param c 자격증명 행
 * @param now 지금 시각(ms)
 * @returns 해당 사유와 판정하지 못한 사유
 */
export function needReasons(c: CredentialRecord, now = Date.now()): { hit: NeedReason[]; unknown: NeedReason[] } {
  const status = recordStatus(c);
  if (!knownNow(c, now) || status === "done" || status === "ignored") return { hit: [], unknown: [] };
  const { hit, unknown } = targetReasons(c, now);
  if (!c.exposed && !issuedSources(c).length) return { hit, unknown };
  const state = c.verification.state;
  // 만료됨: 발급처가 만료로 알렸거나 만료일이 지났다. 비활성화: 폐기·비활성·발급처에서 삭제(인증 실패는 확인 시점 결과라 넣지 않는다)
  const more: NeedReason[] = expired(c, now) ? ["expired"]
    : state === "revoked" || state === "inactive" || c.verification.issuer_state === "DELETED" ? ["disabled"] : [];
  return { hit: [...hit, ...more], unknown };
}
/** 자격증명 목록 '조치 필요 자격증명' 카드를 누르면 거는 조치 사유 필터 값(카드 기준과 같다) */
export const NEED_FILTER = "exposed,expired,expiry,disabled,dormant";
/** 목록 '조치 사유' 필터 값: 해당 사유, 없으면 확인 불가(unknown) 또는 해당 없음(none) */
export const needValues = (c: CredentialRecord, now = Date.now()): string[] => {
  const { hit, unknown } = needReasons(c, now);
  return hit.length ? hit : unknown.length ? ["unknown"] : ["none"];
};
/** 자격증명 목록의 '조치 필요 자격증명' 카드 도움말 */
export const NEED_RULES = (L: (ko: string, en: string) => string) => L(
  "다음 중 하나라도 해당하면 조치가 필요합니다.\n• 노출되거나 비활성화된 경우\n• 이미 만료됐거나 30일 이내에 만료되는 경우\n• 90일 넘게 사용하지 않은 경우\n조치 완료, 예외 처리, 오탐은 제외합니다.",
  "Action is needed if a credential is\n• Exposed or disabled\n• Expired or due to expire within 30 days\n• Unused for over 90 days\nResolved cases, accepted exceptions and false positives are excluded.",
);

/** '확인 불가'에 표시하는 수는 판단하지 못한 사유가 여럿이어도 자격증명 하나당 1개다. */
export function needUnknownTip(count: number, L: (ko: string, en: string) => string): string {
  if (count === 0) return L("‘확인 불가’로 분류된 자격증명이 없습니다.", "No credentials are marked as unknown.");
  return L(
    `상태나 만료일, 사용 기록이 불분명해\n조치가 필요한지 알 수 없는 자격증명이 ${count}개 있습니다.`,
    `Status, expiry or usage information is missing.\nIt’s unclear whether ${count} ${count === 1 ? "credential needs" : "credentials need"} action.`,
  );
}

/** 공개 범위의 위험 순서 (넓은 것부터) */
const VIS_ORDER: Visibility[] = ["public", "org", "internal", "private"];
/** 화면에 보이는 공개 범위: 공개·비공개 둘(조직 전체 공유·그룹 내부는 비공개로 묶는다) */
export const VIS_SHOWN = ["public", "private"] as const;

/**
 * 공개 범위 코드를 화면 묶음으로
 *
 * @param vis 공개 범위 코드(public·org·internal·private·unknown)
 * @returns public, private(조직 전체 공유·그룹 내부·비공개), 그 밖은 unknown
 */
export function visGroup(vis: string): "public" | "private" | "unknown" {
  return vis === "public" ? "public" : vis === "org" || vis === "internal" || vis === "private" ? "private" : "unknown";
}
/**
 * 현재 노출 위치 가운데 가장 넓은 공개 범위
 *
 * @param c 자격증명 행
 * @returns VIS_ORDER에서 가장 앞선 범위, 현재 노출이 없거나 범위를 모르면 null
 */
export function worstVis(c: CredentialRecord): Visibility | null {
  const visible = locationValues(c, "visibility", "current");
  return VIS_ORDER.find(level => visible.includes(level)) ?? null;
}

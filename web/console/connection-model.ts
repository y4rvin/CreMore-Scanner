/* 1. 여러 화면의 연결·건강 응답 계약을 정의한다.
 * 2. 연결 상태와 주기 표시를 계산한다. 마법사의 상태나 화면에 의존하지 않는다. */
import type { Say } from "@/console/text";


/** 연결의 용도: 노출 검사, 발급 목록 */
export type Purpose = "exposure" | "inventory";

/** 인증의 갱신 방식 */
export type Renewal = "AUTOMATIC" | "EXPIRES" | "ROTATES" | "REFRESH" | "NONE";

/** SaaS·클라우드 연결 목록 경로 */
export const CONNECTIONS_PATH = "provider-connections";

/** 같은 실행 종류·용도를 공유하는 AWS 수집을 실제 하위 SaaS·클라우드로 구별한다. */
const AWS_COLLECTION_NAMES: Record<string, [string, string]> = {
  aws_iam: ["AWS 자격증명 메타데이터 수집", "AWS credential metadata collection"],
  aws_cloudtrail: ["CloudTrail 사용 기록 수집", "CloudTrail usage collection"],
};

/**
 * 수집 선택과 실행 기록에 같은 AWS 작업 이름을 사용한다.
 *
 * @param provider 하위 수집의 SaaS·클라우드 코드
 * @returns 한국어·영어 이름, 알려진 AWS 수집이 아니면 null
 */
export function awsCollectionName(provider?: string): [string, string] | null {
  return provider ? AWS_COLLECTION_NAMES[provider] ?? null : null;
}


/** 권한 하나의 점검 결과 */
type CheckStatus = "GRANTED" | "MISSING" | "NOT_REPORTED" | "NOT_APPLICABLE" | "ERROR";

/** 권한 점검 항목 하나 (detail은 이유 코드, subject는 점검한 대상) */
export type CheckItem = { permission: string; status: CheckStatus; detail?: string; subject?: string };

/** 용도 하나의 점검 결과 */
export type PurposeCheck = { status: "PASSED" | "MISSING" | "ERROR" | "NOT_REPORTED"; items: CheckItem[] };

/** 연결 상태: 초안, 점검 중, 점검 완료, 수집 중, 중지 */
type ConnectionStatus = "DRAFT" | "CHECKING" | "CHECKED" | "ACTIVE" | "DISABLED";

/** 연결이 맡은 기록 하나 (콘텐츠 소스·AWS 계정·수집 연결 등) */
export type Child = {
  kind: string; id: string; purpose: Purpose; name?: string | null; state?: string; revision?: number;
  account_id?: string; access?: string; validation?: string; source_type?: string; provider?: string;
};

/** 핵심 기능 하나의 준비 상태: 사용 가능, 일부 충족(기능은 돌고 일부만 빠짐), 확인 중, 기본 인증 미확인, 권한·자격증명 필요,
 * 지원 전, 확인 실패, 해당 없음, 관리자 확인 필요(예전에 꺼 두었거나 고르지 않은 기능) */
type ReadinessState = "READY" | "PARTIAL" | "CHECKING" | "AUTH_UNCONFIRMED" | "NEEDS_ACTION" | "UNSUPPORTED" | "CHECK_FAILED"
  | "NOT_APPLICABLE" | "REVIEW_REQUIRED";
/** 핵심 기능 하나의 준비 상태와 그 까닭 (active: 수집 계획이 있고 꺼 두지 않았다, target_ids·held_targets: 걸린 대상,
 * unverified: 부를 대상이 없어 아직 확인하지 않은 권한 — 막지 않지만 확인했다고 하지 않는다, unavailable: 그 요금제에 없어
 * 빠진 일부(GitLab Free·CE의 감사 로그) — 다시 확인해도 풀리지 않아 할 일로 세지 않는다) */
export type Readiness = { purpose: Purpose; state: ReadinessState; active: boolean; permission?: string; detail?: string;
  target_ids?: string[]; held_targets?: string[]; unverified?: { permission: string; detail?: string }[];
  unavailable?: { permission: string; detail?: string }[] };

/** SaaS·클라우드 연결 하나 */
export type ProviderConnection = {
  id: string; provider: string; edition: string; name: string; status: ConnectionStatus; revision: number;
  purposes: Purpose[]; target: Record<string, unknown>; plans: Partial<Record<Purpose, Record<string, unknown>>>;
  feature_enabled?: Partial<Record<Purpose, boolean>>;
  /** 핵심 기능마다 준비 상태(서버가 권한 확인 결과에서 정한다). 수집을 시작하지 않았거나 멈춘 연결은 비어 있다 */
  readiness?: Readiness[];
  auth_method: string; renewal: Renewal | null;
  credential: { roles: string[] };
  checks: { results: Partial<Record<Purpose, PurposeCheck>>; checked_at: string | null; requested_at: string | null;
    job_id: string | null; stale: boolean; error: string | null; authentication_only?: boolean;
    held_purposes?: Purpose[]; held_targets?: Record<string, Partial<Record<Purpose, { permission?: string; status?: string; detail?: string }>>>;
    requested_plans?: Partial<Record<Purpose, Record<string, unknown>>>; blockers?: CheckItem[] };
  children: Child[];
  created_by?: string; created_at?: string; updated_by?: string; updated_at?: string;
  /** 쓰이는 연결에 넣은 새 자격: 확인이 통과하면 바뀐다(그동안 확인 칸은 이 후보의 확인을 보인다). 거절이면 까닭(problem) */
  credential_candidate?: { state: "CHECKING" | "REJECTED"; roles: string[]; auth_method: string; requested_at: string | null;
    checked_at: string | null; problem: string | null } | null;
};


/** operations/connections의 기록 하나: 인증 상태, 만료, 마지막 수집 */
export type HealthItem = {
  key: string; kind: string; id: string; provider: string; name: string;
  auth_state: "READY" | "EXPIRING" | "REAUTH_REQUIRED" | "PERMISSION_LIMITED" | "SECRET_UNAVAILABLE" | "DISABLED" | "UNKNOWN";
  auth_reason: string | null; auth_renewal?: string; expires_at: string | null; expires_source?: "PROVIDER" | "OPERATOR" | null;
  expiry_stage: string;
  stale_after_hours?: number | null; last_success_at: string | null; last_failure_at: string | null; last_failure_code: string | null;
  last_status: "FAILED" | "NOT_COLLECTED" | "PARTIAL" | "COMPLETE"; freshness: string;
  /** 승인한 검사 범위를 다시 승인해야 한다(인증이 바뀌어 정기 검사·변경 검사가 멈춤 — 콘텐츠 항목만) */
  scope_review?: boolean;
};

/** operations/connections 응답 */
export type Health = { items: HealthItem[] };


/**
 * 연결이 맡은 기록의 operations/connections 키 (상태와 운영자가 입력한 만료일에 쓴다)
 *
 * AWS 계정 항목(aws_account)은 그 계정의 발급 목록 수집 상태다. 계정으로 도는 S3 노출 검사는 aws_scan 항목이 알린다.
 *
 * @param child 기록 (kind·id)
 * @param scan 콘텐츠 검사 칸에서 보는지 (AWS 계정이면 S3 검사 항목)
 * @returns 'content:{id}' · 'aws_account:{id}' · 'aws_scan:{id}' · 'coverage:{id}'
 */
export function healthKey(child: { kind: string; id: string }, scan = false): string {
  if (child.kind === "aws_account") return scan ? `aws_scan:${child.id}` : `aws_account:${child.id}`;
  return child.kind === "content" ? `content:${child.id}` : `coverage:${child.id}`;
}


/** 수집 상태 ID에서 해당 수집을 설정한 연동을 찾는다. AWS 계정은 인벤토리·S3 검사 상태를 각각 가진다. */
export function healthOwners(connections: ProviderConnection[]) {
  const owners = new Map<string, ProviderConnection>();
  for (const c of connections) for (const child of c.children) for (const scan of [false, true]) owners.set(healthKey(child, scan), c);
  return owners;
}

/** 한 연동에 만료 예정 수집이 여러 개면 가장 먼저 만료되는 대상과 날짜를 돌려준다. */
export function expiringConnections(items: HealthItem[], owners: Map<string, ProviderConnection>) {
  const out = new Map<string, { key: string; name: string; expires_at: string; item: HealthItem }>();
  for (const item of items) {
    if (item.auth_state !== "EXPIRING" || !item.expires_at) continue;
    const c = owners.get(item.key);
    const key = c ? `connection:${c.id}` : item.key;
    const known = out.get(key);
    if (!known || Date.parse(item.expires_at) < Date.parse(known.expires_at)) out.set(key, { key, name: c?.name ?? item.name, expires_at: item.expires_at, item });
  }
  return [...out.values()];
}


/* ---------- 수집 주기 ---------- */

/** 고를 수 있는 수집 주기 (0은 직접 실행할 때만) */
const SCHEDULES: { minutes: number; label: [string, string] }[] = [
  { minutes: 5, label: ["5분마다", "Every 5 minutes"] },
  { minutes: 15, label: ["15분마다", "Every 15 minutes"] },
  { minutes: 30, label: ["30분마다", "Every 30 minutes"] },
  { minutes: 60, label: ["1시간마다", "Every hour"] },
  { minutes: 360, label: ["6시간마다", "Every 6 hours"] },
  { minutes: 1440, label: ["매일", "Daily"] },
  { minutes: 10080, label: ["매주", "Weekly"] },
  { minutes: 0, label: ["직접 실행할 때만", "Only when run manually"] },
];


/**
 * 수집 주기의 문구
 *
 * @param minutes 주기 (분, 0은 수동)
 * @param L 문구 고르기 함수
 * @returns 표의 문구, 없으면 'N시간마다' 또는 'N분마다'
 */
export function scheduleLabel(minutes: number, L: Say) {
  const known = SCHEDULES.find(item => item.minutes === minutes);
  if (known) return L(...known.label);
  return minutes % 60 === 0 ? L(`${minutes / 60}시간마다`, `Every ${minutes / 60} hours`) : L(`${minutes}분마다`, `Every ${minutes} minutes`);
}

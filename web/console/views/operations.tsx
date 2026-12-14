"use client";
import { POLL_ACTIVE_MS, POLL_STATUS_MS, SIEM_TEST_MAX_POLLS } from "@/lib/client-config";

/* 운영 상태: CreMore가 아직 지켜보고 있는지
 * 모든 연결의 인증·만료·마지막 수집을 한 기준으로(operations/connections, SaaS·클라우드가 만료를 알려 주지 않으면 Admin이 입력한다),
 * 목적지마다의 SIEM 전송(테스트 이벤트를 보내 따라가고, 보류한 전송을 다시 보낸다), worker의 생존 신호와 대기열
 * (operations/status)을 보인다. 15초마다 다시 읽는다. ?section=siem은 SIEM 전송 위치로 연다(연동 > 기타 설정이 링크한다). */

import { useEffect, useState } from "react";

import { failureCodeLabel } from "@/components/labels";
import { type Locale, useLocale } from "@/components/locale";
import { connectionAuthReason } from "@/lib/credential-lifecycle";
import { reasonText, send, useApi, useSaved } from "@/console/data";
import { Ic } from "@/console/icons";
import { Modal, useToast } from "@/console/layer";
import { Logo, placeName } from "@/console/logos";
import { PageNavigation, usePageHistory } from "@/console/pagination";
import type { ViewProps } from "@/console/shell";
import { fmtDay, fmtDT, rel, type Say, sayIn } from "@/console/text";
import { useL } from "@/console/use-language";
import { Banner, Card, CardBody, EmptyRow, ErrorLine, ListValue, Loading, PageHead, Seg, StateChip, TextField, Tile, Tiles } from "@/console/ui";
import { ViewSkeleton } from "@/console/page-skeletons";
import { type Catalog, CATALOG_PATH, connectionTitle, type Descriptor, expiryAt, expiryDay, HEALTH_PATH, label, purposeWords, shortName } from "@/console/views/integrations/model";
import { type HealthItem } from "@/console/connection-model";
import { SetupChecklist } from "@/console/views/setup-checks";
import { api } from "@/lib/dashboard-api";

/** SIEM 목적지 하나의 전송 상태 */
type SiemDestination = {
  destination: string; pending: number; held: number; oldest_pending_at: string | null; last_seen_at: string | null;
  last_success_at: string | null; last_failure_at: string | null; last_error_code: string | null; consecutive_failures: number;
  exporter_active: boolean; backlogged: boolean;
};
/** GET siem/status 응답 */
type SiemStatus = { destinations: SiemDestination[]; exporter_active: boolean };
/** worker 하나의 생존 신호 */
type WorkerInstance = { worker_id: string; host: string | null; version: string | null; started_at: string | null; beat_at: string | null; alive: boolean };
/** 운영 경고 하나 (코드별로 쓰는 필드가 다르다) */
type OperationsAlert = { code: string; resource_type: string; resource_id: string; provider?: string; failing_roots?: number;
  failing_since?: string; error_codes?: string[]; last_run_at?: string | null; owed_replies?: number; open_threads?: number };
/** GET operations/status 응답: worker 상태와 운영 경고 */
type OperationsStatus = {
  worker: { alive: number; observed: number; last_beat_at: string | null; queue_delay_seconds: number | null; oldest_queued_job_id?: string | null; queued_jobs: number; cancelling_jobs?: number;
    running_jobs: number; heartbeat_interval_minutes: number; instances: WorkerInstance[]; instances_next_offset?: number | null };
  alerts?: OperationsAlert[];
};

/**
 * 서버 설치인데 수집이 어딘가 한 사람의 SaaS·클라우드 로그인에 기대는지: 그 로그인이 끝나면 멈춘다
 * (cremore/service/health_service.py의 alerts)
 *
 * @param status 운영 상태 (아직 못 읽었으면 null·undefined)
 * @returns HUMAN_SESSION_IN_SERVER_DEPLOYMENT 경고가 있으면 true
 */
const humanSessionOnTeamInstall = (status: OperationsStatus | null | undefined) =>
  Boolean(status?.alerts?.some(alert => alert.code === "HUMAN_SESSION_IN_SERVER_DEPLOYMENT"));
/** 연결의 변경 내역 조회가 한 시간 넘게 실패하는 이유 (cremore/service/health_service.py의 feed_alerts) */
const FEED_REASON: Record<string, [string, string]> = {
  CHANGE_FEED_RATE_LIMITED: ["요청 제한", "rate limited"], CHANGE_FEED_UNAVAILABLE: ["SaaS·클라우드 장애", "provider outage"],
  CHANGE_FEED_FAILING: ["조회 실패", "lookups failing"],
};
/**
 * 운영 경고 가운데 변경 감지 실패 경고
 *
 * @param status 운영 상태 (아직 못 읽었으면 null·undefined)
 * @returns FEED_REASON에 있는 경고들, 없으면 빈 목록
 */
const feedAlerts = (status: OperationsStatus | null | undefined) => (status?.alerts ?? []).filter(alert => FEED_REASON[alert.code]);
/**
 * 실패하는 변경 감지를 문장으로: 누구의 것인지, 왜, 언제부터, 실패하는 대상의 변경 검사가 조회가 성공할 때까지 멈춘다는 것
 *
 * @param alert 변경 감지 경고
 * @param item 그 연결의 상태 행 (이름과 주기적 검사 여부를 알려 준다, 없으면 검사를 약속하지 않는다)
 * @param locale 화면 언어
 * @param now 기준 시각 (ms)
 * @returns 안내 문장
 */
function feedAlertText(alert: OperationsAlert, item: HealthItem | undefined, locale: Locale, now = Date.now(), d?: Descriptor) {
  const L = sayIn(locale);
  // 서비스는 화면 언어 이름, 연결은 목록과 같은 둘째 줄(shortName) — "S3-compatible storage 연결 ‘S3-compatible storage · https://…’"처럼
  // 영어 이름과 원래 이름이 되풀이됐다
  const service = placeName(alert.provider, L), name = item ? shortName(d, { name: item.name, target: {} }) || item.name : "";
  const who = item ? L(`${service} 연결 ‘${name}’`, `${service} connection ‘${name}’`) : L(`${service} 연결`, `a ${service} connection`);
  const since = fmtDT(alert.failing_since, locale, undefined, now);
  const roots = alert.failing_roots ?? 1;
  const why = L(...(FEED_REASON[alert.code] ?? FEED_REASON.CHANGE_FEED_FAILING));
  const [ko, en] = !item ? ["습니다.", "."]
    : item.freshness === "NOT_SCHEDULED" ? ["고, 주기적 검사도 없습니다.", ", and no scan is scheduled."]
    : ["고, 주기적 검사는 계속 실행됩니다.", "; scheduled scans still run."];
  // 까닭이 "조회 실패"뿐이면 "조회가 실패하고 있습니다(조회 실패)"로 되풀이되니 괄호를 붙이지 않는다
  const cause = alert.code === "CHANGE_FEED_FAILING" || !FEED_REASON[alert.code] ? "" : L(`(${why})`, ` (${why})`);
  return L(`${who}의 변경 내역 조회가 ${since}부터 실패하고 있습니다${cause}. 대상 ${roots}곳의 변경점 검사가 멈췄${ko}`,
    `The change feed of ${who} has failed since ${since}${cause}. Change scans of ${roots} target${roots === 1 ? " are" : "s are"} paused${en}`);
}

/** 이벤트 하나의 목적지별 전송 기록 */
type Delivery = { destination: string; attempts: number; delivered_at: string | null; held_at: string | null; error_code: string | null };
type Tone = "ok" | "warn" | "bad" | "running" | undefined;

/** 연결 상태 용어 (cremore/service/health_service.py): 목록과 SIEM 이벤트가 쓰는 말 그대로 */
const HEALTH: Record<string, { name: [string, string]; tone: Tone }> = {
  READY: { name: ["정상", "Ready"], tone: "ok" }, EXPIRING: { name: ["만료 임박", "Expiring"], tone: "warn" },
  REAUTH_REQUIRED: { name: ["재로그인 필요", "Sign in again"], tone: "bad" }, PERMISSION_LIMITED: { name: ["권한 부족", "Permission missing"], tone: "bad" },
  SECRET_UNAVAILABLE: { name: ["저장한 인증 정보 읽기 실패", "Stored credential unreadable"], tone: "bad" }, DISABLED: { name: ["중지", "Stopped"], tone: undefined },
  UNKNOWN: { name: ["아직 모름", "Not yet known"], tone: undefined },
  FRESH: { name: ["최신", "Up to date"], tone: "ok" }, STALE: { name: ["지연", "Outdated"], tone: "warn" },
  NEVER_COLLECTED: { name: ["수집 전", "Never collected"], tone: "warn" }, NOT_SCHEDULED: { name: ["예약 없음", "Not scheduled"], tone: undefined },
  COMPLETE: { name: ["완료", "Complete"], tone: "ok" }, PARTIAL: { name: ["일부 완료", "Partial"], tone: "warn" },
  FAILED: { name: ["실패", "Failed"], tone: "bad" }, NOT_COLLECTED: { name: ["미수집", "Not collected"], tone: undefined },
};
/** 인증의 갱신 방식 문구 */
const RENEWAL: Record<string, [string, string]> = {
  AUTO: ["자동 갱신", "Renews itself"], MANUAL: ["사람이 교체", "Replaced by a person"], HUMAN_SESSION: ["사람의 로그인 세션", "A person's sign-in"],
  EXTERNAL: ["사내 수집기가 보유", "Held by your collector"], UNKNOWN: ["갱신 방식 모름", "Renewal not known yet"],
};
/** 상태 목록이 스스로 붙이는 이유 (cremore/service/health_service.py). 연결의 인증 이유와 수집기 자신의 코드는 콘솔의
 * 다른 곳과 같은 문구로 읽는다 */
const HEALTH_REASON: Record<string, [string, string]> = {
  AUTH_EXPIRING: ["인증 만료가 다가옵니다", "The sign-in expires soon"],
  AUTH_FRESHNESS_UNKNOWN: ["인증이 아직 확인되지 않았습니다", "The sign-in is not confirmed yet"],
  NO_CREDENTIAL: ["인증 정보가 없습니다", "No credential is set"],
  CREDENTIAL_REJECTED: ["SaaS·클라우드가 인증 정보를 거절했습니다", "The provider rejected the credential"],
  AWS_LOGIN_REQUIRED: ["CreMore의 AWS 로그인이 필요합니다", "CreMore needs to sign in to AWS"],
  AWS_SCANNER_IDENTITY_CHANGED: ["승인한 AWS 신원과 지금 신원이 다릅니다", "The AWS identity differs from the approved one"],
  SCAN_FAILED: ["검사가 실패했습니다", "The scan failed"],
  COLLECTION_FAILED: ["수집이 실패했습니다", "The collection failed"],
  ACCOUNT_NOT_VALIDATED: ["계정 접근을 아직 확인하지 못했습니다", "Access to the account is not confirmed yet"],
};
/**
 * 상태 이유 코드의 문구
 *
 * @param code 이유 코드
 * @param locale 화면 언어
 * @returns 상태 목록 자신의 이유, 아니면 연결 인증 이유, 아니면 실패 코드의 문구
 */
function healthReason(code: string, locale: "ko" | "en"): string {
  const own = HEALTH_REASON[code];
  if (own) return locale === "ko" ? own[0] : own[1];
  return connectionAuthReason(code, locale) || failureCodeLabel(code, locale);
}
/**
 * Admin이 입력할 수 있는 마지막 날: API는 10년 뒤까지 받는다 (cremore/controller/operations_controller.py)
 *
 * @param today 오늘 'YYYY-MM-DD'
 * @returns 10년 뒤 같은 날 'YYYY-MM-DD'
 */
function latestExpiryDay(today: string) {
  const [year, month, day] = today.split("-").map(Number);
  return expiryDay(new Date(year + 10, month - 1, day).toISOString());
}
/**
 * 입력한 날을 저장할 수 있는지: 오늘부터 10년 뒤까지의 실제 달력 날짜
 *
 * @param day 입력한 날 'YYYY-MM-DD'
 * @param today 오늘 'YYYY-MM-DD'
 * @returns 저장할 수 있으면 true
 */
function expiryValid(day: string, today: string) {
  const at = /^\d{4}-\d{2}-\d{2}$/.test(day) ? expiryAt(day) : null;
  // 2027-02-30은 3월 2일로 읽힌다: 되읽어도 같은 날이어야 실제 날짜다
  return at !== null && expiryDay(at) === day && day >= today && day <= latestExpiryDay(today);
}
/** 연결 상태 항목 종류의 문구 */
const KIND: Record<string, [string, string]> = {
  CONTENT: ["노출 탐지", "Exposure detection"], METADATA: ["메타데이터 수집", "Metadata collection"],
  AWS_ACCOUNT: ["AWS 계정", "AWS account"], AWS_INVENTORY: ["AWS 발급 목록", "AWS inventory"],
};
function healthKindName(item: HealthItem): [string, string] {
  if (item.kind === "METADATA") {
    if (item.provider === "github") return ["발급 목록", "Inventory"];
  }
  return KIND[item.kind] ?? [item.kind, item.kind];
}
const ATTENTION = ["EXPIRING", "REAUTH_REQUIRED", "PERMISSION_LIMITED", "SECRET_UNAVAILABLE"];

/**
 * 살펴볼 기록인지: 중지되지 않았고 인증·만료·데이터 가운데 하나에 문제가 있다
 *
 * @param item 연결 상태 항목
 * @returns 살펴볼 항목이면 true
 */
function needsAttention(item: HealthItem) {
  return item.auth_state !== "DISABLED" && (ATTENTION.includes(item.auth_state) || Boolean(item.scope_review) || item.freshness === "STALE" || (item.last_status === "FAILED" || item.last_status === "PARTIAL"));
}
/**
 * Admin이 만료일을 입력할 수 있는지: 스스로 갱신하지 않고 SaaS·클라우드가 날짜를 주지 않는 자격증명만
 *
 * @param item 연결 상태 항목
 * @returns 입력할 수 있으면 true
 */
function acceptsOperatorExpiry(item: HealthItem) {
  return item.auth_state !== "DISABLED" && item.auth_renewal !== "AUTO" && item.expires_source !== "PROVIDER";
}
/**
 * 걸린 시간을 짧게 씀
 *
 * @param seconds 초
 * @param L 문구 고르기 함수
 * @returns 초·분·시간(이틀 미만)·일 가운데 하나 (반올림)
 * @example duration(5400, L) // '2시간'
 */
function duration(seconds: number, L: Say) {
  if (seconds < 60) return L(`${seconds}초`, `${seconds}s`);
  if (seconds < 3600) return L(`${Math.round(seconds / 60)}분`, `${Math.round(seconds / 60)} min`);
  if (seconds < 172_800) return L(`${Math.round(seconds / 3600)}시간`, `${Math.round(seconds / 3600)} h`);
  return L(`${Math.round(seconds / 86_400)}일`, `${Math.round(seconds / 86_400)} days`);
}
const word = (code: string, L: Say) => (HEALTH[code] ? L(...HEALTH[code].name) : code);

/**
 * 목적지마다의 테스트 이벤트 결과
 *
 * exporter가 보고한 모든 목적지를 보이고, 아직 시도하지 않은 곳은 대기로 읽는다. 모든 목적지가 전달하거나 보류하면 끝난 것이다.
 *
 * @param deliveries 지금까지의 전송 기록
 * @param names 목적지 이름
 * @returns 목적지별 행, 끝났는지(settled), 보류가 있는지(held), 모두 전달됐는지(delivered)
 */
function testOutcome(deliveries: Delivery[], names: string[]) {
  const all = [...new Set([...names, ...deliveries.map(row => row.destination)])];
  const rows = all.map(name => deliveries.find(row => row.destination === name)
    ?? { destination: name, attempts: 0, delivered_at: null, held_at: null, error_code: null });
  const settled = rows.length > 0 && rows.every(row => Boolean(row.delivered_at || row.held_at));
  return { rows, settled, held: rows.some(row => Boolean(row.held_at)), delivered: settled && rows.every(row => Boolean(row.delivered_at)) };
}

/**
 * 운영 상태 화면 (15초마다 다시 읽는다)
 *
 * @param route 현재 주소의 화면과 쿼리 매개변수 (고른 탭·필터를 주소에서 읽는다)
 * @param setParams 주소의 쿼리 매개변수를 바꾸는 함수 (고른 탭·필터를 주소에 남긴다)
 * @param go 다른 화면으로 이동하는 함수
 * @param can 그 화면을 열 수 있을 때만 링크를 보이도록 확인하는 함수
 */
export function Operations({ route, setParams, go, can }: ViewProps) {
  const L = useL();
  const locale = useLocale();
  const health = useApi<{ items: HealthItem[] }>(HEALTH_PATH, { every: POLL_STATUS_MS });
  const siem = useApi<SiemStatus>("siem/status", { every: POLL_STATUS_MS });
  // 연결 이름은 연동 목록과 같게(connectionTitle — 서버 기본 이름 "〈카탈로그 영어 이름〉 · 대상"을 화면 언어 이름 · 대상으로)
  const catalog = useApi<Catalog>(CATALOG_PATH);
  const descriptorOf = (provider: string) => catalog.data?.providers.find(d => d.provider === provider);
  // 콘텐츠 줄은 하위 소스 이름("SVN · https://svn.corp/svn" — 서버 기본 꼴)이라 connectionTitle이 그대로 둔다: 주소의 https://만 뗀다
  // 수집 이름 끝의 용도 코드("· inventory"·"· identities"·"· tokens")는 화면 말로, 서비스 이름이 없는 연결 이름(AWS 계정 "prod")은 서비스를 앞에 —
  // 원문 코드가 보였고 AWS 계정 줄만 서비스 없이 계정 이름이었다. 이미 "·"로 나뉜 이름(SVN·S3 호환·Secrets Manager 줄)은 그대로
  const titleOf = (item: HealthItem) => {
    // 서버가 S3 호환 저장소 하위 이름을 한국어 "S3 호환 · 이름"으로 저장한다 — 영어 화면에도 한국어가 남아 앞말만 화면 언어로
    const d = descriptorOf(item.provider), title = connectionTitle(d, { name: purposeWords(item.name, L), target: {} }, L).replace(/ · https:\/\//i, " · ").replace(/^S3 호환(?= · |$)/, L("S3 호환", "S3-compatible"));
    return d && !title.includes(" · ") && !title.startsWith(`${label(d, L)} `) ? `${label(d, L)} · ${title}` : title;
  };
  const workerPage = usePageHistory<number>("operations-workers", 0);
  const workerPath = workerPage.position ? `operations/status?worker_offset=${workerPage.position}` : "operations/status";
  const status = useApi<OperationsStatus>(workerPath, { every: POLL_STATUS_MS });
  useEffect(() => {
    if (workerPage.position && status.data && workerPage.position >= status.data.worker.observed) workerPage.reset();
  }, [workerPage, status.data]);
  const [editing, setEditing] = useState<HealthItem | null>(null);
  const section = route.params.get("section");
  const only = route.params.get("attention") === "1";
  // SIEM 전송은 상태 목록 아래에 있다: 위의 카드들이 높이를 가진 뒤에 스크롤한다
  const ready = [health, siem, status].every(read => Boolean(read.data || read.error));
  useEffect(() => {
    if (section === "siem" && ready) document.getElementById("ops-siem")?.scrollIntoView({ block: "start" });
  }, [section, ready]);

  const title = L("운영 상태 현황", "Operations status");
  if (health.error && siem.error && status.error) return <><PageHead title={title} /><ErrorLine onRetry={() => { health.reload(); siem.reload(); status.reload(); }}>{reasonText(health.error, L)}</ErrorLine></>;
  if (!health.data && !siem.data && !status.data) return <><PageHead title={title} /><ViewSkeleton view="operations" /></>;

  const items = health.data?.items ?? [];
  const attention = items.filter(needsAttention);
  const severe = attention.some(item => ATTENTION.slice(1).includes(item.auth_state));
  const destinations = siem.data?.destinations ?? [];
  const worker = status.data?.worker;
  const filterable = attention.length > 0 && attention.length < items.length;
  const shown = filterable && only ? attention : items;
  const siemBad = destinations.some(row => row.backlogged || row.held > 0
    || Boolean(row.last_failure_at && (!row.last_success_at || Date.parse(row.last_failure_at) > Date.parse(row.last_success_at))));
  const siemConfirmed = destinations.some(row => Boolean(row.last_success_at));
  const siemValue = siemBad ? L("확인 필요", "Needs attention")
    : siemConfirmed ? L("전달 기록 있음", "Delivery recorded")
      : destinations.length ? L("전달 기록 없음", "No delivery recorded") : L("보고 없음", "Not reported");
  const exporter = siem.error ? L("SIEM 상태 조회 실패", "SIEM status unavailable")
    : !siem.data ? undefined : siem.data.exporter_active
      ? L("전송기 응답 있음", "Exporter responding") : L("전송기 응답 없음", "Exporter not responding");

  return <>
    <PageHead title={title} />
    <SetupChecklist go={go} />
    {humanSessionOnTeamInstall(status.data) ? <Banner tone="warn" icon="alert">
      {L("AWS 수집이 한 사람의 IAM Identity Center 로그인에 의존해 그 로그인이 끝나면 멈춥니다. AWS 접속 신원을 서버 역할(EC2·ECS·EKS)이나 IAM Roles Anywhere 서버 신원으로 바꾸고, 권한 세트로 읽는 계정은 멤버 역할로 옮기세요.",
        "AWS collection depends on one person's IAM Identity Center sign-in and stops when that sign-in ends. Switch the AWS identity to a server role (instance, task or EKS role) or an IAM Roles Anywhere server identity, and move accounts read through a permission set to the member role.")}
    </Banner> : null}
    {feedAlerts(status.data).map(alert => <Banner key={alert.resource_id} tone="warn" icon="alert">
      {feedAlertText(alert, items.find(item => item.kind === "CONTENT" && item.id === alert.resource_id), locale, undefined, descriptorOf(alert.provider ?? ""))}</Banner>)}
    <Tiles className="sk-summary">
      <Tile icon="plug" tone={!health.data || health.error ? "gray" : severe || attention.length ? "amber" : "green"} label={L("연동 확인 필요", "Needs attention")}
        value={health.data && !health.error ? attention.length : "—"} of={health.data && !health.error ? items.length : undefined}
        onClick={filterable && !health.error ? () => setParams({ attention: only ? null : "1" }) : undefined}
        sub={health.error ? L("연동 상태 조회 실패", "Connection status unavailable") : undefined}
        tip={L("인증·만료·일부 수집·수집 실패·오래된 데이터 중 하나가 있는 연결입니다.", "Connections with a sign-in, expiry, partial or failed collection, or out-of-date data to look at.")} />
      <Tile icon="activity" tone={siem.error || !destinations.length ? "gray" : siemBad || !siem.data?.exporter_active ? "amber" : siemConfirmed ? "green" : "gray"} label={L("SIEM 전송", "SIEM delivery")} value={siem.data && !siem.error ? siemValue : "—"}
        onClick={() => document.getElementById("ops-siem")?.scrollIntoView({ behavior: "smooth", block: "start" })}
        sub={exporter} />
      <Tile icon="server" tone={!worker?.observed ? "gray" : worker.alive ? "green" : "amber"} label={L("응답 중인 작업 서비스", "Workers responding")}
        value={worker ? worker.alive : "—"} of={worker ? worker.observed : undefined}
        sub={worker?.last_beat_at ? L(`마지막 신호 ${rel(worker.last_beat_at, locale)}`, `Last beat ${rel(worker.last_beat_at, locale)}`) : undefined} />
      <Tile icon="clock" tone={worker?.queue_delay_seconds != null && worker.queue_delay_seconds > 3600 ? "amber" : "blue"} label={L("최대 지연 시간", "Oldest waiting job")}
        value={!worker ? "—" : worker.queue_delay_seconds == null ? L("없음", "None") : duration(worker.queue_delay_seconds, L)}
        sub={worker ? (worker.cancelling_jobs
          ? L(`대기 ${worker.queued_jobs} · 실행 ${Math.max(0, worker.running_jobs - worker.cancelling_jobs)} · 중지 중 ${worker.cancelling_jobs}`,
              `${worker.queued_jobs} queued · ${Math.max(0, worker.running_jobs - worker.cancelling_jobs)} running · ${worker.cancelling_jobs} stopping`)
          : L(`대기 ${worker.queued_jobs} · 실행 ${worker.running_jobs}`, `${worker.queued_jobs} queued · ${worker.running_jobs} running`)) : undefined}
        onClick={can("scans") ? () => go("scans", worker?.oldest_queued_job_id ? { id: worker.oldest_queued_job_id } : { "f.state": "queued" }) : undefined} />
    </Tiles>

    <Card title={L("연동 상태", "Integration health")} className="list-card"
      right={filterable ? <Seg className="setting-options" value={only ? "attention" : "all"} label={L("보기", "Show")} onChange={next => setParams({ attention: next === "attention" ? "1" : null })}
        options={[{ id: "all", label: L(`전체 ${items.length}`, `All ${items.length}`) }, { id: "attention", label: L(`확인 필요 ${attention.length}`, `To look at ${attention.length}`) }]} /> : undefined}>
      {health.error ? <CardBody><ErrorLine onRetry={health.reload}>{reasonText(health.error, L)}</ErrorLine></CardBody>
        : !health.data ? <CardBody><Loading /></CardBody> : <div className="table-wrap"><table className="tbl ops-health-tbl">
        <thead><tr><th>{L("연동 대상", "Integration")}</th><th>{L("인증·만료", "Sign-in and expiry")}</th>
          <th className="col-sm">{L("데이터", "Data")}</th><th className="col-sm">{L("마지막 수집", "Last collection")}</th><th className="rule-acts-h"><span className="sr">{L("작업", "Actions")}</span></th></tr></thead>
        <tbody>
          {shown.length ? shown.map(item => {
            const dataState = <StateChip tone={HEALTH[item.freshness]?.tone} tip={item.last_success_at ? L(`마지막 성공 ${fmtDT(item.last_success_at, locale)}`, `Last success ${fmtDT(item.last_success_at, locale)}`) : undefined}>{word(item.freshness, L)}</StateChip>;
            return <tr key={item.key}>
            <td><div className="cred-cell"><Logo id={item.provider} size={28} /><div className="cred-text"><ListValue className="cred-name" detail={[L(...healthKindName(item)), item.auth_renewal && L(...(RENEWAL[item.auth_renewal] ?? [item.auth_renewal, item.auth_renewal]))].filter(Boolean).join(" · ")}>{titleOf(item).replace(/\b([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "$1…")}</ListValue></div></div></td>
            <td><StateChip tone={HEALTH[item.auth_state]?.tone}>{word(item.auth_state, L)}</StateChip>
              {item.auth_reason ? <div className="ig-note">{healthReason(item.auth_reason, locale)}</div> : null}
              {/* 인증이 바뀌어 검사 범위를 다시 승인해야 한다 — 인증 칩은 "정상"이어도 정기 검사·변경 검사가 멈췄다 */}
              {item.scope_review && item.auth_state !== "DISABLED" ? <div className="ig-note">{L("검사 범위 다시 승인 필요 · 연동 서비스의 검사 대상 설정에서 저장하세요",
                "Scan scope needs approval · save it under Scan targets in Integrations")}</div> : null}
              {/* 만료 줄은 "날짜 · 단계"만, 출처(관리자 입력·SaaS·클라우드 보고)는 풍선 — 칩·사유 아래에 날짜·출처·단계가 한 줄로 이어져 빽빽했다 */}
              {item.expires_at ? <div className={item.expiry_stage !== "NONE" ? "ig-note" : "ig-sub"}
                data-tip={`${fmtDT(item.expires_at, locale)} · ${item.expires_source === "OPERATOR" ? L("관리자 입력", "entered by an administrator") : L("SaaS·클라우드 보고", "from the provider")}`}>
                {L(`만료 ${fmtDay(item.expires_at, locale)}`, `Expires ${fmtDay(item.expires_at, locale)}`)}
                {item.expiry_stage !== "NONE" ? ` · ${item.expiry_stage === "EXPIRED" ? L("만료", "expired") : item.expiry_stage === "D3" ? L("3일 이내", "within 3 days") : L("14일 이내", "within 14 days")}` : ""}</div> : null}
              <div className="only-sm sm-chip"><span className="sr">{L("데이터: ", "Data: ")}</span>{dataState}</div></td>
            <td className="col-sm">{dataState}</td>
            <td className="col-sm"><StateChip tone={HEALTH[item.last_status]?.tone}>{word(item.last_status, L)}</StateChip>
              {item.last_failure_code ? <div className="ig-note">{healthReason(item.last_failure_code, locale)}</div> : null}</td>
            <td className="rule-acts">{acceptsOperatorExpiry(item) ? <button type="button" className="ghost-btn" onClick={() => setEditing(item)}
              aria-label={item.expires_source === "OPERATOR" ? L("만료일 변경", "Change expiry") : L("만료일 입력", "Enter expiry")}>
              <Ic name="hourglass" size={15} /><span className="col-sm">{item.expires_source === "OPERATOR" ? L("만료일 변경", "Change expiry") : L("만료일 입력", "Enter expiry")}</span></button> : null}</td>
          </tr>;
          }) : <EmptyRow colSpan={5}>{only ? L("확인이 필요한 연결이 없습니다.", "No connection needs attention.") : L("등록된 연결이 아직 없습니다.", "No connection is registered yet.")}</EmptyRow>}
        </tbody>
      </table></div>}
    </Card>

    <SiemCard siem={siem} />
    <Workers worker={worker} error={status.error} reload={status.reload} loading={!status.data && !status.error} />
    {workerPage.page > 1 || worker?.instances_next_offset != null ? <PageNavigation label={L("작업 서비스", "Workers")} {...workerPage} loading={status.loading}
      hasNext={!status.error && worker?.instances_next_offset != null} next={() => {
        if (!status.error && worker?.instances_next_offset != null) workerPage.next(worker.instances_next_offset);
      }} /> : null}
    {editing ? <ExpiryModal item={editing} title={titleOf(editing)} onClose={() => setEditing(null)} onDone={() => { setEditing(null); health.reload(); }} /> : null}
  </>;
}

/** SaaS·클라우드가 만료일을 알려 주지 않는 자격증명의 만료일을 입력하거나 지우는 창 */
function ExpiryModal({ item, title, onClose, onDone }: { item: HealthItem; title: string; onClose: () => void; onDone: () => void }) {
  const L = useL();
  const toast = useToast();
  const saved = useSaved();
  const [day, setDay] = useState(item.expires_source === "OPERATOR" ? expiryDay(item.expires_at) : "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const today = expiryDay(new Date().toISOString());
  const save = async (value: string | null) => {
    setBusy(true); setError(null);
    try {
      await send(`operations/connections/${encodeURIComponent(item.key)}/expiry`, "PUT", { expires_at: value });
      saved(); toast(value ? L("만료일을 저장했습니다", "Saved the expiry") : L("입력한 만료일을 지웠습니다", "Cleared the entered expiry"));
      onDone();
    } catch (reason) { setError(reasonText(reason, L)); } finally { setBusy(false); }
  };
  return <Modal onClose={onClose} labelledBy="expiry-title" size="narrow" dismissable={!busy}>
    <h2 id="expiry-title">{L("만료일", "Expiry")} <small>{title}</small></h2>
    <p className="ig-sub">{L("입력한 날이 지나면 만료로 처리하고 14일·3일 전에 알립니다.",
      "Expires at the end of the day you enter; notices go out 14 and 3 days before.")}</p>
    {error ? <Banner tone="bad" icon="alert">{error}</Banner> : null}
    <TextField label={L("만료일", "Expires on")} type="date" value={day} onChange={setDay} min={today} max={latestExpiryDay(today)} required
      hint={day && !expiryValid(day, today) ? L("오늘부터 10년 안의 날짜만 입력할 수 있습니다.", "Enter a day between today and ten years from now.") : undefined} />
    <div className="modal-foot">
      {item.expires_source === "OPERATOR" ? <button type="button" className="ghost-btn" disabled={busy} onClick={() => void save(null)} style={{ marginRight: "auto" }}>{L("지우기", "Clear")}</button> : null}
      <button type="button" className="ghost-btn" onClick={onClose} disabled={busy}>{L("취소", "Cancel")}</button>
      {/* 실제 날짜만 보낸다: 읽을 수 없는 날이 "입력한 만료일 지우기"가 되면 안 된다 */}
      <button type="button" className="primary-btn" disabled={busy || !expiryValid(day, today)} onClick={() => { const at = expiryAt(day); if (at) void save(at); }}>{L("저장", "Save")}</button>
    </div>
  </Modal>;
}

/** SIEM 전송 카드: 목적지별 상태, 테스트 이벤트 보내고 따라가기, 보류한 전송 다시 보내기 */
function SiemCard({ siem }: { siem: ReturnType<typeof useApi<SiemStatus>> }) {
  const L = useL();
  const locale = useLocale();
  const toast = useToast();
  const saved = useSaved();
  const [test, setTest] = useState<{ id: string; deliveries: Delivery[]; tries: number; error?: unknown } | null>(null);
  const [busy, setBusy] = useState(false);
  const destinations = siem.data?.destinations ?? [];
  const names = destinations.map(row => row.destination);
  const outcome = test ? testOutcome(test.deliveries, names) : null;
  const timedOut = Boolean(test && outcome && !outcome.settled && test.tries >= SIEM_TEST_MAX_POLLS);
  useEffect(() => {
    if (!test || test.tries >= SIEM_TEST_MAX_POLLS || testOutcome(test.deliveries, names).settled) return;
    // exporter는 다음 polling 때 테스트 이벤트를 가져간다. 전송 기록은 3초마다 최대 20번 묻는다
    const timer = window.setTimeout(async () => {
      let deliveries = test.deliveries, error: unknown;
      try { deliveries = (await api<{ deliveries: Delivery[] }>(`siem/events/${encodeURIComponent(test.id)}/deliveries`)).deliveries; } catch (problem) { error = problem; }
      setTest(current => current && current.id === test.id ? { ...current, deliveries, error, tries: current.tries + 1 } : current);
    }, POLL_ACTIVE_MS);
    return () => window.clearTimeout(timer);
  }, [test, names.join("\n")]); // eslint-disable-line react-hooks/exhaustive-deps
  const act = async (work: () => Promise<unknown>, done: string) => {
    setBusy(true);
    try { await work(); saved(); toast(done); } catch (reason) { toast(reasonText(reason, L), "bad"); } finally { setBusy(false); }
  };
  const sendTest = () => act(async () => {
    const queued = await send<{ event_id: string }>("siem/test-event", "POST");
    setTest({ id: queued.event_id, deliveries: [], tries: 0 });
  }, L("테스트 이벤트를 대기열에 등록했습니다.", "Queued the test event."));
  const release = (destination: string) => act(async () => {
    await send(`siem/destinations/${encodeURIComponent(destination)}/release-held`, "POST");
    siem.reload();
  }, L("보류한 전송을 다시 보냅니다", "Held deliveries are sent again"));
  const state = (row: Delivery) => row.delivered_at ? L("전달 완료", "delivered") : row.held_at ? L("보류", "held") : timedOut ? L("확인 시간 초과", "timed out") : L("대기", "waiting");
  return <Card id="ops-siem" title={L("SIEM 전송", "SIEM delivery")} className="list-card"
    right={destinations.length && !siem.error ? <button type="button" className="ghost-btn" disabled={busy} onClick={() => void sendTest()}><Ic name="activity" size={15} />{L("테스트 이벤트 보내기", "Send a test event")}</button> : undefined}>
    {siem.error ? <CardBody><ErrorLine onRetry={siem.reload}>{reasonText(siem.error, L)}</ErrorLine></CardBody> : !siem.data ? <CardBody><Loading /></CardBody> : <>
      {test && outcome ? <CardBody><Banner icon="activity" tone={outcome.held || timedOut ? "warn" : outcome.delivered ? "ok" : undefined}>
        {/* 목적지마다 한 줄, 이벤트 ID는 풍선 — ID 앞 8자(고정폭)와 "목적지: 상태 · 목적지: 상태"가 한 줄로 이어졌다 */}
        <b data-tip={test.id}>{L("테스트 이벤트", "Test event")}</b>
        {test.error ? <ErrorLine onRetry={() => setTest({ ...test, tries: 0, error: undefined })}>{reasonText(test.error, L)}</ErrorLine> : null}
        {outcome.rows.map(row => <div key={row.destination}><span className="mono">{row.destination}</span> · {state(row)}{row.error_code ? <span className="subtle"> · {failureCodeLabel(row.error_code, locale)}</span> : null}</div>)}
        {timedOut && !test.error ? <p><button type="button" className="link-btn" onClick={() => setTest({ ...test, tries: 0 })}>
          {L("결과 다시 조회", "Check the results again")}</button></p> : null}
      </Banner></CardBody> : null}
      <div className="table-wrap"><table className="tbl">
        <thead><tr><th>{L("목적지", "Destination")}</th><th>{L("상태", "State")}</th><th>{L("대기", "Waiting")}</th><th>{L("보류", "Held")}</th>
          <th className="col-md">{L("마지막 성공", "Last success")}</th><th className="col-sm">{L("연속 실패", "Failures in a row")}</th><th><span className="sr">{L("작업", "Actions")}</span></th></tr></thead>
        <tbody>
          {destinations.length ? destinations.map(row => <tr key={row.destination}>
            <td><b className="mono">{row.destination}</b></td>
            <td>{!row.exporter_active ? <StateChip tone="bad" tip={L("SIEM 전송기가 2분 넘게 응답하지 않았습니다.", "The SIEM exporter has not reported for two minutes.")}>{L("응답 없음", "No response")}</StateChip>
              : row.backlogged ? <StateChip tone="warn">{L("정체", "Behind")}</StateChip> : <StateChip tone="ok">{L("정상", "Keeping up")}</StateChip>}</td>
            <td className="num">{row.pending.toLocaleString(locale)}{row.oldest_pending_at ? <div className="ig-sub">{L(`가장 오래된 대기 ${rel(row.oldest_pending_at, locale)}`, `Oldest ${rel(row.oldest_pending_at, locale)}`)}</div> : null}</td>
            <td className="num">{row.held.toLocaleString(locale)}</td>
            <td className="col-md">{row.last_success_at ? <span data-tip={fmtDT(row.last_success_at, locale)}>{rel(row.last_success_at, locale)}</span> : "—"}</td>
            <td className="col-sm num">{row.consecutive_failures.toLocaleString(locale)}{row.last_error_code ? <div className="ig-note">{failureCodeLabel(row.last_error_code, locale)}</div> : null}</td>
            <td>{row.held ? <button type="button" className="ghost-btn" disabled={busy} onClick={() => void release(row.destination)}>
              <Ic name="refresh" size={15} />{L(`보류 ${row.held.toLocaleString(locale)}건 다시 보내기`, `Retry ${row.held.toLocaleString(locale)} held`)}</button> : null}</td>
          </tr>) : <EmptyRow colSpan={7}>{L("SIEM 목적지가 없습니다. 설치 공통 목적지 파일로 cremore-siem을 실행하세요.",
            "No SIEM destination. Run cremore-siem with the installation's destination file.")}</EmptyRow>}
        </tbody>
      </table></div>
    </>}
  </Card>;
}

/** worker 카드: 최근 하루 안에 생존 신호를 남긴 worker들 */
function Workers({ worker, error, reload, loading }: { worker: OperationsStatus["worker"] | undefined; error: unknown; reload: () => void; loading: boolean }) {
  const L = useL();
  const locale = useLocale();
  // 다시 띄울 때마다 새 호스트가 생겨 신호 없는 옛 행이 표를 덮는다 — 응답 중인 것을 먼저, 신호 없는 것은 3개 넘으면 접는다
  const [showDead, setShowDead] = useState(false);
  const all = worker?.instances ?? [];
  const alive = all.filter(row => row.alive), dead = all.filter(row => !row.alive), folded = dead.length > 3 && !showDead;
  // 응답 중인 것이 하나도 없으면 신호 없는 것 가운데 최근 3개는 보인다
  const instances = [...alive, ...(folded ? dead.slice(0, alive.length ? 0 : 3) : dead)], hidden = all.length - instances.length;
  return <Card title={L("작업 서비스", "Workers")} className="list-card"
    info={worker ? L(`${worker.heartbeat_interval_minutes}분마다 SIEM에 platform.heartbeat를 보냅니다. 끊기면 울리는 경보를 SIEM에 만드세요.`,
      `platform.heartbeat goes to the SIEM every ${worker.heartbeat_interval_minutes} min. Set a SIEM alert for when it stops.`) : undefined}>
    {error ? <CardBody><ErrorLine onRetry={reload}>{reasonText(error, L)}</ErrorLine></CardBody> : loading ? <CardBody><Loading /></CardBody> : <div className="table-wrap"><table className="tbl">
      <thead><tr><th>{L("호스트", "Host")}</th><th>{L("상태", "State")}</th><th>{L("마지막 신호", "Last beat")}</th>
        <th className="col-md">{L("시작 시각", "Started")}</th><th className="col-sm">{L("버전", "Version")}</th></tr></thead>
      <tbody>
        {instances.length ? instances.map(row => <tr key={row.worker_id}>
          {/* 호스트가 없으면 이름 칸이 이미 ID라 아래 줄은 빼고 전체 ID는 풍선(같은 ID가 두 줄이었다) */}
          <td><b data-tip={row.host ? undefined : row.worker_id}>{row.host || row.worker_id.slice(0, 8)}</b>{row.host ? <div className="ig-sub mono">{row.worker_id.slice(0, 8)}</div> : null}</td>
          <td>{row.alive ? <StateChip tone="ok">{L("응답 중", "Responding")}</StateChip> : <StateChip tone="bad">{L("신호 없음", "No beat")}</StateChip>}</td>
          <td>{row.beat_at ? <span data-tip={fmtDT(row.beat_at, locale)}>{rel(row.beat_at, locale)}</span> : "—"}</td>
          <td className="col-md">{row.started_at ? fmtDT(row.started_at, locale) : "—"}</td>
          <td className="col-sm">{row.version ?? "—"}</td>
        </tr>) : <EmptyRow colSpan={5}>{L("최근 하루 동안 신호를 남긴 작업 서비스가 없습니다.", "No worker has recorded a beat in the last day.")}</EmptyRow>}
      </tbody>
    </table></div>}
    {!error && !loading && dead.length > 3 ? <div className="list-foot"><button type="button" className="link-btn" aria-expanded={showDead} onClick={() => setShowDead(!showDead)}>
      <Ic name={showDead ? "up" : "down"} size={14} />{showDead ? L("신호 없는 작업 서비스 접기", "Hide workers with no beat") : L(`신호 없는 작업 서비스 ${hidden}개 더 보기`, `Show ${hidden} more workers with no beat`)}</button></div> : null}
  </Card>;
}

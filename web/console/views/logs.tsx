"use client";
import { POLL_FAST_MS, POLL_STANDARD_MS } from "@/lib/client-config";

/* 수집·탐지 현황: worker가 가진 모든 실행(노출 검사, 메타데이터 수집, 권한 점검, 검사 대상 목록 갱신)
 * 실행마다 속한 연동, 상태, 읽고 찾은 것, 실패하거나 기다리는 이유를 보인다. 실행은 상세 패널에서 열어 멈추거나 다시 실행한다.
 * ?connection=은 목록을 연동 하나로 좁힌다(연동 화면이 여기로 링크한다). */

import { type ReactNode, useCallback, useEffect, useMemo, useState } from "react";

import { type Locale, useLocale } from "@/components/locale";
import { matchingFailureCodes, failureCodeLabel, failureMessageParts, holdText, metadataReasonCodes, metadataReasonsText, scanDurationText, supersededRun } from "@/components/labels";
import { reasonText, send, useApi, useSaved } from "@/console/data";
import { Ic } from "@/console/icons";
import { Drawer, Menu, MenuItem, MenuSep, useMenu, useToast } from "@/console/layer";
import { PageNavigation, usePageHistory } from "@/console/pagination";
import { Logo, placeName, serviceName } from "@/console/logos";
import type { ViewProps } from "@/console/shell";
import { downloadJson, fmtDT, groupNum, rel, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { Card, cls, DTabs, EmptyRow, ErrorLine, Fact, Facts, FilterChip, ListValue, Loading, PageHead, SearchBox, StateChip, Tabs, Tile, Tiles } from "@/console/ui";
import { ViewSkeleton } from "@/console/page-skeletons";
import { awsCollectionName, CONNECTIONS_PATH, type ProviderConnection } from "@/console/connection-model";
import { ArtifactDrop, ArtifactLimitDetails } from "@/console/views/artifact-upload";
import { type Catalog, CATALOG_PATH, childPart, connectionTitle, purposeWords } from "@/console/views/integrations/model";
import { TargetsModal } from "@/console/views/integrations/targets";
import { api, DashboardAPIError } from "@/lib/dashboard-api";
import type { ScopeResource } from "@/lib/scan-scope";
import { CONTENT_SOURCE_TYPES } from "@/lib/source-types";

/** CloudTrail 진척. RECENT/BACKFILL의 관측은 연결별 저장 누적이며, 이전 경로는 임시 관측이다. */
type CollectionProgress = {
  provider: "aws_cloudtrail"; phase: "COLLECTING" | "PUBLISHING"; region: string;
  mode?: "FULL" | "INCREMENTAL" | "RECENT" | "BACKFILL"; recent_ready?: boolean;
  regions_completed: number; regions_total: number; events_read: number; observations: number; requests: number; updated_at: string;
  /** 리전마다 선택 기간 안에서 끝까지 읽은 구간과 아직 읽지 못한 구간 */
  read_ranges?: ReadRange[]; unread_ranges?: ReadRange[];
};
type ReadRange = { region: string; start: string; end: string };

/** 실행 하나 (작업 목록의 행) */
type Run = {
  id: string; status: string; kind: string; mode?: string; trigger_type?: string; connection_id: string | null;
  connection_kind?: string; profile_id?: string; profile_version?: number | null; policy_digest?: string | null; target_count?: number | null; provider_connection_id?: string; coverage_connection_id?: string; finding_id?: string;
  resources_succeeded: number; resources_failed: number; findings_total: number;
  metadata_items?: number; count_basis?: string;
  /** 일부 완료·실패한 수집의 이유 코드 (예: CREDENTIAL_REPORT_PENDING) */
  coverage_reasons?: string[];
  duration_seconds: number | null; bytes?: number | null; requests?: number | null; skipped?: number | null;
  skipped_unchanged?: number | null; skipped_unsupported?: number | null; skipped_media?: number | null; skipped_oversize?: number | null;
  extraction_reasons?: Record<string, number>;
  /** 권한·기능이 없어 읽지 않고 건너뛴 것의 사유 코드별 수(예: JENKINS_CONFIG_FORBIDDEN) — 실패가 아니다 */
  unread_reasons?: Record<string, number>;
  /** 읽기 실패의 안전한 사유 코드별 수(첨부 URL 원문은 포함하지 않음) */
  failure_reasons?: Record<string, number>;
  blocked_attachment_hosts?: string[];
  roots_failed?: number | null; stopped_reason?: string | null; error: string | null;
  /** 이력 검사가 걸은 범위(GitLab): 브랜치 상한, 상한을 넘어 일부 브랜치를 걷지 않았는가. 저장소 전체 이력이 아니다 */
  history_scope?: { branches?: number; tags?: number; refs_over_limit?: boolean; selected?: boolean } | null;
  /** 예전 커밋에서 본 노출의 다시 검사가 읽은 커밋과, 그 커밋이 브랜치에서 사라져 읽지 않았는지 */
  history_commit?: string | null;
  history_commit_gone?: boolean;
  created_at: string; started_at: string | null; completed_at: string | null;
  progress?: { done: number; total: number; running: number; queued: number };
  collection_progress?: CollectionProgress;
  hold?: { code: string; next_attempt_at?: string | null; waiting_tasks?: number };
  failures?: { root: string; code: string; name?: string }[];
  schedule?: { minutes: number; next_due_at: string | null; enabled: boolean } | null;
  // 끝난 메타데이터 수집이 저장한 실행: 그 수집 보고와 내보내기
  coverage_run_ids?: string[];
};

/** 실행 묶음: 노출 검사, 메타데이터 수집, 권한·인증 확인, 검사 대상 목록 갱신 */
type Group = "scan" | "collect" | "check" | "catalog";
const GROUPS: Group[] = ["scan", "collect", "check", "catalog"];
const GROUP_NAME: Record<Group, [string, string]> = {
  scan: ["노출 검사", "Exposure scans"], collect: ["메타데이터 수집", "Metadata collection"], check: ["권한·인증 확인", "Checks"], catalog: ["검사 대상 목록 갱신", "Catalog refresh"],
};
const KINDS: Record<string, { group: Group; name: [string, string] }> = {
  scope: { group: "scan", name: ["노출 검사", "Exposure scan"] },
  "catalog-refresh": { group: "catalog", name: GROUP_NAME.catalog },
  "credential-check": { group: "check", name: ["인증 확인", "Sign-in check"] },
  "provider-check": { group: "check", name: ["권한 확인", "Access check"] },
  "finding-context": { group: "check", name: ["소유·접근 확인", "Ownership and access check"] },
  "aws-role-check": { group: "check", name: ["AWS 역할 확인", "AWS role check"] },
  "detection-save": { group: "scan", name: ["검사 결과 저장", "Scan result save"] },
  "github-secret-scanning": { group: "check", name: ["GitHub 비밀 탐지 알림 가져오기", "GitHub secret scanning alerts"] },
  "provider-metadata-inventory": { group: "collect", name: ["메타데이터 수집", "Metadata collection"] },
  // 연결된 AWS 수집 대상에 따라 이름을 고른다
  "aws-credential-inventory": { group: "collect", name: ["자격증명 정보 수집", "Credential data collection"] },
  "credential-usage": { group: "collect", name: ["AWS 사용 기록 수집", "AWS usage collection"] },
  "customer-collection": { group: "collect", name: ["사내 CLI 수집", "On-premises CLI collection"] },
};
/**
 * 작업 종류의 묶음과 이름 (모르는 종류는 노출 검사로 본다)
 *
 * @param kind 작업 종류 코드 (예: 'provider-metadata-inventory')
 * @returns 묶음(group)과 이름 [한국어, 영어]
 */
const kindOf = (kind: string) => KINDS[kind] ?? { group: "scan" as Group, name: ["노출 검사", "Exposure scan"] as [string, string] };
/** 같은 작업이라도 연결된 SaaS·클라우드와 하위 수집 대상에 맞춰 이름을 표시한다. */
const githubInventoryName: [string, string] = ["발급 목록 수집", "Inventory collection"];
function runName(run: Run, provider: string, childProvider?: string): [string, string] {
  if (run.kind === "provider-metadata-inventory") {
    if (provider === "github") return githubInventoryName;
  }
  if (run.kind === "aws-credential-inventory") {
    const collection = awsCollectionName(childProvider);
    if (collection) return collection;
    // 연결을 삭제했거나 목록이 아직 도착하지 않아도 실행 자체의 CloudTrail 근거로 이름을 정한다.
    if (cloudTrailProgress(run)) return awsCollectionName("aws_cloudtrail")!;
    if (provider.startsWith("aws")) return ["AWS 데이터 수집", "AWS data collection"];
  }
  return kindOf(run.kind).name;
}

/** 화면의 실행 상태 */
type State = "queued" | "running" | "done" | "partial" | "failed" | "cancelled" | "superseded";
const STATE: Record<string, State> = {
  QUEUED: "queued", RUNNING: "running", CANCELLING: "running", SUCCEEDED: "done", COMPLETED: "done", PARTIAL: "partial",
  FAILED: "failed", CANCELLED: "cancelled",
};
/**
 * 실행의 화면 상태 (모르는 코드는 대기). 연결 설정이 바뀌어 새 수집으로 이어진 이전 수집은 실패가 아니라 대체됨
 *
 * @param run 실행 (상태 코드와 오류)
 * @returns 화면 상태
 */
const stateOf = (run: Pick<Run, "status" | "error">): State => supersededRun(run.status, run.error) ? "superseded" : STATE[run.status] ?? "queued";
const STATE_NAME: Record<State, [string, string]> = {
  queued: ["대기", "Queued"], running: ["진행 중", "Running"], done: ["완료", "Done"], partial: ["일부 완료", "Partly done"],
  failed: ["실패", "Failed"], cancelled: ["취소", "Cancelled"], superseded: ["대체됨", "Superseded"],
};
const STATE_TONE: Record<State, string> = { queued: "setup", running: "running", done: "ok", partial: "partial", failed: "partial", cancelled: "off", superseded: "off" };

/**
 * 선택한 실행의 상세 응답을 우선하되, 이미 확인한 종료·중지 요청 상태를 오래된 응답으로 되돌리지 않는다.
 *
 * @param id 선택한 실행 ID
 * @param listed 목록에서 찾은 실행
 * @param detail 별도로 갱신한 상세 실행
 * @param failed 상세 갱신이 실패했는지 여부
 * @returns 선택한 ID의 가장 적절한 응답, 아직 읽지 못했으면 undefined
 */
function selectedRunForDisplay(id: string | null, listed: Run | undefined, detail: Run | undefined, failed: boolean): Run | undefined {
  const current = id && listed?.id === id ? listed : undefined;
  const refreshed = id && detail?.id === id ? detail : undefined;
  if (!refreshed) return current;
  if (!current) return refreshed;
  const active = (run: Run) => ["queued", "running"].includes(stateOf(run));
  if (!active(refreshed)) return refreshed;
  if (!active(current) || failed || current.status === "CANCELLING"
    || (stateOf(current) === "running" && stateOf(refreshed) === "queued")) return current;
  const currentProgress = Date.parse(current.collection_progress?.updated_at ?? "");
  const refreshedProgress = Date.parse(refreshed.collection_progress?.updated_at ?? "");
  if (Number.isFinite(currentProgress) && Number.isFinite(refreshedProgress) && currentProgress > refreshedProgress) return current;
  return refreshed;
}
const MODE: Record<string, [string, string]> = { BASELINE: ["전체", "Full"], DELTA: ["변경분", "Changes"], RECONCILE: ["대조", "Comparison"], HISTORY: ["예전 커밋·버전", "Earlier commits and versions"] };
const TRIGGER: Record<string, [string, string]> = {
  CUSTOMER_CLI: ["사내 CLI", "On-premises CLI"],
  MANUAL: ["직접 실행", "Manual"], SCHEDULE: ["정기 실행", "Scheduled"], EVENT: ["변경점 검사", "Changes only"], RESCAN: ["다시 검사", "Rescan"],
  POLICY_SWEEP: ["룰 변경 재검사", "Rule change sweep"], HISTORY: ["이력 검사", "History scan"], RESUME: ["이어서 실행", "Resumed"],
};

/** 원인과 건수를 한 행에 두고, 다음 행동은 아래 줄로 구분한다. */
function reasonLines(reasons: Record<string, number>, locale: Locale, hasHosts = false, summary = false): ReactNode {
  return <ul className="run-reasons">{Object.entries(reasons).map(([reason, count]) => {
    const { reason: what, action } = failureMessageParts(reason, locale);
    const showAction = action && (!summary || !reason.startsWith("NOTION_ATTACHMENT_"))
      && (reason !== "NOTION_ATTACHMENT_DNS_FAILED" || hasHosts);
    return <li key={reason}>
      <span className="run-reason-title">{what}</span>
      <span className="run-reason-count num">{groupNum(count)}</span>
      {showAction ? <span className="run-reason-help">{action}</span> : null}
      <ArtifactLimitDetails codes={[reason]} />
    </li>;
  })}</ul>;
}

/**
 * 이력 검사가 걸은 범위: 검사한 브랜치·태그 수와, 너무 많아 일부를 뺐는지·고른 브랜치나 커밋 하나만인지
 *
 * @param scope 실행의 history_scope
 * @returns 예: '브랜치 12개' / '태그 30개' / '모든 브랜치와 태그를 검사합니다'
 */
function historyScopeText(scope: NonNullable<Run["history_scope"]>, L: Say) {
  // 한 항목에 한 줄 — "·"로 이으면 좁은 칸에서 말 중간에서 꺾였다
  const lines = [L(`브랜치 ${scope.branches ?? 0}개`, `${scope.branches ?? 0} branches`), L(`태그 ${scope.tags ?? 0}개`, `${scope.tags ?? 0} tags`)];
  lines.push(scope.refs_over_limit ? L("브랜치와 태그가 너무 많아 일부는 검사하지 않았습니다", "There are too many branches and tags, so some were not scanned")
    : scope.selected ? L("고른 브랜치나 커밋만 검사합니다", "Only the chosen branch or commit is scanned")
    : L("모든 브랜치와 태그를 검사합니다", "All branches and tags are scanned"));
  return <ul className="fact-list">{lines.map(line => <li key={line}>{line}</li>)}</ul>;
}

// 수집 보고에서 자주 보이는 읽기(operation)의 이름. 모르는 것은 원문 그대로
const OPERATION_NAMES: Record<string, [string, string]> = {
  "github.inventory": ["발급 목록 읽기", "Inventory read"], "github.app": ["App 확인", "App check"], "github.installation_check": ["설치 확인", "App installation check"],
};
/**
 * 수집 보고 읽기(operation)의 이름: 아는 것은 표, "○○.inventory"는 발급 목록 읽기.
 * 모르면 null을 돌려 원문을 표시한다.
 *
 * @param operation 읽기 이름(예: 'gitlab.inventory')
 * @returns 화면 이름, 꼴을 모르면 null
 */
function operationName(operation: string, L: Say): string | null {
  const known = OPERATION_NAMES[operation];
  if (known) return L(...known);
  const inventory = /^([a-z0-9]+)\.inventory$/.exec(operation);
  if (inventory) return L(`${serviceName(inventory[1])} 발급 목록 읽기`, `${serviceName(inventory[1])} credential inventory`);
  return null;
}
/** 수집 보고: 저장된 메타데이터 실행의 읽기(operation)마다 한 일, adapter가 보고한 대로 */
type OperationReport = {
  status: string; reasons: string[]; pages: number; received_records: number; saved_records: number; expected_records?: number | null;
  scope: { kind: string; id: string }; provenance: { operation: string; resource_id?: string | null };
};
const REPORT_STATUS: Record<string, [string, string, "ok" | "partial" | "bad" | undefined]> = {
  COMPLETE: ["완료", "Complete", "ok"], PARTIAL: ["일부 완료", "Partly done", "partial"], FAILED: ["실패", "Failed", "bad"],
  UNSUPPORTED: ["지원 안 함", "Unsupported", undefined], UNKNOWN: ["알 수 없음", "Unknown", undefined], NOT_REQUESTED: ["요청 안 함", "Not requested", undefined],
};
/**
 * 수집 보고 상태의 문구와 색
 *
 * @param status 보고 상태 (예: 'PARTIAL')
 * @param L 문구 고르기 함수
 * @returns [문구, 색], 모르는 상태면 [상태 그대로, undefined]
 */
function reportStatus(status: string, L: Say): [string, "ok" | "partial" | "bad" | undefined] {
  const known = REPORT_STATUS[status];
  return known ? [L(known[0], known[1]), known[2]] : [status, undefined];
}
/**
 * 읽기 하나가 받아들인 양을 몇 낱말로: 받음, 저장, 서비스가 알려 줬으면 예상
 *
 * @param report 수집 보고
 * @param L 문구 고르기 함수
 * @returns 예: '받음 10 · 저장 9 · 예상 12'
 */
function reportCounts(report: OperationReport, L: Say): string {
  const expected = report.expected_records ?? null;
  return L(`수신 ${groupNum(report.received_records)} · 저장 ${groupNum(report.saved_records)}${expected !== null ? ` · 예상 ${groupNum(expected)}` : ""}`,
    `${groupNum(report.received_records)} received · ${groupNum(report.saved_records)} saved${expected !== null ? ` · ${groupNum(expected)} expected` : ""}`);
}

/**
 * 실행의 본 작업 요약 (문제가 있을 때만)
 *
 * @param reports 수집 보고
 * @param L 문구 고르기 함수
 * @returns 실패하거나 일부만 끝난 첫 수집 읽기와 저장 수, 문제가 없으면 null
 */
function mainTaskSummary(reports: OperationReport[], L: Say): string | null {
  // github.app과 installation_check는 신원 사전 점검이다. 실패한 수집 읽기를 먼저, 없으면 일부 완료를 저장 수와 함께 내세운다
  let problem: OperationReport | undefined;
  for (const report of reports) {
    if (["github.app", "github.installation_check"].includes(report.provenance.operation)) continue;
    if (report.status === "FAILED") { problem = report; break; }
    if (!problem && report.status === "PARTIAL") problem = report;
  }
  if (!problem) return null;
  const name = problem.provenance.operation === "github.inventory" && problem.scope.kind === "enterprise"
    ? L("Enterprise 자격증명 목록", "Enterprise credential inventory") : operationName(problem.provenance.operation, L) ?? problem.provenance.operation;
  const state = problem.status === "FAILED" ? L("본 작업 실패", "Main task failed") : L("본 작업 일부 완료", "Main task partly done");
  return L(`${state}: ${name} (${groupNum(problem.saved_records)}건)`, `${state}: ${name} (${groupNum(problem.saved_records)})`);
}

/**
 * 저장된 실행의 읽기마다 한 일 (실행의 수집 보고만으로 그린다)
 *
 * @param items 수집 보고
 * @param total 전체 보고 수 (보이는 것보다 많으면 나머지 수를 보인다)
 */
function ReportList({ items, total }: { items: { id: string; body: OperationReport }[]; total: number }) {
  const L = useL();
  const locale = useLocale();
  if (!items.length) return <p className="subtle">{L("이 실행은 수집 보고를 남기지 않았습니다.", "This run left no collection report.")}</p>;
  return <ul className="md-gaps">{items.map(({ id, body }) => { const [text, tone] = reportStatus(body.status, L); return <li key={id}>
    {/* 아는 읽기는 이름(원문 코드는 풍선), 대상 경로가 범위로 시작하면 남는 부분만 — 원문 코드와 같은 범위가 한 줄에 두 번 나왔다 */}
    {operationName(body.provenance.operation, L) ? <b data-tip={body.provenance.operation}>{operationName(body.provenance.operation, L)}</b> : <b className="mono">{body.provenance.operation}</b>} <StateChip tone={tone}>{text}</StateChip>
    <span className="subtle"> · {body.scope.kind}:{body.scope.id}{body.provenance.resource_id ? ` · ${body.provenance.resource_id.startsWith(`${body.scope.kind}:${body.scope.id}/`) ? body.provenance.resource_id.slice(`${body.scope.kind}:${body.scope.id}/`.length) : body.provenance.resource_id}` : ""}</span>
    {/* 이유는 문구로 보이되 지원과 검색을 위해 코드도 남긴다 */}
    <div className="ig-sub">{reportCounts(body, L)}{body.reasons.length ? ` · ${metadataReasonsText(body.reasons, locale)}` : ""}</div>
  </li>; })}{total > items.length ? <li className="subtle">{L(`외 ${total - items.length}건`, `and ${total - items.length} more`)}</li> : null}</ul>;
}

/** 저장된 메타데이터 실행 하나의 수집 보고 카드 (원본 형식으로 내려받기, 실패만 보기) */
function RunReport({ runId, exportable, failuresOnly = false, onReports }: {
  runId: string; exportable: boolean; failuresOnly?: boolean; onReports?: (id: string, reports: OperationReport[], complete: boolean) => void;
}) {
  const L = useL(), toast = useToast();
  const path = `v2/coverage/runs/${runId}`;
  const reportPath = `${path}?record_type=operation_report&limit=100&incomplete_only=${failuresOnly}`;
  const pages = usePageHistory<number>(reportPath, 0);
  const view = useApi<{ native_export: boolean; records: { items: { id: string; body: OperationReport }[]; total: number; next_offset: number | null } }>(`${reportPath}&offset=${pages.position}`);
  const [busy, setBusy] = useState(false), [exportOffset, setExportOffset] = useState(0);
  const records = view.data?.records;
  useEffect(() => {
    onReports?.(runId, records?.items.map(item => item.body) ?? [], !view.error && Boolean(records && records.total <= records.items.length));
  }, [runId, records, view.error, onReports]);
  const download = async (native: boolean) => {
    setBusy(true);
    try {
      if (native) downloadJson(`cremore-collection-${runId}.json`, await api<unknown>(`${path}/export?format=native`));
      else {
        const result = await api<{ records: { next_offset: number | null } }>(`${path}/export?format=records&limit=500&offset=${exportOffset}`);
        downloadJson(`cremore-collection-${runId}-${exportOffset}.json`, result);
        setExportOffset(result.records.next_offset ?? 0);
      }
    } catch (reason) { toast(reasonText(reason, L), "bad"); } finally { setBusy(false); }
  };
  const gone = view.error instanceof DashboardAPIError && view.error.status === 404;
  if (failuresOnly && !view.error && records?.total === 0) return null;
  return <section className="card">
    <div className="card-head"><h3>{failuresOnly ? L("미완료 수집 보고", "Incomplete collection reports") : L("수집 보고", "Collection report")}</h3>
      {!failuresOnly && records ? <div className="right">
        {exportable && view.data?.native_export ? <button type="button" className="ghost-btn" disabled={busy} onClick={() => void download(true)}>{L("원본 형식으로 받기", "Download native format")}</button> : null}
        <button type="button" className="ghost-btn" disabled={busy} onClick={() => void download(false)}>{L(`공통 형식으로 받기 · ${1 + Math.floor(exportOffset / 500)}페이지`, `Download common format · page ${1 + Math.floor(exportOffset / 500)}`)}</button>
      </div> : null}</div>
    <div className="card-body">
      {gone ? <p className="subtle">{L("이 실행의 기록은 남아 있지 않습니다.", "This run's records are no longer kept.")}</p>
        : view.error ? <ErrorLine onRetry={view.reload}>{reasonText(view.error, L)}</ErrorLine> : !records ? <Loading />
          : <><ReportList items={records.items} total={records.items.length} />
            {pages.page > 1 || records.next_offset != null ? <PageNavigation {...pages} label={L("수집 보고", "Reports")} loading={view.loading}
              hasNext={records.next_offset != null} next={() => { if (records.next_offset != null) pages.next(records.next_offset); }} /> : null}</>}
    </div>
  </section>;
}

/** 실행이 속한 연동: 그 기록을 맡은 SaaS·클라우드 연결과 기록 이름, 화면에 보일 연결 이름(title — 연동 서비스 목록과 같은 이름) */
type Owner = { conn: ProviderConnection; title: string; child?: string; childProvider?: string };
/**
 * 연결 id와 연결이 맡은 기록 id에서 연동을 찾는 표
 *
 * @param connections SaaS·클라우드 연결
 * @param catalog 연결 이름을 화면 언어로 고칠 SaaS·클라우드 카탈로그(없으면 연결 이름 그대로)
 * @param L 화면 언어 문구 고르기
 * @returns id별 연동
 */
function owners(connections: ProviderConnection[], catalog: Catalog | undefined, L: Say): Map<string, Owner> {
  const out = new Map<string, Owner>();
  for (const conn of connections) {
    const title = connectionTitle(catalog?.providers.find(d => d.provider === conn.provider), conn, L);
    out.set(conn.id, { conn, title });
    for (const child of conn.children) out.set(child.id, { conn, title, child: child.name ?? undefined, childProvider: child.provider });
  }
  return out;
}
/**
 * 실행이 속한 연동
 *
 * @param run 실행
 * @param map owners가 만든 표
 * @returns 기록이 그 SaaS·클라우드 연결의 것이면 기록의 연동, 아니면 SaaS·클라우드 연결, 찾지 못하면 undefined
 */
function ownerOf(run: Run, map: Map<string, Owner>): Owner | undefined {
  const parent = map.get(run.provider_connection_id ?? "");
  const child = map.get(run.coverage_connection_id ?? "") ?? map.get(run.connection_id ?? "");
  return !parent || child?.conn.id === parent.conn.id ? child ?? parent : parent;
}

/** 실패 코드의 문구 (모르면 '알 수 없는 오류'와 원문 코드 — 다른 화면처럼 모르는 코드만 원문) */
function errorText(code: string, L: Say, locale: "ko" | "en") {
  return failureCodeLabel(code, locale) || (code ? L(`알 수 없는 오류 (${code})`, `Unknown error (${code})`) : L("알 수 없는 오류", "Unknown error"));
}

/** 메타데이터 수집 실행인지 (schema 2 수집, 또는 저장한 메타데이터 기록 수를 세는 실행: AWS 인벤토리·사내 CLI) */
const metadataRun = (run: Run) => run.kind === "provider-metadata-inventory" || run.count_basis === "COMMITTED_METADATA_RECORDS";
/** 실행이 담은 항목 수: 메타데이터 실행은 저장을 확정한 기록 수만 믿고, 그 값이 없으면 null */
function itemCount(run: Run): number | null {
  if (!metadataRun(run)) return run.resources_succeeded;
  return run.count_basis === "COMMITTED_METADATA_RECORDS" && typeof run.metadata_items === "number"
    && Number.isSafeInteger(run.metadata_items) && run.metadata_items >= 0 ? run.metadata_items : null;
}

/**
 * CloudTrail 작업의 진행 정보. 과거 실행이나 다른 종류의 작업은 기존 표시를 유지한다.
 *
 * @param run 실행
 * @returns 인식하는 CloudTrail 진행 정보, 없거나 형식이 다르면 null
 */
function cloudTrailProgress(run: Run): CollectionProgress | null {
  const progress = run.collection_progress;
  if (run.kind !== "aws-credential-inventory" || progress?.provider !== "aws_cloudtrail"
    || (progress.phase !== "COLLECTING" && progress.phase !== "PUBLISHING")) return null;
  return progress;
}

/**
 * 조회 도중 받은 카운터를 표시한다. 잘못된 값을 0이나 완료율로 오인하지 않게 한다.
 *
 * @param value 누적 카운터
 * @param locale 화면 언어
 * @returns 음수가 아닌 안전한 정수의 표시, 그 외에는 대시
 */
function progressCount(value: number, locale: "ko" | "en"): string {
  return Number.isSafeInteger(value) && value >= 0 ? value.toLocaleString(locale) : "—";
}

/** 검사한 항목이 없거나 검사가 끝나지 않았을 때는 노출 0건으로 단정하지 않는다. */
function findingCount(run: Run): number | null {
  if (run.findings_total > 0) return run.findings_total;
  return stateOf(run) === "done" && run.resources_succeeded > 0 && !run.resources_failed
    && !run.roots_failed && !run.stopped_reason && !run.error && run.findings_total === 0 ? 0 : null;
}

function collectionLabel(run: Run, L: Say) {
  if (metadataRun(run)) return L("메타데이터 저장", "Metadata records saved");
  return L("수집 항목", "Items collected");
}

function resultOf(run: Run, L: Say): string {
  const group = kindOf(run.kind).group;
  const count = itemCount(run);
  const state = stateOf(run);
  if (state === "queued" || state === "superseded") return "—";
  if (group === "check") {
    if (state === "running" || state === "cancelled") return "—";
    return state === "done" && !run.error ? L("확인 완료", "Checked") : L("확인 불가", "Unable to verify");
  }
  const collection = cloudTrailProgress(run);
  if (state === "running" && collection) {
    // 새 경로는 페이지마다 저장한다. 누적 관측을 이전 경로의 임시 결과와 구분한다.
    if (typeof collection.recent_ready === "boolean") return Number.isSafeInteger(collection.observations) && collection.observations >= 0
      ? L(`누적 관측 ${groupNum(collection.observations)}개 저장`, `${groupNum(collection.observations)} cumulative observations saved`)
      : L("누적 저장 수 미확인", "Saved observation count unavailable");
    return collection.phase === "PUBLISHING" ? L("결과 저장 중", "Saving results") : L("결과 저장 전", "Results pending");
  }
  if (!count && (state === "failed" || state === "cancelled" || state === "running")
      && !run.resources_failed && !run.findings_total) return "—";
  if (group !== "scan") {
    if (count === null) return L("저장 건수 확인 불가", "Saved count unavailable");
    const n = groupNum(count);
    if (group === "catalog") return L(`검사 대상 ${n}개 조회`, `${n} scan targets listed`);
    const label = collectionLabel(run, L);
    return L(`${label} ${n}건`, `${n} ${label.toLowerCase()}`);
  }
  const parts: string[] = [];
  if (run.resources_succeeded) parts.push(L(`검사 완료 ${groupNum(run.resources_succeeded)}건`, `${groupNum(run.resources_succeeded)} scanned`));
  if (run.resources_failed) parts.push(L(`읽지 못한 항목 ${groupNum(run.resources_failed)}건`, `${groupNum(run.resources_failed)} failed to read`));
  const found = findingCount(run);
  if (found !== null) parts.push(L(`노출 탐지 ${groupNum(found)}건`, `${groupNum(found)} findings`));
  if (!parts.length) return run.target_count === 0 ? L("검사 대상 0건", "No scan targets") : L("검사한 항목 없음", "No items scanned");
  return parts.join(" · ");
}

/**
 * 실패했거나 일부만 끝난 실행인지
 *
 * @param run 실행
 * @returns 화면 상태가 failed나 partial이면 true
 */
const troubled = (run: Run) => ["failed", "partial"].includes(stateOf(run));

/**
 * 목록에서 실행 상태 아래에 붙는 안내: 기다리는 이유, 실패·중단 이유, 또는 진행 정도
 *
 * @param run 실행
 * @param L 문구 고르기 함수
 * @param locale 화면 언어
 * @returns 안내 문구, 보일 것이 없으면 null
 */
function rowNote(run: Run, L: Say, locale: "ko" | "en"): string | null {
  const state = stateOf(run);
  if (run.hold) return holdText(run.hold.code, locale).title;
  if (run.error && (state === "failed" || state === "partial" || state === "superseded")) return errorText(run.error, L, locale);
  const collection = cloudTrailProgress(run);
  if (state === "running" && collection) {
    if (collection.mode === "BACKFILL") return collection.recent_ready
      ? L("최근 기록 반영 완료 · 과거 이력 수집 중", "Recent records available · collecting history")
      : L("과거 이력 수집 중", "Collecting historical records");
    if (collection.mode === "RECENT") return L("최근 기록 반영 중", "Publishing recent records");
    const region = collection.region === "" ? (collection.mode ? "Event History" : L("S3 로그", "S3 logs")) : typeof collection.region === "string" ? collection.region : "—";
    const events = progressCount(collection.events_read, locale);
    return L(`CloudTrail · ${region} · ${events}개 이벤트 조회`, `CloudTrail · ${region} · ${events} events read`);
  }
  if (state === "running" && run.progress) return L(`${run.progress.done}/${run.progress.total} 진행`, `${run.progress.done}/${run.progress.total} done`);
  return null;
}

/**
 * 수집·탐지 현황 화면 (대기·진행 중인 실행이 있으면 5초, 아니면 30초마다 다시 읽는다)
 *
 * @param route 현재 주소의 화면과 쿼리 매개변수 (고른 탭·필터를 주소에서 읽는다)
 * @param setParams 주소의 쿼리 매개변수를 바꾸는 함수 (고른 탭·필터를 주소에 남긴다)
 * @param go 다른 화면으로 이동하는 함수
 * @param can 그 화면을 열 수 있을 때만 링크를 보이도록 확인하는 함수
 */
function CatalogResource({ kind, connection, id, close }: { kind: string; connection: string; id: string; close: () => void }) {
  const L = useL();
  const path = `connections/${encodeURIComponent(kind)}/${encodeURIComponent(connection)}/resources?resource_id=${encodeURIComponent(id)}`;
  const detail = useApi<{ items: ScopeResource[] }>(path);
  const item = detail.data?.items.find(entry => entry.id === id);
  return <Drawer label={L("검사 대상", "Scan target")} onClose={close}>
    <div className="drawer-head"><div className="dh-top">
      <div className="dh-main"><div className="md-crumb">{L("수집·탐지 현황", "Collection & detection status")}</div><h2 className="dh-title">{item?.display_name ?? L("검사 대상", "Scan target")}</h2></div>
      <div className="dh-actions"><button type="button" className="icon-btn" onClick={close} aria-label={L("상세 닫기", "Close details")} data-tip={L("상세 닫기", "Close details")}><Ic name="panelClose" size={19} /></button></div>
    </div></div>
    <div className="drawer-body" id="drawer-body">{detail.error ? <ErrorLine onRetry={detail.reload}>{reasonText(detail.error, L)}</ErrorLine>
      : !detail.data ? <Loading shape="facts" /> : item ? <section className="card"><div className="card-body pad-top"><Facts>
        <Fact label={L("리소스 ID", "Resource ID")}><span className="mono cell-wrap">{item.provider_resource_id || item.id}</span></Fact>
        <Fact label={L("리소스 종류", "Resource type")}>{item.resource_type}</Fact>
        {item.canonical_reference ? <Fact label={L("경로", "Location")}><span className="mono cell-wrap">{item.canonical_reference}</span></Fact> : null}
        {item.region ? <Fact label={L("리전", "Region")}>{item.region}</Fact> : null}
      </Facts></div></section> : <p className="subtle">{L("최근 갱신한 목록에 이 검사 대상이 없습니다.", "This target is not in the latest catalog refresh.")}</p>}</div>
  </Drawer>;
}

export function Logs({ route, setParams, go, can }: ViewProps) {
  const L = useL();
  const locale = useLocale();
  const toast = useToast();
  const saved = useSaved();
  const [fast, setFast] = useState(false);
  const connections = useApi<ProviderConnection[]>(CONNECTIONS_PATH);
  const p = route.params;
  const group = (GROUPS as string[]).includes(p.get("kind") ?? "") ? p.get("kind") as Group : "all";
  // Older links encoded both the date range and the two states in f.failed.
  const legacyFailed = p.get("f.failed") === "7d";
  const states = legacyFailed ? ["failed", "partial"] : (p.get("f.state") ?? "").split(",").filter(Boolean);
  const services = (p.get("f.svc") ?? "").split(",").filter(Boolean);
  const failedOnly = states.length === 2 && states.includes("failed") && states.includes("partial");
  // f.recent is the previous time filter used by saved scan links.
  const recentOnly = legacyFailed || p.get("f.period") === "7d" || p.get("f.recent") === "7d";
  const findingsOnly = p.get("f.findings") === "1";
  const connection = p.get("connection");
  const q = p.get("q") ?? "";
  const selected = p.get("id");
  const selectedConnection = connections.data?.find(item => item.id === connection);
  const ids = connection ? [connection, ...(selectedConnection?.children.map(child => child.id) ?? [])] : [];
  const needle = q.trim().toLowerCase();
  const matches = (label: string) => label.toLowerCase().includes(needle);
  const searchKinds = needle ? Object.keys(KINDS).filter(kind => {
    const { name, group } = KINDS[kind];
    return name.some(matches) || GROUP_NAME[group].some(matches);
  }) : [];
  if (needle && githubInventoryName.some(matches)) searchKinds.push("github:provider-metadata-inventory");
  const searchParams = new URLSearchParams();
  states.forEach(state => searchParams.append("states", state));
  services.forEach(service => searchParams.append("services", service));
  if (needle) {
    searchParams.set("q", needle);
    const codes = matchingFailureCodes(needle);
    if (codes.length) searchParams.set("search_codes", codes.join(","));
  }
  searchKinds.forEach(kind => searchParams.append("search_kinds", kind));
  const runPath = `scan-runs/page?limit=100${group === "all" ? "" : `&run_group=${group}`}${recentOnly ? "&recent_only=true" : ""}${findingsOnly ? "&findings_only=true" : ""}${ids.map(id => `&connection_ids=${encodeURIComponent(id)}`).join("")}${searchParams.size ? `&${searchParams}` : ""}`;
  const history = usePageHistory<number>(runPath, 0);
  const runPage = useApi<{ items: Run[]; next_offset: number | null; total_count: number; group_counts: Record<Group | "all", number>; state_counts: Record<string, number>; service_counts: Record<string, number>; active_count: number; recent_failures: number; recent_scan_findings: number; recent_positive_runs: number; last_completed_at: string | null }>(`${runPath}&offset=${history.position}`, { every: fast ? POLL_FAST_MS : POLL_STANDARD_MS });
  const runs = { ...runPage, data: runPage.data?.items };
  const selectedRun = useApi<Run>(selected ? `scan-runs/${encodeURIComponent(selected)}` : null, { every: POLL_FAST_MS });
  const menu = useMenu();
  const [menuKey, setMenuKey] = useState<"state" | "svc">("state");
  // 노출 검사가 읽을 것을 고르고 시작하는 일을 그 실행을 보는 곳에서도 한다
  const scanMenu = useMenu();
  const [targetsFor, setTargetsFor] = useState<ProviderConnection | null>(null);
  useEffect(() => { setFast(Boolean(runPage.data?.active_count)); }, [runPage.data?.active_count]);
  // 검색·필터로 목록을 다시 읽는 동안에는 화면을 두고 표만 비운다 — 화면째 뼈대로 바꾸면 검색 칸이 사라져 글자마다 입력이 끊겼다
  const [shown, setShown] = useState(false);
  if (runPage.data && !shown) setShown(true);

  const catalogRead = useApi<Catalog>(CATALOG_PATH);
  const map = useMemo(() => owners(connections.data ?? [], catalogRead.data, L), [connections.data, catalogRead.data, L]);
  const title = L("수집·탐지 현황", "Collection & detection status");
  const resource = p.get("resource") ?? p.get("target_resource"), catalog = p.get("catalog") ?? p.get("target_kind");
  const resourceConnection = p.get("target_connection") ?? connection;
  const resourceDrawer = resource && (catalog === "aws" || catalog === "source") && resourceConnection
    ? <CatalogResource kind={catalog} connection={resourceConnection} id={resource} close={() => setParams({ resource: null, catalog: null, target_resource: null, target_connection: null, target_kind: null })} /> : null;
  if (runs.error) return <><PageHead title={title} /><ErrorLine onRetry={runs.reload}>{reasonText(runs.error, L)}</ErrorLine>{resourceDrawer}</>;
  if (!runs.data && !shown) return <><PageHead title={title} /><ViewSkeleton view="scans" />{resourceDrawer}</>;

  const rows = runs.data ?? [];
  const serviceOf = (run: Run) => ownerOf(run, map)?.conn.provider ?? "";
  const tabCount = (key: Group | "all") => {
    const count = runPage.data?.group_counts?.[key];
    return count == null ? "—" : groupNum(count);
  };
  const total = runPage.data?.total_count;
  const totalText = total == null ? "—" : groupNum(total);
  const range = rows.length ? `${groupNum(history.position + 1)}~${groupNum(history.position + rows.length)}` : "0";
  // 목록을 못 읽었으면 0·초록이 아니라 "—"·회색
  const active = runPage.data ? runPage.data.active_count ?? 0 : "—";
  const failed = runPage.data?.recent_failures;
  const lastDone = runPage.data?.last_completed_at;
  const set = (params: Record<string, string | null>) => setParams(legacyFailed
    ? { "f.failed": null, "f.period": "7d", "f.state": "failed,partial", ...params }
    : params);
  const toggle = (key: "state" | "svc", value: string) => {
    const current = key === "state" ? states : services;
    const next = current.includes(value) ? current.filter(item => item !== value) : [...current, value];
    set({ [`f.${key}`]: next.length ? next.join(",") : null });
  };
  const owner = connection ? map.get(connection)?.conn : undefined;
  const open = selectedRunForDisplay(selected, rows.find(run => run.id === selected), selectedRun.data, Boolean(selectedRun.error));
  const menuValues = (key: "state" | "svc") => {
    const counts = { ...(key === "state" ? runPage.data?.state_counts : runPage.data?.service_counts) };
    // Keep active selections removable even on tabs with no matching runs.
    for (const value of key === "state" ? states : services) {
      if (key === "svc" || Object.hasOwn(STATE_NAME, value)) counts[value] ??= 0;
    }
    return Object.entries(counts);
  };

  const scannable = (connections.data ?? []).filter(c => c.status === "ACTIVE" && c.plans.exposure);
  return <>
    {resourceDrawer}
    <PageHead title={title}><div className="topbar-right">
      {can("metadata") ? <button type="button" className="ghost-btn" onClick={() => go("metadata")}><Ic name="columns" size={15} />{L("메타데이터 수집 현황", "Metadata collection")}</button> : null}
      {can("sources") && scannable.length ? <button type="button" className="primary-btn logs-scan" onClick={event => scanMenu.open(event.currentTarget)}>
        <Ic name="scan" size={16} />{L("검사 대상 설정", "Scan targets")}</button> : null}
    </div></PageHead>
    <Tiles>
      {/* 실패 타일처럼 이 타일의 목록도 센 것과 같다: 이 범위의 모든 작업 종류·서비스·검색 */}
      <Tile icon="activity" tone="blue" label={L("진행 중", "Running")} value={active}
        onClick={() => { history.reset(); set({ "f.state": "running,queued", "f.period": null, "f.recent": null, "f.findings": null, "f.svc": null, kind: null, q: null }); }}
        tip={L("지금 실행 중이거나 차례를 기다리는 작업", "Runs going on or waiting their turn")} sub={L("실행·대기", "Running · queued")} />
      {/* 이 타일의 목록은 센 것과 같다: 이 연동 범위의 모든 작업 종류·서비스·검색 */}
      <Tile icon="alert" tone={failed === undefined || failed === null ? "gray" : failed ? "amber" : "green"} label={L("실패 및 일부 완료", "Failed or partial")} value={failed ?? "—"}
        onClick={() => { history.reset(); set({ "f.period": "7d", "f.recent": null, "f.findings": null, "f.state": "failed,partial", "f.svc": null, kind: null, q: null }); }}
        tip={L("최근 7일 동안 실패했거나 일부만 끝난 작업", "Runs that failed or finished only in part in the last 7 days")} sub={L("최근 7일", "Last 7 days")} />
      <Tile icon="scan" tone="teal" label={L("최근 7일 노출이 발견된 검사", "Scans with findings in the last 7 days")} value={runPage.data?.recent_positive_runs ?? "—"}
        onClick={() => {
          history.reset();
          set({ kind: "scan", "f.period": "7d", "f.findings": "1", "f.state": "done", "f.recent": null, "f.svc": null, q: null });
        }}
        tip={L("최근 7일에 접수된 검사 중 완료된 검사만 집계합니다. 재탐지도 포함합니다.", "Completed scans requested in the last 7 days, including repeat detections.")} sub={runPage.data ? L(`누적 탐지 ${groupNum(runPage.data.recent_scan_findings)}건 · 재탐지 포함`, `${groupNum(runPage.data.recent_scan_findings)} detections incl. repeats`) : "—"} />
      <Tile icon="clock" tone="violet" label={L("마지막 작업 종료", "Last run ended")} value={lastDone ? rel(lastDone, locale) : "—"}
        tip={lastDone ? L("가장 최근에 끝난 작업의 종료 시각", "When the latest run ended") : L("아직 끝난 작업이 없습니다.", "No run has finished yet.")}
        sub={lastDone ? fmtDT(lastDone, locale) : undefined} />
    </Tiles>
    <ArtifactDrop />
    <Tabs className="section-tabs" value={group} label={L("작업 종류", "Run kind")} onChange={next => set({ kind: next === "all" ? null : next })}
      items={[{ id: "all" as const, label: L("전체", "All"), count: tabCount("all") },
        ...GROUPS.map(item => ({ id: item, label: L(...GROUP_NAME[item]), count: tabCount(item) }))]} />
    <Card className="list-card">
      <div className="list-tools">
        <SearchBox id="log-search" value={q} onChange={value => set({ q: value || null })} label={L("로그 검색", "Search logs")} placeholder={L("서비스, 작업명, 오류 사유 및 코드 검색", "Search service, job, error reason or code")} />
      </div>
      <div className="chips-row">
        {(["state", "svc"] as const).map(key => {
          const n = (key === "state" ? states : services).length;
          const name = key === "state" ? L("상태", "Status") : L("서비스", "Service");
          return <FilterChip key={key} icon={key === "state" ? "checkCircle" : "grid"} label={name} count={n}
            onOpen={anchor => { setMenuKey(key); menu.open(anchor); }} onClear={() => set({ [`f.${key}`]: null })} />;
        })}
      </div>
      {owner || failedOnly || recentOnly || findingsOnly || q ? <div className="applied">
        {/* 서비스 메뉴는 서비스 이름, 연동 칩·검사 메뉴·검사 대상 창은 표와 같은 연동 이름(연결 이름 첫 마디 "Amazon Web Services"·계정 이름·원문 이름이었다) */}
        {owner ? <span className="applied-chip"><span className="wrap-t">{L("연동: ", "Integration: ")}{map.get(owner.id)?.title ?? owner.name}</span>
          <button type="button" onClick={() => set({ connection: null })} aria-label={L("연동 필터 해제", "Clear integration filter")}><Ic name="close" size={13} /></button></span> : null}
        {recentOnly ? <span className="applied-chip"><span className="wrap-t">{L("최근 7일", "Last 7 days")}</span>
          <button type="button" onClick={() => set({ "f.period": null, "f.recent": null })} aria-label={L("기간 조건 해제", "Clear time filter")}><Ic name="close" size={13} /></button></span> : null}
        {failedOnly ? <span className="applied-chip"><span className="wrap-t">{L("실패 및 일부 완료", "Failed or partial")}</span>
          <button type="button" onClick={() => set({ "f.state": null })} aria-label={L("실패 및 일부 완료 필터 해제", "Clear the failed or partial filter")}><Ic name="close" size={13} /></button></span> : null}
        {findingsOnly ? <span className="applied-chip"><span className="wrap-t">{L("노출 1건 이상", "At least one finding")}</span>
          <button type="button" onClick={() => set({ "f.findings": null })} aria-label={L("노출 1건 이상 조건 해제", "Clear minimum findings filter")}><Ic name="close" size={13} /></button></span> : null}
        {q ? <span className="applied-chip"><span className="wrap-t">{L("검색: ", "Search: ")}{q}</span>
          <button type="button" onClick={() => set({ q: null })} aria-label={L("검색 지우기", "Clear search")}><Ic name="close" size={13} /></button></span> : null}
      </div> : null}
      {/* 열 폭을 고정해 작업 종류 탭을 바꿔도 표 머리가 흔들리지 않게(좁아져 숨는 열은 col도 함께 숨긴다) */}
      <div className="table-wrap"><table className="tbl logs-tbl">
        {/* 결과 열 12%라 "읽은 곳 1240 · 찾은 노출 2"가 두 줄로 꺾이고 작업 열 22%는 비어 있었다 — 작업 14%·결과 20% */}
        <colgroup><col style={{ width: "11%" }} /><col style={{ width: "25%" }} /><col className="col-md" style={{ width: "14%" }} /><col style={{ width: "20%" }} />
          <col className="col-sm" style={{ width: "20%" }} /><col className="col-sm" style={{ width: "10%" }} /></colgroup>
        <thead><tr><th>{L("접수 / 시작", "Requested / started")}</th><th>{L("연동", "Integration")}</th><th className="col-md">{L("작업", "Run")}</th>
          <th>{L("상태", "Status")}</th><th className="col-sm">{L("결과", "Result")}</th><th className="col-sm">{L("소요 시간", "Duration")}</th></tr></thead>
        <tbody>
          {!runs.data ? <EmptyRow colSpan={6}><Loading /></EmptyRow> : rows.length ? rows.map(run => {
            const who = ownerOf(run, map), kind = kindOf(run.kind), name = runName(run, serviceOf(run), who?.childProvider), state = stateOf(run), note = rowNote(run, L, locale);
            const when = run.started_at ?? run.created_at;
            // AWS 노출 검사도 그 연결(서비스 "AWS")로 부른다 — S3 버킷과 EC2 서버를 함께 검사해 "Amazon S3"가 아니다
            // (서버만 검사한 실행도 "Amazon S3 · AWS"였다)
            const mark = serviceOf(run);
            // 하위 대상 이름이 연동 이름을 되풀이하면 남는 부분만(풍선이 "GitHub · 조직 · GitHub · 조직 · identities"로 보였다)
            const hint = who?.child && who.conn ? childPart(who.title, who.child, L) || undefined : who?.child && purposeWords(who.child, L);
            return <tr key={run.id} tabIndex={0} aria-selected={selected === run.id} onClick={() => set({ id: run.id, dtab: null })}
              onKeyDown={event => { if (event.key === "Enter") set({ id: run.id, dtab: null }); }}>
              <td><span data-tip={fmtDT(when, locale)}>{rel(when, locale)}</span>
                {!run.started_at ? <div className="subtle small">{L("접수", "Requested")}</div> : null}</td>
              {/* 연동과 상관없는 작업(검사 대상 목록 갱신 등)은 줄마다 같은 아이콘·문구를 되풀이하지 않고 — */}
              <td>{mark ? <div className="cred-cell"><Logo id={mark} size={28} />
                <div className="cred-text"><ListValue className="cred-name" detail={hint}>{who?.title ?? ""}</ListValue></div></div> : <span className="subtle">—</span>}</td>
              <td className="col-md"><ListValue detail={kind.group === "scan" && run.mode && MODE[run.mode] ? [L(...MODE[run.mode]), TRIGGER[run.trigger_type ?? ""] ? L(...TRIGGER[run.trigger_type ?? ""]) : null].filter(Boolean).join(" · ") : undefined}>{L(...name)}</ListValue></td>
              <td><span className={cls("igs", STATE_TONE[state])}><span className="dot" />{L(...STATE_NAME[state])}</span>
                {note ? <div className="ig-note">{note}</div> : null}</td>
              <td className="col-sm run-result">{resultOf(run, L).split(" · ").map((part, index) => <span key={index}>{part}</span>)}</td>
              <td className="col-sm num">{scanDurationText(run.duration_seconds, locale)}</td>
            </tr>;
          }) : <EmptyRow colSpan={6}>{states.length || services.length || recentOnly || findingsOnly || q || connection ? L("조건에 맞는 기록이 없습니다.", "No runs match.") : L("아직 실행한 작업이 없습니다.", "Nothing has run yet.")}</EmptyRow>}
        </tbody>
      </table></div>
      <div className="list-foot"><span>{runs.data ? <>
        {L(`${range} / ${totalText}건`, `${range} / ${totalText} runs`)}
      </> : "—"}</span></div>
      <PageNavigation label={L("작업 이력", "Run history")} {...history} loading={runPage.loading}
        hasNext={runPage.data?.next_offset != null} next={() => { if (runPage.data?.next_offset != null) history.next(runPage.data.next_offset); }} />
    </Card>

    {menu.anchor ? <Menu anchor={menu.anchor} onClose={menu.close} restore={menu.opener} label={menuKey === "state" ? L("상태", "Status") : L("서비스", "Service")}>
      {menuValues(menuKey).sort((a, b) => b[1] - a[1]).map(([value, count]) => <MenuItem key={value} checked={(menuKey === "state" ? states : services).includes(value)}
        end={<span className="num">{count}</span>} onSelect={() => toggle(menuKey, value)}>
        {menuKey === "state" ? L(...STATE_NAME[value as State]) : <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}><Logo id={value} size={20} />{placeName(value, L)}</span>}
      </MenuItem>)}
      {(menuKey === "state" ? states : services).length ? <><MenuSep /><MenuItem className="pri" onSelect={() => { set({ [`f.${menuKey}`]: null }); menu.close(); }}>{L("선택 해제", "Clear selection")}</MenuItem></> : null}
    </Menu> : null}

    {scanMenu.anchor ? <Menu anchor={scanMenu.anchor} onClose={scanMenu.close} restore={scanMenu.opener} label={L("검사할 연동", "Integration to scan")}>
      {scannable.map(c => <MenuItem key={c.id} onSelect={() => { scanMenu.close(); setTargetsFor(c); }}>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}><Logo id={c.provider} size={20} />{map.get(c.id)?.title ?? c.name}</span></MenuItem>)}
    </Menu> : null}
    {targetsFor ? <TargetsModal conn={targetsFor} title={map.get(targetsFor.id)?.title} onClose={() => { setTargetsFor(null); runs.reload(); }} go={go} can={can} /> : null}

    {selected && !open && selectedRun.error ? <ErrorLine onRetry={selectedRun.reload}>{reasonText(selectedRun.error, L)}</ErrorLine> : null}
    {open ? <RunDrawer key={open.id} run={open} owner={ownerOf(open, map)} canAct tab={p.get("dtab") === "failures" ? "failures" : "summary"}
      onTab={value => set({ dtab: value === "summary" ? null : value })} onClose={() => set({ id: null, dtab: null })}
      refreshError={open.kind === "customer-collection" ? null : selectedRun.error} onRefresh={selectedRun.reload}
      onSettings={can("sources") ? (id => go("sources", { edit: id })) : undefined}
      onChanged={message => { toast(message); saved(); }} onError={reason => toast(reasonText(reason, L), "bad")} /> : null}
  </>;
}

/**
 * schema 2 메타데이터 수집 작업이 속한 수집 연결 (작업 조작은 그 연결을 거친다)
 *
 * @param run 실행
 * @returns 수집 연결 id, 그런 작업이 아니면 null
 */
function collectionOf(run: Run): string | null {
  return run.kind === "provider-metadata-inventory" ? run.coverage_connection_id ?? null : null;
}

// 콘텐츠 검사는 도는 중에도 멈출 수 있다(cremore.engine.source.source_registry_engine의 CONTENT_SCAN_KINDS: 소스마다의 작업,
// 범위 검사, 붙여 넣은 텍스트). 사용 기록 읽기도 도는 중에 멈춘다. 다른 작업은 대기 중일 때만 거둔다(cremore/service/connection_service.py)
const STOPS_RUNNING: ReadonlySet<string> = new Set([...CONTENT_SOURCE_TYPES, "github-org", "scope", "inline", "credential-usage"]);

/**
 * 실행을 멈추는 API 경로
 *
 * 수집은 그 수집 연결로, 콘텐츠 검사는 도는 중에도, 다른 작업은 대기 중일 때만 멈춘다. 사내 CLI가 올린 것(여기의 작업이
 * 아니다)은 멈추지 않는다.
 *
 * @param run 실행
 * @returns API 경로, 멈출 수 없으면 null
 */
function stopPath(run: Run): string | null {
  const state = stateOf(run);
  if (run.kind === "customer-collection" || (state !== "queued" && state !== "running")
    || run.status === "CANCELLING") return null;
  const collection = collectionOf(run);
  if (collection) return `v2/coverage/connections/${collection}/collect/stop`;
  if (run.kind === "scope") return `scan-runs/${run.id}/cancel`;
  return state === "queued" || STOPS_RUNNING.has(run.kind) ? `source-scan-jobs/${run.id}/cancel` : null;
}

/**
 * 실행이 수집 보고를 보이는 저장된 실행
 *
 * @param run 실행
 * @returns 끝난(멈춘·실패한 것 포함) 수집의 저장된 실행 id, 대기·진행 중이면 빈 배열
 */
function reportRuns(run: Run): string[] {
  const state = stateOf(run);
  return state === "queued" || state === "running" ? [] : run.coverage_run_ids ?? [];
}

type LiveCollection = { id: string; collection_paused: boolean; latest_job: { id: string } | null };

/**
 * 수집의 일시 정지·재개·멈춤이 이 실행에 작용하는지
 *
 * 실행이 돌고 있고 아직 그 수집의 현재 작업일 때만이다. 서버는 현재 작업에 작용하므로 끝난 실행에서 더 새 작업을 건드리면 안 된다.
 *
 * @param run 실행
 * @param current 그 수집 연결의 지금 상태
 * @returns 조작할 수 있으면 true
 */
function controls(run: Run, current: LiveCollection | undefined): boolean {
  const state = stateOf(run);
  return (state === "queued" || state === "running") && run.status !== "CANCELLING" && current?.latest_job?.id === run.id;
}

/**
 * 실행 하나의 상세 서랍: 요약(실행 정보, 멈추기·다시 실행), 실패 상세, 수집 보고
 *
 * @param canAct 멈추기·다시 실행·수집 보고 조작 허용 여부
 * @param refreshError 최신 상세 갱신 오류, 없으면 null
 * @param onRefresh 상세 상태를 다시 읽는 함수
 */


function RunDrawer({ run, owner, canAct, tab, onTab, onClose, onSettings, onChanged, onError, refreshError, onRefresh }: {
  run: Run; owner: Owner | undefined; canAct: boolean; tab: "summary" | "failures"; onTab: (tab: "summary" | "failures") => void; onClose: () => void;
  onSettings?: (id: string) => void; onChanged: (message: string) => void; onError: (reason: unknown) => void;
  refreshError: unknown; onRefresh: () => void;
}) {
  const L = useL();
  const locale = useLocale();
  const [busy, setBusy] = useState(false);
  const [reportBodies, setReportBodies] = useState<Record<string, { reports: OperationReport[]; complete: boolean }>>({});
  const onReports = useCallback((id: string, reports: OperationReport[], complete: boolean) => {
    setReportBodies(previous => ({ ...previous, [id]: { reports, complete } }));
  }, []);
  const kind = kindOf(run.kind), name = runName(run, owner?.conn.provider ?? "", owner?.childProvider), state = stateOf(run);
  const collectionProgress = cloudTrailProgress(run);
  const periods = (ranges: ReadRange[]) => ranges.length ? ranges.map(range => <div key={`${range.region}:${range.start}`}>
    {range.region} · {fmtDT(range.start, locale)} ~ {fmtDT(range.end, locale)}</div>) : "—";
  const mark = owner?.conn.provider ?? "generic";
  const failures = run.failures ?? [];
  const act = async (work: () => Promise<unknown>, message: string) => {
    setBusy(true);
    try { await work(); onChanged(message); } catch (reason) { onError(reason); } finally { setBusy(false); }
  };
  // 수집은 그 수집 연결을 통해 일시 정지·재개·멈춘다. 정지 여부는 서버가 알려 주고, 조작은 이 실행이 그 수집의 현재 작업일 때만
  // 보인다(조작은 현재 작업에 작용한다)
  const collection = collectionOf(run);
  const active = state === "queued" || state === "running";
  const live = useApi<{ items: LiveCollection[] }>(collection && active && canAct ? "v2/coverage/connections" : null, { every: POLL_FAST_MS });
  const current = live.data?.items.find(item => item.id === collection);
  const controllable = controls(run, current);
  const paused = Boolean(current?.collection_paused);
  const control = (action: "pause" | "resume") => act(() => send(`v2/coverage/connections/${collection}/collect/${action}`, "POST"),
    action === "pause" ? L("수집을 일시 정지했습니다", "Paused the collection") : L("수집을 재개했습니다", "Resumed the collection"));
  const stop = stopPath(run);
  const cancel = () => act(() => send(stop!, "POST"), L("작업을 멈추도록 요청했습니다", "Asked the run to stop"));
  const reports = reportRuns(run);
  const operationReports = reports.flatMap(id => reportBodies[id]?.reports ?? []);
  const reportFailureCount = operationReports.filter(report => !["COMPLETE", "NOT_REQUESTED"].includes(report.status)).length;
  const reportsRead = reports.every(id => reportBodies[id]?.complete === true);
  // 작업 보고가 없는 수집(AWS 인벤토리)은 저장한 실행의 이유 코드로 무엇이 덜 끝났는지 알린다
  const reasonCodes = troubled(run) || run.kind === "customer-collection" ? metadataReasonCodes(run.coverage_reasons ?? []) : [];
  const unrecognizedMaterial = reasonCodes.includes("UNRECOGNIZED_MATERIAL");
  // 같은 코드가 두 곳에 기록된 경우 읽기 실패 건수를 우선 표시한다. 건수는 합산하지 않는다.
  const readFailures = run.failure_reasons ?? {};
  const readLimits = Object.fromEntries(Object.entries(run.extraction_reasons ?? {}).filter(([code]) => !Object.hasOwn(readFailures, code)));
  const hosts = run.blocked_attachment_hosts?.length ? <ul className="run-hosts">
    {run.blocked_attachment_hosts.map(host => <li key={host}>{host}</li>)}
  </ul> : null;
  const mainProblem = mainTaskSummary(operationReports, L)
    ?? (reasonCodes.length ? reasonCodes.map(code => failureCodeLabel(code, locale)).join(" · ") : null);
  type CurrentPlan = { plan_id: string; executable: boolean; profile_version: number; policy_digest: string;
    resources: { name?: string; provider_resource_id: string }[]; known_count: number };
  const [nextPlan, setNextPlan] = useState<CurrentPlan | null>(null);
  const scopeAgain = kind.group === "scan" && run.kind === "scope" && Boolean(run.profile_id);
  const again = scopeAgain ? async () => {
    setBusy(true);
    try {
      const plan = await send<CurrentPlan>(`scan-scope-profiles/${run.profile_id}/preview`, "POST");
      if (!plan.executable) throw new Error("SCOPE_PLAN_NOT_EXECUTABLE");
      setNextPlan(plan);
    } catch (reason) { onError(reason); } finally { setBusy(false); }
  }
    : collection ? () => act(() => send(`v2/coverage/connections/${collection}/collect`, "POST"), L("수집을 다시 시작했습니다", "Collection started again"))
      : run.kind === "catalog-refresh" && run.connection_id ? () => act(() => send(`connections/${run.connection_kind ?? "source"}/${run.connection_id}/resources/refresh`, "POST"), L("검사 대상 목록 갱신을 요청했습니다", "Asked to refresh the list"))
        : run.kind === "provider-check" && run.provider_connection_id ? () => act(() => send(`provider-connections/${run.provider_connection_id}/check`, "POST"), L("권한 확인을 다시 요청했습니다", "Access check requested again"))
          : run.kind === "finding-context" && run.finding_id ? () => act(() => send(`findings/${run.finding_id}/context`, "POST"), L("소유·접근 확인을 다시 요청했습니다", "Ownership and access check requested again"))
          : undefined;
  // 셋째 값은 칸 꾸밈(`wide` — 한 줄 전체). 사유 목록처럼 긴 값이 세 칸 중 한 칸에 몰려 빽빽했다
  const facts: [string, ReactNode, string?][] = [
    [L("작업", "Run"), L(...name) + (run.mode && MODE[run.mode] && kind.group === "scan" ? ` · ${L(...MODE[run.mode])}` : "")],
    ...(run.kind === "customer-collection" ? [[L("실행 위치", "Run location"), L("사내 CLI", "On-premises CLI")] as [string, ReactNode]] : []),
    // 실행 방식을 모르면 줄을 빼고(표 풍선은 "직접 실행"·서랍은 "미확인"으로 같은 실행을 다르게 불렀다)
    ...(TRIGGER[run.trigger_type ?? ""] ? [[L("실행 방식", "Started by"), L(...TRIGGER[run.trigger_type ?? ""])] as [string, ReactNode]] : []),
    [L("요청", "Requested"), fmtDT(run.created_at, locale)],
    [L("시작", "Started"), run.started_at ? fmtDT(run.started_at, locale) : "—"],
    [L("종료", "Finished"), run.completed_at ? fmtDT(run.completed_at, locale) : "—"],
    [L("소요 시간", "Duration"), scanDurationText(run.duration_seconds, locale)],
  ];
  if (run.schedule?.enabled) facts.push([L("다음 정기 수집", "Next scheduled collection"), run.schedule.next_due_at
    ? fmtDT(run.schedule.next_due_at, locale)
    : L(`현재 수집 종료 후 ${run.schedule.minutes.toLocaleString(locale)}분 뒤`, `${run.schedule.minutes.toLocaleString(locale)} minutes after the current collection ends`)]);
  if (kind.group === "scan") {
    const found = findingCount(run);
    facts.push([L("검사 완료", "Items scanned"), groupNum(run.resources_succeeded)], [L("읽지 못한 항목", "Items not read due to errors"), groupNum(run.resources_failed)],
      [L("노출 탐지", "Exposures found"), found === null ? "—" : <span key="found" tabIndex={0} data-tip={L("이전 검사에서 발견한 노출도 다시 탐지하면 포함합니다.", "Includes repeat detections of known exposures.")}>{groupNum(found)}</span>]);
    // 검사하지 못한 대상(프로젝트·저장소 등) 수 — 이름은 실패 상세에
    if (run.roots_failed) facts.push([L("검사하지 못한 대상", "Targets not scanned"), groupNum(run.roots_failed)]);
    const oversize = run.skipped_oversize ?? 0;
    const skipped = (run.skipped_unchanged ?? 0) + (run.skipped_unsupported ?? 0) + (run.skipped_media ?? 0) + oversize;
    // 칸에는 합계, 내역은 아래 옅은 줄(0인 항목은 뺀다) — 한 칸에 합계와 내역 넷이 이어졌다
    const parts = ([[run.skipped_unchanged, L("변경 없음", "unchanged")], [run.skipped_unsupported, L("미지원 형식", "unsupported")], [run.skipped_media, L("미디어", "media")], [oversize, L("크기 초과", "too large")]] as [number | null | undefined, string][])
      .filter(([n]) => n).map(([n, word]) => `${word} ${n}`).join(" · ");
    if (skipped) facts.push([L("생략", "Skipped"), <>{L(`${groupNum(skipped)}곳`, `${groupNum(skipped)}`)}<div className="subtle small">{parts}</div></>]);
    if (Object.keys(readLimits).length) facts.push([
      L("문서 읽기 제한", "Document reading limits"), reasonLines(readLimits, locale, Boolean(hosts)), "wide run-reading",
    ]);
    if (run.unread_reasons && Object.keys(run.unread_reasons).length) facts.push([
      L("읽지 않음", "Left unread"), reasonLines(run.unread_reasons, locale, Boolean(hosts)), "wide run-reading",
    ]);
    if (Object.keys(readFailures).length) facts.push([
      L("읽기 실패 사유", "Read failure reasons"), reasonLines(readFailures, locale, Boolean(hosts), true), "wide run-reading",
    ]);
    if (hosts) facts.push([L("관련 첨부 호스트", "Affected attachment hosts"), hosts, "wide run-reading"]);
    if (run.requests) facts.push([L("요청 수", "Requests"), groupNum(run.requests)]);
    if (run.history_scope) facts.push([L("이력 검사 범위", "History scan scope"), historyScopeText(run.history_scope, L)]);
    if (run.history_commit) facts.push([L("예전 커밋", "Earlier commit"), run.history_commit.slice(0, 7) + (run.history_commit_gone
      ? L(" · 브랜치에 없는 커밋 · 노출 제거로 기록", " · Not on any branch · recorded as removed") : "")]);
  } else if (state === "running" && typeof collectionProgress?.recent_ready === "boolean") {
    facts.push([L("누적 저장 관측", "Cumulative saved observations"), progressCount(collectionProgress.observations, locale)]);
  } else if (kind.group === "catalog") {
    facts.push([L("결과", "Result"), resultOf(run, L)]);
  } else if (kind.group !== "check") {
    const count = itemCount(run);
    facts.push([collectionLabel(run, L), count === null ? L("저장 건수 확인 불가", "Saved count unavailable") : groupNum(count)]);
  }
  if (run.stopped_reason) facts.push([L("중지 사유", "Stop reason"), failureCodeLabel(run.stopped_reason, locale)]);
  // 대체된 수집의 코드는 오류가 아니라 대체된 까닭이다
  if (run.error) facts.push([state === "superseded" ? L("사유", "Reason") : L("오류", "Error"), <><span>{failureCodeLabel(run.error, locale)}</span> <span className="mono subtle">{run.error}</span></>]);

  const isScan = kind.group === "scan";
  if (isScan && failures.length && run.error === "CHILD_TASK_FAILED") {
    const codes = new Set(failures.map(failure => failure.code));
    if (codes.size === 1) facts.push([L("작업 실패 사유", "Failure reason"), failureCodeLabel(failures[0].code, locale), "wide"]);
  }

  // 탭 숫자는 실패 파일 수가 아니라 실제로 표시한 사유 항목 수다.
  const shownCodes = new Set([...reasonCodes, ...failures.map(failure => failure.code)]);
  if (!failures.length && run.error) shownCodes.add(run.error);
  const readDetails = Object.fromEntries(Object.entries({
    ...readFailures, ...(run.resources_failed ? readLimits : {}),
  }).filter(([code]) => !shownCodes.has(code)));
  const readCount = Object.keys(readDetails).length;
  // 탭은 사유 수, 제목 옆은 읽지 못한 실제 항목 수다.
  const unreadCount = !failures.length && !run.error && (readCount || reasonCodes.length) ? run.resources_failed : 0;
  const failureNote = failures.length || unreadCount ? null
    : run.error ? failureCodeLabel(run.error, locale)
      : run.resources_failed ? L(`읽지 못한 항목이 ${groupNum(run.resources_failed)}개 있습니다(사유 기록 없음).`, `${groupNum(run.resources_failed)} places could not be read (no reason recorded).`)
        : reportsRead && !reportFailureCount && !reasonCodes.length && !readCount
          ? troubled(run) ? L("실패 사유가 이 실행 기록에 남아 있지 않습니다.", "This run kept no failure reason.") : L("실패한 곳이 없습니다.", "Nothing failed.")
          : null;
  const taskReasons = (failures.length || (run.error ? 1 : 0)) + readCount;
  const failureTitle = isScan ? L("작업 실패 사유", "Failure reasons") : L("실패 상세", "Failures");
  const tabs = [{ id: "summary" as const, label: L("요약", "Summary") }, { id: "failures" as const,
    label: kind.group === "collect" ? L("확인 사항", "Collection issues") : failureTitle,
    count: kind.group === "collect" ? undefined
      : (isScan ? taskReasons : Math.max(failures.length, run.resources_failed, run.error ? 1 : 0)) + reportFailureCount + reasonCodes.length,
    countTip: isScan ? L("상세에 표시된 실패 사유 수", "Failure entries shown in details") : undefined }];
  const hold = run.hold ? holdText(run.hold.code, locale) : null;
  return <Drawer label={L(`${L(...name)} 상세`, `${L(...name)} details`)} onClose={onClose}>
    <div className="drawer-head run-head">
      <div className="dh-top">
        <div className="dh-logo"><Logo id={mark} size={34} /></div>
        <div className="dh-main">
          <div className="md-crumb">{owner?.title ?? L("연동 외 작업", "Outside integrations")}{owner?.child && childPart(owner.title, owner.child, L) ? ` › ${childPart(owner.title, owner.child, L)}` : ""}</div>
          <h2 className="dh-title">{L(...name)}</h2>
          <div className="dh-badges"><span className={cls("igs", STATE_TONE[state])}><span className="dot" />{run.status === "CANCELLING" ? L("중지 중", "Stopping") : L(...STATE_NAME[state])}</span>
            <span className="tag">{rel(run.started_at ?? run.created_at, locale)}</span></div>
        </div>
        <div className="dh-actions"><button type="button" className="icon-btn" aria-label={L("상세 닫기", "Close details")} data-tip={L("상세 닫기", "Close details")} onClick={onClose}><Ic name="panelClose" size={19} /></button></div>
      </div>
      <DTabs value={tab} items={tabs} onChange={onTab} label={L("상세 탭", "Detail tabs")} />
    </div>
    <div className="drawer-body run-detail" id="drawer-body">
      {refreshError ? <ErrorLine onRetry={onRefresh}>{L("실행 상세를 갱신하지 못해 마지막으로 확인한 상태를 표시합니다.",
        "Could not refresh this run. Showing the last available state.")} {reasonText(refreshError, L)}</ErrorLine> : null}
      {tab === "summary" ? <>
        {/* 실패 줄은 머리의 "실패" 점과 같은 주황(빨강은 노출만) */}
        {mainProblem ? <section className="card"><div className="card-body"><p className="ig-result fail">{mainProblem}</p></div></section> : null}
        {hold ? <section className="card"><div className="card-body"><div className="ig-result none"><Ic name="clock" size={16} /><span><b>{hold.title}</b> · {hold.action}</span></div></div></section> : null}
        <section className="card run-info"><div className="card-head"><h3>{L("실행 정보", "Run")}</h3></div><div className="card-body">
          <Facts>{facts.map(([label, value, className]) => <Fact key={label} label={label} className={className}>{value}</Fact>)}</Facts>
          {state === "running" && run.progress && !collectionProgress ? <div className="mf-fill" style={{ marginTop: 12 }}><span className="bar"><span style={{ width: `${run.progress.total ? Math.round(run.progress.done / run.progress.total * 100) : 0}%` }} /></span>
            <span className="num">{L(`${run.progress.done}/${run.progress.total} 진행 · 실행 ${run.progress.running} · 대기 ${run.progress.queued}`, `${run.progress.done}/${run.progress.total} · ${run.progress.running} running · ${run.progress.queued} waiting`)}</span></div> : null}
        </div></section>
        {collectionProgress ? <section className="card"><div className="card-head"><h3>{L("CloudTrail 수집 진행", "CloudTrail collection progress")}</h3></div><div className="card-body">
          <Facts>
            {collectionProgress.mode ? <Fact label={L("조회 범위", "Read window")}>{collectionProgress.mode === "BACKFILL"
              ? L("과거 이력 백그라운드 수집", "Collecting historical records in the background")
              : collectionProgress.mode === "RECENT" || collectionProgress.mode === "INCREMENTAL"
                ? L("최근 기록 갱신", "Refreshing recent records") : L("과거 이력 전체 대조", "Comparing the full history")}</Fact> : null}
            {typeof collectionProgress.recent_ready === "boolean" ? <Fact label={L("최근 기록", "Recent records")}>{collectionProgress.recent_ready
              ? L("반영 완료", "Available") : L("반영 중", "Publishing")}</Fact> : null}
            <Fact label={state === "running" ? L("현재 단계", "Current phase") : L("마지막 보고 단계", "Last reported phase")}>{collectionProgress.phase === "PUBLISHING"
              ? L("결과 저장", "Saving results") : L("이벤트 조회", "Reading events")}</Fact>
            <Fact label={L("조회 리전·출처", "Region / source")}>{collectionProgress.region === "" ? (collectionProgress.mode
              ? L("Event History", "Event History") : L("S3 로그", "S3 logs"))
              : typeof collectionProgress.region === "string" ? collectionProgress.region : "—"}</Fact>
            <Fact label={L("조회 완료 리전", "Regions read")}>{progressCount(collectionProgress.regions_completed, locale)} / {progressCount(collectionProgress.regions_total, locale)}</Fact>
            {collectionProgress.read_ranges ? <Fact label={L("조회 완료 기간", "Period read in full")}>{periods(collectionProgress.read_ranges)}</Fact> : null}
            {collectionProgress.unread_ranges ? <Fact label={L("미조회 기간", "Period not read yet")}>{collectionProgress.unread_ranges.length
              ? periods(collectionProgress.unread_ranges) : L("없음", "None")}</Fact> : null}
            <Fact label={collectionProgress.recent_ready !== undefined ? L("누적 조회 이벤트", "Cumulative events read") : L("조회한 이벤트", "Events read")}>{progressCount(collectionProgress.events_read, locale)}</Fact>
            <Fact label={collectionProgress.recent_ready !== undefined ? L("누적 조회 요청", "Cumulative read requests") : L("조회 요청 수", "Read requests")}>{progressCount(collectionProgress.requests, locale)}</Fact>
            <Fact label={collectionProgress.recent_ready !== undefined ? L("누적 저장 관측", "Cumulative saved observations") : L("임시 관측 수 (저장 확정 전)", "Provisional observations (not committed)")}>{progressCount(collectionProgress.observations, locale)}</Fact>
            <Fact label={L("마지막 진행 갱신", "Last progress update")}>{fmtDT(typeof collectionProgress.updated_at === "string" ? collectionProgress.updated_at : null, locale)}</Fact>
          </Facts>
          {collectionProgress.read_ranges ? <p className="subtle small" style={{ marginTop: 8 }}>{L(
            "CloudTrail 이벤트 기록은 최근 90일만 제공해 그보다 오래된 기간은 다시 읽을 수 없습니다.",
            "CloudTrail Event history keeps only the last 90 days, so older periods cannot be read again.")}</p> : null}
        </div></section> : null}
        <section className="card run-controls"><div className="card-body md-actions">
          {canAct && controllable ? <button type="button" className="ghost-btn" disabled={busy}
            onClick={() => void control(paused ? "resume" : "pause")}><Ic name={paused ? "play" : "pause"} size={15} />{paused ? L("재개", "Resume") : L("일시 정지", "Pause")}</button> : null}
          {run.status === "CANCELLING" ? <button type="button" className="ghost-btn" disabled><Ic name="stop" size={15} />{L("멈추는 중", "Stopping")}</button>
            : canAct && stop && (!collection || controllable) ? <button type="button" className="ghost-btn" disabled={busy} onClick={() => void cancel()}><Ic name="stop" size={15} />{L("작업 멈추기", "Stop the run")}</button> : null}
          {canAct && again && !active && !nextPlan ? <button type="button" className="primary-btn" disabled={busy} onClick={() => void again()}><Ic name="refresh" size={15} />{scopeAgain ? L("현재 검사 범위 확인", "Review current scope") : L("다시 실행", "Run again")}</button> : null}
          {nextPlan ? <div className="logs-plan"><b>{L(`현재 범위 v${nextPlan.profile_version} · 대상 ${groupNum(nextPlan.known_count)}개`, `Current scope v${nextPlan.profile_version} · ${groupNum(nextPlan.known_count)} targets`)}</b>
            {run.policy_digest !== nextPlan.policy_digest || run.profile_version !== nextPlan.profile_version || run.target_count !== nextPlan.known_count
              ? <p>{L(`이전 실행 범위 v${run.profile_version ?? "?"} · 대상 ${run.target_count ?? "?"}개. 현재 대상과 설정을 확인하세요.`, `Previous scope v${run.profile_version ?? "?"} · ${run.target_count ?? "?"} targets. Review the current targets and settings.`)}</p> : null}
            <ul className="md-gaps">{nextPlan.resources.map(item => <li key={item.provider_resource_id} className="wrap-t">{item.name || item.provider_resource_id}</li>)}</ul>
            <div className="logs-plan-acts"><button type="button" className="ghost-btn" disabled={busy} onClick={() => setNextPlan(null)}>{L("취소", "Cancel")}</button>
            <button type="button" className="primary-btn" disabled={busy} onClick={() => void act(async () => {
              await send("scan-runs", "POST", { plan_id: nextPlan.plan_id, profile_version: nextPlan.profile_version, mode: run.mode ?? "BASELINE" });
              setNextPlan(null);
            }, L("확인한 현재 범위로 검사를 시작했습니다", "Started the reviewed scan scope"))}>{L("현재 범위로 다시 실행", "Run current scope")}</button></div></div> : null}
          {owner && onSettings ? <button type="button" className="ghost-btn" onClick={() => onSettings(owner.conn.id)}><Ic name="sliders" size={15} />{L("연동 설정 열기", "Open integration settings")}</button> : null}
        </div></section>
      </> : <section className="card run-issues"><div className="card-head">
        <h3>{kind.group === "collect" ? L("수집 확인 사항", "Collection issues") : failureTitle}</h3>
        {unreadCount ? <span className="run-unread num">{L(`읽지 못한 항목 ${groupNum(unreadCount)}개`, `Unread items ${groupNum(unreadCount)}`)}</span> : null}
      </div><div className="card-body">
        {reasonCodes.length ? <ul className="run-issue-list">{reasonCodes.map(code => <li key={code}>
          {failureCodeLabel(code, locale)}<span className="run-code">{code}</span>
        </li>)}</ul> : null}
        {unrecognizedMaterial ? <p className="subtle">{L(
          "값은 읽었지만 자격증명 종류를 확인하지 못했습니다. 권한 문제는 아닙니다.",
          "The value was read, but its credential type could not be identified. This is not an access problem.")}</p> : null}
        {/* 대상 이름(GitLab 프로젝트 경로 등)이 있으면 그것을, 없으면(예전 실행) 루트 해시 */}
        {failures.length ? <ul className="run-issue-list">{failures.map((failure, index) => <li key={`${failure.root}:${index}`}>{failure.name
          ? <b>{failure.name}</b> : <b className="mono">{failure.root}</b>}{failureCodeLabel(failure.code, locale)}
          <span className="run-code">{failure.code}</span></li>)}</ul>
          : failureNote ? <p className="subtle">{failureNote}</p> : null}
        {readCount ? reasonLines(readDetails, locale, Boolean(hosts)) : null}
        {isScan && hosts ? <Facts><Fact label={L("관련 첨부 호스트", "Affected attachment hosts")} className="wide run-reading">{hosts}</Fact></Facts> : null}
      </div></section>}
      {reports.map(id => <RunReport key={id} runId={id} exportable failuresOnly={tab === "failures"} onReports={onReports} />)}
    </div>
  </Drawer>;
}

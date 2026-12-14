"use client";

/* 자격증명 상세의 개요, 위험 분석, 조치, 이력 */

import { Fragment, type ReactNode, useState } from "react";

import { useLocale } from "@/components/locale";
import { api, DashboardAPIError } from "@/lib/dashboard-api";
import { copyText } from "@/console/clipboard";
import { reasonText, send, useApi, useSaved } from "@/console/data";
import { Ic, type IconName } from "@/console/icons";
import { actorLabel, visLabel } from "@/console/labels";
import { Menu, MenuItem, useMenu, useToast } from "@/console/layer";
import { Logo, placeName, serviceName } from "@/console/logos";
import { CREDENTIAL_REASONS, type CredentialRecord, issuedIAMKey, issuedSources, lastUseGap, locationCount, type OrganizationAccessSignal, type StepId, type StepState, visGroup } from "@/console/records";
import { sourceOriginalURL } from "@/console/source-links";
import { exposureName, locationWords, type SlackExposureView } from "@/console/slack-presentation";
import { getDisplayTimezone } from "@/components/display-timezone";
import { displayDateTimeInput, fmtDay, fmtDT, groupNum, type Say, time } from "@/console/text";
import { useL } from "@/console/use-language";
import { Banner, Card, CardBody, ErrorLine, Fact, Facts, Loading, verifyLabel } from "@/console/ui";
import { CreatorSummary, Expiry, OrganizationAccessSignals, RecentSources, verificationLabel, VerificationSummary } from "@/console/views/credentials/cells";
import { AccessGraph, EdgeLegend, graphData, GraphNodePanel, MotionToggle, nextZoom, type PlaceFinding, useNoInventory, ZoomControl } from "@/console/views/credentials/graph";
import { FOCUS_ZOOM } from "@/console/views/credentials/graph-focus";
import { GraphModal, GraphToggle, templateLabel } from "@/console/views/credentials/modals";
import { fillSteps, inHistory, linkBasis, linkCaveat, plainSteps, type RemedItem, type Rule, usageBasis, usageGap, verifyBasis } from "@/console/views/credentials/risk";
import { InventoryPermissions, LookupPermissions } from "@/console/views/credentials/permissions";
import { UsageCard, usageLookup } from "@/console/views/credentials/usage";
import { ExposureStages, type ExposureStage } from "@/console/views/credentials/exposure-stages";
import { RiskEvidence, type RiskAssessment } from "@/console/views/credentials/risk-evidence";

/** finding 상세의 노출 위치 하나 (원본 링크 좌표와 탐지 점수 근거 포함) */
type DetailExposure = {
  id: string; source_type: string; resource_name: string; location: string; line_number?: number | null; redacted_line?: string | null;
  status: string; first_seen_at?: string | null; last_seen_at?: string | null; removed_at?: string | null; metadata?: Record<string, unknown>;
  removal_pending?: boolean;
  pending_rescan_ids?: string[];
  rescan_targets?: { exposure_id: string; connection_id: string }[];
  /** 같은 위치의 값이 이력(예전 커밋·버전)에도 남았는지: current는 지금 내용에도 있음(open)·지움(removed)·이력에서만 봄(none).
   * branch는 기본 브랜치가 아닌 브랜치의 지금 파일에 있던 값이면 그 브랜치 이름(가린 이름이면 빈 글) */
  history?: { kind: string; current: "open" | "removed" | "none"; branch?: string };
  slack?: SlackExposureView;
  source_location?: Parameters<typeof sourceOriginalURL>[0]; source_connection_ids?: string[];
  detection_details?: RiskAssessment & { custom_rule?: Record<string, unknown>; detection_confidence?: string; public_client_key?: string; dummy_value?: string };
};
/** finding 상세: 노출 위치, 이벤트, 노출 단계, 자격증명 주체 */
export type Detail = {
  id: string; workflow_status: string; primary_exposure_id?: string; exposures: DetailExposure[];
  events?: { id: string; actor: string; event_type: string; from_status?: string | null; to_status?: string | null; note?: string | null; created_at: string }[];
  exposure_path?: { stages: ExposureStage[] };
  credential: { principal?: string; governance?: unknown; credential_metadata?: { capabilities?: Reach[] } };
  organization_access_signals?: OrganizationAccessSignal[];
};

/** 이력에도 값이 남아 있는 경우에만 보이는 위치별 근거 */
function historyText(e: DetailExposure, L: Say) {
  const kind = e.history?.kind ?? (typeof e.metadata?.history === "string" ? e.metadata.history : "");
  if (!kind) return null;
  const version = kind === "version";
  // 다른 브랜치의 지금 파일에 있던 값: "예전 커밋에서 발견"이 아니다(기본 브랜치에도 지금 있으면 아래 줄 그대로)
  const branch = e.history?.branch;
  if (branch !== undefined && e.history?.current !== "open") {
    const named = branch ? L(`다른 브랜치(${branch})`, `another branch (${branch})`) : L("다른 브랜치", "another branch");
    return e.history?.current === "removed"
      ? L(`기본 브랜치에서 삭제 · ${named}의 현재 파일에 있음`, `Removed from the default branch · in the current file of ${named}`)
      : L(`${named}의 현재 파일에서 발견`, `Found in the current file of ${named}`);
  }
  const text = e.history?.current === "open"
    ? version ? L("예전 버전에도 남은 값", "Also in earlier versions") : L("예전 커밋에도 남은 값", "Also in earlier commits")
    : e.history?.current === "removed"
      ? version ? L("현재 버전에서 삭제 · 예전 버전에 남은 값", "Removed from the current version · still in earlier versions")
        : L("현재 내용에서 삭제 · 예전 커밋에 남은 값", "Removed from the current content · still in earlier commits")
      : version ? L("예전 버전에서 발견", "Found in an earlier version") : L("예전 커밋에서 발견", "Found in an earlier commit");
  return text;
}

type InventoryLink = Pick<NonNullable<CredentialRecord["issued"]>, "inventory_scope" | "enterprise_entity_id"> & { entity_id: string | null; object_id: string; evidence?: string; match_basis?: string; origin: string; provider?: string; tenant?: string;
  observed_at: string | null; usage_events?: number; current_evidence?: boolean; applicable?: boolean; reasons?: string[]; receipt_id?: string;
  organization_access_signals?: OrganizationAccessSignal[];
  token_match?: "SAME_TOKEN" | "DIFFERENT_TOKEN" | "UNCONFIRMED"; same_token_entity_id?: string };
type ManagedLinks = { evidence: string; match_count?: number; value_match_count?: number; identifier_match_count?: number; total: number; provider: string; object_kind: string;
  items: InventoryLink[]; reasons?: string[];
  token_activity?: { events: number; first_seen_at: string; last_seen_at: string; actions: string[]; repositories: string[]; actors: string[] } };

/** 발급 목록 연결(또는 관련 항목) 표: 같은 토큰의 항목은 부모 항목 바로 아래에 둔다 */
function InventoryLinksTable({ items, openIssued, related = false }: { items: InventoryLink[]; openIssued: (entity: string) => void; related?: boolean }) {
  const L = useL();
  const locale = useLocale();
  const itemLabel = related ? L("관련 항목", "Related item") : L("발급 항목", "Issued item");
  const [collapsed, setCollapsed] = useState<ReadonlySet<string>>(new Set());
  const enterprises = new Set(items.filter(item => item.inventory_scope?.kind === "enterprise").map(item => item.entity_id));
  const children = new Map<string, InventoryLink[]>();
  const roots: InventoryLink[] = [];
  for (const item of items) {
    const parent = item.enterprise_entity_id ?? item.same_token_entity_id;
    if (!related && item.inventory_scope?.kind === "organization" && parent && enterprises.has(parent)) {
      const siblings = children.get(parent) ?? [];
      siblings.push(item);
      children.set(parent, siblings);
    } else {
      roots.push(item);
    }
  }
  if (children.size) {
    roots.sort((a, b) => Number(b.inventory_scope?.kind === "enterprise") - Number(a.inventory_scope?.kind === "enterprise"));
  }
  function toggle(id: string) {
    setCollapsed(previous => {
      const next = new Set(previous);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }
  return <div className="sub-scroll"><table className="sub-tbl">
    <thead><tr><th>{itemLabel}</th><th>{L("연결 근거", "Link basis")}</th><th>{L("수집 위치", "Collected from")}</th><th>{L("관측", "Observed")}</th></tr></thead>
    <tbody>{roots.map((root, index) => {
      const id = root.entity_id;
      const nested = id ? children.get(id) ?? [] : [];
      const expanded = !id || !collapsed.has(id);
      const count = L(`조직 승인 ${nested.length}건`, `${nested.length} organization grants`);
      return <Fragment key={root.receipt_id ?? id ?? index}>
        {(expanded ? [root, ...nested] : [root]).map((item, row) => <tr key={item.receipt_id ?? item.entity_id ?? row}>
          <td data-label={itemLabel}><div className={row ? "inventory-org-child" : undefined}>
            {!related && item.inventory_scope ? <div className="inventory-scope cell-wrap">
              <strong>{item.inventory_scope.id}</strong>
              <span className="small subtle">{item.inventory_scope.kind === "enterprise" ? "Enterprise" : L("조직", "Organization")}</span>
            </div> : item.provider ? <div className="small">{serviceName(item.provider)}</div> : null}
            {/* 내부 키("inventory:fine_grained_pat:id:23330810")는 끝 ID만, 원문은 풍선 */}
            {item.entity_id ? <button type="button" className="link-btn" data-tip={item.object_id} onClick={() => openIssued(item.entity_id!)}><code className="mono cell-wrap">{shortObjectId(item.object_id)}</code></button>
              : <code className="mono cell-wrap" data-tip={item.object_id}>{shortObjectId(item.object_id)}</code>}
            {row === 0 && id && nested.length ? <button type="button" className="link-btn inventory-grants"
              aria-expanded={expanded} aria-label={`${root.inventory_scope?.id} ${count}`} onClick={() => toggle(id)}>
              <Ic name={expanded ? "down" : "right"} size={14} />{count}
            </button> : null}
          </div></td>
          <td data-label={L("연결 근거", "Link basis")}>{item.token_match === "SAME_TOKEN"
            ? L("같은 토큰의 SSO 승인", "SSO authorization for the same token")
            : item.evidence === "OWNER" ? item.token_match === "DIFFERENT_TOKEN"
              ? L("같은 소유 계정의 다른 토큰", "Same owning account's different token")
              : L("같은 소유 계정의 자격증명 · 토큰 일치 미확인", "Same owning account's credential · token match not confirmed")
              : linkBasis(item.match_basis, item.evidence, L)}
            {item.token_match !== "DIFFERENT_TOKEN" && linkCaveat(item.match_basis, L) ? <div className="subtle small cell-wrap">{linkCaveat(item.match_basis, L)}</div> : null}</td>
          <td data-label={L("수집 위치", "Collected from")}><span className="cell-wrap">{[item.origin, item.tenant].filter(Boolean).join(" · ")}</span></td>
          <td className="num" data-label={L("관측", "Observed")}>{fmtDT(item.observed_at, locale)}
            {item.applicable === false ? <div className="subtle small">{L("적용 불가", "Not applicable")}</div>
              : item.current_evidence === false ? <div className="subtle small">{L("과거 관측", "Historical observation")}</div> : null}
            {item.reasons?.map(reason => <div className="subtle small cell-wrap" key={reason}>{CREDENTIAL_REASONS[reason] ? L(...CREDENTIAL_REASONS[reason]) : reason}</div>)}
            {!related && (item.evidence === "VALUE" || item.evidence === "IDENTIFIER")
              ? <OrganizationAccessSignals signals={item.organization_access_signals} /> : null}
            {item.usage_events ? <div className="subtle small">{L(`사용 기록 ${groupNum(item.usage_events)}건`, `${groupNum(item.usage_events)} use records`)}</div> : null}</td>
        </tr>)}
      </Fragment>;
    })}</tbody>
  </table></div>;
}

// 잘 알려진 권한이 허용하는 일 (권한 표에 쓴다)
const SCOPE_TEXT: Record<string, [string, string]> = {
  repo: ["비공개 저장소 전체 읽기·쓰기", "Read/write all private repositories"], workflow: ["GitHub Actions 워크플로 수정", "Modify GitHub Actions workflows"],
  "admin:org": ["조직 설정·구성원 관리", "Manage organization settings and members"], "read:org": ["조직·팀 정보 읽기", "Read organization and team info"],
  "write:packages": ["패키지 게시", "Publish packages"], "read:packages": ["패키지 내려받기", "Download packages"], gist: ["Gist 만들기·수정", "Create and edit gists"],
  "contents:read": ["저장소 파일 읽기", "Read repository files"],
  "contents:write": ["저장소 파일 쓰기", "Write repository files"], "metadata:read": ["저장소 정보 읽기", "Read repository metadata"],
  "pull_requests:write": ["풀 리퀘스트 만들기·병합", "Create and merge pull requests"], "issues:write": ["이슈 만들기·수정", "Create and edit issues"],
  "generativelanguage.googleapis.com": ["Gemini API 호출(쓴 만큼 청구)", "Call the Gemini API (billed per use)"],
};

/** 유효성 확인 때 찾은 키로 읽어 본 곳 하나(읽힘·막힘과 읽힌 개수) */
type Reach = { name: string; status: string; count?: number };

// 찾은 키로 읽어 본 곳 (권한 표 아래 "닿는 곳" 줄)
const REACH_TEXT: Record<string, [string, string]> = {
  read_repositories: ["저장소", "Repositories"], read_organizations: ["조직", "Organizations"], read_gists: ["Gist", "Gists"],
  read_zones: ["도메인(영역)", "Zones"], read_accounts: ["계정", "Accounts"], read_droplets: ["Droplet 서버", "Droplets"],
  read_apps: ["앱", "Apps"], read_bases: ["베이스", "Bases"], read_shared_content: ["공유된 페이지·데이터베이스", "Shared pages and databases"],
};

function reachResult(row: Reach, L: (ko: string, en: string) => string): string {
  if (row.status === "DENIED") return L("권한 없음", "No access");
  if (row.status !== "ALLOWED") return L("확인 실패", "Check failed");
  return row.count == null ? L("읽힘", "Readable") : row.count === 0 ? L("읽힘 · 0개", "Readable · 0") : L(`읽힘 · ${row.count}개 이상`, `Readable · ${row.count}+`);
}

// 발급 서비스가 알려 준 사용 제한 (핵심 정보의 "사용 제한" 줄, 제한 없음은 따로 강조한다)
const RESTRICTION_TEXT: Record<string, [string, string]> = {
  referrer: ["웹사이트 주소로 제한", "Limited to website addresses"], ip: ["IP 주소로 제한", "Limited to IP addresses"],
  android_app: ["Android 앱으로 제한", "Limited to Android apps"], ios_app: ["iOS 앱으로 제한", "Limited to iOS apps"],
  api: ["일부 API만 허용", "Limited to some APIs"],
};

/**
 * 개요 탭: 접근 관계 그림, 노출 위치, 권한, 핵심 정보, 사용 기록, 발급 목록 연결과 관련 항목
 *
 * @param detail finding 상세 (없으면 목록 행의 노출 위치를 쓴다)
 * @param canLookup 사용 기록 조회를 실행할 수 있는지
 * @param openIssued 발급 항목 id를 받아 그 항목을 여는 함수
 */
type ListedExposure = CredentialRecord["exposures"][number];
/** 상세 노출 행의 공개 범위 값을 목록 값으로(서버 목록과 같은 규칙: 조직·워크스페이스 공유는 org) */
const LIST_VISIBILITY: Record<string, ListedExposure["visibility"]> = { public: "public", internal: "internal", private: "private", org: "org", organization: "org", workspace: "org" };

/**
 * 관계 그림에 넘길 자격증명: 상세의 노출 위치가 목록보다 많으면 상세 전체로 채운다.
 * 목록 자료는 위치를 몇 곳까지만 담아, 나머지가 그림에서 "그림에 없는 위치 N곳" 하나로 묶였다
 *
 * @param c 목록의 자격증명
 * @param rows 상세의 노출 위치(위치마다 한 행 — 목록과 같은 묶음)
 * @param listed 상세 행에 맞는 목록 행(있으면 그대로 쓴다)
 * @param vis 상세 행의 공개 범위
 */
function allPlaces(c: CredentialRecord, rows: DetailExposure[], listed: (e: DetailExposure) => ListedExposure | undefined, vis: (e: DetailExposure) => string): CredentialRecord {
  if (rows.length <= c.exposures.length) return c;
  // 화면 서비스 이름(다른 서비스 카드로 보이는 연결)은 목록에 있는 행에서 연결마다 배운다 — 같은 저장소가 두 노드로 갈리지 않게
  const shown = new Map<string, string>();
  for (const e of rows) { const hit = listed(e); if (hit) for (const id of e.source_connection_ids ?? []) shown.set(id, hit.source_type); }
  return { ...c, exposures: rows.map(e => listed(e) ?? { exposure_id: e.id, source_type: (e.source_connection_ids ?? []).map(id => shown.get(id)).find(Boolean) ?? e.source_type,
    resource_name: e.resource_name, location: e.location, line: e.line_number ?? null, snippet: e.redacted_line ?? null, visibility: LIST_VISIBILITY[vis(e)] ?? "unknown",
    current: e.status !== "REMOVED" && e.status !== "FALSE_POSITIVE" && !e.removal_pending, removal_pending: e.removal_pending, first_seen_at: e.first_seen_at ?? null, last_seen_at: e.last_seen_at ?? null,
    ...(e.slack ? { slack: e.slack } : {}) }) };
}

/**
 * 경로 글을 "/" 뒤에서 꺾이게: 칸이 좁으면 "minio.corp:9000/bac|kups"처럼 낱말 중간에서 꺾였다.
 * 글자는 그대로고 꺾일 자리(<wbr>)만 더한다 — 그 자리가 없을 때만 .cell-wrap이 아무 데서나 꺾는다
 *
 * @param text 위치·파일 경로
 */
function slashBreaks(text: string): ReactNode {
  return text.split("/").map((part, index, parts) => <Fragment key={index}>{part}{index < parts.length - 1 ? <>/<wbr /></> : null}</Fragment>);
}

export function OverviewTab({ c, detail, name, canLookup = false, openIssued }: {
  c: CredentialRecord; detail?: Detail; name: string; canLookup?: boolean; openIssued: (entityId: string) => void;
}) {
  const L = useL();
  const locale = useLocale();
  const noInventory = useNoInventory(c.provider);
  const reach = detail?.credential?.credential_metadata?.capabilities ?? [];
  const [view, setView] = useState<"exposure" | "access">("exposure");
  const [open, setOpen] = useState(true);
  const [zoom, setZoom] = useState(1);
  // 노드를 누르면 그 노드로 확대하고 그림 아래에 설명 칸을 연다. 같은 노드·빈 곳·닫기로 풀면 원래 크기로
  const [picked, setPicked] = useState<string | null>(null);
  const pickNode = (id: string) => { if (picked === id) { setPicked(null); setZoom(1); } else { setPicked(id); setZoom(value => Math.max(value, FOCUS_ZOOM)); } };
  const clearNode = () => { setPicked(null); setZoom(1); };
  const [big, setBig] = useState(false);
  const [linkOffset, setLinkOffset] = useState(0);
  const linkPageSize = 50;
  const managed = useApi<ManagedLinks>(c.finding_id
    ? `v2/coverage/findings/${c.finding_id}?offset=${linkOffset}&limit=${linkPageSize}` : null);
  const sources = issuedSources(c);
  const related = c.related_sources ?? [];
  const isRelation = (item: InventoryLink) => item.token_match !== "SAME_TOKEN" && (["SIGV4_PRESIGNED_SIGNER_ID", "IAM_ACCESS_KEY_LAST_USED",
    "BEDROCK_SIGV4_SIGNER_ID", "GITHUB_APP_AUTHENTICATION",
    "GITHUB_INSTALLATION_TOKEN_APP_ID", "GITHUB_TOKEN_CHECK_APP", "GITHUB_TOKEN_CHECK_USER",
    // 아래 근거 코드(서버가 정한다)는 related_sources가 없거나 덜 채워져도 관계를 뜻한다
    "APP_KEY_FINGERPRINT_IMPORT", "SECRET_SCANNING_VALUE",
    "PROVIDER_REPORTED_OWNER"].includes(item.match_basis ?? "")
    || related.some(source => source.entity_id ? source.entity_id === item.entity_id : !!source.object_id && source.object_id === item.object_id));
  const links: InventoryLink[] = [
    ...sources.map(item => {
      const observed = managed.data?.items.find(link => item.entity_id ? link.entity_id === item.entity_id : !!item.object_id && link.object_id === item.object_id);
      return { ...observed, ...item, evidence: observed?.evidence ?? "IDENTIFIER", match_basis: item.match_basis ?? observed?.match_basis,
        current_evidence: item.current ?? observed?.current_evidence };
    }),
    ...(managed.data?.items.filter(item => !isRelation(item) && !sources.some(source => source.entity_id
      ? source.entity_id === item.entity_id : !!source.object_id && source.object_id === item.object_id)) ?? []),
  ];
  const relatedLinks: InventoryLink[] = [...related.map(item => {
    const observed = managed.data?.items.find(link => item.entity_id ? link.entity_id === item.entity_id : !!item.object_id && link.object_id === item.object_id);
    return { ...observed, ...item, current_evidence: item.current ?? observed?.current_evidence };
  }).filter(item => item.token_match !== "SAME_TOKEN"),
    ...(managed.data?.items.filter(item => isRelation(item) && !related.some(source => source.entity_id
      ? source.entity_id === item.entity_id : !!source.object_id && source.object_id === item.object_id)) ?? [])];
  // 근거 없는 후보는 보이지 않는다(값·식별자 일치만, 관계 근거는 관련 관리 항목)
  const visibleLinks = links.filter(item => item.evidence !== "CANDIDATE" && item.evidence !== "NONE");
  const exposures = detail?.exposures ?? [];
  const rows = exposures.length ? exposures : c.exposures.map((e, index) => ({ id: String(index), source_type: e.source_type, resource_name: e.resource_name, location: e.location,
    line_number: e.line, redacted_line: e.snippet, status: e.current ? "OPEN" : "REMOVED", first_seen_at: e.first_seen_at, last_seen_at: e.last_seen_at,
    slack: e.slack, metadata: { exposure: e.visibility }, source_location: e.source_location, removal_pending: e.removal_pending } as DetailExposure));
  const current = rows.filter(e => e.status !== "REMOVED" && e.status !== "FALSE_POSITIVE" && !e.removal_pending);
  const activeLocations = locationCount(c);
  const pendingLocations = locationCount(c, "pending");
  // 상세를 받기 전에는 목록에 포함된 위치 일부만 보일 수 있다.
  const locationLabel = activeLocations > current.length
    ? L(`현재 ${groupNum(activeLocations)}곳 중 ${groupNum(current.length)}곳 표시`, `Showing ${groupNum(current.length)} of ${groupNum(activeLocations)} current`)
    : pendingLocations || current.length !== rows.length
      ? L(`현재 ${groupNum(activeLocations)}곳`, `${groupNum(activeLocations)} current`)
      : L(`${groupNum(activeLocations)}곳`, groupNum(activeLocations));
  const sameKeyId = (c.same_key_id ?? []).flatMap(folded => folded.exposures);
  const activity = managed.data?.token_activity;
  const activityAt = activity ? time(activity.last_seen_at) : null;
  const recordedUse = time(c.last_used?.at);
  const lastUsed = activity && activityAt !== null && (recordedUse === null || activityAt > recordedUse)
    ? { at: activity.last_seen_at, basis: "GITHUB_AUDIT" } : c.last_used;
  const listed = (e: DetailExposure) => {
    const exact = c.exposures.find(x => x.exposure_id === e.id);
    if (exact) return exact;
    const earlier = c.exposures.filter(x => !x.exposure_id && x.source_type === e.source_type && x.resource_name === e.resource_name && x.location === e.location);
    return earlier.length === 1 ? earlier[0] : undefined;
  };
  // 수집기가 자세히 남긴 공개 범위(GitLab 내부 프로젝트는 org)가 있으면 그것, 없으면 위험 판단의 exposure — 서버 목록과 같은 규칙
  const vis = (e: DetailExposure) => String((e.metadata?.visibility as string | undefined) ?? (e.metadata?.exposure as string | undefined) ?? listed(e)?.visibility ?? "unknown").toLowerCase();
  // 관계 그림에서 노출 위치를 누르면 설명 칸에 보일 파일·메시지(아래 노출 위치 표와 같은 값)
  const findings: PlaceFinding[] = current.map(e => {
    // 지금 내용에 있는지(이력 표시와 같은 근거): 이력이 없으면 지금 있음, 있으면 지금도·지움·예전에서만
    const kind = e.history?.kind ?? (typeof e.metadata?.history === "string" ? e.metadata.history : "");
    const state = !kind ? "now" as const : e.history?.current === "open" ? "now-past" as const : e.history?.branch !== undefined ? "branch" as const
      : e.history?.current === "removed" ? "removed" as const : "past" as const;
    return { place: `loc:${e.source_type}:${e.resource_name}`, text: e.source_type === "slack" ? `${L("메시지", "Message")} · ${e.location}` : e.location,
      line: e.line_number, vis: vis(e), first: e.first_seen_at, author: (e.slack ?? listed(e)?.slack)?.author_name || listed(e)?.author, url: sourceOriginalURL(e.source_location),
      urlLabel: e.source_location?.original_link.historical_content ? L("탐지한 버전 열기", "Open detected revision") : L("원본 열기", "Open source"),
      state, branch: e.history?.branch, message: e.source_type === "slack", version: kind === "version" };
  });
  // 상세 응답이 오면 관계 그림에도 아래 목록의 전체 위치를 표시한다.
  const graphC = allPlaces(c, exposures, listed, vis);
  const graphG = graphData(graphC, view, L, name, noInventory);
  const principal = c.issuer?.name || detail?.credential?.principal;
  const hasPermissionDetails = Boolean(c.scopes?.length || reach.length || issuedIAMKey(c) || usageLookup(c));
  const permissionGap = c.issued ? L("발급 목록에 권한 정보가 없습니다.", "No permission information in the issuance inventory.")
    : noInventory ? L("이 서비스는 발급 목록을 제공하지 않습니다.", "This service does not provide an issuance inventory.")
    : L("권한 정보를 확인할 발급 항목을 찾지 못했습니다.", "No matching inventory item for permission information.");

  return <>
    <Card className="graph-card" level={3} headClass="wrap" title={L("접근 관계", "Access relationships")}
      info={L("점선은 확인할 수 없는 관계입니다. 사유는 그 노드에 마우스를 올리면 보입니다.", "Dashed lines are unverifiable links. Hover the node for the reason.")}
      right={<><GraphToggle view={view} setView={next => { setView(next); clearNode(); }} />
        <MotionToggle />
        <button type="button" className="icon-btn" aria-label={L("크게 보기", "Expand")} data-tip={L("크게 보기", "Expand")} onClick={() => setBig(true)}><Ic name="expand" size={17} /></button>
        <button type="button" className="icon-btn" aria-expanded={open} aria-label={open ? L("접기", "Collapse") : L("펼치기", "Expand section")} onClick={() => setOpen(value => !value)}><Ic name={open ? "up" : "down"} size={17} /></button></>}>
      {open ? <>
        <div className="graph-box og-box">
          <AccessGraph c={graphC} view={view} big={false} zoom={zoom} name={name}
            selected={picked} onSelect={pickNode} onClear={clearNode} />
        </div>
        <div className="og-footer">
          <EdgeLegend compact />
          <ZoomControl onZoom={direction => setZoom(value => nextZoom(value, direction))} />
        </div>
        {picked ? <GraphNodePanel g={graphG} id={picked} onClose={clearNode} findings={findings} /> : null}
      </> : null}
    </Card>
    {big ? <GraphModal c={graphC} name={name} view={view} setView={setView} onClose={() => setBig(false)} findings={findings} /> : null}

    <Card level={3} headClass="wrap" title={L("노출 위치", "Exposure locations")} meta={locationLabel}>
      {rows.length ? <ul className="credential-sites">{rows.map(e => {
        const match = listed(e);
        const url = sourceOriginalURL(e.source_location);
        const display = { ...e, slack: e.slack ?? match?.slack };
        const author = display.slack?.author_name || match?.author;
        const slackMessage = e.source_type === "slack";
        const isPage = /^https?:\/\//i.test(e.location ?? "");
        const path = slackMessage ? `${L("메시지", "Message")} · ${e.location}`
          : isPage ? L("페이지 주소", "Page URL") : locationWords(e, L) ?? e.location ?? "";
        const fileName = <>{slashBreaks(path)}{url ? <> <Ic name="ext" size={13} /></> : null}</>;
        const historical = e.source_location?.original_link.historical_content;
        const history = historyText(e, L) ?? (inHistory(e) ? L("변경 이력에 남아 있음", "Kept in change history") : null);
        const pending = e.removal_pending || match?.removal_pending;
        const removed = e.status === "REMOVED" && !pending;
        const lastSeen = e.last_seen_at ?? match?.last_seen_at;
        return <li key={e.id}>
          <div className="site-heading">
            <Logo id={e.source_type} size={22} />
            <strong>{slashBreaks(exposureName(display, L))}</strong>
            <span className={`vis vis-${visGroup(vis(e))}`}>{visLabel(vis(e), L)}</span>
          </div>
          <div className="site-path">
            {url ? <a href={url} target="_blank" rel="noopener noreferrer" referrerPolicy="no-referrer"
              data-tip={historical ? L("탐지한 버전 열기", "Open detected revision") : L("원본 열기", "Open source")}>
              {path ? fileName : L("원본 열기", "Open source")}</a> : <span data-tip={path !== e.location ? e.location : undefined}>{fileName}</span>}
            {e.line_number ? <span className="subtle num">{L(`${e.line_number}번째 줄`, `line ${e.line_number}`)}</span> : null}
          </div>
          {e.redacted_line ? e.redacted_line === "[Credential material redacted]"
            ? <span className="subtle small exp-masked"><Ic name="lock" size={13} />{L("자격증명 숨김", "Credential hidden")}</span>
            : <code className="snippet mono">{e.redacted_line}</code> : null}
          <dl className="site-dates">
            {author ? <div><dt>{slackMessage ? L("메시지 작성자", "Message author") : L("마지막 수정자", "Last editor")}</dt><dd>{author}</dd></div> : null}
            <div><dt>{L("처음 발견", "First found")}</dt><dd>{fmtDT(e.first_seen_at, locale)}</dd></div>
            {lastSeen ? <div><dt>{L("마지막 발견", "Last found")}</dt><dd>{fmtDT(lastSeen, locale)}</dd></div> : null}
          </dl>
          {pending ? <p className="site-note">{L("다른 연동에서 제거 확인 대기", "Awaiting removal confirmation from other connections")}</p>
            : removed ? <p className="site-note cleared">{L("제거 완료", "Removed")}{e.removed_at ? ` · ${fmtDay(e.removed_at, locale)}` : ""}</p>
            : history ? <p className="site-note">{history}</p> : null}
        </li>;
      })}</ul> : <div className="card-body muted">{activeLocations || pendingLocations
        ? L("표시할 위치 정보가 없습니다.", "Location details are unavailable.")
        : L("연동한 위치를 검사한 범위에서 발견되지 않았습니다.", "Not found within the scanned locations.")}</div>}
    </Card>

    <Card level={3} className="credential-facts" title={L("핵심 정보", "Key facts")}>
      <Facts>
        {principal ? <Fact label={L("소유 계정", "Owning account")} tip={c.issuer?.basis === "VERIFIED_PRINCIPAL" || !c.issuer
          ? L("유효성 확인 시 발급 서비스가 알려 준 계정입니다.", "Account returned during verification.")
          : `${serviceName(c.issuer.basis, c.issuer.basis)} ${L("발급 목록", "inventory")}`}>
          {principal}{c.issuer?.role ? <span className="subtle"> · {c.issuer.role === "IAM_USER" ? L("IAM 사용자", "IAM user") : c.issuer.role}</span> : null}
        </Fact> : null}
        <Fact label={L("유효성", "Validity")} tip={verifyBasis(c, L)}><VerificationSummary c={c} signals={detail?.organization_access_signals ?? c.organization_access_signals} /></Fact>
        {issuedIAMKey(c) ? <Fact label={L("키 생성자", "Key creator")} tip={L("CloudTrail CreateAccessKey 이벤트로 확인한 생성자입니다.", "Creator from the CloudTrail CreateAccessKey event.")}><CreatorSummary c={c} /></Fact> : null}
        <Fact label={L("발급일", "Issued")} tip={L("발급 서비스가 보고한 생성 시각", "Creation time reported by the issuer")}>{c.created_at ? fmtDT(c.created_at, locale) : <span className="subtle">{L("미확인", "Unknown")}</span>}</Fact>
        <Fact label={L("만료", "Expires")} tip={L("발급 목록의 만료일 필드", "Expiry field in the issuance inventory")}><Expiry c={c} /></Fact>
        <Fact label={lastUsed ? L("마지막 사용", "Last used") : L("사용 기록", "Usage")} tip={lastUsed ? (lastUsed.basis === "GITHUB_AUDIT" ? L("GitHub 감사 로그", "GitHub audit log") : usageBasis(c, L)) : usageGap(c, L)}>
          {lastUsed ? fmtDT(lastUsed.at, locale) : <span className="subtle">{lastUseGap(c, L) ?? (c.issued ? L("사용 기록 없음", "No usage record") : L("미수집", "Not collected"))}</span>}</Fact>
        <RecentSources c={c} />
        {!hasPermissionDetails ? <Fact label={L("권한 범위", "Permissions")} tip={permissionGap}>
          {L("미수집", "Not collected")}
        </Fact> : null}
        {c.verification.restriction ? <Fact label={L("사용 제한", "Usage restriction")} tip={L("발급 서비스에 확인한 결과", "Checked with the issuer")}>
          {c.verification.restriction === "none_observed" ? <span className="tone-warn">{L("제한 없음 · 키만 있으면 누구나 호출", "None · anyone with the key can call")}</span>
            : RESTRICTION_TEXT[c.verification.restriction] ? L(...RESTRICTION_TEXT[c.verification.restriction]) : c.verification.restriction}</Fact> : null}
        {c.verification.billable ? <Fact label={L("유료 조회", "Paid lookup")} tip={L("무료 확인 호출이 없어 이 키로 유료 조회를 한 번 했습니다. 다시 부르지 않습니다.", "No free check exists, so one paid lookup was made with this key. It is not repeated.")}>
          {L("1회", "Once")}</Fact> : null}
      </Facts>
    </Card>

    {/* 같은 AWS 키의 키 ID만 보인 곳: 목록에서 이 행에 접었다. 비밀 키는 없어 위 노출 위치·공개 범위·위험도에 넣지 않는다 */}
    {sameKeyId.length ? <Card level={3} headClass="wrap" title={L("같은 키의 키 ID만 보인 곳", "Key ID only, same key")}
      info={L("비밀 키 없이 이 키의 ID만 적힌 곳입니다. 위 노출 위치와 위험도에는 넣지 않습니다.", "Places that hold only this key's ID, without the secret. They are not counted in the exposure locations or risk above.")}
      meta={L(`${sameKeyId.filter(e => e.current).length}곳`, `${sameKeyId.filter(e => e.current).length} found`)}>
      <div className="sub-scroll"><table className="sub-tbl exp-tbl" aria-label={L("키 ID만 보인 곳 목록", "Key ID only location list")}>
        <thead><tr><th>{L("위치", "Location")}</th><th>{L("파일·페이지", "File or page")}</th><th>{L("공개 범위", "Visibility")}</th><th>{L("처음 발견", "First found")}</th></tr></thead>
        <tbody>{sameKeyId.map((e, index) => <tr key={e.exposure_id ?? index}>
          <td data-label={L("위치", "Location")}><span className="loc-cell"><Logo id={e.source_type} size={22} /><span className="cell-wrap">{slashBreaks(exposureName(e, L))}</span></span></td>
          <td data-label={L("파일·페이지", "File or page")}><div className="cell-wrap">{slashBreaks(e.location ?? "")}{e.line ? <span className="subtle num"> · {L(`${e.line}번째 줄`, `line ${e.line}`)}</span> : null}</div></td>
          <td data-label={L("공개 범위", "Visibility")}><span className={`vis vis-${visGroup(e.visibility)}`}>{visLabel(e.visibility, L)}</span></td>
          <td data-label={L("처음 발견", "First found")}><span className="num">{fmtDT(e.first_seen_at, locale)}</span>
            {e.current ? null : <div className="subtle small">{L("제거 완료", "Removed")}</div>}</td>
        </tr>)}</tbody></table></div>
    </Card> : null}

    {hasPermissionDetails ? <Card level={3} headClass="wrap" title={L("권한과 접근 범위", "Permissions and access")}>
      {c.scopes?.length ? <div className="sub-scroll"><table className="sub-tbl">
        <thead><tr><th>{L("서비스", "Service")}</th><th>{L("권한", "Permission")}</th><th>{L("허용 작업", "Allowed actions")}</th></tr></thead>
        <tbody>{c.scopes.map(scope => <tr key={scope.name}>
          <td className="nowrap" data-label={L("서비스", "Service")}>{serviceName(c.provider)}</td>
          <td data-label={L("권한", "Permission")}><code className="mono cell-wrap">{scope.name}</code>{scope.write ? <> <span className="vis vis-org small">{L("쓰기", "Write")}</span></> : null}</td>
          <td className="cell-wrap" data-label={L("허용 작업", "Allowed actions")}>{SCOPE_TEXT[scope.name] ? L(...SCOPE_TEXT[scope.name]) : scope.write ? L("쓰기·관리", "Write or admin") : scope.write === false ? L("읽기", "Read") : "—"}</td>
        </tr>)}</tbody>
      </table></div> : reach.length ? null : usageLookup(c) ? <LookupPermissions c={c} /> : <InventoryPermissions c={c} />}
      {reach.length ? <div className="sub-scroll"><table className="sub-tbl">
        <thead><tr><th>{L("닿는 곳", "Reachable")}</th><th>{L("찾은 키로 읽어 본 결과", "Read with the found key")}</th></tr></thead>
        <tbody>{reach.map(row => <tr key={row.name}>
          <td data-label={L("닿는 곳", "Reachable")}>{REACH_TEXT[row.name] ? L(...REACH_TEXT[row.name]) : row.name}</td>
          <td data-label={L("찾은 키로 읽어 본 결과", "Read with the found key")}>{reachResult(row, L)}</td>
        </tr>)}</tbody>
      </table></div> : null}
    </Card> : null}

    <UsageCard c={c} canLookup={canLookup} principal={detail ? detail.credential.principal ?? null : undefined} />

    {visibleLinks.length || activity || Boolean(managed.error) || managed.loading || linkOffset > 0 ? <Card level={3} headClass="wrap" title={L("발급 목록 대조", "Issuance inventory comparison")}
      meta={sources.length ? L(`연결된 등록 ${sources.length}건`, `${sources.length} linked registrations`) : managed.data?.evidence === "LINKED" ? L(`값 일치 ${managed.data.value_match_count ?? 0}건 · 식별자 연결 ${managed.data.identifier_match_count ?? 0}건`, `${managed.data.value_match_count ?? 0} value match · ${managed.data.identifier_match_count ?? 0} identifier link`)
        : undefined}>
      {managed.error ? <CardBody><ErrorLine onRetry={managed.reload}>{reasonText(managed.error, L)}</ErrorLine></CardBody>
        : managed.loading ? <CardBody><Loading /></CardBody> : null}
      {activity ? <CardBody><Facts>
        <Fact label={L("GitHub 감사 로그 사용 기록", "GitHub audit log activity")}>{L(`${groupNum(activity.events)}건`, groupNum(activity.events))}</Fact>
        <Fact label={L("기간", "Period")}>{fmtDay(activity.first_seen_at, locale)} – {fmtDay(activity.last_seen_at, locale)}</Fact>
        {managed.data?.reasons?.includes("TOKEN_ACTIVITY_LIMIT_REACHED") ? <Fact label={L("집계 범위", "Count coverage")}>
          {L("부분 기록 · 조회 한도까지", "Partial records · up to the query limit")}
        </Fact> : null}
        {activity.repositories.length ? <Fact label={L("저장소", "Repositories")}><span className="cell-wrap">{activity.repositories.join(", ")}</span></Fact> : null}
        {activity.actions.length ? <Fact label={L("동작", "Actions")}><span className="cell-wrap">{activity.actions.join(", ")}</span></Fact> : null}
      </Facts></CardBody> : null}
      {visibleLinks.length ? <InventoryLinksTable items={visibleLinks} openIssued={openIssued} /> : null}
      {linkOffset > 0 || (managed.data?.total ?? 0) > linkPageSize ? <CardBody><div className="md-actions">
        <button type="button" className="ghost-btn" disabled={!linkOffset || managed.loading}
          onClick={() => setLinkOffset(offset => Math.max(0, offset - linkPageSize))}>{L("이전 발급 근거", "Previous issuance links")}</button>
        <button type="button" className="ghost-btn" disabled={managed.loading || linkOffset + linkPageSize >= (managed.data?.total ?? 0)}
          onClick={() => setLinkOffset(offset => offset + linkPageSize)}>{L("다음 발급 근거", "More issuance links")}</button>
      </div></CardBody> : null}
    </Card> : null}
    {relatedLinks.length ? <Card level={3} headClass="wrap" title={L("관련 관리 항목", "Related management items")}
      meta={L("발급 등록 외 관계 근거", "Relationship evidence beyond registrations")}>
      <InventoryLinksTable items={relatedLinks} openIssued={openIssued} related />
    </Card> : null}
  </>;
}

/**
 * 위험 탭에 설정된 기준, 노출 단계, 추가로 확인할 근거를 보여 준다.
 *
 * @param rules rulesFor가 만든 위험 규칙
 * @param detail finding 상세 (노출 단계와 점수 근거)
 * @param onRule 규칙을 누르면 그 규칙을 여는 함수
 */
export function RiskTab({ c, rules, detail, onRule }: { c: CredentialRecord; rules: Rule[]; detail?: Detail; onRule: (rule: Rule) => void }) {
  const L = useL();
  const primary = detail?.exposures.find(e => e.id === detail.primary_exposure_id) ?? detail?.exposures[0];
  const groups: [Rule["axis"], string][] = [
    ["exposure", L("노출 정도", "Exposure")], ["likelihood", L("악용 가능성", "Exploitability")],
    ["unknown", L("확인하지 못한 항목", "Unconfirmed details")],
  ];
  const details = primary?.detection_details;
  return <>
    {details?.detection_confidence && details.detection_confidence !== "high" ? <Banner tone="warn" icon="alert">
      <strong>{L("의심 (낮은 확신)", "Suspected (low confidence)")}</strong>{" · "}
      {L("형식이 정해지지 않은 후보 규칙이 찾은 값입니다. 직접 확인하세요.", "Found by a candidate rule for values with no fixed format. Verify it manually.")}
    </Banner> : null}
    {details?.dummy_value ? <Banner>
      <strong>{L("자리 표시로 보이는 값", "Looks like a placeholder")}</strong>{" · "}
      {details.dummy_value === "placeholder_word"
        ? L("mock·example 같은 말이 든 값입니다. 실제로 쓰이는 값인지 확인하세요.", "The value contains a word such as mock or example. Check whether it is actually used.")
        : L("이름표 같은 낱말을 이은 값입니다. 실제로 쓰이는 값인지 확인하세요.", "The value is words joined like a field name. Check whether it is actually used.")}
    </Banner> : null}
    {details?.public_client_key ? <Banner>
      <strong>{L("공개용 키", "Public client key")}</strong>{" · "}
      {({
        mapbox_public_token: L("Mapbox 공개 토큰(pk.)입니다. 비밀은 아니지만 URL 제한을 걸어 두세요.", "A Mapbox public token (pk.). Not a secret, but restrict its URLs."),
        firebase_config: L("Firebase 설정에 넣는 키입니다. 비밀은 아니지만 API 제한을 걸어 두세요.", "A key placed in Firebase config. Not a secret, but restrict its APIs."),
        kakao_app_key: L("Kakao 앱·웹에 넣는 키입니다. 등록한 도메인·앱에서만 쓰이는지 확인하세요.", "A Kakao key placed in apps and web pages. Check it is limited to registered domains and apps."),
        naver_maps_client_id: L("네이버 지도 앱·웹에 넣는 Client ID입니다. 서비스 URL·앱 ID 등록을 확인하세요.", "A NAVER Maps Client ID placed in apps and web pages. Check its registered URLs and app IDs."),
        here_browser_key: L("HERE 지도 웹 페이지에 넣는 키입니다. 허용 도메인을 걸어 두세요.", "A HERE key placed in a web page. Restrict it to trusted domains."),
        tomtom_browser_key: L("TomTom 지도 웹 페이지에 넣는 키입니다. 도메인·상품 제한을 걸어 두세요.", "A TomTom key placed in a web page. Restrict its domains and products."),
        appsflyer_dev_key: L("AppsFlyer SDK에 넣는 dev key입니다. 앱 안에서 보이므로 새면 바꾸세요.", "An AppsFlyer SDK dev key. It is visible inside the app; rotate it if it leaks."),
      } as Record<string, string>)[details.public_client_key]
        ?? L("앱·웹에 넣는 키입니다. 사용 제한을 걸어 두세요.", "A key placed in apps or web pages. Restrict where it can be used.")}
    </Banner> : null}
    {details && <RiskEvidence details={details} />}
    {detail?.exposure_path?.stages.length ? <ExposureStages stages={detail.exposure_path.stages} c={c} /> : null}
    {rules.length ? <Card level={3} className="supplementary-risk" title={L("추가 확인 항목", "Additional checks")}>
      {groups.map(([key, title]) => {
        const items = rules.filter(rule => rule.axis === key);
        return items.length ? <div className="risk-group" key={key}>
          <h4>{title}</h4>
          <div className="risk-rules">{items.map(rule => <RuleRow key={rule.id} rule={rule} onRule={onRule} />)}</div>
        </div> : null;
      })}
    </Card> : null}
  </>;
}

/** 위험 규칙 칩 (판단 색, 설명 툴팁) */
/** 규칙이 위험에 주는 효과의 [아이콘, 한국어, 영어] */
const RULE_EFFECT: Record<Rule["tone"], [IconName, string, string]> = {
  bad: ["up", "위험 높임", "Raises risk"], warn: ["up", "위험 조금 높임", "Raises risk slightly"], good: ["down", "위험 낮춤", "Lowers risk"], unknown: ["info", "근거 없음", "No evidence"],
};

/** 규칙 한 줄: 효과(위험 높임·낮춤·근거 없음) · 이름 · 설명, 누르면 근거 창 */
function RuleRow({ rule, onRule }: { rule: Rule; onRule: (rule: Rule) => void }) {
  const L = useL(), [icon, ko, en] = RULE_EFFECT[rule.tone];
  return <button type="button" className={`risk-rule ${rule.tone}`} onClick={() => onRule(rule)}>
    <span className="risk-rule-fx"><Ic name={icon} size={13} />{L(ko, en)}</span>
    <span className="risk-rule-text"><b>{rule.label}</b>{rule.desc ? <span>{rule.desc}</span> : null}</span>
    <Ic name="right" size={15} className="risk-rule-go" />
  </button>;
}

// 조치 단계 상태의 문구
// open은 운영자가 아직 결과를 남기지 않은 처음 상태 — "열림"이 무슨 뜻인지 모르겠다고 해 "시작 전"으로
const STEP_LABEL: Record<StepState, [string, string]> = { open: ["시작 전", "Not started"], progress: ["진행 중", "In progress"], done: ["완료", "Done"], na: ["해당 없음", "Not applicable"] };

/**
 * 조치 가이드마다 상태와 변경 시각, 사유, 코멘트, 가이드를 보여 준다.
 *
 * @param items remediationFor가 만든 조치 가이드
 * @param canEdit 상태·코멘트를 바꿀 수 있는지
 * @param onComment 단계와 지금 코멘트를 받아 코멘트 창을 여는 함수
 * @param extra 탭 끝에 덧붙일 내용
 */
export function RemedTab({ c, items, name, canEdit, onComment, extra }: {
  c: CredentialRecord; items: RemedItem[]; name: string; canEdit: boolean; onComment: (step: StepId, current: string) => void; extra?: ReactNode;
}) {
  const L = useL();
  const locale = useLocale();
  const toast = useToast();
  const saved = useSaved();
  const [closed, setClosed] = useState<Record<string, boolean>>({});
  const menu = useMenu();
  const [menuStep, setMenuStep] = useState<StepId | null>(null);
  const stateOf = (id: StepId) => {
    const stored = c.steps[id];
    // 발견의 수동 해결은 개별 조치를 수행했다는 근거가 아니다. 단계마다 저장된 결과만 표시한다.
    return { status: stored?.status ?? "open", comment: stored?.comment ?? "", updated: stored?.updated_at };
  };
  const setStep = async (step: StepId, status: StepState) => {
    if (!c.finding_id) return;
    try {
      const current = await api<{ revision: number }>(`findings/${c.finding_id}/annotations`);
      await send(`findings/${c.finding_id}/remediation/${step}`, "PUT", { revision: current.revision, status });
      toast(L(`조치 상태를 '${L(...STEP_LABEL[status])}'(으)로 바꿨습니다.`, `Remediation status set to '${L(...STEP_LABEL[status])}'.`));
      saved();
    } catch (error) { toast(reasonText(error, L), "bad"); }
  };
  const copyGuide = async (item: RemedItem) => {
    const text = `${item.title}\n${plainSteps(item.steps, name, c.issuer?.name ?? name, c.hint ?? "")}`;
    try { await copyText(text); toast(L("가이드를 복사했습니다.", "Guide copied.")); } catch { toast(L("복사하지 못했습니다.", "Could not copy."), "bad"); }
  };
  return <>
    {!items.length ? <section className="card"><div className="card-body pad-top muted">{L("남은 조치가 없습니다.", "No remaining actions.")}</div></section> : null}
    {items.map(item => {
      const state = stateOf(item.id), open = closed[item.id] !== true;
      return <section className="card remed-card" id={`guide-${item.id}`} key={item.id}>
        <div className="rc-head"><h3>{item.title}</h3>
          <button type="button" className={`rc-state s-${state.status}`} disabled={!canEdit || !c.finding_id} onClick={event => { setMenuStep(item.id); menu.open(event.currentTarget); }}>
            <span className="ring" /><span className="clip">{L(...STEP_LABEL[state.status])}</span><Ic name="down" size={13} /></button>
          <button type="button" className="icon-btn" aria-expanded={open} aria-label={open ? L("접기", "Collapse") : L("펼치기", "Expand section")} onClick={() => setClosed(value => ({ ...value, [item.id]: open }))}><Ic name={open ? "up" : "down"} size={17} /></button>
        </div>
        {open ? <>
          <div className="remed-record">
            <dl className="remed-meta">
              <dt>{L("조치 사유", "Reason")}</dt><dd>{item.rule}</dd>
              <dt>{L("마지막 상태 변경", "Last status change")}</dt>
              <dd>{state.updated ? fmtDT(state.updated, locale) : L("변경 이력 없음", "No changes yet")}</dd>
            </dl>
            <div className="remed-comment">
              <h4>{L("코멘트", "Comment")}</h4>
              {canEdit && c.finding_id ? <button type="button" className="link-btn" aria-label={state.comment ? L("코멘트 수정", "Edit comment") : L("코멘트 추가", "Add comment")}
                onClick={() => onComment(item.id, state.comment)}>{state.comment ? L("수정", "Edit") : L("추가", "Add")} <Ic name="pencil" size={14} /></button> : null}
            </div>
            {state.comment ? <p className="comment-text">{state.comment}</p> : null}
          </div>
          <div className="guide"><div className="guide-head"><Ic name="wand" size={17} />{L("조치 가이드", "Remediation guide")}
            <button type="button" className="icon-btn" aria-label={L("가이드 복사", "Copy guide")} data-tip={L("가이드 복사", "Copy guide")} onClick={() => copyGuide(item)}><Ic name="copy" size={16} /></button></div>
            <ol>{item.steps.map((step, index) => <li key={index} dangerouslySetInnerHTML={{ __html: fillSteps(step, name, c.issuer?.name ?? name, c.hint ?? "") }} />)}</ol>
            {item.link ? <div className="guide-note"><a href={item.link[1]} target="_blank" rel="noopener noreferrer">{item.link[0]}{L(" 열기 ", " ")}<Ic name="ext" size={13} /></a></div> : null}
          </div>
        </> : null}
      </section>;
    })}
    {items.length ? <p className="remed-note">{items.some(item => item.id === "revoke")
      ? L("조치 결과를 기록해도 발급 서비스의 자격증명은 변경되지 않습니다.", "Recording remediation does not change the credential at the issuer.")
      : L("조치 결과를 기록해도 원본 파일은 바뀌지 않습니다.", "Recording remediation does not change the original file.")}</p> : null}
    {menu.anchor && menuStep ? <Menu anchor={menu.anchor} onClose={menu.close} restore={menu.opener} label={L("조치 상태", "Remediation status")}>
      {(Object.keys(STEP_LABEL) as StepState[]).map(status => <MenuItem key={status} onSelect={() => { menu.close(); void setStep(menuStep, status); }}
        end={stateOf(menuStep).status === status ? L("현재", "Current") : undefined}>{L(...STEP_LABEL[status])}</MenuItem>)}
    </Menu> : null}
    {extra}
  </>;
}

// finding 이벤트 종류의 문구
const EVENT_TEXT: Record<string, [string, string]> = {
  ACKNOWLEDGED: ["조치 시작", "Remediation started"], RESOLVED: ["조치 완료로 표시", "Marked remediated"], REOPENED: ["다시 열림", "Reopened"],
  FALSE_POSITIVE: ["오탐으로 표시", "Marked false positive"], IGNORED: ["예외로 처리", "Accepted as an exception"],
  TAGS_CHANGED: ["태그 변경", "Tags changed"], STAGE_CHANGED: ["처리 단계 변경", "Stage changed"], REMEDIATION_STEP: ["조치 상태 변경", "Remediation status changed"],
  COMMENT: ["코멘트", "Comment"], OWNER_CONTACTED: ["담당자에게 연락", "Owner contacted"], RESCAN_REQUESTED: ["다시 검사 요청", "Rescan requested"],
  OWNER_CONTACT_SENT: ["담당자에게 보냄", "Sent to the owner"], OWNER_CONTACT_FAILED: ["담당자 연락 발송 실패", "Owner contact not sent"],
  ROLLUP_UPDATED: ["노출 집계 갱신", "Exposure summary updated"], RISK_REEVALUATED: ["위험도 재산정", "Risk recalculated"],
  FORWARDED_TO_SIEM: ["SIEM 및 웹훅 전송 대기열에 등록", "Queued for SIEM and webhook delivery"],
  CREDENTIAL_VERIFICATION_CALLED: ["발급 서비스에 유효성 확인", "Validity checked with issuer"],
};
// 메모가 내부 기록(이벤트 ID)만 가리키는 이벤트: 이름만으로 충분하다
const QUIET_NOTES = new Set(["FORWARDED_TO_SIEM", ]);
// 사람이 쓴 말이 아니라 내부 코드인 메모
const CODE_NOTE = /^[A-Z0-9_:.-]+$/;

/**
 * 시스템이 남긴 키=값 메모를 사람이 읽는 말로(이력 탭) — 원문 코드가 그대로 보였다(예:
 * "STORED_EVIDENCE_ONLY processed=2 needs_rescan=0", "host=sts.amazonaws.com detector=aws-access-key-pair-v1 result=rejected")
 *
 * @param type 이벤트 종류
 * @param note 서버 메모
 * @returns 풀어 쓴 말(이 두 종류가 아니거나 모양이 다르면 null)
 */
function systemNote(type: string, note: string | null | undefined, L: (ko: string, en: string) => string): string | null {
  if (type === "RISK_REEVALUATED") {
    const m = /^STORED_EVIDENCE_ONLY processed=\d+ needs_rescan=(\d+)/.exec(note ?? "");
    if (!m) return null;
    return Number(m[1]) ? L(`저장된 근거로 · 다시 검사 필요 ${m[1]}건`, `From stored evidence · ${m[1]} need a rescan`) : L("저장된 근거로", "From stored evidence");
  }
  if (type === "CREDENTIAL_VERIFICATION_CALLED") {
    const m = /^host=(\S+) detector=\S* result=(\S*)( billable=1)?/.exec(note ?? "");
    if (!m) return null;
    const state = ({ verified: "active", rejected: "failed", expired: "expired" } as const)[m[2] as "verified" | "rejected" | "expired"];
    const result = state ? verifyLabel(state, L) : m[2] === "restricted" ? L("사용 제한", "Restricted") : L("판정 못 함", "Not determined");
    return [m[1], result, m[3] ? L("과금되는 호출", "Billable call") : ""].filter(Boolean).join(" · ");
  }
  return null;
}

/**
 * 이력 탭: 발급, 노출 발견, 검증, finding 이벤트를 최신순으로
 *
 * @param detail finding 상세 (이벤트)
 * @param typeName 이력이 하나도 없을 때 보일 종류 이름
 */
export function HistoryTab({ c, detail, error, reload }: {
  c: CredentialRecord; detail?: Detail; error?: unknown; reload: () => void; typeName: string;
}) {
  const L = useL();
  const locale = useLocale();
  type Entry = { at: string; what: string; note?: string | null; who?: string; operator?: boolean };
  const events: Entry[] = [];
  if (c.created_at) events.push({ at: c.created_at, what: L("발급", "Issued"), who: c.issuer ? `${serviceName(c.issued?.provider ?? c.provider, c.issued?.provider)} ${L("발급 목록", "inventory")}` : "" });
  for (const e of detail?.exposures ?? c.exposures) {
    if (!e.first_seen_at) continue;
    // 위치 이름이 수집원 이름과 같으면 한 번만 — 수집원 이름 뒤에 "inline"이 붙어 보였다
    const service = placeName(e.source_type, L), where = exposureName(e, L), place = where === service ? service : `${service} ${where}`;
    events.push({ at: e.first_seen_at, what: L("노출 발견", "Exposure found"), note: place, who: L("검사", "Scan") });
  }
  const effective = c.verification;
  const verificationHistory = effective.reason === "RECORDED_PROVIDER_EXPIRATION_ELAPSED"
    ? [effective.previous_verification, c.expires_at ? { ...effective, at: c.expires_at, basis: "RECORDED_EXPIRY" } : undefined]
    : [effective, effective.previous_verification];
  for (const verification of verificationHistory) {
    if (!verification?.at || verification.state === "unknown") continue;
    const checked = verification.basis === "ACTIVE_VERIFICATION" || verification.basis === "LINKED_PAIR_ACTIVE_VERIFICATION"
      || (verification.state === "active" && !["ISSUER_REPORTED", "ISSUER_LIST", "MAX_LIFETIME"].includes(verification.basis ?? ""));
    const basis = verification.basis === "RECORDED_EXPIRY" ? L("발급 서비스가 알려 준 만료 시각", "Issuer-reported expiration")
      : checked ? null : verifyBasis({ ...c, verification }, L);
    events.push({ at: verification.at, what: L("유효성 확인 결과", "Validity result"),
      note: [verificationLabel(verification, L), basis].filter(Boolean).join(" · ") });
  }
  for (const event of detail?.events ?? []) {
    const base = L(...(EVENT_TEXT[event.event_type] ?? [event.event_type, event.event_type]));
    const classificationReason = (event.event_type === "FALSE_POSITIVE" || event.event_type === "IGNORED")
      && event.note && !["FALSE_POSITIVE_CONFIRMED", "TRIAGED"].includes(event.note);
    const spoken = systemNote(event.event_type, event.note, L);
    const contactNote = (value: string) => value.split(" · ").slice(0, event.event_type === "OWNER_CONTACT_FAILED" ? 3 : 4).map((part, index) => {
      if (index === 0) return part === "slack" ? "Slack" : L("메일", "email");
      if (index === 1) return templateLabel(part, L);
      if (event.event_type === "OWNER_CONTACT_FAILED") return reasonText(new DashboardAPIError(part, 502), L);
      return index === 2 ? L(`${part}명`, `${part} people`) : fmtDay(`${part}T12:00:00Z`, locale);
    }).join(" · ");
    // 기존 연락의 채널, 문구, 수신 인원, 기한만 보인다. 발송 식별 정보는 제외한다.
    const contact = ["OWNER_CONTACTED", "OWNER_CONTACT_SENT", "OWNER_CONTACT_FAILED"].includes(event.event_type);
    const note = spoken ?? (contact && event.note ? contactNote(event.note)
      : classificationReason || event.event_type === "COMMENT" ? event.note
      : event.note && !CODE_NOTE.test(event.note) && event.event_type !== "ACKNOWLEDGED" && !QUIET_NOTES.has(event.event_type) ? event.note : null);
    events.push({ at: event.created_at, what: base, note, who: actorLabel(event.actor, L), operator: event.actor === "operator" });
  }
  events.sort((a, b) => (time(b.at) ?? 0) - (time(a.at) ?? 0));
  const days = new Map<string, Entry[]>();
  const zone = getDisplayTimezone();
  for (const event of events) {
    const day = fmtDay(event.at, locale, zone);
    if (!days.has(day)) days.set(day, []);
    days.get(day)!.push(event);
  }
  return <Card level={3} title={L("이력", "History")} meta={L(`${groupNum(events.length)}건`, groupNum(events.length))}
    right={<span className="meta">{L("최근 순", "Newest first")}</span>}>
    {error ? <CardBody><ErrorLine onRetry={reload}>{L("상세 이력을 불러오지 못했습니다.", "Could not load detailed history.")} {reasonText(error, L)}</ErrorLine></CardBody>
      : c.finding_id && !detail ? <CardBody><p className="meta">{L("상세 이력을 불러오는 중입니다.", "Loading detailed history.")}</p></CardBody> : null}
    {Array.from(days, ([day, entries]) => <section key={day} className="credential-day">
      <h4>{day}</h4>
      <ol>{entries.map((entry, index) => <li key={index}>
        <time dateTime={entry.at}>{displayDateTimeInput(entry.at, zone).split("T")[1] || "—"}</time>
        <div><strong>{entry.what}</strong>{entry.note ? <p>{entry.note}</p> : null}</div>
        {entry.who ? <span className={entry.operator ? "event-actor operator" : "event-actor"}>{entry.who}</span> : null}
      </li>)}</ol>
    </section>)}
    {/* 이력이 없으면 유형 이름 한 줄(이력처럼 보였다) 대신 빈 안내 */}
    {!events.length && !error && !(c.finding_id && !detail) ? <CardBody><p className="meta">{L("기록된 이력이 없습니다.", "No history recorded.")}</p></CardBody> : null}
  </Card>;
}

/** 발급 목록 내부 키의 끝 ID("inventory:fine_grained_pat:id:23330810" → "ID 23330810"), 콜론이 없으면 그대로 */
function shortObjectId(value: string | null | undefined): string {
  if (!value) return "—";
  const last = value.split(":").pop() ?? value;
  return value.includes(":") && last ? `ID ${last}` : value;
}

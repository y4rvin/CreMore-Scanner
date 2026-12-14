"use client";
import { DASHBOARD_STORAGE_KEY } from "@/lib/client-config";

/* 자격증명 노출 현황: 지표 4칸, 연동 필요, 대응 현황(+ 대응 상세 패널), 노출 현황, 긴급 점검 필요,
 * 발급 서비스별 노출, 노출 위치, 최근 발견. 모든 수는 자격증명 목록과 이 설치의 연결에서 나온다.
 * 발급 서비스 필터는 기기별 설정(localStorage)이다. */

import dynamic from "next/dynamic";
import { type CSSProperties, type ReactNode, useEffect, useRef, useState } from "react";

import { useLocale } from "@/components/locale";
import { CHECK_BY, CHECKS } from "@/console/checks";
import type { Purpose } from "@/console/connection-model";
import { useConnectionStatus } from "@/console/connection-status";
import { type Catalog, CATALOG_PATH, connectionTitle, serviceConnectionTitle } from "@/console/views/integrations/model";
import { reasonText, useApi } from "@/console/data";
import { POLL_STATUS_MS } from "@/lib/client-config";
import { Ic, type IconName } from "@/console/icons";
import { typeLabel, visLabel } from "@/console/labels";
import { Drawer, Menu, MenuItem, MenuLabel, useMenu, useToast } from "@/console/layer";
import { issuerName as issuerLabel, Logo, placeName, serviceName } from "@/console/logos";
import { exposureCaption, LIVE_DLP_REFRESH_MS, shortPlace, slackMonitorState } from "@/console/slack-presentation";
import { type CredentialRecord, awaitingConfirmation, inResponseHistory, isRemoved, RECORDS_PATH, type RecordsResponse, recordState, recordStatus, NEED_FILTER, NEED_RULES, needUnknownTip, type SiteScope, VIS_SHOWN } from "@/console/records";
import type { ViewProps } from "@/console/shell";
import { displayZone } from "@/console/audit-text";
import { fmtDT, num, rel, type Say, time } from "@/console/text";
import { useL } from "@/console/use-language";
import { useFeatureAction } from "@/console/use-feature-action";
import { Banner, cls, CompactNum, ErrorLine, InfoTip, Loading, PageHead, RefreshWarning, type Risk, Tile } from "@/console/ui";
import { ViewSkeleton } from "@/console/page-skeletons";
import { LineChart, Ring } from "@/console/views/v7-charts";
type Counts = Record<string, number>;
/** 공개 범위 칩의 곳 수: 비공개는 조직 전체 공유·그룹 내부·비공개를 합친다 */
const visCount = (counts: Counts, v: string) => v === "private" ? (counts.org ?? 0) + (counts.internal ?? 0) + (counts.private ?? 0) : counts[v] ?? 0;
type RecentPlace = Pick<CredentialRecord["exposures"][number], "source_type" | "resource_name" | "location" | "first_seen_at" | "author"> & {
  slack?: { channel_name: string; author_name: string | null };
};
type Overview = {
  providers: Counts; complete: boolean; as_of: string; issued_providers: string[]; usage_providers: string[];
  issuers: Counts; exposed_by_issuer: Counts; issued_by_issuer?: Counts; issued_exposed_by_issuer?: Counts; total: number; exposed: number; public: number; issued: number; open: number;
  history: number; completed: number; handled_today: number; response_remaining?: number;
  target: number; target_unknown: number; checks: Counts; risks: Counts; trend: number[];
  /** 8주 추이 점마다 저장값이 없어 지금 남은 기록으로 다시 센 추정값인지(옛 API는 없음) */
  trend_estimated?: boolean[]; locations: Counts; visibility: Counts; exposed_by_source?: Counts;
  pending_locations?: Counts; pending_visibility?: Counts; pending_by_source?: Counts; pending_public?: number;
  recent: { id: string; name: string | null; credential_type: string; display_type?: string; provider?: string; place: RecentPlace; others?: number }[];
};

type Go = ViewProps["go"];

const PREFS = DASHBOARD_STORAGE_KEY;
const WEEK = 7 * 86_400_000;
// 노출 위치 카드가 처음 보이는 줄 수(넘으면 "더 보기 +N"으로 그 자리에서 펼친다)
const PLACES_SHOWN = 5;

// 연동 필요 띠에 올리는 연결 상태와 그 짧은 이름(cremore/service/health_service.py)
const AUTH_GAP: Record<string, [string, string]> = {
  EXPIRING: ["만료 임박", "expiring"], REAUTH_REQUIRED: ["재로그인 필요", "sign in again"],
  PERMISSION_LIMITED: ["권한 부족", "permission missing"], SECRET_UNAVAILABLE: ["저장한 인증 정보 읽기 실패", "stored credential unreadable"],
};
// 노출 위험도 막대: 위험도와 막대 색
const SetupChecklist = dynamic(() => import("@/console/views/setup-checks").then(module => module.SetupChecklist));

/** 위험도마다 마우스를 올렸을 때의 한 문장 설명 */
const RISK_TIPS: Record<string, [string, string]> = {
  info: ["위험 근거가 적어 참고로 보는 노출입니다.", "Low-evidence exposures shown for reference."],
  critical: ["위험이 가장 커서 바로 막아야 하는 노출입니다.", "The riskiest exposures. Block them now."],
  high: ["위험이 커서 빨리 조치해야 하는 노출입니다.", "High risk. Act soon."],
  medium: ["위험이 보통인 노출입니다. 차례대로 조치하세요.", "Medium risk. Handle them in turn."],
  low: ["위험이 낮은 노출입니다.", "Low risk."],
};
const RISK_SEGS: [Risk, string, [string, string]][] = [
  ["critical", "bad", ["심각", "Critical"]], ["high", "warn", ["높음", "High"]], ["medium", "med", ["보통", "Medium"]], ["low", "low", ["낮음", "Low"]],
  // 정보 등급도 센다(빠지면 범례 합이 위 건수와 맞지 않는다). 0건이면 범례에서 숨긴다
  ["info", "none", ["정보", "Info"]],
];
/** 기기에 저장한 발급 서비스 필터 (모르는 값은 버리고, 읽지 못하면 빈 목록) */
function readProviders(): string[] {
  try {
    const value = JSON.parse(window.localStorage.getItem(PREFS) || "{}");
    return Array.isArray(value.providers) ? value.providers.filter((item: unknown): item is string => typeof item === "string") : [];
  } catch {
    return [];
  }
}

/**
 * 비율(%)
 *
 * @param n 부분
 * @param of 전체, 0이면 0%
 */
const pctOf = (n: number, of: number) => (of ? Math.round(n / of * 100) : 0);

/**
 * Credential 관리 현황 화면. 표시 중인 결과·Slack 상태를 5초마다 다시 읽으며 스캔을 실행하지 않는다.
 *
 * @param go 다른 화면으로 이동하는 함수
 */
export function Dashboard({ go: navigate, route, setParams }: ViewProps) {
  const L = useL();
  const toast = useToast();
  const locale = useLocale();
  const [providers, setProviders] = useState<string[]>(readProviders);
  // tz: 대응 현황의 '오늘'을 콘솔 표시 시간대로 센다
  const params = new URLSearchParams([...providers.map(p => ["provider", p]), ["tz", displayZone()]]);
  const query = params.size ? `?${params}` : "";
  const records = useApi<Overview>(`${RECORDS_PATH}/dashboard${query}`, { every: LIVE_DLP_REFRESH_MS });
  const previous = useRef<{ data: Overview; providers: string[] } | null>(null);
  useEffect(() => {
    if (records.data) previous.current = { data: records.data, providers };
  }, [records.data, providers]);
  const { health, connections } = useConnectionStatus();
  const catalog = useApi<Catalog>(CATALOG_PATH);
  // 설치 마무리 띠가 '연동 서비스 연결'을 이미 할 일로 보이면 아래 "수집된 자격증명이 없습니다" 안내는 같은 말이라 숨긴다
  const setup = useApi<{ ready: boolean }>("operations/setup", { every: POLL_STATUS_MS });
  const [panel, setPanel] = useState(false);
  const [allIssuers, setAllIssuers] = useState(false);
  const checksCard = useRef<HTMLElement>(null);
  const waiting = [connections, health, catalog].some(read => !read.data && !read.error);
  useFeatureAction({ route, setParams }, Boolean(records.data && !records.error), {
    response: () => setPanel(true),
    checks: () => {
      const target = checksCard.current;
      if (!target) return toast(L("현재 긴급 점검이 필요한 항목이 없습니다.", "No items need an urgent check."));
      target.scrollIntoView({ block: "start" });
      target.focus({ preventScroll: true });
    },
  });
  const save = (next: string[]) => {
    setProviders(next);
    try { window.localStorage.setItem(PREFS, JSON.stringify({ providers: next })); } catch { /* 기기별 편의 설정이라 저장하지 못해도 된다 */ }
  };
  const filterMenu = useMenu();

  // 발급 서비스 변경 중에도 필터를 계속 조작할 수 있다. 숫자와 바로 가기는 화면에 표시된 범위를 함께 따른다.
  const switching = !records.data && records.loading && previous.current !== null;
  const s = records.data ?? (switching ? previous.current?.data : undefined);
  const title = L("자격증명 노출 현황", "Credential exposure");
  if (!s && records.loading) return <><PageHead title={title} /><ViewSkeleton view="dashboard" /></>;
  if (!s) return <><PageHead title={title} /><ErrorLine onRetry={records.reload}>{reasonText(records.error, L)}</ErrorLine></>;

  const present = Object.keys(s.providers).sort();
  const chosen = (switching ? previous.current!.providers : providers).filter(p => present.includes(p));
  const picked = providers.filter(p => present.includes(p));
  // 집계에 적용한 발급 서비스 범위를 목록에도 넘겨 숫자와 클릭 결과가 달라지지 않게 한다.
  const go: Go = (view, params) => navigate(view, chosen.length && (view === "exposed" || view === "inventory")
    ? { "f.provider": chosen.join(","), ...params } : params);
  const now = time(s.as_of) ?? Date.now();
  const healthItems = health.data?.items ?? [];
  const lastCollected = healthItems.map(item => item.last_success_at).filter((v): v is string => Boolean(v))
    .sort((a, b) => (time(b) ?? 0) - (time(a) ?? 0))[0];
  const active = (connections.data ?? []).filter(c => c.status === "ACTIVE");
  const withPurpose = (purpose: Purpose) => Array.from(new Set(active.filter(c => c.purposes.includes(purpose)).map(c => c.provider)));
  // SaaS·클라우드 연결보다 먼저 시작한 발급 목록 수집도 센다: 그 행들이 발급 목록에서 왔다고 알려 준다
  const inventory = Array.from(new Set([...withPurpose("inventory"), ...s.issued_providers]));
  const slack = health.data?.slack;
  const usageProviders = s.usage_providers;
  const usageOff = inventory.filter(p => !usageProviders.includes(p));
  // 비밀도 보관하는 연결된 SaaS·클라우드 가운데 그 비밀 저장소를 아직 대조하지 않는 것
  const toSources = () => go("sources");

  // 띠의 연결 이름은 "서비스 · 이름": 서버 기본 이름은 connectionTitle이 "GitHub · 대상"으로 고치지만, 관리자가 붙인 이름("prod")은
  // 서비스 없이 보여 옆 줄과 모양이 달랐다. 이름이 이미 서비스로 시작하면 그대로
  const bandName = (provider: string, connection: Parameters<typeof connectionTitle>[1]) =>
    serviceConnectionTitle(catalog.data?.providers.find(d => d.provider === provider), connection, provider, L);

  // ② 연동 필요: 인증 · 수집에 문제가 있는 연결, Slack 수신기, 사용 기록 미연결. 노출 탐지만 연결한 서비스의 발급 목록은
  // 기본 꺼짐이라 문제로 세지 않는다(켜는 길은 연동 서비스 화면)
  const gaps: { key: string; mark: ReactNode; text: ReactNode; tip?: string; act?: () => void }[] = [];
  for (const item of healthItems) {
    if (item.auth_state === "DISABLED") continue;
    const auth = AUTH_GAP[item.auth_state];
    const word = auth ? L(...auth) : item.last_status === "FAILED" ? L("수집 실패", "collection failed")
      : item.last_status === "PARTIAL" ? L("부분 수집", "partial collection") : item.freshness === "STALE" ? L("수집 지연", "out of date") : null;
    if (word) gaps.push({ key: item.key, mark: <Logo id={item.provider} size={16} />, text: `${item.name ? bandName(item.provider, { name: item.name, target: {} }) : serviceName(item.provider)} ${word}`, act: toSources });
  }
  if (slack && slackMonitorState(slack) === "attention") gaps.push({ key: "slack", mark: <Logo id="slack" size={16} />, text: L("Slack 실시간 DLP 수신기 확인", "Check the Slack live DLP receiver"),
    act: () => go("sources", { service: "slack", slack_tab: "monitor" }) });
  for (const provider of usageOff) {
    const matches = active.filter(c => c.provider === provider && c.purposes.includes("inventory"));
    for (const connection of matches.length ? matches : [null]) gaps.push({
      key: "usage:" + (connection?.id ?? provider), mark: <Logo id={provider} size={16} />,
      // 띠의 다른 줄처럼 연결 이름은 connectionTitle
      text: L(`${connection ? bandName(provider, connection) : serviceName(provider)} 사용 기록 미관측`,
        `No usage observed for ${connection ? bandName(provider, connection) : serviceName(provider)}`),
      tip: L("수집한 발급 목록에서 마지막 사용 시각을 확인할 수 없습니다.", "The collected inventory has no last-used timestamp."),
      act: () => go("sources", connection ? { edit: connection.id } : { connect: provider, purpose: "inventory" }),
    });
  }

  // 요약 카드 셋: 탐지 위주라 '확인된·노출된'은 발급 목록 연동이 있어도 늘 같은 수였다 →
  // 탐지된(지금 노출 중, 오탐·제거 확인 제외) · 공개 노출(그중 공개 위치) · 발급된(발급 목록 연동 시에만, 아니면 "—")
  const detectedIssuers = Object.values(s.exposed_by_issuer).filter(n => n > 0).length;
  const publicRate = pctOf(s.public, s.exposed);
  // 조치 기록의 조치 전·조치 중에는 노출이 제거된 건도 포함한다. 이전 API에서는 기존 집계를 유지한다.
  const remaining = s.response_remaining ?? s.open;
  const dueToday = remaining + s.handled_today;
  const trend = s.trend;
  const diff = trend[trend.length - 1] - trend[trend.length - 2];
  // 날짜별 저장값이 없는 지난 점만 추정값이다(매주 실제 값 저장). 옛 API는 모두 추정으로 본다
  const estimated = (i: number) => s.trend_estimated?.[i] ?? i < trend.length - 1;
  const anyEstimated = trend.some((_, i) => estimated(i));
  const weeks = trend.map((_, index) => { const d = new Date(now - (trend.length - 1 - index) * WEEK); return `${d.getMonth() + 1}/${d.getDate()}`; });

  // 점검 대상이 있는 항목만 긴급도와 건수 순으로 표시한다.
  const checkRows = CHECKS.map(check => ({ check, n: s.checks[check.key] ?? 0 })).filter(row => row.n > 0)
    .sort((a, b) => Number(b.check.hot) - Number(a.check.hot) || b.n - a.n).slice(0, 6);
  // 행을 눌렀을 때 열리는 전체 노출 수를 먼저 표시하고, 발급 목록 일치 여부는 별도로 보여 준다.
  const issuerName = (p: string) => issuerLabel(p, L);
  const issuerRows = Object.keys(s.issuers).map(p => {
    const of = s.issued_by_issuer?.[p] ?? 0, n = s.exposed_by_issuer[p] ?? 0;
    const matched = s.issued_exposed_by_issuer?.[p] ?? 0;
    return { p, of, n, matched, linked: of > 0 || inventory.includes(p) };
  }).filter(row => row.of || row.n)
    .sort((a, b) => b.n - a.n || issuerName(a.p).localeCompare(issuerName(b.p)));
  const shownNames = chosen.map(issuerName);

  return <div className="v7" aria-busy={switching || undefined}>
    <div className="v6-head">
      <h1>{title}</h1>
      {lastCollected ? <span className="meta">{L(`마지막 수집 ${fmtDT(lastCollected, locale)}`, `Last collected ${fmtDT(lastCollected, locale)}`)}</span> : null}
      <div className="v6-head-r">
        <button type="button" className="ghost-btn" onClick={event => filterMenu.open(event.currentTarget)} disabled={present.length < 2}
          aria-disabled={present.length < 2 || undefined} data-tip={L("고른 발급 서비스 기준으로 숫자를 셉니다.", "Counts only the issuers you pick.")}>
          <Ic name="filter" size={16} />{L("필터", "Filters")}{chosen.length ? <span className="filter-count">{chosen.length}</span> : null}
        </button>
      </div>
    </div>
    {/* 필터 줄 자리를 늘 비워 두어 필터를 걸어도 아래 배치가 밀리지 않는다. 이름은 두 개까지, 나머지는 '외 N' */}
    <div className="v6-applied v7-applied">{chosen.length ? <span className="applied-chip" data-tip={shownNames.join(", ")}>
      <span className="clip">{L("발급 서비스: ", "Issuer: ")}{shownNames.slice(0, 2).join(", ")}{shownNames.length > 2 ? L(` 외 ${shownNames.length - 2}`, ` +${shownNames.length - 2}`) : ""}</span>
      <button type="button" onClick={() => save([])} aria-label={L("필터 해제", "Clear filter")}><Ic name="close" size={13} /></button></span> : null}</div>
    {filterMenu.anchor ? <Menu anchor={filterMenu.anchor} onClose={filterMenu.close} restore={filterMenu.opener} label={L("발급 서비스 필터", "Issuer filter")}>
      <MenuLabel>{L("발급 서비스", "Issuer")}</MenuLabel>
      {present.map(p => <MenuItem key={p} checked={picked.includes(p)} onSelect={() => save(picked.includes(p) ? picked.filter(x => x !== p) : [...picked, p])}
        end={s.providers[p]}>{issuerName(p)}</MenuItem>)}
    </Menu> : null}

    <RefreshWarning {...records} />
    <div className="v7-kpis">
      <Kpi icon="key" tone="blue" label={L("탐지된 자격증명", "Detected credentials")} value={s.exposed} onClick={() => go("exposed")}
        sub={<>{L("발급 서비스 ", "Issuers ")}<b className="num">{detectedIssuers}</b></>}
        tip={L("검사한 위치에서 값이 발견돼 지금 노출 중인 자격증명입니다(오탐·제거 확인 제외).",
          "Credentials whose value was found in a scanned location and is still there (false positives and confirmed removals excluded).")} />
      <Kpi icon="alert" tone={s.public ? "red" : "gray"} ratio={publicRate} label={L("공개 노출", "Public exposure")} value={s.public}
        onClick={() => go("exposed", { "f.vis": "public" })}
        // 아래 줄은 그중 조치 완료·예외로 닫지 않은 수(긴급 점검 '공개 노출(미조치)'와 같은 수). 탐지의 n%는 뺐다
        sub={<>{L("미조치 ", "Unresolved ")}<b className="num">{num(s.checks.public ?? 0, locale)}</b>
          {s.pending_public ? L(` · 제거 확인 대기 ${num(s.pending_public, locale)}개 포함`, ` · Includes ${num(s.pending_public, locale)} pending removal`) : null}</>}
        tip={L("누구나 볼 수 있는 위치(공개 저장소·공개 버킷 등)에 지금 남아 있는 자격증명입니다. 미조치는 그중 조치 완료·예외로 닫지 않은 수입니다.",
          "Credentials still in a place anyone can see, such as a public repository or bucket. Unresolved counts those not closed as resolved or accepted.")} />
      <Tile className="v7-kpi" icon="flag" tone={s.target ? "amber" : "gray"} label={L("조치 필요 자격증명", "Credentials needing action")} value={s.target}
        onClick={() => go("inventory", { "f.reason": NEED_FILTER })}
        sub={L(`확인 불가 ${num(s.target_unknown, locale)}개`, `Unknown ${num(s.target_unknown, locale)}`)}
        onSubClick={() => go("inventory", { "f.reason": "unknown" })}
        tip={NEED_RULES(L)} subTip={needUnknownTip(s.target_unknown, L)} />
    </div>
    <SetupChecklist go={go} onlyUnfinished />
    {!waiting && gaps.length ? <section className="v7-gaps" aria-label={L("연동 필요", "Needs connection")}>
      <span className="v7-gaps-h"><Ic name="alert" size={15} />{L("연동 필요", "Needs connection")} <b className="num">{gaps.length}</b></span>
      <div className="v7-gaps-list">{gaps.map(gap => gap.act
        ? <button type="button" key={gap.key} className="v7-gap" onClick={gap.act} data-tip={gap.tip}>{gap.mark}<span>{gap.text}</span></button>
        : <span key={gap.key} className="v7-gap" tabIndex={0} data-tip={gap.tip}>{gap.mark}<span>{gap.text}</span></span>)}</div>
      <button type="button" className="link-btn v7-gaps-go" onClick={() => go("scans")}>{L("수집 현황", "Collection status")}<Ic name="right" size={14} /></button>
    </section> : null}
    {!present.length && setup.data?.ready !== false ? <Banner>{L("수집된 자격증명이 없습니다. 연동 서비스를 연결하세요.", "No credentials collected yet. Connect an integration.")}</Banner> : null}
    {!s.complete ? <Banner tone="warn" icon="alert">{L("자격증명이 너무 많아 일부만 셌습니다. 실제 수는 이보다 많을 수 있습니다.", "Too many credentials to compare, so only some were counted. Actual counts may be higher.")}</Banner> : null}

    <div className="v7-row">
      <section className="card v6-card v6-score">
        <div className="v6-h"><h2>{L("대응 현황", "Response status")}</h2>
          <button type="button" className="link-btn v7-head-link" onClick={() => setPanel(true)}>{L("누적 조치 기록", "All-time response log")}<Ic name="right" size={14} /></button></div>
        <div className="v6-score-body">
          {/* 당일 기준: 오늘 처리 대상(조치 전 + 조치 중 + 오늘 처리) 가운데 오늘 조치 완료·오탐·예외로 닫은 비율. 자정에 다시 센다 */}
          <div data-tip={L(`오늘 조치 대상 ${num(dueToday, locale)}건 가운데 ${num(s.handled_today, locale)}건을 오늘 닫았습니다(조치 완료·오탐·예외). 자정에 다시 셉니다.`,
            `${num(s.handled_today, locale)} of ${num(dueToday, locale)} handled today (resolved, false positive or accepted). Resets at midnight.`)}>
            <Ring percent={pctOf(s.handled_today, dueToday)} caption={L("오늘 조치율", "Handled today")} /></div>
          {/* 원 아래 범례: 오늘 조치 대상 · 오늘 처리 · 남은 대상(원 안 세 줄은 132px 원에 빠듯했다) */}
          <dl className="v6-ring-leg">
            <div><dt><span className="rp-dot all" />{L("오늘 조치 대상", "Due today")}</dt><dd className="num">{L(`${num(dueToday, locale)}건`, num(dueToday, locale))}</dd></div>
            <div><dt><span className="rp-dot ok" />{L("오늘 처리", "Handled today")}</dt><dd className="num">{L(`${num(s.handled_today, locale)}건`, num(s.handled_today, locale))}</dd></div>
            <div><dt><span className="rp-dot pend" />{L("남은 대상", "Remaining")}</dt><dd className="num">{L(`${num(remaining, locale)}건`, num(remaining, locale))}</dd></div>
          </dl>
        </div>
      </section>
      <section className="card v6-card v7-card v7-open">
        <div className="v7-ch"><h2>{L("노출 현황", "Exposure status")}</h2>
          <InfoTip text={L("탐지된 노출의 처리 현황입니다. 큰 수는 조치 전·조치 중인 노출 수입니다.",
            "Response status of detected exposures. The big number counts exposures not started or in progress.")} />
          <button type="button" className="link-btn v7-head-link" onClick={() => go("exposed", { "f.status": "pending,review,action" })}>{L("조치 필요 목록", "List")}<Ic name="right" size={14} /></button></div>
        <div className="v7-open-top">
          <button type="button" className="v7-big" onClick={() => go("exposed", { "f.status": "pending,review,action" })}
            data-tip={L("아직 조치가 끝나지 않은 노출 수입니다.", "Exposures whose response is not finished.")}>
            <b className="num">{num(s.open, locale)}</b><span className="v7-big-l">{L("건 조치 필요", "need action")}</span>
            <span className="v7-big-of">{L("전체 노출 ", "Total exposed ")}<b className="num">{num(s.exposed, locale)}</b></span></button>
          <span className={cls("v7-delta", diff > 0 && "up", diff < 0 && "down")} tabIndex={0}
            data-tip={estimated(trend.length - 2) ? L("지난주 값은 추정치입니다.", "Last week is an estimate.") : L("지난주 같은 날 저장한 값과 비교합니다.", "Compared with the value saved on this day last week.")}>
            {L("전주 대비", "vs last week")}<b className="v7-arrow num">{diff > 0 ? `↑${diff}` : diff < 0 ? `↓${-diff}` : "–"}</b></span>
        </div>
        <div className="v7-open-risk">
          <div className="v7-bar-h">{L("노출 위험도", "Exposure risk")}<InfoTip text={L("조치가 필요한 노출을 위험도별로 나눴습니다.", "Exposures needing action, by risk.")} /></div>
          <RiskBar risks={s.risks} total={s.open} L={L} go={go} />
        </div>
        <div className="v7-open-chart">
          <div className="v7-sub-h">{L("8주 추이", "8-week trend")}<InfoTip text={anyEstimated
            ? L("최근 8주, 주마다 조치가 필요했던 노출 수입니다. 저장값이 없는 주는 추정치입니다.", "Exposures needing action each week over 8 weeks. Weeks without a saved value are estimates.")
            : L("최근 8주, 주마다 조치가 필요했던 노출 수입니다.", "Exposures needing action each week over 8 weeks.")} /></div>
          <LineChart values={trend} labels={weeks} what={L("조치 필요", "needing action")} />
        </div>
      </section>
    </div>

    <div className={`v6-row ${checkRows.length ? "v6-row3" : "exposure-pair"}`}>
      {checkRows.length ? <section className="card v6-card" id="dash-checks" ref={checksCard} tabIndex={-1}>
        <div className="v6-h"><h2>{L("긴급 점검 필요", "Needs urgent check")}</h2>
          <InfoTip text={L("먼저 살펴볼 항목을 급한 순서로 보여 줍니다. 수와 비율은 탐지된 자격증명 기준입니다.", "What to check first, most urgent on top. Counts and shares are of detected credentials.")} /></div>
        <div className="v6-rank">{checkRows.map(({ check, n }, index) => <RankRow key={check.key} index={index} tip={check.tip(L)}
          name={<><span className="clip">{check.title(L)}</span>{check.hot ? <span className="v7-hot">{L("긴급", "Urgent")}</span> : null}</>}
          n={n} total={s.exposed} single={checkRows.length === 1} tone={check.hot ? "bad" : "one"} L={L}
          onClick={() => go("exposed", { check: check.key })} />)}</div>
      </section> : null}
      <section className="card v6-card">
        <div className="v6-h"><h2>{L("발급 서비스별 노출", "Exposures by issuer")}</h2></div>
        {issuerRows.length ? <>
          <div className="v6-rank v7-issuers">{issuerRows.slice(0, allIssuers ? issuerRows.length : 5).map(row => {
            const matched = num(row.matched, locale), other = num(row.n - row.matched, locale);
            return <button key={row.p} type="button" className="v6-rr"
              data-tip={row.of ? L(`유효 발급 목록 ${num(row.of, locale)}개 중 ${matched}개 노출 (${pctOf(row.matched, row.of)}%)`,
                `${matched} of ${num(row.of, locale)} valid issued credentials exposed (${pctOf(row.matched, row.of)}%)`) : undefined}
              onClick={() => go("exposed", { "f.provider": row.p })}>
              <span className="v6-rn"><Logo id={row.p} size={20} fallback="generic" /><span className="clip">{issuerName(row.p)}</span></span>
              <span className="v7-places-count num">{L(`${num(row.n, locale)}개`, num(row.n, locale))}<Ic name="right" size={14} /></span>
              <span className="issuer-match">{row.linked
                ? L(`발급 목록 일치 ${matched}개 · 그 외 ${other}개`, `${matched} in issued list · ${other} other`)
                : L("발급 목록 연동 필요", "Inventory needed")}</span>
            </button>;
          })}</div>
          {/* 옆 노출 위치 카드처럼 그 자리에서 펼친다(같은 "더 보기 +N"이 여기만 목록으로 갔다) */}
          {issuerRows.length > 5 ? <button type="button" className="link-btn v6-more" aria-expanded={allIssuers} onClick={() => setAllIssuers(open => !open)}>
            {allIssuers ? L("접기", "Show less") : L(`더 보기 +${issuerRows.length - 5}`, `More +${issuerRows.length - 5}`)} <Ic name={allIssuers ? "up" : "down"} size={14} /></button> : null}
        </> : <p className="meta">{L("자격증명 없음", "No credentials")}</p>}
      </section>
      <section className="card v6-card">
        <LocationGroup site="current" locations={s.locations} visibility={s.visibility} related={s.exposed_by_source} L={L} go={go} />
        {s.pending_locations && Object.keys(s.pending_locations).length > 0 &&
          <LocationGroup site="pending" locations={s.pending_locations} visibility={s.pending_visibility ?? {}} related={s.pending_by_source} L={L} go={go} />}
      </section>
    </div>

    <section className="card v6-card v6-recent">
      <div className="v6-h"><h2>{L("최근 발견", "Recently found")}</h2>
        {/* 줄마다 뜨던 풍선은 빼고 카드 설명 하나로 — 화면 줄과 다른 글(41/console 등)이 떠 헷갈렸다 */}
        <InfoTip text={L("최근 발견된 키의 종류와 발견된 위치를 간단하게 나타냅니다.", "Recently found keys and where they were found, in short.")} />
        <button type="button" className="link-btn v6-h-go" onClick={() => go("exposed")}>{L("전체 보기", "View all")}<Ic name="right" size={14} /></button></div>
      {s.recent.length ? <div className="recent v6-recent-list">{s.recent.map(({ id, credential_type, display_type, provider, place: e, others }) => {
        // 첫 줄은 늘 키 종류 — 이름(svc-deploy 등)과 종류가 섞여 무엇인지 몰랐다(카드 설명 '키의 종류와 위치'와 맞춤)
        // 아래 줄은 노출 위치를 경로처럼 › 로 잇는다 — 가운뎃점으로 이으니 서비스·저장소·파일이 한 덩어리로 읽혔다
        const sub = (provider ? `${placeName(e.source_type, L)} · ${shortPlace(e, L)}` : shortPlace(e, L)).split(" · ").join(" › ");
        return <button type="button" key={`${id}:${e.resource_name}:${e.location}`} aria-description={exposureCaption(e, L)} onClick={() => go("exposed", { id })}>
          {/* 로고는 발급 서비스(다른 화면과 같은 규칙) — 발견한 곳 로고라 "GitHub 토큰" 옆에 Jenkins·SVN 로고가 섰다.
              옛 서버 응답(provider 없음)이면 발견한 곳 로고 */}
          <Logo id={provider ?? e.source_type} size={26} fallback="generic" />
          {/* 이름 아래에 어디서 발견했는지 한 줄(발견한 곳의 서비스 · 저장소·파일 또는 채널) — 같은 종류가 여러 줄이면 구분이 안 됐다 */}
          <span className="r-text"><span className="r-name clip">{typeLabel(display_type ?? credential_type, L)}</span>
            <span className="r-sub clip">{sub}{others ? <span className="r-more">{L(` 외 ${num(others, locale)}곳`, ` +${num(others, locale)} more`)}</span> : null}</span></span>
          <span className="meta nowrap">{rel(e.first_seen_at, locale, now)}</span>
        </button>;
      })}</div> : <p className="meta">{L("발견된 노출 없음", "No exposures found")}</p>}
    </section>

    {panel ? <ResponsePanel providers={chosen} L={L} go={go} onClose={() => setPanel(false)} /> : null}
  </div>;
}

/**
 * 지표 한 칸: 위 단(색 배지 아이콘 · 이름 · 큰 숫자, 비율이 있으면 숫자 옆 빈자리에 비율 막대) + 아래 띠(짧은 용어 + 숫자, 누르면 이동 ›).
 * 설명은 마우스를 올릴 때만(칸 안 빈자리가 많다 → 두 단)
 *
 * @param tone 아이콘 배지 · 비율 막대 색
 * @param ratio 0~100 비율(노출률 · 보관률 · 연동률), 없으면 막대 없음
 */
function Kpi({ icon, tone, label, value, sub, tip, ratio, onClick }: {
  icon: IconName; tone: "blue" | "red" | "amber" | "green" | "gray" | "violet"; label: string; value: ReactNode; sub: ReactNode; tip: string; ratio?: number; onClick: () => void;
}) {
  return <button type="button" className="v7-kpi" data-tip={tip} onClick={onClick}>
    {/* 다른 화면의 숫자 카드처럼 설명이 있으면 이름 옆에 ⓘ */}
    <span className="v7-kpi-h"><span className={`v7-kpi-ic t-${tone}`}><Ic name={icon} size={15} /></span><span>{label}</span>{tip ? <Ic name="info" size={13} className="tile-i" /> : null}</span>
    {/* 큰 수는 다른 화면의 요약 칸(Tile)처럼 줄이고 전체 수는 풍선 — 27496처럼 쉼표 없이 보였다 */}
    <span className="v7-kpi-v"><b className="num">{typeof value === "number" ? <CompactNum n={value} /> : value}</b>
      {ratio !== undefined ? <span className={`v7-kpi-bar t-${tone}`} aria-hidden="true"><i style={{ width: `${Math.max(0, Math.min(100, ratio))}%` }} /></span> : null}</span>
    <span className="v7-kpi-s"><span>{sub}</span><Ic name="right" size={14} className="v7-kpi-go" /></span>
  </button>;
}

/** 같은 서비스라도 현재 위치와 제거 확인 대기 위치는 별도로 조회한다. */
function LocationGroup({ site, locations, visibility, related, L, go }: {
  site: SiteScope; locations: Counts; visibility: Counts; related?: Counts; L: Say; go: Go;
}) {
  const locale = useLocale();
  const [allPlaces, setAllPlaces] = useState(false);
  const whereRows = Object.entries(locations).sort((a, b) => b[1] - a[1]);
  const locationCount = whereRows.reduce((sum, [, n]) => sum + n, 0);
  const state = site === "current" ? L("현재", "Current") : L("제거 확인 대기", "Removal pending");
  return <div className="location-group">
    <div className="v6-h"><h2>{site === "current" ? L("노출 위치", "Exposure locations") : state}</h2>
      <span className="meta">{site === "current" && state + " "}{L(`${num(locationCount, locale)}곳`, `${num(locationCount, locale)} locations`)}</span></div>
    {whereRows.length ? <div className="v6-rank v7-places">
      <div className="v7-places-head" aria-hidden="true"><span>{L("서비스", "Service")}</span>
        <span>{L("위치 수", "Locations")}</span><span>{L("관련 자격증명", "Credentials")}</span></div>
      {whereRows.slice(0, allPlaces ? whereRows.length : PLACES_SHOWN).map(([place, n]) => {
        const name = placeName(place, L);
        const locations = num(n, locale);
        const count = related?.[place];
        const credentials = count === undefined ? "—" : num(count, locale);
        const pct = pctOf(n, locationCount);
        return <button type="button" className="v6-rr" key={place} onClick={() => go("exposed", { "f.where": place, site })}
          aria-label={count === undefined ? L(`${state} ${name} ${locations}곳`, `${state} ${name}, ${locations} locations`)
            : L(`${state} ${name} ${locations}곳, 관련 자격증명 ${credentials}개`, `${state} ${name}, ${locations} locations, ${credentials} credentials`)}
          data-tip={L(`${name} · ${state} ${num(locationCount, locale)}곳 중 ${locations}곳 (${pct}%)`, `${name} · ${state} ${locations} of ${num(locationCount, locale)} locations (${pct}%)`)}>
          <span className="v6-rn"><Logo id={place} size={20} /><span className="clip">{name}</span></span>
          <span className="v6-pct num">{L(`${locations}곳`, locations)}</span>
          <span className="v7-places-count num">{count === undefined ? "—" : L(`${credentials}개`, credentials)}<Ic name="right" size={14} /></span>
        </button>;
      })}
    </div>
      : <p className="meta">{L("발견된 노출 위치 없음", "No exposure locations found")}</p>}
    {/* 위치 종류가 늘어(SVN·Jenkins·Teams·S3 호환·배포물 올리기) 다섯 줄을 넘으면 그 자리에서 펼친다 */}
    {whereRows.length > PLACES_SHOWN ? <button type="button" className="link-btn v6-more" aria-expanded={allPlaces} onClick={() => setAllPlaces(open => !open)}>
      {allPlaces ? L("접기", "Show less") : L(`더 보기 +${whereRows.length - PLACES_SHOWN}`, `More +${whereRows.length - PLACES_SHOWN}`)} <Ic name={allPlaces ? "up" : "down"} size={14} /></button> : null}
    {/* 칩 수는 곳 단위라 '곳'을 붙인다 — 공개 노출 카드(자격증명 수)와 같은 수로 읽혔다(엇갈림 3번 안 A) */}
    {/* 공개 범위를 모르는 위치(Notion·Slack 등)가 있으면 "미확인" 칩 — 없으면 칩 합이 위 "전체 n곳"보다 작아 맞지 않았다(64곳인데 칩 합 50) */}
    {/* 공개 범위는 공개·비공개 둘로 — 조직 전체 공유·그룹 내부는 비공개에 합친다 */}
    <div className="v6-vis">{(visibility.unknown ? [...VIS_SHOWN, "unknown" as const] : VIS_SHOWN).map(v => <button type="button" key={v} className={cls("vis", `vis-${v}`, "tag", !visCount(visibility, v) && "zero")} onClick={() => go("exposed", { "f.vis": v, site })}
      aria-label={`${state} ${visLabel(v, L)} ${num(visCount(visibility, v), locale)}${L("곳", " locations")}`}
      data-tip={`${state} · ${visLabel(v, L)} · ${L(`${num(visCount(visibility, v), locale)}곳`, `${num(visCount(visibility, v), locale)} locations`)}`}>{visLabel(v, L)} <b className="num">{L(`${num(visCount(visibility, v), locale)}곳`, num(visCount(visibility, v), locale))}</b></button>)}</div>
  </div>;
}

/** 노출 위험도 막대와 범례: 조치가 필요한 노출을 위험도로 나누고, 범례를 누르면 그 위험도의 노출 목록으로 간다 */
function RiskBar({ risks, total, L, go }: { risks: Counts; total: number; L: Say; go: Go }) {
  // 수는 천 단위 쉼표(대시보드 큰 수·범례·순위·대응 상세가 쉼표 없이 보였다)
  const locale = useLocale();
  const segs = RISK_SEGS.map(([risk, tone, label]) => ({ risk, tone, label: L(...label), n: risks[risk] ?? 0 }));
  return <>
    <div className="v6-bar v7-bar" role="img" aria-label={segs.map(x => `${x.label} ${num(x.n, locale)}`).join(" · ")}>
      {segs.filter(x => x.n).map(x => <span key={x.risk} className={x.tone} style={{ flex: x.n }} data-tip={`${x.label} ${x.n} (${pctOf(x.n, total)}%) · ${L(...RISK_TIPS[x.risk])}`} />)}
    </div>
    <div className="v6-legend v7-legend">{segs.filter(x => x.risk !== "info" || x.n).map(x => <button type="button" key={x.risk} className="v6-lg" data-tip={L(...RISK_TIPS[x.risk])} onClick={() => go("exposed", { "f.risk": x.risk, "f.status": "pending,review,action" })}>
      <i className={x.tone} /><b className="num">{num(x.n, locale)}</b><span>{x.label}</span></button>)}</div>
  </>;
}

/** 긴급 점검의 건수와 탐지된 자격증명 대비 비율 */
function RankRow({ index, name, n, total, single, tone, tip, L, onClick }: {
  index: number; name: ReactNode; n: number; total: number; single: boolean; tone: string; tip: string; L: Say; onClick: () => void;
}) {
  const locale = useLocale();
  const pct = pctOf(n, total);
  const count = L(`${num(n, locale)}건`, num(n, locale));
  return <button type="button" className={single ? "v6-rr check-single" : "v6-rr"} style={{ "--i": index } as CSSProperties} data-tip={tip} onClick={onClick}>
    <span className="v6-rn">{name}</span>
    <span className="v6-rv"><span className="v6-pct num">{single ? <b>{count}</b> : `${count} · `}{pct}%</span>
      <span className="v6-track"><span className={tone} style={{ width: `${pct}%` }} /></span></span>
    {single ? <span className="check-basis">
      {L(`탐지된 자격증명 ${num(total, locale)}건 기준`, `Of ${num(total, locale)} detected`)}
      <span>{L("목록 보기", "View list")} <Ic name="right" size={14} /></span>
    </span> : null}
  </button>;
}

/**
 * 조치 기록(오른쪽 패널): 누적 진행 단계 · 검증 결과
 *
 * @param providers 메인 화면에서 고른 발급 서비스
 */
function ResponsePanel({ providers, L, go, onClose }: { providers: string[]; L: Say; go: Go; onClose: () => void }) {
  const locale = useLocale();
  const records = useApi<RecordsResponse>(RECORDS_PATH, { every: LIVE_DLP_REFRESH_MS });
  if (!records.data) return <Drawer label={L("누적 조치 기록", "All-time response log")} onClose={onClose}>
    <div className="drawer-head"><button type="button" className="icon-btn" aria-label={L("상세 닫기", "Close details")} onClick={onClose}><Ic name="panelClose" size={19} /></button></div>
    <div className="drawer-body">{records.error ? <ErrorLine onRetry={records.reload}>{reasonText(records.error, L)}</ErrorLine> : <Loading />}</div>
  </Drawer>;
  const history = records.data.items.filter(c => inResponseHistory(c) && (!providers.length || providers.includes(c.provider)));
  const total = history.length;
  const status = (value: string) => history.filter(c => recordStatus(c) === value).length;
  const stages = [
    // 조치 전 → 조치 중 → 조치 완료(검토 중은 조치 중에 합침). 색: 조치 전 빨강 · 조치 중 노랑 · 조치 완료 초록 · 예외 처리 회색
    { key: "pending", tone: "pend", label: L("조치 전", "Not started"), n: status("pending") },
    { key: "action", tone: "act", label: L("조치 중", "Remediating"), n: status("action") + status("review") },
    { key: "RESOLVED", tone: "ok", label: L("조치 완료", "Resolved"), n: history.filter(c => recordState(c) === "RESOLVED").length,
      tip: L("운영자가 조치 완료로 닫은 수입니다.", "Closed as resolved by an operator.") },
  ];
  const ignored = status("ignored");
  const now = time(records.data.generated_at) ?? Date.now();
  const waiting = history.filter(c => awaitingConfirmation(c, now));
  // 누적 이력에서 시작한 탐색은 만료·제거된 행도 포함하고 상위 화면의 발급 서비스 필터를 유지한다.
  const openHistory = (params: Record<string, string>) => { onClose(); go("inventory", { tab: "history", ...params }); };
  const openWaiting = () => waiting.length === 1
    ? openHistory({ id: waiting[0].id, dtab: "remed" })
    : openHistory({ check: "awaiting-confirmation" });
  const row = (label: ReactNode, n: number, options: { of?: number; tone?: string; tip?: string; act?: () => void } = {}) => {
    const inner = <>{options.tone ? <span className={cls("rp-dot", options.tone)} aria-hidden="true" /> : null}
      <span className="rp-label">{label}{options.tip && !options.act ? <> <InfoTip text={options.tip} /></> : null}</span>
      <b className="num rp-n">{num(n, locale)}{options.of !== undefined ? <span className="rp-of">/{num(options.of, locale)}</span> : null}</b>
      <Ic name="right" size={14} className={cls("rp-chev", !options.act && "rp-chev-blank")} /></>;
    return options.act ? <button type="button" className="rp-row" data-tip={options.tip} onClick={options.act}>{inner}</button> : <div className="rp-row">{inner}</div>;
  };
  return <Drawer label={L("누적 조치 기록", "All-time response log")} onClose={onClose}>
    <div className="drawer-head">
      <div className="dh-top">
        <div className="dh-logo"><span className="ig-cm"><Ic name="activity" size={20} /></span></div>
        <div className="dh-main">
          <div className="md-crumb">{L("자격증명 노출 현황", "Credential exposure")}</div>
          <h2 className="dh-title">{L("누적 조치 기록", "All-time response log")}</h2>
          {/* 카드(오늘 기준)와 달리 지금까지 쌓인 수 — 기록으로 남긴다 */}
          <div className="dh-badges"><span className="tag">{L(`누적 · 노출 이력 ${num(total, locale)}건`, `All time · ${num(total, locale)} exposures`)}</span></div>
        </div>
        <div className="dh-actions"><button type="button" className="icon-btn" aria-label={L("상세 닫기", "Close details")} data-tip={L("상세 닫기", "Close details")} onClick={onClose}><Ic name="panelClose" size={19} /></button></div>
      </div>
    </div>
    <div className="drawer-body" id="drawer-body">
      <RefreshWarning {...records} />
      <section className="card dd-sec"><h3>{L("진행 단계", "Stages")}</h3>
        {/* 예외 처리도 막대 끝 회색 칸 · 줄 앞 회색 점(막대가 노출 이력 전체를 나타내고 글자 줄도 맞게) */}
        {total ? <div className="rp-bar" role="img" aria-label={[...stages.map(x => `${x.label} ${num(x.n, locale)}`), ...(ignored ? [`${L("예외 처리", "Accepted")} ${num(ignored, locale)}`] : [])].join(" · ")}>
          {stages.filter(x => x.n).map(x => <span key={x.key} className={cls("rp-seg", x.tone)} style={{ flex: x.n }} />)}
          {ignored ? <span className="rp-seg ign" style={{ flex: ignored }} /> : null}</div> : null}
        <div className="rp-list">
          {stages.map(x => <div key={x.key}>{row(x.label, x.n, { of: total, tone: x.tone, tip: x.tip, act: () => openHistory({ "f.status": x.key }) })}
            {x.key === "action" && waiting.length ? <button type="button" className="rp-awaiting" onClick={openWaiting}>
              <Ic name="checkCircle" size={16} />
              <span>{CHECK_BY["awaiting-confirmation"].title(L)} <b className="num">{L(`${num(waiting.length, locale)}건`, num(waiting.length, locale))}</b></span>
              {waiting.length === 1 ? <span className="clip rp-awaiting-name">{waiting[0].name || typeLabel(waiting[0].credential_type, L)}</span> : null}
              <Ic name="right" size={15} />
            </button> : null}
          </div>)}
          {ignored ? row(L("예외 처리", "Accepted"), ignored, { of: total, tone: "ign", act: () => openHistory({ "f.status": "ignored" }) }) : null}
        </div>
      </section>
      <section className="card dd-sec"><h3>{L("검증 결과", "Verification")}
        <InfoTip text={L("CreMore가 직접 확인한 결과입니다.", "Results CreMore confirmed itself.")} /></h3>
        <div className="rp-list">
          {row(L("노출 제거 확인", "Exposure removal confirmed"), history.filter(isRemoved).length, { of: total, tip: L("다시 검사한 모든 위치에서 값이 사라진 것을 확인한 수입니다.", "Value confirmed gone from every rescanned location."),
            act: () => openHistory({ tab: "removed", check: "response-history" }) })}
          {row(L("폐기 확인", "Revocation confirmed"), history.filter(c => c.verification.state === "revoked").length, { of: total, act: () => openHistory({ "f.verify": "revoked" }) })}
        </div>
      </section>
      {providers.length ? <p className="dd-note">{L("숫자는 메인 ‘필터’에서 고른 발급 서비스 기준입니다.", "Numbers follow the issuers picked in the overview Filters.")}</p> : null}
    </div>
  </Drawer>;
}

"use client";
import { POLL_ACTIVE_MS, POLL_SLOW_MS, POLL_STANDARD_MS } from "@/lib/client-config";

/* 연동 화면: 연결한 서비스, 연결할 수 있는 서비스, 비밀 저장소와 그 밖의 설정 (디자인의 배치)
 * SaaS·클라우드 연결 하나가 한 행이고, 그 상태는 연결이 맡은 기록의 상태(operations/connections)와 권한 점검에서 온다.
 * SaaS·클라우드에만 있는 칸·문구는 providers.ts의 partsOf, 카탈로그 밖의 연동 서비스는 SERVICES로 받는다. */

import { type ReactNode, useEffect, useMemo, useState } from "react";

import { useLocale } from "@/components/locale";
import { reasonText, send, useApi, useRunsFinished, useSaved } from "@/console/data";
import { Ic, type IconName } from "@/console/icons";
import { DetailPopover, Menu, MenuItem, MenuLabel, MenuSep, Modal, useMenu, useToast } from "@/console/layer";
import { Logo } from "@/console/logos";
import { RECORDS_PATH, type RecordsResponse } from "@/console/records";
import type { ViewProps } from "@/console/shell";
import { fmtDT, rel } from "@/console/text";
import { useL } from "@/console/use-language";
import { Banner, Card, cls, Empty, ErrorLine, InfoTip, Loading, PageHead, Seg, Tabs, Tile, Tiles } from "@/console/ui";
import { ViewSkeleton } from "@/console/page-skeletons";
import { TextModal } from "@/console/views/credentials/modals";
import { capName, CUSTOMER_SIDE, description, featureState, integrationColumns, methodShort, methodTip, scanCardText } from "@/console/views/integrations/copy";
import { addsContentConnections, cardChooses } from "@/console/views/integrations/content-card";
import { type Catalog, checked, type CollectionEntry, renewLabel, connectionTarget, connectionTitle, type Values, forCollectionEntry, CATALOG_PATH, type Descriptor, HEALTH_PATH, healthOf, inEntryView, inventoryCount, inventoryRole, label, lastRun, namedScanEntry, onboardingText, PURPOSE_ORDER, rowState, scanEntryOf } from "@/console/views/integrations/model";
import { CONNECTIONS_PATH, type Health, type ProviderConnection, type Purpose } from "@/console/connection-model";
import {
  accountFeatures, accountNote, accountOwner, badges, CONNECTION_FIXES, contentOwner, contentStartable, featuredIn, live, liveIn, sectionCounts,
  runnableIn, sectionsOf, sectionState, sectionView, SECTIONS,
} from "@/console/views/integrations/sections";
import { includesNew, readProfiles, scopedCount, scopeTargets, shownScopedCount, unitOf } from "@/console/views/integrations/scope";
import { partsOf, SERVICES } from "@/console/views/integrations/providers";
import { rootProblemCount } from "@/console/views/integrations/outcomes";
import { ContactDeliveryModal, contactState, contactText } from "@/console/views/integrations/contact-delivery";
import { type ContactChannels } from "@/console/contact-model";
import { ReachModal, reachKind } from "@/console/views/integrations/reach";
import { TargetsModal } from "@/console/views/integrations/targets";
import { CollectModal } from "@/console/views/integrations/collect";
import { RenewIntegration, renewalFields } from "@/console/views/integrations/renew";
import { FeatureSetup } from "@/console/views/integrations/feature-setup";
import { useConnectTour } from "@/console/onboarding/gitlab-tour";
import { StatusChip } from "@/console/views/integrations/status-chip";

type Category = "all" | "code" | "cloud" | "saas" | "identity";
// 계정·발급 목록을 수집할 수 있는 서비스 분류
const SHOWN: Category[] = ["code", "cloud", "saas", "identity"];
const CAP_ICON: Record<Purpose, IconName> = { inventory: "key", exposure: "scan" };
const CAP_CLASS: Record<Purpose, string> = { inventory: "inv", exposure: "scan" };

type Siem = { destinations: { destination: string }[]; exporter_active: boolean };

/**
 * 연동 화면 (점검 중인 연결이 있으면 3초, 아니면 30초마다 연결 목록을 다시 읽고, 수집·검사가 끝나면 곧바로 모두 다시 읽는다)
 *
 * @param route 현재 주소의 화면과 쿼리 매개변수 (고른 탭·필터를 주소에서 읽는다)
 * @param go 다른 화면으로 이동하는 함수
 * @param setParams 주소의 쿼리 매개변수를 바꾸는 함수 (고른 탭·필터를 주소에 남긴다)
 * @param can 그 화면을 열 수 있을 때만 링크를 보이도록 확인하는 함수
 */
type IntegrationOpen =
  | { provider: string; purpose?: string; target?: Values; edition?: string; preferredEdition?: string; entry?: CollectionEntry }
  | { id: string; step?: 1 | 2 | 3; addPurpose?: Purpose; entry?: CollectionEntry; features?: true };

export function Integrations({ route, go, setParams, can }: ViewProps) {
  const L = useL();
  const tour = useConnectTour();
  const locale = useLocale();
  const toast = useToast();
  const saved = useSaved();
  const catalog = useApi<Catalog>(CATALOG_PATH);
  const [fast, setFast] = useState(false);
  const connections = useApi<ProviderConnection[]>(CONNECTIONS_PATH, { every: fast ? POLL_ACTIVE_MS : POLL_STANDARD_MS });
  const health = useApi<Health>(HEALTH_PATH, { every: POLL_SLOW_MS });
  const records = useApi<RecordsResponse>(RECORDS_PATH, { every: POLL_SLOW_MS });
  const siem = useApi<Siem>("siem/status");
  // 수집·검사가 끝나면 곧바로 모두 다시 읽는다(마지막 수집·상태·수집 결과)
  useRunsFinished();
  const [cat, setCat] = useState<Category>("all");
  const [wizard, setWizard] = useState<IntegrationOpen | null>(null);
  useEffect(() => {
    if (!tour.active || !["add", "card", "other-services"].includes(tour.step!)) return;
    setWizard(null); setCat("all");
  }, [tour.active, tour.step]);
  const [targetsFor, setTargetsFor] = useState<ProviderConnection | null>(null);
  const [collectFor, setCollectFor] = useState<{ c: ProviderConnection; purposes: Purpose[] } | null>(null);
  const [enterpriseFor, setEnterpriseFor] = useState<ProviderConnection | null>(null);
  const [enterpriseView, setEnterpriseView] = useState<"enterprise" | "organizations">("enterprise");
  const [reachFor, setReachFor] = useState<ProviderConnection | null>(null);
  const [contactOpen, setContactOpen] = useState(false);
  const delivery = useApi<ContactChannels>("contact-delivery");
  // 기타 설정의 SaaS·클라우드 줄(providers.ts Setting — 그 연결이 있을 때만)이 연 창
  const [settingOpen, setSettingOpen] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<{ c: ProviderConnection; action: "disable" | "delete" } | null>(null);
  const [renaming, setRenaming] = useState<ProviderConnection | null>(null);
  const [menuFor, setMenuFor] = useState<{ c: ProviderConnection; entry: CollectionEntry } | null>(null);
  // scope: 콘텐츠 카드의 "검사 대상 설정" 단추가 연 메뉴 — 노출 탐지가 도는 연결만 두고, 고르면 그 연결의 검사 대상 창을 연다
  const [chooser, setChooser] = useState<{ title: string; providers: string[]; kind: CollectionEntry; add?: boolean; scope?: boolean } | null>(null);
  const rowMenu = useMenu();
  const chooserMenu = useMenu();

  useEffect(() => { setFast(Boolean(connections.data?.some(c => c.status === "CHECKING" || (c.checks.job_id && !checked(c) && c.checks.requested_at)))); }, [connections.data]);

  // 수집 중인 노출 검사마다 승인된 범위에 든 저장소·버킷·페이지 수 (첫 계산 전에는 null이라 타일에 0을 보이지 않는다).
  // shown은 연동 현황 줄에 보일 수 — Jenkins는 고른 것 가운데 작업만(shownScopedCount)
  // fresh는 앞으로 생기는 것도 검사하는 곳이 있는지(고른 것이 0이어도 "검사 대상 없음"이 아니다)
  const [scopes, setScopes] = useState<Map<string, { count: number; shown: number; unit: string; fresh: boolean }> | null>(null);
  useEffect(() => {
    if (!connections.data) return; // 연결 목록 전에 빈 목록으로 세면 0이 먼저 보인다
    const running = connections.data.filter(c => c.status === "ACTIVE" && c.plans.exposure && c.feature_enabled?.exposure !== false);
    let live = true;
    Promise.all(running.map(async c => {
      const targets = scopeTargets(c);
      const counts = await Promise.all(targets.map(target => readProfiles(target).then(async page => ({ count: scopedCount(page.profiles),
        shown: await shownScopedCount(target, page.profiles).catch(() => 0), fresh: includesNew(page.profiles) }))
        .catch(() => ({ count: 0, shown: 0, fresh: false }))));
      return [c.id, { count: counts.reduce((sum, n) => sum + n.count, 0), shown: counts.reduce((sum, n) => sum + n.shown, 0),
        unit: unitOf(targets[0]?.sourceType ?? c.provider, L), fresh: counts.some(n => n.fresh) }] as const;
    })).then(entries => { if (live) setScopes(new Map(entries)); });
    return () => { live = false; };
  }, [connections.data, L]);

  // 이 화면으로 오는 링크: ?connect=<provider>, ?edit=<connection>&step=2. `entry`(account | exposure)는 SaaS·클라우드의
  // 돌아오기 페이지가 보내 준 대로 링크의 흐름을 그 입구에 둔다
  useEffect(() => {
    const editing = route.params.get("edit"), connect = route.params.get("connect");
    const asked = route.params.get("entry");
    const entry: CollectionEntry | undefined = asked === "account" || asked === "exposure" ? asked : undefined;
    // 검색으로 찾은 계정이나 콘텐츠 연결을 소유한 연동을 연다
    const account = route.params.get("account") ?? route.params.get("linked_connection");
    if (account && connections.data && !connections.error) {
      const owner = connections.data.find(c => c.id === account || c.children.some(child => child.id === account));
      setParams({ account: null, linked_connection: null, entry: null }, { replace: true });
      if (owner) {
        const purpose = owner.children.find(child => child.id === account)?.purpose;
        const linkedEntry = entry ?? (purpose === "exposure" || route.params.has("linked_connection") ? "exposure" : undefined);
        setWizard({ id: owner.id, ...(linkedEntry ? { entry: linkedEntry } : {}) });
        return;
      }
      toast(L("이 연동을 현재 목록에서 찾지 못했습니다.", "The integration is no longer in the current list."), "bad");
    }
    if (editing) {
      const step = Number(route.params.get("step"));
      setWizard({ id: editing, ...(step === 1 || step === 2 || step === 3 ? { step } : {}), ...(entry ? { entry } : {}) });
      setParams({ edit: null, step: null, entry: null });
    } else if (connect) {
      if (!catalog.data) return; // 무엇이 무엇을 대신하는지 카탈로그가 알려 준 뒤에 링크를 따라간다
      const purpose = route.params.get("purpose");
      if (purpose === "exposure" && !entry) {
        // 콘텐츠 검사는 기존 계정 연결에서 시작한다(예전 딥 링크로 와도 마찬가지)
        setParams({ connect: null, purpose: null, tab: "add" });
        window.setTimeout(() => document.getElementById("ig-content")?.scrollIntoView({ behavior: "smooth" }), 50);
        toast(L("콘텐츠 검사 위치에서 연동된 계정을 선택하세요. 계정이 없으면 먼저 연동해 주세요.",
          "Choose a connected account under content scan connections. Connect an account first if needed."));
        return;
      }
      // 대체된 SaaS·클라우드로 가는 링크는 같은 기능으로 그것을 대신한 SaaS·클라우드를 연다
      const replaced = catalog.data.providers.find(d => d.provider === connect)?.replaced_by;
      setWizard({ provider: replaced ?? connect, ...(entry ? { entry } : {}),
        ...(purpose ? { purpose } : entry === "exposure" ? { purpose: "exposure" } : {}) });
      setParams({ connect: null, purpose: null, entry: null });
    }
  }, [route.params, setParams, connections.data, connections.error, catalog.data, toast, L]);

  const providers = useMemo(() => new Map((catalog.data?.providers ?? []).map(d => [d.provider, d])), [catalog.data]);
  const newIntegration = wizard && "provider" in wizard && wizard.provider ? providers.get(wizard.provider) : undefined;
  const editIntegration = wizard && "id" in wizard
    ? connections.data?.find(connection => connection.id === wizard.id) : undefined;
  const editDescriptor = editIntegration ? providers.get(editIntegration.provider) : undefined;
  const ExistingSettings = editIntegration ? partsOf(editIntegration.provider).ExistingSettings : undefined;
  const canEditIntegration = editIntegration && (editIntegration.status === "ACTIVE" || editIntegration.checks.authentication_only)
    && editDescriptor?.auth_methods.some(method => method.id === editIntegration.auth_method && method.auth_first);
  // 새 연결을 만들 수 있는 SaaS·클라우드: 다른 SaaS·클라우드로 대체된 것은 내놓지 않는다
  // 현황과 추가 화면 모두 분류 탭 순서를 따르고 같은 분류 안에서는 카탈로그 순서를 유지한다.
  const ordered = useMemo(() => [...(catalog.data?.providers ?? [])].sort((a, b) =>
    SHOWN.indexOf(a.category) - SHOWN.indexOf(b.category)), [catalog.data]);
  const offered = useMemo(() => ordered.filter(d => !d.replaced_by && d.auth_methods.some(m => m.new_setup !== false)), [ordered]);
  const order = useMemo(() => ordered.map(d => d.provider), [ordered]);
  const list = useMemo(() => [...(connections.data ?? [])].sort((a, b) =>
    (order.indexOf(a.provider) - order.indexOf(b.provider)) || a.name.localeCompare(b.name)), [connections.data, order]);
  const items = records.data?.items;
  const healthItems = health.data?.items;

  const refreshError = catalog.error ?? connections.error;
  // useApi는 마지막으로 성공한 결과를 유지한다. 편집 창도 그대로 두어 저장하지 않은 인증 입력을 잃지 않는다
  // 카탈로그 밖의 연동 서비스는 연동 서비스 안에 자기 설정 화면이 있다(?service=<id>)
  const service = SERVICES.find(item => item.id === route.params.get("service"));
  if (service) return <service.Page route={route} setParams={setParams} go={go} />;
  if ((!catalog.data || !connections.data) && refreshError) return <><PageHead title={L("연동 서비스", "Integrations")} />
    <ErrorLine onRetry={() => { catalog.reload(); connections.reload(); }}>{reasonText(refreshError, L)}</ErrorLine></>;
  // 카탈로그 밖 서비스의 연결과 수집 상태(health)는 따로 도착한다. 그 전에 그리면 새로고침마다 숫자·상태가 바뀌어 함께 기다린다(실패하면 없이 그린다)
  if (!catalog.data || !connections.data || (!health.data && !health.error)) return <><PageHead title={L("연동 서비스", "Integrations")} /><ViewSkeleton view="sources" /></>;

  // 수집 상태(health)를 못 읽었으면 행이 "정상"으로, 확인 필요가 초록 0으로 보였다 — 정상 대신 "확인 불가", 칸은 "—"
  const healthDown = !health.data && !!health.error;
  const states = new Map(list.map(c => {
    const state = rowState(c, healthOf(c, healthItems), L, undefined, providers.get(c.provider));
    return [c.id, healthDown && state.tone === "ok" ? { tone: "off" as const, label: L("확인 불가", "Unknown"), note: L("수집 상태를 불러오지 못했습니다", "Collection status could not be loaded") } : state];
  }));
  const connectedProviders = new Set(list.filter(c => liveIn(c)).map(c => c.provider));
  // 준비되지 않은 핵심 기능이 남은 연결도 확인이 필요한 연결로 센다(확인 중인 것은 빼고)
  const issues = list.filter(c => ["warn", "partial", "setup"].includes(states.get(c.id)!.tone)
    || (c.status === "ACTIVE" && (c.readiness ?? []).some(r => !["READY", "NOT_APPLICABLE", "CHECKING"].includes(r.state) || (r.held_targets?.length ?? 0) > 0))).length;
  const issued = (items ?? []).filter(r => r.issued).length;
  const scanPlaces = list.filter(c => c.status === "ACTIVE" && c.feature_enabled?.exposure !== false).reduce((sum, c) => sum + (scopes?.get(c.id)?.count ?? 0), 0);
  const linked = connectedProviders.size + SERVICES.filter(item => !connectedProviders.has(item.id) && item.connected(health.data)).length;
  // 카탈로그 밖 서비스 가운데 연동 현황에 줄이 있는 것
  const listedServices = SERVICES.filter(item => !list.some(c => c.provider === item.id) && item.listed(health.data));
  const newest = lastRun(list.flatMap(c => healthOf(c, healthItems)));
  const byProvider = (provider: string) => list.filter(c => c.provider === provider);
  const openConnect = (provider: string, entry?: CollectionEntry) => {
    const usedEditions = new Set(byProvider(provider).filter(c => c.status !== "DISABLED").map(c => c.edition));
    const preferredEdition = partsOf(provider).keepEdition && entry === "account" && usedEditions.size === 1 ? [...usedEditions][0] : undefined;
    setWizard({ provider, entry, preferredEdition, ...(entry === "exposure" ? { purpose: "exposure" } : {}) });
  };
  // add=false: 연결이 있는 카드의 "설정 변경" 단추 — 새 연결은 옆 "대상 범위 추가" 단추가 맡아 메뉴에는 연결만 둔다
  const openChooser = (element: HTMLElement, title: string, ids: string[], kind: NonNullable<typeof chooser>["kind"], add = true, scope = false) => {
    setChooser({ title, providers: ids, kind, add, scope }); chooserMenu.open(element);
  };
  // 계정 카드는 계정 기능이 있는 연결을 내놓고, 콘텐츠 검사는 자격증명을 가진 연결을 다시 쓴 뒤 그 읽기 권한을 점검한다
  const eligible = (provider: string, entry: CollectionEntry) => byProvider(provider).filter(c =>
    entry === "account" ? accountOwner(c, providers.get(provider)) : contentOwner(c));
  // 카드의 "설정 변경"과 그 메뉴는 카드의 기능을 켠(또는 보류한) 연결만, 없으면 그 기능을 더할 연결
  const cardConnections = (provider: string, entry: CollectionEntry) => {
    const own = eligible(provider, entry), featured = own.filter(c => featuredIn(c, entry));
    return { own, featured, shown: featured.length ? featured : own };
  };
  // 카드나 고르기 메뉴에서 연 기존 연결: 그 칸의 기능이 꺼져 있으면 그 기능을 체크한 채로 연다(같은 자격에 기능을 더한다).
  // 콘텐츠를 읽을 수 없는 자격증명으로 콘텐츠 검사를 하려면 새로 로그인한다
  const openExisting = (c: ProviderConnection, entry?: CollectionEntry) => {
    const method = providers.get(c.provider)?.auth_methods.find(m => m.id === c.auth_method);
    if (entry === "exposure" && !method?.purposes.includes("exposure")) setWizard({ provider: c.provider, edition: c.edition, entry: "exposure", purpose: "exposure" });
    else setWizard({ id: c.id, ...(entry ? { entry } : {}), ...(entry && !featuredIn(c, entry) ? { addPurpose: entry === "exposure" ? "exposure" : "inventory" } : {}) });
  };

  async function run(c: ProviderConnection, action: "check" | "enable" | "disable" | "delete") {
    try {
      if (action === "check") {
        // 확인 결과는 연결 목록에만 실린다: 화면 전체를 다시 읽지 않고 연결 목록만 빠르게 다시 읽는다
        await send(`${CONNECTIONS_PATH}/${c.id}/check`, "POST");
        toast(L("권한 확인을 요청했습니다", "Access check requested"));
        setFast(true);
        connections.reload();
        return true;
      }
      else if (action === "enable") { await send(`${CONNECTIONS_PATH}/${c.id}/enable`, "POST"); toast(L("연동을 다시 켰습니다", "Integration turned back on")); }
      else if (action === "disable") { await send(`${CONNECTIONS_PATH}/${c.id}/disable`, "POST"); toast(L("수집을 멈췄습니다", "Collection stopped")); }
      else if (action === "delete") { await send(`${CONNECTIONS_PATH}/${c.id}`, "DELETE"); toast(L("연동을 해제했습니다", "Integration disconnected")); }
      saved();
      return true;
    } catch (reason) {
      toast(onboardingText(reason instanceof Error ? reason.message : "", [], L) ?? reasonText(reason, L), "bad");
      return false;
    }
  }

  const fix = (c: ProviderConnection, kind: NonNullable<ReturnType<typeof rowState>["fix"]>) => {
    if (kind === "resume") setWizard({ id: c.id });
    // OAuth 앱 연결(GitLab)은 토큰을 다시 넣지 않고 연결 창에서 다시 승인한다
    else if (kind === "reauth") setWizard(providers.get(c.provider)?.auth_methods.find(m => m.id === c.auth_method)?.oauth ? { id: c.id } : { id: c.id, step: 2 });
    else if (kind === "recheck") void run(c, "check");
    else if (kind === "scope") setTargetsFor(c);
    else go("scans", { connection: c.id });
  };
  const fixLabel = { resume: L("이어서 설정", "Continue setup"), reauth: L("인증 갱신", "Renew"),
    recheck: L("권한 다시 확인", "Check again"), logs: L("수집 기록", "Run history"), scope: L("검사 대상 다시 승인", "Approve scan targets") };

  /* ---------- 요약 타일 ---------- */

  const pageProviders = offered;
  // 아래 띠는 짧은 사실(미연동 수, 전체 연동 수, 발급 서비스 수, 검사하는 연동 수)
  const offeredTotal = new Set([
    ...pageProviders.map(d => d.provider),
    ...SERVICES.map(item => item.id), ...connectedProviders,
  ]).size;
  const issuedProviders = [...new Set((items ?? []).filter(r => r.issued).map(r => r.provider))];
  const scanningConnections = list.filter(c => c.status === "ACTIVE" && c.feature_enabled?.exposure !== false && (scopes?.get(c.id)?.count ?? 0) > 0).length;
  const scrollToList = () => document.querySelector(".ig-conn")?.scrollIntoView({ behavior: "smooth", block: "start" });
  const tiles = <Tiles className="ig-tiles">
    <Tile icon="plug" tone="blue" label={L("연동된 서비스", "Connected services")} value={linked} of={offeredTotal}
      tip={L("이 설치에서 연동 가능한 서비스 기준입니다. 하나 이상의 기능을 연동하면 1곳으로 세며, 모든 기능이 연동됐다는 뜻은 아닙니다.", "Counts services available to this installation. A service counts once when any feature is connected; this does not mean all features are connected.")}
      sub={L(`미연동 ${Math.max(0, offeredTotal - linked)}`, `${Math.max(0, offeredTotal - linked)} not connected`)}
      onClick={scrollToList} />
    <Tile icon="alert" tone={healthDown ? "gray" : issues ? "amber" : "green"} label={L("확인 필요", "Needs attention")} value={healthDown ? "—" : issues}
      tip={L("인증 만료가 다가오거나 수집이 일부 실패했거나 설정을 마치지 않은 연동입니다.", "Integrations with expiring sign-in, partly failed collection or unfinished setup.")}
      sub={L(`연동 ${list.length}개 중`, `of ${list.length} integrations`)}
      onClick={() => {
        // 확인이 필요한 첫 연동으로 가서 그 조치(자세히·이어서 설정 등)나 메뉴에 초점을 준다. 없으면 목록으로 간다
        const row = document.querySelector<HTMLElement>(".ig-row[data-attention]");
        if (!row) return scrollToList();
        row.scrollIntoView({ behavior: "smooth", block: "center" });
        (row.querySelector<HTMLElement>(".ig-st .link-btn") ?? row.querySelector<HTMLElement>(".ig-more button"))?.focus({ preventScroll: true });
      }} />
    <Tile icon="key" tone="violet" label={L("발급·승인 기록", "Inventory and approval records")} value={records.data ? issued : "—"}
      sub={records.data ? L(`발급 서비스 ${issuedProviders.length}곳`, `${issuedProviders.length} providers`) : undefined}
      onClick={() => go("inventory", { "f.provider": issuedProviders.join(",") || null })} />
    <Tile icon="scan" tone="teal" label={L("노출 탐지 위치", "Exposure detection locations")} value={scopes ? scanPlaces : "—"}
      sub={scopes ? L(`검사 연동 ${scanningConnections}개`, `${scanningConnections} scanning integrations`) : undefined}
      onClick={() => document.getElementById("ig-conn-exposure")?.scrollIntoView({ behavior: "smooth", block: "start" })} />
  </Tiles>;

  /* ---------- 연결한 서비스 ---------- */

  const sectionTitle: Record<CollectionEntry, string> = { exposure: L("콘텐츠 검사 위치 연동", "Content scan connections"),
    account: L("계정·발급 목록 연동", "Account and inventory connections") };
  const columns = integrationColumns(L);
  const sectionHeading = (entry: CollectionEntry) => <span className="ig-section-title">
    <Ic name={entry === "exposure" ? "scan" : "key"} size={18} className={entry} />{sectionTitle[entry]}
  </span>;
  const sectionShort: Record<CollectionEntry, string> = { account: L("계정", "account"), exposure: L("콘텐츠 검사", "content scan") };
  const badgeWord = { on: featureState(true, L), off: featureState(false, L), missing: L("권한 부족", "missing access"),
    error: L("확인 실패", "check failed"), unreported: L("권한 미확인", "access unverified"), pending: L("설정 중", "setting up") };
  const head = (entry: CollectionEntry) => <div className="ig-row head" aria-hidden="true">
    <span>{L("서비스", "Service")}</span><span>{columns.target}</span><span>{columns.features}</span><span>{columns.method}</span>
    <span>{columns.status}</span><span>{columns.last}</span><span>{columns.result[entry]}</span><span />
  </div>;
  // 연결과, 그 연결이 기능을 가진 구역마다 한 행이다. 발급 목록과 콘텐츠 검사를 함께 가진 계정은 두 구역에 모두 있다
  const row = (c: ProviderConnection, entry: CollectionEntry) => {
    const d = providers.get(c.provider);
    const parts = partsOf(c.provider);
    const state = sectionState(c, entry, healthItems, L, d);
    // 연결 전체에 대한 고치기는 그 연결의 첫 행에만 한 번 보인다
    const first = sectionsOf(c, d)[0] === entry;
    const last = lastRun(healthOf(sectionView(c, entry), healthItems, entry === "exposure"));
    const method = d?.auth_methods.find(item => item.id === c.auth_method);
    const edition = d && d.editions.length > 1 && d.editions[0].id !== c.edition ? d.editions.find(item => item.id === c.edition) : undefined;
    const organizations = parts.childRoots?.(c) ?? 0;
    const rootProblems = organizations ? rootProblemCount(c, d) : 0;
    const results: ReactNode[] = [];
    const scope = scopes?.get(c.id);
    // 콘텐츠 검사가 제 이름을 가진 SaaS·클라우드는 그 칸에서 그 이름으로 보인다(콘텐츠 검사 카드와 같은 이름)
    const scanName = entry === "exposure" && d ? namedScanEntry(d) : null;
    const unscoped = entry === "exposure" && live(c, "exposure") && scope !== undefined && scope.count === 0 && !scope.fresh;
    if (c.status === "ACTIVE") {
      // 기록을 받기 전에는 0건으로 그리지 않는다
      if (entry === "account" && c.plans.inventory && !items) results.push(<Loading key="inv" tight />);
      else if (entry === "account" && c.plans.inventory) {
        const n = inventoryCount(d, c, items);
        results.push(<button type="button" key="inv" className="link-btn" onClick={() => go("inventory", { "f.provider": c.provider })}>{parts.inventoryResult
          ? parts.inventoryResult(items, n, L, c).map(line => <span key={line}>{line}</span>)
          : L(`수집 기록 ${n}건`, `${n} collected record${n === 1 ? "" : "s"}`)}</button>);
      }
      if (entry === "exposure" && c.plans.exposure && scope) {
        if (scope.shown) results.push(<span key="targets">{L(`${scope.unit} ${scope.shown}개`, `${scope.shown} ${scope.unit}`)}</span>);
        if (scope.fresh) results.push(<span key="auto" className="ig-sub">{L(`새로운 ${scope.unit} 자동 포함`, `New ${scope.unit} included automatically`)}</span>);
      }
    }
    const serviceTitle = scanName?.title ?? (d ? label(d, L) : c.provider);
    // 서비스 칸은 서비스 이름만, 연결이 보는 곳(서버 주소·그룹·조직·계정)과 관리자가 붙인 이름은 대상 칸
    const place = connectionTarget(d, c, L);
    const serviceLabel = [serviceTitle, place.name || place.text].filter(Boolean).join(" · ");
    const fixShown = state.fix && (first || !CONNECTION_FIXES[state.fix]) && (state.fix !== "logs" || can("scans"));
    return <div className="ig-row" key={`${c.id}:${entry}`} data-onboarding={c.id === tour.savedId && entry === "exposure" ? `${partsOf(c.provider).tour}-result` : undefined} data-attention={["warn", "partial", "setup"].includes(state.tone) ? "" : undefined}>
      <div className="ig-svc"><Logo id={scanName?.logo ?? c.provider} size={34} />
        <div className="ig-svc-text"><b tabIndex={edition ? 0 : undefined} data-tip={edition ? `${serviceTitle} · ${label(edition, L)}` : undefined}>{serviceTitle}</b>
          {organizations ? <span className="ig-sub">{L(`조직 ${organizations}개`, `${organizations} organizations`)}
            {rootProblems ? <span className="tone-warn"> · {L(`권한 문제 ${rootProblems}개`, `${rootProblems} permission problems`)}</span> : null}</span> : null}
          {entry === "account" && parts.enterprise?.ready(c)
            ? <button type="button" className="link-btn ig-sub" onClick={() => { setEnterpriseView("enterprise"); setEnterpriseFor(c); }}>{parts.enterprise.link(L)}</button> : null}</div></div>
      <div className="ig-tgt"><span className="ig-lbl">{columns.target}</span>
        {place.name ? <span className="ig-tgt-name">{place.name}</span> : null}
        {place.text ? <span className={place.name ? "ig-sub" : "ig-tgt-name"} tabIndex={place.full !== place.text ? 0 : undefined}
          data-tip={place.full !== place.text ? place.full : undefined}>{place.text}</span> : place.name ? null : <span className="subtle">—</span>}</div>
      <div className="ig-feat"><span className="ig-lbl">{columns.features}</span>
        <div className="ig-caps">{badges(c, entry, d, L, sectionCounts(d, c, scope?.count), healthItems).map(b => {
          const held = ["missing", "error", "unreported"].includes(b.state);
          const base = capName(b.purpose, L, b.count);
          const feature = parts.capLabel?.(c, b.purpose, L, base, d) ?? base;
          const word = b.word ?? badgeWord[b.state];
          const content = <><span className="clip">{feature}</span> <span className="cap-state" data-enabled={b.enabled}>{word}</span></>;
          const detail = b.word ? b.tip : held ? b.missing.join("\n")
            : b.state === "off" ? L("기능 비활성화 · 설정과 이력은 유지", "Feature off · settings and history kept")
            : b.state === "pending" ? L("아직 시작하지 않았습니다", "Not started yet") : undefined;
          return <span key={b.purpose} className={cls("cap", b.enabled === true ? CAP_CLASS[b.purpose] : held ? "warn" : "det")} data-state={b.state}>
            <Ic name={CAP_ICON[b.purpose]} size={14} />
            {detail ? <DetailPopover label={`${feature} · ${word}`} trigger={content}><p className="ig-check-detail">{detail}</p></DetailPopover>
              : content}</span>;
        })}</div></div>
      <div className="ig-auth"><span className="ig-lbl">{columns.method}</span>
        <span className="tag" data-method={c.auth_method} data-tip={methodTip(method, L)} tabIndex={method ? 0 : undefined}><Ic name={method && (method.renewal === "AUTOMATIC" || method.renewal === "ROTATES" || method.renewal === "REFRESH") && !CUSTOMER_SIDE.has(method.id) ? "shield" : CUSTOMER_SIDE.has(c.auth_method) ? "server" : "key"} size={13} /><span>{methodShort(method, L)}</span></span></div>
      {/* 상태 설명은 칩의 풍선으로, 할 일 단추만 칩 옆에 둔다(설명 줄이 칸을 깨뜨렸다) */}
      {/* 검사 범위가 없는데 초록 "정상"이면 다 되고 있는 것처럼 읽혔다 — 주의 "검사 대상 없음" */}
      <div className="ig-st"><StatusChip tone={unscoped && state.tone === "ok" && !state.choose ? "warn" : state.tone} label={unscoped && state.tone === "ok" && !state.choose ? L("검사 대상 없음", "No scan targets") : state.label}
          note={state.choose ? state.note : unscoped && (state.tone === "ok" || state.tone === "running") ? L("노출 탐지 범위를 정하지 않았습니다", "No exposure detection scope is set") : state.note} />
        {state.choose ? <button type="button" className="link-btn ig-act" onClick={() => setWizard({ id: c.id, entry: "exposure" })}>{L("검사 위치 고르기", "Choose scan locations")}</button>
          : unscoped && (state.tone === "ok" || state.tone === "running")
            ? <button type="button" className="link-btn ig-act" onClick={() => setTargetsFor(c)}>{L("검사 대상 정하기", "Choose targets")}</button>
            : state.note && fixShown ? <button type="button" className="link-btn ig-act" onClick={() => fix(c, state.fix!)}>{state.fix === "reauth" ? renewLabel(method, L) : fixLabel[state.fix!]}</button> : null}</div>
      <div className="ig-last"><span className="ig-lbl">{columns.last}</span>
        <span tabIndex={last ? 0 : undefined} className={last ? undefined : "subtle"} data-tip={last ? fmtDT(last, locale) : undefined}>
          {last ? rel(last, locale) : state.tone === "running" && c.status === "ACTIVE" ? L("첫 수집 중", "First run in progress") : "—"}
        </span></div>
      <div className="ig-res"><span className="ig-lbl">{columns.result[entry]}</span>{results.length ? results : <span className="subtle">—</span>}</div>
      <div className="ig-more"><button type="button" className="icon-btn" aria-label={L(`${serviceLabel} · ${sectionShort[entry]} 연동 메뉴`, `${serviceLabel} · ${sectionShort[entry]} integration menu`)} aria-haspopup="menu"
        onClick={event => { setMenuFor({ c, entry }); rowMenu.open(event.currentTarget); }}><Ic name="dots" size={18} /></button></div>
    </div>;
  };
  const empty: Record<CollectionEntry, [string, string]> = {
    account: [L("연동한 계정·발급 목록이 없습니다", "No account or inventory is connected"),
      L(`‘연동 서비스 추가’ 탭의 ${sectionTitle.account}에서 서비스를 골라 발급 목록을 연동하세요.`, "Pick a service under Account and inventory connections on the Add tab to connect its inventory.")],
    exposure: [L("연동한 콘텐츠 검사 위치가 없습니다", "No content scan location is connected"),
      L(`‘연동 서비스 추가’ 탭의 ${sectionTitle.exposure}에서 저장소·버킷·페이지를 검사할 서비스를 고르세요.`, "Choose a service under content scan connections in the Add tab to scan its repositories, buckets or pages.")],
  };
  const conn = SECTIONS.map(entry => {
    const members = list.filter(c => sectionsOf(c, providers.get(c.provider)).includes(entry));
    // 구역 끝의 카탈로그 밖 서비스 줄도 연동 하나로 센다
    const extra = listedServices.filter(item => item.entry === entry);
    const shown = members.length + extra.length;
    return <Card key={entry} className="ig-conn" id={entry === "account" ? "ig-conn" : "ig-conn-exposure"} headClass="wrap" title={sectionHeading(entry)}
      meta={shown ? L(`${shown}개`, `${shown} integration${shown === 1 ? "" : "s"}`) : undefined}>
      {/* 카탈로그 밖 서비스는 발급 목록이 아니라 자기 구역 표 끝에 한 줄로 둔다(누르면 이 화면 안의 그 서비스 설정) */}
      {members.length || extra.length ? <div className="ig-list">{head(entry)}{members.map(c => row(c, entry))}
        {extra.map(item => <item.Row key={item.id} health={health.data} open={() => setParams({ service: item.id })} />)}</div>
        : <Empty title={empty[entry][0]}>{empty[entry][1]} <button type="button" className="link-btn" onClick={() => setParams({ tab: "add" })}>{L("연동 서비스 추가로", "Go to Add integrations")}</button></Empty>}
    </Card>;
  });

  /* ---------- 연결할 수 있는 서비스 ---------- */

  const catName: Record<Category, string> = { all: L("전체", "All"), code: L("코드 저장소", "Code hosting"), cloud: L("클라우드", "Cloud"), saas: L("협업 도구", "Collaboration"), identity: L("로그인 서비스", "Sign-in services") };
  const scanProviders = pageProviders.filter(d => d.purposes.exposure && (cat === "all" || d.category === cat));
  const scanServices = SERVICES.filter(item => (item.showWithCatalog || !providers.has(item.id)) && (cat === "all" || item.category === cat));
  const groups = SHOWN.filter(group => cat === "all" || cat === group).map(group => {
    // 새 설정에서 계정 기능을 하나도 내놓지 않는 SaaS·클라우드는 콘텐츠 카드에서만 연다
    const cards = pageProviders.filter(d => d.category === group && accountFeatures(d).length);
    if (!cards.length) return null;
    return <div className="ig-group" key={group}>
      <div className="ig-group-title">{catName[group]}</div>
      <div className="ig-grid">{cards.map(d => {
        const { own, featured } = cardConnections(d.provider, "account");
        const note = accountNote(d, L);
        const chooses = cardChooses(accountFeatures(d).length, own.length, featured.length);
        return <CatalogCard key={d.provider} d={forCollectionEntry(d, "account")} caps={accountFeatures(d)}
          on={byProvider(d.provider).some(c => liveIn(c, "account"))} count={featured.length} menu={featured.length ? featured.length > 1 : chooses}
          text={note?.text || ""} tip={note?.tip}
          onOpen={element => featured.length ? featured.length > 1 ? openChooser(element, label(d, L), [d.provider], "account", false) : openExisting(featured[0], "account")
            : chooses ? openChooser(element, label(d, L), [d.provider], "account")
            : own.length ? openExisting(own[0], "account") : openConnect(d.provider, "account")}
          onAdd={() => openConnect(d.provider, "account")} />;
      })}</div>
    </div>;
  }).filter(Boolean);
  // 순서: 분류(두 칸을 함께 거른다) → 콘텐츠 검사 위치 → 계정·발급 목록. 칸마다 무엇을 하는지 한 줄 — 같은 서비스 카드가 두 칸에 나오는
  // 까닭과 새 연결을 어디서 만드는지 몰랐다
  const catalogSection = <section className="ig-catalog">
    <Seg className="ig-seg" onboarding="service-categories" label={L("분류", "Category")} value={cat} onChange={setCat}
      options={(["all", ...SHOWN] as Category[]).map(id => ({ id, label: catName[id] }))} />
    {scanProviders.length || scanServices.length ? <div className="ig-group" id="ig-content">
      <div className="ig-sec-head"><h2>{sectionHeading("exposure")}</h2>
        <InfoTip text={L("이미 연동되어 있다면 해당 연동에 노출 탐지 기능을 켭니다.",
          "If the service is already connected, exposure detection is turned on for that connection.")} />
        <p className="ig-sec-desc">{L("저장소·버킷·페이지·메시지에서 노출된 키와 토큰을 찾습니다.",
          "Finds exposed keys and tokens in repositories, buckets, pages, and messages.")}</p></div>
      <div className="ig-grid">{scanProviders.map(d => {
        const { own, featured } = cardConnections(d.provider, "exposure");
        const entryName = scanEntryOf(d, L);
        const scanNames = [...new Set((d.purposes.exposure?.scans ?? []).map(s => label(s, L)))];
        // 카드에는 띄어 쓴 풀이 괄호를 뺀 짧은 이름, 다 적은 이름은 풍선 — GitLab만 "저장소 파일(프로젝트마다 … 조금씩)"처럼 길었다
        // ("작업 설정(config.xml)"처럼 이름인 괄호는 남는다)
        const names = scanNames.join(" · "), shortNames = [...new Set(scanNames.map(name => name.replace(/\s*\([^)]*\s[^)]*\)/g, "").trim()))].join(" · ");
        const card = scanCardText(d, L);
        const chooses = cardChooses(accountFeatures(d).length, own.length, featured.length);
        // 검사 대상을 정할 수 있는 연결(노출 탐지가 도는 것): 하나면 바로 그 창, 여럿이면 "설정 변경"처럼 연결을 고르는 메뉴
        const scopable = featured.filter(c => live(c, "exposure"));
        return <CatalogCard key={`scan-${d.provider}`} d={forCollectionEntry(d, "exposure")} caps={["exposure"]} title={entryName.title} logo={entryName.logo}
          onboarding={partsOf(d.provider).tour ? `${partsOf(d.provider).tour}-connect` : undefined}
          text={card?.text ?? (shortNames || L("승인한 위치의 평문 노출 탐지", "Scan approved locations for exposed credentials"))} tip={card?.tip ?? (shortNames !== names ? names : undefined)}
          disabled={!contentStartable(d, own.length)} on={byProvider(d.provider).some(c => live(c, "exposure"))} count={featured.length}
          menu={featured.length ? featured.length > 1 : chooses}
          onOpen={element => tour.active && partsOf(d.provider).tour ? openConnect(d.provider, "exposure")
            : featured.length ? featured.length > 1 ? openChooser(element, entryName.title, [d.provider], "exposure", false) : openExisting(featured[0], "exposure")
            : chooses ? openChooser(element, entryName.title, [d.provider], "exposure")
            : own.length ? openExisting(own[0], "exposure") : openConnect(d.provider, "exposure")}
          single={tour.active && Boolean(partsOf(d.provider).tour)}
          onScope={scopable.length ? element => scopable.length > 1 ? openChooser(element, entryName.title, [d.provider], "exposure", false, true) : setTargetsFor(scopable[0]) : undefined}
          scopeMenu={scopable.length > 1}
          onAdd={addsContentConnections(accountFeatures(d).length) ? () => openConnect(d.provider, "exposure") : undefined} />;
      })}
        {scanServices.map(item => <item.Card key={item.id} health={health.data}
          open={() => setParams({ service: item.id, ...item.cardParams })} />)}</div>
    </div> : null}
    {groups.length ? <div className="ig-sec-head"><h2>{sectionHeading("account")}</h2>
      <InfoTip text={L("새 조직, 그룹, 서버는 카드의 \"대상 범위 추가\"로 연동합니다.",
        "Connect a new organization, group, or server with \"Add target scope\" on its card.")} />
      <p className="ig-sec-desc">{L("찾은 키와 토큰을 서비스의 발급 목록 및 감사 기록과 대조합니다.",
        "Matches the keys and tokens found against the service’s inventory and audit logs.")}</p></div> : null}
    {groups}
  </section>;

  /* ---------- 옆 카드 ---------- */

  const siemCount = siem.data?.destinations.length ?? 0;
  const others: { icon: IconName; title: string; text: string; state: ReactNode; on: (element: HTMLElement) => void }[] = [
    { icon: "webhook", title: L("SIEM 전송", "SIEM delivery"), /* 모든 서비스 공통이라는 뜻은 아래 설명에 있다 */ text: L("한 번 설정하면 현재와 새로 연동하는 모든 SaaS·클라우드의 CreMore 이벤트를 보냅니다.", "Configure once to send CreMore events for every current and future SaaS and cloud connection."),
      state: siemCount ? L(`${siemCount}곳으로 전송`, `${siemCount} destination${siemCount === 1 ? "" : "s"}`) : L("미설정", "Not set up"),
      on: () => (can("operations") ? go("operations", { section: "siem" }) : toast(L("SIEM 목적지는 설치 설정에서 정합니다.", "SIEM destinations are set in the installation's configuration."))) },
    { icon: "send", title: L("연락 발송", "Contact delivery"), text: contactText(L),
      state: contactState(delivery.data, L),
      on: () => setContactOpen(true) },
    ...[...new Set(list.map(c => c.provider))].flatMap(provider => {
      const part = partsOf(provider).Setting;
      return part ? [{ icon: part.icon, title: part.title(L), text: part.text(L), state: <part.State />,
        on: () => setSettingOpen(provider) }] : [];
    }),
  ];
  const other = <Card className="ig-side" title={L("기타 설정", "Other settings")}>
    <div className="card-body ig-settings-grid">{others.map(item => <button type="button" key={item.title} className="ig-other"
      data-tip={item.text} aria-description={item.text} onClick={event => item.on(event.currentTarget)}>
      <span className="conn-ic"><Ic name={item.icon} size={18} /></span>
      <span className="ig-other-text"><b>{item.title}</b><span className="ig-sub">{item.state}</span></span>
      <Ic name="right" size={16} />
    </button>)}</div>
  </Card>;

  /* ---------- 메뉴와 대화상자 ---------- */

  const target = menuFor?.c;
  const enterprise = target ? partsOf(target.provider).enterprise : undefined;
  const menuEntry = menuFor?.entry ?? "account";
  const menuPurposes = PURPOSE_ORDER.filter(p => inEntryView(p, menuEntry));
  const runnable = target ? runnableIn(target, menuEntry) : false;
  const rowMenuNode = rowMenu.anchor && target ? <Menu anchor={rowMenu.anchor} onClose={rowMenu.close} restore={rowMenu.opener} label={L("연동 메뉴", "Integration menu")}>
    {target.status === "ACTIVE" ? <MenuItem icon="refresh" disabled={!runnable} tip={runnable ? undefined : L("여기서 바로 실행할 수집이 없습니다", "Nothing here runs on demand")}
      onSelect={() => { rowMenu.close(); rowMenu.opener.current?.focus({ preventScroll: true }); setCollectFor({ c: target, purposes: menuPurposes }); }}>{L("지금 수집", "Collect now")}</MenuItem> : null}
    {menuEntry === "exposure" && live(target, "exposure") ? <MenuItem icon="scan" onSelect={() => { rowMenu.close(); setTargetsFor(target); }}>{L("검사 대상 설정", "Scan targets")}</MenuItem> : null}
    {target.status !== "DISABLED" ? <MenuItem icon="settings" onSelect={() => { rowMenu.close(); setWizard({ id: target.id, entry: menuEntry }); }}>{L("수집 범위 및 인증 설정", "Scope & sign-in settings")}</MenuItem> : null}
    {target.status !== "DISABLED" && target.purposes.length > 0 ? <MenuItem icon="bolt" onSelect={() => { rowMenu.close(); void run(target, "check"); }}>{L("권한 다시 확인", "Check access again")}</MenuItem> : null}
    {enterprise?.ready(target) ? <>{enterprise.menu.map(item => <MenuItem key={item.view} icon={item.icon}
      onSelect={() => { rowMenu.close(); setEnterpriseView(item.view); setEnterpriseFor(target); }}>{item.label(L)}</MenuItem>)}</> : null}
    {target.status !== "DISABLED" && reachKind(target) ? <MenuItem icon="grid" onSelect={() => { rowMenu.close(); setReachFor(target); }}>{L("연동 대상 현황", "Connected targets")}</MenuItem> : null}
    <MenuItem icon="pencil" onSelect={() => { rowMenu.close(); setRenaming(target); }}>{L("이름 바꾸기", "Rename")}</MenuItem>
    {can("scans") ? <MenuItem icon="list" onSelect={() => { rowMenu.close(); go("scans", { connection: target.id }); }}>{L("수집·탐지 현황 보기", "View collection & detection status")}</MenuItem> : null}
    <MenuSep />
    {target.status === "DISABLED" ? <>
      <MenuItem icon="play" onSelect={() => { rowMenu.close(); void run(target, "enable"); }}>{L("다시 켜기", "Turn back on")}</MenuItem>
    {/* "연동 해제"는 CreMore가 이 서비스와 연동하지 않는다는 뜻 — 연동하기 전 상태로 돌린다(수집 중지·인증 정보 삭제, 기록은 보존) */}
    </> : <MenuItem icon="stop" className="danger" onSelect={() => { rowMenu.close(); setConfirm({ c: target, action: "delete" }); }}>{L("연동 해제", "Disconnect")}</MenuItem>}
  </Menu> : null;

  const chooserEntry = chooser?.kind;
  const chooserConnections = chooser?.providers.flatMap(provider => chooser.scope
    ? cardConnections(provider, chooser.kind).featured.filter(c => live(c, "exposure")) : cardConnections(provider, chooser.kind).shown) ?? [];
  // 콘텐츠 검사 메뉴의 "대상 범위 추가"는 계정 기능이 없는 서비스에만(나머지는 계정 카드에서 새로 연결한다)
  const chooserNew = chooser?.add === false ? [] : chooser?.providers.filter(provider => {
    const d = providers.get(provider);
    return chooserEntry !== "exposure" || Boolean(d && addsContentConnections(accountFeatures(d).length));
  }) ?? [];
  // 카드가 이미 서비스라 항목은 대상 칸과 같은 글만(관리자가 붙인 이름이면 그 이름 · 대상, 읽을 대상이 없으면 서비스 이름).
  // 한 줄로 이으면 연결이 여럿일 때 긴 주소·그룹이 서로 섞여 읽혀 첫 값은 굵게, 나머지는 아래 줄에 옅게 나눈다
  const chooserLines = (c: ProviderConnection) => { const d = providers.get(c.provider), shown = connectionTarget(d, c, L);
    const lines = [shown.name, ...shown.text.split(" · ")].filter(Boolean);
    return lines.length ? lines : [d ? label(d, L) : c.provider]; };
  const chooserNode = chooserMenu.anchor && chooser ? <Menu anchor={chooserMenu.anchor} onClose={chooserMenu.close} restore={chooserMenu.opener} label={chooser.title}>
    <MenuLabel>{chooser.title}</MenuLabel>
    {chooserConnections.map(c => {
      // 그 기능을 켠 연결은 그 연결의 상태, 기능을 더할 연결은 상태 대신 무엇을 하는지(꺼진 기능 칸의 "정상"은 연동된 것처럼 읽혔다)
      const on = featuredIn(c, chooser.kind), shown = sectionState(c, chooser.kind, healthItems, L, providers.get(c.provider));
      return <MenuItem key={c.id} end={on ? <span className={cls("igs", shown.tone)}><span className="dot" />{shown.label}</span> : undefined}
        onSelect={() => { chooserMenu.close(); if (chooser.scope) setTargetsFor(c); else openExisting(c, chooserEntry); }}>
        {/* 로고와 글을 한 줄로 묶는다 — 메뉴 글 칸의 span은 한 줄 블록이라 로고가 혼자 한 줄을 차지하고 글이 아래로 밀렸다 */}
        <span className="mi-conn"><Logo id={c.provider} size={18} /><span className="mi-conn-t">
          {chooserLines(c).map((line, i) => <span key={i} className={i ? "mi-conn-sub" : "mi-conn-main"}>{line}</span>)}
          {on ? null : <span className="mi-conn-sub">{chooser.kind === "account" || providers.get(c.provider)?.auth_methods.find(m => m.id === c.auth_method)?.purposes.includes("exposure")
            ? L("이 계정에 기능 추가", "Add to this account") : L("콘텐츠 읽기용 추가 인증", "Additional content sign-in")}</span>}</span></span></MenuItem>; })}
    {chooserNew.length > 0 && chooserConnections.length > 0 ? <MenuSep /> : null}
    {chooserNew.map(provider => {
      const d = providers.get(provider);
      if (!d || d.replaced_by) return null;
      // 새 연결은 단추 모양으로("새 연동 추가" 메뉴 줄이 단추로 보이지 않았다)
      return <MenuItem key={`new-${provider}`} icon="plus" className="mi-add"
        onSelect={() => {
          chooserMenu.close();
          openConnect(provider, chooserEntry);
        }}>
        {chooser.providers.length > 1 ? label(d, L) : L("대상 범위 추가", "Add target scope")}</MenuItem>;
    })}
  </Menu> : null;

  const igView: "status" | "add" = route.params.get("tab") === "add" ? "add" : "status";
  const EnterpriseModal = enterpriseFor ? partsOf(enterpriseFor.provider).enterprise?.Modal : undefined;
  return <>
    <PageHead title={L("연동 서비스", "Integrations")} meta={newest ? L(`마지막 수집 ${fmtDT(newest, locale)}`, `Last collected ${fmtDT(newest, locale)}`) : undefined} />
    {refreshError ? <Banner tone="warn" icon="alert">{L("목록을 갱신하지 못했습니다. 마지막 조회 결과와 입력 내용을 유지합니다.", "Could not refresh the list. The last loaded list and your input are kept.")}
      {" "}{reasonText(refreshError, L)}{" "}<button type="button" className="link-btn" onClick={() => { catalog.reload(); connections.reload(); }}>{L("다시 불러오기", "Reload")}</button></Banner> : null}
    {healthDown ? <ErrorLine onRetry={health.reload}>{L("수집 상태를 불러오지 못했습니다", "Could not load collection status")} · {reasonText(health.error, L)}</ErrorLine> : null}
    {tiles}
    {/* 이미 연동한 것(현황 표 · 기타 설정)과 새로 연동할 서비스 카드를 탭으로 나눈다 */}
    <Tabs className="ig-view-tabs even" onboarding="integration-tabs" value={igView} label={L("연동 서비스 보기", "Integrations view")} onChange={next => setParams({ tab: next === "add" ? "add" : null })}
      items={[{ id: "status" as const, label: L("연동 현황", "Connected"), count: list.length + listedServices.length },
        { id: "add" as const, label: L("연동 서비스 추가", "Add integrations") }]} />
    {igView === "add" ? catalogSection : <>{conn}<div className="ig-side-grid">{other}</div></>}
    {rowMenuNode}
    {chooserNode}
    {wizard ? (() => {
      const close = () => { setWizard(null); connections.reload(); };
      const key = JSON.stringify(wizard);
      const provider = "provider" in wizard ? wizard.provider : editIntegration?.provider;
      const openService = provider && partsOf(provider).SettingsLink ? () => { close(); setParams({ service: provider }); } : undefined;
      if ("provider" in wizard && newIntegration) return <FeatureSetup key={key}
        descriptor={newIntegration} initialEdition={wizard.edition ?? wizard.preferredEdition}
        initialPurpose={wizard.purpose} initialTarget={wizard.target} onServiceSettings={openService} onClose={close} />;
      if (!editIntegration || !editDescriptor || !("id" in wizard)) return null;
      // 자기 설정 창이 있는 서비스(AWS)도 콘텐츠 카드에서 기능을 더하거나 '기능 설정'을 누르면 기능 고르기로 간다
      // (설정 창만 열려 기존 AWS 연결에 노출 탐지·EC2 서버 검사를 켤 길이 없었다)
      if (ExistingSettings && !wizard.addPurpose && !wizard.features) return <ExistingSettings descriptor={editDescriptor} connection={editIntegration}
        onClose={close} onScan={() => { close(); setTargetsFor(editIntegration); }}
        onTargets={() => { close(); setReachFor(editIntegration); }} onFeatures={() => setWizard({ ...wizard, features: true })} />;
      if (editIntegration.status === "DISABLED") return <ReachModal conn={editIntegration} title={connectionTitle(editDescriptor, editIntegration, L)} onClose={close} />;
      if (wizard.step === 2 || !canEditIntegration) return <RenewIntegration key={key} descriptor={editDescriptor} connection={editIntegration} onClose={close}
        onScope={live(editIntegration, "exposure") ? () => { close(); setTargetsFor(editIntegration); } : undefined} />;
      return <FeatureSetup key={key} descriptor={editDescriptor}
        existing={editIntegration} onRenew={renewalFields(editDescriptor, editIntegration).length ? () => setWizard({ ...wizard, step: 2 }) : undefined}
        entry={wizard.entry} initialEdition={editIntegration.edition} initialPurpose={wizard.addPurpose}
        onServiceSettings={openService} onClose={close} />;
    })() : null}
    {contactOpen ? <ContactDeliveryModal onClose={() => { setContactOpen(false); delivery.reload(); }} /> : null}
    {settingOpen ? (() => { const Setting = partsOf(settingOpen).Setting!.Modal; return <Setting onClose={() => setSettingOpen(null)} />; })() : null}
    {/* 창 제목도 목록과 같은 연결 이름(`connectionTitle`) */}
    {targetsFor ? <TargetsModal conn={targetsFor} title={connectionTitle(providers.get(targetsFor.provider), targetsFor, L)} onClose={() => { setTargetsFor(null); connections.reload(); }} go={go} can={can} /> : null}
    {collectFor ? <CollectModal connection={collectFor.c} descriptor={providers.get(collectFor.c.provider)} purposes={collectFor.purposes} onClose={() => setCollectFor(null)} /> : null}
    {enterpriseFor && EnterpriseModal ? <EnterpriseModal conn={enterpriseFor} descriptor={catalog.data?.providers.find(item => item.provider === enterpriseFor.provider)}
      initialView={enterpriseView} onClose={() => { setEnterpriseFor(null); connections.reload(); }}
      onConfigure={() => { setWizard({ id: enterpriseFor.id, entry: "account" }); setEnterpriseFor(null); connections.reload(); }} /> : null}
    {reachFor ? <ReachModal conn={reachFor} title={connectionTitle(providers.get(reachFor.provider), reachFor, L)} onClose={() => setReachFor(null)} /> : null}
    {renaming ? <TextModal title={L("이름 바꾸기", "Rename")} label={L("연동 이름", "Integration name")} initial={renaming.name} ok={L("저장", "Save")} maxLength={120}
      onClose={() => setRenaming(null)} onSave={async value => {
        try { await send(`${CONNECTIONS_PATH}/${renaming.id}`, "PATCH", { name: value, expected_revision: renaming.revision }); setRenaming(null); saved(); toast(L("이름을 바꿨습니다", "Renamed")); }
        catch (reason) { toast(onboardingText(reason instanceof Error ? reason.message : "", [], L) ?? reasonText(reason, L), "bad"); }
      }} /> : null}
    {confirm ? <ConfirmModal c={confirm.c} action={confirm.action} d={providers.get(confirm.c.provider)} both={sectionsOf(confirm.c, providers.get(confirm.c.provider)).length > 1}
      onClose={() => setConfirm(null)}
      onConfirm={async () => { if (await run(confirm.c, confirm.action)) setConfirm(null); }} /> : null}
  </>;
}

/**
 * 연결할 수 있는 서비스 카드
 *
 * @param caps 카드가 연결하는 기능
 * @param on 이미 연결돼 있는지
 * @param menu 열면 연결 고르기 메뉴를 보이는지
 * @param disabled 계정 연결이 먼저 필요하거나 이 설치에서 쓰지 않아 열 수 없는지
 * @param onAdd 연결이 있을 때 새 연결(대상 범위 추가)을 여는 것 — 없으면 그 단추를 두지 않는다
 * @param onScope 콘텐츠 카드의 "검사 대상 설정" — 노출 탐지가 도는 연결이 없으면 그 단추를 두지 않는다
 * @param scopeMenu "검사 대상 설정"이 연결 고르기 메뉴를 여는지
 * @param single 연결이 있어도 카드 하나로 둔다(튜토리얼이 카드 자체를 강조하고 누르게 할 때)
 */
function CatalogCard({ d, caps, on, count, menu, onOpen, onAdd, onScope, scopeMenu = false, single = false, title, text, tip, logo, disabled = false, blocked, onboarding }: { d: Descriptor; caps: Purpose[]; on: boolean; count: number; menu: boolean;
  onOpen: (element: HTMLElement) => void; onAdd?: () => void; onScope?: (element: HTMLElement) => void; scopeMenu?: boolean; single?: boolean; title?: string; text?: string; tip?: string; logo?: string; disabled?: boolean; blocked?: string; onboarding?: string }) {
  const L = useL();
  const badge = on ? <span className="ig-badge on"><Ic name="checkCircle" size={13} />{L("연동 완료", "Connected")}</span> : null;
  const body = <>
    <span className="ig-card-top"><Logo id={logo ?? d.provider} size={36} />
      <span className="ig-card-name">{title ?? label(d, L)}</span></span>
    {text ?? description(d, L) ? <span className="ig-card-desc" data-tip={tip}>{text ?? description(d, L)}</span> : null}
    <span className="ig-caps">{caps.map(p => <span key={p} className={cls("cap", CAP_CLASS[p])}><Ic name={CAP_ICON[p]} size={14} /><span className="clip">{p === "inventory"
      // 다른 칩처럼 기능 이름으로 시작
      ? L(`발급 목록 ${d.purposes.inventory?.types?.filter(type => inventoryRole(type) === "credential").length ?? 0}종`, `Inventory · ${d.purposes.inventory?.types?.filter(type => inventoryRole(type) === "credential").length ?? 0} types`)
      : capName(p, L)}</span></span>)}{badge}</span>
  </>;
  // 연동된 카드의 동작은 별도 단추로 제공하고, 새 연동은 카드 전체를 누를 수 있게 한다.
  if (count && !disabled && !blocked && !single) return <div className={cls("ig-card", "ig-card-acts", on && "is-on")} data-onboarding={onboarding}>
    {body}
    <span className="ig-card-btns">
      <button type="button" className="ghost-btn" onClick={event => onOpen(event.currentTarget)} aria-haspopup={menu ? "menu" : undefined}>{L("설정 변경", "Edit settings")}</button>
      {/* 여러 저장소를 검사하려면 ⋯ 메뉴 안의 "검사 대상 설정"을 찾아야 했다: 계정 카드의 "대상 범위 추가"처럼 카드 단추로 꺼낸다 */}
      {onScope ? <button type="button" className="ghost-btn" onClick={event => onScope(event.currentTarget)} aria-haspopup={scopeMenu ? "menu" : undefined}>
        <Ic name={CAP_ICON.exposure} size={15} />{L("검사 대상 설정", "Scan targets")}</button> : null}
      {onAdd ? <button type="button" className="ghost-btn" onClick={onAdd}><Ic name="plus" size={15} />{L("대상 범위 추가", "Add target scope")}</button> : null}
    </span>
  </div>;
  return <button type="button" className={cls("ig-card", on && "is-on")} data-onboarding={onboarding} disabled={disabled} onClick={event => onOpen(event.currentTarget)} aria-haspopup={menu ? "menu" : undefined}>
    {body}
    <span className="ig-card-foot"><span className="ig-card-cta ghost-btn">{blocked ?? (disabled ? L("먼저 계정을 연동하세요", "Connect an account first") : null) ?? (count ? L("설정 변경", "Edit settings") : L("연동하기", "Connect"))}{blocked || disabled || count ? null : <Ic name="right" size={15} />}</span></span>
  </button>;
}

/**
 * 연동 해제·삭제 확인 창
 *
 * @param action disable은 수집을 멈추고 기록을 남긴다, delete는 저장한 인증 정보까지 지운다
 * @param both 계정과 콘텐츠 검사 두 구역에 모두 있는 연동인지
 */
function ConfirmModal({ c, d, action, both, onClose, onConfirm }: {
  c: ProviderConnection; d: Descriptor | undefined; action: "disable" | "delete"; both: boolean; onClose: () => void; onConfirm: () => Promise<void>;
}) {
  const L = useL();
  const [busy, setBusy] = useState(false);
  const name = d ? label(d, L) : c.provider;
  return <Modal onClose={onClose} labelledBy="ig-confirm" size="narrow">
    <h2 id="ig-confirm">{action === "delete" ? L("연동 해제", "Disconnect") : L("수집 멈추기", "Stop collecting")} <small><span className="clip">{connectionTitle(d, c, L)}</span></small></h2>
    <p className="re-cap">{action === "delete"
      ? L(`${name} 연동을 해제해 연동하기 전 상태로 돌립니다. 모든 수집을 멈추고 저장한 인증 정보를 지우며, 기존 수집·탐지·감사 기록은 보존합니다. 이 연동으로만 확인하던 발급 목록은 지금 현황의 발급·승인 기록 수에서 빠집니다. 다시 수집하려면 새로 연동해야 합니다.`, `Disconnects ${name} and returns to the state before it was connected: all collection stops and stored credentials are removed, but collection, detection and audit history is kept. Inventory confirmed only through this integration drops out of the current record counts. Reconnect to collect again.`)
      : L(`${name}에서 수집을 멈춥니다. 지금까지 수집한 기록은 남고, 다시 켜면 이어서 수집합니다.`, `Stops collecting from ${name}. Records collected so far are kept, and turning it back on continues collecting.`)}</p>
    {both ? <p className="re-cap">{L("이 연동은 콘텐츠 검사 위치 연동과 계정·발급 목록 연동에 함께 있어 두 곳이 모두 멈춥니다.",
      "This integration is listed under both account and inventory connections and content scan connections: both stop.")}</p> : null}
    <div className="modal-foot">
      <button type="button" className="ghost-btn" onClick={onClose} data-autofocus>{L("취소", "Cancel")}</button>
      <button type="button" className="danger-btn" disabled={busy}
        onClick={async () => { setBusy(true); try { await onConfirm(); } finally { setBusy(false); } }}>{action === "delete" ? L("연동 해제", "Disconnect") : L("멈추기", "Stop")}</button>
    </div>
  </Modal>;
}

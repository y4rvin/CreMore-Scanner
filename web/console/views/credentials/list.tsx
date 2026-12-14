"use client";
import { CREDENTIALS_STORAGE_KEY } from "@/lib/client-config";

/* Summary cards follow the selected issuers. Selecting a card replaces other
 * filters and the search. The applied conditions remain visible as chips.
 * Filters, sorting and open records stay in the URL; view preferences stay local. */

import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";

import { CHECK_BY, type CheckKey, isCheck, stats } from "@/console/checks";
import { reasonText, useApi } from "@/console/data";
import { Ic, type IconName } from "@/console/icons";
import { kindLabel, typeLabel, visLabel } from "@/console/labels";
import { Menu, MenuItem, MenuLabel, MenuSep, useMenu, useToast } from "@/console/layer";
import { issuerName, Logo, placeName, serviceName } from "@/console/logos";
import { exposureCaption, exposureName, LIVE_DLP_REFRESH_MS } from "@/console/slack-presentation";
import { type CredentialRecord, awaitingConfirmation, githubApprovalOnly, hasWrite, inResponseHistory, isRemoved, issuedSources, type Kind, knownNow, lastUseGap, locationCount, locationValues, type SiteScope, NEED_FILTER, NEED_RULES, needUnknownTip, needValues, RECORDS_PATH, type RecordsResponse, recordState, recordStateOrder, SSO_RECORD_TIP, visGroup, worstVis } from "@/console/records";
import type { ViewProps } from "@/console/shell";
import { downloadCsv, fmtDay, fmtDT, groupNum, time } from "@/console/text";
import { useLocale } from "@/components/locale";
import { useL } from "@/console/use-language";
import { useFeatureAction } from "@/console/use-feature-action";
import { Card, cls, EmptyRow, ErrorLine, FilterChip, InfoTip, ListValue, PageHead, Pager, RefreshWarning, RISK_RANK, RiskTag, SearchBox, Tile, Tiles, verifyLabel } from "@/console/ui";
import { ViewSkeleton } from "@/console/page-skeletons";
import { Expiry, VALIDITY_DISPLAY, verificationLabel, VerificationSummary } from "@/console/views/credentials/cells";
import { CredentialDrawer } from "@/console/views/credentials/drawer";
import { IssuedItemModal } from "@/console/views/credentials/issued";
import { responseLabel, ResponseTag } from "@/console/views/credentials/response";
import type { HandlingState } from "@/console/records";

import { SaveViewModal } from "@/console/views/save-view-modal";
import { FILTER_KEYS, type FilterKey, filterQuery, filterValuesFromQuery, hidesFalsePositives, inScope, parseTab, type SavedView, type Tab, valueShape, viewParams } from "./scope";
import { compareListValues, type ListSort, sameSort } from "./list-order";

type SortKey = "name" | "type" | "where" | "risk" | "verify" | "expires" | "status" | "lastUsed" | "created";
type Sort = ListSort<SortKey>;

const COLS: { key: SortKey; size?: "col-sm" | "col-md" }[] = [
  { key: "name" }, { key: "type", size: "col-md" }, { key: "where", size: "col-sm" },
  { key: "risk" }, { key: "verify", size: "col-md" },
  { key: "lastUsed", size: "col-md" }, { key: "expires", size: "col-md" }, { key: "status" },
  // 발급일 열은 발급일로 정렬하는 동안에만 보인다(열 설정에는 넣지 않는다)
  { key: "created", size: "col-sm" },
];
const VERIFY_ORDER: Record<string, number> = { active: 5, unknown: 4, inactive: 3, expired: 2, failed: 1, revoked: 0 };
/** 열 머리의 설명: 무엇을 어떤 기준으로 보이는지 한 줄 */
const COL_TIPS: Partial<Record<SortKey, [string, string]>> = {
  type: ["자격증명 종류입니다. 탐지 규칙과 발급 목록으로 정합니다.", "The credential kind, from detection rules and the issuance inventory."],
  where: ["지금 값이 발견된 서비스입니다. 공개 범위가 공개이면 표시가 붙습니다.", "Services where the value is found now; public locations are marked."],
  risk: ["노출 정도와 악용 가능성으로 정합니다.", "Set from exposure and misuse evidence."],
  verify: ["서비스에 확인한 이 키의 지금 상태입니다.", "The key's current state as checked with its service."],
  expires: ["발급 서비스가 알려 준 만료일입니다. D-n은 남은 날입니다.", "The expiry the issuer reported. D-n is the days left."],
  // 노출이 없으면 칸은 "—"(옆 노출 위치 칸의 "노출 없음"을 되풀이하지 않는다)
  status: ["노출 대응 단계입니다. 노출이 없으면 '—'입니다.", "The exposure response stage; '—' when there is no exposure."],
  created: ["발급 목록에서 확인한 발급일입니다.", "The issue date from the issuance inventory."],
};

const DEFAULT_SORT: Sort[] = [{ key: "risk", dir: "desc" }, { key: "name", dir: "asc" }];
const PAST_SORT: Sort[] = [{ key: "expires", dir: "desc" }];
type SummaryCard = "detected" | "public" | "action" | "unknown" | "token" | "apikey" | "cloud";
const SUMMARY_VIEWS: Record<SummaryCard, Pick<SavedView, "filters" | "tab" | "cat">> = {
  detected: { tab: "exposed", cat: "all", filters: {} },
  public: { tab: "exposed", cat: "all", filters: { vis: ["public"] } },
  action: { tab: "all", cat: "all", filters: { reason: NEED_FILTER.split(",") } },
  unknown: { tab: "all", cat: "all", filters: { reason: ["unknown"] } },
  token: { tab: "all", cat: "token", filters: {} },
  apikey: { tab: "all", cat: "apikey", filters: {} },
  cloud: { tab: "all", cat: "cloud", filters: {} },
};
// 기기별 설정(localStorage) 키
const PREFS = CREDENTIALS_STORAGE_KEY;

/** 기기에 저장한 숨긴 열·보기·페이지 크기, 읽지 못하면 기본값 */
function readPrefs(): { hidden: SortKey[]; views: SavedView[]; size: number } {
  try {
    const value = JSON.parse(window.localStorage.getItem(PREFS) || "{}");
    return {
      hidden: Array.isArray(value.hidden) ? value.hidden.filter((key: string) => COLS.some(col => col.key === key && key !== "name" && key !== "created")) : [],
      views: Array.isArray(value.views) ? value.views.filter((view: SavedView) => view && typeof view.name === "string").slice(0, 30) : [],
      size: [25, 50, 100].includes(value.size) ? value.size : 50,
    };
  } catch {
    return { hidden: [], views: [], size: 50 };
  }
}

function exposureValues(c: CredentialRecord, field: "source_type" | "visibility", site?: SiteScope): string[] {
  const values = new Set(locationValues(c, field, site));
  if (site) return [...values];
  if (locationCount(c, "pending")) values.add("pending");
  if (!values.size) values.add(isRemoved(c) ? "removed" : c.exposed ? "confirming" : "none");
  return [...values];
}

/** 주소의 sort 값(예: "risk:desc,name:asc")을 정렬 기준 3개까지로, 없거나 모두 틀리면 기본 정렬 */
function parseSort(value: string | null, columns: typeof COLS, fallback: Sort[]): Sort[] {
  if (!value) return fallback;
  const out = value.split(",").map(part => part.split(":")).filter(([key, dir]) => columns.some(col => col.key === key) && (dir === "asc" || dir === "desc"))
    .map(([key, dir]) => ({ key: key as SortKey, dir: dir as "asc" | "desc" }));
  return out.length ? out.slice(0, 3) : fallback;
}

/**
 * 자격증명 목록 화면: 노출된 Credential 메뉴는 노출 탭, 그 밖에는 전체 탭으로 연다
 *
 * @param route 현재 주소의 화면과 쿼리 매개변수 (고른 탭·필터를 주소에서 읽는다)
 * @param go 다른 화면으로 이동하는 함수
 * @param setParams 주소의 쿼리 매개변수를 바꾸는 함수 (고른 탭·필터를 주소에 남긴다)
 */
// 거르개에서 한 칸으로 묶는 같은 키의 다른 유형 ID(이름표가 같다 — labels.ts TYPES)
const SAME_TYPE: Record<string, string> = { GOOGLE_API_KEY: "GCP_API_KEY" };
function displayType(c: CredentialRecord): string {
  // GitHub 토큰 중 마스킹된 힌트가 ghp_로 시작할 때만 classic PAT로 분류한다.
  if (c.credential_type === "GITHUB_TOKEN" && c.hint?.startsWith("ghp_")) return "GITHUB_CLASSIC_PAT";
  return SAME_TYPE[c.credential_type] ?? c.credential_type;
}

function matchesTypeAlias(type: string, needle: string): boolean {
  return type === "GITHUB_CLASSIC_PAT" && "personal access token (classic)".includes(needle);
}

export function Credentials({ route, go, setParams }: ViewProps) {
  const L = useL();
  const locale = useLocale();
  const toast = useToast();
  const records = useApi<RecordsResponse>(RECORDS_PATH, { every: LIVE_DLP_REFRESH_MS });
  const engine = useApi<{ detectors: { credential_type: string; name: string }[] }>("detection-engine");
  const orgRules = useApi<{ credential_type: string; name: string }[]>("rules");
  const [prefs, setPrefs] = useState<{ hidden: SortKey[]; views: SavedView[]; size: number }>({ hidden: [], views: [], size: 50 });
  useEffect(() => {
    setPrefs(readPrefs());
    const refresh = (event: StorageEvent) => {
      if (event.storageArea === window.localStorage && (event.key === PREFS || event.key === null)) setPrefs(readPrefs());
    };
    window.addEventListener("storage", refresh);
    return () => window.removeEventListener("storage", refresh);
  }, []);
  const savePrefs = (change: (latest: typeof prefs) => typeof prefs | null) => {
    const next = change(readPrefs());
    if (!next) return false;
    try {
      window.localStorage.setItem(PREFS, JSON.stringify(next));
      setPrefs(next);
      return true;
    } catch {
      toast(L("이 브라우저에 자격증명 보기 설정을 저장하지 못했습니다.", "Could not save credential view settings in this browser."), "bad");
      return false;
    }
  };
  const [saveView, setSaveView] = useState<string | null>(null);
  const [filterKey, setFilterKey] = useState<FilterKey | null>(null);
  const [filterQ, setFilterQ] = useState("");
  const filterMenu = useMenu(), viewsMenu = useMenu(), colsMenu = useMenu(), sortMenu = useMenu();
  const historyMenu = useMenu();
  const returnTo = useRef<ViewProps["route"] | null>(null);
  const viewsButton = useRef<HTMLButtonElement>(null), colsButton = useRef<HTMLButtonElement>(null);

  useFeatureAction({ route, setParams }, Boolean(records.data && !records.error), {
    "saved-views": () => {
      const button = viewsButton.current;
      if (!button) return;
      button.focus({ preventScroll: true });
      colsMenu.close(); viewsMenu.close(); viewsMenu.open(button);
    },
    columns: () => {
      const button = colsButton.current;
      if (!button) return;
      button.focus({ preventScroll: true });
      viewsMenu.close(); colsMenu.close(); colsMenu.open(button);
    },
  });

  const p = route.params;
  const defaultTab: Tab = route.view === "exposed" ? "exposed" : "all";
  const tab = parseTab(p.get("tab"), defaultTab);
  const cat = (["token", "apikey", "cloud", "other"].includes(p.get("cat") ?? "") ? p.get("cat") : "all") as Kind | "all";
  const q = p.get("q") ?? "";
  const check = isCheck(p.get("check")) ? p.get("check") as CheckKey : null;
  // 누적 조치 기록과 만료된 자격증명의 사용 이력은 서로 다른 범위다.
  const responseCheck = check === "response-history" || check === "awaiting-confirmation";
  const responseScope = tab === "history" || tab === "removed" || responseCheck;
  const showPast = p.get("past") === "1" && tab === "all" && !responseScope;
  const showFP = !showPast && p.get("fp") === "1";
  const showSSO = !showPast && p.get("sso") === "1";
  const columns = COLS.filter(col => showPast ? col.key !== "risk" && col.key !== "verify" : col.key !== "lastUsed");
  const initialSort = showPast ? PAST_SORT : DEFAULT_SORT;
  const sort = parseSort(p.get("sort"), columns, initialSort);
  const page = Math.max(0, Number(p.get("page") || 0) || 0);
  const selected = p.get("id");
  const finding = p.get("finding");
  const filters = useMemo(() => {
    const out: Partial<Record<FilterKey, string[]>> = {};
    for (const key of FILTER_KEYS) {
      const value = route.params.get(`f.${key}`);
      // 옛 주소·북마크의 f.vis=org·internal은 비공개로 읽는다(공개 범위를 공개·비공개 둘로 묶음)
      if (value) out[key] = key === "vis" ? [...new Set(filterValuesFromQuery(key, value).map(v => v === "org" || v === "internal" ? "private" : v))]
        : filterValuesFromQuery(key, value);
    }
    return out;
  }, [route.params]);

  // 탐지기와 조직 룰이 자기가 보고하는 유형의 이름을 알려 준다
  const catalog = useMemo(() => new Map([...(engine.data?.detectors ?? []), ...(orgRules.data ?? [])].map(d => [d.credential_type, d.name])), [engine.data, orgRules.data]);
  const all = records.data?.items;
  const typeName = (c: CredentialRecord) => typeLabel(displayType(c), L, catalog);
  const name = (c: CredentialRecord) => c.name || typeName(c);
  // 이름이 없거나 다른 행과 이름이 같으면 그 아래에 발급자·끝 글자(노출만 있으면 첫 노출 위치)를 적어 행을 가른다
  const shownNames = new Map<string, number>();
  for (const c of all ?? []) shownNames.set(name(c), (shownNames.get(name(c)) ?? 0) + 1);
  const caption = (c: CredentialRecord) => {
    if (c.name && (shownNames.get(c.name) ?? 0) < 2) return null;
    const first = c.issued ? undefined : c.exposures.reduce<CredentialRecord["exposures"][number] | undefined>(
      (a, e) => !a || (e.first_seen_at ?? "~") < (a.first_seen_at ?? "~") ? e : a, undefined);
    return [c.issuer?.name, c.name ? c.hint : null, first ? exposureCaption(first, L) : null].filter(Boolean).join(" · ") || null;
  };
  const now = time(records.data?.generated_at) ?? Date.now();
  // 위치 카드에서 선택한 상태를 서비스·공개 범위에 직접 적용한다. 다른 위치의 대기 상태와 섞지 않는다.
  const requestedSite = p.get("site");
  const site: SiteScope | undefined = (filters.where?.length || filters.vis?.length) && (requestedSite === "current" || requestedSite === "pending")
    ? requestedSite : undefined;

  const specialExposure: Record<string, string> = { none: L("노출 없음", "Not exposed"), confirming: L("확인 중", "Confirming"), pending: L("제거 확인 대기", "Removal pending"), removed: L("제거 완료", "Removed") };
  const FDEF: Record<FilterKey, { label: string; icon: IconName; get: (c: CredentialRecord) => string[]; name: (v: string) => string; logo?: boolean }> = {
    provider: { label: L("발급 서비스", "Issuer"), icon: "key", get: c => [c.provider], name: v => issuerName(v, L), logo: true },
    // 같은 키의 두 유형(GOOGLE_API_KEY → GCP_API_KEY, 둘 다 "Google API 키")은 거르개 한 칸으로
    type: { label: L("유형", "Type"), icon: "token", get: c => [displayType(c)], name: v => typeLabel(v, L, catalog) },
    verify: { label: L("활성 여부", "Activity"), icon: "activity", get: c => [githubApprovalOnly(c) ? "sso" : c.verification.issuer_state === "DELETED" ? "deleted" : c.verification.display ?? c.verification.state], name: v => v in VALIDITY_DISPLAY ? L(...VALIDITY_DISPLAY[v as keyof typeof VALIDITY_DISPLAY]) : v === "sso" ? L("SSO 승인 기록", "SSO authorization record") : v === "deleted" ? L("삭제", "Deleted") : verifyLabel(v as never, L) },
    where: { label: L("노출 위치", "Found in"), icon: "scan", get: c => exposureValues(c, "source_type", site),
      // 노출 위치(수집원) 이름은 화면 언어로("S3 호환 저장소"·"올린 파일" — 대시보드·상세와 같은 placeName)
      name: v => specialExposure[v] ?? placeName(v, L), logo: true },
    // 공개 범위는 공개·비공개 둘(조직 전체 공유·그룹 내부는 비공개). 노출 없음·제거 확인 대기 등은 그대로
    vis: { label: L("공개 범위", "Visibility"), icon: "globe", get: c => [...new Set(exposureValues(c, "visibility", site).map(v => specialExposure[v] ? v : visGroup(v)))],
      name: v => specialExposure[v] ?? visLabel(v, L) },
    scope: { label: L("권한", "Permissions"), icon: "lockOpen", get: c => [!c.scopes ? "unknown" : hasWrite(c) ? "write" : "read"],
      name: v => ({ write: L("쓰기·관리", "Write/admin"), read: L("읽기 전용", "Read-only"), unknown: L("미확인", "Unknown") } as Record<string, string>)[v] ?? v },
    risk: { label: L("위험도", "Risk"), icon: "bolt", get: c => [c.risk], name: v => ({ critical: L("심각", "Critical"), high: L("높음", "High"), medium: L("보통", "Medium"), low: L("낮음", "Low"), info: L("정보", "Info"), unknown: L("미확인", "Unknown"), unassessed: L("미확인", "Unknown") } as Record<string, string>)[v] ?? v },
    // 체크박스는 dummy만 선택한다. 예전 링크·저장된 보기의 real 조건도 결과 줄에서 확인하고 해제할 수 있다.
    value: { label: L("예시 값으로 의심되는 항목만 보기", "Show only suspected placeholders"), icon: "flag", get: valueShape,
      name: v => v === "dummy" ? L("예시 값으로 의심되는 항목", "Suspected placeholders") : L("그 밖의 값", "Other values") },
    tag: { label: L("태그", "Tags"), icon: "tag", get: c => c.tags.length ? c.tags.map(t => "tag:" + t) : ["none"], name: v => v === "none" ? L("태그 없음", "No tags") : `#${v.replace(/^tag:/, "")}` },
    status: { label: L("처리 상태", "Status"), icon: "checkCircle", get: c => [recordState(c) ?? "none"], name: v => v === "none" ? L("노출 없음", "Not exposed") : responseLabel(v as HandlingState, L) },
    // 조치 사유: 위 조치 필요 카드와 같은 기준(노출·만료됨·만료 임박·비활성화·휴면, 조치 완료·예외 처리 제외), 판정 못 하면 확인 불가.
    reason: { label: L("조치 사유", "Action reason"), icon: "flag", get: c => needValues(c, now),
      name: v => ({ exposed: L("노출", "Exposure"), expired: L("만료됨", "Expired"), expiry: L("만료 임박", "Expiring soon"), disabled: L("비활성화", "Disabled"), dormant: L("휴면·미사용", "Dormant"), unknown: L("확인 불가", "Unknown"), none: L("해당 없음", "None") } as Record<string, string>)[v] ?? v },
  };

  // 검색, 필터별 개수, 정렬, CSV 모두 같은 범위에서 시작한다.
  // 일반 목록에서 처리 상태를 골라도 만료 후 노출이 없는 행은 포함하지 않는다.
  const base = (all ?? []).filter(c => {
    if (!inScope(c, tab, isRemoved(c))) return false;
    if (responseScope) return !responseCheck || inResponseHistory(c);
    if (githubApprovalOnly(c) || recordState(c) === "FALSE_POSITIVE") return !showPast;
    return showPast ? !knownNow(c, now) : knownNow(c, now);
  });
  const hideFP = hidesFalsePositives(tab, showFP) && !filters.status?.includes("FALSE_POSITIVE");
  const hideSSO = !showSSO && !filters.verify?.includes("sso");
  const inCat = (c: CredentialRecord) => cat === "all" || (c.kind === cat && !githubApprovalOnly(c));
  const needle = q.trim().toLowerCase();
  const matches = (c: CredentialRecord, except?: FilterKey) => {
    // 해당 필터 메뉴에서는 숨긴 항목 수도 보여 줘야 직접 선택할 수 있다.
    if (githubApprovalOnly(c)) {
      if (hideSSO && except !== "verify") return false;
    } else if (recordState(c) === "FALSE_POSITIVE") {
      if (hideFP && except !== "status") return false;
    }
    if (check && (githubApprovalOnly(c) || !CHECK_BY[check].test(c, now))) return false;
    if (needle) {
      const hay = [c.name, c.hint, typeName(c), c.credential_type, serviceName(c.provider), issuerName(c.provider, L), c.issuer?.name, ...c.tags,
        ...[...c.exposures, ...(c.same_key_id ?? []).flatMap(folded => folded.exposures)].map(e => `${e.resource_name} ${e.location} ${exposureName(e)} ${e.author ?? ""} ${e.slack?.author_name ?? ""}`)].filter(Boolean).join(" ").toLowerCase();
      if (!hay.includes(needle) && !matchesTypeAlias(displayType(c), needle)) return false;
    }
    for (const key of FILTER_KEYS) {
      if (key === except) continue;
      const chosen = filters[key];
      if (chosen?.length && !FDEF[key].get(c).some(value => chosen.includes(value))
          && !(key === "verify" && !githubApprovalOnly(c) && chosen.includes(c.verification.state))
          && !(key === "tag" && chosen.some(value => value !== "none" && !value.startsWith("tag:") && c.tags.includes(value)))) return false;
    }
    return true;
  };
  const sortValue = (c: CredentialRecord, key: SortKey): number | string | null => {
    switch (key) {
      case "name": return name(c).toLowerCase();
      case "type": return typeName(c);
      case "where": return locationCount(c, site);
      case "risk": return RISK_RANK[c.risk];
      case "verify": return VERIFY_ORDER[githubApprovalOnly(c) ? "unknown" : c.verification.state] ?? 0;
      case "expires": return c.expiry === "date" ? time(c.expires_at) : null;
      case "status": return recordStateOrder(c);
      case "lastUsed": return time(c.last_used?.at);
      case "created": return time(c.created_at);
    }
  };
  const rows = base.filter(inCat).filter(c => matches(c)).sort((a, b) => {
    for (const s of sort) {
      const order = compareListValues(sortValue(a, s.key), sortValue(b, s.key), s.dir);
      if (order) return order;
    }
    return 0;
  });
  const pages = Math.max(1, Math.ceil(rows.length / prefs.size));
  const shown = rows.slice(Math.min(page, pages - 1) * prefs.size, (Math.min(page, pages - 1) + 1) * prefs.size);

  const set = (changes: Record<string, string | null>) => {
    const hasLocation = ["f.where", "f.vis"].some(key => key in changes ? changes[key] : p.get(key));
    setParams({ page: null, "f.owner": null, ...changes, ...(!hasLocation && requestedSite ? { site: null } : {}) });
  };
  const toggleFilter = (key: FilterKey, value: string) => {
    const current = filters[key] ?? [];
    const next = current.includes(value) ? current.filter(v => v !== value) : [...current, value];
    set({ [`f.${key}`]: filterQuery(key, next) });
  };
  // 사용 이력에서는 검색·필터만 풀고 이력 목록에 머무른다.
  const clearFilters = () => set({ ...Object.fromEntries(FILTER_KEYS.map(key => [`f.${key}`, null])), check: null, q: null, cat: null,
    tab: defaultTab === "all" ? null : "all", fp: null, sso: null, past: showPast ? "1" : null });
  const applySummary = (key: SummaryCard) => {
    filterMenu.close(); setFilterKey(null); setFilterQ("");
    const view = SUMMARY_VIEWS[key];
    set(viewParams({ name: "", ...view, filters: { ...view.filters, provider: filters.provider }, check: null, q: "" }, defaultTab));
  };
  const summaryActive = (key: SummaryCard) => {
    const view = SUMMARY_VIEWS[key];
    return !q && !check && !showFP && !showSSO && !showPast && !site && tab === view.tab && cat === view.cat && FILTER_KEYS.every(field => {
      if (field === "provider") return true;
      const current = filters[field] ?? [], expected = view.filters[field] ?? [];
      return current.length === expected.length && expected.every(value => current.includes(value));
    });
  };
  const openPast = () => {
    historyMenu.close();
    returnTo.current = route;
    go("inventory", { past: "1", "f.provider": filterQuery("provider", filters.provider) });
  };
  const backToList = () => {
    const previous = returnTo.current;
    go(previous?.view ?? "inventory", previous ? Object.fromEntries(previous.params) : undefined);
  };
  const applyView = (view: SavedView) => {
    if (view.past && !showPast) returnTo.current = route;
    set({ ...viewParams(view, defaultTab), ...(Boolean(view.past) !== showPast ? { sort: null } : {}) });
    toast(L("보기를 적용했습니다.", "View applied."));
  };
  const onSort = (key: SortKey) => {
    const first = key === "name" || key === "type" ? "asc" : "desc";
    // 사용 이력의 기본 만료일 순서는 다른 열을 처음 고르면 그 열로 대체한다.
    const next = showPast && defaultOrder && key !== "expires" ? [] : [...sort];
    const index = next.findIndex(s => s.key === key);
    if (index < 0) { next.push({ key, dir: first }); if (next.length > 3) next.shift(); }
    else if (next[index].dir === first) next[index] = { key, dir: first === "asc" ? "desc" : "asc" };
    else next.splice(index, 1);
    set({ sort: next.length ? next.map(s => `${s.key}:${s.dir}`).join(",") : null });
  };
  const partialExport = Boolean(records.error || !records.data?.complete);
  const exportCsv = () => {
    const header = [L("이름", "Name"), L("유형", "Type"), L("발급 서비스", "Issuer"), L("가린 식별자", "Masked identifier"), L("담당자", "Owner"), L("소유 계정", "Owning account"),
      L("위험", "Risk"), L("활성 여부", "Activity"), L("처리 상태", "Status"), ...(showPast ? [L("마지막 사용", "Last used")] : []), L("만료", "Expires"), L("노출 위치 수", "Locations"), L("처음 발견", "First found"), L("발급일", "Issued")];
    const lines = rows.map(c => [name(c), githubApprovalOnly(c) ? `${typeName(c)} · ${L("SSO 승인 목록에서만 찾음", "Found only in the SSO authorization list")}` : typeName(c), serviceName(c.provider), c.hint,
      c.owner?.name ?? c.owner?.team, c.issuer?.name, githubApprovalOnly(c) ? "info" : c.risk,
      githubApprovalOnly(c) ? L("개별 토큰 상태 미확인", "Individual token status unverified") : verificationLabel(c.verification, L),
      FDEF.status.name(FDEF.status.get(c)[0]), ...(showPast ? [c.last_used?.at] : []), githubApprovalOnly(c) ? L("개별 토큰 만료 미확인", "Individual token expiry unverified") : c.expires_at ?? c.expiry,
      locationCount(c), c.first_seen_at, c.created_at]);
    downloadCsv(`cremore-credentials-${showPast ? "history-" : ""}${new Date().toISOString().slice(0, 10)}${partialExport ? "-partial" : ""}.csv`, [header, ...lines]);
    toast(partialExport ? L("확인된 일부 기록을 CSV로 내려받았습니다.", "Downloaded partial results as CSV.") : L(`${rows.length}건을 CSV로 내려받았습니다.`, `Downloaded ${rows.length} rows as CSV.`));
  };

  const historyTitle = L("과거 자격증명 사용 이력", "Past credential usage history");
  const title = showPast ? historyTitle : L("자격증명 목록", "Credential inventory");
  // 링크(검색)로 연 발급 항목은 목록을 불러왔는지와 상관없이 따로 읽는다
  const entity = p.get("entity");
  const issued = entity ? <IssuedItemModal key={entity} entityId={entity} onClose={() => setParams({ entity: null })} /> : null;
  if (!all && records.loading) return <><PageHead title={title} /><ViewSkeleton view={route.view} />{issued}</>;
  if (!all) return <><PageHead title={title} /><ErrorLine onRetry={records.reload}>{reasonText(records.error, L)}</ErrorLine>{issued}</>;

  const selectedProviders = filters.provider ?? [];
  const inProvider = (c: CredentialRecord) => !selectedProviders.length || selectedProviders.includes(c.provider);
  const scoped = selectedProviders.length ? all.filter(inProvider) : all;
  const scopedBase = showPast || responseScope ? base.filter(inProvider) : [];
  const total = stats(scoped, now);
  const currentList = !showPast && !responseScope;
  const ssoCount = scoped.length - total.total;
  const ssoHidden = currentList && hideSSO ? ssoCount : 0;
  const fpCount = responseScope ? scopedBase.filter(c => recordState(c) === "FALSE_POSITIVE").length : total.fp;
  const fpHidden = !showPast && hideFP ? fpCount : 0;
  // ‘탐지된 자격증명’도 현재 목록이 기준이다. 별도로 연 이력은 그 이력의 건수만 표시한다.
  const listTotal = currentList
    ? total.known + (hideSSO ? 0 : ssoCount) + (hideFP ? 0 : total.fp)
    : scopedBase.length - fpHidden;
  const currentOnly = currentList && listTotal === total.known;
  const countLabel = currentOnly ? L(`${groupNum(listTotal)}개`, groupNum(listTotal))
    : L(`${groupNum(listTotal)}건`, `${groupNum(listTotal)} record${listTotal === 1 ? "" : "s"}`);
  // 종류 칸 비율의 분모는 전체 자격증명 카드(지금 파악된 것)
  const shareBase = total.known;
  const share = (n: number) => shareBase ? Math.round(n / shareBase * 100) : 0;
  const publicShare = total.exposed ? Math.round(total.public / total.exposed * 100) : 0;
  const activeFilters = FILTER_KEYS.filter(key => filters[key]?.length);
  // 기본 제외 조건을 해제한 경우도 '모두 해제'로 되돌릴 수 있게 센다
  const nFilters = activeFilters.length + [check, site, showFP, showSSO, tab !== "all", cat !== "all"].filter(Boolean).length;
  const scopeName: Record<Tab, string> = { exposed: L("노출된 자격증명", "Exposed credentials"), removed: L("제거 확인", "Removal confirmed"), history: L("노출 이력 있음", "Has exposure history"), all: "" };
  const colLabel: Record<SortKey, string> = { name: L("자격증명", "Credential"), type: L("유형", "Type"), where: L("노출 위치", "Found in"),
    risk: L("위험도", "Risk"), verify: L("활성 여부", "Activity"), lastUsed: L("마지막 사용", "Last used"), expires: showPast ? L("만료일", "Expiry date") : L("만료", "Expires"), status: L("처리 상태", "Status"), created: L("발급일", "Issued") };
  const byCreated = sort.find(item => item.key === "created");
  const defaultOrder = sameSort(sort, initialSort);
  const issuedOrder = sort.length === 1 ? byCreated?.dir : undefined;
  // 노출 여부 정렬: 노출된 곳 수로 먼저, 같으면 위험도 높은 순
  const exposedOrder = sort.length === 2 && sort[0].key === "where" && sort[1].key === "risk" && sort[1].dir === "desc" ? sort[0].dir : undefined;
  const cols = columns.filter(col => col.key === "created" ? Boolean(byCreated) : !prefs.hidden.includes(col.key));
  const open = selected ? all.find(c => c.id === selected) ?? all.find(c => issuedSources(c).some(source =>
    source.provider === "github" && (source.object_id.startsWith("fgpat:") || source.object_id.startsWith("inventory:fine_grained_pat:"))
    && selected === `issued:${source.entity_id}`)) : finding ? all.find(c => c.finding_id === finding) : null;
  // 줄을 누르면 그 자리에서 상세를 연다. 상세가 열린 채 다른 자격증명을 누르면 보던 탭을 그대로 둔다
  const openRecord = (id: string, remed = false) => setParams({ id, finding: null,
    ...(remed || check === "awaiting-confirmation" ? { dtab: "remed" } : open ? {} : { dtab: null }) });

  const filterValues = (key: FilterKey) => {
    const counted = new Map<string, number>();
    for (const c of base.filter(inCat).filter(c => matches(c, key))) for (const v of FDEF[key].get(c)) counted.set(v, (counted.get(v) ?? 0) + 1);
    for (const c of base.filter(inCat)) for (const v of FDEF[key].get(c)) if (!counted.has(v)) counted.set(v, 0);
    // 조치 대상 카드의 사유는 0건이어도 해제한 뒤 다시 선택할 수 있게 둔다.
    if (key === "status" || key === "reason") {
      const values = key === "reason" ? NEED_FILTER.split(",") : filters.status ?? [];
      for (const value of values) if (!counted.has(value)) counted.set(value, 0);
    }
    const term = filterQ.trim().toLowerCase();
    return Array.from(counted).filter(([v]) => !term || FDEF[key].name(v).toLowerCase().includes(term)
      || (key === "type" && matchesTypeAlias(v, term))).sort((a, b) => b[1] - a[1]);
  };

  const cell = (c: CredentialRecord, key: SortKey): ReactNode => {
    switch (key) {
      case "name": {
        const sub = caption(c);
        return <td key={key}><div className="cred-cell"><Logo id={c.provider} size={28} />
          {/* 이름이 없으면 유형 이름(옆 유형 칸과 같은 말) 대신 가린 식별자를 이름 자리에 — "GitHub 토큰 / GitHub 토큰"이 줄마다 겹쳤다 */}
          <div className="cred-text"><ListValue className={cls("cred-name", !c.name && c.hint && "mono")} detail={!c.name && c.hint ? typeName(c) : c.hint ?? c.issued?.object_id}>{!c.name && c.hint ? c.hint : name(c)}</ListValue>
            {sub ? <span className="cred-hint subtle small" data-tip={sub}>{sub}</span> : null}
          </div></div></td>;
      }
      case "type": return <td key={key} className="col-md"><span className="cell-1" data-tip={typeName(c)}>{typeName(c)}</span></td>;
      case "where": {
        const current = c.exposures.filter(e => e.current);
        const active = locationCount(c), pending = locationCount(c, "pending");
        return <td key={key} className="col-sm">{active
        ? <span className="where-cell" data-tip={current.filter(e => e.source_type === "slack").slice(0, 2).map(e =>
          `${exposureName(e)} · ${L("작성자", "Author")} ${e.slack?.author_name || e.author || L("미확인", "Unknown")}`).join("\n") || undefined}>{(() => {
            // 출처가 4곳을 넘으면 3개만 그리고 나머지는 +N(이름은 풍선) — 124px 칸에 로고 4개·곳 수·공개 꼬리표가 한 줄로 들어가지 않아 옆 위험도 칸을 덮었다
            const kinds = locationValues(c, "source_type", "current"), shown = kinds.length > 4 ? kinds.slice(0, 3) : kinds;
            return <span className="where-logos">{shown.map(w => <Logo key={w} id={w} size={24} />)}
              {kinds.length > shown.length ? <span className="where-more" data-tip={kinds.slice(shown.length).map(w => serviceName(w)).join(", ")}>+{kinds.length - shown.length}</span> : null}</span>;
          })()}
          {/* 로고만 있던 칸에 곳 수를 붙여 "제거 완료"·"노출 없음" 줄과 같은 글자 모양으로. 자리가 없으면 곳 수·꼬리표가 다음 줄로 */}
          <span className="where-meta"><span className="where-n">{L(`${pending ? "현재 " : ""}${groupNum(active)}곳`, `${groupNum(active)} ${active === 1 ? "place" : "places"}`)}</span>
          {worstVis(c) === "public" ? <span className="vis vis-public">{visLabel("public", L)}</span> : null}</span></span>
        // 열 이름이 ‘노출 위치’라 칸에는 짧은 말만 두고 긴 설명은 풍선으로 보인다
        : pending ? <span className="where-n">{L("현재 0곳", "0 current")}</span>
          : isRemoved(c) ? <span className="subtle cell-1">{L("제거 완료", "Removed")}</span>
            : c.exposed ? <span className="subtle cell-1" data-tip={L("노출은 확인됐지만 위치를 아직 확인하지 못했습니다.", "Exposed, but its locations are not confirmed yet.")}>{L("확인 중", "Confirming")}</span>
              : <span className="subtle cell-1">{L("노출 없음", "Not exposed")}</span>}
        {pending > 0 && <div className="subtle small cell-wrap" data-tip={locationValues(c, "source_type", "pending").map(w => placeName(w, L)).join(", ")}>
          {L(`제거 확인 대기 ${groupNum(pending)}곳`, `${groupNum(pending)} pending removal`)}</div>}</td>;
      }
      case "risk": return <td key={key}><RiskTag level={githubApprovalOnly(c) ? "info" : c.risk} /></td>;
      case "verify": return <td key={key} className="col-md"><VerificationSummary c={c} compact /></td>;
      case "lastUsed": {
        const at = c.last_used?.at;
        return <td key={key}>{at && time(at) !== null
          ? <span className="num">{/^\d{4}-\d{2}-\d{2}$/.test(at) ? fmtDay(at, locale) : fmtDT(at, locale)}</span>
          : <span className="subtle" data-tip={lastUseGap(c, L) ?? undefined}>{L("미확인", "Unknown")}</span>}</td>;
      }
      case "expires": {
        const expires = time(c.expires_at), verified = time(c.verification.at);
        const activeAfterExpiry = c.verification.state === "active" && expires !== null && verified !== null && verified > expires;
        return <td key={key} className={showPast ? undefined : "col-md"}>{showPast
        ? <><span className="num" data-tip={c.expires_at?.includes("T") ? fmtDT(c.expires_at, locale) : undefined}>
          {expires === null ? L("미확인", "Unknown") : fmtDay(c.expires_at, locale)}</span>
          {activeAfterExpiry && <div className="history-active" data-tip={fmtDT(c.verification.at, locale)}>
            <Ic name="alert" size={13} />{L("만료 후 활성 확인", "Active after expiry")}</div>}</>
        : <Expiry c={c} compact now={now} />}</td>;
      }
      // 노출이 없으면 처리할 것이 없다: 옆 노출 위치 열의 "노출 없음"을 되풀이하지 않고 "—"
      case "status": return <td key={key} className={showPast ? "history-status" : undefined}>{c.exposed || c.exception ? <ResponseTag c={c} /> : <span className="subtle" data-tip={L("노출 없음", "Not exposed")}>—</span>}
        {awaitingConfirmation(c, now) ? <button type="button" className="link-btn cred-awaiting"
          onClick={event => { event.stopPropagation(); openRecord(c.id, true); }}>
          {CHECK_BY["awaiting-confirmation"].title(L)}<Ic name="right" size={12} />
        </button> : null}</td>;
      case "created": return <td key={key} className="col-sm">{c.created_at ? <span className="num" data-tip={fmtDT(c.created_at, locale)}>{fmtDay(c.created_at, locale)}</span>
        : <span className="subtle" data-tip={L("발급 목록에 없어 발급일을 모릅니다.", "Not in an issuance inventory, so the issue date is unknown.")}>—</span>}</td>;
    }
  };

  return <>
    <PageHead title={title} meta={responseScope ? L(`노출 이력 ${countLabel}`, `Exposure history · ${countLabel}`) : countLabel}>
      <div className="topbar-right">
        {showPast ? <button type="button" className="ghost-btn" onClick={backToList}>
          <Ic name="left" size={15} />{L("목록으로 돌아가기", "Back to list")}
        </button> : <button type="button" className="icon-btn bordered cred-more" aria-haspopup="menu" aria-expanded={Boolean(historyMenu.anchor)}
          aria-label={L("더보기", "More")} data-tip={L("더보기", "More")} onClick={event => historyMenu.open(event.currentTarget)}>
          <Ic name="dots" size={19} />
        </button>}
      </div>
    </PageHead>
    {historyMenu.anchor ? <Menu anchor={historyMenu.anchor} onClose={historyMenu.close} restore={historyMenu.opener} label={L("더보기", "More")}>
      <MenuItem icon="history" onSelect={openPast}>{historyTitle}</MenuItem>
    </Menu> : null}
    <RefreshWarning {...records} />
    {selectedProviders.length > 0 && <div className="issuer-scope">
      <span>{L("발급 서비스", "Issuer")}</span>
      {selectedProviders.map(provider => <span className="applied-chip" key={provider}>
        <Logo id={provider} size={16} fallback="generic" />{issuerName(provider, L)}
        <button type="button" aria-label={L(`${issuerName(provider, L)} 필터 해제`, `Clear ${issuerName(provider, L)}`)} onClick={() => toggleFilter("provider", provider)}><Ic name="close" size={13} /></button>
      </span>)}
    </div>}
    {/* 요약 카드는 현재 자격증명만 집계하므로 과거 사용 이력에서는 숨긴다. */}
    {!showPast ? <Tiles className="cred-tiles">
      {/* 전체는 지금 파악된 수라 누르는 필터 없이 둔다. 나머지 칸은 누르면 그 보기로 거른다 */}
      <Tile className="tile-static" icon="grid" tone="gray" label={L("전체 자격증명", "All credentials")} value={total.known}
        sub={L(`기타 ${groupNum(total.other)}개 포함`, `Includes ${groupNum(total.other)} ${total.other === 1 ? "other" : "others"}`)}
        subTip={L("액세스 토큰, API 키, 클라우드 키 외의 자격증명입니다.", "This includes credentials other than access tokens, API keys and cloud keys.")}
        tip={L("현재 파악하고 있는 자격증명 수입니다.\n중복과 오탐은 제외합니다.", "This is the current credential count.\nIt excludes duplicates and false positives.")} />
      <span className="tiles-sep" aria-hidden="true" />
      <Tile onClick={() => applySummary("token")} pressed={summaryActive("token")} icon="token" tone="violet" label={kindLabel("token", L)} value={total.token} sub={L(`전체의 ${share(total.token)}%`, `${share(total.token)}% of all`)} tip={L("PAT·봇 토큰처럼 API를 부르는 토큰입니다.", "Tokens that call APIs, such as PATs and bot tokens.")} />
      <Tile onClick={() => applySummary("apikey")} pressed={summaryActive("apikey")} icon="api" tone="amber" label={kindLabel("apikey", L)} value={total.apikey} sub={L(`전체의 ${share(total.apikey)}%`, `${share(total.apikey)}% of all`)} tip={L("서비스가 발급한 API 키입니다.", "API keys issued by services.")} />
      <Tile onClick={() => applySummary("cloud")} pressed={summaryActive("cloud")} icon="cloud" tone="teal" label={kindLabel("cloud", L)} value={total.cloud} sub={L(`전체의 ${share(total.cloud)}%`, `${share(total.cloud)}% of all`)} tip={L("AWS access key 같은 클라우드 키입니다.", "Cloud keys such as AWS access keys.")} />
      <span className="tiles-sep" aria-hidden="true" />
      <Tile onClick={() => applySummary("detected")} pressed={summaryActive("detected")} icon="key" tone="blue" label={L("탐지된 자격증명", "Detected credentials")} value={total.exposed}
        tip={L("검사한 위치에서 값이 발견돼 지금 노출 중인 자격증명입니다(오탐·제거 확인 제외).", "Credentials whose value was found in a scanned location and is still there (false positives and confirmed removals excluded).")} />
      <Tile onClick={() => applySummary("public")} pressed={summaryActive("public")} icon="alert" tone="red" label={L("공개 노출", "Public exposure")} value={total.public}
        sub={total.pendingPublic ? L(`제거 확인 대기 ${total.pendingPublic}개 포함`, `Includes ${total.pendingPublic} pending removal`) : L(`탐지의 ${publicShare}%`, `${publicShare}% of detected`)}
        tip={L("누구나 볼 수 있는 위치(공개 저장소·공개 버킷 등)에 지금 남아 있는 자격증명입니다.", "Credentials still in a place anyone can see, such as a public repository or bucket.")} />
      <Tile onClick={() => applySummary("action")} pressed={summaryActive("action")} icon="flag" tone={total.need ? "amber" : "gray"} label={L("조치 필요 자격증명", "Credentials needing action")} value={total.need}
        sub={L(`확인 불가 ${groupNum(total.needUnknown)}개`, `Unknown ${groupNum(total.needUnknown)}`)}
        onSubClick={() => applySummary("unknown")} subPressed={summaryActive("unknown")}
        tip={NEED_RULES(L)} subTip={needUnknownTip(total.needUnknown, L)} />
    </Tiles> : null}
    <Card className={cls("list-card", showPast && "cred-history")}>
      <div className="list-tools">
        <SearchBox id="cred-search" value={q} onChange={value => set({ q: value || null })} label={L("자격증명 검색", "Search credentials")}
          placeholder={L("이름·식별자·노출 위치·작성자로 검색", "Search by name, identifier, location or author")} />
        <label className="check-line cred-placeholder-filter">
          <input type="checkbox" checked={filters.value?.includes("dummy") ?? false}
            onChange={event => set({ "f.value": event.currentTarget.checked ? "dummy" : null })} />
          {FDEF.value.label}
        </label>
        <div className="tool-btns">
          {/* 정렬은 필터가 아니라 도구 줄에 둔다(필터 칩 줄 끝에 두면 1512px에서 혼자 둘째 줄로 넘어갔다) */}
          <FilterChip icon="clock" label={issuedOrder ? (issuedOrder === "desc" ? L("발급일 최신순", "Issued · newest") : L("발급일 오래된순", "Issued · oldest"))
            : exposedOrder ? (exposedOrder === "desc" ? L("노출된 것 먼저", "Exposed first") : L("노출 없는 것 먼저", "Not exposed first")) : L("정렬", "Sort")} count={defaultOrder ? 0 : sort.length}
            onOpen={anchor => sortMenu.open(anchor)} onClear={() => set({ sort: null })} />
          <button type="button" ref={viewsButton} className="ghost-btn" onClick={event => viewsMenu.open(event.currentTarget)}><Ic name="star" size={15} /><span className="clip">{L("저장된 보기", "Saved views")}</span></button>
          <button type="button" ref={colsButton} className="icon-btn bordered" aria-label={L("열 설정", "Columns")} data-tip={L("열 설정", "Columns")} onClick={event => colsMenu.open(event.currentTarget)}><Ic name="columns" size={17} /></button>
          <button type="button" className="icon-btn bordered" aria-label={L("내보내기", "Export")} data-tip={partialExport ? L("확인된 일부 기록만 CSV로 내보내기", "Export partial results to CSV") : L("CSV 내보내기", "Export CSV")} onClick={exportCsv} disabled={!rows.length}><Ic name="download" size={17} /></button>
        </div>
      </div>
      {/* ‘모두 해제’는 필터 줄을 밀지 않도록 적용한 조건 옆에 둔다. */}
      <div className="chips-row" role="group" aria-label={L("필터", "Filters")}>
        <span className="chips-lead" aria-hidden="true"><Ic name="filter" size={15} />{L("필터", "Filters")}</span>
        {FILTER_KEYS.map(key => {
          if (key === "value") return null;
          const n = filters[key]?.length ?? 0;
          return <FilterChip key={key} icon={FDEF[key].icon} label={FDEF[key].label} count={n}
            onOpen={anchor => { setFilterKey(key); setFilterQ(""); filterMenu.open(anchor); }} onClear={() => set({ [`f.${key}`]: null })} />;
        })}
      </div>
      {/* 결과 줄: 늘 보인다. 범위 · 분류 · 필터 · 점검 · 검색 조건은 칩으로, ×로 푼다 */}
      <div className="applied">
        <span className="result-count v7-rc" aria-live="polite">
          {rows.length !== listTotal && <span className="v7-rc-of">{currentOnly
            ? L(`현재 ${groupNum(listTotal)}개 중 `, `Of ${groupNum(listTotal)} current credentials, `)
            : L(`${groupNum(listTotal)}건 중 `, `Of ${groupNum(listTotal)} records, `)}</span>}
          <b className="num">{groupNum(rows.length)}</b>{L(currentOnly ? "개 표시" : "건 표시", " shown")}
        </span>
        {tab !== "all" ? <span className="applied-chip"><span className="clip">{scopeName[tab]}</span>
          <button type="button" onClick={() => set({ tab: defaultTab === "all" ? null : "all", fp: null })} aria-label={L("조건 해제", "Clear condition")}><Ic name="close" size={13} /></button></span> : null}
        {cat !== "all" ? <span className="applied-chip"><span className="clip">{L("분류: ", "Category: ")}{kindLabel(cat, L)}</span>
          <button type="button" onClick={() => set({ cat: null })} aria-label={L("분류 조건 해제", "Clear category")}><Ic name="close" size={13} /></button></span> : null}
        {fpHidden ? <span className="applied-chip"><span className="clip">{L(`오탐 ${groupNum(fpHidden)}건 제외`, `${groupNum(fpHidden)} false positive${fpHidden === 1 ? "" : "s"} hidden`)}</span>
          <button type="button" onClick={() => set({ fp: "1" })} aria-label={L("오탐 제외 해제", "Show false positives")}><Ic name="close" size={13} /></button></span> : null}
        {ssoHidden ? <span className="applied-chip" data-tip={SSO_RECORD_TIP(L)}>
          <span className="clip">{L(`SSO 승인 기록 ${ssoHidden}건 제외`, `${ssoHidden} SSO authorization records hidden`)}</span>
          <button type="button" onClick={() => set({ sso: "1" })} aria-label={L("SSO 승인 기록 제외 해제", "Show SSO authorization records")}><Ic name="close" size={13} /></button></span> : null}
        {check ? <span className="applied-chip"><span className="clip">{!responseCheck && L("점검 항목: ", "Check: ")}{CHECK_BY[check].title(L)}</span>
          <button type="button" onClick={() => set({ check: null })} aria-label={check === "response-history" ? L("노출 이력 조건 해제", "Clear exposure history filter") : check === "awaiting-confirmation" ? L("필터 해제", "Clear filter") : L("점검 항목 필터 해제", "Clear check filter")}><Ic name="close" size={13} /></button></span> : null}
        {site && <span className="applied-chip"><span className="clip">{site === "pending" ? L("제거 확인 대기", "Removal pending") : L("현재 위치", "Current locations")}</span>
          <button type="button" onClick={() => set({ site: null })} aria-label={L("위치 상태 해제", "Clear location status")}><Ic name="close" size={13} /></button></span>}
        {activeFilters.map(key => <span className="applied-chip" key={key}>
          <span className="clip">{key !== "value" && `${FDEF[key].label}: `}{filters[key]!.map(v => FDEF[key].name(v)).join(", ")}</span>
          <button type="button" onClick={() => set({ [`f.${key}`]: null })} aria-label={L("필터 해제", "Clear filter")}><Ic name="close" size={13} /></button></span>)}
        {q ? <span className="applied-chip"><span className="clip">{L("검색: ", "Search: ")}{q}</span>
          <button type="button" onClick={() => set({ q: null })} aria-label={L("검색 지우기", "Clear search")}><Ic name="close" size={13} /></button></span> : null}
        {nFilters || q ? <>
          <button type="button" className="link-btn" onClick={() => setSaveView(check ? CHECK_BY[check].title(L) : L("새 보기", "New view"))}>{L("보기로 저장", "Save as view")}</button>
          <button type="button" className="link-btn chips-clear" onClick={clearFilters}>
            <Ic name="xCircle" size={15} />{L("모두 해제", "Clear all")}<span className="filter-count">{nFilters + (q ? 1 : 0)}</span></button>
        </> : null}
      </div>
      <div className="table-wrap" id="list-scroll">
        <table className="tbl">
          <thead><tr>{cols.map(col => {
            const index = sort.findIndex(s => s.key === col.key);
            return <th key={col.key} className={cls(col.size, `lc-${col.key}`)} aria-sort={index === 0 ? (sort[0].dir === "asc" ? "ascending" : "descending") : undefined}>
              <span className="th-in"><button type="button" onClick={() => onSort(col.key)}>{colLabel[col.key]}
                {index >= 0 ? <><Ic name={sort[index].dir === "asc" ? "up" : "down"} size={13} /><sup data-tip={L(`정렬 ${index + 1}순위`, `Sort priority ${index + 1}`)}>{index + 1}</sup></> : null}</button>
                {COL_TIPS[col.key] && !(showPast && col.key === "expires") ? <InfoTip text={L(...COL_TIPS[col.key]!)} /> : null}</span>
            </th>;
          })}</tr></thead>
          <tbody>
            {shown.map(c => <tr key={c.id} tabIndex={0} aria-selected={open?.id === c.id}
              onClick={() => openRecord(c.id)} onKeyDown={event => { if (event.target === event.currentTarget && event.key === "Enter") openRecord(c.id); }}>
              {cols.map(col => cell(c, col.key))}
            </tr>)}
            {!shown.length ? <EmptyRow colSpan={cols.length}>{showPast && !listTotal ? L("과거 자격증명 사용 이력이 없습니다.", "No past credential usage history.") : all.length ? L("조건에 맞는 자격증명이 없습니다. 필터를 줄여 보세요.", "No credentials match. Try removing some filters.") : L("아직 수집된 자격증명이 없습니다.", "No credentials collected yet.")}</EmptyRow> : null}
          </tbody>
        </table>
      </div>
      <Pager page={Math.min(page, pages - 1)} pages={pages} size={prefs.size} total={rows.length} onPage={next => setParams({ page: next ? String(next) : null })}
        onSize={size => { savePrefs(latest => ({ ...latest, size })); setParams({ page: null }); }} />
    </Card>

    {filterMenu.anchor && filterKey ? <Menu anchor={filterMenu.anchor} onClose={filterMenu.close} restore={filterMenu.opener} label={FDEF[filterKey].label}>
      <label className="menu-search"><Ic name="search" size={15} /><span className="sr">{L("검색", "Search")}</span>
        <input value={filterQ} onChange={event => setFilterQ(event.target.value)} placeholder={L("검색", "Search")} /></label>
      {filterValues(filterKey).map(([value, count]) => <MenuItem key={value} checked={(filters[filterKey] ?? []).includes(value)} end={<span className="num">{count}</span>}
        onSelect={() => toggleFilter(filterKey, value)}>
        {FDEF[filterKey].logo && !specialExposure[value] ? <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}><Logo id={value} size={20} />{FDEF[filterKey].name(value)}</span> : FDEF[filterKey].name(value)}
      </MenuItem>)}
      {filters[filterKey]?.length ? <><MenuSep /><MenuItem className="pri" onSelect={() => { set({ [`f.${filterKey}`]: null }); filterMenu.close(); }}>{L("선택 해제", "Clear selection")}</MenuItem></> : null}
    </Menu> : null}

    {viewsMenu.anchor ? <Menu anchor={viewsMenu.anchor} onClose={viewsMenu.close} restore={viewsMenu.opener} label={L("저장된 보기", "Saved views")}>
      <MenuLabel>{L("기본 보기", "Default views")}</MenuLabel>
      <MenuItem icon="star" onSelect={() => { viewsMenu.close(); applyView({ name: "", filters: {}, check: null, q: "", tab: defaultTab, cat: "all" }); }}>{L("기본 보기", "Default")}</MenuItem>
      <MenuItem icon="star" onSelect={() => { viewsMenu.close(); applyView({ name: "", filters: { vis: ["public"] }, check: "active", q: "", tab: "exposed", cat: "all" }); }}>{L("공개 노출 · 활성", "Public · active")}</MenuItem>
      <MenuSep /><MenuLabel>{L("저장한 보기", "Saved views")}</MenuLabel>
      {prefs.views.length ? prefs.views.map((view, index) => {
        const named = prefs.views.filter(other => other.name === view.name).length > 1;
        const number = prefs.views.slice(0, index + 1).filter(other => other.name === view.name).length;
        const label = named ? `${view.name} (${number})` : view.name;
        return <div key={`${view.name}:${index}`} role="presentation">
          <MenuItem icon="star" onSelect={() => { viewsMenu.close(); applyView(view); }}>{label}</MenuItem>
          <MenuItem icon="close" onSelect={() => {
            if (savePrefs(latest => {
              const target = latest.views.findIndex(candidate => JSON.stringify(candidate) === JSON.stringify(view));
              return target < 0 ? null : { ...latest, views: latest.views.filter((_, i) => i !== target) };
            })) viewsMenu.close();
          }}>{L(`‘${label}’ 보기 삭제`, `Delete ‘${label}’`)}</MenuItem>
        </div>;
      })
        : <div className="menu-item" aria-disabled="true"><span className="mi-text">{L("아직 없습니다. 필터를 고르고 '보기로 저장'을 누르세요.", "None yet. Pick filters and click Save as view.")}</span></div>}
    </Menu> : null}

    {sortMenu.anchor ? <Menu anchor={sortMenu.anchor} onClose={sortMenu.close} restore={sortMenu.opener} label={L("정렬", "Sort")}>
      <MenuItem checked={defaultOrder} onSelect={() => { set({ sort: null }); sortMenu.close(); }}>{showPast ? L("기본 · 만료일 최신순", "Default · latest expiry first") : L("기본 · 위험도 높은 순", "Default · highest risk first")}</MenuItem>
      <MenuItem checked={issuedOrder === "desc"} onSelect={() => { set({ sort: "created:desc" }); sortMenu.close(); }}>{L("발급일 최신순", "Issued · newest first")}</MenuItem>
      <MenuItem checked={issuedOrder === "asc"} onSelect={() => { set({ sort: "created:asc" }); sortMenu.close(); }}>{L("발급일 오래된순", "Issued · oldest first")}</MenuItem>
      <MenuItem checked={exposedOrder === "desc"} onSelect={() => { set({ sort: "where:desc,risk:desc" }); sortMenu.close(); }}>{L("노출된 것 먼저", "Exposed first")}</MenuItem>
      <MenuItem checked={exposedOrder === "asc"} onSelect={() => { set({ sort: "where:asc,risk:desc" }); sortMenu.close(); }}>{L("노출 없는 것 먼저", "Not exposed first")}</MenuItem>
      {!defaultOrder && !issuedOrder && !exposedOrder ? <><MenuSep />
        <MenuLabel>{L("적용 중인 정렬", "Current sort order")}</MenuLabel>
        {sort.map(({ key, dir }, index) => <MenuLabel key={index}>{index + 1}. {colLabel[key]} {dir === "asc" ? L("오름차순", "Ascending") : L("내림차순", "Descending")}</MenuLabel>)}
      </> : null}
    </Menu> : null}
    {colsMenu.anchor ? <Menu anchor={colsMenu.anchor} onClose={colsMenu.close} restore={colsMenu.opener} label={L("열 설정", "Columns")}>
      <MenuLabel>{L("표시할 열", "Columns to show")}</MenuLabel>
      {columns.filter(col => col.key !== "name" && col.key !== "created").map(col => <MenuItem key={col.key} checked={!prefs.hidden.includes(col.key)}
        onSelect={() => savePrefs(latest => ({ ...latest, hidden: latest.hidden.includes(col.key) ? latest.hidden.filter(k => k !== col.key) : [...latest.hidden, col.key] }))}>{colLabel[col.key]}</MenuItem>)}
    </Menu> : null}

    {saveView !== null ? <SaveViewModal initial={saveView} onClose={() => setSaveView(null)} onSave={viewName => {
      if (!savePrefs(latest => {
        if (latest.views.some(view => view.name === viewName)) {
          toast(L("이름이 같은 보기가 있습니다. 다른 이름으로 저장하세요.", "A view with this name already exists. Choose another name."), "bad");
          return null;
        }
        return { ...latest, views: [...latest.views, { name: viewName, filters, check, q, tab, cat, fp: showFP, sso: showSSO, past: showPast, site } satisfies SavedView].slice(-30) };
      })) return;
      setSaveView(null);
      toast(L(`'${viewName}' 보기를 저장했습니다.`, `Saved view '${viewName}'.`));
    }} /> : null}

    {open ? <CredentialDrawer c={open} typeName={typeName(open)} name={name(open)} tab={route.params.get("dtab")}
      setTab={next => setParams({ dtab: next === "overview" ? null : next })} onClose={() => setParams({ id: null, dtab: null, finding: null })} go={go} records={all} /> : null}
    {(selected || finding) && !open && records.data ? <MissingSelection onClose={() => setParams({ id: null, dtab: null, finding: null })} /> : null}
    {issued}
  </>;
}

/** 주소가 가리키는 자격증명을 찾지 못하면 알리고 선택을 지운다 */
function MissingSelection({ onClose }: { onClose: () => void }) {
  const L = useL();
  const toast = useToast();
  useEffect(() => { toast(L("선택한 자격증명을 찾을 수 없습니다.", "The selected credential was not found."), "bad"); onClose(); }, [L, onClose, toast]);
  return null;
}

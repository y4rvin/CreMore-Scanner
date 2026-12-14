/* 콘솔 화면, 메뉴와 주소. */

import type { IconName } from "@/console/icons";

/** 콘솔 화면 ID, 주소의 ?view= 값과 같다 */
export type ViewId = "dashboard" | "exposed" | "inventory" | "audit" | "sources" | "metadata" | "scans" | "rules" | "operations" | "settings";

/** 메뉴의 묶음 제목 [한국어, 영어] */
type NavGroup = { group: [string, string] };
/** 메뉴 항목: 화면 ID, 이름 [한국어, 영어], 아이콘
 * params가 있으면 다른 묶음에 있는 그 화면을 그 매개변수로 여는 지름길이다(화면의 이름·묶음은 본래 항목을 따른다) */
type NavItem = { id: ViewId; label: [string, string]; icon: IconName; params?: Record<string, string> };

/** 메뉴의 묶음 제목과 항목(표시 순서) */
const NAV: (NavGroup | NavItem)[] = [
  { group: ["자격증명 관리", "Credential management"] },
  { id: "dashboard", label: ["자격증명 노출 현황", "Credential exposure"], icon: "grid" },
  { id: "inventory", label: ["자격증명 목록", "Credential inventory"], icon: "key" },
  { group: ["수집 데이터 관리", "Collected data"] },
  { id: "scans", label: ["수집·탐지 현황", "Collection & detection status"], icon: "scan" },
  { id: "metadata", label: ["메타데이터 수집 현황", "Metadata collection"], icon: "columns" },
  { group: ["설정", "Settings"] },
  { id: "operations", label: ["운영 상태 현황", "Operations status"], icon: "server" },
  { id: "audit", label: ["감사 기록", "Audit log"], icon: "list" },
  { id: "settings", label: ["환경 설정", "Settings"], icon: "settings" },
  { id: "sources", label: ["연동 서비스", "Integrations"], icon: "plug" },
];

/** 메뉴에는 없지만 주소로 열리는 화면. home은 위치 표시와 화면 탭이 대신 가리키는 메뉴 화면이다.
 * filter는 메뉴 화면의 다른 보기(이름·북마크가 home을 따른다)이고, 나머지는 관련 화면의 링크로 여는 독립 화면이다. */
const HIDDEN: (NavItem & { home: ViewId; filter?: true })[] = [
  { id: "exposed", label: ["노출된 자격증명", "Exposed credentials"], icon: "alert", home: "inventory", filter: true },
  { id: "rules", label: ["탐지 룰", "Detection rules"], icon: "sliders", home: "settings" },
];

/** 메뉴에서 빠졌지만 그 자체로 화면인 것: 통합 검색·북마크가 함께 찾는다 */
export const LINKED_SCREENS: NavItem[] = HIDDEN.filter(item => !item.filter);

/** 전체 메뉴의 묶음 아이콘(묶음 순서) */
const GROUP_ICONS: IconName[] = ["grid", "scan", "sliders"];

/** 메뉴 묶음: 제목, 아이콘, 그 아래 항목 */
export type NavSection = { label: [string, string]; icon: IconName; items: NavItem[] };

/** 묶음별로 모은 메뉴(표시 순서) */
export const NAV_SECTIONS: NavSection[] = NAV.reduce<NavSection[]>((out, entry) => {
  if ("group" in entry) out.push({ label: entry.group, icon: GROUP_ICONS[out.length] ?? "grid", items: [] });
  else out[out.length - 1].items.push(entry);
  return out;
}, []);

/** 메뉴 항목만(묶음 제목·지름길 제외)과 메뉴 밖 화면 */
const VIEWS: NavItem[] = [...NAV.filter((entry): entry is NavItem => "id" in entry && !entry.params), ...HIDDEN];

/**
 * 그 메뉴 항목이 지금 경로를 가리키는지: 같은 화면(메뉴 밖 화면은 대신 가리키는 화면)이고, 지름길이면 그 매개변수도 같다
 *
 * @param item 메뉴 항목
 * @param route 현재 경로
 * @returns 가리키면 true
 */
export function navCurrent(item: NavItem, route: Route): boolean {
  return item.id === navHome(route.view) && Object.entries(item.params ?? {}).every(([key, value]) => route.params.get(key) === value);
}

/**
 * 위치 표시와 화면 탭이 가리키는 메뉴 화면
 *
 * @param id 화면 ID
 * @returns 메뉴에 있으면 그대로, 메뉴 밖 화면이면 대신 가리키는 화면(예: exposed → inventory)
 */
export function navHome(id: ViewId): ViewId {
  let at = id;
  for (let hop = 0; hop < 4; hop++) { const next = HIDDEN.find(item => item.id === at)?.home; if (!next) break; at = next; }
  return at;
}

/**
 * 화면 이름·북마크의 기준 화면: 필터 보기는 그 메뉴 화면을, 독립 화면은 자기 자신을 가리킨다
 *
 * @param id 화면 ID
 * @returns 이름과 북마크 키에 쓸 화면
 */
export function navOwn(id: ViewId): ViewId {
  const hidden = HIDDEN.find(item => item.id === id);
  return hidden?.filter ? hidden.home : id;
}

/**
 * 화면이 속한 메뉴 묶음
 *
 * @param id 화면 ID
 * @returns 묶음(메뉴 밖 화면은 대신 가리키는 화면의 묶음)
 */
export function navSection(id: ViewId): NavSection {
  const home = navHome(id);
  return NAV_SECTIONS.find(section => section.items.some(item => item.id === home && !item.params)) ?? NAV_SECTIONS[0];
}

/** 표 자체가 바뀌는 탭: 위치 표시의 셋째 칸에 보인다. [주소 매개변수, 기본 탭, 탭 ID별 이름] */
const PLACE_TABS: Partial<Record<ViewId, [string, string, Record<string, [string, string]>]>> = {
  audit: ["tab", "events", { events: ["CreMore 기록", "CreMore records"], provider: ["SaaS·클라우드 이벤트", "Provider events"] }],
  sources: ["service", "", { slack: ["Slack", "Slack"] }],
  settings: ["section", "login", {
    login: ["표시", "Display"], verification: ["노출 자격증명 유효성 확인", "Exposed credential check"],
    triggers: ["검사 시작 조건", "Scan triggers"],
    local: ["비밀값 보관 위치", "Where secrets are held"],
    risk: ["위험도 기준", "Risk criteria"],
  }],
};

/**
 * 지금 경로의 탭 이름(위치 표시 셋째 칸)
 *
 * @param route 현재 경로
 * @returns 표가 바뀌는 탭이 있는 화면이면 그 탭 이름, 아니면 null
 */
export function placeTab(route: Route): [string, string] | null {
  const tabs = PLACE_TABS[route.view];
  if (!tabs) return null;
  const [param, fallback, names] = tabs;
  return names[route.params.get(param) ?? fallback] ?? names[fallback] ?? null;
}

/**
 * 주소의 view 값이 아는 화면인지 확인
 *
 * @param value ?view= 값
 * @returns 메뉴에 있는 화면 ID면 true
 */
function isView(value: string | null): value is ViewId {
  return VIEWS.some(item => item.id === value);
}

/**
 * 화면 ID의 메뉴 항목
 *
 * @param id 화면 ID
 * @returns 메뉴 항목(모든 ViewId가 NAV에 있다)
 */
export function navItem(id: ViewId): NavItem {
  return VIEWS.find(item => item.id === id)!;
}

const SLACK_SCREENS = {
  alerts: ["Slack 탐지 알림", "Slack detection alerts"],
  monitor: ["Slack 실시간 DLP", "Slack live DLP"],
} satisfies Record<string, [string, string]>;

/**
 * 북마크 · 최근 본 화면의 키: 화면 ID, 표가 바뀌는 탭이 기본 탭이 아니면 '화면|탭'
 *
 * @param route 현재 경로
 * @returns 화면 키(예: "dashboard", "sources|slack")
 */
export function screenKey(route: Route): string {
  const own = navOwn(route.view);
  if (own === "sources" && route.params.get("service") === "slack") {
    const area = route.params.get("slack_setup") === "destination" ? "alerts" : route.params.get("slack_tab");
    if (area === "monitor" || area === "alerts") return `sources|slack_${area}`;
  }
  const tabs = PLACE_TABS[own];
  const value = tabs ? route.params.get(tabs[0]) : null;
  return tabs && value && value !== tabs[1] && tabs[2][value] ? `${own}|${value}` : own;
}

/** 화면 키가 가리키는 곳: 화면 ID, 주소 매개변수, 메뉴 묶음, 화면 이름과 탭 이름 */
type Screen = { key: string; view: ViewId; params: Record<string, string>; section: NavSection; label: [string, string]; tab: [string, string] | null };

/**
 * 화면 키를 화면으로
 *
 * @param key screenKey가 만든 키
 * @returns 아는 화면이면 그 정보, 모르는 키면 null
 */
export function screenOf(key: string): Screen | null {
  const [view, tab] = key.split("|");
  const item = VIEWS.find(entry => entry.id === view && navOwn(entry.id) === entry.id);
  if (!item) return null;
  if (item.id === "sources" && /^slack[_-](monitor|alerts)$/.test(tab ?? "")) {
    const area = tab.endsWith("monitor") ? "monitor" : "alerts";
    return { key, view: item.id, params: { service: "slack", slack_tab: area }, section: navSection(item.id),
      label: item.label, tab: SLACK_SCREENS[area] };
  }
  const tabs = PLACE_TABS[item.id];
  const name = tab && tabs ? tabs[2][tab] ?? null : null;
  return { key, view: item.id, params: name && tabs ? { [tabs[0]]: tab } : {}, section: navSection(item.id), label: item.label, tab: name };
}

/** 화면과, ?view= 밖에 그 화면이 읽는 쿼리 매개변수 */
export type Route = { view: ViewId; params: URLSearchParams };

/**
 * 주소의 쿼리에서 화면과 매개변수를 읽음
 *
 * @param search location.search 값(예: "?view=inventory&q=github")
 * @returns 화면(모르는 값이면 dashboard)과 view를 뺀 매개변수
 */
export function readRoute(search: string): Route {
  const params = new URLSearchParams(search);
  const asked = params.get("view");
  const view = asked;
  params.delete("view");
  if (view === "audit" && params.get("tab") === "reports") {
    params.delete("tab");
    params.delete("feature");
    params.delete("id");
  }
  return { view: isView(view) ? view : "dashboard", params };
}

/**
 * 화면과 매개변수로 주소를 만듦
 *
 * @param view 화면 ID
 * @param params 쿼리 매개변수, 빈 값은 넣지 않는다
 * @returns "?view=..." 형태의 상대 주소
 * @example routeHref("inventory", { q: "github", owner: null }) // "?view=inventory&q=github"
 */
export function routeHref(view: ViewId, params?: Record<string, string | null | undefined>) {
  const query = new URLSearchParams({ view });
  for (const [key, value] of Object.entries(params ?? {})) if (value) query.set(key, value);
  return `?${query.toString()}`;
}

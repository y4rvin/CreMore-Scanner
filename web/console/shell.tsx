"use client";
import { LOCALE_STORAGE_KEY } from "@/lib/client-config";

/* 콘솔 셸: 상단 바(전체 메뉴 · 위치 표시 · 통합 검색 · 전역 조작 / 같은 묶음의 화면 탭), 현재 화면과 그 위에 뜨는 모든 것
 * 언어·테마·표시 시간대 설정, 설치 준비 확인, ?view= 경로를 맡는다. */

import { type ComponentType, type MouseEvent, type ReactNode, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";

import { useDisplayTimezone } from "@/components/display-timezone";
import { type Locale, LocaleContext } from "@/components/locale";
import { setThemePreference, useThemePreference } from "@/components/theme";
import { api } from "@/lib/dashboard-api";
import { ConnectionStatusProvider } from "@/console/connection-status";
import { ChangesContext, errorCode, reasonText } from "@/console/data";
import { BrandMark, BrandWordmark, Ic } from "@/console/icons";
import { Menu, MenuLabel, MenuSep, ToastProvider, TooltipLayer, useMenu } from "@/console/layer";
import { LINKED_SCREENS, NAV_SECTIONS, navCurrent, type NavSection, navHome, navItem, navOwn, navSection, placeTab, readRoute, type Route, routeHref, screenKey, screenOf, type ViewId } from "@/console/nav";
import { PreferencesProvider, usePreferences } from "@/console/preferences";
import { Notifications } from "@/console/notifications";
import { GlobalSearch } from "@/console/search";
import { rel, sayIn } from "@/console/text";
import { useL } from "@/console/use-language";
import { Card, cls, Loading, PageHead } from "@/console/ui";
import { ViewSkeleton } from "@/console/page-skeletons";
import { GitLabTourProvider, useGitLabTour } from "@/console/onboarding/gitlab-tour";

/** 화면 컴포넌트가 받는 값: 현재 경로, 다른 화면으로 이동, 쿼리 바꾸기, 화면을 열 수 있는지 */
export type ViewProps = {
  route: Route;
  go: (view: ViewId, params?: Record<string, string | null | undefined>, options?: { replace?: boolean }) => void;
  setParams: (params: Record<string, string | null | undefined>, options?: { replace?: boolean }) => void;
  // 이 콘솔에 그 화면이 있는지: 그때만 그 화면으로 가는 링크를 보인다
  can: (view: ViewId) => boolean;
};

/** 경로 이름별 화면 컴포넌트 */
export type ViewTable = Partial<Record<ViewId, ComponentType<ViewProps>>>;

const LOCALE_KEY = LOCALE_STORAGE_KEY;
const inSettings = (view: ViewId) => navSection(view) === navSection("settings");

/**
 * 콘솔 전체
 *
 * 1. 저장한 언어와 현재 경로(?view=)를 읽는다
 * 2. 표시 설정을 먼저 읽고, 읽지 못하면 서버 연결 안내(스키마 업그레이드가 필요하면 그 안내)를 보인다
 * 3. 그 화면을 그린다
 *
 * @param views 경로 이름별 화면 (없는 화면은 준비 중 안내를 보인다)
 * @param search 서버가 읽은 주소의 쿼리. 있으면 첫 그림(서버 HTML과 첫 렌더)부터 그 화면으로 시작해 제목과 그 화면의 빈 틀이 보인다.
 *   없으면 주소를 읽을 때까지 화면을 모른다
 */
export function Console({ views, setup: Setup, search }: { views: ViewTable; setup?: ComponentType<{ go: ViewProps["go"]; open?: boolean }>; search?: string }) {
  const [locale, setLocale] = useState<Locale>("ko");
  const [route, setRoute] = useState<Route | null>(() => search === undefined ? null : readRoute(search));
  const [ready, setReady] = useState(false);
  const [sessionError, setSessionError] = useState<unknown>(null);
  const [sessionTick, setSessionTick] = useState(0);
  const [revision, setRevision] = useState(0);
  useDisplayTimezone();

  // 1. 저장한 언어와 현재 경로
  useEffect(() => {
    try {
      const saved = window.localStorage.getItem(LOCALE_KEY);
      if (saved === "ko" || saved === "en") setLocale(saved);
    } catch { /* 저장소가 막혀 있으면 기본 언어를 쓴다 */ }
    const read = () => setRoute(readRoute(window.location.search));
    read();
    const languageChanged = (event: StorageEvent) => {
      if (event.storageArea === window.localStorage && (event.key === LOCALE_KEY || event.key === null)) {
        setLocale(event.newValue === "en" ? "en" : "ko");
      }
    };
    window.addEventListener("popstate", read);
    window.addEventListener("storage", languageChanged);
    return () => { window.removeEventListener("popstate", read); window.removeEventListener("storage", languageChanged); };
  }, []);

  useEffect(() => { document.documentElement.lang = locale; }, [locale]);
  // 읽는 사람이 고를 때만 저장한다. 처음 값을 쓰는 effect를 두면 위의 읽기와 경합한다
  const chooseLocale = useCallback((next: Locale) => {
    setLocale(next);
    try { window.localStorage.setItem(LOCALE_KEY, next); } catch { /* 저장하지 못해도 된다 */ }
  }, []);

  // 2. 첫 읽기(표시 설정 — 다시 시도하면 sessionTick이 바뀐다)로 서버와 스키마 준비 상태를 확인한다
  useEffect(() => {
    const controller = new AbortController();
    api("session/preferences", { signal: controller.signal })
      .then(() => { setReady(true); setSessionError(null); })
      .catch(reason => { if (!controller.signal.aborted) { setReady(false); setSessionError(reason); } });
    return () => controller.abort();
  }, [sessionTick]);

  const saved = useCallback(() => setRevision(value => value + 1), []);
  const reads = useMemo(() => new Map<string, Promise<unknown>>(), [ready]);
  const changes = useMemo(() => ({ revision, reads, saved }), [revision, reads, saved]);

  const go = useCallback((view: ViewId, params?: Record<string, string | null | undefined>, options?: { replace?: boolean }) => {
    const href = routeHref(view, params);
    if (options?.replace) window.history.replaceState(null, "", href); else window.history.pushState(null, "", href);
    setRoute(readRoute(href));
    if (!options?.replace) window.scrollTo({ top: 0 });
  }, []);
  const setParams = useCallback((params: Record<string, string | null | undefined>, options?: { replace?: boolean }) => {
    const current = readRoute(window.location.search);
    const query = new URLSearchParams({ view: current.view });
    current.params.forEach((value, key) => query.append(key, value));
    for (const [key, value] of Object.entries(params)) { if (value) query.set(key, value); else query.delete(key); }
    const href = `?${query.toString()}`;
    if (options?.replace === false) window.history.pushState(null, "", href); else window.history.replaceState(null, "", href);
    setRoute(readRoute(href));
  }, []);

  // 3. 화면을 그린다
  const L = sayIn(locale);
  const shown = route;
  const allowed = Boolean(ready && shown);
  const View = shown ? views[shown.view] : undefined;
  const can = useCallback((view: ViewId) => Boolean(views[view]), [views]);

  return <LocaleContext.Provider value={locale}>
    <ChangesContext.Provider value={changes}>
      <ToastProvider><PreferencesProvider enabled={ready}>
        <ConnectionStatusProvider enabled={ready} dashboard={Boolean(allowed && View && shown?.view === "dashboard")}>
          <GitLabTourProvider ready={ready} view={shown?.view} go={go}>
          <a className="sr skip" href="#main">{L("본문으로 이동", "Skip to content")}</a>
          <GlobalNav ready={ready} route={shown} locale={locale} setLocale={chooseLocale} go={go} />
          <main className="main" id="main" tabIndex={-1} data-settings={shown && inSettings(shown.view) ? true : undefined}>
            {/* 표시 설정을 확인하는 동안에도 화면 제목은 보인다(제목 없이 "불러오는 중"만 맨 위에 떴다가 제목이 끼어들었다) */}
            {!shown ? <Loading /> : !ready && !sessionError ? <><PageHead title={L(...navItem(navOwn(shown.view)).label)} /><ViewSkeleton view={shown.view} /></> : !ready ? <SessionGate error={sessionError} retry={() => setSessionTick(value => value + 1)}>
              {errorCode(sessionError) === "SCHEMA_UPGRADE_REQUIRED" && Setup ? <Setup go={go} open /> : null}</SessionGate>
                : !View ? <Pending view={shown.view} go={go} />
                  : <View route={shown} go={go} setParams={setParams} can={can} />}
          </main>
          <TooltipLayer />
          </GitLabTourProvider>
        </ConnectionStatusProvider>
      </PreferencesProvider></ToastProvider>
    </ChangesContext.Provider>
  </LocaleContext.Provider>;
}

/**
 * 같은 탭에서 화면을 여는 링크의 클릭: 새 탭 · 새 창으로 여는 클릭은 브라우저에 맡긴다
 *
 * @param event 링크 클릭
 * @param open 콘솔 안에서 화면을 여는 함수
 * @returns 콘솔이 처리했으면 true
 */
function sameTab(event: MouseEvent, open: () => void) {
  if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return false;
  event.preventDefault();
  open();
  document.getElementById("main")?.focus({ preventScroll: true });
  return true;
}

/**
 * 상단 바: 첫 줄(전체 메뉴 · 로고 · 위치 표시 · 통합 검색 · 전역 조작)과 둘째 줄(지금 묶음의 화면 탭)
 */
function GlobalNav({ ready, route, locale, setLocale, go }: {
  ready: boolean; route: Route | null; locale: Locale; setLocale: (value: Locale) => void; go: ViewProps["go"];
}) {
  const L = sayIn(locale);
  const [menuOpen, setMenuOpen] = useState(false);
  const tour = useGitLabTour();
  useEffect(() => {
    if (tour.active && ["menu", "reopen-guide"].includes(tour.step!)) setMenuOpen(false);
    if (tour.active && ["settings", "integrations"].includes(tour.step!)) setMenuOpen(true);
  }, [tour.active, tour.step]);
  const view = route?.view ?? "dashboard";
  const home = navHome(view);
  const sections = useMemo(() => NAV_SECTIONS.filter(section => section.items.length), []);
  const here = sections.find(section => section.items.some(item => item.id === home && !item.params)) ?? { ...navSection(view), items: [] };
  // 최근 본 화면: 화면(+ 표가 바뀌는 탭)이 바뀔 때 기록한다
  const prefs = usePreferences();
  const key = route ? screenKey(route) : null;
  const allowed = Boolean(route);
  const { visit } = prefs;
  const previousVisit = useRef("");
  useEffect(() => {
    if (!allowed || !key || !prefs.ready) { previousVisit.current = ""; return; }
    if (previousVisit.current !== key) { previousVisit.current = key; visit(key); }
  }, [allowed, key, visit, prefs.ready]);
  return <header className="gnav">
    <div className="gn-row gn-top">
      <div className="gn-left">
        <button type="button" className="gn-icon" data-onboarding="menu" aria-label={L("전체 메뉴", "All menus")} aria-expanded={menuOpen}
          onClick={() => setMenuOpen(open => !open)}><Ic name="menu" size={19} /></button>
        <a className="gn-brand" href={routeHref("dashboard")} aria-label={L("CreMore 홈", "CreMore home")}
          onClick={event => sameTab(event, () => { setMenuOpen(false); go("dashboard"); })}>
          <BrandWordmark /><BrandMark />
        </a>
        <span className="gn-sep" />
        {route ? <PlacePath section={here} route={route} L={L} go={go} mark={ready && key ? { ready: prefs.ready, on: prefs.bookmarks.includes(key), toggle: () => prefs.toggle(key) } : undefined} /> : null}
        {prefs.loadFailed ? <button type="button" className="link-btn" onClick={prefs.retry}>{L("북마크 조회 실패 · 다시 시도", "Bookmarks unavailable · Retry")}</button> : null}
      </div>
      {ready ? <GlobalSearch go={go} /> : <span className="gn-search" aria-hidden="true" />}
      <TopRight ready={ready} locale={locale} setLocale={setLocale} go={go} />
    </div>
    <nav className="gn-row gn-tabs" data-settings={inSettings(view) || undefined} aria-label={L("화면", "Screens")}>
      {here.items.map(item => <a className="gn-tab" key={item.id + (item.params ? "?" + new URLSearchParams(item.params) : "")} href={routeHref(item.id, item.params)}
        aria-current={(item.params ? route && navCurrent(item, route) : item.id === home) ? "page" : undefined}
        onClick={event => sameTab(event, () => go(item.id, item.params))}>{L(...item.label)}</a>)}
    </nav>
    {menuOpen ? <AllMenu sections={sections} home={home} route={route} L={L} locale={locale} go={go} onClose={() => setMenuOpen(false)} /> : null}
  </header>;
}

/**
 * 위치 표시: 묶음 › 화면 (› 표가 바뀌는 탭). 자리가 모자라면 묶음 → 화면 순서로 빼고 지금 위치는 끝까지 남긴다
 *
 * @param section 지금 화면의 메뉴 묶음
 * @param route 현재 경로, 탭이 있으면 화면 이름을 눌러 기본 탭으로 돌아간다
 */
function PlacePath({ section, route, L, go, mark }: {
  section: NavSection; route: Route; L: (ko: string, en: string) => string; go: ViewProps["go"]; mark?: { ready: boolean; on: boolean; toggle: () => void };
}) {
  const box = useRef<HTMLElement>(null);
  const [cut, setCut] = useState(0);
  const own = navOwn(route.view);
  const screen = L(...navItem(own).label);
  // 메뉴 밖 독립 화면(탐지 룰 등)은 위 탭이 가리키는 화면을 위치 표시에도 끼운다
  const parent = navHome(own) !== own ? navHome(own) : null;
  // 기본 탭 이름이 화면 이름과 같으면 두 번 쓰지 않는다
  const named = placeTab(route);
  const tab = named && L(...named) !== screen ? named : null;
  const tabText = tab ? L(...tab) : "";
  // 넘치면 한 칸씩 뺀다: 0 = 모두, 1 = 묶음 빼기, 2 = 화면도 빼기(탭이 있을 때)
  useLayoutEffect(() => {
    const node = box.current;
    if (!node) return;
    const fit = () => {
      let level = 0;
      node.className = "gn-path";
      const overflows = () => node.scrollWidth > node.clientWidth + 1 || Array.from(node.children).some(child =>
        child.getClientRects().length && child.scrollWidth > child.clientWidth + 1);
      while (level < (tab ? 2 : 1) && overflows()) node.className = `gn-path c${++level}`;
      setCut(level);
    };
    fit();
    let active = true;
    void document.fonts.ready.then(() => { if (active) fit(); });
    document.fonts.addEventListener("loadingdone", fit);
    const observer = new ResizeObserver(fit);
    observer.observe(node.parentElement ?? node);
    return () => { active = false; document.fonts.removeEventListener("loadingdone", fit); observer.disconnect(); };
  }, [screen, tabText, tab, section.label, Boolean(mark), parent]);
  const sep = <Ic name="right" size={14} className="gn-path-sep" />;
  // 묶음 이름이 화면 이름과 같으면 두 번 쓰지 않는다
  const group = L(...section.label) !== screen;
  return <nav ref={box} className={cls("gn-path", cut ? `c${cut}` : "")} aria-label={L("현재 위치", "You are here")}>
    {group ? <><span className="gn-path-g">{L(...section.label)}</span>{sep}</> : null}
    {parent ? <><button type="button" className="gn-path-p gn-path-up" onClick={() => go(parent)}>{L(...navItem(parent).label)}</button>{sep}</> : null}
    {tab ? <><button type="button" className="gn-path-p" onClick={() => go(own)}>{screen}</button>{sep}
      <span className="gn-path-t" aria-current="page" data-tip={cut ? tabText : undefined}>{tabText}</span></>
      : <span className="gn-path-t" aria-current="page" data-tip={cut ? screen : undefined}>{screen}</span>}
    {mark ? <button type="button" className="gn-fav" disabled={!mark.ready} aria-pressed={mark.on} onClick={mark.toggle}
      aria-label={mark.on ? L("북마크에서 빼기", "Remove from bookmarks") : L("북마크에 추가", "Add to bookmarks")}
      data-tip={mark.on ? L("북마크에서 빼기", "Remove from bookmarks") : L("북마크에 추가", "Add to bookmarks")}><Ic name="bookmark" size={16} /></button> : null}
  </nav>;
}

/**
 * 전체 메뉴: 왼쪽은 북마크 · 최근 본 화면과 묶음, 오른쪽은 고른 것의 목록. 묶음에 마우스를 올리면 오른쪽이 바뀐다
 *
 * @param sections 메뉴 묶음 (북마크 · 최근 본 화면은 이 안의 화면과 메뉴 밖 화면을 보인다)
 * @param home 지금 화면(메뉴 밖 화면이면 대신 가리키는 화면)
 */
function AllMenu({ sections, home, route, L, locale, go, onClose }: {
  sections: NavSection[]; home: ViewId; route: Route | null; L: (ko: string, en: string) => string; locale: Locale; go: ViewProps["go"]; onClose: () => void;
}) {
  const prefs = usePreferences();
  const [picked, setPicked] = useState<number | "fav" | "recent">(() => Math.max(0, sections.findIndex(section => section.items.some(item => item.id === home && !item.params))));
  const tour = useGitLabTour();
  useEffect(() => {
    if (tour.step === "integrations") setPicked(Math.max(0, sections.findIndex(section => section.items.some(item => item.id === "sources"))));
  }, [tour.step, sections]);
  // 지금 화면을 가리키는 항목(지름길은 그 매개변수까지 같을 때만)
  const current = (entry: NavSection["items"][number]) => entry.params ? !!route && navCurrent(entry, route) : entry.id === home;
  useEffect(() => {
    const key = (event: KeyboardEvent) => { if (event.key === "Escape") onClose(); };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, [onClose]);
  const reachable = new Set([...sections.flatMap(section => section.items), ...LINKED_SCREENS].map(item => item.id));
  const screens = (keys: string[]) => keys.map(screenOf).filter((screen): screen is NonNullable<ReturnType<typeof screenOf>> => Boolean(screen && reachable.has(screen.view)));
  const marks = screens(prefs.bookmarks);
  const recent = screens(prefs.recent.map(visit => visit.key));
  const when = new Map(prefs.recent.map(visit => [visit.key, visit.at]));
  const shown = typeof picked === "number" ? sections[picked] ?? sections[0] : null;
  const open = (screen: NonNullable<ReturnType<typeof screenOf>>) => { onClose(); go(screen.view, screen.params); };
  const item = (screen: NonNullable<ReturnType<typeof screenOf>>, end: ReactNode) => <div className="vm-mark" key={screen.key}>
    <button type="button" className="vm-item" onClick={() => open(screen)}>
      <span className="vm-mark-t">{L(...screen.label)}{screen.tab ? ` › ${L(...screen.tab)}` : ""}</span>
      <span className="vm-mark-s">{L(...screen.section.label)}</span></button>{end}</div>;
  return <>
    <div className="vm-scrim" onClick={onClose} />
    <nav className="vm" aria-label={L("전체 메뉴", "All menus")}>
      <div className="vm-a">
        <button type="button" className={cls("vm-row", picked === "fav" && "on")} onMouseEnter={() => setPicked("fav")} onFocus={() => setPicked("fav")} onClick={() => setPicked("fav")}>
          <Ic name="bookmark" size={19} /><span>{L("북마크", "Bookmarks")}</span>{marks.length ? <span className="vm-cnt num">{marks.length}</span> : null}</button>
        <button type="button" className={cls("vm-row", picked === "recent" && "on")} onMouseEnter={() => setPicked("recent")} onFocus={() => setPicked("recent")} onClick={() => setPicked("recent")}>
          <Ic name="history" size={19} /><span>{L("최근 본 화면", "Recently visited")}</span></button>
        <div className="vm-sep" />
        {sections.map((section, index) => <button type="button" key={section.label[0]} className={cls("vm-row", index === picked && "on")}
          data-onboarding={section.items.some(item => item.id === "sources") ? "settings" : undefined}
          onMouseEnter={() => setPicked(index)} onFocus={() => setPicked(index)} onClick={() => setPicked(index)}>
          <Ic name={section.icon} size={19} /><span>{L(...section.label)}</span></button>)}
      </div>
      <div className="vm-b">
        {picked === "fav" ? <>
          <div className="vm-title">{L("북마크", "Bookmarks")}</div>
          {marks.length ? marks.map(screen => item(screen, <button type="button" className="vm-x" onClick={() => prefs.remove(screen.key)}
            aria-label={L("북마크에서 빼기", "Remove")} data-tip={L("북마크에서 빼기", "Remove")}><Ic name="close" size={14} /></button>))
            : <p className="vm-empty">{L("북마크 없음", "No bookmarks")}<span className="vm-empty-s">{L("위치 표시 옆 ", "Use the ")}<Ic name="bookmark" size={13} />{L(" 단추로 추가", " next to the location to add one")}</span></p>}
        </> : picked === "recent" ? <>
          <div className="vm-title">{L("최근 본 화면", "Recently visited")}</div>
          {recent.length ? recent.map(screen => item(screen, <span className="vm-time">{rel(when.get(screen.key), locale)}</span>))
            : <p className="vm-empty">{L("기록 없음", "Nothing yet")}</p>}
          {recent.length > 0 ? <button type="button" className="vm-clear" onClick={prefs.clearRecent}>{L("기록 지우기", "Clear history")}</button> : null}
        </> : shown ? <>
          <div className="vm-title">{L(...shown.label)}</div>
          {shown.items.map(entry => <a key={entry.id + (entry.params ? "?" + new URLSearchParams(entry.params) : "")} className={cls("vm-item", current(entry) && "on")} href={routeHref(entry.id, entry.params)}
            data-onboarding={entry.id === "sources" ? "integrations" : undefined}
            aria-current={current(entry) ? "page" : undefined} onClick={event => sameTab(event, () => { onClose(); go(entry.id, entry.params); })}>{L(...entry.label)}</a>)}
        </> : null}
      </div>
    </nav>
  </>;
}

/** 상단 바 오른쪽의 전역 조작: 알림, 도움말, 언어, 테마(다크 · 라이트 · 시스템) */
function TopRight({ ready, locale, setLocale, go }: { ready: boolean; locale: Locale; setLocale: (value: Locale) => void; go: ViewProps["go"] }) {
  const L = sayIn(locale);
  const theme = useThemePreference();
  const help = useMenu();
  const tour = useGitLabTour();
  const modes = [
    { id: "dark" as const, icon: "moon" as const, label: L("다크", "Dark") },
    { id: "light" as const, icon: "sun" as const, label: L("라이트", "Light") },
    { id: "system" as const, icon: "monitor" as const, label: L("시스템", "System") },
  ];
  return <div className="gn-right">
    {ready ? <Notifications go={go} /> : null}
    <button type="button" className="icon-btn gn-help" data-onboarding="guide-help" aria-label={L("도움말", "Help")} data-tip={L("도움말", "Help")}
      onClick={event => help.open(event.currentTarget)}><Ic name="info" size={19} /></button>
    {help.anchor ? <Menu anchor={help.anchor} onClose={help.close} restore={help.opener} label={L("도움말", "Help")}>
      <div className="help-box">
        <b>{L("CreMore 사용 순서", "Getting started with CreMore")}</b>
        <div>{L("1. 연동 서비스에서 코드 저장소·클라우드·협업 도구를 연결합니다.", "1. Connect code hosts, clouds and collaboration tools under Integrations.")}</div>
        <div>{L("2. 수집이 끝나면 노출된 자격증명과 발급 목록이 자격증명 목록에 모입니다.", "2. When collection finishes, exposed credentials and issued inventories gather in the credential list.")}</div>
        <div>{L("3. 상세 창에서 위험도 근거를 확인하고 조치 결과를 기록합니다.", "3. In the detail panel, review the risk evidence and record the outcome of remediation.")}</div>
        <div className="muted">{L("단축키: / 또는 Ctrl+K 통합 검색 · Esc 닫기", "Shortcuts: / or Ctrl+K search · Esc close")}</div>
        {ready ? <button type="button" className="onboarding-start" onClick={() => { help.close(); tour.start(); }}><Ic name="info" size={15} />{L("연동 튜토리얼 시작하기", "Start integration tutorial")}</button> : null}
      </div>
      <div className="me-theme"><MenuSep /><MenuLabel>{L("화면 테마", "Theme")}</MenuLabel>
        <div className="seg me-theme-seg" role="group" aria-label={L("화면 테마", "Theme")}>
          {modes.map(mode => <button type="button" key={mode.id} aria-pressed={theme === mode.id} onClick={() => setThemePreference(mode.id)}>
            <Ic name={mode.icon} size={15} />{mode.label}</button>)}</div></div>
    </Menu> : null}
    <div className="seg" role="group" aria-label={L("언어", "Language")}>
      <button type="button" aria-pressed={locale === "ko"} aria-label="한국어" onClick={() => setLocale("ko")}>KO</button>
      <button type="button" aria-pressed={locale === "en"} aria-label="English" onClick={() => setLocale("en")}>EN</button>
    </div>
    <div className="seg gn-theme" role="group" aria-label={L("화면 테마", "Theme")}>
      {modes.map(mode => <button type="button" key={mode.id} aria-pressed={theme === mode.id} aria-label={mode.label} data-tip={mode.label}
        onClick={() => setThemePreference(mode.id)}><Ic name={mode.icon} size={15} /></button>)}
    </div>
  </div>;
}

/** 첫 읽기에 실패했을 때의 안내: 스키마 업그레이드가 필요하면 그 명령, 그 밖에는 서버 연결 실패와 그 이유 */
function SessionGate({ error, retry, children }: { error: unknown; retry: () => void; children?: ReactNode }) {
  const L = useL();
  if (errorCode(error) === "SCHEMA_UPGRADE_REQUIRED") return <>
    <PageHead title={L("스키마 업그레이드가 필요합니다", "Schema upgrade required")} />
    <Card className="placeholder">
      <p>{L("운영자가 아래 명령을 실행하면 풀립니다.", "It clears once an operator runs the command below.")}</p>
      <p><code className="mono cell-wrap">python -m cremore.main_admin db-upgrade</code></p>
      <button type="button" className="primary-btn" onClick={retry}>{L("다시 시도", "Try again")}</button>
    </Card>{children}
  </>;
  return <>
    <PageHead title="CreMore" />
    <Card className="placeholder">
      <h2>{L("서버에 연결하지 못했습니다", "Could not reach the server")}</h2>
      <p>{reasonText(error, L)}</p>
      <button type="button" className="primary-btn" onClick={retry}>{L("다시 시도", "Try again")}</button>
    </Card>
  </>;
}

/** 주 메뉴에는 있지만 이 빌드에 아직 없는 화면의 안내 */
function Pending({ view, go }: { view: ViewId; go: ViewProps["go"] }) {
  const L = useL();
  return <>
    <PageHead title={L(...navItem(view).label)} />
    <Card className="placeholder">
      <h2>{L("이 화면은 아직 연결하지 않았습니다", "This screen is not connected yet")}</h2>
      <button type="button" className="primary-btn" onClick={() => go("dashboard")}>{L("자격증명 노출 현황으로", "Go to Credential exposure")}</button>
    </Card>
  </>;
}

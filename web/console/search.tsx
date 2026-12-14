"use client";
import { SEARCH_DEBOUNCE_MS } from "@/lib/client-config";

/* 통합 검색: 상단 바 가운데 칸을 누르거나 / · Ctrl+K로 열고, 검색칸 아래 창에 묶음별 결과를 보인다
 * 화면(메뉴 화면과 표가 바뀌는 탭)과 기능(화면 안 설정 · 카드)은 정적 색인, Credential은 브라우저에서,
 * 연동·연동 대상 계정·카탈로그의 검사 대상은 서버 검색(GET search)이 돌려준다. */

import { type KeyboardEvent, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";

import { api } from "@/lib/dashboard-api";
import { useApi } from "@/console/data";
import { Ic, type IconName } from "@/console/icons";
import { typeLabel, TYPES } from "@/console/labels";
import { useSlashKey } from "@/console/layer";
import { Logo, serviceName } from "@/console/logos";
import { LINKED_SCREENS, NAV_SECTIONS, navSection, screenOf, type ViewId } from "@/console/nav";
import { usePreferences } from "@/console/preferences";
import { RECORDS_PATH, type RecordsResponse } from "@/console/records";
import { cls, type Risk, RiskTag } from "@/console/ui";
import { useL } from "@/console/use-language";
import { objectKindName } from "@/console/views/credentials/issued";
import { type Catalog, CATALOG_PATH, serviceConnectionTitle } from "@/console/views/integrations/model";

type Go = (view: ViewId, params?: Record<string, string | null | undefined>) => void;
type Hit = { kind: string; id: string; label: string; provider?: string; context?: string; detail?: string; connection_id?: string; connection_kind?: string; resource_id?: string; credential_id?: string };
type SearchPayload = { groups: { kind: string; permitted: boolean; items: Hit[]; total: number; partial?: boolean }[] };
type Words = [string, string];
/** 결과 한 줄: 고르면 open을 부른다 */
type Item = { key: string; title: string; sub?: string; icon?: IconName; provider?: string; risk?: Risk; open: () => void };

/** 표가 바뀌는 탭(화면 결과에 함께 보인다): 화면, 주소 매개변수, 탭 ID, 이름 */
const SCREEN_TABS: [ViewId, string, string, Words][] = [
  ["audit", "tab", "events", ["CreMore 기록", "CreMore records"]], ["audit", "tab", "provider", ["SaaS·클라우드 이벤트", "Provider events"]],
  ["settings", "section", "login", ["표시", "Display"]], ["settings", "section", "verification", ["노출 자격증명 유효성 확인", "Exposed credential check"]],
  ["settings", "section", "triggers", ["검사 시작 조건", "Scan triggers"]], ["sources", "service", "slack", ["Slack 연동·알림", "Slack connection & alerts"]],
  ["settings", "section", "local", ["비밀값 보관 위치", "Where secrets are held"]],
  ["settings", "section", "risk", ["위험도 기준", "Risk criteria"]],
];

/** 화면 안 기능: 이름, 화면, 주소 매개변수, 동의어(한국어 · 영어 섞음) */
const FEATURES: [Words, ViewId, Record<string, string>, string][] = [
  [["긴급 점검 필요", "Needs urgent check"], "dashboard", { feature: "checks" }, "우선 점검 Check first 점검 항목 공개 노출 만료 미사용 쓰기 권한 checks"],
  [["대응 현황", "Response status"], "dashboard", { feature: "response" }, "조치 진행 대응 진행률 remediation"],
  [["저장된 보기", "Saved views"], "inventory", { feature: "saved-views" }, "보기 저장 필터 조합 view"],
  [["열 설정", "Columns"], "inventory", { feature: "columns" }, "표시할 열 column"],
  [["룰 생성", "Create a rule"], "rules", { feature: "new-rule" }, "새 룰 사내 Custom 정규식 형식 regex rule"],
  [["기존 룰 가져오기", "Copy an existing rule"], "rules", { feature: "copy-rule" }, "룰 복사 수정 copy rule"],
  [["설치 진단", "Installation check"], "operations", {}, "점검표 데이터베이스 작업자 worker 토큰 암호화 키 접속 주소 첫 연결 첫 검사 setup"],
  [["SIEM 전송", "SIEM delivery"], "operations", { section: "siem" }, "정체 backlog 전송 지연 siem"],
  [["작업 서비스", "Workers"], "operations", {}, "작업자 worker 상태 살아 있는 신호"],
  [["표시 시간대", "Time zone"], "settings", { section: "login" }, "시간대 KST timezone"],
  [["활성 여부 확인", "Activity check"], "settings", { section: "verification" }, "자격증명 유효성 검증 활성 확인 노출 자격증명 SaaS 클라우드 verify 서비스에 물어 확인"],
  [["GitHub 추가 호스트 확인", "Additional GitHub hosts"], "settings", { section: "verification" }, "교차 호스트 다른 호스트 cross host 다른 GitHub 호스트 확인"],
  [["주기적 검사", "Scheduled scans"], "settings", { section: "triggers" }, "자동 검사 스케줄 주기 예약 schedule"],
  [["변경점 검사", "Change scan"], "settings", { section: "triggers" }, "변경 감지 변경 내역 조회 메시지 큐 알림 queue change"],
  [["Notion 변경 알림", "Notion change notifications"], "settings", { section: "triggers" }, "Notion 웹훅 webhook 변경 감지 수신 주소 검증 토큰 구독"],
  [["SVN 커밋 직후 알림", "SVN commit notices"], "settings", { section: "triggers" }, "SVN Subversion 커밋 훅 post-commit 변경 감지 알림 토큰 hook"],
  [["Slack 연동 관리", "Slack connection"], "sources", { service: "slack", slack_tab: "connection" }, "봇 토큰 bot token 워크스페이스 알림 위치 알림 목적지 채널 연결 테스트"],
  [["Slack 탐지 알림", "Slack detection alerts"], "sources", { service: "slack", slack_tab: "alerts" }, "알림 전송 방법 전송 위치 심각도 기준 webhook 웹훅 메시지 언어"],
  [["Slack 실시간 DLP", "Slack live DLP"], "sources", { service: "slack", slack_tab: "monitor" }, "감시 채널 스레드 경고 댓글 Signing Secret Request URL events DLP"],
  [["연동 서비스 추가", "Add integrations"], "sources", { tab: "add" }, "연동 추가 새 연동 서비스 연결 연동하기 GitHub AWS Notion Okta connect integration"],
  [["암호화 마스터 키", "Encryption master key"], "settings", { section: "local" }, "봉인 키 sealing key 비밀값 보관 위치"],
  [["판정 방식·가중치·조건 규칙", "Method, weights and rules"], "settings", { section: "risk" }, "위험도 판정 방식 요소 가중치 반영 비율 등급 기준 점수 조건 규칙 심각 높음 보통 낮음 risk criteria score weight ratio rule level"],
];

/**
 * 검색어가 이름 · 동의어에 맞는 정도
 *
 * @param needle 소문자 검색어
 * @param label 이름(한국어 · 영어)
 * @param more 동의어 · 보조 글
 * @returns 3 = 이름이 검색어로 시작, 2 = 이름에 있음, 1 = 보조 글에만 있음, 0 = 없음
 */
function score(needle: string, label: string, more = "") {
  const name = label.toLowerCase();
  if (name.startsWith(needle)) return 3;
  if (name.includes(needle)) return 2;
  return more.toLowerCase().includes(needle) ? 1 : 0;
}

/**
 * 맞는 것만 점수순으로 n개
 *
 * @param list [점수, 결과] 목록
 * @param n 최대 개수
 */
function top(list: [number, Item][], n: number) {
  return list.filter(([s]) => s > 0).sort((a, b) => b[0] - a[0]).slice(0, n).map(([, item]) => item);
}

/**
 * 상단 바 가운데의 통합 검색 칸과 결과 창
 *
 * @param go 결과를 고르면 그 화면으로 이동하는 함수
 */
export function GlobalSearch({ go }: { go: Go }) {
  const L = useL();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [cursor, setCursor] = useState(0);
  const [server, setServer] = useState<{ query: string; data: SearchPayload } | null>(null);
  // 서버 검색이 실패한 검색어와 다시 묻기 횟수 — 실패가 결과 없음처럼 조용히 빠졌다
  const [serverFailed, setServerFailed] = useState<string | null>(null), [attempt, setAttempt] = useState(0);
  const button = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const needle = q.trim().toLowerCase();
  const [recordTerm, setRecordTerm] = useState("");
  useEffect(() => {
    if (!open || !needle) { setRecordTerm(""); return; }
    const timer = window.setTimeout(() => setRecordTerm(needle), SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [open, needle]);
  const recordQuery = new URLSearchParams({ q: recordTerm, limit: "8" });
  for (const [code, words] of Object.entries(TYPES)) if (needle && L(...words).toLowerCase().includes(needle)) recordQuery.append("types", code);
  const records = useApi<RecordsResponse>(open && needle && recordTerm === needle ? `${RECORDS_PATH}?${recordQuery}` : null);
  // 계정 연결 이름은 대시보드 띠·알림과 같은 규칙(서비스 이름 · 연결) — 카탈로그는 검색 창을 열 때만 읽는다
  const catalog = useApi<Catalog>(open ? CATALOG_PATH : null);
  const pendingPages = useRef(new Set<string>());
  const [pageError, setPageError] = useState("");

  const show = useCallback(() => { if (input.current) { input.current.focus(); return; } setOpen(true); setQ(""); setCursor(0); }, []);
  const hide = useCallback((restore = true) => { setOpen(false); if (restore) button.current?.focus(); }, []);
  useSlashKey(show);
  // Ctrl+K · Cmd+K: 입력 중에도 연다
  useEffect(() => {
    const key = (event: globalThis.KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === "k") { event.preventDefault(); show(); }
    };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, [show]);

  // 창 자리: 검색칸 자리에 겹쳐 띄운다(검색칸 아래에 두면 입력란이 위아래 두 개로 보였다), 화면 밖으로 나가지 않게
  useLayoutEffect(() => {
    if (!open) return;
    const place = () => {
      const box = button.current?.getBoundingClientRect(), node = panel.current;
      if (!box || !node) return;
      const page = document.documentElement.clientWidth, width = Math.min(620, page - 16);
      node.style.width = `${width}px`;
      node.style.left = `${Math.max(8, Math.min(box.left + box.width / 2 - width / 2, page - width - 8))}px`;
      node.style.top = `${box.top}px`;
    };
    place();
    input.current?.focus();
    window.addEventListener("resize", place);
    // 창 · 검색칸 밖을 누르면 닫는다
    const outside = (event: PointerEvent) => {
      const target = event.target as Node;
      if (!panel.current?.contains(target) && !button.current?.contains(target)) hide(false);
    };
    document.addEventListener("pointerdown", outside);
    return () => { window.removeEventListener("resize", place); document.removeEventListener("pointerdown", outside); };
  }, [open, hide]);

  // 서버 검색과 구성원은 두 글자부터, 입력이 멈춘 뒤에 묻는다
  useEffect(() => {
    if (!open || needle.length < 2) { setServer(null); return; }
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      api<SearchPayload>(`search?q=${encodeURIComponent(needle)}&limit=8`, { signal: controller.signal })
        .then(data => { if (!controller.signal.aborted) { setServer({ query: needle, data }); setServerFailed(null); } })
        .catch(() => { if (!controller.signal.aborted) { setServer(null); setServerFailed(needle); } });
    }, SEARCH_DEBOUNCE_MS);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [needle, open, attempt]);

  const more = useCallback(async (query: string, kind: string, offset: number) => {
    const key = JSON.stringify([query, kind, offset]);
    if (pendingPages.current.has(key)) return;
    pendingPages.current.add(key);
    try {
      const data = await api<SearchPayload>(`search?q=${encodeURIComponent(query)}&kind=${kind}&offset=${offset}&limit=50`);
      const next = data.groups.find(group => group.kind === kind && group.permitted);
      if (!next) return;
      setServer(current => current?.query !== query ? current : { query, data: { groups: current.data.groups.map(group =>
        group.kind === kind && group.items.length === offset ? { ...next, items: [...group.items, ...next.items] } : group) } });
      setPageError("");
    } catch { setPageError(key); } finally { pendingPages.current.delete(key); }
  }, []);
  const prefs = usePreferences();
  const groups = useMemo(() => {
    const visit = (view: ViewId, params?: Record<string, string>) => () => { hide(false); go(view, params); };
    // 빈 칸: 최근 본 화면 5개
    if (!needle) return [[L("최근 본 화면", "Recently visited"), prefs.recent.map(v => screenOf(v.key))
      .filter((screen): screen is NonNullable<ReturnType<typeof screenOf>> => Boolean(screen)).slice(0, 5)
      .map(screen => ({ key: `recent:${screen.key}`, title: `${L(...screen.label)}${screen.tab ? ` › ${L(...screen.tab)}` : ""}`,
        sub: L(...screen.section.label), icon: "history" as IconName, open: visit(screen.view, screen.params) }))]].filter(([, items]) => items.length) as [string, Item[]][];
    const screens: [number, Item][] = [], features: [number, Item][] = [];
    const reachable = new Map<ViewId, { section: Words; label: Words; icon: IconName }>();
    for (const item of [...NAV_SECTIONS.flatMap(group => group.items), ...LINKED_SCREENS]) {
      const shortcut = item.params ? "?" + new URLSearchParams(item.params) : "";
      const section = (shortcut && NAV_SECTIONS.find(group => group.items.includes(item))) || navSection(item.id);
      if (!shortcut) reachable.set(item.id, { section: section.label, label: item.label, icon: item.icon });
      screens.push([score(needle, `${item.label[0]} ${item.label[1]}`, `${section.label[0]} ${section.label[1]}`),
        { key: `screen:${item.id}${shortcut}`, title: L(...item.label), sub: L(...section.label), icon: item.icon, open: visit(item.id, item.params) }]);
    }
    for (const [view, param, tab, label] of SCREEN_TABS) {
      const at = reachable.get(view);
      if (!at) continue;
      screens.push([score(needle, `${label[0]} ${label[1]}`, `${at.label[0]} ${at.label[1]}`),
        { key: `tab:${view}:${tab}`, title: L(...label), sub: `${L(...at.section)} › ${L(...at.label)}`, icon: at.icon, open: visit(view, { [param]: tab }) }]);
    }
    for (const [label, view, params, words] of FEATURES) {
      const at = reachable.get(view);
      if (!at) continue;
      features.push([score(needle, `${label[0]} ${label[1]}`, words),
        { key: `feature:${label[1]}`, title: L(...label), sub: `${L(...at.section)} › ${L(...at.label)}`, icon: at.icon, open: visit(view, params) }]);
    }
    const credentials: [number, Item][] = (records.data?.items ?? []).map(c => [
      score(needle, c.name || "", [c.hint, typeLabel(c.credential_type, L), c.credential_type, serviceName(c.provider), c.issuer?.name,
        ...c.exposures.map(e => `${e.resource_name} ${e.location} ${e.slack?.author_name ?? e.author ?? ""}`), ...c.tags].filter(Boolean).join(" ")),
      { key: `credential:${c.id}`, title: c.name || typeLabel(c.credential_type, L), provider: c.provider, risk: c.risk,
        sub: [c.hint, serviceName(c.provider)].filter(Boolean).join(" · "), open: visit(c.exposed ? "exposed" : "inventory", { id: c.id }) }]);
    // 새 검색어의 응답을 기다리는 동안 앞 검색어의 사람·서버 결과를 고를 수 없게 한다.
    const credentialGroup = L("자격증명", "Credentials");
    const found: [string, Item[]][] = [[L("화면", "Screens"), top(screens, 5)], [L("기능", "Features"), top(features, 5)],
      [credentialGroup, top(credentials, 8)]];
    // 계정 연결은 역할에 맞는 화면, 콘텐츠 연결·연동 대상 계정의 설정은 관리자에게만 연다
    // 묶음 이름은 연동 서비스 화면의 구역 이름과 같게("계정 연결"·"콘텐츠 연결"이었다)
    const serverName: Record<string, string> = { provider_connection: L("계정·발급 목록 연동", "Account and inventory connections"),
      connection: L("콘텐츠 검사 위치 연동", "Content scan connections"), aws_account: L("연동 대상 계정", "Integration accounts"),
      asset: L("검사 대상", "Scan targets"), managed_object: L("발급·보관 항목", "Issued and stored objects") };
    for (const group of server?.query === needle ? server.data.groups : []) {
      if (!group.permitted) continue;
      const size = group.items.length, total = group.total ?? size;
      if (!total && !group.partial) continue;
      const count = size < total ? `${size}/${total}` : `${total}`;
      const partial = group.partial ? L(" · 부분 수집", " · Partial catalog") : "";
      let result: Item[];
      if (group.kind === "finding") {
        const local = found.find(([name]) => name === credentialGroup)!;
        const mapped = new Map(local[1].map(item => [item.key, item]));
        for (const hit of group.items) {
          if (!hit.credential_id) continue;
          const id = `credential:${hit.credential_id}`, key = `credential:${id}`;
          if (!mapped.has(key)) mapped.set(key, { key, title: typeLabel(hit.label, L), provider: hit.provider,
            sub: [hit.context, hit.detail].filter(Boolean).join(" · "), open: visit("inventory", { id }) });
        }
        local[0] = L(`자격증명 · 노출 ${count}`, `Credentials · findings ${count}`);
        local[1] = result = [...mapped.values()];
      } else {
        result = group.items.map(hit => ({
          key: `${group.kind}:${hit.id}`, provider: hit.provider,
          title: (hit.kind === "provider_connection" || hit.kind === "connection") && hit.provider ? serviceConnectionTitle(catalog.data?.providers.find(d => d.provider === hit.provider), { name: hit.label, target: {} }, hit.provider, L) : hit.label,
          // 콘텐츠 연결의 detail은 원문 상태 코드("ACTIVE")라 멈춘 것만 "중지"로
          sub: [hit.context, hit.kind === "managed_object" && hit.detail ? objectKindName(hit.detail, L)
            : hit.kind === "connection" ? (hit.detail === "DISABLED" || hit.detail === "PAUSED" ? L("중지", "Stopped") : null) : hit.detail].filter(Boolean).join(" · "),
          open: hit.kind === "provider_connection" ? visit("sources", { edit: hit.id })
            : hit.kind === "aws_account" || hit.kind === "connection" ? visit("sources", { account: hit.id })
            : hit.kind === "managed_object" ? visit("inventory", { entity: hit.id })
            : visit("scans", { connection: hit.connection_id ?? "", catalog: hit.connection_kind ?? "", resource: hit.resource_id ?? "" }),
        }));
        found.push([`${serverName[group.kind] ?? group.kind} · ${count}${partial}`, result]);
      }
      if (size < total) {
        const failed = pageError === JSON.stringify([needle, group.kind, size]);
        result.push({ key: `more:${group.kind}`, title: failed ? L("다시 시도", "Retry") : L("더 보기", "Show more"),
          icon: "list", open: () => { void more(needle, group.kind, size); } });
      } else if (!size && group.partial) {
        result.push({ key: "partial:asset", title: L("수집된 범위에서 일치 항목 없음", "No matches in the collected catalog"),
          icon: "search", open: () => input.current?.focus() });
      }
    }
    const shown = found.filter(([, items]) => items.length);
    if (serverFailed === needle) shown.push(["", [{ key: "server-failed", title: L("일부 검색 결과를 불러오지 못했습니다 · 다시 시도", "Some results could not be loaded · Retry"),
      icon: "refresh", open: () => setAttempt(n => n + 1) }]]);
    shown.push(["", [{ key: "all", title: L(`자격증명 목록에서 ‘${q.trim()}’ 검색`, `Search ‘${q.trim()}’ in the credential list`), icon: "search",
      open: visit("inventory", { q: q.trim() }) }]]);
    return shown;
  }, [needle, q, records.data, server, serverFailed, catalog.data, L, go, hide, prefs.recent, pageError, more]);

  const flat = groups.flatMap(([, items]) => items);
  const at = Math.min(cursor, Math.max(0, flat.length - 1));
  const keys = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
    if (event.key === "Escape") { event.preventDefault(); hide(); }
    else if (event.key === "ArrowDown" && flat.length) { event.preventDefault(); setCursor((at + 1) % flat.length); }
    else if (event.key === "ArrowUp" && flat.length) { event.preventDefault(); setCursor((at - 1 + flat.length) % flat.length); }
    else if (event.key === "Enter" && flat[at]) { event.preventDefault(); flat[at].open(); }
  };
  useEffect(() => { document.getElementById(`gs-item-${at}`)?.scrollIntoView({ block: "nearest" }); }, [at]);

  let index = 0;
  return <>
    <button type="button" ref={button} id="global-search-button" className="gn-search" aria-haspopup="dialog" aria-expanded={open}
      onClick={() => (open ? hide(false) : show())}><Ic name="search" size={17} /><span className="clip">{L("통합 검색", "Search")}</span></button>
    {open ? <div className="gs-panel" ref={panel} role="dialog" aria-label={L("통합 검색", "Search")}>
      <label className="gs-in"><Ic name="search" size={18} /><span className="sr">{L("통합 검색", "Search")}</span>
        <input ref={input} value={q} autoComplete="off" role="combobox" aria-expanded="true" aria-controls="gs-list"
          aria-activedescendant={flat.length ? `gs-item-${at}` : undefined}
          placeholder={L("자격증명 · 화면 · 기능 검색", "Search credentials, screens and features")}
          onChange={event => { setQ(event.target.value); setCursor(0); }} onKeyDown={keys} />
      </label>
      <div className="gs-body" id="gs-list" role="listbox">
        {groups.map(([label, items]) => <div key={label || "all"}>
            {label ? <div className="gs-glabel">{label}</div> : <div className="gs-sep" />}
            {items.map(item => {
              const mine = index++;
              return <button type="button" key={item.key} id={`gs-item-${mine}`} className={cls("gs-item", mine === at && "on")} role="option"
                aria-selected={mine === at} onMouseMove={() => setCursor(mine)} onClick={item.open}>
                {item.provider ? <Logo id={item.provider} size={26} /> : <span className="gs-ic"><Ic name={item.icon ?? "grid"} size={16} /></span>}
                <span className="gs-text"><span className="gs-t">{item.title}</span>{item.sub ? <span className="gs-s">{item.sub}</span> : null}</span>
                {item.risk ? <RiskTag level={item.risk} /> : null}
              </button>;
            })}
          </div>)}
      </div>
      <div className="gs-foot">{L("위아래 화살표로 고르기 · Enter 열기 · Esc 닫기", "Arrow keys to move · Enter to open · Esc to close")}</div>
    </div> : null}
  </>;
}

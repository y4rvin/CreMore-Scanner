"use client";
import { CATALOG_REFRESH_TIMEOUT_MS, ONBOARDING_POLL_MS } from "@/lib/client-config";

/* 검사 대상 창(디자인의 창 모양)
 *
 * 1. 연동의 노출 검사가 읽는 곳마다(AWS 계정의 버킷, 소스의 저장소·페이지) 읽을 수 있는 것을 나열하고,
 *    관리자가 고르고 범위를 좁힌다
 * 2. 고른 것·주기·이유를 확인하고 승인된 범위로 저장하며, 원하면 검사를 시작한다
 * 3. 곳마다 저장·시작 결과를 보인다
 *
 * SaaS·클라우드가 나열한 리소스만 고를 수 있고, 나열은 읽기를 승인하지 않는다.
 */

import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from "react";

import { useDisplayTimezone } from "@/components/display-timezone";
import { useLocale } from "@/components/locale";
import { reasonText, send, useApi, useSaved } from "@/console/data";
import { Ic, Tick } from "@/console/icons";
import { Modal } from "@/console/layer";
import { Logo } from "@/console/logos";
import { PageNavigation, usePageHistory } from "@/console/pagination";
import type { ViewProps } from "@/console/shell";
import { josa, rel, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { AreaField, Banner, Check, cls, EmptyRow, Loading, SearchBox, Seg, StateChip, Switch, Tabs, TextField } from "@/console/ui";
import { detailText } from "@/console/views/integrations/model";
import { CONNECTIONS_PATH, type ProviderConnection } from "@/console/connection-model";
import { type ScopeTarget, scopeTargets, unitOf } from "@/console/views/integrations/scope";
import {
  blockingWarning, type Change, changes, defaultRoot, defaultText, facts, flipExcluded, folderState, fullScanText, INSTALLATION_DEFAULT, kindName, lines, narrowed,
  narrowOf, needsReview, pickable, profileBody, reachText, readiness, readsItem, FULL_SCHEDULES, NEW_SCHEDULE, placeChoice, rootProblem, type SavedProfile, SCHEDULES, scheduleText,
  sharedChoice, toggleFolder,
} from "@/console/views/integrations/targets-model";
import { projectScopeCatalog, type ScopeCatalog, type ScopeResource, type ScopeSelection } from "@/lib/scan-scope";
import { api, DashboardAPIError } from "@/lib/dashboard-api";

// 보기 단추: 자동 포함을 켠 곳은 목록 전체가 기본이라 제외한 것을, 끈 곳은 체크한 것을 모아 본다
type Only = "all" | "chosen" | "excluded";
type Query = { q: string; type: string; only: Only };
type Board = {
  saved: SavedProfile | null; savedReady: boolean; savedError: string | null;
  chosen: Map<string, ScopeSelection>; known: Map<string, ScopeResource>;
  page: ScopeCatalog | null; loading: boolean; error: string | null; refreshing: boolean;
  query: Query; cursors: string[]; open: string | null;
  /** 앞으로 생기는 것도 검사(켜면 목록에서 끄지 않은 것도 읽는다)와 목록에서 끈 것 */
  includeNew: boolean; excluded: Set<string>;
};
type Outcome = { target: ScopeTarget; state: "saved" | "started" | "failed" | "start_failed" | "kept"; count: number; code?: string };
function outcomeTitle(outcomes: Outcome[], L: Say) {
  const failures = outcomes.filter(row => row.state === "failed" || row.state === "start_failed").length;
  if (failures && failures === outcomes.length) return L("요청을 완료하지 못했습니다", "Request did not complete");
  if (failures) return L("일부 대상만 완료했습니다", "Some targets completed");
  return outcomes.some(row => row.state === "started") ? L("검사를 시작했습니다", "The scan started") : L("검사 대상을 저장했습니다", "Scan targets saved");
}
// 설치의 전체 검사 기본 주기(자기 주기 없이 저장한 곳이 따른다)와 변경 감지가 도는지(settings/scan-triggers)
type Cadence = { schedules?: { full_scan_default_minutes?: number; full_scan_start_minute?: number };
  change_feeds?: { enabled?: boolean } };

const PAGE = 50;
const REFRESHING = new Set(["REFRESH_QUEUED", "REFRESH_RUNNING"]);
const sleep = (ms: number) => new Promise(resolve => window.setTimeout(resolve, ms));
const base = (target: ScopeTarget) => `connections/${target.kind}/${encodeURIComponent(target.id)}`;
const blank = (): Board => ({
  saved: null, savedReady: false, savedError: null, chosen: new Map(), known: new Map(), page: null, loading: false, error: null,
  refreshing: false, query: { q: "", type: "", only: "all" }, cursors: [""], open: null, includeNew: false, excluded: new Set(),
});
/** 저장된 범위에서 창이 들고 있는 고른 것·끈 것·새 리소스 읽기. 저장된 범위가 없는 곳은 새 리소스도 읽는 채로 시작한다
 * (새로 만드는 범위는 기본 켬, 이미 승인한 범위는 저장된 값 그대로) */
const fromSaved = (profile: SavedProfile | null, takesNewResources: boolean) => ({
  chosen: new Map((profile?.selected_roots ?? []).map(root => [root.resource_id, root])),
  // 새 리소스를 받지 않는 곳(Notion)은 저장된 값이 켜져 있어도 끈 채로 둔다 — 서버도 그곳의 새 리소스는 읽지 않는다
  // (scope_engine NEW_RESOURCE_TYPES). 켠 채로 두면 고르지 않은 줄이 "자동 포함"으로 체크돼 선택 항목 수와 어긋났다
  includeNew: takesNewResources && (profile ? Boolean(profile.include_new_resources) : true), excluded: new Set(profile?.excluded_ids ?? []),
});
/** 새 리소스(앞으로 생기는 저장소·프로젝트·버킷)를 읽을 수 있는 곳: Notion은 페이지의 하위 포함으로 따로 정한다 */
const takesNew = (target: ScopeTarget) => target.sourceType !== "notion";
/** 이 곳의 선택(대상 고르기 아래 줄·확인 단계 머리·결과): 자동 포함을 켜면 체크한 수가 아니라 목록 전체와 제외한 수 —
 * "고른 곳 3개"·"저장소 0개"가 체크 표시나 "목록 전체"와 맞지 않았다 */
function selectionText(board: Board, target: ScopeTarget, count: number, L: Say) {
  return board.includeNew && takesNew(target)
    ? L(`선택 항목: 목록 전체${board.excluded.size ? ` · 제외 ${board.excluded.size}` : ""}`, `Selected: whole list${board.excluded.size ? ` · ${board.excluded.size} excluded` : ""}`)
    : L(`선택 항목: ${count}`, `Selected: ${count}`);
}
/** 보기 단추로 거를 ID: 제외 항목이면 목록에서 체크를 해제한 것, 선택 항목이면 체크한 것 */
const filterIds = (board: Board, only: Only) => only === "excluded" ? [...board.excluded] : [...board.chosen.keys()];
/** 읽기 범위를 정하는 단추 이름: 정하는 것을 그대로 부른다("범위 좁히기"는 무엇을 하는지·누를 수 있는지 몰랐다) */
function narrowLabel(narrow: string, L: Say) {
  if (narrow === "repo") return L("브랜치·경로 설정", "Branch & paths");
  // 버킷의 접두어는 사실상 버킷 안 폴더 경로라 저장소처럼 "경로"로, Notion 데이터베이스의 행은 하나하나가 페이지라 "페이지"로 부른다.
  // "고르기"는 "선택 항목"에 맞춰 "선택"
  if (narrow === "bucket") return L("경로 설정", "Paths");
  if (narrow === "folders") return L("폴더 선택", "Choose folders");
  return L("페이지 선택", "Choose pages");
}

/** 검사할 곳의 이름, AWS면 "계정 <ID>" */
function targetName(target: ScopeTarget, L: Say) {
  return target.kind === "aws" ? L(`계정 ${target.name}`, `Account ${target.name}`) : target.name || L("연결된 소스", "Connected source");
}

/** 거절의 앞 코드, API 오류가 아니면 UNREACHABLE */
function errorCode(reason: unknown) {
  return reason instanceof DashboardAPIError ? reason.message.split(":", 1)[0].trim() : "UNREACHABLE";
}

/** 저장을 막는 문제 코드의 문구, 모르는 코드면 undefined */
function problemText(code: string, L: Say) {
  return ({
    BUCKET_OBJECT_SELECTION_REQUIRED: L("읽을 객체를 정하지 않은 버킷이 있습니다. 모든 객체를 고르거나 경로를 넣으세요.", "A bucket has no objects chosen. Choose every object or enter paths."),
    DATA_SOURCE_ROWS_REQUIRED: L("페이지를 선택하지 않은 데이터베이스가 있습니다.", "A database has no pages chosen."),
    DATA_SOURCE_PAGE_MODE_INVALID: L("데이터베이스는 선택한 페이지를 읽습니다.", "A database is read through the pages you choose."),
    FUTURE_DESCENDANTS_NOT_SUPPORTED: L("나중에 생길 하위 항목은 미리 고를 수 없습니다.", "Future descendants cannot be chosen in advance."),
    SCOPE_CATALOG_CHANGED: L("1단계에서 본 뒤 목록이 바뀌었습니다. 1단계에서 목록을 다시 확인한 뒤 저장하세요.", "The list changed after you reviewed it in step 1. Review it again in step 1, then save."),
    SCOPE_CATALOG_NOT_COLLECTED: L("목록을 아직 가져오지 않았습니다. 목록을 새로 고친 뒤 고르세요.", "The list has not been read yet. Refresh it, then choose."),
    SCOPE_VERSION_CONFLICT: L("다른 관리자가 먼저 저장했습니다. 다시 열어 새 내용에서 고르세요.", "Another administrator saved first. Reopen and choose on the new version."),
    SCOPE_PLAN_NOT_EXECUTABLE: L("저장했지만 지금 실행할 수 없는 대상이 있습니다. 수집·탐지 현황에서 이유를 확인하세요.", "Saved, but it cannot run right now. See why under Collection & detection status."),
    NEEDS_SCOPE_REVIEW: L("연동 인증이 바뀌어 이 검사 범위를 다시 승인해야 합니다. 대상을 확인하고 저장하세요.", "The integration sign-in changed, so this scan scope needs approval again. Review the targets and save."),
    UNRESOLVED_ROOTS_SKIPPED: L("고른 대상 가운데 목록에 없거나 읽을 수 없게 된 것이 있습니다. 목록을 새로 고친 뒤 다시 고르세요.", "Some chosen targets are no longer listed or readable. Refresh the list and choose again."),
    SCOPE_CATALOG_RECHECK_REQUIRED: L("목록을 읽은 지 오래됐습니다. ‘목록 새로 고침’을 누른 뒤 다시 저장하세요.", "The list is too old. Press Refresh list, then save again."),
    NO_TARGETS_SELECTED: L("검사할 대상이 없습니다. 목록에서 대상을 고르세요.", "Nothing is chosen to scan. Choose targets from the list."),
    SCOPE_PLAN_STALE: L("이 창을 연 뒤 검사 범위가 바뀌었습니다. 창을 다시 열어 시작하세요.", "The scan scope changed after you opened this window. Reopen it and start again."),
    CONNECTION_PAUSED: L("연동이 꺼져 있어 저장할 수 없습니다.", "The integration is turned off."),
    CONNECTION_DISABLED: L("연동이 꺼져 있어 저장할 수 없습니다.", "The integration is turned off."),
    CATALOG_REFRESH_TIMEOUT: L("목록을 가져오는 데 시간이 오래 걸립니다. 잠시 뒤 다시 열어 보세요.", "Reading the list is taking long. Open it again in a moment."),
  } as Record<string, string>)[code];
}

type Props = { conn: ProviderConnection; onClose: () => void; go: ViewProps["go"]; can: ViewProps["can"]; /** 화면 연결 이름(`connectionTitle`), 없으면 저장 이름 */ title?: string };

/**
 * 검사 대상 창: 연동 목록에는 곳마다의 이름이 없어 창이 연결을 직접 읽는다
 *
 * @param conn 연동
 * @param onClose 창을 닫는 함수
 * @param go 다른 화면으로 이동하는 함수
 * @param can 그 화면을 열 수 있을 때만 링크를 보이도록 확인하는 함수
 */
export function TargetsModal({ conn, onClose, go, can, title }: Props) {
  const L = useL();
  const detail = useApi<ProviderConnection>(`${CONNECTIONS_PATH}/${conn.id}`);
  if (detail.data) return <TargetsWindow conn={detail.data} onClose={onClose} go={go} can={can} title={title} />;
  return <Modal onClose={onClose} labelledBy="tg-title" className="integ tg">
    <h2 id="tg-title"><Logo id={conn.provider} size={26} />{title || conn.name} <small>{L("검사 대상", "Scan targets")}</small></h2>
    {detail.error ? <Banner tone="bad" icon="alert">{reasonText(detail.error, L)}</Banner> : <Loading />}
    <div className="modal-foot"><button type="button" className="ghost-btn" onClick={onClose}>{L("닫기", "Close")}</button></div>
  </Modal>;
}

/** 검사 대상 창 본문(파일 머리의 1~3단계) */
function TargetsWindow({ conn, onClose, go, can, title }: Props) {
  const L = useL();
  const locale = useLocale();
  const zone = useDisplayTimezone();
  const changed = useSaved();
  const triggerView = useApi<Cadence>("settings/scan-triggers", { every: 0 }).data;
  const installation = triggerView?.schedules;
  const feedsOn = triggerView?.change_feeds?.enabled;
  const targets = useMemo(() => scopeTargets(conn), [conn]);
  const [active, setActive] = useState(targets[0]?.id ?? "");
  const [boards, setBoards] = useState<Record<string, Board>>(() => Object.fromEntries(targets.map(t => [t.id, blank()])));
  const [step, setStep] = useState<1 | 2 | 3>(1);
  // 모든 곳에 적용할 관리자의 선택. 건드리기 전에는 null이고, 그동안 곳마다 저장된 값을 유지한다
  const [schedule, setSchedule] = useState<number | null>(null);
  const [fullSchedule, setFullSchedule] = useState<number | null>(null);
  const [events, setEvents] = useState<boolean | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState<"save" | "start" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [outcomes, setOutcomes] = useState<Outcome[]>([]);
  // 창을 닫은 뒤 도착한 응답은 버린다(개발 모드의 다시 마운트는 창을 다시 연다)
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  const update = useCallback((id: string, change: (board: Board) => Partial<Board>) =>
    setBoards(all => ({ ...all, [id]: { ...(all[id] ?? blank()), ...change(all[id] ?? blank()) } })), []);
  const boardsRef = useRef(boards);
  boardsRef.current = boards;
  const target = targets.find(t => t.id === active) ?? targets[0];
  const board = target ? boards[target.id] ?? blank() : blank();

  const pageRequests = useRef(new Map<string, number>());
  const loadPage = useCallback(async (t: ScopeTarget, query: Query, cursor: string, ids: string[]) => {
    const request = (pageRequests.current.get(t.id) ?? 0) + 1;
    pageRequests.current.set(t.id, request);
    update(t.id, () => ({ loading: true, error: null }));
    try {
      const params = { q: query.q.trim(), resource_type: query.type, sort: "name_asc", page_size: PAGE, ...(cursor ? { cursor } : {}) };
      const raw = query.only !== "all"
        ? await send<unknown>(`${base(t)}/resources/search`, "POST", { ...params, selected: "true", selected_ids: [...ids].sort() })
        : await api<unknown>(`${base(t)}/resources?${new URLSearchParams(Object.entries(params).filter(([, v]) => v !== "").map(([k, v]) => [k, String(v)])).toString()}`);
      const page = projectScopeCatalog(raw, { kind: t.kind, connection_id: t.id });
      if (!alive.current || pageRequests.current.get(t.id) !== request) return null;
      update(t.id, board => {
        const known = new Map(board.known);
        for (const item of page.items) known.set(item.id, item);
        return { page, known, loading: false };
      });
      return page;
    } catch (reason) {
      if (alive.current && pageRequests.current.get(t.id) === request) update(t.id, () => ({ loading: false, error: reasonText(reason, L) }));
      return null;
    }
  }, [update, L]);

  // 목록 새로 고침: 끝날 때까지 최대 3분 기다린 뒤 첫 쪽을 다시 읽는다
  const refresh = useCallback(async (t: ScopeTarget) => {
    update(t.id, () => ({ refreshing: true, error: null }));
    try {
      let view = await send<{ reason_code?: string; catalog_snapshot_id: string }>(`${base(t)}/resources/refresh`, "POST");
      const began = Date.now();
      while (REFRESHING.has(view.reason_code ?? "")) {
        if (!alive.current) return;
        if (Date.now() - began > CATALOG_REFRESH_TIMEOUT_MS) { update(t.id, () => ({ refreshing: false, error: problemText("CATALOG_REFRESH_TIMEOUT", L) ?? null })); return; }
        await sleep(ONBOARDING_POLL_MS);
        view = await api<{ reason_code?: string; catalog_snapshot_id: string }>(`${base(t)}/resources?page_size=1`);
      }
      if (!alive.current) return;
      update(t.id, board => ({ refreshing: false, cursors: [""], query: { ...board.query, only: "all" } }));
      await loadPage(t, { ...(boardsRef.current[t.id]?.query ?? blank().query), only: "all" }, "", []);
    } catch (reason) {
      if (alive.current) update(t.id, () => ({ refreshing: false, error: reasonText(reason, L) }));
    }
  }, [update, loadPage, L]);

  // 곳마다 저장된 선택은 한꺼번에 읽는다(탭이 그 수를 센다). 목록은 그 탭을 열 때 읽으므로 계정이 많은 연동도
  // 한꺼번에 나열하지 않는다. 한 번도 읽지 않은 목록은 이때 새로 고친다.
  const loadSaved = async (t: ScopeTarget) => {
    update(t.id, () => ({ savedReady: false, savedError: null }));
    try {
      const saved = await api<{ profiles: SavedProfile[] }>(`${base(t)}/scan-scope-profiles`);
      const profile = saved.profiles[0] ?? null;
      if (!alive.current) return;
      update(t.id, () => ({ saved: profile, savedReady: true, ...fromSaved(profile, takesNew(t)) }));
    } catch (reason) {
      if (alive.current) update(t.id, () => ({ savedReady: true, savedError: reasonText(reason, L) }));
    }
  };
  useEffect(() => {
    for (const t of targets) void loadSaved(t);
    // Read existing selections once after opening this window.
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    const t = targets.find(item => item.id === active) ?? targets[0];
    const b = t ? boardsRef.current[t.id] : undefined;
    if (!t || b?.page || b?.loading || b?.refreshing) return;
    void (async () => {
      const page = await loadPage(t, b?.query ?? blank().query, "", []);
      if (page && !page.items.length && !page.catalog_snapshot_id) await refresh(t);
    })();
  }, [active]); // eslint-disable-line react-hooks/exhaustive-deps

  const setQuery = (change: Partial<Query>) => {
    if (!target) return;
    const query = { ...board.query, ...change };
    update(target.id, () => ({ query, cursors: [""] }));
    void loadPage(target, query, "", filterIds(board, query.only));
  };

  const editableSelection = board.savedReady && !board.savedError;
  const choose = (item: ScopeResource, on: boolean) => {
    if (!target || !editableSelection) return;
    update(target.id, b => {
      const chosen = new Map(b.chosen);
      if (on) chosen.set(item.id, b.saved?.selected_roots.find(root => root.resource_id === item.id) ?? defaultRoot(item));
      else chosen.delete(item.id);
      return { chosen, excluded: flipExcluded(b.excluded, item.id, on, b.includeNew), open: on ? b.open : b.open === item.id ? null : b.open };
    });
  };
  // 목록 한 줄을 읽는지: 고른 것, 또는 "앞으로 생기는 것도 검사"를 켠 곳에서 끄지 않은 것
  const reads = (b: Board, item: ScopeResource) => readsItem(b.chosen.has(item.id), b.includeNew, b.excluded.has(item.id), pickable(item).ok);
  const setIncludeNew = (on: boolean) => {
    if (!target || !editableSelection) return;
    update(target.id, () => ({ includeNew: on }));
    // 보기 단추가 거르는 것이 바뀐다(켬은 제외 항목, 끔은 선택 항목): 거른 채로 두면 다른 것을 걸러 전체 보기로 돌린다
    if (board.query.only !== "all") setQuery({ only: "all" });
  };
  const setRoot = (id: string, root: ScopeSelection) => {
    if (!target || !editableSelection) return;
    update(target.id, b => { const chosen = new Map(b.chosen); chosen.set(id, root); return { chosen }; });
  };

  const pickableOnPage = (board.page?.items ?? []).filter(item => pickable(item).ok || board.chosen.has(item.id));
  const allOnPage = pickableOnPage.length > 0 && pickableOnPage.every(item => reads(board, item));
  const toggleAll = () => {
    if (!target || !editableSelection) return;
    update(target.id, b => {
      const chosen = new Map(b.chosen);
      let excluded = b.excluded;
      for (const item of pickableOnPage) {
        if (allOnPage) chosen.delete(item.id);
        else if (!chosen.has(item.id) && !reads(b, item)) chosen.set(item.id, b.saved?.selected_roots.find(root => root.resource_id === item.id) ?? defaultRoot(item));
        excluded = flipExcluded(excluded, item.id, !allOnPage, b.includeNew);
      }
      return { chosen, excluded };
    });
  };

  const perTarget = targets.map(t => {
    const b = boards[t.id] ?? blank();
    const roots = [...b.chosen.values()];
    const diff: Change = changes(b.saved?.selected_roots ?? [], b.chosen);
    const problems = roots.map(root => {
      const item = b.known.get(root.resource_id);
      return item ? rootProblem(root, item.resource_type) : null;
    }).filter((code): code is string => Boolean(code));
    // 고른 것의 수(단위 unitOf): Jenkins 폴더는 세지 않는다 — 단위가 "작업"이다. 폴더를 고르는 것은 그대로
    const counted = roots.filter(root => !b.known.get(root.resource_id)?.folder).length;
    // 앞으로 생기는 것도 검사를 켜고 끄거나, 켠 곳에서 끈 것을 바꿨다
    const savedExcluded = new Set(b.saved?.excluded_ids ?? []);
    const newChanged = b.includeNew !== Boolean(b.saved?.include_new_resources)
      || (b.includeNew && (b.excluded.size !== savedExcluded.size || [...b.excluded].some(id => !savedExcluded.has(id))));
    // 읽을 것이 있는 곳: 고른 것이 있거나 앞으로 생기는 것도 검사를 켰다
    const active = roots.length > 0 || b.includeNew;
    return { t, b, roots, counted, diff, problems, dirty: diff.added + diff.removed + diff.changed > 0 || newChanged, review: needsReview(b.saved),
      active, widened: b.includeNew && !b.saved?.include_new_resources };
  });
  const anyActive = perTarget.some(row => row.active);
  const anyDirty = perTarget.some(row => row.dirty);
  // 인증이 바뀌어 다시 승인을 기다리는 곳: 바뀐 것이 없어도 저장(다시 승인)할 수 있어야 한다
  const anyReview = perTarget.some(row => row.review);
  const reviewBanner = anyReview ? <Banner tone="warn" icon="alert">{L("연동 인증이 바뀌어 저장된 검사 대상을 다시 승인해야 합니다. 그동안 정기 검사와 변경 검사가 멈춰 있습니다. 대상을 확인하고 저장하세요.",
    "The integration sign-in changed, so the saved scan targets need approval again. Scheduled and change scans are paused until then. Review the targets and save.")}</Banner> : null;
  const eventsOf = (saved: SavedProfile) => saved.event_mode === "ENABLED";
  const savedPlaces = perTarget.filter(row => row.b.saved).map(row => row.b.saved!);
  // 관리자가 건드리기 전에는 저장된 모든 곳의 공통 값을 보이고, 값이 다른 곳은 저장된 대로 둔다
  const sharedSchedule = sharedChoice(savedPlaces.map(saved => saved.schedule_minutes));
  const sharedFull = sharedChoice(savedPlaces.map(saved => saved.full_scan_minutes ?? INSTALLATION_DEFAULT));
  // 처음 저장하는 곳은 관리자가 주기를 고르지 않으면 설치의 전체 검사 기본값을 따른다
  const shownFull = fullSchedule ?? sharedFull ?? INSTALLATION_DEFAULT;
  const fullOf = (b: Board) => placeChoice(fullSchedule, b.saved ? b.saved.full_scan_minutes ?? INSTALLATION_DEFAULT : undefined, shownFull);
  const sharedEvents = sharedChoice(savedPlaces.map(eventsOf));
  // 처음 저장하는 곳의 변경점 검사 주기는 1시간마다(바뀐 곳만 읽어 부담이 작다). 저장된 곳은 저장된 값 그대로
  const shownSchedule = schedule ?? sharedSchedule ?? NEW_SCHEDULE;
  const shownEvents = events ?? sharedEvents ?? false;
  const scheduleOf = (b: Board) => placeChoice(schedule, b.saved?.schedule_minutes, shownSchedule);
  const eventsFor = (b: Board) => placeChoice(events, b.saved ? eventsOf(b.saved) : undefined, shownEvents);
  const scheduleDirty = perTarget.some(row => row.b.saved && row.active && (scheduleOf(row.b) !== row.b.saved.schedule_minutes
    || fullOf(row.b) !== (row.b.saved.full_scan_minutes ?? INSTALLATION_DEFAULT)));
  const eventsDirty = perTarget.some(row => row.b.saved && row.active && eventsFor(row.b) !== eventsOf(row.b.saved));
  const problems = [...new Set(perTarget.flatMap(row => row.problems))];
  const ready = perTarget.every(row => row.b.savedReady && !row.b.savedError);

  // 확인 단계는 고른 것의 이름을 보인다. 다른 쪽에서 고른 것은 ID로 찾아 온다
  useEffect(() => {
    if (step !== 2) return;
    for (const { t, b } of perTarget) {
      const missing = [...b.chosen.keys()].filter(id => !b.known.has(id));
      if (!missing.length) continue;
      void send<unknown>(`${base(t)}/resources/search`, "POST", { selected: "true", selected_ids: missing.slice(0, 200).sort(), sort: "name_asc", page_size: 200 })
        .then(raw => {
          const page = projectScopeCatalog(raw, { kind: t.kind, connection_id: t.id });
          update(t.id, board => { const known = new Map(board.known); for (const item of page.items) known.set(item.id, item); return { known }; });
        }).catch(() => undefined);
    }
  }, [step]); // eslint-disable-line react-hooks/exhaustive-deps

  /** 고른 것을 곳마다 저장하고 start면 검사를 시작함, 새로 더하거나 바꾼 것이 있으면 먼저 권한을 다시 확인한다 */
  async function finish(start: boolean) {
    if (!ready || busy) return;
    setBusy(start ? "start" : "save");
    setError(null);
    // 새로 더하거나 넓힌 것(앞으로 생기는 것도 검사를 새로 켠 것 포함)이 있으면 먼저 권한을 다시 확인한다
    if (perTarget.some(row => row.diff.added || row.diff.changed || row.widened)) {
      try {
        let checked = await send<ProviderConnection>(`${CONNECTIONS_PATH}/${conn.id}/check`, "POST", { plans: conn.plans });
        const began = Date.now();
        while (!checked.checks.checked_at || Date.parse(checked.checks.checked_at) < Date.parse(checked.checks.requested_at ?? "") || checked.checks.stale) {
          if (!alive.current) return;
          if (Date.now() - began > CATALOG_REFRESH_TIMEOUT_MS) throw Error("PERMISSION_CHECK_REQUIRED");
          await sleep(ONBOARDING_POLL_MS);
          checked = await api<ProviderConnection>(`${CONNECTIONS_PATH}/${conn.id}`);
        }
        if (checked.checks.blockers?.length) {
          setError(checked.checks.blockers.map(row => `${row.subject ?? ""} ${row.permission ?? ""}: ${detailText(row.detail ?? row.status, L)}`).join(" · "));
          setBusy(null); return;
        }
      } catch (reason) { setError(reasonText(reason, L)); setBusy(null); return; }
    }
    const results: Outcome[] = [];
    const why = reason.trim() || L("검사 대상 화면에서 선택", "Chosen in the scan targets window");
    for (const { t, b, roots, counted, dirty, review, active } of perTarget) {
      // 아무것도 고르지 않은 곳은 선택 자체가 바뀌었을 때만 저장한다. 주기나 변경 검사만 바뀌었으면 저장하지 않는다
      const scheduleChanged = Boolean(b.saved && active) && (scheduleOf(b) !== b.saved!.schedule_minutes
        || fullOf(b) !== (b.saved!.full_scan_minutes ?? INSTALLATION_DEFAULT));
      const eventsChanged = Boolean(b.saved && active) && eventsFor(b) !== eventsOf(b.saved!);
      if (!dirty && !scheduleChanged && !eventsChanged && !review && !(start && active)) { if (active) results.push({ target: t, state: "kept", count: counted }); continue; }
      if (!active && !b.saved) continue;
      let starting = false;
      try {
        let profile = b.saved;
        // 다시 승인을 기다리는 곳은 바뀐 것이 없어도 저장한다(저장이 지금 인증으로 다시 승인한다)
        if (dirty || scheduleChanged || eventsChanged || review || !profile) {
          const snapshot = b.page?.catalog_snapshot_id || b.saved?.catalog_snapshot_id || "";
          const body = profileBody({ saved: b.saved ?? undefined, roots, snapshot, schedule: scheduleOf(b), fullScan: fullOf(b) === INSTALLATION_DEFAULT ? null : fullOf(b), reason: why,
            name: `${targetName(t, L)} · ${L("검사 대상", "Scan targets")}`, events: eventsFor(b),
            ...(takesNew(t) ? { includeNew: b.includeNew, excluded: [...b.excluded] } : {}) });
          profile = b.saved ? await send<SavedProfile>(`scan-scope-profiles/${b.saved.id}`, "PATCH", body)
            : await send<SavedProfile>(`${base(t)}/scan-scope-profiles`, "POST", body);
          update(t.id, () => ({ saved: profile, ...fromSaved(profile, takesNew(t)) }));
        }
        if (!start || !active || !profile) { results.push({ target: t, state: "saved", count: counted }); continue; }
        starting = true;
        const plan = await send<{ plan_id: string; executable: boolean; warnings?: string[] }>(`scan-scope-profiles/${profile.id}/preview`, "POST");
        // 실행할 수 없는 까닭(계획 경고 가운데 막는 것 — 다시 승인 필요 등)을 결과에 보인다
        if (!plan.executable) { results.push({ target: t, state: "start_failed", count: counted, code: blockingWarning(plan.warnings) }); continue; }
        // 실행은 늘 대기열에 들어간다. 작업자가 비면 다른 연결의 검사와 나란히 시작한다
        await send("scan-runs", "POST", { plan_id: plan.plan_id, profile_version: profile.version, mode: "BASELINE" });
        results.push({ target: t, state: "started", count: counted });
      } catch (reason) {
        const code = errorCode(reason);
        results.push({ target: t, state: starting ? "start_failed" : "failed", count: counted, code });
        if (code === "SCOPE_CATALOG_CHANGED" || code === "SCOPE_VERSION_CONFLICT") {
          setError(problemText(code, L) ?? reasonText(reason, L));
          setBusy(null);
          changed();
          return;
        }
      }
    }
    changed();
    setBusy(null);
    setOutcomes(results);
    setStep(3);
  }

  if (!target) {
    return <Modal onClose={onClose} labelledBy="tg-title" className="integ tg">
      <h2 id="tg-title"><Logo id={conn.provider} size={26} />{title || conn.name} <small>{L("검사 대상", "Scan targets")}</small></h2>
      <p className="ig-sub">{L("이 연동에는 노출을 검사할 곳이 없습니다.", "This integration has nowhere to scan for exposures.")}</p>
      <div className="modal-foot"><button type="button" className="ghost-btn" onClick={onClose}>{L("닫기", "Close")}</button></div>
    </Modal>;
  }

  const head = <h2 id="tg-title"><Logo id={conn.provider} size={26} />{title || conn.name} <small>{L("검사 대상", "Scan targets")}</small></h2>;

  // 3. 결과
  if (step === 3) {
    const started = outcomes.filter(o => o.state === "started");
    const failed = outcomes.filter(o => o.state === "failed" || o.state === "start_failed");
    return <Modal onClose={onClose} labelledBy="tg-title" className="integ tg">
      <div className="ig-done">
        <div className="big"><Ic name={failed.length ? "alert" : "checkCircle"} size={30} /></div>
        <h2 id="tg-title">{outcomeTitle(outcomes, L)}</h2>
        <p>{failed.length ? L("아래 대상별 결과를 확인하세요.", "Check the results for each target below.") : started.length ? L("결과는 수집·탐지 현황과 노출된 자격증명에 나타납니다.", "Results appear under Collection & detection status and on exposed credentials.")
          : L("저장한 주기에 맞춰 검사합니다. 바로 검사하려면 연동 메뉴의 ‘지금 수집’을 누르세요.", "Scans follow the saved schedule. To scan now, use Collect now in the integration menu.")}</p>
      </div>
      <div className="tg-outcomes">{outcomes.map(o => <div key={o.target.id} className="tg-outcome">
        <span className="tg-outcome-name">{targetName(o.target, L)}</span>
        <span className="ig-sub">{selectionText(boards[o.target.id] ?? blank(), o.target, o.count, L)}</span>
        {o.state === "started" ? <StateChip tone="running">{L("검사 시작", "Scan started")}</StateChip>
          : o.state === "start_failed" ? <><StateChip tone="bad" tip={o.code}>{L("범위 저장 · 검사 시작 실패", "Scope saved · scan did not start")}</StateChip>
            {problemText(o.code ?? "", L) ? <span className="ig-sub" style={{ flexBasis: "100%" }}>{problemText(o.code ?? "", L)}</span> : null}</>
          : o.state === "failed" ? <StateChip tone="bad" tip={o.code}>{problemText(o.code ?? "", L) ?? L("저장하지 못했습니다", "Not saved")}</StateChip>
            : o.state === "kept" ? <StateChip>{L("바뀐 것 없음", "Unchanged")}</StateChip>
              : <StateChip tone="ok">{L("저장 완료", "Saved")}</StateChip>}
      </div>)}</div>
      {failed.length ? <p className="ig-sub tg-note">{L("실패한 대상의 설정과 검사 상태를 다시 확인하세요.", "Review the settings and scan state of failed targets.")}</p> : null}
      <div className="modal-foot ig-foot-center">
        {can("scans") ? <button type="button" className="ghost-btn" onClick={() => { onClose(); go("scans", { connection: conn.id }); }}>{L("수집·탐지 현황 보기", "View collection & detection status")}</button> : null}
        <button type="button" className="primary-btn" onClick={onClose}>{L("닫기", "Close")}</button>
      </div>
    </Modal>;
  }

  const stepper = <ol className="ig-steps">
    {[L("대상 고르기", "Choose targets"), L("확인", "Review")].map((text, index) => {
      const n = index + 1;
      return <li key={text} aria-current={n === step ? "step" : undefined} className={n < step ? "done" : undefined}><span className="n">{n < step ? <Tick /> : n}</span>{text}</li>;
    })}
  </ol>;

  // 2. 확인
  if (step === 2) {
    const saving = perTarget.filter(row => row.active || row.b.saved);
    const mixedSchedule = schedule === null && sharedSchedule === null && savedPlaces.length > 1;
    const mixedEvents = events === null && sharedEvents === null && savedPlaces.length > 1;
    const options = [...new Set<number>([...SCHEDULES, shownSchedule, ...savedPlaces.map(saved => saved.schedule_minutes)])];
    return <Modal onClose={onClose} labelledBy="tg-title" className="integ tg" dismissable={!busy}>
      {head}{stepper}
      {reviewBanner}
      {error ? <Banner tone="bad" icon="alert" onClose={() => setError(null)}>{error}</Banner> : null}
      <div className="tg-review">{saving.map(({ t, b, roots, counted, diff, problems: rowProblems }) => {
        // 범위를 좁힌 선택은 어디까지 읽는지 함께 적고, 나머지는 이름만 적는다. 자동 포함을 켠 곳은 목록 전체를 읽으니
        // 브랜치·경로를 바꾼 것만 남긴다(체크한 이름만 늘어놓으면 그것만 검사하는 것처럼 읽혔다)
        const auto = b.includeNew && takesNew(t);
        const listed = auto ? roots.filter(root => { const item = b.known.get(root.resource_id); return !item || narrowed(root, item.resource_type); }) : roots;
        const named = listed.flatMap(root => {
          const item = b.known.get(root.resource_id);
          return item?.display_name ? [{ item, root }] : [];
        });
        const shown = named.slice(0, 8);
        const more = listed.length - shown.length;
        const place = targetName(t, L);
        // 같은 소유자가 제목에 명시된 저장소만 줄인다. 여러 소유자나 하위 그룹이 섞이면 모두 전체 경로로 구별한다.
        const owner = place.split(" · ").pop();
        const prefix = owner && named.every(({ item }) => {
          const parts = item.display_name.split("/");
          return narrowOf(item.resource_type) === "repo" && parts.length === 2 && parts[0] === owner && parts[1].length > 0;
        }) ? `${owner}/` : "";
        return <section key={t.id} className="tg-rev">
          <div className="tg-rev-head">
            <b>{place}</b>
            <span className="tg-rev-count">{selectionText(b, t, counted, L)}</span>
            {diff.added || diff.removed || diff.changed ? <span className="ig-sub">{L(`추가 ${diff.added} · 해제 ${diff.removed} · 범위 변경 ${diff.changed}`, `${diff.added} added · ${diff.removed} removed · ${diff.changed} narrowed`)}</span> : null}
          </div>
          {shown.length ? <ol className="tg-rev-list">{shown.map(({ item, root }) =>
            <li key={root.resource_id}>
              <span data-tip={prefix ? item.display_name : undefined}>{prefix ? <span className="sr">{prefix}</span> : null}{item.display_name.slice(prefix.length)}</span>
              {narrowed(root, item.resource_type) ? <span className="tg-rev-reach">{reachText(root, item.resource_type, L)}</span> : null}
            </li>)}</ol> : null}
          {more > 0 ? <span className="ig-sub">{L(`외 ${more}개`, `+${more} more`)}</span> : null}
          {!auto && !roots.length ? <span className="ig-sub">{L("저장하면 이 곳은 검사하지 않습니다", "Saving leaves this place unscanned")}</span> : null}
          {auto ? <span className="ig-sub">{L(`새로운 ${unitOf(t.sourceType, L)} 자동 포함`, `New ${unitOf(t.sourceType, L)} included automatically`)}</span> : null}
          {rowProblems.length ? <div className="ig-result bad"><Ic name="alert" size={16} />{problemText(rowProblems[0], L)}</div> : null}
        </section>;
      })}</div>
      <dl className="kv">
        <dt><label htmlFor="tg-full-sched">{L("전체 범위 검사", "Full scope scan")}</label></dt>
        <dd><select id="tg-full-sched" className="ig-select" value={fullSchedule === null && sharedFull === null && savedPlaces.length > 1 ? "mixed" : String(shownFull)} disabled={Boolean(busy)}
          onChange={event => setFullSchedule(Number(event.target.value))}>
          {fullSchedule === null && sharedFull === null && savedPlaces.length > 1 ? <option value="mixed" disabled>{L("곳마다 다름", "Differs by place")}</option> : null}
          {[...new Set([INSTALLATION_DEFAULT, ...FULL_SCHEDULES, shownFull, ...savedPlaces.map(saved => saved.full_scan_minutes ?? INSTALLATION_DEFAULT)])].map(minutes =>
            <option key={minutes} value={minutes}>{minutes === INSTALLATION_DEFAULT
              ? defaultText(installation?.full_scan_default_minutes, installation?.full_scan_start_minute, zone, L)
              : fullScanText(minutes, L)}</option>)}</select>
          <p className="ig-sub">{L("시작 시각은 환경 설정 > 검사 시작 조건에서 정합니다.", "The start time is set in Settings > Scan triggers.")}</p></dd>
        {/* 바뀐 곳만 읽는 두 방법을 위아래로: 알림이 오면 바로(스위치), 정한 주기마다(고르기). 이름은 "변경 지점만 검사",
            설명은 무엇을 하는지 한 줄 · 이 설치의 상태와 어디서 정하는지 한 줄 */}
        <dt className="tg-change-label">{L("변경 지점만 검사", "Scan changes only")}</dt>
        <dd className="tg-change-control"><span className="tg-events"><Switch checked={shownEvents} onChange={setEvents} disabled={Boolean(busy)} label={L("변경 지점만 검사", "Scan changes only")} />
          <span className="ig-sub">
            <span>{mixedEvents ? L("곳마다 다릅니다. 켜거나 끄면 대상을 고른 곳 모두 같게 저장합니다. ", "It differs by place; turning it on or off saves every place with targets the same way. ") : ""}
              {L("변경 내역 조회·메시지 큐 알림·웹훅이 알린 바뀐 곳만 검사합니다.", "Only what a change feed, a queue notification or a webhook reports as changed is scanned.")}</span>
            <span>{feedsOn === true ? L("이 설치의 변경 내역 조회는 켜져 있습니다. ", "This installation's change feeds are on. ")
              : feedsOn === false ? L("이 설치의 변경 내역 조회는 꺼져 있습니다. ", "This installation's change feeds are off. ") : ""}
              {L("변경 내역 조회와 메시지 큐·웹훅 연결은 환경 설정 > 검사 시작 조건에서 정합니다.", "Change feeds, queues and webhooks are set in Settings > Scan triggers.")}</span></span></span></dd>
        <dt><label htmlFor="tg-sched">{L("변경점 검사 주기", "Incremental scan schedule")}</label></dt>
        <dd><select id="tg-sched" className="ig-select" value={mixedSchedule ? "mixed" : String(shownSchedule)} disabled={Boolean(busy)}
          onChange={event => setSchedule(Number(event.target.value))}>
          {mixedSchedule ? <option value="mixed" disabled>{L("곳마다 다름", "Differs by place")}</option> : null}
          {options.map(minutes => <option key={minutes} value={minutes}>{scheduleText(minutes, L)}</option>)}</select></dd>
        <dt><label htmlFor="tg-why">{L("변경 이유", "Reason")}</label></dt>
        <dd><input id="tg-why" className="tg-why" value={reason} maxLength={200} placeholder={L("선택 입력 · 저장한 대상과 함께 기록됩니다", "Optional · recorded with the saved targets")} onChange={event => setReason(event.target.value)} /></dd>
      </dl>
      <div className="safety">
        <div className="ok"><Ic name="checkCircle" size={16} /><span>{perTarget.some(row => row.b.includeNew)
          ? L("체크 해제한 것만 제외하고, 새로 생성되는 곳까지 검사합니다.", "Everything except what you unchecked is scanned, including places created later.")
          : L("체크한 대상만 검사합니다.", "Only the checked targets are scanned.")}</span></div>
      </div>
      <div className="modal-foot">
        <button type="button" className="ghost-btn" disabled={Boolean(busy)} onClick={() => { setError(null); setStep(1); }}>{L("이전", "Back")}</button>
        <button type="button" className="ghost-btn" disabled={Boolean(busy) || !ready || problems.length > 0 || (!anyDirty && !scheduleDirty && !eventsDirty && !anyReview)} onClick={() => void finish(false)}>
          {busy === "save" ? L("저장 중", "Saving") : L("저장", "Save")}</button>
        <button type="button" className="primary-btn" disabled={Boolean(busy) || !ready || problems.length > 0 || !anyActive} onClick={() => void finish(true)}>
          {busy === "start" ? L("시작하는 중", "Starting") : L("저장하고 지금 검사", "Save and scan now")}</button>
      </div>
    </Modal>;
  }

  /* ---------- 1. 대상 고르기 ---------- */

  const page = board.page;
  const types = [...new Set((page?.items ?? []).map(item => item.resource_type))];
  // 여러 종류가 섞인 목록(AWS의 S3 버킷과 EC2 서버 리전)은 한 종류 이름으로 세지 않는다 — "버킷 6개"에 서버 리전이 들어 있었다
  const unit = types.length > 1 ? L("검사 위치", "scan locations") : unitOf(target.sourceType, L);
  const typeFilter = (page?.available_filters ?? []).includes("resource_type") && (types.length > 1 || board.query.type);
  const canPrev = board.cursors.length > 1;
  const canNext = Boolean(page?.has_more && page.next_cursor);
  const goPage = (forward: boolean) => {
    const cursors = forward ? [...board.cursors, page!.next_cursor!] : board.cursors.slice(0, -1);
    update(target.id, () => ({ cursors }));
    void loadPage(target, board.query, cursors[cursors.length - 1], filterIds(board, board.query.only));
  };
  const first = (board.cursors.length - 1) * PAGE;
  // Jenkins 목록은 작업과 폴더가 한 종류다: 머리의 수는 작업만(맞는 수 - 폴더 수). 폴더도 목록에 있고 고를 수 있다
  const listed = (page?.known_count ?? 0) - (page?.folder_count ?? 0);
  const partial = page?.catalog_completeness === "PARTIAL";
  // 스냅샷이 없으면 목록을 읽은 적이 없다. 읽은 시각이 기록되지 않은 목록도 읽은 것으로 센다
  const never = page ? !page.catalog_snapshot_id : false;
  const listedAt = page && !page.last_refreshed_at.startsWith("0001") ? rel(page.last_refreshed_at, locale) : null;
  const blocked = problems.length > 0;
  const rowDiff = perTarget.find(row => row.t.id === target.id)?.diff;

  return <Modal onClose={onClose} labelledBy="tg-title" className="integ tg wide-list" dismissable={!busy}>
    {head}{stepper}
    {targets.length > 1 ? <Tabs label={L("검사 위치", "Scan locations")} value={target.id} onChange={setActive} className="tg-tabs section-tabs"
      items={targets.map(t => ({ id: t.id, label: targetName(t, L), count: boards[t.id]?.includeNew && takesNew(t) ? L("전체", "All") : (boards[t.id]?.chosen.size ?? 0) }))} /> : null}
    <div className="tg-bar">
      <span className="tg-count">{board.refreshing ? <><span className="spinner" aria-hidden="true" />{L(`${unit} 목록을 가져오는 중`, `Reading the ${unit}`)}</>
        : page && !never ? (listedAt ? L(`${unit} ${listed}개 · ${listedAt} 목록`, `${listed} ${unit} · listed ${listedAt}`) : L(`${unit} ${listed}개`, `${listed} ${unit}`))
          : L("목록을 아직 가져오지 않았습니다", "Not listed yet")}</span>
      {partial ? <StateChip tone="warn" tip={L("SaaS·클라우드가 목록 일부만 돌려줬습니다. 보이지 않는 곳은 고를 수 없습니다", "The provider returned part of the list. Places not shown cannot be chosen")}>{L("부분 조회", "Partly listed")}</StateChip> : null}
      <button type="button" className="ghost-btn tg-refresh" disabled={board.refreshing} onClick={() => void refresh(target)}>
        <Ic name="refresh" size={15} />{L("목록 새로 고침", "Refresh list")}</button>
    </div>
    <div className="tg-tools">
      <SearchBox value={board.query.q} onChange={q => setQuery({ q })} placeholder={L(`${unit} 이름으로 찾기`, `Find ${unit} by name`)} label={L("찾기", "Find")} />
      {typeFilter ? <select className="ig-select" aria-label={L("종류", "Kind")} value={board.query.type} onChange={event => setQuery({ type: event.target.value })}>
        <option value="">{L("모든 종류", "Every kind")}</option>
        {types.map(type => <option key={type} value={type}>{kindName(type, L)}</option>)}
      </select> : null}
      <Seg className="setting-options" label={L("보기", "Show")} value={board.query.only} onChange={only => setQuery({ only })}
        options={[{ id: "all", label: L("전체", "All") }, board.includeNew && takesNew(target)
          ? { id: "excluded", label: L(`제외 항목 ${board.excluded.size}`, `Excluded ${board.excluded.size}`) }
          : { id: "chosen", label: L(`선택 항목 ${board.chosen.size}`, `Selected ${board.chosen.size}`) }]} />
    </div>
    {reviewBanner}
    {/* 새로운 저장소·버킷 생성 시 자동 포함(이 곳 — GitLab은 그룹 하나): 켜면 목록에서 체크를 해제하지 않은 것과 새로 생기는 것을 모두
        읽는다. 제목과 설명은 두 줄로,
        설명은 지금 스위치 상태가 하는 일만 적는다 — 켠 스위치 옆에 "끄면 …"이 섞여 맞지 않아 보였다 */}
    {takesNew(target) ? <div className="tg-events tg-auto">
      <span className="ig-sub"><b>{L(`새로운 ${unit} 생성 시 자동 포함`, `Include new ${unit} automatically`)}</b>
        <span>{board.includeNew ? L(`목록 전체를 검사합니다. 제외할 ${josa(unit, "은/는")} 체크를 해제하세요.`, `The whole list is scanned. Uncheck the ${unit} to exclude.`)
          : L(`체크한 ${unit}만 검사합니다.`, `Only the checked ${unit} are scanned.`)}</span></span>
      <Switch checked={board.includeNew} onChange={setIncludeNew} disabled={!editableSelection} label={L(`새로운 ${unit} 생성 시 자동 포함`, `Include new ${unit} automatically`)} />
    </div> : null}
    {board.error ? <Banner tone="bad" icon="alert" onClose={() => update(target.id, () => ({ error: null }))}>{board.error}</Banner> : null}
    {!board.savedReady ? <p className="ig-sub">{L("기존 검사 범위를 불러오는 중입니다.", "Loading the saved scan scope.")}</p> : null}
    {board.savedError ? <Banner tone="bad" icon="alert">{board.savedError} <button type="button" className="link-btn"
      onClick={() => void loadSaved(target)}>{L("다시 불러오기", "Retry")}</button></Banner> : null}
    <div className="tg-list">
      <table className="tbl tg-tbl">
        <thead><tr>
          <th className="tg-c"><button type="button" role="checkbox" aria-checked={allOnPage} disabled={!board.savedReady || Boolean(board.savedError) || !pickableOnPage.length}
            aria-label={allOnPage ? L("이 페이지 모두 제외", "Exclude this page") : L("이 페이지 모두 고르기", "Choose this page")} onClick={toggleAll}><Check on={allOnPage} /></button></th>
          <th className="tg-title">{L("이름", "Name")}</th><th className="col-md">{L("정보", "Details")}</th>
          <th className="tg-state">{L("상태", "Status")}</th><th className="tg-scope">{L("읽기 범위", "Read scope")}</th>
        </tr></thead>
        <tbody>
          {board.savedError ? <EmptyRow colSpan={5}>{board.savedError}</EmptyRow> : !board.savedReady || (board.loading && !page) ? <EmptyRow colSpan={5}><Loading /></EmptyRow>
            : !page?.items.length ? <EmptyRow colSpan={5}>{board.refreshing ? L("목록을 가져오는 중입니다", "Reading the list")
              : board.query.only === "chosen" ? L("선택 항목이 없습니다", "Nothing selected")
                : board.query.only === "excluded" ? L("제외 항목이 없습니다", "Nothing excluded")
                : board.query.q ? L("찾는 이름이 없습니다", "No names match") : never ? L("목록을 새로 고치면 여기에 나타납니다", "Refresh the list to see it here")
                  : L("연동 계정이 볼 수 있는 곳이 없습니다", "The connected account sees nothing here")}</EmptyRow>
              : page.items.map(item => <TargetRow key={item.id} item={item} root={board.chosen.get(item.id)} open={board.open === item.id}
                auto={!board.chosen.has(item.id) && reads(board, item)}
                editableSelection={editableSelection} onChoose={on => choose(item, on)} onOpen={() => update(target.id, b => ({ open: b.open === item.id ? null : item.id }))}
                onRoot={root => setRoot(item.id, root)} target={target} />)}
        </tbody>
      </table>
    </div>
    {canPrev || canNext ? <div className="tg-pager">
      <span className="ig-sub">{L(`${first + 1}–${first + (page?.items.length ?? 0)}번째`, `${first + 1}–${first + (page?.items.length ?? 0)}`)}</span>
      <button type="button" className="ghost-btn" disabled={!canPrev || board.loading} onClick={() => goPage(false)}><Ic name="left" size={15} />{L("이전", "Previous")}</button>
      <button type="button" className="ghost-btn" disabled={!canNext || board.loading} onClick={() => goPage(true)}>{L("다음", "Next")}<Ic name="right" size={15} /></button>
    </div> : null}
    <div className="modal-foot">
      {/* 이 곳의 선택: 자동 포함을 켜면 체크한 수가 아니라 목록 전체(여러 쪽인 목록은 자동 포함된 수를 셀 수 없다)와 제외한 수 —
          "고른 곳 3개"가 체크 표시 7개와 맞지 않았다 */}
      <span className="note">{selectionText(board, target, board.chosen.size, L)}
        {rowDiff && (rowDiff.added || rowDiff.removed || rowDiff.changed) ? L(` · 저장한 것과 비교해 추가 ${rowDiff.added} · 해제 ${rowDiff.removed}`, ` · vs saved: ${rowDiff.added} added, ${rowDiff.removed} removed`) : null}
        {blocked ? <span className="tg-warn"> · {problemText(problems[0], L)}</span> : null}</span>
      <button type="button" className="ghost-btn" onClick={onClose}>{L("취소", "Cancel")}</button>
      <button type="button" className="primary-btn" disabled={!ready || blocked || (!anyDirty && !anyActive && !perTarget.some(row => row.b.saved))}
        onClick={() => { setError(null); setStep(2); }}>{L("다음", "Next")}</button>
    </div>
  </Modal>;
}

/* ---------- 나열된 리소스 하나 ---------- */

/** 리소스 한 줄: 고르기, 정보·상태, 읽을 범위와 그 범위를 정하는 단추 */
function TargetRow({ item, root, auto = false, open, onChoose, onOpen, onRoot, target, editableSelection }: {
  item: ScopeResource; root?: ScopeSelection; open: boolean; target: ScopeTarget; editableSelection: boolean;
  /** 고르지 않았지만 "앞으로 생기는 것도 검사"를 켠 곳이라 끄지 않은 동안 읽는다(기본 범위) */
  auto?: boolean;
  onChoose: (on: boolean) => void; onOpen: () => void; onRoot: (root: ScopeSelection) => void;
}) {
  const L = useL();
  const can = pickable(item);
  const state = readiness(item, L);
  const details = facts(item, L, target.kind === "aws");
  const narrow = narrowOf(item.resource_type);
  const selectable = editableSelection && (can.ok || Boolean(root));
  const editable = editableSelection && can.ok && Boolean(root) && ["bucket", "repo", "folders", "rows"].includes(narrow);
  const problem = root ? rootProblem(root, item.resource_type) : null;
  const on = Boolean(root) || auto;
  const reach = root ? reachText(root, item.resource_type, L) : "";
  const custom = root && narrowed(root, item.resource_type);
  return <>
    <tr aria-selected={on} className={cls(!selectable && "tg-off")} onClick={() => { if (selectable) onChoose(!on); }}>
      <td className="tg-c"><button type="button" role="checkbox" aria-checked={on} disabled={!selectable}
        aria-label={on ? L(`${item.display_name} 제외`, `Exclude ${item.display_name}`) : L(`${item.display_name} 고르기`, `Choose ${item.display_name}`)}
        onClick={event => { event.stopPropagation(); if (selectable) onChoose(!on); }}><Check on={on} /></button></td>
      <td className="tg-title"><div className="tg-name"><b>{item.display_name}</b>
        {item.canonical_reference && item.canonical_reference !== item.display_name ? <span className="tg-ref mono" data-tip={item.canonical_reference}>{item.canonical_reference}</span> : null}</div></td>
      <td className="col-md"><span className="tg-facts">{details.length ? details.join(" · ") : <span className="subtle">—</span>}</span></td>
      <td><StateChip tone={state.tone} tip={state.tip}>{state.text}</StateChip></td>
      <td className="tg-scope">{root ? <span className="tg-reach">
        <span className={cls("tg-reach-text", problem && "bad", custom && "narrowed")} data-tip={custom || root.ref ? reach : undefined}>{reach}</span>
        {/* 테두리 단추로 칸 오른쪽 끝에 맞춘다: 파란 글자는 단추로 보이지 않았다 */}
        {editable ? <button type="button" className="ghost-btn tg-narrow-btn" aria-expanded={open} onClick={event => { event.stopPropagation(); onOpen(); }}>
          <Ic name={open ? "up" : "sliders"} size={14} />{open ? L("접기", "Close") : narrowLabel(narrow, L)}</button> : null}
      </span> : auto ? <span className="tg-reach-text">{L("기본 범위 · 자동 포함", "Default scope · included automatically")}</span>
        : <span className="subtle">{can.ok ? "—" : L("고를 수 없음", "Cannot choose")}</span>}</td>
    </tr>
    {open && root && editable ? <tr className="tg-edit"><td colSpan={5} onClick={event => event.stopPropagation()}>
      <Narrowing item={item} root={root} onRoot={onRoot} target={target} />
    </td></tr> : null}
  </>;
}

/** 고른 리소스의 읽기 범위: 버킷은 경로(접두어), 저장소는 브랜치·경로, 데이터베이스는 페이지(행) */
function Narrowing({ item, root, onRoot, target }: { item: ScopeResource; root: ScopeSelection; onRoot: (root: ScopeSelection) => void; target: ScopeTarget }) {
  const L = useL();
  const narrow = narrowOf(item.resource_type);
  if (narrow === "bucket") {
    const some = !root.all_current_objects || root.prefixes.length > 0;
    return <div className="tg-narrow">
      <Seg label={L("대상 객체", "Objects to read")} value={some ? "some" : "all"} onChange={value => onRoot(value === "all"
        ? { ...root, all_current_objects: true, prefixes: [] } : { ...root, all_current_objects: false })}
        options={[{ id: "all", label: L("모든 객체", "Every object") }, { id: "some", label: L("경로로 지정", "By path") }]} />
      <div className="tg-narrow-grid">
        {some ? <LinesField label={L("대상 경로", "Paths to read")} values={root.prefixes} placeholder={L("예: config/\nbackups/2026/", "e.g. config/\nbackups/2026/")}
          hint={L("한 줄에 하나씩. 공백·쉼표도 이름의 일부로 유지합니다", "One per line. Spaces and commas are kept as part of the name")}
          onChange={prefixes => onRoot({ ...root, prefixes, all_current_objects: false })} /> : null}
        <LinesField label={L("제외 경로", "Paths to skip")} values={root.excluded_prefixes} placeholder={L("예: logs/", "e.g. logs/")}
          hint={L("선택 · 한 줄에 하나씩. 공백·쉼표를 그대로 유지합니다", "Optional · one per line. Spaces and commas are preserved")} onChange={excluded_prefixes => onRoot({ ...root, excluded_prefixes })} />
      </div>
    </div>;
  }
  if (narrow === "repo") {
    return <div className="tg-narrow">
      <div className="tg-narrow-grid">
        <TextField label={L("브랜치", "Branch")} value={(root.ref ?? "").replace(/^refs\/heads\//, "")}
          placeholder={item.default_branch ?? "main"} hint={L("비우면 기본 브랜치를 읽습니다", "Empty reads the default branch")}
          onChange={value => onRoot({ ...root, ref: value.trim() ? (value.trim().startsWith("refs/") ? value.trim() : `refs/heads/${value.trim()}`) : undefined })} />
        <LinesField label={L("대상 경로", "Paths to read")} values={root.paths} placeholder={L("예: config/\ndeploy/", "e.g. config/\ndeploy/")}
          hint={L("비우면 전체를 읽습니다", "Empty reads everything")} onChange={paths => onRoot({ ...root, paths })} />
        <LinesField label={L("제외 경로", "Paths to skip")} values={root.excluded_paths} placeholder={L("예: vendor/", "e.g. vendor/")}
          hint={L("선택", "Optional")} onChange={excluded_paths => onRoot({ ...root, excluded_paths })} />
      </div>
    </div>;
  }
  if (narrow === "rows") return <RowsChooser item={item} root={root} onRoot={onRoot} target={target} />;
  if (narrow === "folders") return <FolderTree item={item} root={root} onRoot={onRoot} target={target} />;
  return null;
}

type FolderLevel = { state: "loading" } | { state: "ready"; folders: string[]; more: boolean } | { state: "failed"; reason: string };
type FolderAnswer = { state: "WORKING" | "READY" | "FAILED"; job_id: string; folders?: string[]; more?: boolean; reason?: string };

/** Subversion 저장소의 폴더 나무: 펼칠 때만 그 폴더 한 단계를 작업자가 읽는다. 체크한 폴더는 읽고 끈 폴더는 읽지 않는다
 * (대상 경로·제외 경로는 체크에서 계산한다 — targets-model toggleFolder) */
function FolderTree({ item, root, onRoot, target }: { item: ScopeResource; root: ScopeSelection; onRoot: (root: ScopeSelection) => void; target: ScopeTarget }) {
  const L = useL();
  const [levels, setLevels] = useState<Record<string, FolderLevel>>({});
  const [open, setOpen] = useState<string[]>([]);
  const [note, setNote] = useState("");
  const live = useRef(true);
  useEffect(() => () => { live.current = false; }, []);
  const load = useCallback(async (folder: string) => {
    setLevels(old => ({ ...old, [folder]: { state: "loading" } }));
    const url = `${base(target)}/resources/folders`;
    try {
      let answer = await send<FolderAnswer>(url, "POST", { resource_id: item.id, path: folder });
      while (answer.state === "WORKING" && live.current) {
        await sleep(ONBOARDING_POLL_MS);
        answer = await send<FolderAnswer>(url, "POST", { resource_id: item.id, path: folder, job_id: answer.job_id });
      }
      if (!live.current) return;
      setLevels(old => ({ ...old, [folder]: answer.state === "READY" ? { state: "ready", folders: answer.folders ?? [], more: Boolean(answer.more) }
        : { state: "failed", reason: answer.reason ?? "FAILED" } }));
    } catch (reason) {
      if (live.current) setLevels(old => ({ ...old, [folder]: { state: "failed", reason: errorCode(reason) } }));
    }
  }, [item.id, target]);
  useEffect(() => { void load(""); }, [load]);
  // 형제를 다 아는 단계만 넘긴다(일부만 받은 단계에서 끈 폴더 안을 켜면 받지 못한 형제가 읽히게 된다)
  const listed = (folder: string) => {
    const level = levels[folder];
    return level?.state === "ready" && !level.more ? level.folders : undefined;
  };
  const flip = (folder: string) => {
    const next = toggleFolder(root, folder, folderState(folder, root) !== "on", listed);
    if (next === "NOTHING") setNote(L("고른 폴더를 모두 해제할 수는 없습니다. 이 저장소를 제외하려면 목록에서 체크를 해제하세요.",
      "You cannot uncheck every chosen folder. To exclude this repository, uncheck it in the list."));
    else if (next === "UNLISTED") setNote(L("이 폴더의 목록을 다 받지 못해 그 안의 폴더만 켤 수 없습니다.",
      "This folder's list is incomplete, so a folder inside it cannot be turned on alone."));
    else { setNote(""); onRoot(next); }
  };
  const expand = (folder: string) => {
    setOpen(old => old.includes(folder) ? old.filter(item => item !== folder) : [...old, folder]);
    if (!levels[folder]) void load(folder);
  };
  const level = (folder: string, depth: number): ReactNode => {
    const found = levels[folder];
    if (!found || found.state === "loading") return <li className="svn-tree-note" style={{ paddingInlineStart: depth * 22 }}><Loading tight label={L("폴더를 읽는 중", "Reading folders")} /></li>;
    if (found.state === "failed") return <li className="svn-tree-note" style={{ paddingInlineStart: depth * 22 }}>
      <span className="ig-sub">{L("폴더 목록을 가져오지 못했습니다", "Could not read the folders")} · {detailText(found.reason, L)}</span>{" "}
      <button type="button" className="link-btn" onClick={() => void load(folder)}>{L("다시 불러오기", "Retry")}</button></li>;
    return <>
      {!found.folders.length && depth > 0 ? <li className="svn-tree-note ig-sub" style={{ paddingInlineStart: depth * 22 }}>{L("하위 폴더 없음", "No subfolders")}</li> : null}
      {found.folders.map(child => {
        const state = folderState(child, root);
        const name = child.slice(child.lastIndexOf("/") + 1);
        const expanded = open.includes(child);
        return <li key={child} role="treeitem" aria-expanded={expanded} aria-selected={state !== "off"}>
          <div className="svn-tree-row" style={{ paddingInlineStart: depth * 22 }}>
            <button type="button" className="svn-tree-open" aria-label={expanded ? L(`${name} 접기`, `Collapse ${name}`) : L(`${name} 펼치기`, `Expand ${name}`)}
              onClick={() => expand(child)}><Ic name={expanded ? "down" : "right"} size={14} /></button>
            <button type="button" className="svn-tree-check" role="checkbox" aria-checked={state === "mixed" ? "mixed" : state === "on"}
              onClick={() => flip(child)}><Check on={state === "on"} mixed={state === "mixed"} /><span className="mono">{name}</span></button>
          </div>
          {expanded ? <ul role="group">{level(child, depth + 1)}</ul> : null}
        </li>;
      })}
      {found.more ? <li className="svn-tree-note ig-sub" style={{ paddingInlineStart: depth * 22 }}>{L(
        `폴더가 더 있습니다 — 앞의 ${found.folders.length.toLocaleString()}개만 보입니다`, `More folders exist — the first ${found.folders.length.toLocaleString()} are shown`)}</li> : null}
    </>;
  };
  return <div className="tg-narrow">
    <ul className="svn-tree" role="tree" aria-label={L("검사할 폴더", "Folders to scan")}>{level("", 0)}</ul>
    {note ? <Banner tone="warn" icon="alert" onClose={() => setNote("")}>{note}</Banner> : null}
    {root.paths.length || root.excluded_paths.length ? <p className="ig-sub">{L("끈 폴더는 검사하지 않습니다(찾는 것이 줄어듭니다).",
      "Folders turned off are not scanned (finds less).")}</p> : null}
  </div>;
}

/** 데이터베이스의 행은 하나씩 고른다: 새 행은 누군가 고르기 전까지 읽지 않는다. 행은 데이터베이스를 SaaS·클라우드 ID로
 * 가리키고, 고른 행은 SaaS·클라우드 페이지 ID로 남긴다. */
function RowsChooser({ item, root, onRoot, target }: { item: ScopeResource; root: ScopeSelection; onRoot: (root: ScopeSelection) => void; target: ScopeTarget }) {
  const L = useL();
  const identity = `${base(target)}:${item.provider_resource_id}`;
  const history = usePageHistory<string | null>(identity, null);
  const [page, setPage] = useState<ScopeCatalog | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let live = true;
    setPage(null); setFailed(null);
    const query = new URLSearchParams({ resource_type: "NOTION_PAGE", parent_id: item.provider_resource_id,
      known_root_id: item.provider_resource_id, sort: "name_asc", page_size: "200" });
    if (history.position) query.set("cursor", history.position);
    api<unknown>(`${base(target)}/resources?${query.toString()}`)
      .then(raw => { if (live) setPage(projectScopeCatalog(raw, { kind: target.kind, connection_id: target.id })); })
      .catch(reason => { if (live) setFailed(errorCode(reason)); });
    return () => { live = false; };
  }, [item.provider_resource_id, target, history.position, attempt]);
  const rows = page?.items.filter(row => row.resource_type === "NOTION_PAGE") ?? [];
  const chosen = new Set(root.descendant_ids);
  const flip = (id: string) => {
    const next = new Set(chosen);
    if (next.has(id)) next.delete(id); else next.add(id);
    onRoot({ ...root, page_mode: "DATA_SOURCE_SELECTED_PAGES", descendant_ids: [...next] });
  };
  if (failed) return <div className="tg-narrow"><span className="ig-sub">{L("페이지 목록을 가져오지 못했습니다", "Could not read the pages")} ({failed})</span> <button type="button" className="link-btn" onClick={() => setAttempt(value => value + 1)}>{L("다시 불러오기", "Retry")}</button></div>;
  if (!page) return <div className="tg-narrow"><Loading label={L("페이지를 가져오는 중", "Reading pages")} /></div>;
  if (!rows.length && !page.has_more && history.page === 1) return <div className="tg-narrow"><span className="ig-sub">{L("목록에 페이지가 없습니다. 목록을 새로 고친 뒤 다시 여세요", "No pages are listed. Refresh the list and open again")}</span></div>;
  return <div className="tg-narrow">
    <div className="ig-opts tg-rows">{rows.map(row => <button type="button" key={row.id} className="ig-opt" role="checkbox"
      aria-checked={chosen.has(row.provider_resource_id)} onClick={() => flip(row.provider_resource_id)}>
      <Check on={chosen.has(row.provider_resource_id)} /><span className="nm">{row.display_name}</span></button>)}</div>
    <PageNavigation label={L("데이터베이스 페이지", "Database pages")} {...history} loading={false}
      hasNext={Boolean(page.next_cursor)} next={() => { if (page.next_cursor) history.next(page.next_cursor); }} />
  </div>;
}

/** 접두어·경로를 입력한 그대로 둔다. 빈 줄과 완전히 같은 중복만 뺀다 */
function LinesField({ label, values, onChange, placeholder, hint }: {
  label: string; values: string[]; onChange: (values: string[]) => void; placeholder?: string; hint?: string;
}) {
  const [text, setText] = useState(values.join("\n"));
  return <AreaField label={label} value={text} rows={3} mono className="short" placeholder={placeholder} hint={hint}
    onChange={value => { setText(value); onChange(lines(value)); }} />;
}

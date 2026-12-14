"use client";

/* 콘솔 표시 설정: 북마크와 최근 본 화면(GET·PATCH session/preferences, 설치 전체에서 공유)
 * 1. 처음 읽기에 성공한 뒤에만 변경하고, 작업 하나씩 서버의 최신 값에 적용한다.
 * 2. 서버 응답에 아직 대기 중인 변경만 얹어 다른 탭의 변경과 현재 탭의 연속 입력을 함께 보존한다.
 * 3. 실패한 작업은 다음 변경 때 재시도한다. 추가·제거는 원하는 상태를 지정하므로 재시도해도 뒤집히지 않는다. */

import { createContext, type ReactNode, useContext, useEffect, useMemo, useRef, useState } from "react";

import { api } from "@/lib/dashboard-api";
import { send } from "@/console/data";
import { useToast } from "@/console/layer";
import { useL } from "@/console/use-language";

/** 최근 본 화면 하나: 화면 키와 본 시각 */
type Visit = { key: string; at: string };
type Saved = { bookmarks: string[]; recent: Visit[]; notice_read?: string[]; notice_dismissed?: string[] };
type Change = { operation: "bookmark_add" | "bookmark_remove"; key: string }
  | { operation: "visit"; key: string; at: string } | { operation: "recent_clear" }
  | { operation: "notice_read" | "notice_dismiss"; keys: string[] };
type Preferences = Saved & {
  ready: boolean; loadFailed: boolean; retry: () => void;
  toggle: (key: string) => void;
  remove: (key: string) => void;
  visit: (key: string) => void;
  clearRecent: () => void;
  readNotices: (keys: string[]) => void;
  dismissNotices: (keys: string[]) => void;
};

const PATH = "session/preferences";
// 서버(cremore/service/user_preference_service.py)와 같은 한도
const BOOKMARK_LIMIT = 30;
const RECENT_LIMIT = 8;
const EMPTY: Saved = { bookmarks: [], recent: [] };

const PreferencesContext = createContext<Preferences>({ ...EMPTY, ready: false, loadFailed: false, retry: () => {}, toggle: () => {}, remove: () => {}, visit: () => {}, clearRecent: () => {}, readNotices: () => {}, dismissNotices: () => {} });

/**
 * 아직 저장 중인 변경을 표시값에 적용한다. 서버에 보낼 전체 스냅샷을 만드는 함수는 아니다.
 *
 * @param saved 서버가 확인했거나 앞선 대기 작업을 적용한 설정
 * @param change 적용할 변경 하나
 * @returns 다른 설정 항목을 보존한 표시값
 */
function applyChange(saved: Saved, change: Change): Saved {
  if ("keys" in change) {
    const field = change.operation === "notice_read" ? "notice_read" : "notice_dismissed";
    return { ...saved, [field]: [...new Set([...(saved[field] ?? []), ...change.keys])].slice(-512) };
  }
  if (change.operation === "bookmark_add") return saved.bookmarks.includes(change.key) ? saved
    : { ...saved, bookmarks: [...saved.bookmarks, change.key].slice(-BOOKMARK_LIMIT) };
  if (change.operation === "bookmark_remove") return { ...saved, bookmarks: saved.bookmarks.filter(key => key !== change.key) };
  if (change.operation === "visit") return { ...saved,
    recent: [{ key: change.key, at: change.at }, ...saved.recent.filter(visit => visit.key !== change.key)].slice(0, RECENT_LIMIT) };
  return { ...saved, recent: [] };
}

/**
 * 사용자별 화면 설정을 읽고 아래 화면에 나눠 준다
 *
 * @param enabled 화면 셸이 준비된 뒤에만 true
 */
export function PreferencesProvider({ enabled, children }: { enabled: boolean; children: ReactNode }) {
  const L = useL();
  const toast = useToast();
  const [saved, setSaved] = useState<Saved>(EMPTY);
  const [ready, setReady] = useState(false);
  const latest = useRef<Saved>(EMPTY);
  const generation = useRef(0);
  const [loadFailed, setLoadFailed] = useState(false), [attempt, setAttempt] = useState(0);
  const loaded = useRef(false);
  const pending = useRef<Change[]>([]);
  const writes = useRef<Promise<void>>(Promise.resolve());
  const current = useRef({ enabled, L, toast });
  current.current = { enabled, L, toast };

  useEffect(() => {
    const mine = ++generation.current;
    loaded.current = false;
    latest.current = EMPTY;
    pending.current = [];
    setSaved(EMPTY);
    setReady(false); setLoadFailed(false);
    const controller = new AbortController();
    const active = () => !controller.signal.aborted && mine === generation.current && current.current.enabled;
    if (enabled) void (async () => {
      try {
        // 이전 세션에서 이미 보낸 저장이 끝난 뒤 읽어야 그 저장 전 스냅샷으로 돌아가지 않는다.
        await writes.current;
        if (!active()) return;
        const value = await api<Saved>(PATH, { signal: controller.signal });
        if (!active()) return;
        latest.current = value;
        loaded.current = true;
        setSaved(value);
        setReady(true);
      } catch {
        if (!active()) return;
        setLoadFailed(true);
        const { L, toast } = current.current;
        toast(L("북마크와 최근 화면을 불러오지 못했습니다. 새로고침 뒤 다시 시도하세요.", "Bookmarks and recent screens could not be loaded. Refresh the page to try again."), "bad");
      }
    })();
    return () => { controller.abort(); loaded.current = false; generation.current++; };
  }, [enabled, attempt]);

  const value = useMemo<Preferences>(() => {
    const mine = generation.current;
    const active = () => enabled && ready && current.current.enabled && loaded.current && mine === generation.current;
    const commit = (change: Change) => {
      if (!active()) return;
      pending.current.push(change);
      latest.current = applyChange(latest.current, change);
      setSaved(latest.current);
      // 작업만 보내므로 다른 탭의 방문·북마크를 덮지 않는다. 같은 탭의 작업은 입력 순서대로 적용한다.
      writes.current = writes.current.then(async () => {
        while (active() && pending.current.length) {
          try {
            const stored = await send<Saved>(PATH, "PATCH", pending.current[0]);
            if (!active()) return;
            const completed = pending.current.shift();
            if (completed?.operation === "bookmark_add" && !stored.bookmarks.includes(completed.key)) {
              const { L, toast } = current.current;
              toast(L("북마크는 30개까지 저장할 수 있습니다. 기존 북마크를 먼저 빼세요.", "You can save 30 bookmarks. Remove one before adding another."), "bad");
            }
            latest.current = pending.current.reduce(applyChange, stored);
            setSaved(latest.current);
          } catch {
            if (!active()) return;
            const { L, toast } = current.current;
            toast(L("화면 설정을 저장하지 못했습니다. 다음 변경 때 다시 저장합니다.", "Your preferences could not be saved. They will be saved with your next change."), "bad");
            return;
          }
        }
      });
    };
    return {
      ...(enabled ? saved : EMPTY), ready: enabled && ready, loadFailed, retry: () => setAttempt(value => value + 1),
      toggle: key => {
        if (!active()) return;
        const now = latest.current;
        const on = now.bookmarks.includes(key);
        if (!on && now.bookmarks.length >= BOOKMARK_LIMIT) {
          current.current.toast(L("북마크는 30개까지 저장할 수 있습니다. 기존 북마크를 먼저 빼세요.", "You can save 30 bookmarks. Remove one before adding another."), "bad");
          return;
        }
        commit({ operation: on ? "bookmark_remove" : "bookmark_add", key });
      },
      remove: key => { if (active()) commit({ operation: "bookmark_remove", key }); },
      visit: key => {
        if (!active()) return;
        const now = latest.current;
        if (now.recent[0]?.key === key) return;  // 같은 화면에 머무는 동안은 다시 저장하지 않는다
        commit({ operation: "visit", key, at: new Date().toISOString() });
      },
      clearRecent: () => { if (active()) commit({ operation: "recent_clear" }); },
      readNotices: keys => {
        const unread = keys.filter(key => !latest.current.notice_read?.includes(key));
        if (unread.length) commit({ operation: "notice_read", keys: unread });
      },
      dismissNotices: keys => commit({ operation: "notice_dismiss", keys }),
    };
  }, [saved, ready, enabled, loadFailed]);

  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>;
}

/** 사용자별 화면 설정(북마크 · 최근 본 화면)과 바꾸는 함수 */
export function usePreferences() {
  return useContext(PreferencesContext);
}

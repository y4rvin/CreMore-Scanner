"use client";
import { POLL_SLOW_MS } from "@/lib/client-config";

/* 알림 종: 새 노출, 회신 기한, 연결 인증·수집 문제. 읽음·숨김은 설치의 표시 설정에 저장한다. */

import { useEffect, useMemo } from "react";

import { useLocale } from "@/components/locale";
import { useApi } from "@/console/data";
import { Ic } from "@/console/icons";
import { typeLabel } from "@/console/labels";
import { Menu, MenuLabel, useMenu } from "@/console/layer";
import { usePreferences } from "@/console/preferences";
import type { ViewId } from "@/console/nav";
import { type CredentialRecord, RECORDS_PATH } from "@/console/records";
import { DAY, rel, time } from "@/console/text";
import { useL } from "@/console/use-language";
import { expiringConnections, healthOwners, type HealthItem } from "@/console/connection-model";
import { useConnectionStatus } from "@/console/connection-status";
import { type Catalog, CATALOG_PATH, purposeWords, serviceConnectionTitle } from "@/console/views/integrations/model";

// 수집이 '지연' 기준(마지막 성공 뒤 max(24시간, 주기×3), cremore/service/health_service.py)을 넘었다고 바로 알리지 않고,
// 그 기준의 이 배수를 넘었을 때만 종에 올린다(진짜 오래된 것만 알려 피로를 줄인다)
const STALE_ALERT_FACTOR = 2;
const STALE_FALLBACK_HOURS = 72;

type Note = { key: string; icon: "alert" | "clock" | "activity" | "hourglass"; title: string; sub: string; open: () => void };
type CredentialNotice = Pick<CredentialRecord, "id" | "name" | "credential_type" | "first_seen_at"> & { due_at: string | null; resource_name: string | null };

/**
 * 상단의 알림 종과 알림 메뉴 (1분마다 다시 읽는다, 종류별 최대 5개)
 *
 * @param go 알림을 고르면 그 화면으로 이동하는 함수
 */
export function Notifications({ go }: { go: (view: ViewId, params?: Record<string, string | null | undefined>) => void }) {
  const L = useL();
  const locale = useLocale();
  const records = useApi<{ items: CredentialNotice[] }>(`${RECORDS_PATH}/notices`, { every: POLL_SLOW_MS });
  const { health, connections } = useConnectionStatus();
  const menu = useMenu();
  // 연결 이름은 대시보드 띠와 같은 규칙(서비스 이름 · 연결) — 카탈로그는 알림 창을 열 때만 읽는다
  const catalog = useApi<Catalog>(menu.anchor ? CATALOG_PATH : null);
  const preferences = usePreferences();
  const notes = useMemo<Note[]>(() => {
    const now = Date.now(), out: Note[] = [];
    const owners = healthOwners(connections.data ?? []);
    const openConnection = (item: HealthItem) => {
      const owner = owners.get(item.key);
      if (owner) go("sources", { edit: owner.id });
      else go("scans", { connection: item.id });
    };
    const name = (c: CredentialNotice) => c.name || typeLabel(c.credential_type, L);
    const fresh = (records.data?.items ?? []).filter(c => (time(c.first_seen_at) ?? 0) > now - DAY)
      .sort((a, b) => (time(b.first_seen_at) ?? 0) - (time(a.first_seen_at) ?? 0));
    for (const c of fresh) {
      out.push({ key: `new:${c.id}:${c.first_seen_at}`, icon: "alert", title: L(`새 노출 · ${name(c)}`, `New exposure · ${name(c)}`),
        sub: `${c.resource_name ? `${c.resource_name} · ` : ""}${rel(c.first_seen_at, locale)}`, open: () => go("exposed", { id: c.id }) });
    }
    for (const c of records.data?.items ?? []) {
      const due = c.due_at ? time(`${c.due_at}T23:59:59`) : null;
      if (due === null || due >= now) continue;
      const days = Math.max(1, Math.floor((now - due) / DAY));
      out.push({ key: `due:${c.id}:${c.due_at}`, icon: "clock", title: L(`회신 기한 초과 · ${name(c)}`, `Reply overdue · ${name(c)}`),
        // 아래 줄 앞에 저장소 이름(새 노출 알림과 같게) — 이름 없는 키는 "회신 기한 초과 · GitHub 토큰"이 줄마다 같아 어느 키인지 몰랐다
        sub: `${c.resource_name ? `${c.resource_name} · ` : ""}${L(`${days}일 초과`, `${days} day${days > 1 ? "s" : ""} overdue`)}`, open: () => go("exposed", { id: c.id, dtab: "history" }) });
    }
    // 곧 만료되는 로그인(SaaS·클라우드가 알려 준 날짜 또는 관리자가 입력한 날짜): 그 연결이 맡은 행마다 날짜가 있어도
    // 연결마다 한 번만 알린다
    const named = (item: HealthItem, raw: string) => serviceConnectionTitle(catalog.data?.providers.find(d => d.provider === item.provider), { name: purposeWords(raw, L), target: {} }, item.provider, L);
    for (const item of expiringConnections(health.data?.items ?? [], owners)) {
      const days = Math.max(0, Math.ceil(((time(item.expires_at) ?? now) - now) / DAY));
      out.push({ key: `expiring:${item.key}:${item.expires_at}`, icon: "hourglass", title: L(`인증 만료 ${days}일 전 · ${named(item.item, item.name)}`, `Sign-in expires in ${days} day${days === 1 ? "" : "s"} · ${named(item.item, item.name)}`),
        sub: L("연동 설정에서 새 자격증명으로 바꾸세요", "Replace the credential in the integration's settings"),
        open: () => openConnection(item.item) });
    }
    const longStale = (item: HealthItem) => {
      if (item.freshness !== "STALE") return false;
      const last = time(item.last_success_at ?? null);
      return last === null || now - last > (item.stale_after_hours ? item.stale_after_hours * STALE_ALERT_FACTOR : STALE_FALLBACK_HOURS) * 3_600_000;
    };
    const failing = (health.data?.items ?? []).filter(item => ["REAUTH_REQUIRED", "SECRET_UNAVAILABLE", "PERMISSION_LIMITED"].includes(item.auth_state)
      || item.last_status === "FAILED" || longStale(item));
    for (const item of failing) {
      // 연결 상태 이름은 운영 상태·대시보드와 같은 말("다시 인증 필요"·"자격증명 읽기 실패"로 달랐다)
      const why = item.auth_state === "REAUTH_REQUIRED" ? L("재로그인 필요", "Sign in again")
        : item.auth_state === "SECRET_UNAVAILABLE" ? L("저장한 인증 정보 읽기 실패", "Stored credential unreadable")
          : item.auth_state === "PERMISSION_LIMITED" ? L("권한 부족", "Missing permission")
            : item.last_status === "FAILED" ? L("수집 실패", "Collection failed")
              : item.last_success_at ? L(`마지막 수집 ${rel(item.last_success_at, locale)}`, `Last collected ${rel(item.last_success_at, locale)}`) : L("수집 기록 없음", "Never collected");
      out.push({ key: `conn:${item.key}:${item.auth_state}:${item.last_status}:${item.last_failure_at ?? item.last_success_at ?? ""}`, icon: "activity", title: `${why} · ${named(item, item.name)}`,
        // 시각만 있으면 무엇의 시각인지 몰랐다 → "실패 3시간 전"
        sub: item.last_failure_at ? L(`실패 ${rel(item.last_failure_at, locale)}`, `Failed ${rel(item.last_failure_at, locale)}`) : L("연동 상태 확인", "Check the integration"),
        open: () => openConnection(item) });
    }
    return out;
  }, [records.data, health.data, connections.data, catalog.data, L, locale, go]);
  const visible = useMemo(() => {
    const hidden = new Set(preferences.notice_dismissed);
    const counts = new Map<string, number>();
    return notes.filter(note => {
      const group = note.key.split(":", 1)[0];
      const count = counts.get(group) ?? 0;
      if (hidden.has(note.key) || count >= 5) return false;
      counts.set(group, count + 1);
      return true;
    });
  }, [notes, preferences.notice_dismissed]);
  const unread = visible.filter(note => !preferences.notice_read?.includes(note.key));
  const count = preferences.ready ? unread.length : 0;
  // 한 번도 읽지 못한 묶음이 있으면 "새 알림이 없습니다"로 안심시키지 않는다
  const failed = [records, health, connections].filter(source => source.error && !source.data);
  useEffect(() => {
    if (menu.anchor && preferences.ready && unread.length) preferences.readNotices(unread.map(note => note.key));
  }, [menu.anchor, preferences, unread]);
  return <>
    <button type="button" className="icon-btn" aria-label={L(`읽지 않은 알림 ${count}개`, `${count} unread notifications`)} data-tip={L("알림", "Notifications")} aria-haspopup="menu" aria-expanded={Boolean(menu.anchor)}
      onClick={event => menu.open(event.currentTarget)}>
      <Ic name="bell" size={19} />{count ? <span className="bell-badge">{count > 9 ? "9+" : count}</span> : null}
    </button>
    {menu.anchor ? <Menu anchor={menu.anchor} onClose={menu.close} restore={menu.opener} label={L("알림", "Notifications")}>
      <MenuLabel>{L("알림", "Notifications")}</MenuLabel>
      {failed.length ? <div className="help-box muted">{L("알림 일부를 불러오지 못했습니다.", "Some notifications could not be loaded.")}
        <button type="button" role="menuitem" className="link-btn" onClick={() => failed.forEach(source => source.reload())}>{L("다시 시도", "Retry")}</button></div> : null}
      {visible.length ? <>{visible.map(note => <div className="note-row" role="none" key={note.key}>
        <button type="button" role="menuitem" className="menu-item" data-tip={[note.title, note.sub].filter(Boolean).join(" · ")} aria-description={note.sub}
          onClick={() => { menu.close(); note.open(); }}>
          <Ic name={note.icon} size={17} /><span className="mi-text"><span>{note.title}</span><span className="person-sub">{note.sub}</span></span>
        </button>
        <button type="button" role="menuitem" className="icon-btn note-x" disabled={!preferences.ready} aria-disabled={!preferences.ready}
          aria-label={L(`알림 지우기: ${note.title}`, `Dismiss: ${note.title}`)} data-tip={L("지우기", "Dismiss")}
          onClick={event => {
            const row = event.currentTarget.parentElement;
            const next = (row?.nextElementSibling ?? row?.previousElementSibling)?.querySelector<HTMLButtonElement>("button");
            if (next) next.focus();
            else { menu.close(); menu.opener.current?.focus(); }
            preferences.dismissNotices([note.key]);
          }}><Ic name="close" size={14} /></button>
      </div>)}
        <button type="button" role="menuitem" className="link-btn note-clear" disabled={!preferences.ready}
          onClick={() => { preferences.dismissNotices(visible.map(note => note.key)); menu.close(); }}>{L("모두 지우기", "Dismiss all")}</button></> : failed.length ? null : <div className="help-box muted">{L("새 알림이 없습니다.", "No new notifications.")}</div>}
    </Menu> : null}
  </>;
}

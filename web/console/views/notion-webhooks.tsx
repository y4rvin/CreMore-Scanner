"use client";
import { POLL_FAST_MS } from "@/lib/client-config";

/* Notion 변경 알림(스캔 시작 조건의 ‘변경점 검사’ 묶음 안 한 줄 + 펼침 패널): 승인된 Notion 검사 범위마다
 * 받기 주소를 만들고 구독을 검증·확정·해제한다
 *
 * 1. 승인된 검사 범위를 골라 받기 주소를 만든다(POST settings/notion-webhooks)
 * 2. 주소를 Notion 연결의 Webhooks에 등록하고, 검증 토큰을 복사해 Notion의 Verify subscription에 붙여 넣는다
 * 3. 서명된 확인 알림을 받으면 관리자가 검증을 확인하고 활성화한다(confirm)
 */

import { useEffect, useState } from "react";

import { copyText } from "@/console/clipboard";
import { reasonText, send, useApi, useSaved } from "@/console/data";
import { fmtDT } from "@/console/text";
import { useLocale } from "@/components/locale";
import { useL } from "@/console/use-language";
import { Ic } from "@/console/icons";
import { Banner, cls, InfoTip, Loading } from "@/console/ui";
import { api } from "@/lib/dashboard-api";

type Binding = { id: string; profile_id: string; state: string; expires_at?: string | null; last_received_at?: string | null;
  probe?: { digest: string; workspace_id: string; subscription_id: string; integration_id: string } | null };
type View = { bindings: Binding[]; profiles: { id: string; name: string; connection: string }[]; receive_origin?: string | null };

/** 구독 상태의 [색, 칩 이름, 옆 줄 할 일] — 칩에는 상태 명사만, 할 일은 칩 밖 작은 글(칩 안에 "해제 후 다시 등록"까지 들어 있었다) */
const STATE: Record<string, ["ok" | "warn", [string, string], [string, string]]> = {
  EXPIRED: ["warn", ["설정 기한 만료", "Setup expired"], ["해제 후 다시 등록", "Remove and register again"]],
  ACTIVE: ["ok", ["활성", "Active"], ["변경 수신 중", "Receiving changes"]],
  WAITING: ["warn", ["검증 대기", "Awaiting verification"], ["30분 안에 Notion에서 설정", "Set it up in Notion within 30 min"]],
  PENDING: ["warn", ["확인 대기", "Ready to confirm"], ["서명된 확인을 기다림", "Waiting for a signed check"]],
};

function bindingState(row: Binding, now: number): string {
  if ((row.state === "WAITING" || row.state === "PENDING") && row.expires_at && Date.parse(row.expires_at) <= now) return "EXPIRED";
  return row.state;
}

/** Notion 변경 알림 한 줄과 설정 패널(파일 머리의 1~3단계) */
export function NotionWebhooks() {
  const L = useL();
  const locale = useLocale();
  const view = useApi<View>("settings/notion-webhooks", { every: POLL_FAST_MS });
  const saved = useSaved();
  const [open, setOpen] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const [profile, setProfile] = useState("");
  const [verified, setVerified] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const base = "settings/notion-webhooks";
  const act = async (work: () => Promise<unknown>, message: string) => {
    setBusy(true); setError(null); setNotice(null);
    try { await work(); view.reload(); saved(); setNotice(message); }
    catch (reason) { setError(reasonText(reason, L)); }
    finally { setBusy(false); }
  };
  const rows = view.data?.bindings ?? [];
  const expiresNext = rows.reduce((next, row) => {
    const deadline = row.expires_at ? Date.parse(row.expires_at) : NaN;
    return deadline > now && (row.state === "WAITING" || row.state === "PENDING") ? Math.min(deadline, next) : next;
  }, Infinity);
  useEffect(() => {
    if (!Number.isFinite(expiresNext)) return;
    const timer = window.setTimeout(() => setNow(Date.now()), Math.max(0, expiresNext - Date.now()));
    return () => window.clearTimeout(timer);
  }, [expiresNext]);
  const active = rows.filter(row => row.state === "ACTIVE").length;
  const expired = (row: Binding) => bindingState(row, now) === "EXPIRED";
  const expiredCount = rows.filter(expired).length;
  const waiting = rows.length - active - expiredCount;
  return <>
    <div className={`st-row nt-row${open ? " open" : ""}`}>
      <div className="st-row-t"><b>{L("Notion 변경 알림", "Notion change notifications")} <InfoTip text={L("바뀐 Notion 페이지만 다시 검사합니다. 이 경로는 로그인 화면 없이 HTTPS로 열려 있어야 합니다.",
          "Only changed Notion pages are rescanned. This HTTPS route must be reachable without the login screen.")} /></b>
        <div className="st-row-x">{!view.data ? L("불러오는 중", "Loading") : rows.length ? L(`활성 ${active} · 대기 ${waiting} · 만료 ${expiredCount}`, `${active} active · ${waiting} waiting · ${expiredCount} expired`) : L("아직 구독한 알림이 없습니다.", "No subscriptions yet.")}</div>
      </div>
      <button type="button" className="ghost-btn nt-tg" aria-expanded={open} onClick={() => setOpen(value => !value)}>
        {open ? L("접기", "Collapse") : L("설정", "Set up")} <Ic name={open ? "up" : "down"} size={14} /></button>
    </div>
    {open ? <div className="nt-panel">
      {error || view.error ? <Banner tone="bad" icon="alert">{error ?? reasonText(view.error, L)}</Banner> : null}
      {notice ? <Banner tone="ok" icon="info">{notice}</Banner> : null}
      {!view.data ? <Loading shape="settings" /> : <>
        <div className="nt-add">
          <div className="field"><label htmlFor="notion-event-profile">{L("승인된 검사 범위", "Approved scan scope")}</label>
            <select id="notion-event-profile" value={profile} disabled={busy} onChange={event => setProfile(event.target.value)}>
              <option value="">{L("검사 범위 고르기", "Choose a scan scope")}</option>
              {/* 연결 이름 속 UUID(워크스페이스 ID)는 앞 8자만 — 고르기 항목이 "Notion · 28409499-8888-…"로 잘렸다 */}
              {view.data.profiles.map(row => <option key={row.id} value={row.id}>{row.connection.replace(/\b([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "$1…")} · {row.name}</option>)}
            </select>
          </div>
          <button type="button" className="primary-btn" disabled={busy || !profile} onClick={() => void act(() => send(base, "POST", { profile_id: profile }),
            L("주소를 복사해 Notion 연결 설정의 Webhooks에 등록하세요.", "Copy the URL into Webhooks in your Notion connection settings."))}>
            {L("수신 주소 만들기", "Create receiving URL")}</button>
        </div>
        {!view.data.receive_origin ? <p className="set-note">{L("이 설치에는 실시간 수신 주소(HOOK_PUBLIC_HOST)가 없어 Notion 이벤트를 받는 주소를 만들 수 없습니다. 관리 서버에 바깥에서 들어오는 https:// 주소를 설정하세요.",
          "This installation has no update address (HOOK_PUBLIC_HOST), so there is no receiving URL to give Notion. Set an https:// address reachable from outside on the API server.")}</p> : null}
        {!view.data.profiles.length ? <p className="set-note">{L("연동 서비스 → 검사 대상에서 Notion의 ‘변경 지점만 검사’를 켜고 저장하세요.",
          "Enable Scan changes only in the Notion integration's scan targets and save.")}</p> : null}
        {rows.length ? <ul className="nt-list">{rows.map(row => {
          const [tone, word, next] = STATE[expired(row) ? "EXPIRED" : row.state] ?? STATE.PENDING;
          return <li key={row.id} className="nt-item">
            <div className="nt-item-h"><b>{view.data?.profiles.find(p => p.id === row.profile_id)?.name ?? L("저장된 검사 범위", "Saved scan scope")}</b>
              <span className={cls("igs", tone)}><span className="dot" />{L(...word)}</span><small>{L(...next)}</small>{row.state !== "ACTIVE" && row.expires_at ? <small>{fmtDT(row.expires_at, locale)}</small> : null}</div>
            <div className="nt-btns">
              <button type="button" className="ghost-btn" disabled={busy || expired(row) || !view.data?.receive_origin} onClick={() => void act(() => copyText(
                new URL(`/api/v1/hooks/notion/${row.id}`, view.data?.receive_origin ?? "").href), L("수신 주소를 복사했습니다.", "Receiving URL copied."))}>
                <Ic name="copy" size={14} />{L("수신 주소 복사", "Copy receiving URL")}</button>
              {row.state === "PENDING" && !expired(row) ? <button type="button" className="ghost-btn" disabled={busy} onClick={() => void act(async () => {
                const token = await api<{ verification_token: string }>(`${base}/${row.id}/verification`);
                await copyText(token.verification_token);
              }, L("검증 토큰을 복사했습니다. Notion의 Verify subscription에 붙여넣으세요.", "Verification token copied. Paste it into Verify subscription in Notion."))}>
                <Ic name="copy" size={14} />{L("검증 토큰 복사", "Copy verification token")}</button> : null}
              <button type="button" className="ghost-btn" disabled={busy} onClick={() => void act(() => send(`${base}/${row.id}`, "DELETE"),
                L("알림 연결을 해제했습니다.", "Notification link removed."))}>{L("연결 해제", "Disconnect")}</button>
            </div>
            {row.state === "PENDING" && !expired(row) ? <div className="nt-confirm">
              <label className="set-check"><input type="checkbox" checked={Boolean(verified[row.id])} onChange={e => setVerified(v => ({ ...v, [row.id]: e.target.checked }))} />
                {L("Notion에서 이 구독의 검증을 완료했습니다", "I verified this subscription in Notion")}</label>
              <span className="meta">{row.probe ? L("서명된 확인 알림을 받았습니다.", "A signed confirmation event was received.") : L("서명된 확인 알림 대기 중", "Waiting for a signed confirmation event")}</span>
              <button type="button" className="primary-btn" disabled={busy || !verified[row.id] || !row.probe} onClick={() => void act(() => send(`${base}/${row.id}/confirm`, "POST",
                { verified_in_notion: true, probe_digest: row.probe?.digest }), L("자동 변경 검사를 활성화했습니다.", "Automatic change scans enabled."))}>
                {L("확인하고 활성화", "Confirm and enable")}</button>
            </div> : null}
          </li>;
        })}</ul> : null}
{/* 이 안내는 ‘확인하고 활성화’ 단추가 보일 때만(단추가 없는데 그 단추를 가리켰다) */}
        {rows.some(row => row.state === "PENDING" && !expired(row)) ?         <p className="set-note">{L("수신 주소는 Notion의 Webhooks에, 검증 토큰은 Verify subscription에 넣고, 서명된 확인이 오면 ‘확인하고 활성화’를 누르세요.",
          "Put the receiving URL in Notion's Webhooks and the verification token in Verify subscription, then click Confirm and enable when the signed check arrives.")}</p> : null}
      </>}
    </div> : null}
  </>;
}

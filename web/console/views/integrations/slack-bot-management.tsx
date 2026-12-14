"use client";

import { useEffect, useRef, useState } from "react";
import { reasonCodeText, reasonText, send, useSaved } from "@/console/data";
import { useL } from "@/console/use-language";
import { Banner, StateChip } from "@/console/ui";
import type { SlackConnectionView } from "./slack-connection";

type Health = { connected: boolean; error_code: string | null; connection: SlackConnectionView };
type Props = { value: SlackConnectionView; onChanged: (value: SlackConnectionView) => void };

/** 설치 관리는 연결 탭 안에서만 한다. 단순 저장 여부를 실제 인증 성공으로 표시하지 않는다. */
export function SlackBotManagement({ value, onChanged }: Props) {
  const L = useL(); const saved = useSaved();
  const current = value.installation ?? value.connection;
  const [health, setHealth] = useState<Health | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inFlight = useRef(false);
  const changed = useRef(onChanged); changed.current = onChanged;
  const binding = `${current?.team_id}:${current?.bot_id}:${value.installation?.installed_at ?? value.connection?.verified_at}`;
  const active = useRef(binding); active.current = binding;

  async function check() {
    if (inFlight.current || !value.token_saved) return;
    const requested = binding;
    inFlight.current = true;
    try {
      const result = await send<Health>("settings/slack/health", "POST", {});
      if (active.current !== requested) return;
      setHealth(result);
      if (!result.connection.token_saved) { changed.current(result.connection); saved(); }
    } catch (reason) { if (active.current === requested) setError(reasonText(reason, L)); }
    finally { inFlight.current = false; }
  }
  useEffect(() => {
    active.current = binding; setHealth(null); void check();
    const timer = window.setInterval(() => void check(), 60_000);
    return () => { window.clearInterval(timer); active.current = "unmounted"; };
    // 설치 신원이 바뀔 때만 재시작한다. health 갱신이 SaaS·클라우드 재호출 루프를 만들지 않는다.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [binding, value.token_saved]);

  async function remove(disconnectOnly = false) {
    if (!current || busy || !confirm) return;
    setBusy(true); setError(null);
    try {
      const result = await send<SlackConnectionView & { removal: { slack_uninstalled: boolean } }>("settings/slack/uninstall", "POST", {
        team_id: current.team_id, bot_id: current.bot_id, confirmed: true, disconnect_only: disconnectOnly,
        installed_at: value.installation?.installed_at ?? value.connection?.verified_at,
      });
      changed.current(result); saved(); setConfirm(false);
    } catch (reason) { setError(reasonText(reason, L)); }
    finally { setBusy(false); }
  }
  return <div className="slack-config-section">
    <div className="slack-live-control"><b>{L("봇 연결 상태", "Bot connection status")}</b>
      <StateChip tone={health?.connected ? "ok" : !health && error ? undefined : "warn"}>{health?.connected ? L("연결 확인 완료", "Connection verified") : health?.error_code ? L("연결 확인 필요", "Check connection") : !health && error ? L("확인 불가", "Unknown") : L("인증 확인 중", "Checking authentication")}</StateChip></div>
    <dl className="slack-connection-facts"><div><dt>{L("워크스페이스", "Workspace")}</dt><dd>{current?.team_name}</dd></div>
      <div><dt>{L("연결된 봇", "Connected bot")}</dt><dd>{current?.bot_name || "CreMore"}</dd></div></dl>
    <p className="meta">{L("알림 채널은 ‘탐지 알림’, 감시 채널은 ‘실시간 DLP’에서 설정하세요.", "Configure the alert destination under Detection alerts and watched channels under Live DLP.")}</p>
    {error ? <Banner tone="bad" icon="alert">{error}</Banner> : null}
    {health?.error_code ? <Banner tone="warn" icon="info">{L(`Slack 연결을 확인하지 못했습니다: ${reasonCodeText(health.error_code, L)}`, `Could not verify the Slack connection: ${reasonCodeText(health.error_code, L)}`)}</Banner> : null}
    <div className="slack-install-actions"><button type="button" className="ghost-btn" disabled={busy} onClick={() => void check()}>{L("연결 상태 확인", "Check connection")}</button>
      <button type="button" className="ghost-btn" disabled={busy} onClick={() => setConfirm(true)}>{L("봇 제거", "Remove bot")}</button></div>
    {confirm ? <div className="slack-channel-bulk-preview" role="region" aria-label={L("봇 제거 확인", "Confirm bot removal")}>
      <b>{L(`${current?.team_name}에서 CreMore 봇을 제거할까요?`, `Remove the CreMore bot from ${current?.team_name}?`)}</b>
      <p>{L("앱을 제거하면 이 설치의 토큰이 무효화됩니다. CreMore 알림·감시를 끄고 대기 댓글을 취소합니다. 탐지 이력과 메일 설정은 보존하며, 다시 사용하려면 재설치해야 합니다.", "Uninstalling invalidates this installation's tokens. CreMore alerts and monitoring stop and pending warnings are cancelled. Findings and email settings remain; reinstall to use it again.")}</p>
      {!value.uninstall_available ? <Banner tone="warn" icon="info">{L("이 연결은 서버에서 Slack 앱을 제거할 수 없습니다. Slack에서 앱을 직접 제거하거나, 아래에서 CreMore 연결만 해제하세요. 연결만 해제하면 Slack 앱 자체는 남습니다.", "Server-side app removal is unavailable for this connection. Uninstall in Slack or disconnect CreMore below. Disconnecting alone leaves the Slack app installed.")}</Banner> : null}
      <div className="slack-install-actions">{value.uninstall_available ? <button type="button" className="danger-btn" disabled={busy} onClick={() => void remove()}>{busy ? L("제거 중…", "Removing…") : L("Slack에서 봇 제거", "Uninstall from Slack")}</button> : null}
        <button type="button" className="ghost-btn" disabled={busy} onClick={() => void remove(true)}>{L("CreMore 연결만 해제", "Disconnect CreMore only")}</button>
        <button type="button" className="link-btn" disabled={busy} onClick={() => setConfirm(false)}>{L("취소", "Cancel")}</button></div>
    </div> : null}
  </div>;
}

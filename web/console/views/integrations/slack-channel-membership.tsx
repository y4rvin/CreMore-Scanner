"use client";

import { useEffect, useRef, useState } from "react";
import { reasonText, send } from "@/console/data";
import { useL } from "@/console/use-language";
import { Banner } from "@/console/ui";
import type { SlackChannelPage } from "./slack-channel-inventory";
import type { SlackChannel } from "./slack-channel-model";

type Plan = { channels: SlackChannel[]; team_id: string; bot_id: string };
type Result = { channels: SlackChannel[]; failed: { id: string; error_code: string }[]; retry_after: number | null };

/** 페이지 전체를 먼저 확인하고 명시적 승인 후 공개 채널만 작은 묶음으로 참여한다. 감시는 별도다. */
export function SlackChannelMembership({ teamId, disabled, onInventory }: {
  teamId: string | null; disabled: boolean; onInventory: (channels: SlackChannel[], privateAvailable?: boolean) => void;
}) {
  const L = useL(); const alive = useRef(true); const running = useRef(false);
  const [busy, setBusy] = useState(false);
  const [plan, setPlan] = useState<Plan | null>(null);
  const [status, setStatus] = useState("");
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);
  async function prepare() {
    if (running.current || disabled) return;
    running.current = true; setBusy(true); setError(null); setStatus(""); setPlan(null);
    try {
      const found = new Map<string, SlackChannel>(); const seen = new Set<string>();
      let cursor = ""; let bot: SlackChannelPage["connection"] | null = null;
      let privateAvailable = true;
      for (let index = 0; index < 100; index++) {
        const page = await send<SlackChannelPage>("settings/slack/channels", "POST", { cursor });
        if (!alive.current) return;
        if (!teamId || page.connection.team_id !== teamId || (bot && page.connection.bot_id !== bot.bot_id)) throw Error(L("워크스페이스 연결이 바뀌었습니다. 새로고침해 주세요.", "The workspace changed. Refresh the page."));
        bot = page.connection;
        privateAvailable = privateAvailable && page.private_channels_available;
        page.channels.forEach(channel => found.set(channel.id, channel));
        cursor = page.next_cursor;
        if (!cursor) break;
        if (seen.has(cursor) || index === 99) throw Error(L("전체 채널 목록을 확인하지 못했습니다. 참여를 시작하지 않았습니다.", "The full inventory could not be verified. Joining has not started."));
        seen.add(cursor);
      }
      const all = [...found.values()]; onInventory(all, privateAvailable);
      const targets = all.filter(channel => !channel.is_private && !channel.is_member && !channel.is_archived);
      if (bot && targets.length) setPlan({ ...bot, channels: targets });
      else setStatus(L("조회 가능한 공개 채널에 이미 모두 참여하고 있습니다.", "The bot already belongs to every accessible public channel."));
    } catch (reason) { if (alive.current) setError(reasonText(reason, L)); }
    finally { running.current = false; if (alive.current) setBusy(false); }
  }
  async function join() {
    if (!plan || running.current || disabled) return;
    const selected = plan;
    running.current = true; setBusy(true); setPlan(null); setError(null);
    let joined = 0; let failed = 0;
    try {
      for (let offset = 0; offset < selected.channels.length; offset += 10) {
        if (!alive.current) return;
        const result = await send<Result>("settings/slack/channels/join", "POST", {
          team_id: selected.team_id, bot_id: selected.bot_id, confirmed: true,
          channel_ids: selected.channels.slice(offset, offset + 10).map(channel => channel.id),
        });
        if (!alive.current) return;
        onInventory(result.channels); joined += result.channels.length; failed += result.failed.length;
        setStatus(L(`공개 채널 참여 ${joined}개 · 실패 ${failed}개 / 대상 ${selected.channels.length}개`, `${joined} joined · ${failed} failed / ${selected.channels.length} public channels`));
        if (result.failed.length) {
          setError(L(`일부 채널 참여에 실패했습니다 (${result.failed.map(item => item.error_code).filter((item, index, all) => all.indexOf(item) === index).join(", ")}). 성공한 참여는 유지됩니다. 나머지는 목록을 새로 확인한 뒤 재시도하세요.`, "Some channels could not be joined. Successful memberships remain; refresh the inventory and retry the remaining channels."));
          break;
        }
      }
    } catch (reason) { if (alive.current) setError(reasonText(reason, L)); }
    finally { running.current = false; if (alive.current) setBusy(false); }
  }
  return <div className="slack-channel-bulk">
    <div className="slack-channel-bulk-toolbar"><div><b>{L("공개 채널에 봇 참여", "Join public channels")}</b>
      <p>{L("비공개 채널은 구성원이 봇을 초대해야 합니다. 참여만으로 감시를 켜지 않습니다.", "Private channels require a member's invitation. Joining does not enable monitoring.")}</p></div>
      <button type="button" className="ghost-btn" disabled={disabled || busy || !teamId} onClick={() => void prepare()}>{busy ? L("처리 중…", "Working…") : L("공개 채널 전체 참여", "Join all public channels")}</button></div>
    {status ? <p role="status">{status}</p> : null}
    {error ? <Banner tone="warn" icon="alert">{error}</Banner> : null}
    {plan ? <div className="slack-channel-bulk-preview" role="region" aria-label={L("공개 채널 참여 확인", "Confirm public channel joining")}>
      <b>{L(`공개 채널 ${plan.channels.length}개에 봇을 추가할까요?`, `Join ${plan.channels.length} public channels?`)}</b>
      <p>{L("채널마다 봇 참여가 표시됩니다. 외부 공유 공개 채널도 포함됩니다.", "Each channel shows the bot joining. Shared public channels are included.")}</p>
      <div className="slack-channel-bulk-targets">{plan.channels.map(channel => <span key={channel.id}>#{channel.name}</span>)}</div>
      <div className="slack-install-actions"><button type="button" className="primary-btn" disabled={busy || disabled} onClick={() => void join()}>{L("확인·공개 채널 참여", "Confirm and join public channels")}</button>
        <button type="button" className="link-btn" disabled={busy} onClick={() => setPlan(null)}>{L("취소", "Cancel")}</button></div>
    </div> : null}
  </div>;
}

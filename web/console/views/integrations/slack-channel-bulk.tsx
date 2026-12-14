"use client";

/* 현재 필터 범위만 미리 확인한 뒤 기존 감시 API에 한 번 저장한다. */
import { useState } from "react";
import { useL } from "@/console/use-language";
import { Banner } from "@/console/ui";
import { channelBulkPlan, type SlackChannel } from "./slack-channel-model";

/** 일괄 변경 요약: 켰는지(enabled)와 바뀐 채널 수 */
export type BulkChannelChange = { enabled: boolean; count: number };
type Props = { channels: SlackChannel[]; selected: string[]; limit: number; ready: boolean; disabled: boolean;
  version: number; partial: boolean; onApply: (ids: string[], change: BulkChannelChange) => void };
type Pending = ReturnType<typeof channelBulkPlan> & { enabled: boolean; context: string };

/**
 * 필터로 보이는 채널의 감시를 한 번에 켜거나 끄는 도구. 대상을 미리 확인시킨 뒤에만 저장한다.
 *
 * @param props.channels 현재 필터 결과로 보이는 채널 (숨겨진 채널은 바꾸지 않는다)
 * @param props.selected 지금 감시 중인 채널 ID들
 * @param props.limit 동시에 감시할 수 있는 채널 수 한도
 * @param props.ready 이벤트 수신 연결이 저장돼 채널을 켤 수 있는지, false면 켜기를 막는다
 * @param props.disabled true면 모든 버튼을 막는다
 * @param props.version 감시 설정 버전, 확인 창을 연 뒤 바뀌면 낡은 확인으로 보고 저장을 막는다
 * @param props.partial 채널 목록을 일부만 불러왔는지
 * @param props.onApply 확인하면 저장할 감시 채널 ID 전체와 변경 요약으로 부른다
 */
export function SlackChannelBulkActions(props: Props) {
  const L = useL();
  const [pending, setPending] = useState<Pending | null>(null);
  const on = channelBulkPlan(props.channels, props.selected, true, props.limit);
  const off = channelBulkPlan(props.channels, props.selected, false, props.limit);
  const context = JSON.stringify([props.version, props.selected, props.ready, props.limit,
    props.channels.map(channel => [channel.id, channel.is_member, Boolean(channel.is_archived)])]);
  const stale = pending !== null && pending.context !== context;
  const onDisabled = props.disabled || !props.ready || !on.changed.length || on.overLimit;
  const offDisabled = props.disabled || !off.changed.length;

  function apply() {
    if (!pending || stale || props.disabled || pending.overLimit || !pending.changed.length || (pending.enabled && !props.ready)) return;
    props.onApply(pending.ids, { enabled: pending.enabled, count: pending.changed.length });
    setPending(null);
  }
  return <div className="slack-channel-bulk" aria-label={L("채널 일괄 변경", "Bulk channel changes")}>
    <div className="slack-channel-bulk-toolbar"><div><b>{L(`필터 결과 ${props.channels.length}개`, `${props.channels.length} filtered channels`)}</b>
      <p>{L("현재 표시된 채널에만 적용 · 숨겨진 채널과 전체 자동 감시는 유지합니다.", "Applies only to displayed channels. Hidden channels and global monitoring stay unchanged.")}</p></div>
      <div className="slack-channel-bulk-buttons">
        <button type="button" className="ghost-btn" disabled={onDisabled} onClick={() => setPending({ ...on, enabled: true, context })}>
          {L(`모두 켜기 · ${on.changed.length}개`, `Turn all on · ${on.changed.length}`)}</button>
        <button type="button" className="ghost-btn" disabled={offDisabled} onClick={() => setPending({ ...off, enabled: false, context })}>
          {L(`모두 끄기 · ${off.changed.length}개`, `Turn all off · ${off.changed.length}`)}</button>
      </div></div>
    {props.partial ? <p className="meta">{L("일괄 변경은 마지막으로 불러온 채널에 적용됩니다.", "Bulk changes apply to the last channel list loaded.")}</p> : null}
    {on.skipped.length ? <p className="meta">{L(`모두 켜기에서 ${on.skipped.length}개 제외 · 봇 미참여 또는 보관된 채널`, `${on.skipped.length} excluded from Turn all on · bot not joined or channel archived`)}</p> : null}
    {on.overLimit ? <p className="slack-channel-limit" role="status">{L(`모두 켜면 ${on.ids.length}개로 동시 감시 한도 ${props.limit}개를 넘습니다. 필터를 좁히거나 다른 채널을 끄세요.`, `All ON would select ${on.ids.length} channels, exceeding the limit of ${props.limit}. Narrow the filters or turn other channels off.`)}</p> : null}
    {pending ? <div className="slack-channel-bulk-preview" role="region" aria-label={L("일괄 변경 확인", "Confirm bulk change")}>
      <b>{L(`${pending.changed.length}개 채널의 감시를 ${pending.enabled ? "켤까요" : "끌까요"}?`, `Turn monitoring ${pending.enabled ? "on" : "off"} for ${pending.changed.length} channels?`)}</b>
      <p>{pending.enabled ? L("새로 켠 시점 이후의 새 메시지만 검사합니다. 과거 대화는 가져오지 않습니다.", "Only new messages created after enabling are scanned; no history is fetched.")
        : L("대상 채널의 대기 검사·댓글을 중단합니다. 기존 탐지 기록과 이미 보낸 댓글은 보존합니다.", "Pending processing and warnings stop for these channels. Existing findings and posted warnings are kept.")}</p>
      <div className="slack-channel-bulk-targets">{pending.changed.map(id => <span key={id}>#{props.channels.find(channel => channel.id === id)?.name ?? id}</span>)}</div>
      {stale ? <Banner tone="warn" icon="alert">{L("확인 중 목록이나 감시 설정이 바뀌었습니다. 취소 후 대상을 다시 선택해 주세요.", "Channels or monitoring settings changed. Cancel and review the selection again.")}</Banner> : null}
      <div className="slack-channel-bulk-buttons"><button type="button" className="ghost-btn" onClick={() => setPending(null)}>{L("취소", "Cancel")}</button>
        <button type="button" className="primary-btn" disabled={props.disabled || stale} onClick={apply}>
          {L(`확인 · ${pending.changed.length}개 ${pending.enabled ? "켜기" : "끄기"}`, `Confirm · turn ${pending.changed.length} ${pending.enabled ? "on" : "off"}`)}</button></div>
    </div> : null}
  </div>;
}

"use client";

/* 인벤토리 조회와 채널별 감시 조작. ON/OFF의 저장·동시성 검증은 기존 감시 API가 맡는다. */
import { useState } from "react";
import { useLocale } from "@/components/locale";
import { reasonText } from "@/console/data";
import { Ic } from "@/console/icons";
import { fmtDT } from "@/console/text";
import { useL } from "@/console/use-language";
import { featureState } from "@/console/views/integrations/copy";
import { Banner, Card, CardBody, ListValue, Seg, StateChip, Switch, TextField } from "@/console/ui";
import { SlackChannelBulkActions, type BulkChannelChange } from "./slack-channel-bulk";
import { SlackChannelMembership } from "./slack-channel-membership";
import { SlackPrivateChannelNotice } from "./slack-private-channel-notice";
import { useSlackChannelInventory } from "./use-slack-channel-inventory";
import { BACKFILL_DAYS, channelWatchState, DEFAULT_BACKFILL_DAYS, DEFAULT_CHANNEL_FILTERS, filterMonitoringChannels, monitoringChannels, type ChannelFilters, type SlackChannel } from "./slack-channel-model";

type Props = { watched: SlackChannel[]; monitoring: boolean; receiving?: boolean; active?: boolean; limit: number; ready: boolean; disabled: boolean;
  teamId: string | null; version: number; onToggle: (channel: SlackChannel, enabled: boolean, backfillDays?: number) => void;
  onBackfill: (channel: SlackChannel, days: number) => void; onBulk: (ids: string[], change: BulkChannelChange) => void };
/**
 * 표시 전용 표. 봇 미참여·보관·한도 초과는 ON만 막고 OFF는 막지 않는다.
 *
 * @param channels 표에 보일 채널
 * @param props.watched 감시 중인 채널
 * @param props.monitoring 전체 자동 감시가 켜져 있는지
 * @param props.limit 동시 감시 한도
 * @param props.ready 이벤트 수신 연결이 저장돼 채널을 켤 수 있는지
 * @param props.disabled true면 스위치를 막는다
 * @param props.onToggle 스위치를 누르면 채널과 바뀔 ON/OFF 값(켤 때는 고른 지난 기간)으로 부른다
 * @param props.onBackfill 감시 중인 채널의 지난 기간을 바꾸면 부른다
 */
function SlackChannelWatchTable({ channels, ...props }: Omit<Props, "teamId" | "version" | "onBulk"> & { channels: SlackChannel[] }) {
  const L = useL(); const locale = useLocale();
  const selected = props.watched.map(channel => channel.id);
  // 감시하지 않는 채널에서 고른 지난 기간은 켤 때 함께 보낸다(고르지 않으면 30일)
  const [chosen, setChosen] = useState<Record<string, number>>({});
  const headers = [L("채널", "Channel"), L("감시 상태", "Monitoring"), L("지난 기간 검사", "Past messages"),
    L("접근 상태", "Access"), L("감시 시작", "Watching since")];
  return <div className="slack-monitor-results slack-channel-table"><table className="tbl">
    <thead><tr>{headers.map(label => <th scope="col" key={label}>{label}</th>)}</tr></thead>
    <tbody>{channels.map(channel => {
      const state = channelWatchState(channel, selected, props.monitoring && props.receiving !== false, props.limit);
      const days = state.enabled ? channel.backfill_days ?? 0 : chosen[channel.id] ?? DEFAULT_BACKFILL_DAYS;
      const unavailable = !props.ready || !channel.is_member || channel.is_archived;
      const membership = channel.is_member === null ? L("봇 참여 미확인", "Bot membership unknown")
        : channel.is_member ? L("봇 참여 중", "Bot joined") : L("봇 초대 필요", "Bot not joined");
      const reason = channel.is_archived ? L("보관된 채널", "Archived channel")
        : channel.is_member === null ? membership
        : !channel.is_member ? L("봇 초대 필요", "Invite the bot first")
        : !props.ready ? L("Slack 봇을 먼저 추가하세요", "Add the Slack bot first")
        : selected.length >= props.limit ? L("동시 감시 한도에 도달했습니다", "Watched channel limit reached") : undefined;
      return <tr key={channel.id} data-watched={state.enabled}>
        <td><div className="slack-channel-name"><ListValue className="cred-name" detail={channel.id}>{`#${channel.name}`}</ListValue><StateChip>{channel.is_private ? L("비공개", "Private") : L("공개", "Public")}</StateChip>{channel.is_ext_shared ? <StateChip tone="warn">{L("외부 공유", "Externally shared")}</StateChip> : null}</div></td>
        <td><div className="slack-channel-mode">
          {state.enabled ? <StateChip tone={state.active && !unavailable ? "ok" : "warn"}>
            {unavailable ? L("접근·설정 확인", "Check access / setup") : state.active ? L("감시 중", "Watching")
              : props.monitoring ? L("서버 수신 준비 대기", "Waiting for event delivery")
                : L("일시 중지 · 전체 감시 비활성화", "Paused · global monitoring off")}
          </StateChip> : null}
          <Switch checked={state.enabled} label={L(`#${channel.name} 채널 감시`, `Watch #${channel.name}`)}
            disabled={props.disabled || (!state.enabled && (!state.canEnable || !props.ready))}
            tip={state.enabled ? undefined : reason} onChange={enabled => props.onToggle(channel, enabled, enabled ? days : undefined)} />
        </div></td>
        <td data-label={headers[2]}><select className="ig-select" value={String(days)} disabled={props.disabled || (state.enabled && unavailable)}
          aria-label={L(`#${channel.name} 지난 기간 검사`, `#${channel.name} past messages`)}
          onChange={event => { const next = Number(event.target.value); if (state.enabled) props.onBackfill(channel, next); else setChosen(current => ({ ...current, [channel.id]: next })); }}>
          {BACKFILL_DAYS.map(value => <option key={value} value={value}>{value ? L(`지난 ${value}일`, `Last ${value} days`) : L("안 함", "None")}</option>)}</select></td>
        <td data-label={headers[3]}><span className="meta">{channel.is_archived ? L("보관", "Archived") : membership}</span></td>
        <td className="meta" data-label={headers[4]}>{state.enabled ? fmtDT(channel.watch_started_at, locale) : "—"}</td>
      </tr>;
    })}</tbody>
  </table></div>;
}

/**
 * 보이는 동안 접근 가능한 모든 채널 페이지를 자동 갱신한다. 조회는 메시지 스캔이 아니다.
 *
 * @param props.watched 저장된 감시 채널
 * @param props.monitoring 전체 자동 감시가 켜져 있는지
 * @param props.limit 동시 감시 한도
 * @param props.ready 이벤트 수신 연결이 저장돼 채널을 켤 수 있는지
 * @param props.disabled true면 조작을 막는다
 * @param props.teamId 연결된 Slack 워크스페이스 ID, 조회한 채널의 워크스페이스와 다르면 목록을 버린다
 * @param props.version 감시 설정 버전
 * @param props.onToggle 채널 하나를 켜고 끌 때 부른다
 * @param props.onBulk 필터 결과를 한꺼번에 바꿀 때 부른다
 */
export function SlackMonitoringChannels(props: Props) {
  const L = useL(); const locale = useLocale();
  const inventory = useSlackChannelInventory(props.ready ? props.teamId : null, props.active !== false, props.disabled);
  const { channels, loaded, busy, privateAvailable, error } = inventory;
  const wrongTeam = error instanceof Error && error.message === "SLACK_CHANNEL_INVENTORY_CHANGED";
  const [filters, setFilters] = useState<ChannelFilters>(DEFAULT_CHANNEL_FILTERS);
  const accessible = new Set(channels.map(channel => channel.id));
  // Keep removed watched channels switchable OFF, but do not label them as accessible.
  const retained = props.watched.map(channel => loaded && !accessible.has(channel.id)
    ? { ...channel, is_member: channel.is_private && !privateAvailable ? null : false } : channel);
  const all = monitoringChannels(wrongTeam ? [] : channels, retained);
  const selected = props.watched.map(channel => channel.id);
  const visible = filterMonitoringChannels(all, selected, filters);
  const filtered = Boolean(filters.query || filters.status !== "all" || filters.visibility !== "all" || filters.membership !== "all");
  const groups: { field: "status" | "visibility" | "membership"; label: string; options: { value: string; label: string }[] }[] = [
    { field: "status", label: L("감시 상태", "Watch state"), options: [
      { value: "all", label: L("전체", "All") }, { value: "on", label: featureState(true, L) }, { value: "off", label: featureState(false, L) }] },
    { field: "visibility", label: L("채널 유형", "Channel visibility"), options: [
      { value: "all", label: L("전체", "All") }, { value: "public", label: L("공개", "Public") }, { value: "private", label: L("비공개", "Private") }] },
    { field: "membership", label: L("봇 참여", "Bot membership"), options: [
      { value: "all", label: L("전체", "All") }, { value: "joined", label: L("참여 중", "Joined") }, { value: "not_joined", label: L("미참여", "Not joined") }] },
  ];
  return <Card title={L("채널별 실시간 감시", "Per-channel live monitoring")} id="slack-channel-monitor"
    meta={L("채널 스위치는 바로 저장됩니다.", "Each channel switch is saved immediately.")}
    right={<button type="button" className="ghost-btn" disabled={busy || props.disabled || !props.ready} onClick={inventory.refresh}><Ic name="refresh" size={14} /> {busy ? L("조회 중…", "Loading…") : L("채널 목록 새로고침", "Refresh channels")}</button>}>
    <CardBody>
      <div className="slack-channel-summary"><span>{L(`조회 ${all.length}개`, `${all.length} channels`)}</span>
        <span>{L(`감시 중 ${selected.length}개 · 상한 ${props.limit}개`, `${selected.length} on · limit ${props.limit}`)}</span>
        <span>{props.monitoring ? L("전체 자동 감시 활성화", "Global monitoring on") : L("전체 자동 감시 비활성화", "Global monitoring off")}</span></div>
      <p className="meta">{L("채널을 켜면 새 메시지와 함께 고른 지난 기간(기본 30일)의 메시지도 검사합니다. 지난 메시지에는 경고 댓글을 달지 않습니다.",
        "Turning a channel on checks new messages and the chosen past period (30 days by default). Past messages get no warning reply.")}</p>
      <SlackPrivateChannelNotice automatic />
      <p className="meta" role="status">{L("채널 목록 자동 확인 · 최근 성공", "Automatic channel discovery · last success")}: {fmtDT(inventory.checkedAt, locale)}</p>
      <SlackChannelMembership teamId={props.teamId} disabled={props.disabled || busy || !props.ready}
        onInventory={inventory.merge} />
      <div className="slack-channel-filters"><TextField label={L("감시 채널 검색", "Search channels")} value={filters.query} onChange={query => setFilters(current => ({ ...current, query }))} placeholder={L("채널 이름 또는 ID", "Channel name or ID")} /></div>
      <div className="slack-channel-filter-grid">{groups.map(group => <div className="slack-channel-filter-set" key={group.field}><span>{group.label}</span>
        <Seg className="setting-options" label={`${group.label} ${L("필터", "filter")}`} value={filters[group.field]}
          onChange={value => setFilters(current => ({ ...current, [group.field]: value }))}
          options={group.options.map(option => ({
            id: option.value,
            label: <>{option.label} <span className="num">{filterMonitoringChannels(all, selected, { ...filters, [group.field]: option.value }).length}</span></>
          }))} />
      </div>)}<button type="button" className="link-btn slack-channel-filter-reset" disabled={!filtered} onClick={() => setFilters(DEFAULT_CHANNEL_FILTERS)}>{L("필터 초기화", "Reset filters")}</button></div>
      {!props.ready ? <p className="meta">{L("Slack 연결을 완료하면 감시 채널을 조회합니다.", "Complete the Slack connection to load monitoring channels.")}</p> : null}
      {busy && !loaded ? <p className="meta" role="status">{L("감시 채널을 조회 중입니다.", "Loading monitoring channels.")}</p> : null}
      <SlackChannelBulkActions key={JSON.stringify(filters)} channels={visible} selected={selected} limit={props.limit}
        ready={props.ready && !wrongTeam} disabled={props.disabled || busy} partial={loaded && Boolean(error)} version={props.version} onApply={props.onBulk} />
      <div aria-live="polite">
        {error && !wrongTeam ? <Banner tone="warn" icon="alert">{L("채널 목록 자동 확인에 실패해 마지막 정상 목록을 보입니다.", "Automatic discovery failed; showing the last successful list.")} {error instanceof Error && error.message === "SLACK_CHANNEL_INVENTORY_INCOMPLETE" ? L("채널 목록 페이지를 끝까지 확인하지 못했습니다.", "Could not verify the complete channel inventory.") : reasonText(error, L)}</Banner> : null}
        {wrongTeam ? <Banner tone="bad" icon="alert">{L("조회 중 봇 또는 워크스페이스가 바뀌었습니다. 연동 관리에서 현재 연결을 확인한 뒤 새로고침해 주세요.", "The bot or workspace changed during discovery. Check the current connection and refresh.")}</Banner> : null}
        {loaded && !privateAvailable ? <Banner tone="warn" icon="info">{L("groups:read 권한이 없어 비공개 채널 목록은 포함되지 않습니다.", "Private channel inventory is unavailable without groups:read.")}</Banner> : null}
        {props.monitoring && !selected.length ? <Banner tone="warn" icon="info">{L("전체 감시는 켜져 있지만 고른 채널이 없어 검사 대기 중입니다. 채널을 켜면 새 메시지부터 검사합니다.", "Global monitoring is on, but no channels are selected. Enable a channel to watch new messages.")}</Banner> : null}
      </div>
    </CardBody>
    {visible.length ? <SlackChannelWatchTable {...props} channels={visible} ready={props.ready && !wrongTeam} disabled={props.disabled || busy} />
      : <CardBody><div className="slack-channel-empty"><Ic name="list" size={24} /><b>{!props.ready ? L("Slack 봇을 먼저 연결하세요", "Connect the Slack bot first") : !loaded && error ? L("채널 목록을 불러오지 못했습니다", "Could not load channels") : !loaded ? L("채널 목록을 불러오는 중입니다", "Loading channels") : L("표시할 채널이 없습니다", "No channels to display")}</b>
        <p>{L("검색·필터와 봇의 접근 권한을 확인해 주세요. 비공개 채널은 초대된 범위에서만 조회됩니다.", "Check filters and bot access. Only invited private channels can be listed.")}</p></div></CardBody>}
    <CardBody><div className="slack-channel-footer"><span className="meta">{L("공개 채널은 위에서 전체 참여한 뒤 켤 수 있습니다. 비공개 채널은 구성원의 봇 초대가 필요합니다.", "Join public channels above before enabling them. Private channels require a member's invitation.")}</span>
      </div></CardBody>
  </Card>;
}

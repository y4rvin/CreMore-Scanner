/* 채널 목록 메타데이터와 감시 선택을 합친다. is_member가 null이면 화면에서 참여 여부를 확인할 수 없다. */
export type SlackChannel = { id: string; name: string; is_private: boolean; is_member: boolean | null;
  is_archived?: boolean; is_ext_shared?: boolean; watch_started_at?: string; backfill_days?: number };

/** 채널을 감시에 넣을 때 다시 읽는 지난 기간(일): 고를 수 있는 값과 기본(서버와 같음) */
export const BACKFILL_DAYS = [0, 7, 30, 90] as const;
export const DEFAULT_BACKFILL_DAYS = 30;

/** 채널 목록 필터: 검색어(이름·ID), 감시 상태, 공개 여부, 봇 참여 여부 */
export type ChannelFilters = { query: string; status: "all" | "on" | "off";
  visibility: "all" | "public" | "private"; membership: "all" | "joined" | "not_joined" };
/** 아무것도 거르지 않는 필터 */
export const DEFAULT_CHANNEL_FILTERS: ChannelFilters = { query: "", status: "all", visibility: "all", membership: "all" };

/**
 * 검색과 각 필터는 AND로 결합한다. 숨겨진 채널의 감시 선택은 변경하지 않는다.
 *
 * @param channels 조회한 채널
 * @param selected 지금 감시 중인 채널 ID들
 * @param filters 검색어와 감시 상태·공개 여부·봇 참여 필터
 * @returns 모든 조건에 맞는 채널
 */
export function filterMonitoringChannels(channels: SlackChannel[], selected: string[], filters: ChannelFilters) {
  const watched = new Set(selected); const query = filters.query.trim().toLowerCase();
  return channels.filter(channel => `${channel.name} ${channel.id}`.toLowerCase().includes(query)
    && (filters.status === "all" || watched.has(channel.id) === (filters.status === "on"))
    && (filters.visibility === "all" || channel.is_private === (filters.visibility === "private"))
    && (filters.membership === "all" || channel.is_member === (filters.membership === "joined")));
}

/**
 * 표시 범위 안의 변경만 한 요청으로 계획한다. 한도 초과를 임의의 부분 ON으로 줄이지 않는다.
 *
 * @param channels 일괄 변경 대상 (현재 필터로 보이는 채널)
 * @param selected 지금 감시 중인 채널 ID들
 * @param enabled true면 모두 켜기, false면 모두 끄기
 * @param limit 동시에 감시할 수 있는 채널 수 한도
 * @returns ids(저장할 감시 채널 전체), changed(바뀌는 채널), skipped(켤 수 없어 뺀 채널: 봇 미참여·보관됨), overLimit(켜면 한도를 넘는지)
 */
export function channelBulkPlan(channels: SlackChannel[], selected: string[], enabled: boolean, limit: number) {
  const watched = new Set(selected);
  const targets = Array.from(new Map(channels.map(channel => [channel.id, channel])).values());
  const skipped = enabled ? targets.filter(channel => !watched.has(channel.id) && (!channel.is_member || channel.is_archived)) : [];
  const changed = targets.filter(channel => enabled
    ? !watched.has(channel.id) && channel.is_member && !channel.is_archived : watched.has(channel.id)).map(channel => channel.id);
  const removing = new Set(changed);
  const ids = enabled ? [...watched, ...changed] : [...watched].filter(id => !removing.has(id));
  return { ids, changed, skipped: skipped.map(channel => channel.id), overLimit: enabled && ids.length > limit };
}

/**
 * 목록 밖의 기존 ON 채널도 남겨 OFF할 수 있게 하고, 참여 여부는 새 조회를 우선한다.
 *
 * @param loaded 새로 조회한 채널
 * @param watched 저장된 감시 채널 (조회 목록에 없어도 남긴다)
 * @returns 두 목록을 합친 채널, 이름순(같으면 ID순). 감시 시작 시각은 저장된 값을 쓴다
 */
export function monitoringChannels(loaded: SlackChannel[], watched: SlackChannel[]) {
  const result = new Map(watched.map(channel => [channel.id, channel]));
  for (const channel of loaded) {
    const saved = result.get(channel.id);
    result.set(channel.id, { ...saved, ...channel, watch_started_at: saved?.watch_started_at ?? channel.watch_started_at });
  }
  return Array.from(result.values()).sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
}

/**
 * 전역 감시와 채널 선택은 별개다. 불가능한 채널도 OFF는 항상 허용한다.
 *
 * @param channel 채널
 * @param selected 지금 감시 중인 채널 ID들
 * @param monitoring 전체 자동 감시가 켜져 있는지
 * @param limit 동시 감시 한도
 * @returns enabled(이 채널을 감시하도록 골랐는지), active(고른 데다 전체 감시도 켜져 실제로 감시 중인지), canEnable(켤 수 있는지: 봇이 참여했고 보관되지 않았고 한도 미만)
 */
export function channelWatchState(channel: SlackChannel, selected: string[], monitoring: boolean, limit: number) {
  const enabled = selected.includes(channel.id);
  return { enabled, active: enabled && monitoring,
    canEnable: channel.is_member === true && !channel.is_archived && selected.length < limit };
}

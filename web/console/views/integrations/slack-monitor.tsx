"use client";

/* 사용자에게는 감시 채널·자동 감시·댓글 정책만 제공한다. 수신 연결은 서버가 관리한다. */
import { useRef, useState } from "react";
import { useLocale } from "@/components/locale";
import { DashboardAPIError } from "@/lib/dashboard-api";
import { reasonText, send, useApi, useSaved } from "@/console/data";
import { Ic } from "@/console/icons";
import { LIVE_DLP_REFRESH_MS } from "@/console/slack-presentation";
import { fmtDT } from "@/console/text";
import { useL } from "@/console/use-language";
import { Banner, Card, CardBody, Loading, StateChip, Switch } from "@/console/ui";
import { SlackMonitoringChannels } from "./slack-monitor-channels";
import type { SlackChannel } from "./slack-channel-model";

const PATH = "settings/slack/monitor";
type Result = { team_id: string; channel_id: string; channel_name: string; message_ts: string; author_id: string; author_name: string;
  state: string; warning_state: string; warning_error: string | null; warning_ts: string | null;
  detections: { provider: string; credential_type: string; masked_value: string; severity: string }[]; finding_ids: string[]; updated_at: string };
type ChannelChange = { kind: "channel"; channel: SlackChannel; enabled: boolean } | { kind: "bulk"; count: number; enabled: boolean }
  | { kind: "backfill"; channel: SlackChannel; days: number };
/** 수신 설정은 읽기 전용 상태만 받는다. 레거시 응답 필드는 호환용이며 입력·저장하지 않는다. */
export type SlackMonitorView = { enabled: boolean; warnings_enabled: boolean; scan_bot_messages: boolean; include_bots: boolean; version: number; signing_secret_saved: boolean;
  bot_id?: string | null; automatic_setup?: { state: string; total: number; joined: number; failed: number; remaining_slots?: number | null; over_limit?: number | null; error_code: string | null } | null;
  bot_connected: boolean; receiver: { managed_by: "server"; configured: boolean; ready: boolean; url_verified_at: string | null; error_code: string | null };
  transport: "http"; app_id: string | null; events_url: string | null; url_verified_at: string | null;
  team_id: string | null; channel_limit?: number; connected_at: string | null; enabled_at: string | null; state: string; channels: SlackChannel[]; results: Result[];
  runtime: { heartbeat_at: string | null; last_event_at: string | null; last_processed_at: string | null; last_warning_at: string | null;
    last_error: string | null; counts: Record<string, number> | null; queue_size: number | null; gaps: { state: string }[] | null } };
const ERRORS: Record<string, [string, string]> = {
  SLACK_DLP_RECEIVER_NOT_CONFIGURED: ["서버 수신 설정이 아직 준비되지 않았습니다. 운영자에게 문의해 주세요.", "Server event delivery is not configured yet. Contact your operator."],
  SLACK_DLP_RECEIVER_CONFIG_INVALID: ["서버 수신 설정을 확인해야 합니다. 운영자에게 문의해 주세요.", "The server receiver configuration needs attention. Contact your operator."],
  SLACK_DLP_RECEIVER_SERVER_MANAGED: ["수신 연결은 서버에서 관리합니다. 화면을 새로고침해 주세요.", "Event connection settings are managed by the server. Refresh this page."],
  SLACK_DLP_HUMAN_MESSAGES_ONLY: ["사람이 보낸 메시지만 검사합니다. 다른 봇 메시지는 대상에서 제외합니다.", "Only human messages are scanned. Messages from other bots are excluded."],
  SLACK_DLP_HISTORY_SCOPE_REQUIRED: ["공개 채널은 channels:history, 비공개는 groups:history를 승인하고 앱을 다시 설치해 주세요.", "Approve channels:history for public channels or groups:history for private channels, then reinstall the app."],
  SLACK_DLP_CHANNEL_NOT_READY: ["봇이 참여한 보관되지 않은 채널만 감시할 수 있습니다.", "Only unarchived channels that the bot has joined can be monitored."],
  SLACK_DLP_CHANNELS_INVALID: ["채널 선택을 확인해 주세요. 동시 감시 한도를 초과할 수 없습니다.", "Check the selected channels. The simultaneous monitoring limit cannot be exceeded."],
  SLACK_DLP_CONNECT_FIRST: ["먼저 Slack에 CreMore 봇을 추가해 주세요.", "Add the CreMore bot to Slack first."],
  SLACK_DLP_APP_MISMATCH: ["설치된 봇과 서버 수신 설정이 일치하지 않습니다. 운영자에게 문의해 주세요.", "The installed bot does not match the server receiver. Contact your operator."],
  SLACK_MISSING_SCOPE: ["Slack 앱 권한이 부족합니다. 안내된 권한 승인 후 앱을 다시 설치해 주세요.", "The Slack app needs additional permissions. Approve the listed permissions, then reinstall the app."],
  SLACK_INVALID_AUTH: ["Slack이 토큰을 거절했습니다. 현재 유효한 토큰을 확인해 주세요.", "Slack rejected the token. Check that the token is currently valid."],
  SETTING_CHANGED_MEANWHILE: ["설정이 다른 곳에서 바뀌었습니다. 새로고침 후 다시 시도해 주세요.", "These settings changed elsewhere. Refresh and try again."],
};
const STATES: Record<string, [string, string]> = {
  off: ["비활성화", "Disabled"],
  starting: ["HTTP 수신기 준비 중", "Preparing HTTP receiver"],
  listening: ["HTTP 수신 대기", "Listening for HTTP events"],
  stopped: ["HTTP 수신기 중지", "HTTP receiver stopped"],
  error: ["수신 오류", "Receiver error"],
  not_running: ["HTTP 수신기 미실행", "HTTP receiver is not running"],
};
const WARNINGS: Record<string, [string, string]> = {
  none: ["대상 아님", "Not applicable"],
  pending: ["댓글 대기", "Warning pending"],
  retry: ["댓글 재시도", "Retrying warning"],
  sent: ["댓글 발송", "Warning sent"],
  failed: ["댓글 실패", "Warning failed"],
  cancelled: ["댓글 취소", "Warning cancelled"],
  suppressed: ["댓글 비활성화", "Warnings disabled"],
};

/**
 * 봇 추가 → 채널 선택 → 자동 감시 ON. 수신 자격증명은 서버 전용, 다른 봇 메시지는 항상 제외.
 * 채널과 댓글 정책은 즉시 저장하며 전체 감시를 임의로 끄지 않는다.
 *
 * @param props.onManageRules 있으면 Slack 탐지 룰 화면으로 가는 링크를 보인다
 */
export function SlackMonitorSettings({ onManageRules, active = true }: { onManageRules?: () => void; active?: boolean } = {}) {
  const L = useL(); const locale = useLocale();
  const view = useApi<SlackMonitorView>(PATH, { every: LIVE_DLP_REFRESH_MS });
  const saved = useSaved();
  const [busy, setBusy] = useState(false);
  const saving = useRef(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  function failed(reason: unknown) {
    const code = reason instanceof DashboardAPIError ? reason.message.split(":", 1)[0].trim() : "";
    setError(ERRORS[code] ? L(...ERRORS[code]) : reasonText(reason, L));
  }
  async function save(body: Record<string, unknown>, channelChange?: ChannelChange) {
    if (!view.data || saving.current) return;
    saving.current = true;
    setBusy(true); setError(null); setNotice(null);
    try {
      const value = await send<SlackMonitorView>(PATH, "PUT", { ...body, expected_version: view.data.version });
      view.replace(value);
      saved();
      const channelLabel = channelChange?.kind === "channel" || channelChange?.kind === "backfill" ? `#${channelChange.channel.name}`
        : channelChange?.kind === "bulk" ? L(`필터 결과 ${channelChange.count}개 채널`, `${channelChange.count} filtered channels`) : "";
      setNotice(channelChange?.kind === "backfill" ? (channelChange.days
          ? L(`${channelLabel}의 지난 ${channelChange.days}일 메시지를 다시 읽어 검사합니다.`, `${channelLabel}: checking messages from the last ${channelChange.days} days.`)
          : L(`${channelLabel}의 지난 기간 검사를 껐습니다. 이미 읽은 메시지의 결과는 그대로입니다.`, `${channelLabel}: past-message check turned off. Results already found stay.`))
        : channelChange ? L(`${channelLabel} 감시를 ${channelChange.enabled ? "켰습니다" : "껐습니다"}.`, `${channelLabel} monitoring turned ${channelChange.enabled ? "on" : "off"}.`)
        : "warnings_enabled" in body ? L(`스레드 경고 댓글을 ${value.warnings_enabled ? "켰습니다" : "껐습니다"}.`, `Thread warnings turned ${value.warnings_enabled ? "on" : "off"}.`)
        : "scan_bot_messages" in body ? L(`봇·연동 메시지 검사를 ${value.scan_bot_messages ? "켰습니다" : "껐습니다"}.`, `Bot and integration messages ${value.scan_bot_messages ? "are scanned" : "are no longer scanned"}.`)
        : value.enabled ? L("감시를 켰습니다. HTTP 수신 대기와 최근 이벤트·댓글 상태를 확인하세요.", "Monitoring turned on. Check the HTTP receiver, event and warning status below.")
        : L("감시를 껐습니다. 대기 중인 검사와 댓글을 중단했습니다.", "Monitoring turned off. Pending processing and warnings are cancelled."));
    } catch (reason) { failed(reason); view.reload(); } finally { saving.current = false; setBusy(false); }
  }
  async function enableAllPublic() {
    if (!view.data?.team_id || !view.data.bot_id || saving.current) return;
    saving.current = true; setBusy(true); setError(null); setNotice(null);
    try {
      await send(`${PATH}/auto-connect`, "POST", { confirmed: true, team_id: view.data.team_id,
        bot_id: view.data.bot_id, expected_version: view.data.version });
      view.reload();
      setNotice(L("공개 채널 자동 참여와 DLP 활성화를 시작했습니다. 화면을 닫아도 서버에서 계속 진행합니다.", "Started automatic public-channel joining and DLP activation. The server continues even if this page closes."));
    } catch (reason) { failed(reason); } finally { saving.current = false; setBusy(false); }
  }
  if (view.error) return <Card title={L("Slack 실시간 DLP", "Slack live DLP")}><CardBody><Banner tone="bad" icon="alert">{reasonText(view.error, L)}</Banner></CardBody></Card>;
  if (!view.data) return <Loading shape="settings" />;
  const v = view.data;
  const automatic = v.automatic_setup;
  const provisioning = automatic && ["discovering", "joining", "enabling"].includes(automatic.state);
  const channelsReady = v.bot_connected;
  const counts = v.runtime.counts ?? {};
  // partial: 검사 한도(결과 개수·후보 예산)에 닿아 일부만 검사한 메시지
  const dropped = (counts.queue_full ?? 0) + (counts.body_limit ?? 0) + (counts.partial ?? 0) + (counts.processing_failed ?? 0) + (counts.rate_limited ?? 0)
    + (counts.file_partial ?? 0) + (counts.file_too_large ?? 0) + (counts.file_unreadable ?? 0) + (counts.file_not_hosted ?? 0);
  // 다시 읽기를 마치지 못한 끊긴 구간(실패한 것 포함)
  const unread = (v.runtime.gaps ?? []).filter(gap => gap.state !== "done").length;
  return <div className="slack-monitor-layout">
    <Card title={L("Slack 실시간 DLP", "Slack live DLP")} id="slack-monitor"
      meta={v.scan_bot_messages ? L("감시 시작 이후의 새 메시지를 검사합니다(봇·연동 메시지 포함).", "New messages, including bots and integrations.")
        : L("감시 시작 이후 사람의 새 메시지만 검사합니다.", "New human messages only.")}
      right={<StateChip tone={v.state === "listening" ? "ok" : v.enabled ? "warn" : undefined}>{STATES[v.state] ? L(...STATES[v.state]) : v.state}</StateChip>}>
      <CardBody>
        <div className="slack-live-control"><div><b>{L("자동 감시", "Automatic monitoring")}</b>
          <p>{v.enabled ? v.scan_bot_messages ? L("선택한 채널의 새 메시지(봇·연동 포함)와 대상 메시지 수정을 검사합니다.", "Watching selected channels for new messages, including bots and integrations, and eligible edits.")
            : L("선택한 채널에서 사람이 보낸 새 메시지와 대상 메시지 수정을 검사합니다.", "Watching selected channels for new human messages and eligible edits.")
            : L("아래에서 감시할 채널을 고른 뒤 켜세요.", "Choose channels below, then turn monitoring on.")}</p></div>
          <Switch checked={v.enabled} disabled={busy || (!v.enabled && (!v.bot_connected || !v.channels.length))}
            tip={!v.enabled ? !v.bot_connected ? L("Slack 봇을 먼저 추가하세요", "Add the Slack bot first") : !v.channels.length ? L("감시할 채널을 선택하세요", "Choose channels to monitor") : undefined : undefined}
            label={L("자동 감시", "Automatic monitoring")} onChange={enabled => void save({ enabled })} /></div>
        {counts.files_scope_required ? <Banner tone="warn" icon="alert">{L("올린 파일을 검사하려면 files:read 권한이 필요합니다. 권한이 늘었으니 앱을 다시 설치하세요. 그동안 메시지 글만 검사합니다.",
          "Checking posted files needs the files:read permission. The permissions grew; reinstall the app. Until then only message text is checked.")}</Banner> : null}
        {provisioning ? <Banner tone="warn" icon="info">{L(`공개 채널 자동 연결 진행 중 · ${automatic.joined}/${automatic.total}개 참여. 완료하면 DLP와 스레드 경고를 자동으로 켭니다.`, `Connecting public channels · ${automatic.joined}/${automatic.total} joined. DLP and thread warnings will be enabled automatically.`)}</Banner> : null}
        {automatic && ["failed", "partial", "cancelled"].includes(automatic.state) ? <Banner tone="warn" icon="alert">{L(`공개 채널 자동 연결 ${automatic.state === "partial" ? "일부 완료" : "중단"} · 참여 ${automatic.joined}개, 실패 ${automatic.failed}개.`, `Automatic setup ${automatic.state}: ${automatic.joined} joined, ${automatic.failed} failed.`)} {automatic.over_limit
          ? L(`빈 감시 슬롯 ${automatic.remaining_slots ?? 0}개, 한도 ${automatic.over_limit}개 초과. 감시 채널을 조정한 뒤 다시 실행하세요.`,
            `${automatic.remaining_slots ?? 0} watch slots available, ${automatic.over_limit} over the limit. Adjust watched channels before retrying.`)
          : automatic.error_code ?? ""}</Banner> : null}
        <div className="slack-install-actions"><button type="button" className="ghost-btn" disabled={busy || Boolean(provisioning) || !v.bot_connected || !v.bot_id}
          onClick={() => void enableAllPublic()}>{L("모든 공개 채널 자동 연결 · DLP 켜기", "Connect all public channels · enable DLP")}</button></div>
        <p className="meta">{L("외부 공유 공개 채널도 포함되며 비공개는 구성원의 초대가 필요합니다. 실행 뒤 채널이나 전체 감시를 끄면 자동 작업이 멈춥니다.", "Externally shared public channels are included. Private channels require a member invitation. Changing scope or turning monitoring off stops an in-progress automatic setup.")}</p>
        <div className="slack-live-metrics">
          {[[L("수신 메시지", "Received"), counts.received ?? 0], [L("탐지 메시지", "Detected"), counts.detected ?? 0],
            [L("댓글 성공", "Warnings sent"), counts.warning_sent ?? 0], [L("감시 채널", "Watched channels"), v.channels.length]].map(([label, value]) =>
            <div key={label}><span>{label}</span><b className="num">{value}</b></div>)}
        </div>
        <div className="slack-status-foot"><span>{L("최근 수신", "Last received")}: {fmtDT(v.runtime.last_event_at, locale)}</span>
          <span>{L("댓글 정책", "Thread warnings")}: {v.warnings_enabled ? L("사용 · 감시 중 적용", "Enabled when monitoring is on") : L("비활성화", "Disabled")}</span>
          {onManageRules ? <button type="button" className="link-btn" onClick={onManageRules}>{L("Slack 탐지 룰 확인·켜고 끄기", "Slack rules · view and switch")} <Ic name="right" size={14} /></button> : null}</div>
      </CardBody>
    </Card>
    <div className="slack-feedback" aria-live="polite">
      {error ? <Banner tone="bad" icon="alert" onClose={() => setError(null)}>{error}</Banner> : null}
      {notice ? <Banner tone="ok" icon="info">{notice}</Banner> : null}
      {v.runtime.last_error ? <Banner tone="warn" icon="alert">{ERRORS[v.runtime.last_error] ? L(...ERRORS[v.runtime.last_error]) : v.runtime.last_error}</Banner> : null}
      {dropped || unread ? <Banner tone="warn" icon="alert">{L(`검사 누락 가능: 크기·큐 제한/처리 실패 ${dropped}건, 다시 읽는 중인 끊긴 구간 ${unread}개. 끊긴 구간은 지난 대화를 다시 읽어 검사합니다.`, `Coverage may be incomplete: ${dropped} limited or failed, ${unread} gaps still being re-read from the channel history.`)}</Banner> : null}
    </div>
    <SlackMonitoringChannels key={v.team_id ?? "unconfigured"} watched={v.channels} monitoring={v.enabled} receiving={v.state === "listening"} limit={v.channel_limit ?? 1000}
      teamId={v.team_id} version={v.version} ready={channelsReady} disabled={busy} active={active}
      onToggle={(channel, enabled, days) => void save({ channel_ids: enabled ? [...v.channels.map(c => c.id), channel.id] : v.channels.filter(c => c.id !== channel.id).map(c => c.id),
        ...(enabled && days !== undefined ? { backfill_days: { [channel.id]: days } } : {}) }, { kind: "channel", channel, enabled })}
      onBackfill={(channel, days) => void save({ channel_ids: v.channels.map(c => c.id), backfill_days: { [channel.id]: days } }, { kind: "backfill", channel, days })}
      onBulk={(ids, change) => void save({ channel_ids: ids }, { kind: "bulk", ...change })} />
    <Card title={L("탐지·대응", "Detection & response")} meta={L("설정은 즉시 저장", "Settings save immediately")}>
      <CardBody>
        <div className="slack-live-control"><div><b>{L("봇·연동이 올린 메시지도 검사", "Also scan bot and integration messages")}</b>
          <p>{v.scan_bot_messages ? L("CI·알림 봇이 올린 메시지의 키도 찾습니다. CreMore 자신의 메시지는 빼고 검사합니다.", "Also finds keys in messages posted by CI and notification bots. CreMore's own messages are skipped.")
            : L("사람이 보낸 메시지만 검사합니다(찾는 것이 줄어듭니다).", "Only human messages are scanned (fewer findings).")}</p></div>
          <Switch checked={v.scan_bot_messages} disabled={busy}
            label={L("봇·연동이 올린 메시지도 검사", "Also scan bot and integration messages")} onChange={scan_bot_messages => void save({ scan_bot_messages })} /></div>
        <div className="slack-live-control"><div><b>{L("스레드 경고 댓글", "Thread warnings")}</b>
          <p>{L("탐지한 메시지 아래에 위험 이유와 조치 방법을 안내합니다.", "Post risk and remediation guidance below the detected message.")}</p></div>
          <Switch checked={v.warnings_enabled} disabled={busy || !channelsReady}
            label={L("스레드 경고 댓글", "Thread warnings")} onChange={warnings_enabled => void save({ warnings_enabled })} /></div>
      </CardBody>
    </Card>
    <Card title={L("최근 탐지 결과", "Recent detections")} meta={L("최대 30개 메시지 · 값은 부분 마스킹", "Up to 30 messages · values masked")}
      right={<a className="link-btn" href="?view=rules">{L("탐지 룰", "Detection rules")} <Ic name="right" size={14} /></a>}>
      {v.results.length ? <div className="slack-monitor-results"><table className="tbl"><thead><tr>{[L("유형·위험도", "Type / severity"), L("부분 마스킹", "Masked"), L("채널", "Channel"), L("탐지·댓글 상태", "State / warning"), L("시각", "Time")].map(t => <th key={t}>{t}</th>)}</tr></thead>
        <tbody>{v.results.map(result => <tr key={`${result.channel_id}:${result.message_ts}`}>
          <td>{result.detections.map((d, i) => <div key={i}>{d.credential_type} · {d.severity}</div>)}</td><td>{result.detections.map((d, i) => <div key={i}><code>{d.masked_value}</code></div>)}</td>
          <td><a href={`https://app.slack.com/client/${result.team_id}/${result.channel_id}?message_ts=${result.message_ts}`} target="_blank" rel="noreferrer" data-tip={result.author_name || result.author_id} aria-description={result.author_name || result.author_id}>#{result.channel_name}</a></td>
          <td>{result.state} · {WARNINGS[result.warning_state] ? L(...WARNINGS[result.warning_state]) : result.warning_state}{result.warning_error ? <div>{result.warning_error}</div> : null}</td><td>{fmtDT(result.updated_at, locale)}</td>
        </tr>)}</tbody></table></div> : <CardBody><div className="slack-results-empty"><span className="slack-empty-icon"><Ic name="shield" size={26} /></span><b>{L("아직 탐지 결과가 없습니다", "No detections yet")}</b>
          <span className="meta">{L("켠 뒤의 새 메시지만 검사 · 과거 대화 미검사", "Only new messages since it was turned on · past conversations not scanned")}</span></div></CardBody>}
    </Card>
    <details className="slack-details slack-runtime-details"><summary>{L("수신 실행기 · 상세 상태", "Receiver · detailed status")}</summary>
      <dl className="slack-runtime-grid">{[[L("최초 연결", "Connected"), fmtDT(v.connected_at, locale)], [L("이번 감시 시작", "Enabled since"), fmtDT(v.enabled_at, locale)],
        [L("최근 처리", "Last processed"), fmtDT(v.runtime.last_processed_at, locale)], [L("최근 댓글", "Last warning"), fmtDT(v.runtime.last_warning_at, locale)],
        [L("중복 이벤트", "Duplicates"), counts.duplicate ?? 0], [L("메모리 대기", "Memory queue"), v.runtime.queue_size ?? 0]].map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
      <p className="meta">{L("별도 실행 역할: cremore-slack-monitor · 꺼져 있던 기간과 서버 중단 기간은 소급 수집하지 않습니다.", "Run cremore-slack-monitor. Off and downtime periods are not backfilled.")}</p>
    </details>
  </div>;
}

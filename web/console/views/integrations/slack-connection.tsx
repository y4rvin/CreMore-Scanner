"use client";

/* 알림용 연결. 토큰은 메모리에만 두며 대화 본문·스캔은 읽지 않는다. */
import { useEffect, useRef, useState } from "react";
import { useLocale } from "@/components/locale";
import { DashboardAPIError } from "@/lib/dashboard-api";
import { reasonText, send, useApi, useSaved } from "@/console/data";
import { useToast } from "@/console/layer";
import { fmtDT, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { Ic } from "@/console/icons";
import { Banner, Loading, TextField } from "@/console/ui";
import { SlackPrivateChannelNotice } from "./slack-private-channel-notice";

const PATH = "settings/slack";
type Channel = { id: string; name: string; is_private: boolean; is_member: boolean; is_archived: boolean; is_ext_shared: boolean };
type Identity = { team_id: string; team_name: string; bot_id: string; bot_name: string; scopes: string[]; verified_at: string };
type Connection = Identity & { channel: Channel };
export type SlackConnectionView = { token_saved: boolean; connection: Connection | null; channel: string | null; alerts_enabled: boolean; transport: string;
  uninstall_available?: boolean;
  removal?: { slack_uninstalled: boolean; disconnected: boolean; already_unavailable?: boolean };
  installation?: { label: string; description: string; team_id: string; team_name: string; bot_id: string; bot_name: string; app_id: string; installed_at: string } | null };
type ChannelPage = { channels: Channel[]; next_cursor: string; connection: Identity; private_channels_available: boolean };

const ERRORS: Record<string, [string, string]> = {
  CONTACT_SLACK_TOKEN_REQUIRED: ["봇 토큰을 입력해 주세요.", "Enter a bot token."],
  CONTACT_SLACK_TOKEN_INVALID: ["봇 토큰(xoxb- 또는 xoxe.xoxb-)을 입력해 주세요. 앱 수준 토큰(xapp-)은 사용할 수 없습니다.", "Use a bot token (xoxb- or xoxe.xoxb-), not an app-level token (xapp-)."],
  SLACK_INVALID_AUTH: ["Slack이 토큰을 거절했습니다. 현재 유효한 봇 토큰인지 확인해 주세요.", "Slack rejected the token. Check that it is a current bot token."],
  SLACK_TOKEN_REVOKED: ["회수된 토큰입니다. 새 봇 토큰으로 다시 연결해 주세요.", "This token was revoked. Reconnect with a new bot token."],
  SLACK_TOKEN_EXPIRED: ["토큰이 만료됐습니다. 갱신한 토큰으로 다시 연결해 주세요.", "The token expired. Reconnect with a refreshed token."],
  SLACK_BOT_REQUIRED: ["봇의 신원을 확인할 수 없습니다. Bot User OAuth Token을 확인해 주세요.", "A bot identity could not be verified. Check the Bot User OAuth Token."],
  SLACK_CHANNEL_READ_REQUIRED: ["채널 조회 권한이 없습니다. channels:read 또는 groups:read를 승인한 뒤 앱을 다시 설치해 주세요.", "Grant channels:read or groups:read and reinstall the app to list channels."],
  SLACK_CHAT_WRITE_REQUIRED: ["발송에 필요한 chat:write 권한이 없습니다. 권한 승인 후 앱을 다시 설치해 주세요.", "Grant chat:write and reinstall the app to send alerts."],
  SLACK_JOIN_SCOPE_REQUIRED: ["공개 채널 자동 참여에는 channels:join 권한이 필요합니다. 권한을 추가하거나 이미 참여한 채널을 골라 주세요.", "Grant channels:join or choose a channel the bot has already joined."],
  SLACK_MISSING_SCOPE: ["Slack 권한이 부족합니다. 채널 조회는 channels:read·groups:read, 발송은 chat:write를 확인해 주세요.", "Check channels:read/groups:read for listing and chat:write for posting."],
  SLACK_NOT_IN_CHANNEL: ["공개 채널 자동 참여를 허용하거나, 비공개 채널에는 먼저 봇을 초대해 주세요.", "Allow joining the public channel, or invite the bot to the private channel first."],
  SLACK_CHANNEL_NOT_FOUND: ["이 토큰으로 채널에 접근할 수 없습니다. 목록을 새로 불러와 다시 골라 주세요.", "The token cannot access this channel. Refresh and choose again."],
  SLACK_IS_ARCHIVED: ["보관된 채널입니다. 다른 채널을 골라 주세요.", "The channel is archived. Choose another channel."],
  SLACK_RATE_LIMITED: ["Slack 요청 한도에 도달했습니다. 잠시 후 다시 시도해 주세요.", "Slack's rate limit was reached. Try again shortly."],
  SLACK_UNAVAILABLE: ["Slack에 연결하지 못했습니다. 네트워크를 확인하고 다시 시도해 주세요.", "Could not reach Slack. Check the connection and retry."],
  SLACK_INVALID_RESPONSE: ["Slack 응답을 확인하지 못했습니다. 잠시 후 다시 시도해 주세요.", "The Slack response could not be verified. Retry shortly."],
};

/** 거절 코드의 문구, 모르는 코드는 공통 사유 문구 */
function errorText(reason: unknown, L: Say) {
  const code = reason instanceof DashboardAPIError ? reason.message.split(":", 1)[0].trim() : "";
  return ERRORS[code] ? L(...ERRORS[code]) : reasonText(reason, L);
}

/**
 * 봇 검증, 페이지별 채널 조회, 목적지 저장과 시험 발송.
 *
 * @param onSaved 목적지를 저장한 뒤 부르는 함수
 * @param autoVerify true(기본)면 저장된 토큰이 있을 때 열자마자 봇을 검증하고 채널 목록을 읽는다
 */
export function SlackConnectionSetup({ onSaved, autoVerify = true, destinationOnly = false, active = true }: {
  onSaved: (value: SlackConnectionView) => void; autoVerify?: boolean; destinationOnly?: boolean; active?: boolean;
}) {
  const L = useL();
  const locale = useLocale();
  const toast = useToast();
  const saved = useSaved();
  const view = useApi<SlackConnectionView>(`${PATH}/connection`, { every: 0 });
  const started = useRef(false);
  const [token, setToken] = useState("");
  const [identity, setIdentity] = useState<Identity | null>(null);
  const [channels, setChannels] = useState<Channel[]>([]);
  const [cursor, setCursor] = useState("");
  const [privateAvailable, setPrivateAvailable] = useState(true);
  const [selected, setSelected] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [joinPublic, setJoinPublic] = useState(true);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [tested, setTested] = useState(false);
  const [installed, setInstalled] = useState(false);
  const [editing, setEditing] = useState(!destinationOnly);

  async function load(nextCursor = "", initial = false) {
    setBusy(initial ? "verify" : "channels"); setError(null); setTested(false);
    try {
      if (initial) {
        setIdentity(null); setChannels([]); setCursor("");
        setIdentity(await send<Identity>(`${PATH}/verify`, "POST", { token: token.trim() }));
      }
      const page = await send<ChannelPage>(`${PATH}/channels`, "POST", { token: token.trim(), cursor: nextCursor });
      setIdentity(page.connection); setPrivateAvailable(page.private_channels_available);
      setChannels(current => Array.from(new Map([...(nextCursor ? current : []), ...page.channels].map(item => [item.id, item])).values()));
      setCursor(page.next_cursor);
    } catch (reason) { setError(errorText(reason, L)); }
    finally { setBusy(""); }
  }

  useEffect(() => {
    const url = new URL(window.location.href);
    const fromInstall = url.searchParams.get("slack_installed") === "1";
    if (active && (autoVerify || fromInstall) && view.data?.token_saved && (!destinationOnly || !view.data.channel) && !started.current) {
      started.current = true;
      setEditing(true);
      if (fromInstall) {
        setInstalled(true);
        url.searchParams.delete("slack_installed");
        window.history.replaceState(null, "", url.pathname + url.search + url.hash);
      }
      void load("", true);
    }
  }, [active, autoVerify, destinationOnly, view.data?.token_saved, view.data?.channel]);

  async function connect() {
    setBusy("save"); setError(null); setTested(false);
    try {
      const next = await send<SlackConnectionView>(`${PATH}/connection`, "PUT", { token: token.trim(), channel_id: selected ?? view.data?.channel, join_public: joinPublic });
      started.current = true;
      view.replace(next); setToken(""); setSelected(next.channel); setIdentity(next.connection);
      if (next.connection) setChannels(current => current.map(item => item.id === next.channel ? next.connection!.channel : item));
      saved(); onSaved(next);
      if (destinationOnly) { setEditing(false); toast(L("알림 채널을 저장했습니다", "Alert destination saved")); }
      else toast(L("Slack 연결과 알림 채널을 저장했습니다. 시험 메시지로 발송을 확인해 주세요.", "Slack connection and destination saved. Send a test message to check delivery."));
    } catch (reason) { setError(errorText(reason, L)); }
    finally { setBusy(""); }
  }

  async function test() {
    setBusy("test"); setError(null); setTested(false);
    try {
      const result = await send<{ delivered: boolean; error_code: string | null }>("settings/detection-alerts/test", "POST");
      if (!result.delivered) throw new DashboardAPIError(result.error_code ?? "DELIVERY_FAILED", 502);
      setTested(true);
    } catch (reason) { setError(errorText(reason, L)); }
    finally { setBusy(""); }
  }

  if (view.error) return <Banner tone="bad" icon="alert">{errorText(view.error, L)}</Banner>;
  if (!view.data) return <Loading shape="form" />;
  const v = view.data;
  const chosen = selected ?? v.channel ?? "";
  const picked = channels.find(item => item.id === chosen) ?? (v.connection?.channel.id === chosen ? v.connection.channel : null);
  if (destinationOnly && !editing && v.channel) return <div className="slack-destination-saved">
    <div className="slack-destination-summary"><div><span className="meta">{L("현재 알림 채널", "Current destination")}</span>
      <b>{v.connection?.channel ? `#${v.connection.channel.name}` : v.channel}</b>
      <span className="meta">{v.connection?.team_name}{v.connection?.channel.is_private ? L(" · 비공개", " · Private") : L(" · 공개", " · Public")}</span></div>
      <button type="button" className="ghost-btn" onClick={() => { setEditing(true); void load("", true); }}>{L("알림 채널 변경", "Change destination")}</button></div>
  </div>;
  const filtered = channels.filter(item => `${item.name} ${item.id}`.toLowerCase().includes(search.trim().toLowerCase())).sort((a, b) => a.name.localeCompare(b.name));
  const hasPending = Boolean(token.trim()) || chosen !== (v.channel ?? "");

  return <div className="slack-setup slack-connection-setup">
    {error ? <Banner tone="bad" icon="alert" onClose={() => setError(null)}>{error}</Banner> : null}
    {installed ? <Banner tone="ok" icon="info">{L("CreMore 봇을 설치하고 토큰을 봉인 저장했습니다. 알림 채널을 선택·저장한 뒤 탐지 알림을 별도로 켜세요.", "The CreMore bot is installed and its token is sealed. Choose and save an alert channel, then enable detection alerts separately.")}</Banner> : null}
    <div className={`slack-config-grid${destinationOnly ? " slack-connection-only" : ""}`}>
    {!destinationOnly ? <section className="slack-config-section"><div className="slack-section-heading"><span className="slack-step">01</span><h3>{L("연결 확인", "Verify the connection")}</h3></div>
    <p className="meta">{L("이미 발급한 토큰은 아래 수동 연결에서 사용할 수 있습니다.", "Previously issued tokens can be used under manual connection below.")}</p>
    <details className="slack-details" open={!v.token_saved}><summary>{L("기존 봇 토큰으로 수동 연결", "Connect manually with an existing bot token")}</summary>
    <TextField label={L("Slack 봇 토큰", "Slack bot token")} value={token} masked disabled={Boolean(busy)}
      placeholder={v.token_saved ? L("저장된 토큰 사용 · 교체할 때만 입력", "Use saved token · enter only to replace") : "xoxb-…"}
      onChange={value => { setToken(value); setIdentity(null); setChannels([]); setCursor(""); setSelected(""); setTested(false); setError(null); }}
      hint={L("xoxb- 또는 xoxe.xoxb- 형식. 저장한 원문은 다시 표시하지 않습니다.", "Accepts xoxb- or xoxe.xoxb-. A saved token is never returned.")} />
    </details>
    <div className="dm-acts"><button type="button" className="ghost-btn" disabled={Boolean(busy) || (!token.trim() && !v.token_saved)} onClick={() => void load("", true)}>
      {busy === "verify" ? L("연결 확인 중…", "Verifying…") : L("연결 검증·채널 불러오기", "Verify and load channels")}</button></div>
    {identity ? <Banner tone="ok" icon="info">{L(`인증 확인: ${identity.team_name} · ${identity.bot_name || identity.bot_id} · ${fmtDT(identity.verified_at, locale)}`, `Authenticated: ${identity.team_name} · ${identity.bot_name || identity.bot_id} · ${fmtDT(identity.verified_at, locale)}`)}</Banner>
      : v.connection ? <div className="slack-saved-identity"><Ic name="checkCircle" size={18} /><span><b>{v.connection.team_name} · {v.connection.bot_name || v.connection.bot_id}</b><span>{L(`마지막 검증 ${fmtDT(v.connection.verified_at, locale)}`, `Last verified ${fmtDT(v.connection.verified_at, locale)}`)}</span></span></div> : null}
    <details className="slack-details"><summary>{L("필요한 봇 권한 보기", "Required bot scopes")}</summary><p>{L("기본 권한: channels:read · chat:write. 비공개 목록은 groups:read, 공개 채널 자동 참여는 channels:join이 필요합니다.",
      "Basic scopes: channels:read · chat:write. Private listing needs groups:read; public joining needs channels:join.")}</p></details>
    </section> : null}
    <section className="slack-config-section">{!destinationOnly ? <><div className="slack-section-heading"><span className="slack-step">02</span><h3>{L("알림 위치", "Alert destination")}</h3></div>
    <p className="meta">{L("실시간 감시 채널은 ‘실시간 DLP’에서 따로 고르세요.", "Watched channels are selected separately under Live DLP.")}</p></> : null}
    {identity ? <>
      <TextField label={L("채널 검색", "Search channels")} value={search} onChange={setSearch} disabled={Boolean(busy)} placeholder={L("채널 이름 또는 ID", "Channel name or ID")} />
      <div className="field">
        <label htmlFor="slack-destination">{L("알림 보낼 채널", "Alert destination")}</label>
        <select id="slack-destination" value={chosen} disabled={Boolean(busy)} onChange={event => { setSelected(event.target.value); setTested(false); }}>
          <option value="">{L("채널을 선택해 주세요", "Choose a channel")}</option>
          {chosen && !filtered.some(item => item.id === chosen) ? <option value={chosen}>{picked ? `#${picked.name}` : chosen}</option> : null}
          {filtered.map(item => <option key={item.id} value={item.id} disabled={item.is_private && !item.is_member}>
            #{item.name} · {item.is_private ? L("비공개", "Private") : L("공개", "Public")}{!item.is_member ? L(" · 참여 필요", " · Join needed") : ""}{item.is_ext_shared ? L(" · 외부 공유", " · Externally shared") : ""}
          </option>)}
        </select>
        <span className="meta">{L(`${channels.length}개 채널을 불러왔습니다.`, `${channels.length} channels loaded.`)}</span>
      </div>
      {cursor ? <button type="button" className="ghost-btn" disabled={Boolean(busy)} onClick={() => void load(cursor)}>{busy === "channels" ? L("불러오는 중…", "Loading…") : L("채널 더 불러오기", "Load more channels")}</button> : null}
      {!privateAvailable ? <p className="meta">{L("groups:read 권한이 없어 공개 채널만 조회했습니다. 비공개 채널은 권한과 봇 초대가 필요합니다.", "Private-channel listing requires groups:read and access granted by an invitation.")}</p> : null}
      {!channels.length && !cursor ? <p className="meta">{L("조회 가능한 채널이 없습니다. 채널 조회 권한과 봇 참여 상태를 확인해 주세요.", "No accessible channels. Check channel-read permissions and membership.")}</p> : null}
      {picked && !picked.is_member && !picked.is_private ? <label className="meta"><input type="checkbox" checked={joinPublic} disabled={Boolean(busy)} onChange={event => setJoinPublic(event.target.checked)} /> {L("저장할 때 선택한 공개 채널에만 봇 참여 허용 (channels:join 필요)", "Allow joining only this selected public channel when saving (requires channels:join)")}</label> : null}
      {picked?.is_ext_shared ? <Banner tone="warn" icon="alert">{L("외부 조직과 공유된 채널입니다. 모든 참여자가 알림 메타데이터를 볼 수 있습니다.", "This channel is shared externally. All members can see alert metadata.")}</Banner> : null}
      <div className="dm-acts"><button type="button" className="primary-btn" disabled={Boolean(busy) || !chosen || !picked} onClick={() => void connect()}>
        {busy === "save" ? L("저장 중…", "Saving…") : destinationOnly ? L("알림 채널 저장", "Save alert destination") : L("이 채널로 연결·저장", "Connect and save this channel")}</button>
        {destinationOnly && v.channel ? <button type="button" className="ghost-btn" disabled={Boolean(busy)} onClick={() => { setSelected(null); setSearch(""); setEditing(false); }}>{L("취소", "Cancel")}</button> : null}</div>
      <p className="meta">{L("다른 알림 채널을 저장하면 자동 알림이 꺼집니다. 채널을 확인한 뒤 알림을 다시 켜세요.", "Changing the destination turns automatic alerts off. Review the channel and enable alerts again.")}</p>
    </> : <div className="slack-channel-empty"><Ic name="comment" size={24} /><b>{busy === "verify" ? L("채널 목록 불러오는 중…", "Loading channels…") : v.connection && v.channel ? `#${v.connection.channel.name}` : L("목적지 미설정", "No destination saved")}</b><p>{L("연결을 검증하면 접근 가능한 채널 목록에서 선택할 수 있습니다.", "Verify the connection to choose from accessible channels.")}</p></div>}
    {destinationOnly ? <button type="button" className="ghost-btn" disabled={Boolean(busy)} onClick={() => void load("", true)}>{L("채널 목록 새로고침", "Refresh channels")}</button> : null}
    {identity && v.connection && v.channel ? <p className="meta">{L(`저장된 알림 채널: #${v.connection.channel.name} · ${v.channel}`, `Saved destination: #${v.connection.channel.name} · ${v.channel}`)}</p> : null}
    <SlackPrivateChannelNotice />
    </section></div>
    {!destinationOnly ? <><div className="slack-save-bar"><div><b>{L("연결 테스트", "Test the connection")}</b><p>{L("저장한 알림 채널로 시험 메시지를 한 번 보냅니다.", "Send one test message to the saved destination.")}</p></div>
    <button type="button" className="ghost-btn" disabled={Boolean(busy) || !v.channel || hasPending || v.transport !== "bot"} onClick={() => void test()}>{busy === "test" ? L("보내는 중…", "Sending…") : L("선택한 채널로 시험 메시지 보내기", "Send a test to the selected channel")}</button>
    </div>
    {tested ? <Banner tone="ok" icon="info">{L("Slack이 시험 메시지를 수락했습니다. 선택한 채널에서 도착을 확인해 주세요.", "Slack accepted the test. Confirm receipt in the selected channel.")}</Banner> : null}
    <p className="meta">{L("새 토큰이나 목적지를 저장하면 자동 알림은 꺼 둡니다. ‘탐지 알림’에서 따로 켜세요.", "New credentials or destinations leave alerts off. Enable them under Detection alerts.")}</p></> : null}
  </div>;
}

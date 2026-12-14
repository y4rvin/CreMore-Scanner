"use client";

/* 카탈로그 밖의 연동 서비스 Slack: 연동 화면의 카드·연동 현황 줄·설정 화면
 *
 * Slack은 발급 목록을 수집하지 않지만 연동이라 연동 서비스 안에서 연결 · 알림 · 실시간 DLP를 설정한다.
 * 연동 화면(page.tsx)은 providers.ts의 SERVICES로만 이 서비스에 닿는다. */

import { useLocale } from "@/components/locale";
import { Ic } from "@/console/icons";
import { Logo } from "@/console/logos";
import type { ViewProps } from "@/console/shell";
import { type SlackConnectionStatus, slackMonitorState } from "@/console/slack-presentation";
import { fmtDT, rel } from "@/console/text";
import { useL } from "@/console/use-language";
import { cls, PageHead } from "@/console/ui";
import type { Health } from "@/console/connection-model";
import type { IntegrationService } from "@/console/views/integrations/providers";
import { SlackSettings } from "@/console/views/integrations/slack-settings";
import { featureState, integrationColumns } from "@/console/views/integrations/copy";
import { StatusChip } from "@/console/views/integrations/status-chip";

/** 연결 상태 응답(operations/connections)의 Slack 항목 */
const statusOf = (health: Health | undefined) => (health as (Health & { slack?: SlackConnectionStatus }) | undefined)?.slack;

/** 연동 서비스 추가의 Slack 카드: 연결 상태와 다음 할 일 */
function SlackCard({ health, open }: { health: Health | undefined; open: () => void }) {
  const L = useL();
  const slack = statusOf(health);
  return <button type="button" className={cls("ig-card", slack?.connected && "is-on")} onClick={open}>
          <span className="ig-card-top"><Logo id="slack" size={36} /><span className="ig-card-name">Slack</span></span>
          <span className="ig-card-desc">{L("새 탐지를 Slack으로 알리고, 고른 채널의 새 메시지를 실시간으로 검사합니다.", "Sends new detections to Slack and checks new messages in chosen channels live.")}</span>
          <span className="ig-caps"><span className="cap scan"><Ic name="bell" size={14} /><span className="clip">{L("탐지 알림", "Detection alerts")}</span></span>
            <span className="cap scan"><Ic name="scan" size={14} /><span className="clip">{L("실시간 DLP", "Live DLP")}</span></span>
            {slack?.connected ? <span className="ig-badge on"><Ic name="checkCircle" size={13} />{slack.notification_channel ? L("연동 완료", "Connected") : L("봇 설치 완료", "Bot installed")}</span> : null}</span>
          <span className="ig-card-foot"><span className="ig-card-cta ghost-btn">{slack?.token_saved ? slack.notification_channel ? L("설정 변경", "Edit settings") : L("채널 선택·연동 계속", "Choose a channel and continue") : L("Slack 봇 추가·연동", "Add Slack bot and connect")}{slack?.token_saved && slack.notification_channel ? null : <Ic name="right" size={15} />}</span></span>
        </button>;
}

/** 연동 서비스 › Slack 화면: 연동 관리 · 탐지 알림 · 실시간 DLP */
function SlackPage({ route, setParams, go }: Pick<ViewProps, "route" | "setParams" | "go">) {
  const L = useL();
  return <>
    <PageHead title="Slack" meta={L("연동 관리 · 탐지 알림 · 실시간 DLP", "Connection · detection alerts · live DLP")}>
      <button type="button" className="ghost-btn" onClick={() => go("sources")}><Ic name="left" size={15} />{L("연동 서비스", "Integrations")}</button></PageHead>
    <SlackSettings route={route} setParams={setParams} go={go} />
  </>;
}

/**
 * 연동 현황의 Slack 줄: 기능(탐지 알림 · 실시간 DLP ON/OFF) · 봇 토큰 · 연결 · 수신 상태 · 최근 이벤트 · 감시 채널 수
 *
 * @param health 연결 상태(operations/connections)의 Slack 항목
 * @param open 연동 서비스 › Slack 화면을 연다
 */
function SlackRow({ health, open }: { health: Health | undefined; open: () => void }) {
  const L = useL();
  const slack = statusOf(health)!;
  const locale = useLocale();
  const columns = integrationColumns(L);
  const monitor = slackMonitorState(slack);
  const named = Boolean(slack.label && slack.label !== "Slack" && slack.label !== slack.team_name);
  const [tone, word] = !slack.connected ? ["setup", L("연결 테스트 필요", "Test the connection")]
    : !slack.notification_channel ? ["setup", L("채널 미선택", "No channel")]
    : monitor === "attention" ? ["warn", L("수신기 확인", "Check receiver")] : monitor === "listening" ? ["ok", L("HTTP 수신 대기", "Listening")] : ["ok", L("정상", "Healthy")];
  return <div className="ig-row" data-attention={tone === "ok" ? undefined : ""}>
    {/* 다른 줄처럼 서비스 칸은 서비스 이름과 봇, 대상 칸은 붙인 이름(워크스페이스 이름과 다를 때)과 워크스페이스 */}
    <div className="ig-svc"><Logo id="slack" size={34} />
      <div className="ig-svc-text"><b>Slack</b><span className="ig-sub">{slack.bot_name || L("봇 미연동", "No bot")}</span></div></div>
    <div className="ig-tgt"><span className="ig-lbl">{columns.target}</span>
      {named ? <span className="ig-tgt-name">{slack.label}</span> : null}
      {slack.team_name ? <span className={named ? "ig-sub" : "ig-tgt-name"}>{L(`워크스페이스 ${slack.team_name}`, `Workspace ${slack.team_name}`)}</span> : named ? null : <span className="subtle">—</span>}</div>
    <div className="ig-feat"><span className="ig-lbl">{columns.features}</span>
      <div className="ig-caps"><span className={slack.alerts_enabled ? "cap scan" : "cap det"}><Ic name="bell" size={14} /><span className="clip">{L("탐지 알림", "Detection alerts")}</span> <span className="cap-state" data-enabled={slack.alerts_enabled}>{featureState(slack.alerts_enabled, L)}</span></span>
        <span className={slack.monitoring.enabled ? "cap scan" : "cap det"}><Ic name="scan" size={14} /><span className="clip">{L("실시간 DLP", "Live DLP")}</span> <span className="cap-state" data-enabled={slack.monitoring.enabled}>{featureState(slack.monitoring.enabled, L)}</span></span></div></div>
    <div className="ig-auth"><span className="ig-lbl">{columns.method}</span><span className="tag"><Ic name="key" size={14} /><span>{slack.installation_method === "oauth" ? L("Slack 앱 설치", "Slack app installation") : L("봇 토큰", "Bot token")}</span></span></div>
    <div className="ig-st"><StatusChip tone={tone} label={word} note={slack.verified_at ? `${L("인증 확인 ", "Verified ")}${rel(slack.verified_at, locale)}` : undefined} /></div>
    <div className="ig-last"><span className="ig-lbl">{columns.last}</span>{slack.monitoring.last_event_at ? <span tabIndex={0} data-tip={fmtDT(slack.monitoring.last_event_at, locale)}>{rel(slack.monitoring.last_event_at, locale)}</span> : <span className="subtle">—</span>}</div>
    <div className="ig-res"><span className="ig-lbl">{columns.result.exposure}</span><span>{L(`감시 채널 ${slack.monitoring.channels.length}개`, `${slack.monitoring.channels.length} channels watched`)}</span></div>
    <div className="ig-more"><button type="button" className="icon-btn" aria-label={L("Slack 설정 열기", "Open Slack settings")} data-tip={L("Slack 설정 열기", "Open Slack settings")} onClick={open}><Ic name="right" size={18} /></button></div>
  </div>;
}

/** 연동 화면에 등록하는 Slack: 콘텐츠 검사 구역 끝의 한 줄, 협업 도구 분류의 카드 */
export const SLACK_SERVICE: IntegrationService = {
  cardParams: { slack_tab: "monitor" },
  id: "slack", name: "Slack", category: "saas", entry: "exposure",
  showWithCatalog: true,
  connected: health => Boolean(statusOf(health)?.connected),
  listed: health => Boolean(statusOf(health)?.token_saved),
  Card: SlackCard, Row: SlackRow, Page: SlackPage,
};

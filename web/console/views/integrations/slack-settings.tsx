"use client";
import { POLL_FAST_MS } from "@/lib/client-config";

/* 연결, 알림 목적지, DLP 감시 범위는 서로 다른 설정이다. 방문한 패널은 숨겨서 입력을 유지한다. */
import { useEffect, useState } from "react";
import { useApi } from "@/console/data";
import { Ic, type IconName } from "@/console/icons";
import { Logo } from "@/console/logos";
import type { ViewProps } from "@/console/shell";
import { useL } from "@/console/use-language";
import { featureState } from "@/console/views/integrations/copy";
import { Banner, Card, CardBody, Loading, StateChip } from "@/console/ui";
import { DetectionAlerts, type AlertsView } from "@/console/views/settings-alerts";
import type { SlackConnectionView } from "@/console/views/integrations/slack-connection";
import { SlackOnboarding } from "@/console/views/integrations/slack-onboarding";
import { SlackMonitorSettings, type SlackMonitorView } from "@/console/views/integrations/slack-monitor";
import { SlackBotManagement } from "./slack-bot-management";

type Area = "connection" | "alerts" | "monitor";
const AREAS: Area[] = ["connection", "alerts", "monitor"];

/**
 * Slack 설정에서 열 영역을 정함
 *
 * @param value 주소의 slack_tab 값
 * @param hash location.hash (예: '#slack-monitor'), slack_tab이 없을 때 이전 링크를 따라간다
 * @returns connection·alerts·monitor 중 하나 (알 수 없으면 connection)
 */
function slackSettingsArea(value: string | null, hash = ""): Area {
  if (AREAS.includes(value as Area)) return value as Area;
  return hash === "#slack-monitor" ? "monitor" : hash === "#set-alerts" ? "alerts" : "connection";
}

/**
 * Slack 설정 작업 공간: 연동 관리·탐지 알림·실시간 DLP 세 영역을 탭으로 나눠 보인다. 한 번 연 영역은 숨기기만 해서 입력을 유지한다.
 *
 * @param route 현재 주소의 화면과 쿼리 (slack_tab으로 영역을 고른다)
 * @param setParams 쿼리 매개변수를 바꾸는 함수
 * @param go 다른 화면으로 이동하는 함수
 */
export function SlackSettings({ route, setParams, go }: Pick<ViewProps, "route" | "setParams" | "go">) {
  const L = useL();
  const area = route.params.get("slack_setup") === "destination" ? "alerts" : slackSettingsArea(route.params.get("slack_tab"), typeof window === "undefined" ? "" : window.location.hash);
  const [visited, setVisited] = useState<Partial<Record<Area, boolean>>>({ [area]: true });
  const [connectionVersion, setConnectionVersion] = useState(0);
  const [connectionNotice, setConnectionNotice] = useState<string | null>(null);
  const [setupJourney, setSetupJourney] = useState(false);
  const [manualConnection, setManualConnection] = useState(false);
  const connection = useApi<SlackConnectionView>("settings/slack/connection");
  const alerts = useApi<AlertsView>("settings/detection-alerts");
  const monitor = useApi<SlackMonitorView>("settings/slack/monitor", { every: POLL_FAST_MS });
  useEffect(() => {
    if (connection.data && (!connection.data.token_saved || (!connection.data.installation && !connection.data.connection))) setSetupJourney(true);
  }, [connection.data?.token_saved, connection.data?.installation?.team_id, connection.data?.connection?.team_id]);
  const setup = route.params.get("slack_setup");
  const choose = (next: Area) => {
    if (connection.data?.token_saved) setSetupJourney(false);
    setVisited(current => ({ ...current, [area]: true, [next]: true }));
    setParams({ slack_tab: next, slack_setup: null, slack_installed: null });
  };
  const saved = connection.data?.connection;
  const installation = connection.data?.installation;
  const areas: { id: Area; icon: IconName; title: string; detail: string; state: string; tone?: "ok" | "warn" }[] = [
    { id: "connection", icon: "plug", title: L("연동 관리", "Connection"), detail: L("봇 설치 · 연결 상태 · 제거", "Installation · status · removal"),
      state: connection.error ? L("확인 필요", "Check") : connection.data ? connection.data.token_saved ? L("저장 완료", "Saved") : L("미연결", "Not set") : "—",
      tone: connection.error ? "warn" : connection.data?.token_saved ? "ok" : undefined },
    { id: "alerts", icon: "bell", title: L("탐지 알림", "Detection alerts"), detail: L("알림 채널 · 발송 조건 · 시험", "Destination · policy · test"),
      state: alerts.error ? L("확인 필요", "Check") : alerts.data ? featureState(alerts.data.enabled, L) : "—",
      tone: alerts.error ? "warn" : alerts.data?.enabled ? "ok" : undefined },
    { id: "monitor", icon: "shield", title: L("실시간 DLP", "Live DLP"), detail: L("새 메시지 감시 · 스레드 대응", "Live messages · thread guidance"),
      state: monitor.error ? L("확인 필요", "Check") : monitor.data ? monitor.data.enabled ? monitor.data.state === "listening" ? L("HTTP 수신 대기", "Listening") : L("수신기 확인", "Check receiver") : featureState(false, L) : "—",
      tone: monitor.error || (monitor.data?.enabled && monitor.data.state !== "listening") ? "warn" : monitor.data?.enabled ? "ok" : undefined },
  ];
  if (!connection.data) return connection.error
    ? <Banner tone="bad" icon="alert">{L("Slack 연결 상태를 불러오지 못했습니다.", "Could not load the Slack connection.")} <button type="button" className="link-btn" onClick={connection.reload}>{L("다시 확인", "Retry")}</button></Banner>
    : <Loading shape="settings" />;
  const installed = connection.data.token_saved && Boolean(saved || installation);
  const refreshed = (value?: SlackConnectionView) => {
    if (value?.removal) setConnectionNotice(value.removal.slack_uninstalled
      ? L("Slack에서 봇을 제거했습니다. 알림과 감시는 중단됐으며 탐지 이력은 보존됩니다.", "The bot was uninstalled from Slack. Alerts and monitoring are stopped; findings are preserved.")
      : L("CreMore 연결과 발송·감시를 해제했습니다. Slack 앱은 Slack에서 따로 제거하세요.", "CreMore is disconnected and delivery and monitoring are stopped. Remove the Slack app in Slack separately."));
    else if (value && !value.token_saved) setConnectionNotice(L("Slack 인증이 더 이상 유효하지 않아 연결·알림·감시를 중단했습니다. 다시 사용하려면 봇을 추가하세요.", "Slack authentication is no longer valid. Connection, alerts and monitoring are stopped. Add the bot again to reconnect."));
    if (value) connection.replace(value); else connection.reload();
    if (value) setManualConnection(false);
    alerts.reload(); monitor.reload(); setConnectionVersion(current => current + 1);
    setParams({ slack_setup: null, slack_installed: null });
  };
  return <div className="slack-workspace">
    {connectionNotice ? <Banner tone="ok" icon="info" onClose={() => setConnectionNotice(null)}>{connectionNotice}</Banner> : null}
    <div className="slack-workspace-head">
      <div className="slack-workspace-title"><Logo id="slack" size={38} /><div><h2>{installation?.label || "Slack"}</h2>
        {saved || installation ? <p>{`${(saved ?? installation)?.team_name} · ${(saved ?? installation)?.bot_name}`}</p> : null}</div></div>
      <div className="slack-install-actions">
        <a className="ghost-btn" href="?view=rules"><Ic name="sliders" size={15} />{L("탐지 룰", "Detection rules")}</a></div>
    </div>
    <div className="slack-area-tabs section-tabs" role="tablist" aria-label={L("Slack 설정 영역", "Slack settings area")}>
      {areas.map((item, index) => <button type="button" role="tab" key={item.id} id={`slack-tab-${item.id}`}
        aria-selected={area === item.id} aria-controls={`slack-panel-${item.id}`} tabIndex={area === item.id ? 0 : -1}
        onClick={() => choose(item.id)} onKeyDown={event => {
          const direction = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
          if (!direction && event.key !== "Home" && event.key !== "End") return;
          event.preventDefault();
          const next = event.key === "Home" ? 0 : event.key === "End" ? AREAS.length - 1 : (index + direction + AREAS.length) % AREAS.length;
          choose(AREAS[next]);
          document.getElementById(`slack-tab-${AREAS[next]}`)?.focus();
        }}>
        <span className="slack-area-icon"><Ic name={item.icon} size={18} /></span>
        <span className="slack-area-copy"><b>{item.title}</b></span>
        <StateChip tone={item.tone}>{item.state}</StateChip>
      </button>)}
    </div>
    <p className="slack-area-description">{areas.find(item => item.id === area)?.detail}</p>
    <div className="slack-pane" id="slack-panel-connection" role="tabpanel" aria-labelledby="slack-tab-connection" hidden={area !== "connection"}>
      {visited.connection || area === "connection" ? setupJourney || !installed ? <SlackOnboarding
        key={setup ?? "initial"} connection={connection.data} destination={Boolean(installed)}
        onManualConnection={() => { setManualConnection(true); choose("alerts"); }}
        onBack={() => go("sources")} onManage={tab => { setSetupJourney(false); refreshed(); choose(tab); }} /> : <Card title={L("워크스페이스 연결", "Workspace connection")} id="slack-connection">
        <CardBody>{installation ? <div className="slack-installation-summary"><span className="tag">{L("Slack 승인 설치", "Installed through Slack approval")}</span><b>{installation.label}</b>
          {installation.description ? <p>{installation.description}</p> : null}</div> : null}
          <SlackBotManagement key={`${(installation ?? saved)?.team_id}:${installation?.installed_at ?? saved?.verified_at}`} value={connection.data} onChanged={refreshed} />
          <div className="slack-next"><span>{L("연결 후에는 각 기능을 별도로 설정하세요.", "Configure each feature separately after connecting.")}</span>
            <button type="button" className="link-btn" onClick={() => choose("alerts")}>{L("탐지 알림 설정", "Configure alerts")} <Ic name="right" size={14} /></button>
            <button type="button" className="link-btn" onClick={() => choose("monitor")}>{L("실시간 DLP 설정", "Configure live DLP")} <Ic name="right" size={14} /></button></div>
        </CardBody></Card> : null}
    </div>
    <div className="slack-pane" id="slack-panel-alerts" role="tabpanel" aria-labelledby="slack-tab-alerts" hidden={area !== "alerts"}>
      {visited.alerts || area === "alerts" ? <DetectionAlerts onManageConnection={() => choose("connection")} connectionVersion={connectionVersion}
        onDestinationSaved={refreshed} active={area === "alerts"}
        manualConnection={manualConnection} onCancelManualConnection={() => setManualConnection(false)} /> : null}
    </div>
    <div className="slack-pane" id="slack-panel-monitor" role="tabpanel" aria-labelledby="slack-tab-monitor" hidden={area !== "monitor"}>
      {visited.monitor || area === "monitor" ? <SlackMonitorSettings key={(saved ?? installation)?.team_id ?? "unconnected"} active={area === "monitor"} onManageRules={() => go("rules", { "f.cat": "slack", "f.creator": "builtin" })} /> : null}
    </div>
  </div>;
}

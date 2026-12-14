"use client";
import { POLL_SLOW_MS } from "@/lib/client-config";

/* 새 탐지의 Slack 알림 (cremore/engine/alert, cremore/service/alert_delivery_service.py): 연동 서비스 › Slack의 Admin 카드
 * 켜고 끄기, 보낼 곳(연락 발송의 Slack 봇이 있으면 그 봇이 보낼 수 있는 채널, 없으면 Incoming Webhook), 항목별 발송 조건, 시험
 * 메시지와 전송 상태. 메시지는 한국어로 자세히 보내고, 링크는 설치 주소(PUBLIC_HOST)로 시작한다. Webhook 주소는 쓰기 전용이다:
 * API는 저장 여부만 알려 주고 주소를 돌려주지 않는다. */

import { useEffect, useRef, useState } from "react";

import { type Locale, useLocale } from "@/components/locale";
import { DashboardAPIError } from "@/lib/dashboard-api";
import { reasonCodeText, reasonText, send, useApi, useSaved } from "@/console/data";
import { actorLabel } from "@/console/labels";
import { useToast } from "@/console/layer";
import { fmtDT, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { Banner, Card, CardBody, ErrorLine, Loading, TextField } from "@/console/ui";
import { SlackConnectionSetup, type SlackConnectionView } from "@/console/views/integrations/slack-connection";
import { ALERT_EVENTS, AlertConditions, AlertOnOff } from "@/console/views/integrations/slack-alert-controls";

/** 탐지 알림 설정 경로 */
const ALERTS_PATH = "settings/detection-alerts";

type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
type Transport = "webhook" | "bot";
/** 알림 전송 상태: 대기 수, 워커가 마지막으로 본 시각, 마지막 성공·실패, 연속 실패 */
type AlertStatus = { pending: number; oldest_pending_at: string | null; last_seen_at: string | null; last_success_at: string | null;
  last_failure_at: string | null; last_error_code: string | null; consecutive_failures: number };
/** 탐지 알림 설정 (Webhook 주소는 저장 여부만, transport는 서버가 정한 지금의 보내는 방법) */
export type AlertsView = {
  enabled: boolean; transport: Transport; webhook_saved: boolean; channel: string | null; channels: string[]; bot_ready: boolean;
  min_severity: Severity; events: string[]; console_url: string | null;
  enabled_at: string | null; updated_by: string | null; updated_at: string | null; status: AlertStatus;
};
type Tested = { delivered: boolean; error_code: string | null };

/** 카드가 전송 상태를 다시 읽는 간격 (ms). 저장하면 그 응답으로 바로 새 상태를 받는다 */
const STATUS_EVERY = POLL_SLOW_MS;

const REFUSED: [string, string] = ["Slack이 이 메시지의 내용을 받지 않았습니다. 짧은 형태로 다시 보냅니다.",
  "Slack refused this message's content. It is resent in the short form."];
const DOWN: [string, string] = ["Slack이 잠시 응답하지 못했습니다. 곧 다시 보냅니다.", "Slack was briefly unavailable. Sending resumes shortly."];
// 설정 거절과 전송 코드의 문구. 그 밖의 코드는 콘솔의 다른 이유 문구처럼 읽는다
const CODES: Record<string, [string, string]> = {
  ALERTS_WEBHOOK_INVALID: ["Slack Incoming Webhook 주소(https://hooks.slack.com/services/…)를 그대로 붙여 넣으세요.", "Paste the Slack Incoming Webhook URL (https://hooks.slack.com/services/…) as it is."],
  ALERTS_WEBHOOK_REQUIRED: ["Incoming Webhook 주소를 먼저 저장하세요.", "Save an Incoming Webhook URL first."],
  ALERTS_CHANNEL_REQUIRED: ["보낼 채널을 먼저 고르세요.", "Choose the channel to post to first."],
  ALERTS_CHANNEL_NOT_ALLOWED: ["연락 발송에서 허용한 채널만 고를 수 있습니다.", "Only a channel allowed under Contact delivery can be chosen."],
  ALERTS_BOT_NOT_SET_UP: ["연동 서비스 > 연락 발송에서 Slack 봇을 먼저 설정하세요.", "Set up the Slack bot under Integrations > Contact delivery first."],
  ALERTS_NOT_CONFIGURED: ["전송 위치가 아직 정해지지 않았습니다.", "No destination is set up yet."],
  ALERTS_SECRET_UNAVAILABLE: ["저장한 주소를 열 수 없습니다. 주소를 다시 저장하세요.", "The saved URL cannot be opened. Save it again."],
  ALERTS_SETTINGS_INVALID: ["알림 설정 형식을 확인해 주세요. 화면과 API가 같은 버전인지도 확인해 주세요.", "Check the alert settings and make sure the UI and API are on matching versions."],
  ALERTS_MIN_SEVERITY_INVALID: ["보낼 최소 심각도를 하나 선택해 주세요.", "Choose a valid minimum severity."],
  ALERTS_EVENTS_INVALID: ["알림 이벤트를 하나 이상 선택하세요. 모두 멈추려면 Slack 알림을 끄세요.", "Select at least one alert event. To stop everything, turn Slack alerts off."],
  DELIVERY_RATE_LIMITED: ["Slack 요청 한도에 걸렸습니다. Slack이 알려 준 시간 뒤에 모든 알림을 다시 보냅니다.", "Slack's rate limit was reached. Every alert resumes after the time Slack gave."],
  AUTH_FAILED: ["Slack이 Webhook 주소를 거절했습니다. 새 주소를 만들어 저장하세요.", "Slack refused the webhook URL. Create a new one and save it."],
  HTTP_STATUS_REJECTED: ["Slack이 이 Webhook으로 받지 않습니다. Webhook이 지워졌거나 채널이 보관되었는지 확인하세요.", "Slack does not take messages on this webhook. Check whether it was removed or its channel archived."],
  SINK_UNAVAILABLE: DOWN, SLACK_UNAVAILABLE: DOWN, SLACK_INTERNAL_ERROR: DOWN, SLACK_FATAL_ERROR: DOWN, SLACK_SERVICE_UNAVAILABLE: DOWN,
  DELIVERY_REJECTED: REFUSED, SLACK_INVALID_BLOCKS: REFUSED, SLACK_INVALID_BLOCKS_FORMAT: REFUSED, SLACK_MSG_TOO_LONG: REFUSED,
  SLACK_MSG_BLOCKS_TOO_LONG: REFUSED, SLACK_NO_TEXT: REFUSED, SLACK_TOO_MANY_ATTACHMENTS: REFUSED, SLACK_INVALID_ARGUMENTS: REFUSED,
  SLACK_IS_ARCHIVED: ["채널이 보관되었습니다. 다른 채널을 고르세요.", "The channel is archived. Choose another channel."],
  INVALID_RESPONSE: ["Slack이 메시지를 받았다고 답하지 않았습니다.", "Slack did not answer that it took the message."],
  RESPONSE_TOO_LARGE: ["Slack의 응답이 예상보다 커서 읽지 않았습니다.", "Slack's answer was larger than expected and was not read."],
  DELIVERY_TIMEOUT: ["Slack이 제시간에 답하지 않았습니다.", "Slack did not answer in time."],
  HTTP_DELIVERY_FAILED: ["Slack에 연결하지 못했습니다.", "Could not reach Slack."],
  DELIVERY_FAILED: ["보내지 못했습니다.", "It was not sent."],
  CONTACT_RECIPIENT_NOT_ALLOWED: ["고른 채널이 연락 발송의 허용 채널에 없습니다.", "The chosen channel is not allowed under Contact delivery."],
  CONTACT_CHANNEL_NOT_SET_UP: ["연락 발송의 Slack 봇 설정이 없습니다.", "Contact delivery has no Slack bot set up."],
};

/**
 * 설정이나 전송에서 온 코드의 문구
 *
 * @param code 코드 (예: 'DELIVERY_RATE_LIMITED')
 * @param L 문구 고르기 함수
 * @returns 표의 문구, 없으면 콘솔의 일반 이유 문구
 */
function alertCodeText(code: string, L: Say): string {
  const known = CODES[code];
  return known ? L(known[0], known[1]) : reasonCodeText(code, L);
}

/**
 * 시험 메시지 실패 코드의 문구
 *
 * 시험 메시지는 버튼을 뺀 형태로 한 번 더 보낼 뿐이고 나중에 다시 보내지 않는다.
 *
 * @param code 코드
 * @param L 문구 고르기 함수
 * @returns 문구
 */
function testCodeText(code: string, L: Say): string {
  if (CODES[code] === REFUSED) return L("Slack이 시험 메시지 내용을 거절했습니다.",
    "Slack rejected the test message content.");
  if (CODES[code] === DOWN) return L("Slack이 잠시 응답하지 못했습니다. 잠시 뒤 다시 시험하세요.", "Slack was briefly unavailable. Test again shortly.");
  return alertCodeText(code, L);
}

/**
 * 저장된 이벤트 종류가 알리는 것의 문장
 *
 * @param events 이벤트 종류 (예: 'finding.created')
 * @param L 문구 고르기 함수
 * @returns 알리는 것의 문장, 없으면 그렇다는 문장
 */
function announced(events: string[], L: Say): string {
  const shown = ALERT_EVENTS.filter(item => events.includes(item.id));
  if (!shown.length) return L("알릴 이벤트 종류가 없습니다.", "No event type is chosen.");
  return L("선택한 알림: " + shown.map(item => item.ko).join(", ") + ".",
    "Selected alerts: " + shown.map(item => item.en).join(", ") + ".");
}

/**
 * 거절된 저장의 문구
 *
 * @param error 실패한 요청의 오류
 * @param L 문구 고르기 함수
 * @returns 알림 코드면 그 문구, 아니면 일반 이유 문구
 */
function alertReason(error: unknown, L: Say): string {
  const code = error instanceof DashboardAPIError ? error.message.split(":", 1)[0].trim() : "";
  return CODES[code] ? alertCodeText(code, L) : reasonText(error, L);
}

/**
 * Slack이 주는 Incoming Webhook 주소 모양인지 (API가 다시 검사한다)
 *
 * @param value 입력한 주소
 * @returns hooks.slack.com(또는 slack-gov.com)/services/… 모양이면 true
 */
function webhookShape(value: string): boolean {
  return /^https:\/\/hooks\.slack(-gov)?\.com\/services\/[A-Z0-9]+\/[A-Z0-9]+\/[A-Za-z0-9_-]+$/i.test(value.trim());
}

/**
 * 전송 상태를 한 줄로
 *
 * @param view 설정과 전송 상태
 * @param L 문구 고르기 함수
 * @param locale 화면 언어
 * @param now 기준 시각 (ms)
 * @returns 문장과, 살펴볼 것이 있으면 warn (워커가 2분 넘게 보지 않았거나 연속 실패)
 */
function deliveryState(view: AlertsView, L: Say, locale: Locale, now = Date.now()): { text: string; warn: boolean } {
  const s = view.status;
  const seen = s.last_seen_at ? Date.parse(s.last_seen_at) : NaN;
  if (Number.isNaN(seen)) return { text: L("작업 서비스가 아직 알림을 확인하지 않았습니다.", "The worker has not picked the alerts up yet."), warn: true };
  if (now - seen > 120_000) {
    return { text: L(`작업 서비스가 ${fmtDT(s.last_seen_at, locale)} 이후 알림을 확인하지 않았습니다.`, `The worker has not checked the alerts since ${fmtDT(s.last_seen_at, locale)}.`), warn: true };
  }
  const waiting = s.pending ? L(` · 대기 ${s.pending}건`, ` · ${s.pending} waiting`) : "";
  if (s.consecutive_failures) {
    const why = alertCodeText(s.last_error_code ?? "DELIVERY_FAILED", L);
    return { text: L(`보내지 못해 다시 보냅니다(연속 ${s.consecutive_failures}회): ${why}${waiting}`,
      `Not sent; retrying (${s.consecutive_failures} in a row): ${why}${waiting}`), warn: true };
  }
  return { text: s.last_success_at ? L(`정상 · 마지막 전송 ${fmtDT(s.last_success_at, locale)}${waiting}`, `Working · last sent ${fmtDT(s.last_success_at, locale)}${waiting}`)
    : L(`정상 · 아직 보낸 알림이 없습니다${waiting}`, `Working · no alert sent yet${waiting}`), warn: false };
}

/**
 * Slack 탐지 알림 카드 (연동 서비스 › Slack, Admin)
 *
 * @param onManageConnection 미연결 상태에서 봇 설치 화면으로 이동한다
 * @param connectionVersion 연결을 저장할 때마다 올라가는 값, 바뀌면 알림 설정을 다시 읽는다
 */
export function DetectionAlerts({ onManageConnection, connectionVersion = 0, onDestinationSaved, active = true,
  manualConnection = false, onCancelManualConnection }: {
  onManageConnection?: () => void; connectionVersion?: number;
  onDestinationSaved?: (value: SlackConnectionView) => void; active?: boolean;
  manualConnection?: boolean; onCancelManualConnection?: () => void;
} = {}) {
  const L = useL();
  const locale = useLocale();
  const toast = useToast();
  const saved = useSaved();
  // 한 번 읽고 그 뒤로 STATUS_EVERY마다 읽는다(화면이 보일 때만): 전송 상태는 범위가 정해진 읽기지만 10초마다 돌 필요는 없다
  const view = useApi<AlertsView>(ALERTS_PATH, { every: 0 });
  const { reload } = view;
  useEffect(() => { if (connectionVersion) reload(); }, [connectionVersion, reload]);
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => { if (document.visibilityState === "visible") reload(); }, STATUS_EVERY);
    return () => window.clearInterval(timer);
  }, [active, reload]);
  const [busy, setBusy] = useState<"" | "save" | "test">("");
  const [webhook, setWebhook] = useState("");
  const [tested, setTested] = useState<(Tested & { destination: string; at: string }) | null>(null);
  const saving = useRef(false);
  const title = L("Slack 알림", "Slack alerts");
  if (view.error) return <Card title={title} className="list-card"><CardBody><ErrorLine onRetry={view.reload}>{reasonText(view.error, L)}</ErrorLine></CardBody></Card>;
  if (!view.data) return <Card title={title} className="list-card"><CardBody><Loading shape="settings" /></CardBody></Card>;
  const v = view.data;
  const state = v.enabled ? deliveryState(v, L, locale) : null;
  const by = actorLabel(v.updated_by, L);
  const typed = webhook.trim();
  const typedWrong = typed !== "" && !webhookShape(typed);
  const body = typed ? { webhook_url: typed } : {};
  const destinationReady = typed ? !typedWrong : v.webhook_saved;
  const savedReady = v.transport === "webhook" ? v.webhook_saved : Boolean(v.channel);

  const put = async (change: Record<string, unknown>, done?: string) => {
    if (saving.current) return false;
    saving.current = true;
    setBusy("save");
    try {
      view.replace(await send<AlertsView>(ALERTS_PATH, "PUT", change));
      saved();
      toast(done ?? L("저장했습니다", "Saved"));
      return true;
    } catch (reason) {
      toast(alertReason(reason, L), "bad");
      return false;
    } finally { saving.current = false; setBusy(""); }
  };
  const resetDestination = () => setWebhook("");
  const saveDestination = async () => { if (await put(body)) { resetDestination(); setTested(null); } };
  const test = async () => {
    setBusy("test"); setTested(null);
    try { const result = await send<Tested>(`${ALERTS_PATH}/test`, "POST");
      setTested({ ...result, destination: v.transport === "webhook" ? "Incoming Webhook" : v.channel || "Slack", at: new Date().toISOString() }); }
    catch (reason) { toast(alertReason(reason, L), "bad"); }
    finally { setBusy(""); }
  };
  const destinationSaved = (value: SlackConnectionView) => {
    resetDestination(); setTested(null); view.reload(); onDestinationSaved?.(value);
  };

  return <div id="set-alerts" className="slack-alert-layout"><Card title={title} className="slack-alert-card"
    meta={v.updated_by ? L(`마지막 변경: ${by}${v.updated_at ? ` · ${fmtDT(v.updated_at, locale)}` : ""}`, `Last changed by ${by}${v.updated_at ? ` · ${fmtDT(v.updated_at, locale)}` : ""}`) : undefined}>
    <CardBody>
      <div className="set-row">
        <div className="set-text"><b>{L("선택 이벤트 발송", "Selected event delivery")}</b>
          <p>{announced(v.events, L)}</p>
          {state ? <div className="set-state">{state.warn ? <span className="set-warn">{state.text}</span> : state.text}</div> : null}
        </div>
        <AlertOnOff checked={v.enabled} label={L("Slack 알림", "Slack alerts")} disabled={Boolean(busy)} onDisabled={!savedReady}
          hint={!savedReady ? L("전송 위치를 먼저 저장하세요.", "Save the destination first.") : undefined}
          onChange={enabled => void put({ enabled }, enabled ? L("알림을 켰습니다", "Alerts on") : L("알림을 껐습니다", "Alerts off"))} />
      </div>
    </CardBody></Card>

    <Card title={L("알림 전송 위치", "Alert destination")}>
      <CardBody>{v.bot_ready ? <SlackConnectionSetup key={connectionVersion} destinationOnly active={active} onSaved={destinationSaved} />
        : manualConnection ? <><Banner tone="warn" icon="info">{L("이미 설치한 봇의 토큰으로 연결합니다. 새 봇은 ‘연동 관리’에서 Slack 승인을 통해 추가하세요.", "Connect a bot you already installed. To add a new bot, use Slack approval under Connection.")}</Banner>
          <SlackConnectionSetup key={connectionVersion} autoVerify={false} active={active} onSaved={destinationSaved} />
          <button type="button" className="link-btn" onClick={onCancelManualConnection}>{L("수동 연결 취소", "Cancel manual connection")}</button></>
        : <><p className="meta">{L("봇을 연결하면 채널을 고를 수 있고, 봇 없이는 Incoming Webhook으로 보냅니다.", "Connect a bot to choose a channel, or send through an Incoming Webhook without one.")}</p>
          {onManageConnection ? <button type="button" className="ghost-btn" onClick={onManageConnection}>{L("Slack 봇 추가", "Add a Slack bot")}</button> : null}
          <div className="set-grid wide">
            <TextField label={L("Incoming Webhook 주소", "Incoming Webhook URL")} value={webhook} onChange={setWebhook} masked maxLength={512}
              disabled={Boolean(busy)} placeholder={v.webhook_saved ? L("저장된 주소 유지 · 바꿀 때만 입력", "Keep the saved URL · enter only to replace") : "https://hooks.slack.com/services/…"}
              hint={typedWrong ? <span className="set-warn">{alertCodeText("ALERTS_WEBHOOK_INVALID", L)}</span>
                : v.webhook_saved ? L("주소가 저장되어 있습니다. 저장한 주소는 다시 표시하지 않습니다.", "A URL is saved. A saved URL is never shown again.")
                  : L("Slack 앱의 Incoming Webhooks에서 채널을 골라 만든 주소입니다.", "Made under Incoming Webhooks in a Slack app, for one channel.")} />
          </div>
          {!onManageConnection ? <details className="slack-details"><summary>{L("기존 봇으로 수동 연결", "Connect an existing bot manually")}</summary><SlackConnectionSetup autoVerify={false} onSaved={destinationSaved} /></details> : null}
          {Object.keys(body).length ? <div className="dm-acts">
            <button type="button" className="primary-btn" disabled={Boolean(busy) || !destinationReady} onClick={() => void saveDestination()}>{L("저장", "Save")}</button>
            <button type="button" className="ghost-btn" disabled={Boolean(busy)} onClick={resetDestination}>{L("취소", "Cancel")}</button>
          </div> : null}</>}
          {v.bot_ready && !v.channel && v.webhook_saved ? <p className="set-note">{L("채널을 고르기 전에는 저장된 Incoming Webhook으로 보냅니다.", "Until a channel is chosen, alerts go to the saved Incoming Webhook.")}</p> : null}
      </CardBody></Card>

    <Card title={L("알림 조건", "Delivery conditions")} meta={L("선택하면 바로 저장됩니다.", "Selections save immediately.")}><CardBody>
      <AlertConditions events={v.events} minimum={v.min_severity} disabled={Boolean(busy)}
        onEvents={events => void put({ events })} onMinimum={min_severity => void put({ min_severity })} />
    </CardBody></Card>

    <Card title={L("시험 발송", "Test delivery")}><CardBody>
      <div className="set-row">
        <div className="set-text"><b>{L("시험 메시지", "Test message")}</b>
          <p>{L("알림이 꺼져 있어도 저장한 목적지로 보냅니다.", "Goes to the saved destination, even while alerts are off.")}</p>
          {tested ? tested.delivered ? <Banner tone="ok" icon="info">{L("시험 메시지를 보냈습니다.", "Test message sent.")} · {tested.destination} · {fmtDT(tested.at, locale)}</Banner>
            : tested.error_code ? <Banner tone="bad" icon="alert">{testCodeText(tested.error_code, L)} · {tested.destination} · {fmtDT(tested.at, locale)}</Banner> : null : null}
        </div>
        <button type="button" className="ghost-btn" disabled={Boolean(busy) || !savedReady} onClick={() => void test()}>
          {busy === "test" ? L("보내는 중", "Sending") : L("시험 메시지 보내기", "Send a test message")}</button>
      </div>
      <details className="slack-details"><summary>{L("메시지 내용", "Message contents")}</summary>
          <p className="cell-wrap">{L("유형·발급 서비스·검증 상태·연결·리소스·경로와 줄·처음 발견·검사 시작·다른 위치 수, AWS 키는 최근 사용 출처 IP 주소도 한국어로 보냅니다(시각은 KST). 채널 구성원에게 이 IP 주소가 보입니다.",
            "Type, issuer, verification, connection, resource, path and line, first seen, what started the scan and other locations, and for an AWS key the IP addresses it was recently used from, sent in Korean (times in KST). Anyone who sees the channel sees those addresses.")}
            {" "}{v.console_url ? L(`콘솔 링크는 ${v.console_url}로 시작합니다(설치 주소 PUBLIC_HOST).`, `Console links start with ${v.console_url} (the installation's PUBLIC_HOST).`)
              : L("설치 주소(PUBLIC_HOST)가 없어 링크 대신 자격증명 ID를 넣습니다.", "There is no PUBLIC_HOST, so alerts carry the credential ID instead of a link.")}</p>
      </details>
    </CardBody></Card></div>;
}

"use client";

import { useEffect, useId, useRef, useState } from "react";
import { type Locale, LocaleContext } from "@/components/locale";
import { reasonText, send, useApi } from "@/console/data";
import { Logo } from "@/console/logos";
import { useL } from "@/console/use-language";
import { TextField } from "@/console/ui";
import { LOCALE_STORAGE_KEY, SLACK_OAUTH_PENDING_STORAGE_KEY } from "@/lib/client-config";
import { api, DashboardAPIError } from "@/lib/dashboard-api";
import { useSlackInstallation, SLACK_OAUTH_PATH } from "@/console/views/integrations/slack-oauth-popup";
import {
  pendingSlackFlow, slackCallback, SLACK_RETURN_PATH, SLACK_ONBOARDING_PATH, SLACK_POPUP_ACK, SLACK_POPUP_RESULT,
  type SlackInstallationMetadata, type SlackOAuthFlow,
} from "@/console/views/integrations/slack-oauth-model";

const CODES: Record<string, [string, string]> = {
  SLACK_OAUTH_METADATA_INVALID: ["연동 이름은 2~100자, 설명은 500자 이내로 입력하세요. 보이지 않는 제어 문자는 사용할 수 없습니다.", "Use 2–100 characters for the name and up to 500 for the description, without hidden control characters."],
  SLACK_OAUTH_POPUP_BLOCKED: ["Slack 승인 팝업이 차단됐습니다. 이 사이트의 팝업을 허용하거나 아래에서 현재 탭으로 계속하세요.", "The Slack approval popup was blocked. Allow popups for this site or continue in this tab below."],
  SLACK_OAUTH_POPUP_CLOSED: ["승인 창이 닫혔습니다. 설치 상태를 확인하거나 다시 연결하세요.", "The approval window closed. Check installation status or connect again."],
  SLACK_OAUTH_POPUP_FAILED: ["Slack 설치를 완료하지 못했습니다. 승인 창의 안내를 확인하고 다시 연결하세요.", "Slack installation did not complete. Check the approval window and connect again."],
  SLACK_OAUTH_NOT_CONFIGURED: ["Slack 봇 설치용 서버 설정이 아직 준비되지 않았습니다. 운영자에게 문의하세요.", "Slack bot installation is not configured on the server yet. Contact your operator."],
  SLACK_OAUTH_CONFIG_INVALID: ["Slack 봇 설치용 서버 설정을 운영자가 확인해야 합니다.", "An operator must check the Slack installation settings on the server."],
  SLACK_OAUTH_ORIGIN_MISMATCH: ["설치용 Redirect URL과 지금 접속한 사이트가 다릅니다. 운영자가 등록한 공개 HTTPS 사이트에서 시작하세요.", "Start from the public HTTPS site registered by the operator; this site's origin differs from the redirect URL."],
  SLACK_OAUTH_SESSION_INVALID: ["설치 요청이 만료됐거나 다른 브라우저에서 시작됐습니다. 연동 관리에서 다시 시작하세요.", "This installation expired or began in another browser. Start again from Connection."],
  SLACK_OAUTH_STATE_INVALID: ["이 브라우저에서 시작한 설치 응답이 아닙니다. 연동 관리에서 다시 시작하세요.", "This callback does not match the installation started in this browser. Start again from Connection."],
  SLACK_OAUTH_ALREADY_USED: ["이미 처리 중이거나 사용한 설치 요청입니다. 연결 상태를 확인한 뒤 필요하면 다시 시작하세요.", "This installation is already processing or was used. Check the connection, then start again if needed."],
  SLACK_OAUTH_CONFIG_CHANGED: ["설치 중 서버 앱 설정이 바뀌었습니다. 다시 시작하세요.", "The server's Slack app settings changed during installation. Start again."],
  SLACK_OAUTH_DENIED: ["Slack 설치 승인을 취소했거나 거절했습니다. 기존 연결은 변경하지 않았습니다.", "Slack installation approval was cancelled or denied. The existing connection was not changed."],
  SLACK_OAUTH_STORAGE_UNAVAILABLE: ["브라우저의 탭 저장소를 사용할 수 없습니다. sessionStorage를 허용하고 다시 시작하세요.", "Tab storage is unavailable. Allow sessionStorage and start again."],
  SLACK_OAUTH_WORKSPACE_MISMATCH: ["기존 연결과 다른 워크스페이스를 선택했습니다. 기존 연결은 보존했습니다. 변경하려면 ‘다른 워크스페이스로 교체’를 선택해 다시 시작하세요.", "A different workspace was selected. The existing connection was preserved. Select ‘Replace with another workspace’ to switch."],
  SLACK_OAUTH_CODE_INVALID: ["Slack 승인 코드가 만료됐거나 이미 사용됐습니다. 설치를 다시 시작하세요.", "The Slack authorization code expired or was used. Start installation again."],
  SLACK_OAUTH_REDIRECT_INVALID: ["Slack 앱에 등록한 Redirect URL과 서버 설정이 다릅니다. 운영자가 두 값을 동일하게 맞춰야 합니다.", "An operator must match the Slack app's redirect URL to the server setting."],
  SLACK_OAUTH_ROTATION_UNSUPPORTED: ["현재 설치 기능은 자동 교체 토큰을 지원하지 않습니다. 운영자가 토큰 교체가 꺼진 앱으로 구성해야 합니다.", "This installer does not support rotating tokens yet. An operator must configure an app with token rotation off."],
  SLACK_OAUTH_DISTRIBUTION_REQUIRED: ["다른 워크스페이스에 설치하려면 운영자가 Slack 앱의 배포 설정을 먼저 활성화해야 합니다.", "An operator must enable Slack app distribution before installing in another workspace."],
  SLACK_OAUTH_SCOPES_REQUIRED: ["설치한 앱에 채널 조회·알림 작성 권한이 부족합니다. 운영자에게 앱 권한 확인을 요청하세요.", "The app lacks channel-listing or alert-posting permissions. Ask an operator to check its scopes."],
  SLACK_OAUTH_IDENTITY_MISMATCH: ["설치 응답과 실제 봇의 신원이 달라 저장하지 않았습니다. 운영자에게 앱 설정 확인을 요청하세요.", "The installed grant and the actual bot identity differ. Nothing was saved; ask an operator to check the app."],
  CONTACT_SECRET_UNAVAILABLE: ["서버의 봉인 키를 사용할 수 없어 토큰을 저장하지 못했습니다. 운영자에게 확인을 요청하세요.", "The server's sealing key is unavailable. Ask an operator to check it."],
  SETTING_CHANGED_MEANWHILE: ["다른 관리자가 연결 설정을 변경했습니다. 기존 설정을 덮어쓰지 않았습니다. 다시 시작하세요.", "Another administrator changed the connection settings. They were not overwritten. Start again."],
};

/** SaaS·클라우드 오류 원문을 화면에 그대로 출력하지 않고 알려진 코드만 설명한다. */
function message(error: unknown, L: ReturnType<typeof useL>): string {
  const code = error instanceof Error ? error.message.split(/[\s:]/, 1)[0] : "";
  return CODES[code] ? L(...CODES[code]) : L("Slack 설치를 완료하지 못했습니다. 연결 상태를 확인하고 다시 시작하세요.", "Slack installation could not be completed. Check the connection and start again.");
}

/** 연동을 정의한 뒤 별도 Slack 승인 창을 연다. 토큰 입력 화면으로 사용자를 먼저 보내지 않는다. */
type AppCredentials = { client_id: string | null; app_id: string | null; client_secret_set: boolean; signing_secret_set: boolean; app_token_set: boolean };

/** 만든 Slack 앱의 자격을 콘솔에서 넣는다(서버 env 대신 — 비밀은 서버가 봉인해 두고 다시 보이지 않는다, 빈 비밀 칸은 그대로) */
function SlackAppCredentials({ onSaved }: { onSaved: () => void }) {
  const L = useL();
  const view = useApi<AppCredentials>("settings/slack/app", { every: 0 });
  const [form, setForm] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const fields: [string, string, string, boolean][] = [["client_id", "Client ID", "Client ID", false], ["app_id", "App ID", "App ID", false],
    ["client_secret", "Client Secret", "Client Secret", true], ["signing_secret", "Signing Secret", "Signing Secret", true],
    ["app_token", "Socket Mode 앱 토큰(xapp-, 선택)", "Socket Mode app token (xapp-, optional)", true]];
  async function save() {
    setBusy(true);
    setError("");
    try {
      view.replace(await send<AppCredentials>("settings/slack/app", "PUT", Object.fromEntries(Object.entries(form).filter(([, value]) => value.trim()))));
      setForm({});
      onSaved();
    } catch (reason) { setError(reasonText(reason, L)); } finally { setBusy(false); }
  }
  const saved = view.data;
  return <details className="ig-fold" open><summary>{L("Slack 앱 자격 넣기", "Enter the Slack app credentials")}</summary>
    <p className="meta">{L("Slack 앱 관리 → Basic Information의 값을 넣습니다. 서버 설정(env)에 값이 있으면 그 값이 쓰입니다.",
      "Enter the values from Basic Information in Slack app management. Values in the server settings (env) take precedence.")}</p>
    {fields.map(([name, ko, en, secret]) => {
      const set = secret && saved?.[`${name}_set` as keyof AppCredentials] === true;
      const current = !secret ? String(saved?.[name as keyof AppCredentials] ?? "") : "";
      return <TextField key={name} label={L(ko, en) + (set ? L(" · 저장 완료", " · saved") : "")} value={form[name] ?? ""} token={secret}
        placeholder={current || (set ? L("바꿀 때만 넣기", "Only to replace") : undefined)} onChange={value => setForm(old => ({ ...old, [name]: value }))} />;
    })}
    <button type="button" className="ghost-btn" disabled={busy || !Object.values(form).some(value => value.trim())} onClick={() => void save()}>{L("저장", "Save")}</button>
    {error ? <p role="alert" className="set-warn">{error}</p> : null}
  </details>;
}

/** 회사가 Slack 앱을 만들 때 붙여 넣을 매니페스트: 이름과 쓸 기능을 고르면 그 scope·이벤트만 담는다(비밀 없음) */
function SlackManifest() {
  const L = useL();
  const [name, setName] = useState("CreMore");
  const [features, setFeatures] = useState<string[]>(["alerts", "exposure"]);
  const [socketMode, setSocketMode] = useState(false);
  const [error, setError] = useState("");
  const choices: [string, string, string][] = [["alerts", "채널로 알림·대응", "Channel alerts and response"],
    ["exposure", "공개 채널 메시지에서 노출된 키 찾기", "Find exposed keys in public channel messages"]];
  async function download() {
    setError("");
    try {
      const query = new URLSearchParams({ name: name.trim(), socket_mode: String(socketMode) });
      for (const feature of features) query.append("features", feature);
      const body = await api<Record<string, unknown>>(`settings/slack/manifest?${query.toString()}`);
      const link = document.createElement("a");
      link.href = `data:application/json;charset=utf-8,${encodeURIComponent(JSON.stringify(body, null, 2))}`;
      link.download = "slack-app-manifest.json";
      link.click();
    } catch (reason) { setError(reasonText(reason, L)); }
  }
  return <details className="ig-fold"><summary>{L("Slack 앱 매니페스트 받기", "Download the Slack app manifest")}</summary>
    <p className="meta">{L("Slack 앱 관리 → Create New App → From a manifest에 붙여 넣습니다.", "Paste it under Create New App → From a manifest in Slack app management.")}</p>
    <label className="set-check"><span>{L("앱 이름 (35자까지)", "App name (up to 35 characters)")}</span>
      <input value={name} maxLength={35} onChange={event => setName(event.currentTarget.value)} /></label>
    {choices.map(([id, ko, en]) => <label key={id} className="set-check"><input type="checkbox" checked={features.includes(id)}
      onChange={event => setFeatures(old => event.currentTarget.checked ? [...old, id] : old.filter(item => item !== id))} /><span>{L(ko, en)}</span></label>)}
    <label className="set-check"><input type="checkbox" checked={socketMode} onChange={event => setSocketMode(event.currentTarget.checked)} />
      <span>{L("Socket Mode로 이벤트 받기(공개 주소 없이)", "Receive events with Socket Mode (no public address)")}</span></label>
    <button type="button" className="ghost-btn" disabled={!name.trim() || !features.length} onClick={() => void download()}>{L("매니페스트 받기", "Download manifest")}</button>
    {error ? <p role="alert" className="set-warn">{error}</p> : null}
  </details>;
}

export function SlackInstallationSetup({ installed, disabled, initial, workspaceName, onInstalled, onWaiting }: {
  installed: boolean; disabled: boolean; initial?: SlackInstallationMetadata; workspaceName?: string;
  onInstalled?: () => void; onWaiting?: (value: boolean) => void;
}) {
  const L = useL();
  const nameId = useId(), descriptionId = useId(), workspaceId = useId();
  const [label, setLabel] = useState(initial?.label ?? "CreMore");
  const [description, setDescription] = useState(initial?.description || "CreMore detects exposed credentials in Slack and sends security alerts.");
  const [replaceWorkspace, setReplaceWorkspace] = useState(false);
  const [replaceConfirmed, setReplaceConfirmed] = useState(false);
  const { setup, phase, error, popupBlocked, originMatches, start, cancel, focus } = useSlackInstallation(onInstalled);
  const busy = phase !== "idle", ready = setup.data?.configured && originMatches !== false;
  const metadata = { label, description };
  const replacing = installed && replaceWorkspace;
  const canStart = !replacing || replaceConfirmed;
  useEffect(() => { onWaiting?.(phase !== "idle"); }, [phase, onWaiting]);
  return <form className="slack-install-form" aria-label={L("Slack 봇 설치", "Install the Slack bot")}
    onSubmit={event => { event.preventDefault(); if (canStart) void start(metadata, "popup", replacing); }}>
    <fieldset disabled={disabled || busy} className="slack-install-fields">
      <div className="field"><label htmlFor={nameId}>{L("연동 이름", "Integration name")} <span className="subtle">*</span></label>
        <input id={nameId} value={label} required minLength={2} maxLength={100} onChange={event => setLabel(event.target.value)}
          placeholder={L("예: 보안팀 Slack", "e.g. Security team Slack")} /></div>
      <div className="field"><label htmlFor={descriptionId}>{L("설명", "Description")} <span className="subtle">{L("선택", "Optional")}</span></label>
        <textarea id={descriptionId} value={description} rows={3} maxLength={500} onChange={event => setDescription(event.target.value)}
          placeholder={L("어떤 팀의 알림과 메시지 보호에 사용할지 적어 주세요.", "Describe the team's alerts and message protection needs.")} /></div>
    </fieldset>
    {installed ? <div className="slack-install-workspace">
      <b>{workspaceName ? L(`현재 연결: ${workspaceName}`, `Current workspace: ${workspaceName}`) : L("현재 연동 관리", "Manage the current workspace")}</b>
      <fieldset className="alert-threshold" disabled={disabled || busy}>
        <legend>{L("연결 방식", "Connection mode")}</legend>
        {[false, true].map(replace => <label key={String(replace)} className={`alert-threshold-choice${replaceWorkspace === replace ? " selected" : ""}`}>
          <input type="radio" name={workspaceId} value={replace ? "replace" : "reauthorize"} checked={replaceWorkspace === replace}
            onChange={() => { setReplaceWorkspace(replace); setReplaceConfirmed(false); }} />
          <span><b>{replace ? L("다른 워크스페이스로 교체", "Replace with another workspace") : L("기존 워크스페이스 재승인", "Reauthorize the current workspace")}</b>
            <span>{replace ? L("새 승인이 성공할 때만 기존 연결을 교체합니다.", "Replace the existing connection only after successful approval.") : L("현재 워크스페이스의 봇과 알림 채널을 유지합니다.", "Keep the current workspace's bot and alert channel.")}</span></span>
        </label>)}
      </fieldset>
      {replacing ? <div className="set-warn" role="note"><p>{L("새 연결을 승인하면 이전 알림 채널·웹훅·DLP 감시 범위를 초기화합니다. 새 워크스페이스의 공개 채널에 봇이 자동 참여하고 DLP 감시를 켭니다. 별도 탐지 알림은 꺼지며 이전 대기 알림·댓글은 새 워크스페이스로 보내지 않습니다. 탐지 기록과 메일 설정은 보존합니다.",
        "Approval clears the old destination, webhook and DLP scope. The bot automatically joins public channels in the new workspace and enables DLP. Separate alerts stay off; old queued alerts and comments are not sent to the new workspace. Findings and email settings are preserved.")}</p>
        <label className="meta"><input type="checkbox" checked={replaceConfirmed} disabled={disabled || busy}
          onChange={event => setReplaceConfirmed(event.target.checked)} /> {L("교체 시 기존 채널·감시 설정이 초기화되는 것을 확인했습니다.", "I understand that replacing the workspace resets channel and monitoring settings.")}</label></div> : null}
    </div> : null}
    <div className="slack-install-workspace"><b>{L("연결할 워크스페이스 선택", "Choose your workspace")}</b>
      <p><b>{L("Slack 로그인 → 워크스페이스 선택 → 봇 추가 승인", "Sign in to Slack → choose a workspace → approve the bot")}</b></p>
      <p>{installed && !replacing ? L("Slack 승인 창에서 현재 연결된 워크스페이스를 다시 승인하세요. 다른 워크스페이스는 위의 교체 옵션으로 연결하세요.", "Reauthorize the current workspace in Slack. Use the replacement option above to connect a different workspace.")
        : L("아래 버튼을 누르면 Slack 승인 창이 열립니다. Slack 화면 오른쪽 위에서 워크스페이스를 선택하고 CreMore 봇 추가를 승인하세요.", "The button below opens Slack's approval window. Choose your workspace at the top right, then approve adding the CreMore bot.")}</p></div>
    <p className="meta">{L("한 번에 워크스페이스 하나만 연결합니다. 외부 워크스페이스에 설치하려면 운영자가 Slack 앱의 Public Distribution을 활성화해야 하며, 해당 워크스페이스의 설치 권한이 필요합니다.", "Only one workspace is connected at a time. External installation requires the operator to enable Slack Public Distribution and the installer to have permission in the target workspace.")}</p>
    <details className="slack-details"><summary>{L("요청 권한과 사용 목적", "Requested permissions and purpose")}</summary>
      <ul className="slack-permissions">
        <li><b>channels:read · groups:read</b><span>{L("접근 가능한 공개·비공개 채널 목록 표시", "List accessible public and private channels")}</span></li>
        <li><b>chat:write · channels:join</b><span>{L("공개 채널 자동 참여 · 탐지 메시지의 스레드 경고 · 선택한 알림 채널 발송", "Automatically join public channels, warn in detected message threads, and post to the selected alert destination")}</span></li>
        <li><b>users:read</b><span>{L("메시지 작성자 이름 표시", "Display message author names")}</span></li>
        <li><b>im:write · users:read.email</b><span>{L("이메일로 담당자를 찾아 DM 연락", "Find recipients by email and send contact DMs")}</span></li>
        <li><b>channels:history · groups:history</b><span>{L("공개 채널 DLP 자동 켜기 · 비공개는 초대 후 선택 · 끊긴 구간과 채널을 넣을 때의 지난 30일을 다시 읽음", "Enable public-channel DLP automatically; private channels require invitation and selection; gaps and the last 30 days of a newly added channel are re-read")}</span></li>
        <li><b>files:read</b><span>{L("감시 채널에 올린 파일도 검사", "Also check files posted in watched channels")}</span></li>
      </ul>
      <p className="meta">{L("기존 설치는 Slack에서 다시 승인해야 추가 권한이 적용됩니다.", "Existing installations must be reauthorized in Slack to grant the added permissions.")}</p>
      <code>{setup.data?.scopes.join(" · ")}</code></details>
    {setup.error ? <p role="alert" className="set-warn">{message(setup.error, L)} <button type="button" className="link-btn" onClick={setup.reload}>{L("다시 확인", "Retry")}</button></p>
      : setup.data && !setup.data.configured ? <><p className="set-warn">{message(Error(setup.data.error_code ?? "SLACK_OAUTH_NOT_CONFIGURED"), L)}</p><SlackManifest />
        <SlackAppCredentials onSaved={setup.reload} /></>
        : setup.data?.configured && originMatches === false ? <p className="set-warn">{message(Error("SLACK_OAUTH_ORIGIN_MISMATCH"), L)}</p> : null}
    {error ? <p role="alert" className="set-warn">{message(error, L)}</p> : null}
    {phase === "waiting" ? <div className="slack-install-wait" role="status"><span className="spinner" aria-hidden="true" /><div><b>{L("Slack 설치 승인 대기", "Waiting for Slack installation approval")}</b>
      <p>{L("승인이 끝나면 공개 채널에 자동 참여하고 실시간 DLP를 켭니다.", "After approval, the bot joins public channels and enables live DLP automatically.")}</p>
      <button type="button" className="link-btn" onClick={focus}>{L("승인 창 다시 보기", "Show approval window")}</button>{" · "}
      <button type="button" className="link-btn" onClick={cancel}>{L("승인 창 닫기", "Close approval window")}</button></div></div> : null}
    <div className="slack-install-actions"><button type="submit" className="primary-btn" disabled={disabled || busy || !ready || !canStart}>
      {busy ? L("Slack 승인 대기 중…", "Waiting for Slack…") : replacing ? L("다른 워크스페이스 연결하기", "Connect another workspace") : installed ? L("Slack에서 다시 승인", "Reauthorize in Slack") : L("Slack 연결하기", "Connect Slack")}</button>
      {popupBlocked ? <button type="button" className="ghost-btn" disabled={disabled || busy || !ready || !canStart}
        onClick={() => { if (canStart) void start(metadata, "redirect", replacing); }}>{L("현재 탭에서 계속", "Continue in this tab")}</button> : null}</div>
    <p className="meta">{L("설치를 승인하면 보관되지 않은 공개 채널(외부 공유 채널 포함)에 봇이 자동 참여하고 새 사람 메시지의 DLP·스레드 경고를 켭니다. 별도 탐지 알림은 자동으로 켜지지 않습니다.", "Approving installation automatically joins unarchived public channels, including externally shared channels, and enables DLP and thread warnings for new human messages. Separate alerts are not enabled automatically.")}</p>
  </form>;
}

/** Slack에서 돌아온 code는 즉시 주소에서 지우고, 인증된 POST로 API에 전달한다. */
function SlackOAuthReturn() {
  const L = useL();
  const once = useRef(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  const expected = useRef<SlackOAuthFlow | null>(null);
  useEffect(() => {
    function acknowledged(event: MessageEvent) {
      if (expected.current && window.opener && event.origin === window.location.origin && event.source === window.opener
        && event.data?.type === SLACK_POPUP_ACK && event.data.session_id === expected.current.session_id) window.close();
    }
    window.addEventListener("message", acknowledged);
    return () => window.removeEventListener("message", acknowledged);
  }, []);
  useEffect(() => {
    if (once.current) return;
    once.current = true;
    const query = new URLSearchParams(window.location.search);
    window.history.replaceState(null, "", SLACK_RETURN_PATH);
    let flow: SlackOAuthFlow | null = null;
    try { flow = pendingSlackFlow(sessionStorage.getItem(SLACK_OAUTH_PENDING_STORAGE_KEY)); } catch { /* 실패는 아래에서 설명 */ }
    const callback = slackCallback(query, flow);
    if (!flow || !callback) { setError(message(Error("SLACK_OAUTH_STATE_INVALID"), L)); return; }
    expected.current = flow;
    const opener = window.opener;
    function notify(result: "installed" | "cancelled" | "failed") {
      if (!opener || opener.closed) return;
      try { opener.postMessage({ type: SLACK_POPUP_RESULT, session_id: flow!.session_id, result }, window.location.origin); } catch { /* 원래 콘솔이 닫혔으면 아래 링크 사용 */ }
    }
    send<{ installed: boolean }>(`${SLACK_OAUTH_PATH}/complete`, "POST", {
      session_id: flow.session_id, browser_key: flow.browser_key, state: flow.state, ...callback,
    })
      .then(result => {
        if (result.installed !== true) throw Error("SLACK_OAUTH_STATE_INVALID");
        try { sessionStorage.removeItem(SLACK_OAUTH_PENDING_STORAGE_KEY); } catch { /* 저장소 정리 실패가 완료된 설치를 실패로 바꾸지 않는다. */ }
        setDone(true);
        if (!opener || opener.closed) window.location.replace(SLACK_ONBOARDING_PATH + "&slack_installed=1");
        else notify("installed");
      }).catch(reason => {
        setError(message(reason, L));
        notify(callback.error ? "cancelled" : "failed");
      });
    // 같은 callback을 StrictMode나 언어 변경으로 두 번 교환하지 않는다.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return <main className="gh-return"><div className="gh-return-card"><Logo id="slack" size={40} /><h1>{L("Slack 봇 설치", "Install the Slack bot")}</h1>
    {error ? <><p className="gh-return-bad" role="alert">{error}</p><a className="ghost-btn" href={SLACK_ONBOARDING_PATH}>{L("설치 상태 확인·다시 연결", "Check installation or reconnect")}</a></>
      : done ? <><p role="status">{L("봇 설치가 완료됐습니다. CreMore에서 감시할 채널을 선택하세요.", "The bot is installed. Choose channels to monitor in CreMore.")}</p>
        <a className="primary-btn" href={SLACK_ONBOARDING_PATH + "&slack_installed=1"}>{L("채널 선택으로 계속", "Continue to channel selection")}</a></>
        : <p role="status">{L("Slack 설치를 확인하고 봇 연결을 저장하고 있습니다…", "Verifying the Slack installation and saving the bot connection…")}</p>}</div></main>;
}

/** 콘솔에서 선택한 언어로 callback을 표시한다. */
export function SlackOAuthPage() {
  // 고른 언어를 읽기 전에는 그리지 않는다 — 아래 화면은 첫 효과에서 문구를 만들어 두므로, 기본 언어로 먼저 그리면 그 문구가 고른 언어로 바뀌지 않는다
  const [locale, setLocale] = useState<Locale>();
  useEffect(() => { let value: Locale = "ko"; try { const saved = localStorage.getItem(LOCALE_STORAGE_KEY); if (saved === "ko" || saved === "en") value = saved; } catch { /* 기본 언어 */ } setLocale(value); }, []);
  return locale ? <LocaleContext.Provider value={locale}><SlackOAuthReturn /></LocaleContext.Provider> : null;
}

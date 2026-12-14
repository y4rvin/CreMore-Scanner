"use client";

/* 승인 UI는 팝업에, 설치 세션과 다음 단계는 원래 콘솔에 둔다. Slack 비밀은 다루지 않는다. */
import { useEffect, useRef, useState } from "react";
import { send, useApi } from "@/console/data";
import { SLACK_OAUTH_PENDING_STORAGE_KEY } from "@/lib/client-config";
import {
  pendingSlackFlow, slackPopupResult, slackRedirectMatches, trustedSlackAuthorize, validSlackMetadata,
  SLACK_POPUP_ACK, type SlackInstallationMetadata, type SlackOAuthFlow, type SlackOAuthStarted,
} from "@/console/views/integrations/slack-oauth-model";

type InstallationSetup = { configured: boolean; error_code: string | null; redirect_uri: string | null; scopes: string[] };
export const SLACK_OAUTH_PATH = "settings/slack/oauth";

export function useSlackInstallation(onInstalled?: () => void) {
  const setup = useApi<InstallationSetup>(SLACK_OAUTH_PATH);
  const [phase, setPhase] = useState<"idle" | "starting" | "waiting">("idle");
  const [error, setError] = useState<unknown>(null);
  const [popupBlocked, setPopupBlocked] = useState(false);
  const [originMatches, setOriginMatches] = useState<boolean | null>(null);
  const owned = useRef<{ popup: Window | null; flow: SlackOAuthFlow | null; active: boolean }>({ popup: null, flow: null, active: false });
  const next = useRef(onInstalled);
  next.current = onInstalled;
  useEffect(() => {
    setOriginMatches(slackRedirectMatches(setup.data?.redirect_uri ?? null, window.location.origin));
  }, [setup.data?.redirect_uri]);

  useEffect(() => {
    const current = owned.current;
    function receive(event: MessageEvent) {
      const result = slackPopupResult(event, window.location.origin, current.popup, current.flow?.session_id ?? null);
      if (!result || !current.active) return;
      current.popup?.postMessage({ type: SLACK_POPUP_ACK, session_id: current.flow!.session_id }, window.location.origin);
      current.active = false;
      try { sessionStorage.removeItem(SLACK_OAUTH_PENDING_STORAGE_KEY); } catch { /* 서버 설치 결과에 영향 없음 */ }
      setPhase("idle");
      if (result === "installed") next.current?.();
      else setError(Error(result === "cancelled" ? "SLACK_OAUTH_DENIED" : "SLACK_OAUTH_POPUP_FAILED"));
    }
    window.addEventListener("message", receive);
    // 닫혔다는 사실은 성공이 아니다. 설치는 서버 완료 응답에서만 확정한다.
    const timer = window.setInterval(() => {
      if (current.active && current.popup?.closed) {
        current.active = false;
        setPhase("idle"); setError(Error("SLACK_OAUTH_POPUP_CLOSED"));
      }
      if (current.active && current.flow && Date.parse(current.flow.expires_at) <= Date.now()) {
        current.active = false; current.popup?.close();
        setPhase("idle"); setError(Error("SLACK_OAUTH_SESSION_INVALID"));
      }
    }, 700);
    return () => {
      window.clearInterval(timer); window.removeEventListener("message", receive);
      current.active = false;
      current.popup?.close();
    };
  }, []);

  async function start(metadata: SlackInstallationMetadata, mode: "popup" | "redirect" = "popup", replaceWorkspace = false) {
    const current = owned.current;
    if (current.active || !setup.data?.configured) return;
    if (!validSlackMetadata(metadata)) { setError(Error("SLACK_OAUTH_METADATA_INVALID")); return; }
    if (!slackRedirectMatches(setup.data.redirect_uri, window.location.origin)) {
      setError(Error("SLACK_OAUTH_ORIGIN_MISMATCH")); return;
    }
    setError(null); setPopupBlocked(false);
    current.flow = null;
    current.popup?.close();
    // 사용자 클릭 안에서 먼저 연다. HTTP 요청 후 열면 브라우저가 차단할 수 있다.
    current.popup = mode === "popup" ? window.open("about:blank", "_blank", "popup,width=760,height=820") : null;
    if (mode === "popup" && !current.popup) {
      setPopupBlocked(true); setError(Error("SLACK_OAUTH_POPUP_BLOCKED")); return;
    }
    current.active = true; setPhase("starting");
    try {
      try { sessionStorage.setItem(SLACK_OAUTH_PENDING_STORAGE_KEY, "{}"); sessionStorage.removeItem(SLACK_OAUTH_PENDING_STORAGE_KEY); }
      catch { throw Error("SLACK_OAUTH_STORAGE_UNAVAILABLE"); }
      const bytes = crypto.getRandomValues(new Uint8Array(32));
      const browser_key = btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
      const result = await send<SlackOAuthStarted>(`${SLACK_OAUTH_PATH}/start`, "POST", {
        browser_key, ...metadata, auto_monitor_public_channels: true, ...(replaceWorkspace ? { replace_workspace: true } : {}),
      });
      if (!current.active) return;
      const flow: SlackOAuthFlow = { session_id: result.session_id, state: result.state, expires_at: result.expires_at, browser_key };
      if (!trustedSlackAuthorize(result, window.location.origin) || !pendingSlackFlow(JSON.stringify(flow))) throw Error("SLACK_OAUTH_STATE_INVALID");
      try {
        const raw = JSON.stringify(flow);
        sessionStorage.setItem(SLACK_OAUTH_PENDING_STORAGE_KEY, raw);
        if (sessionStorage.getItem(SLACK_OAUTH_PENDING_STORAGE_KEY) !== raw) throw Error("storage mismatch");
        if (current.popup) {
          current.popup.sessionStorage.setItem(SLACK_OAUTH_PENDING_STORAGE_KEY, raw);
          if (current.popup.sessionStorage.getItem(SLACK_OAUTH_PENDING_STORAGE_KEY) !== raw) throw Error("popup storage mismatch");
        }
      } catch { throw Error("SLACK_OAUTH_STORAGE_UNAVAILABLE"); }
      current.flow = flow;
      setPhase("waiting");
      if (current.popup) current.popup.location.replace(result.authorize_url);
      else window.location.assign(result.authorize_url);
    } catch (reason) {
      current.active = false; current.popup?.close(); setPhase("idle"); setError(reason);
    }
  }

  function cancel() {
    owned.current.active = false; owned.current.popup?.close();
    setPhase("idle"); setError(Error("SLACK_OAUTH_POPUP_CLOSED"));
  }
  return { setup, phase, error, popupBlocked, originMatches, start, cancel, focus: () => owned.current.popup?.focus() };
}

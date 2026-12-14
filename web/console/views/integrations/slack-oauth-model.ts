/* 설치 브라우저의 일회용 바인딩. 봇 토큰·Client Secret·OAuth code는 sessionStorage에 넣지 않는다. */
export const SLACK_RETURN_PATH = "/slack/oauth";
// Slack 설정은 환경 설정이 아니라 연동 서비스 안에 있다. OAuth callback도 바로 같은 화면으로 돌아간다.
export const SLACK_ONBOARDING_PATH = "/?view=sources&service=slack&slack_setup=destination";
export const SLACK_POPUP_RESULT = "cremore:slack-installation-result";
export const SLACK_POPUP_ACK = "cremore:slack-installation-received";
export type SlackInstallationMetadata = { label: string; description: string };
export type SlackOAuthFlow = { session_id: string; state: string; browser_key: string; expires_at: string };
export type SlackOAuthStarted = Omit<SlackOAuthFlow, "browser_key"> & { authorize_url: string };

/** 팝업 자체·동일 origin·시작한 세션이 모두 맞을 때만 화면을 다음 단계로 넘긴다. */
export function slackPopupResult(event: Pick<MessageEvent, "origin" | "source" | "data">, origin: string,
  popup: MessageEventSource | null, session: string | null): "installed" | "cancelled" | "failed" | null {
  if (!popup || !session || event.origin !== origin || event.source !== popup) return null;
  const data = event.data;
  return data && data.type === SLACK_POPUP_RESULT && data.session_id === session
    && ["installed", "cancelled", "failed"].includes(data.result) ? data.result : null;
}

/** 프런트 검사는 안내용이며 이름·설명은 서버에서도 같은 제한으로 검사한다. */
export function validSlackMetadata(value: SlackInstallationMetadata): boolean {
  const unsafe = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}\u115F\u1160\u3164\uFFA0\u2800]/u;
  return [...value.label.trim()].length >= 2 && [...value.label].length <= 100 && !unsafe.test(value.label)
    && [...value.description].length <= 500 && !unsafe.test(value.description.replaceAll("\n", ""));
}

/** 명시한 기본 HTTPS 포트도 정규화하되, 다른 사이트/경로/쿼리로 돌아오지 않는다. */
export function slackRedirectMatches(uri: string | null, origin: string): boolean {
  try { return uri !== null && new URL(uri).protocol === "https:" && new URL(uri).href === origin + SLACK_RETURN_PATH; }
  catch { return false; }
}

/** 저장된 흐름의 형식과 TTL을 검사한다. */
export function pendingSlackFlow(raw: string | null, now = Date.now()): SlackOAuthFlow | null {
  try {
    const flow = JSON.parse(raw ?? "null");
    if (flow && typeof flow.session_id === "string" && /^[0-9a-f-]{36}$/.test(flow.session_id)
      && typeof flow.state === "string" && flow.state.startsWith(`${flow.session_id}.`) && /^[A-Za-z0-9_.-]{80,180}$/.test(flow.state)
      && typeof flow.browser_key === "string" && /^[A-Za-z0-9_-]{43,128}$/.test(flow.browser_key)
      && typeof flow.expires_at === "string" && Date.parse(flow.expires_at) > now) {
      return { session_id: flow.session_id, state: flow.state, browser_key: flow.browser_key, expires_at: flow.expires_at };
    }
  } catch { /* 만료되거나 저장소가 손상된 흐름으로 OAuth를 완료하지 않는다. */ }
  return null;
}

/** Slack 승인 페이지·현재 사이트의 callback·state가 정확히 맞을 때만 브라우저를 보낸다. */
export function trustedSlackAuthorize(started: SlackOAuthStarted, origin: string): boolean {
  try {
    const url = new URL(started.authorize_url);
    if (url.protocol !== "https:" || url.hostname !== "slack.com" || url.port || url.username || url.password
      || url.pathname !== "/oauth/v2/authorize" || url.hash) return false;
    const query = url.searchParams;
    if (["client_id", "redirect_uri", "scope", "state"].some(key => query.getAll(key).length !== 1)) return false;
    // 공식 Slack SDK는 봇 전용 설치에도 빈 user_scope를 붙인다. 실제 사용자 권한과 중복 값은 계속 거절한다.
    const userScopes = query.getAll("user_scope");
    if (userScopes.length > 1 || userScopes.some(value => value !== "")) return false;
    if ([...query.keys()].some(key => !["client_id", "redirect_uri", "scope", "state", "team", "user_scope"].includes(key))) return false;
    return query.get("state") === started.state && /^[0-9]+\.[0-9]+$/.test(query.get("client_id") ?? "")
      && slackRedirectMatches(query.get("redirect_uri"), origin);
  } catch { return false; }
}

/** 중복·변조 매개변수를 거절하고 이 탭의 state와 일치하는 callback만 받는다. */
export function slackCallback(query: URLSearchParams, flow: SlackOAuthFlow | null): { code?: string; error?: string } | null {
  if (!flow || query.getAll("state").length !== 1 || query.get("state") !== flow.state
    || query.getAll("code").length > 1 || query.getAll("error").length > 1) return null;
  if (query.has("error")) return query.has("code") ? null : { error: "access_denied" };
  const code = query.get("code");
  return code && /^[A-Za-z0-9._-]{1,2048}$/.test(code) ? { code } : null;
}

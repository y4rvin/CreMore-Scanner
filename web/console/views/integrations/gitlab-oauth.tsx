"use client";

/* GitLab로 연결(OAuth 앱): 연결 창의 Redirect URI·단추와 GitLab이 돌려보내는 페이지(/gitlab/oauth). 승인 UI는 작은 창에, 연결 설정
   세션과 다음 단계는 연결 창에 둔다. 코드는 서버(작업자)가 교환하고, 토큰·코드·Secret은 sessionStorage에 넣지 않는다.
   콘솔은 Cross-Origin-Opener-Policy: same-origin이라 GitLab을 다녀온 작은 창은 연결 창과 끊긴다(window.opener 없음·popup.closed 참).
   그래서 결과는 같은 출처의 BroadcastChannel로 알린다. */
import { useEffect, useRef, useState } from "react";
import { type Locale, LocaleContext } from "@/components/locale";
import { copyText } from "@/console/clipboard";
import { reasonText, send } from "@/console/data";
import { useToast } from "@/console/layer";
import { Logo } from "@/console/logos";
import { useL } from "@/console/use-language";
import { detailText, onboardingText, type Method } from "@/console/views/integrations/model";
import { GITLAB_OAUTH_PENDING_STORAGE_KEY, LOCALE_STORAGE_KEY } from "@/lib/client-config";
import { DashboardAPIError } from "@/lib/dashboard-api";

const GITLAB_RETURN_PATH = "/gitlab/oauth";
const GITLAB_OAUTH_CHANNEL = "cremore.gitlab.oauth";
/** 같은 창으로 다녀왔으면 연동 화면이 이 흐름의 세션을 이어 간다(providers.ts gitlab appSetup.resume) */
const GITLAB_SERVICE_PATH = "/?view=sources&connect=gitlab";
const SESSIONS = "onboarding-sessions";
type GitLabOAuthFlow = { session_id: string; browser_key: string; revision: number; state: string; expires_at: string; mode: "popup" | "tab" };
type Session = { id: string; revision: number; state: string; error?: string | null; provider?: string; edition?: string };

/** 저장된 흐름의 모양과 수명을 검사한다(만료됐거나 손상된 흐름으로 승인을 마치지 않는다). */
function pendingGitLabFlow(raw: string | null, now = Date.now()): GitLabOAuthFlow | null {
  try {
    const flow = JSON.parse(raw ?? "null");
    if (flow && typeof flow.session_id === "string" && /^[0-9a-f-]{36}$/.test(flow.session_id)
      && typeof flow.browser_key === "string" && /^[A-Za-z0-9_-]{43,128}$/.test(flow.browser_key)
      && Number.isInteger(flow.revision) && typeof flow.state === "string" && /^[A-Za-z0-9_-]{43}$/.test(flow.state)
      && typeof flow.expires_at === "string" && Date.parse(flow.expires_at) > now && ["popup", "tab"].includes(flow.mode)) {
      return { session_id: flow.session_id, browser_key: flow.browser_key, revision: flow.revision, state: flow.state,
        expires_at: flow.expires_at, mode: flow.mode };
    }
  } catch { /* 아래에서 거절 */ }
  return null;
}

/**
 * 서버가 준 승인 주소가 연결 창에 적은 그 GitLab의 /oauth/authorize이고, 이 콘솔의 돌아오는 주소·이 흐름의 state·범위 read_api·PKCE S256인지
 *
 * @param authorize 서버가 준 authorize_url
 * @param host 그 GitLab 주소(scheme 없이 — gitlab.com, gitlab.example.com:8443, example.com/gitlab)
 */
function trustedGitLabAuthorize(authorize: string, origin: string, state: string, host: string): boolean {
  try {
    const url = new URL(authorize);
    if (!["https:", "http:"].includes(url.protocol) || url.username || url.password || url.hash
      || url.host + url.pathname !== host.replace(/\/+$/, "") + "/oauth/authorize") return false;
    const query = url.searchParams, keys = ["client_id", "redirect_uri", "response_type", "state", "scope", "code_challenge", "code_challenge_method"];
    if ([...query.keys()].length !== keys.length || keys.some(key => query.getAll(key).length !== 1)) return false;
    return query.get("state") === state && query.get("redirect_uri") === origin + GITLAB_RETURN_PATH && query.get("response_type") === "code"
      && query.get("scope") === "read_api" && query.get("code_challenge_method") === "S256" && /^[A-Za-z0-9_-]{43}$/.test(query.get("code_challenge") ?? "");
  } catch { return false; }
}

/** 이 탭의 state와 맞는 돌아옴만 받는다(중복·변조 매개변수 거절). GitLab이 거절했으면 error */
function gitlabCallback(query: URLSearchParams, flow: GitLabOAuthFlow | null): { code?: string; error?: string } | null {
  if (!flow || query.getAll("state").length !== 1 || query.get("state") !== flow.state
    || query.getAll("code").length > 1 || query.getAll("error").length > 1) return null;
  if (query.has("error")) return query.has("code") ? null : { error: "access_denied" };
  const code = query.get("code");
  return code && /^[\x21-\x7e]{1,512}$/.test(code) ? { code } : null;
}

/** 이 세션의 결과만 받는다(같은 출처의 채널 — 다른 출처는 그 채널에 닿지 못한다) */
function gitlabResult(data: unknown, session: string | null): { ok: boolean; code?: string } | null {
  const value = data as { session_id?: unknown; ok?: unknown; code?: unknown } | null;
  return session && value && value.session_id === session && typeof value.ok === "boolean"
    ? { ok: value.ok, ...(typeof value.code === "string" && /^[A-Z][A-Z0-9_]{0,95}$/.test(value.code) ? { code: value.code } : {}) } : null;
}

function keep(flow: GitLabOAuthFlow, popup: Window | null) {
  const raw = JSON.stringify(flow);
  try {
    sessionStorage.setItem(GITLAB_OAUTH_PENDING_STORAGE_KEY, raw);
    if (popup) popup.sessionStorage.setItem(GITLAB_OAUTH_PENDING_STORAGE_KEY, raw);
  } catch { throw Error("GITLAB_OAUTH_STATE_INVALID"); }
}

/**
 * 연결 창의 OAuth 앱 칸: Redirect URI(복사), 묶임 안내, "GitLab로 연결". 누르면 빈 작은 창을 먼저 열고(차단 방지) 세션을 만들어
 * oauth-start의 승인 주소로 보낸다. 돌아오는 페이지가 결과를 알리면 onDone — 연결 창이 세션을 다시 읽어 이어 간다
 */
export function GitLabOAuthConnect({ method, disabled, prepare, onDone }: {
  method: Method; disabled: boolean;
  /** 세션을 준비하고 승인 주소를 받는다(host = 세션이 가리키는 GitLab 주소) */
  prepare: () => Promise<{ flow: Omit<GitLabOAuthFlow, "mode">; authorize_url: string; host: string }>;
  onDone: (code?: string) => void;
}) {
  const L = useL();
  const toast = useToast();
  const [waiting, setWaiting] = useState(false);
  const [blocked, setBlocked] = useState(false);
  const owned = useRef<{ session: string | null; busy: boolean }>({ session: null, busy: false });
  const done = useRef(onDone);
  done.current = onDone;
  const redirect = method.oauth?.redirect_uri ?? "";

  useEffect(() => {
    const current = owned.current;
    const channel = new BroadcastChannel(GITLAB_OAUTH_CHANNEL);
    channel.onmessage = event => {
      const result = gitlabResult(event.data, current.session);
      if (!result) return;
      current.session = null;
      setWaiting(false);
      try { sessionStorage.removeItem(GITLAB_OAUTH_PENDING_STORAGE_KEY); } catch { /* 서버의 결과에 영향 없음 */ }
      done.current(result.ok ? undefined : result.code);
    };
    return () => { channel.close(); current.session = null; };
  }, []);

  async function connect(mode: "popup" | "tab") {
    const current = owned.current;
    if (current.busy) return;
    setBlocked(false);
    // 사용자 클릭 안에서 먼저 연다. 요청 뒤에 열면 브라우저가 막을 수 있다
    const popup = mode === "popup" ? window.open("about:blank", "_blank", "popup,width=760,height=820") : null;
    if (mode === "popup" && !popup) { setBlocked(true); return; }
    current.busy = true;
    try {
      const { flow, authorize_url, host } = await prepare();
      if (!trustedGitLabAuthorize(authorize_url, window.location.origin, flow.state, host)) throw Error("GITLAB_OAUTH_STATE_INVALID");
      keep({ ...flow, mode }, popup);
      current.session = flow.session_id;
      setWaiting(true);
      if (popup) popup.location.replace(authorize_url);
      else window.location.assign(authorize_url);
    } catch (reason) {
      current.session = null;
      popup?.close();
      setWaiting(false);
      done.current(reason instanceof Error ? reason.message.split(/[\s:]/, 1)[0] : undefined);
    } finally { current.busy = false; }
  }

  return <div className="ig-section">
    <div className="field"><span className="subtle">{L("Redirect URI", "Redirect URI")}</span> <code>{redirect}</code>{" "}
      <button type="button" className="link-btn" onClick={() => void copyText(redirect).then(() => toast(L("복사했습니다.", "Copied.")),
        () => toast(L("복사하지 못했습니다. 직접 복사하세요.", "Could not copy. Copy it by hand."), "bad"))}>{L("복사", "Copy")}</button></div>
    <p className="meta">{L("승인한 GitLab 계정에 묶입니다. 그 계정이 없어지면 다시 연결합니다.", "Tied to the GitLab account that approved it. Reconnect if that account goes away.")}</p>
    {blocked ? <p role="alert" className="set-warn">{L("GitLab 승인 창이 막혔습니다. 이 사이트의 팝업을 허용하거나 아래에서 현재 탭으로 계속하세요.",
      "The GitLab approval window was blocked. Allow popups for this site or continue in this tab below.")}</p> : null}
    {waiting ? <p className="meta" role="status">{L("GitLab 승인 창에서 승인을 마치세요. 창을 닫았으면 다시 누르세요.",
      "Finish the approval in the GitLab window. If you closed it, press the button again.")}</p> : null}
    <button type="button" className="primary-btn" disabled={disabled} onClick={() => void connect("popup")}>{L("GitLab로 연결", "Connect with GitLab")}</button>
    {blocked ? <> <button type="button" className="ghost-btn" disabled={disabled} onClick={() => void connect("tab")}>{L("현재 탭에서 계속", "Continue in this tab")}</button></> : null}
  </div>;
}

/** 세션의 오류 코드를 화면 말로(연결 창과 같은 표) */
type Say = ReturnType<typeof useL>;
function codeText(code: string, L: Say): string {
  return onboardingText(code, [], L) ?? detailText(code, L);
}

/** GitLab에서 돌아온 code는 바로 주소에서 지우고 oauth-complete로 넘긴다(교환·인증 결과는 연결 창이 세션을 읽어 보인다) */
function GitLabOAuthReturn() {
  const L = useL();
  const once = useRef(false);
  // 문구는 그릴 때 고른다(돌아온 직후에는 콘솔 언어를 아직 읽지 않았다)
  const [error, setError] = useState<((say: Say) => string) | null>(null);
  const [done, setDone] = useState(false);
  const [tab, setTab] = useState(true);
  useEffect(() => {
    if (once.current) return;
    once.current = true;
    const query = new URLSearchParams(window.location.search);
    window.history.replaceState(null, "", GITLAB_RETURN_PATH);
    let flow: GitLabOAuthFlow | null = null;
    try { flow = pendingGitLabFlow(sessionStorage.getItem(GITLAB_OAUTH_PENDING_STORAGE_KEY)); } catch { /* 아래에서 실패로 */ }
    setTab(flow?.mode !== "popup");
    function notify(ok: boolean, code?: string) {
      if (!flow) return;
      const channel = new BroadcastChannel(GITLAB_OAUTH_CHANNEL);
      channel.postMessage({ session_id: flow.session_id, ok, ...(code ? { code } : {}) });
      channel.close();
      if (flow.mode !== "popup") return;  // 같은 창: 연동 화면이 이 흐름으로 세션을 이어 간다(resume)
      try { sessionStorage.removeItem(GITLAB_OAUTH_PENDING_STORAGE_KEY); } catch { /* 닫히는 창 */ }
      if (ok) window.setTimeout(() => window.close(), 1000);
    }
    const callback = gitlabCallback(query, flow);
    if (!flow || !callback) {
      setError(() => (say: Say) => codeText("GITLAB_OAUTH_STATE_INVALID", say));
      notify(false, "GITLAB_OAUTH_STATE_INVALID");
      return;
    }
    if (callback.error) {
      setError(() => (say: Say) => say("GitLab에서 승인을 거절했습니다.", "The request was declined in GitLab."));
      notify(false);
      return;
    }
    const pending = flow;
    // 교환은 작업자가 한다(격리 설치는 수집기 역할). 그 결과는 연결 창이 세션을 읽어 보인다 — 여기서 따로 기다리지 않는다
    send<Session>(`${SESSIONS}/${pending.session_id}/oauth-complete`, "POST", {
      browser_key: pending.browser_key, expected_revision: pending.revision, code: callback.code, state: pending.state }).then(() => {
      setDone(true);
      notify(true);
    }).catch(reason => {
      setError(() => (say: Say) => reason instanceof DashboardAPIError ? reasonText(reason, say) : say("서버에 연결하지 못했습니다.", "Could not reach the server."));
      notify(false, reason instanceof Error ? reason.message.split(/[\s:]/, 1)[0] : undefined);
    });
    // 같은 돌아옴을 StrictMode나 언어 변경으로 두 번 넘기지 않는다
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return <main className="gh-return"><div className="gh-return-card"><Logo id="gitlab" size={40} />
    <h1>{error ? L("GitLab 연결 실패", "GitLab connection failed") : done ? L("GitLab에서 승인했습니다", "Approved in GitLab") : L("GitLab 연결 중", "Connecting to GitLab")}</h1>
    {error ? <p className="gh-return-bad" role="alert">{error(L)}</p> : null}
    {error || (done && tab) ? <a className="ghost-btn" href={GITLAB_SERVICE_PATH}>{L("연동 화면으로", "Back to Integrations")}</a> : null}
  </div></main>;
}

/** 콘솔에서 고른 언어로 돌아오는 페이지를 보인다(없으면 브라우저 언어). */
export function GitLabOAuthPage() {
  // 고른 언어를 읽기 전에는 그리지 않는다 — 아래 화면은 첫 효과에서 문구를 만들어 두므로, 기본 언어로 먼저 그리면 그 문구가 고른 언어로 바뀌지 않는다
  const [locale, setLocale] = useState<Locale>();
  useEffect(() => {
    let value: Locale = "ko";
    try {
      const saved = localStorage.getItem(LOCALE_STORAGE_KEY);
      value = saved === "ko" || saved === "en" ? saved : navigator.language.toLowerCase().startsWith("ko") ? "ko" : "en";
    } catch { /* 기본 언어 */ }
    setLocale(value);
  }, []);
  return locale ? <LocaleContext.Provider value={locale}><GitLabOAuthReturn /></LocaleContext.Provider> : null;
}

/** 같은 탭으로 다녀왔을 때 연결 창이 그 세션을 이어 간다(GitHub App 만들기의 이어 가기와 같은 자리 — providers.ts appSetup) */
export const gitlabOAuthResume = {
  async resume<T extends { provider?: string }>() {
    const flow = pendingGitLabFlow(sessionStorage.getItem(GITLAB_OAUTH_PENDING_STORAGE_KEY), 0);
    if (!flow || flow.mode !== "tab") return undefined;
    const session = await send<T>(`${SESSIONS}/${flow.session_id}/read`, "POST", { browser_key: flow.browser_key });
    if (session.provider !== "gitlab") throw Error("GITLAB_OAUTH_STATE_INVALID");
    return { session, browser_key: flow.browser_key };
  },
  consume: () => sessionStorage.removeItem(GITLAB_OAUTH_PENDING_STORAGE_KEY),
};

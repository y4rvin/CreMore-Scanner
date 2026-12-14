"use client";

/* GitHub.com·Enterprise Server 조직 App의 매니페스트를 보내고 GitHub가 돌려보내는 화면
 *
 * 1. 연동 화면이 이 탭(sessionStorage)에 흐름(state·브라우저 키)을 두고 manifest를 조직의 GitHub "새 GitHub App" 페이지로 보낸다
 * 2. GitHub가 App을 만들고 code·state를 붙여 이 페이지로 돌려보내면 API가 code를 바꾸고(App 키는 이 브라우저를 거치지 않는다)
 *    그 App으로 연결 설정 세션을 만든다
 * 3. 관리자가 App을 조직에 설치하고 연동 화면에서 그 세션을 이어 간다(세션 ID·브라우저 키는 이 탭에 남긴다) */

import { useEffect, useRef, useState } from "react";

import { type Locale, LocaleContext } from "@/components/locale";
import { send } from "@/console/data";
import { Logo } from "@/console/logos";
import { useL } from "@/console/use-language";
import { GITHUB_APP_PENDING_STORAGE_KEY, GITHUB_APP_SESSION_STORAGE_KEY, LOCALE_STORAGE_KEY } from "@/lib/client-config";

/** GitHub가 돌려보내는 이 페이지의 경로(manifest의 redirect_url) */
const RETURN_PATH = "/github/app";
const SERVICE_PATH = "/?view=sources&connect=github";

const CODES: Record<string, [string, string]> = {
  GITHUB_APP_STATE_INVALID: ["이 브라우저에서 시작한 App 만들기가 아닙니다. 연동 화면에서 다시 시작하세요.", "This App creation did not start in this browser. Start again from the integration screen."],
  GITHUB_APP_MANIFEST_EXPIRED: ["App 만들기가 만료됐거나 이미 쓰였습니다. 연동 화면에서 다시 시작하세요(GitHub에 만든 App은 그 조직 설정에서 지우세요).", "This App creation expired or was already used. Start again from the integration screen (delete the App GitHub made in the organization settings)."],
  GITHUB_MANIFEST_CODE_EXPIRED: ["GitHub가 준 코드가 만료됐습니다(한 시간). 연동 화면에서 다시 시작하세요.", "The code from GitHub expired (one hour). Start again from the integration screen."],
  GITHUB_MANIFEST_CODE_INVALID: ["GitHub가 준 코드의 모양이 맞지 않습니다. 연동 화면에서 다시 시작하세요.", "The code from GitHub is malformed. Start again from the integration screen."],
  GITHUB_MANIFEST_REFUSED: ["GitHub가 App 만들기를 거절했습니다. 조직 설정 › Developer settings › GitHub Apps에서 확인한 뒤 다시 시작하세요.", "GitHub refused to create the App. Check Organization settings › Developer settings › GitHub Apps and start again."],
  GITHUB_APP_CREATED_ON_ANOTHER_ACCOUNT: ["App이 연결할 조직이 아닌 곳에 만들어졌습니다. 그 App은 GitHub에서 지우고, 연결할 조직에서 다시 시작하세요.", "The App was created outside the organization to connect. Delete it on GitHub and start again from that organization."],
  GITHUB_APP_UNAVAILABLE: ["GitHub에 연결하지 못했습니다. 잠시 뒤 연동 화면에서 다시 시작하세요.", "GitHub could not be reached. Start again from the integration screen shortly."],
};

type Pending = { state: string; browser_key: string; expires_at?: string; form_url?: string; manifest?: Record<string, unknown>;
  edition?: string; host?: string; organization?: string };
type Converted = { session: { id: string }; install_url: string; app: { slug: string; name: string } };

function message(error: unknown, L: ReturnType<typeof useL>): string {
  const code = error instanceof Error ? error.message.split(/[\s:]/, 1)[0] : "";
  return CODES[code] ? L(...CODES[code]) : L("App을 만들지 못했습니다. 연동 화면에서 다시 시작하세요.", "The App could not be created. Start again from the integration screen.");
}

/** 이 탭에 남은 흐름(state·브라우저 키), 없거나 모양이 틀리면 null */
function pending(raw: string | null): Pending | null {
  try {
    const value = JSON.parse(raw || "null");
    return value && typeof value.state === "string" && typeof value.browser_key === "string" ? value : null;
  } catch { return null; }
}

function GitHubAppReturn() {
  const L = useL();
  const once = useRef(false);
  const [error, setError] = useState("");
  const [made, setMade] = useState<Converted>();
  const [sending, setSending] = useState(false);
  useEffect(() => {
    if (once.current) return;
    once.current = true;
    const query = new URLSearchParams(window.location.search);
    window.history.replaceState(null, "", RETURN_PATH);  // code를 주소창·기록에 남기지 않는다
    let flow: Pending | null = null;
    try { flow = pending(sessionStorage.getItem(GITHUB_APP_PENDING_STORAGE_KEY)); } catch { /* 아래에서 설명 */ }
    const code = query.get("code"), state = query.get("state");
    if (flow && !query.has("code")) {
      try {
        if (!flow.expires_at || !(Date.parse(flow.expires_at) > Date.now())) throw Error("GITHUB_APP_MANIFEST_EXPIRED");
        const destination = new URL(flow.form_url ?? "");
        const expected = flow.edition === "github_com" ? new URL("https://github.com")
          : flow.edition === "enterprise_server" ? new URL(flow.host?.includes("://") ? flow.host : `https://${flow.host}`) : null;
        if (!expected || expected.protocol !== "https:" || expected.username || expected.password
          || destination.origin !== expected.origin || destination.username || destination.password || destination.hash
          || destination.pathname !== `/organizations/${flow.organization}/settings/apps/new`
          || destination.searchParams.get("state") !== flow.state || !flow.manifest || typeof flow.manifest !== "object"
          || Array.isArray(flow.manifest)) throw Error("GITHUB_APP_STATE_INVALID");
        const form = document.createElement("form");
        form.method = "POST";
        form.action = destination.href;
        const input = document.createElement("input");
        input.type = "hidden";
        input.name = "manifest";
        input.value = JSON.stringify({ ...flow.manifest, url: window.location.origin, redirect_url: window.location.origin + RETURN_PATH });
        form.append(input);
        document.body.append(form);
        // 새로고침으로 같은 폼을 다시 보내지 않는다. 돌아올 때 필요한 state·브라우저 키만 남긴다.
        sessionStorage.setItem(GITHUB_APP_PENDING_STORAGE_KEY, JSON.stringify({ state: flow.state, browser_key: flow.browser_key }));
        setSending(true);
        form.submit();
      } catch (reason) { setError(message(reason, L)); }
      return;
    }
    if (!flow || !code || state !== flow.state) { setError(message(Error("GITHUB_APP_STATE_INVALID"), L)); return; }
    send<Converted>("github/app-manifest/convert", "POST", { state, code, browser_key: flow.browser_key })
      .then(result => {
        try {
          sessionStorage.removeItem(GITHUB_APP_PENDING_STORAGE_KEY);
          sessionStorage.setItem(GITHUB_APP_SESSION_STORAGE_KEY, JSON.stringify({ session_id: result.session.id, browser_key: flow!.browser_key }));
        } catch { /* 저장소 실패가 만든 App을 실패로 바꾸지 않는다 */ }
        setMade(result);
      }).catch(reason => setError(message(reason, L)));
    // 같은 code를 StrictMode나 언어 변경으로 두 번 바꾸지 않는다
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  return <main className="gh-return"><div className="gh-return-card"><Logo id="github" size={40} /><h1>{L("GitHub App 만들기", "Create the GitHub App")}</h1>
    {error ? <><p className="gh-return-bad" role="alert">{error}</p><a className="ghost-btn" href={SERVICE_PATH}>{L("연동 화면으로", "Back to the integration")}</a></>
      : made ? <><p role="status">{L(`‘${made.app.name}’ App을 만들었습니다. 조직에 설치한 뒤 연동 화면에서 계속하세요.`, `The ‘${made.app.name}’ App was created. Install it on the organization, then continue in the integration screen.`)}</p>
        <a className="primary-btn" href={made.install_url} target="_blank" rel="noopener noreferrer">{L("조직에 App 설치", "Install the App on the organization")}</a>
        <a className="ghost-btn" href={SERVICE_PATH}>{L("연동 화면에서 계속", "Continue in the integration screen")}</a></>
        : <p role="status">{sending ? L("GitHub로 이동하고 있습니다…", "Opening GitHub…")
          : L("GitHub가 만든 App을 확인하고 있습니다…", "Checking the App GitHub created…")}</p>}</div></main>;
}

/** 콘솔에서 선택한 언어로 돌아온 결과를 보인다 */
export function GitHubAppPage() {
  // 고른 언어를 읽기 전에는 그리지 않는다 — 아래 화면은 첫 효과에서 문구를 만들어 두므로, 기본 언어로 먼저 그리면 그 문구가 고른 언어로 바뀌지 않는다
  const [locale, setLocale] = useState<Locale>();
  useEffect(() => { let value: Locale = "ko"; try { const saved = localStorage.getItem(LOCALE_STORAGE_KEY); if (saved === "ko" || saved === "en") value = saved; } catch { /* 기본 언어 */ } setLocale(value); }, []);
  return locale ? <LocaleContext.Provider value={locale}><GitHubAppReturn /></LocaleContext.Provider> : null;
}

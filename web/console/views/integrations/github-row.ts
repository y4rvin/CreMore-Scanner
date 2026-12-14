/* 연동 화면(page.tsx)의 GitHub 칸: 연결 행의 조직 수·수집 결과 문구 */

import type { CredentialRecord } from "@/console/records";
import type { Say } from "@/console/text";
import type { ProviderConnection } from "@/console/connection-model";
import { send } from "@/console/data";
import { ssoSessionLink } from "@/console/views/integrations/github-sso";
import type { FieldSpec, Values } from "@/console/views/integrations/model";
import type { SetupChoice } from "@/console/views/integrations/providers";
import { GITHUB_APP_PENDING_STORAGE_KEY, GITHUB_APP_SESSION_STORAGE_KEY } from "@/lib/client-config";

/** 조직 App 만들기의 시작·복귀와 기존 인증 칸 연결. 공유 연결 창은 이 동작만 부른다. */
export const githubAppSetup = {
  async resume<T extends { provider?: string; edition?: string }>() {
    const raw = sessionStorage.getItem(GITHUB_APP_SESSION_STORAGE_KEY);
    if (!raw) return undefined;
    const value = JSON.parse(raw);
    if (typeof value?.session_id !== "string" || typeof value?.browser_key !== "string") throw Error("GITHUB_APP_STATE_INVALID");
    const session = await send<T>(`onboarding-sessions/${value.session_id}/read`, "POST", { browser_key: value.browser_key });
    if (session.provider !== "github" || !["github_com", "enterprise_server"].includes(session.edition ?? "")) throw Error("GITHUB_APP_STATE_INVALID");
    return { session, browser_key: value.browser_key as string };
  },
  consume: () => sessionStorage.removeItem(GITHUB_APP_SESSION_STORAGE_KEY),
  context: (fields: FieldSpec[], resumed?: Record<string, unknown>, credential?: Record<string, string>, existing?: ProviderConnection) => fields.map(field => field.name === "organization"
    ? { ...field, hidden: true } : field.name === "enterprise"
      ? { ...field, required: !resumed?.organization && !credential?.token && existing?.auth_method !== "fine_grained_pat",
          hidden: Boolean(resumed?.organization || credential?.token || existing?.auth_method === "fine_grained_pat") } : field),
  async start(edition: string, values: Values, features: string[], choices: Record<string, Record<string, boolean>>, browser: string) {
    const organization = String(values.organization ?? "").trim(), host = String(values.host ?? "").trim();
    const result = await send<{ state: string; expires_at: string; form_url: string; manifest: Record<string, unknown> }>(
      "github/app-manifest/start", "POST", { browser_key: browser, edition, organization,
        ...(edition === "enterprise_server" ? { host } : {}), features, feature_options: choices });
    sessionStorage.setItem(GITHUB_APP_PENDING_STORAGE_KEY, JSON.stringify({ ...result, browser_key: browser,
      edition, host: edition === "enterprise_server" ? host : "", organization }));
    window.location.assign("/github/app");
  },
};

/** 저장된 감사 계획을 기존 연결의 기능 선택으로 복원한다. */
export const githubAuditFeatures = (c: Pick<ProviderConnection, "plans" | "feature_enabled" | "credential">) =>
  c.plans.inventory && c.feature_enabled?.inventory !== false
    && (c.plans.inventory.audit_with_owner_token === true || c.credential.roles.includes("audit_token")) ? ["audit"] : [];

const APP_FIELDS = ["app_id", "private_key"], PAT_FIELDS = ["token"];
// SAML SSO가 있는 판(GitHub.com 조직 판 — Free·Team — 에는 없고, Server는 서버 자체 로그인이다)
const SSO_EDITIONS = ["enterprise_cloud", "dedicated"];

// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens — Fine-grained token 만들기
// (프로필 사진 › Settings › Developer settings › Personal access tokens › Fine-grained tokens › Generate new token, Resource owner·Repository access,
// 조직이 승인을 요구하면 승인 전에는 공개 자원만). 문서가 템플릿 주소의 바탕으로 주는 https://github.com/settings/personal-access-tokens/new 는
// github.com 판에만 연다(GHE.com·Server 주소는 문서에 없다).
// https://docs.github.com/en/enterprise-cloud@latest/authentication/authenticating-with-single-sign-on/authorizing-a-personal-access-token-for-use-with-single-sign-on
// — 세분 PAT는 만들 때 SSO 승인, classic PAT는 토큰 옆 Configure SSO › Authorize(안 보이면 IdP로 한 번 로그인)
function myAccountSteps(L: Say, edition: string, context: Values, chosen: SetupChoice) {
  const actions = chosen.options.exposure?.actions_logs !== false;
  return [
    { text: L("Fine-grained token 만들기", "Create a fine-grained token"), paths: [
      { path: L("오른쪽 위 프로필 사진 › Settings › Developer settings › Personal access tokens › Fine-grained tokens › Generate new token",
        "Profile picture (upper right) › Settings › Developer settings › Personal access tokens › Fine-grained tokens › Generate new token"),
      open: ["github_com", "enterprise_cloud"].includes(edition) ? "https://github.com/settings/personal-access-tokens/new" : undefined },
      { label: L("고를 것", "Choose"), path: L("Resource owner: 그 조직 · Repository access: 검사할 저장소", "Resource owner: the organization · Repository access: the repositories to scan") }],
      chips: [{ id: "contents", text: "Contents: read" }, ...(actions ? [{ id: "actions", text: "Actions: read" }] : [])],
      note: L("조직이 세분 PAT 승인을 요구하면 조직 소유자가 승인한 뒤에 쓸 수 있습니다.", "If the organization requires approval for fine-grained tokens, the token works after an organization owner approves it.") },
    ...(SSO_EDITIONS.includes(edition) ? [{ text: L("SSO 조직이면 먼저 IdP로 로그인", "For SSO organizations, sign in with your IdP first"),
      paths: [{ path: L("그 조직에 IdP로 한 번 로그인한 뒤 토큰을 만듭니다 — 만들 때 그 조직의 SSO 승인을 받습니다",
        "Sign in to the organization once with your IdP, then create the token — it is authorized for SSO when you create it"),
      open: edition === "enterprise_cloud" ? ssoSessionLink({ organization: context.organization }) : undefined }] }] : []),
  ];
}

// https://docs.github.com/en/enterprise-cloud@latest/apps/using-github-apps/saml-and-github-apps — SSO 조직에 App을 설치하기 전에 IdP로
// SAML 세션을 연다(https://github.com/orgs/<조직>/sso, 엔터프라이즈가 SSO를 관리하면 https://github.com/enterprises/<엔터프라이즈>/sso — github.com만 문서에 있다)
function installSso(L: Say, edition: string, context: Values) {
  const open = edition === "enterprise_cloud" ? ssoSessionLink(context) : undefined;
  return { label: L("SSO 조직이면 먼저", "SSO organizations first"), path: open ? L(`IdP로 SSO 세션 열기 — ${open}`, `Open an SSO session with your IdP — ${open}`)
    : L("IdP로 그 조직의 SSO 세션 열기", "Open an SSO session for the organization with your IdP"), open };
}

// https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app — 조직 GitHub App을 만드는 곳,
// https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens — Personal access token (classic)
export const githubCredentialSteps = {
  // 노출 탐지만 고르면 갈래 "내 계정(세분 PAT) | 수집 App"(처음은 내 계정), 목록 가져오기·감사를 고르면 수집 App뿐(관리자 권한이 필요하다)
  collect_app: (L: Say, edition: string, context: Values, chosen: SetupChoice) => {
    const appSteps = edition === "enterprise_server"
      ? [{ text: L("조직 GitHub App 만들기", "Create an organization GitHub App"), note: L("위 단추로 만들거나 기존 App ID·개인 키 넣기", "With the button above, or enter an existing App ID and private key") }, "permissions" as const]
      : edition === "github_com"
      ? [{ text: L("GitHub App 만들기", "Create a GitHub App"), at: L("오른쪽 위 프로필 사진 › Your organizations › 그 조직의 Settings › Developer settings › GitHub Apps › New GitHub App",
        "Profile picture (upper right) › Your organizations › the organization's Settings › Developer settings › GitHub Apps › New GitHub App") },
        "permissions" as const, { text: L("그 조직에 설치", "Install it on that organization") }]
      : ["permissions" as const, { text: L("엔터프라이즈와 수집할 조직에 설치", "Install on the enterprise and the organizations to collect"),
        paths: [{ path: L("엔터프라이즈 설정 › GitHub Apps", "Enterprise settings › GitHub Apps") }, ...(SSO_EDITIONS.includes(edition) ? [installSso(L, edition, context)] : [])] }];
    const app = { title: L("수집 App 연결", "Connect the collection App"), steps: appSteps, createApp: ["github_com", "enterprise_server"].includes(edition) ? {
      label: L("GitHub에서 App 만들기", "Create the App on GitHub"),
      field: "organization", required: edition === "enterprise_server" ? ["organization", "host"] : ["organization"],
    } : undefined };
    if (chosen.method) return { ...app, fields: chosen.method === "fine_grained_pat" ? PAT_FIELDS : APP_FIELDS };
    if (chosen.features.length !== 1 || chosen.features[0] !== "exposure") return { ...app, fields: APP_FIELDS };
    const mine = chosen.way !== "1";
    return { title: mine ? L("내 계정 세분 PAT 입력", "Enter a fine-grained token from your account") : app.title,
      createApp: mine ? undefined : app.createApp, paste: mine ? L("만든 토큰을 아래 칸에 붙여 넣기", "Paste the token into the field below") : undefined,
      waysLabel: L("연결 방법", "How to connect"), ways: [
        { label: L("내 계정", "My account"), fields: PAT_FIELDS, steps: myAccountSteps(L, edition, context, chosen),
          note: L("회사를 떠나거나 자리를 옮겨 계정이 막히면 수집이 멈춥니다.", "Collection stops if your account is blocked after you leave or move.") },
        { label: L("수집 App", "Collection App"), fields: APP_FIELDS, steps: appSteps }] };
  },
  admin_pat: (L: Say, edition: string) => ({ title: edition === "enterprise_server"
    ? L("사이트 관리자 classic PAT 입력", "Enter a site administrator classic PAT")
    : L("엔터프라이즈 관리자 classic PAT 입력", "Enter an enterprise administrator classic PAT"), steps: [
    { text: L("Personal access token (classic) 만들기", "Create a personal access token (classic)"),
      // 문서의 순서 그대로(Generate new token › Generate new token (classic)). 문서가 고정 주소를 주지 않아 열기 링크는 두지 않는다
      at: L("오른쪽 위 프로필 사진 › Settings › Developer settings › Personal access tokens › Tokens (classic) › Generate new token › Generate new token (classic)",
        "Profile picture (upper right) › Settings › Developer settings › Personal access tokens › Tokens (classic) › Generate new token › Generate new token (classic)") },
    ...(SSO_EDITIONS.includes(edition) ? [{ text: L("SSO 조직이면 토큰 승인", "For SSO organizations, authorize the token"),
      at: L("오른쪽 위 프로필 사진 › Settings › Developer settings › Personal access tokens › 그 토큰의 Configure SSO › Authorize",
        "Profile picture (upper right) › Settings › Developer settings › Personal access tokens › the token's Configure SSO › Authorize"),
      note: L("Configure SSO가 안 보이면 IdP로 그 조직에 한 번 로그인", "If Configure SSO is missing, sign in to the organization once with your IdP") }] : []),
    "permissions" as const] }),
};

/** 여러 대상(version 2) 연결이 묶은 조직 수 */
export const githubOrganizations = (c: Pick<ProviderConnection, "target">) => c.target.version === 2 && Array.isArray(c.target.roots)
  ? c.target.roots.filter((root: { target?: Record<string, unknown> }) => Boolean(root.target?.organization)).length : 0;

/**
 * 발급 목록 행의 수집 결과: Enterprise 기본 인벤토리와 조직에서 보완한 기록
 *
 * @param records 자격증명 목록의 행
 * @param n 이 연결이 가져온 자격증명 수
 * @param L 문구 고르기 함수
 * @returns 결과 문구
 */
export function githubInventoryResult(records: CredentialRecord[] | undefined, n: number, L: Say, c?: Pick<ProviderConnection, "target">) {
  // 이 연결이 보는 엔터프라이즈·조직의 기록만 센다(다른 엔터프라이즈 연결의 기록을 같이 세지 않는다)
  const mine = c ? githubTenants(c) : null;
  const own = (records ?? []).filter(r => !mine || (r.issued_sources ?? (r.issued ? [r.issued] : [])).some(source => source.provider === "github"
    && [source.tenant, source.inventory_scope?.id].some(name => typeof name === "string" && mine.has(name.toLowerCase()))));
  const base = own.filter(r => r.issued?.provider === "github" && r.issued.object_id?.startsWith("inventory:")).length;
  const total = mine ? own.filter(r => r.issued).length : n;
  const extra = Math.max(0, total - base);
  return [L(`기본 발급 목록 ${base}건`, `Base inventory ${base}`), L(`추가 수집 ${extra}건`, `Additional records ${extra}`)];
}

/** 연결이 가리키는 엔터프라이즈와 조직 이름(소문자) */
function githubTenants(c: Pick<ProviderConnection, "target">) {
  const roots = Array.isArray(c.target.roots) ? c.target.roots as { target?: Record<string, unknown> }[] : [];
  return new Set([c.target.enterprise, c.target.organization, ...roots.flatMap(root => [root.target?.organization, root.target?.enterprise])]
    .flatMap(name => typeof name === "string" && name ? [name.toLowerCase()] : []));
}

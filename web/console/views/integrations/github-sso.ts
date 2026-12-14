/* GitHub 연결 창의 화면 없는 규칙: 권한 확인이 받은 SSO 승인 주소를 열어도 되는지, 수집 App 설치 전에 여는 SSO 세션 주소,
 * 고른 갈래(내 계정 세분 PAT·수집 App)에 맞는 맥락 칸 */

/** 연결의 GitHub 웹 호스트(github.com, 넣은 GHE.com·Server 주소 — 스킴·끝 /·api. 앞 이름은 뗀다) */
function webHost(host: unknown) {
  const raw = String(host ?? "").trim().toLowerCase().replace(/^https:\/\//, "").replace(/\/+$/, "");
  return !raw || raw === "api.github.com" ? "github.com" : raw.startsWith("api.") && raw.endsWith(".ghe.com") ? raw.slice(4) : raw;
}

/**
 * 권한 확인이 실은 SSO 승인 주소(sso_url)를 링크로 열어도 되는지: 그 연결의 GitHub 웹 호스트의 https 주소만
 *
 * @param url 서버가 준 주소
 * @param host 연결의 서버 주소(없으면 github.com)
 * @returns 열 주소, 아니면 undefined
 * @example approvalLink("https://github.com/orgs/acme/sso?authorization_request=x", "") // 그 주소
 * @example approvalLink("https://evil.example/x", "") // undefined
 */
export function approvalLink(url: unknown, host: unknown): string | undefined {
  if (typeof url !== "string" || url.length > 2048) return undefined;
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" && !parsed.username && !parsed.password && parsed.host === webHost(host) ? url : undefined;
  } catch {
    return undefined;
  }
}

// https://docs.github.com/en/enterprise-cloud@latest/apps/using-github-apps/saml-and-github-apps — 설치 전에 SAML 세션을 여는 주소
// (엔터프라이즈가 SSO를 관리하면 엔터프라이즈 주소). github.com만 문서에 있다
const NAME = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
/**
 * 수집 App을 설치하기 전에 여는 SSO 세션 주소: 넣은 조직 이름이 있으면 조직, 아니면 엔터프라이즈 이름의 주소
 *
 * @param values 연결 창의 맥락 값(organization·enterprise)
 * @returns 주소, 이름이 없으면 undefined
 */
export function ssoSessionLink(values: Record<string, unknown>): string | undefined {
  const organization = String(values.organization ?? "").trim(), enterprise = String(values.enterprise ?? "").trim();
  if (NAME.test(organization)) return `https://github.com/orgs/${organization}/sso`;
  if (NAME.test(enterprise)) return `https://github.com/enterprises/${enterprise}/sso`;
  return undefined;
}

/**
 * 고른 갈래에 맞는 맥락 칸: 내 계정 세분 PAT(App 칸을 숨긴 갈래)는 조직 하나를 받고 엔터프라이즈 이름은 묻지 않는다,
 * 수집 App은 조직을 묻지 않는다(엔터프라이즈 설치에서 찾는다 — 조직 App은 만들기 단추 옆 칸에서 받는다)
 *
 * @param fields 맥락 칸
 * @param hidden 고른 갈래가 숨긴 자격 칸 이름
 * @returns 바꾼 칸
 */
export function contextForWay<T extends { name: string; hidden?: boolean; required?: boolean }>(fields: T[], hidden: Set<string>): T[] {
  const mine = hidden.has("app_id");
  return fields.map(field => field.name === "organization" ? { ...field, hidden: !mine, required: mine }
    : field.name === "enterprise" && mine ? { ...field, hidden: true, required: false } : field);
}

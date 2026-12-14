/* Subversion 연결 확인 단계의 규칙(React 없이): 주소 꼴과 연결 확인의 답으로 보일 계정 칸과 확인 칸 */

import type { Say } from "@/console/text";
import type { FieldSpec, Values } from "@/console/views/integrations/model";

/** 화면이 연결 확인의 답에서 알아챈 것·관리자가 고른 것(창을 닫을 때까지 남는다):
 * login(kerberos·client_cert), proxy·kdc·repositories·ca_file("yes") */
type Learned = Record<string, string>;

/** 주소의 꼴(svn·https·http·svn+ssh·file), 비었으면 "" */
export function schemeOf(context: Values): string {
  const url = String(context.url ?? "").trim().toLowerCase();
  return url.includes("://") ? url.split("://", 1)[0] : "";
}

/**
 * 로그인 방법: 주소 꼴이 정하는 것(file은 계정 없음, svn+ssh는 SSH 키나 SSH 암호)이 먼저, 그다음 알아챈 것·고른 것, 아니면 사용자 이름·암호
 *
 * @example loginOf({ url: "svn+ssh://svn.corp/game" }, {}) // "ssh"
 */
export function loginOf(context: Values, learned: Learned): string {
  const scheme = schemeOf(context);
  if (scheme === "file") return "none";
  if (scheme === "svn+ssh") return "ssh";
  return learned.login || "password";
}

/**
 * 계정 칸을 보일지: 칸의 show가 로그인 방법(프록시 칸은 프록시가 로그인을 요구했을 때), show가 없는 사용자 이름·암호는 암호·클라이언트
 * 인증서 로그인에서(svn+ssh는 사용자 이름만 — SSH 키·SSH 암호 칸은 show가 ssh)
 */
export function shown(field: FieldSpec, context: Values, learned: Learned): boolean {
  const login = loginOf(context, learned);
  if (field.show === "proxy") return learned.proxy === "yes";
  if (field.show) return field.show === login;
  if (login === "none" || login === "kerberos") return false;
  return login !== "ssh" || field.name === "username";
}

/** 연결 확인의 답 코드가 알려 주는 것 */
const SIGNALS: Record<string, Learned> = {
  SVN_WINDOWS_AUTH_ONLY: { login: "kerberos" }, SVN_KERBEROS_KEYTAB_INVALID: { login: "kerberos" },
  SVN_KERBEROS_FAILED: { login: "kerberos", kdc: "yes" }, SVN_KDC_INVALID: { login: "kerberos", kdc: "yes" },
  SVN_PROXY_AUTH_REQUIRED: { proxy: "yes" }, SVN_PROXY_INVALID: { proxy: "yes" },
  SVN_NOT_A_REPOSITORY: { repositories: "yes" }, SVN_REPOSITORY_NAME_INVALID: { repositories: "yes" },
  SVN_TLS_UNTRUSTED: { ca_file: "yes" }, SVN_CA_INVALID: { ca_file: "yes" },
  SVN_CLIENT_CERT_INVALID: { login: "client_cert" },
};

/**
 * 답 코드(연결 확인의 detail 또는 요청 오류의 첫 낱말)로 알아챈 것을 더한다
 *
 * @example learn("SVN_WINDOWS_AUTH_ONLY", {}) // { login: "kerberos" }
 */
export function learn(code: string, learned: Learned): Learned {
  const head = code.split(/\s/, 1)[0].split(":", 1)[0];
  return SIGNALS[head] ? { ...learned, ...SIGNALS[head] } : learned;
}

/**
 * 연결 확인 거절 문구를 주소에 맞게: 로그인 실패(SVN_AUTH_FAILED)는 https 서버에만 '클라이언트 인증서로 로그인' 안내를 붙인다(그 단추가
 * https에만 있다)
 *
 * @returns 주소에 맞춘 문구, 공용 문구를 쓸 것이면 null
 * @example signInMessage("SVN_AUTH_FAILED", { url: "svn://svn.corp/game" }, L) // null
 */
export function signInMessage(code: string, context: Values, L: Say): string | null {
  return code === "SVN_AUTH_FAILED" && schemeOf(context) === "https"
    ? L("로그인하지 못했습니다. 사용자 이름과 암호를 확인하세요. 서버가 클라이언트 인증서를 요구하면 '클라이언트 인증서로 로그인'을 누르세요.",
      "Could not sign in. Check the user name and password. If the server requires a client certificate, choose 'Sign in with a client certificate'.")
    : null;
}

const ADDRESS_USER = /^(\s*svn\+ssh:\/\/)([^@/\s]+)@/i;

/**
 * svn+ssh 주소의 계정(`svn+ssh://계정@호스트/…`), 없으면 ""
 *
 * @example addressUser({ url: "svn+ssh://svc@svn.corp/game" }) // "svc"
 */
function addressUser(context: Values): string {
  const found = ADDRESS_USER.exec(String(context.url ?? ""));
  if (!found) return "";
  try { return decodeURIComponent(found[2]); } catch { return found[2]; }
}

/** 주소를 바꿀 때: 주소의 계정으로 사용자 이름 칸을 채운다(칸이 비었거나 앞 주소의 계정 그대로일 때만) */
export function fillFromAddress(next: Values, before: Values, credential: Record<string, string>) {
  const user = addressUser(next);
  const current = credential.username ?? "";
  return user && user !== current && (!current || current === addressUser(before)) ? { username: user } : undefined;
}

/**
 * 보낼 값: 주소에서 계정을 떼고(저장하는 주소에는 사용자 정보가 없다) 사용자 이름은 그 계정. 보내지 않고 알릴 한 줄: 칸에 다른
 * 이름이 있을 때, svn+ssh인데 SSH 키도 SSH 암호도 없을 때
 */
export function prepareSignIn(context: Values, credential: Record<string, string>, L: Say) {
  if (schemeOf(context) === "svn+ssh" && !credential.ssh_key && !credential.ssh_password) {
    return L("svn+ssh 주소는 SSH 키나 SSH 암호로 로그인합니다. 둘 중 하나를 넣으세요.",
      "svn+ssh addresses sign in with an SSH key or an SSH password. Enter one of them.");
  }
  const user = addressUser(context);
  if (!user) return { context, credential };
  const name = (credential.username ?? "").trim();
  if (name && name !== user) {
    return L(`주소의 계정(${user})과 사용자 이름(${name})이 다릅니다. 하나로 맞추세요.`,
      `The address account (${user}) and the user name (${name}) differ. Make them the same.`);
  }
  return { context: { ...context, url: String(context.url).replace(ADDRESS_USER, "$1") }, credential: { ...credential, username: user } };
}

/** SHA-256 지문(16진수 64자)을 두 자리씩 콜론으로 — 관리자가 서버 관리자에게 받은 값과 견주기 쉽게 */
export function colonHex(hex: string): string {
  return (hex.toUpperCase().match(/.{2}/g) ?? []).join(":");
}

/**
 * 올린 회사 CA 파일(바이트의 base64)을 PEM 글로: 이미 PEM이면 그대로, 아니면 DER 인증서 하나로 보고 PEM으로 싼다
 * (Windows 인증서 내보내기의 기본 .cer는 DER이다 — 글자로 읽으면 깨진다)
 *
 * @param base64 파일 바이트의 base64
 * @returns PEM 글(빈 파일이면 "")
 */
export function caPem(base64: string): string {
  const raw = atob(base64);
  if (!raw) return "";
  if (raw.includes("-----BEGIN")) return new TextDecoder().decode(Uint8Array.from(raw, ch => ch.charCodeAt(0)));
  const lines = base64.replace(/\s+/g, "").match(/.{1,64}/g) ?? [];
  return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;
}

/* 로그인 없는 콘솔의 요청 검사(api의 cremore/controller/local_access_middleware.py와 같은 규칙)
 *
 * 로그인이 없으니 콘솔에 닿는 브라우저가 곧 운영자다. 다른 사이트가 그 브라우저를 빌려 요청을 보내지 못하게 한다.
 * 1. Host(proxy.ts가 모든 화면·route 앞에서 본다): 이름만 보고 포트는 보지 않는다. X-Forwarded-Host는 읽지 않는다.
 *    허용 이름은 localhost·127.0.0.1·[::1], 루프백 밖 CREMORE_BIND_ADDRESS, PUBLIC_HOST(비우면 CREMORE_BIND_ADDRESS),
 *    받기 경로(/api/v1/hooks/*)만 HOOK_PUBLIC_HOST. 밖이면 421 REQUEST_HOST_REFUSED
 * 2. 바꾸는 요청(/api/backend route 둘이 본다): Origin이 있으면 null이 아니고 host[:port]가 요청 Host와 같아야, 없으면
 *    Sec-Fetch-Site가 없거나 same-origin(403 CROSS_ORIGIN_REFUSED). Content-Type은 application/json(매개변수는 charset=utf-8만),
 *    배포물 올리기만 application/octet-stream(415 JSON_BODY_REQUIRED)
 * 3. 감사 출발 주소: 브라우저가 보낸 X-Forwarded-For는 버리고 앞단 수(CREMORE_TRUSTED_PROXY_HOPS)만큼 앞단들이 붙인 오른쪽 값만
 *    넘긴다. 0이면 넘기지 않는다 — route에서는 TCP 상대 주소를 얻지 못한다(Next.js가 x-forwarded-for를 브라우저 값이 없을 때만
 *    상대 주소로 채워 둘을 가를 수 없다)
 * 거절 본문은 api와 같은 꼴이다. 이 파일은 next·@/ 모듈을 가져오지 않는다(콘솔 시험이 그대로 불러 본다).
 */

type Env = Record<string, string | undefined>;
type Refusal = { status: number; code: string; details: Record<string, string> };

const LOCAL_NAMES = ["localhost", "127.0.0.1", "[::1]"];
const WRITES = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const HOOK_PREFIX = "/api/v1/hooks/";
const NO_STORE = { "Cache-Control": "no-store" };

/**
 * Host 값(또는 URL의 host[:port])에서 포트를 뗀 이름. 대소문자 무시, IPv6는 대괄호를 포함한 글자 그대로
 *
 * @example hostName("127.0.0.1:9999") // "127.0.0.1"
 * @example hostName("[::1]:8080") // "[::1]"
 */
function hostName(value: string): string {
  const name = value.trim().toLowerCase();
  if (name.startsWith("[")) return name.includes("]") ? name.slice(0, name.indexOf("]") + 1) : name;
  const parts = name.split(":");
  return parts.length === 2 ? parts[0] : name;
}

/** CREMORE_BIND_ADDRESS가 루프백·0.0.0.0·::가 아닌 IP면 Host 이름 모양(IPv6는 대괄호), 아니면 null */
function bindHost(env: Env): string | null {
  const value = (env.CREMORE_BIND_ADDRESS ?? "").trim();
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(value);
  if (v4) {
    const parts = v4.slice(1);
    if (parts.some(part => Number(part) > 255 || (part.length > 1 && part.startsWith("0")))) return null;
    return parts[0] === "127" || value === "0.0.0.0" ? null : value;
  }
  if (!value.includes(":")) return null;
  try {
    const name = new URL(`http://[${value}]`).hostname;
    return name === "[::1]" || name === "[::]" ? null : name;
  } catch { return null; }
}

/**
 * 요청 Host가 이 콘솔이 받는 이름인지
 *
 * @param host Host 머리글 값(없으면 null)
 * @param path 요청 경로(받기 경로만 HOOK_PUBLIC_HOST 이름을 받는다)
 * @param env 환경 변수
 * @returns 허용 이름이면 true
 */
export function hostAllowed(host: string | null, path: string, env: Env): boolean {
  if (!host) return false;
  const name = hostName(host);
  const names = new Set(LOCAL_NAMES);
  for (const value of [bindHost(env) ?? "", env.PUBLIC_HOST ?? ""]) if (value.trim()) names.add(hostName(value));
  if (names.has(name)) return true;
  const hook = (env.HOOK_PUBLIC_HOST ?? "").trim();
  let hookName = "";
  try { hookName = hook ? hostName(hook.includes("://") ? new URL(hook).host : hook) : ""; } catch { hookName = ""; }
  return Boolean(hookName) && name === hookName && path.startsWith(HOOK_PREFIX);
}

/** 바꾸는 요청의 본문 형식이 받는 것인지(배포물 올리기는 application/octet-stream만) */
function bodyTypeAccepted(value: string | null, artifact: boolean): boolean {
  if (!value) return false;
  const [media, ...params] = value.split(";").map(part => part.trim().toLowerCase());
  if (artifact) return media === "application/octet-stream" && params.length === 0;
  return media === "application/json" && params.every(param => param.replace(/ /g, "") === "charset=utf-8");
}

/**
 * 바꾸는 요청의 출처·본문 형식 거절(GET·HEAD와 통과한 요청은 null)
 *
 * @param method HTTP 메서드
 * @param headers 들어온 머리글
 * @param artifact 배포물 올리기 route인지(본문 형식이 application/octet-stream)
 * @returns 거절이면 상태·코드·details
 */
export function mutationRefusal(method: string, headers: Headers, artifact = false): Refusal | null {
  if (!WRITES.has(method.toUpperCase())) return null;
  const origin = headers.get("origin");
  if (origin !== null) {
    const value = origin.trim();
    const netloc = value === "null" ? "" : (/^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(value)?.[1] ?? "").toLowerCase();
    if (!netloc || netloc !== (headers.get("host") ?? "").trim().toLowerCase())
      return { status: 403, code: "CROSS_ORIGIN_REFUSED", details: { check: "origin" } };
  } else if ((headers.get("sec-fetch-site") ?? "same-origin").trim().toLowerCase() !== "same-origin") {
    return { status: 403, code: "CROSS_ORIGIN_REFUSED", details: { check: "site" } };
  }
  if (!bodyTypeAccepted(headers.get("content-type"), artifact)) return { status: 415, code: "JSON_BODY_REQUIRED", details: {} };
  return null;
}

/**
 * api로 넘길 X-Forwarded-For: 앞단 수(CREMORE_TRUSTED_PROXY_HOPS)가 n이면 오른쪽 n개 값(앞단들이 붙인 값). 그 앞의 값(브라우저가
 * 적은 것)은 버린다. api가 같은 n으로 오른쪽에서 n번째 값을 고르므로 둘이 같은 출발 주소를 본다
 *
 * @param headers 들어온 머리글
 * @param env 환경 변수
 * @returns 넘길 값(앞단 수가 0이거나 값이 모자라면 null — 넘기지 않는다)
 * @example forwardedFor(new Headers({"x-forwarded-for": "6.6.6.6, 10.0.0.2"}), {CREMORE_TRUSTED_PROXY_HOPS: "1"}) // "10.0.0.2"
 * @example forwardedFor(new Headers({"x-forwarded-for": "1.1.1.1, 6.6.6.6, 10.0.0.2"}), {CREMORE_TRUSTED_PROXY_HOPS: "2"}) // "6.6.6.6, 10.0.0.2"
 */
export function forwardedFor(headers: Headers, env: Env): string | null {
  const hops = Number((env.CREMORE_TRUSTED_PROXY_HOPS ?? "0").trim() || "0");
  if (!Number.isInteger(hops) || hops < 1) return null;
  const values = (headers.get("x-forwarded-for") ?? "").split(",").map(value => value.trim()).filter(Boolean);
  const trusted = values.length >= hops ? values.slice(values.length - hops) : [];
  return trusted.length && trusted.every(value => value.length <= 64) ? trusted.join(", ") : null;
}

/** 출처 검사 거절 응답(api 제어면 꼴 — request_id는 없다) */
export function refusal(status: number, code: string, details: Record<string, string> = {}): Response {
  return Response.json({ detail: code, message: code, details }, { status, headers: NO_STORE });
}

/** 중계가 스스로 내는 그 밖의 거절({"detail", "error"} 꼴) */
export function failure(status: number, detail: string): Response {
  return Response.json({ detail, error: detail }, { status, headers: NO_STORE });
}

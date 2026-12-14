/* 모든 화면·route 앞의 Host 확인(DNS 다시 묶기 막기 — lib/local-access): 허용 이름 밖이면 421 REQUEST_HOST_REFUSED. GET /healthz만 뺀다.
 * 배포물 올리기(/api/backend/scans/artifact)는 matcher에서 뺀다 — proxy가 도는 요청은 본문을 정해진 크기(기본 10MB)까지만 복사해
 * route에 넘겨 큰 배포물이 잘린다. 그 route가 Host를 직접 본다 */
import { NextResponse, type NextRequest } from "next/server";
import { hostAllowed, refusal } from "@/lib/local-access";
import { serverRefusal } from "@/lib/server-log";

/**
 * 받지 않는 Host 이름의 요청을 거절한다
 *
 * @param request 들어온 요청
 * @returns 허용 이름이면 다음으로, 아니면 421
 */
export function proxy(request: NextRequest) {
  const path = request.nextUrl.pathname;
  const nonce = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("base64");
  const csp = `default-src 'self'; script-src 'self' 'nonce-${nonce}' 'strict-dynamic'; style-src 'self' 'nonce-${nonce}'; style-src-attr 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'${path === "/github/app" ? " https:" : ""}; frame-ancestors 'none'`;
  const headers = new Headers(request.headers);
  // 클라이언트가 준 nonce·정책을 사용하지 않는다. Next 렌더러와 응답이 같은 정책을 쓴다.
  headers.set("x-nonce", nonce);
  headers.set("Content-Security-Policy", csp);
  const allowed = (request.method === "GET" && path === "/healthz") || hostAllowed(request.headers.get("host"), path, process.env);
  if (!allowed) serverRefusal("REQUEST_HOST_REFUSED");
  const response = allowed ? NextResponse.next({ request: { headers } }) : refusal(421, "REQUEST_HOST_REFUSED");
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

// 정적 파일(빌드 산출물·로고·favicon)에는 nonce·CSP를 만들지 않는다(요청마다 만들 까닭이 없다)
export const config = { matcher: ["/((?!api/backend/scans/artifact$|_next/static/|_next/image|favicon\\.ico$|logos/).*)"] };

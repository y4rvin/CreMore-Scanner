/* 콘솔의 백엔드 API 중계: /api/backend/<경로>를 CREMORE_API_URL의 /api/v1/<경로>(v2/coverage는 /api/v2)로 넘긴다
로그인이 없다. Host는 proxy.ts가 먼저 본다.

1. 바꾸는 요청은 같은 출처·JSON 본문만 받는다(lib/local-access)
2. 경로를 검사하고 API 판(v1·v2)을 정함
3. 검사한 Content-Type은 덮어쓰지 않고 그대로, User-Agent·Idempotency-Key도 넘긴다. 브라우저가 보낸 Authorization·Cookie·X-Forwarded-For는
   넘기지 않고, 출발 주소는 앞단 수(CREMORE_TRUSTED_PROXY_HOPS)만큼 고른 값 하나만 X-Forwarded-For로 넘긴다
4. 본문을 한도 안에서 읽어 넘기고, 응답은 본문·상태와 커서 헤더(X-Next-Cursor·X-Page-Limit)만 돌려줌(Set-Cookie는 버린다)
*/
import { apiUrl } from "@/lib/server-config";
import { bodyLimit } from "@/lib/backend-policy";
import { readBody } from "@/lib/link-proxy";
import { failure, forwardedFor, mutationRefusal, refusal } from "@/lib/local-access";
import { serverWarning, serverRefusal } from "@/lib/server-log";
import { NextRequest, NextResponse } from "next/server";

/** 응답을 요청마다 새로 만든다(API 응답은 캐시하면 안 된다) */
export const dynamic = "force-dynamic";

type Context = { params: Promise<{ path: string[] }> };

/**
 * 브라우저 요청을 백엔드 API로 넘기고 그 응답을 돌려줌
 *
 * @param request 브라우저가 보낸 요청
 * @param context 동적 경로 조각(params.path, 예: ["connections", "aws", "<id>"])
 * @returns 백엔드 응답, 설정·출처·본문 형식·경로·본문 검사에 걸리거나 API에 닿지 못하면 중계가 만든 오류 응답(api와 같은 꼴)
 */
async function proxy(request: NextRequest, context: Context) {
  const base = apiUrl();
  if (!base) return failure(503, "BACKEND_API_NOT_CONFIGURED");
  // 1. 다른 사이트가 시킨 브라우저 요청·폼 본문은 넘기지 않는다
  const refused = mutationRefusal(request.method, request.headers);
  if (refused) {
    serverRefusal(refused.code);
    return refusal(refused.status, refused.code, refused.details);
  }
  const { path } = await context.params;
  // 2. 빈 조각·"."·".."은 거절하고, v2는 선언한 이름공간(coverage)만 연다
  const version = path[0] === "v2" ? "v2" : "v1";
  const rest = version === "v2" ? path.slice(1) : path;
  if (path.some(segment => !segment || segment === "." || segment === "..") || (version === "v2" && rest[0] !== "coverage")) {
    return failure(404, `not found: /api/${version}/${rest.join("/")}`);
  }
  const upstream = new URL(`/api/${version}/${rest.map(encodeURIComponent).join("/")}`, base);
  upstream.search = request.nextUrl.search;
  // 3. 넘기는 머리글은 여기서 새로 만든다(들어온 머리글을 복사하지 않는다)
  const headers = new Headers({ Accept: "application/json" });
  for (const name of ["User-Agent", "Idempotency-Key"]) {
    const value = request.headers.get(name);
    if (value && value.length <= 512) headers.set(name, value);
  }
  const source = forwardedFor(request.headers, process.env);
  if (source) headers.set("X-Forwarded-For", source);
  const init: RequestInit = { method: request.method, headers, cache: "no-store", redirect: "error", signal: request.signal };
  // 4. 본문은 한도 안에서 읽어 바이트 그대로 넘긴다
  if (!["GET", "HEAD"].includes(request.method)) {
    headers.set("Content-Type", request.headers.get("content-type") ?? "");
    const body = await readBody(request, bodyLimit(request.method, path), { length: "strict", ignoreCancelFailure: true });
    if (body.kind !== "ok") return body.kind === "too-large" ? failure(413, "request body is too large") : failure(400, "REQUEST_BODY_UNREADABLE");
    init.body = body.bytes;
  }
  try {
    const response = await fetch(upstream, init);
    // 204·304 같은 응답은 본문이 없고, 본문(빈 것이라도)을 넣어 Response를 만들면 예외가 난다
    const body = [101, 204, 205, 304].includes(response.status) ? null : response.body;
    const replyHeaders = new Headers({ "Content-Type": response.headers.get("Content-Type") ?? "application/json", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff" });
    for (const name of ["X-Next-Cursor", "X-Page-Limit"]) {
      const value = response.headers.get(name);
      if (value !== null) replyHeaders.set(name, value);
    }
    return new NextResponse(body, { status: response.status, headers: replyHeaders });
  } catch {
    serverWarning("BACKEND_API_UNAVAILABLE");
    return failure(502, "BACKEND_API_UNAVAILABLE");
  }
}

/**
 * 백엔드 API (CREMORE_API_URL)
 * /api/backend/<경로> -> /api/v1/<경로>, 읽기 요청
 *
 * GET·POST·PATCH·PUT·DELETE는 모두 같은 proxy가 처리한다. GET·HEAD가 아닌 요청만 출처·본문 형식 검사를 거친다
 */
export const GET = proxy;
/** 생성·실행 요청, 같은 출처의 JSON 본문만 넘긴다 */
export const POST = proxy;
/** 일부 수정 요청, 같은 출처의 JSON 본문만 넘긴다 */
export const PATCH = proxy;
/** 교체 요청, 같은 출처의 JSON 본문만 넘긴다 */
export const PUT = proxy;
/** 삭제 요청, 같은 출처의 JSON 본문만 넘긴다 */
export const DELETE = proxy;

/* Subversion 커밋 직후 알림 받기(/api/v1/hooks/svn): 사내 SVN 서버의 post-commit 훅만 부르는 입구

토큰(X-CreMore-Hook-Secret)은 API가 정확히 검사한다. 사내 앞단(리버스 프록시)이 Authorization을 바꾸거나 지울 수 있으므로
전용 머리글만 받는다. 브라우저 세션이나 서버 자격증명은 붙이지 않는다. 본문을 한도 안에서 읽어 API로 넘기고 본문 없이 상태만 돌려준다
*/
import { readBody } from "@/lib/link-proxy";
import { apiUrl, AUTHORIZATION_MAX_BYTES, CHANGE_HOOK_BODY_BYTES as LIMIT, CHANGE_HOOK_TIMEOUT_MS } from "@/lib/server-config";
import { serverWarning, serverRefusal } from "@/lib/server-log";
export const dynamic = "force-dynamic";

const HEADERS = { "Cache-Control": "no-store", "Content-Type": "application/json" };

/**
 * SVN 서버의 커밋 알림을 API로 넘김
 *
 * @param request SVN 서버가 보낸 요청(본문 {"uuid", "revision"})
 * @returns 본문 없는 응답: API가 받으면 200, 거절하면 API 상태, 형식·한도·연결 문제면 400·403·413·502·503
 */
export async function POST(request: Request) {
  const base = apiUrl();
  if (!base) return new Response(null, { status: 503, headers: HEADERS });
  const secret = request.headers.get("x-cremore-hook-secret") ?? "";
  if (!secret || secret.length > AUTHORIZATION_MAX_BYTES) { serverRefusal("SVN_HOOK_FORMAT_REFUSED"); return new Response(null, { status: 403, headers: HEADERS }); }
  // 압축한 본문은 풀지 않고 받지 않는다
  if ((request.headers.get("content-encoding") ?? "identity").trim().toLowerCase() !== "identity") return new Response(null, { status: 400, headers: HEADERS });
  const incoming = await readBody(request, LIMIT);
  if (incoming.kind !== "ok") return new Response(null, { status: incoming.kind === "too-large" ? 413 : 400, headers: HEADERS });
  const forwarded = request.headers.get("x-forwarded-for");
  try {
    const response = await fetch(new URL("/api/v1/hooks/svn", base), {
      method: "POST", body: incoming.bytes, cache: "no-store", redirect: "error",
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(CHANGE_HOOK_TIMEOUT_MS)]),
      headers: { "Content-Type": "application/json", "X-CreMore-Hook-Secret": secret,
        ...(forwarded && forwarded.length <= 200 ? { "X-Forwarded-For": forwarded } : {}) },
    });
    await response.body?.cancel();
    return new Response(null, { status: response.ok ? 200 : response.status, headers: HEADERS });
  } catch { serverWarning("SVN_HOOK_UPSTREAM_FAILED");
    return new Response(null, { status: 502, headers: HEADERS });
  }
}

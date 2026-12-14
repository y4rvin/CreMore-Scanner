/* Notion 웹훅 받기 주소(/api/v1/hooks/notion/<구독 ID>): Notion 서버만 부르는 공개 입구

본문 서명과 운영자가 확정한 구독은 API가 정확히 검사한다. 브라우저 세션이나 서버 자격증명은 붙이지 않는다.
1. 구독 ID(UUID)와 서명 헤더 형식을 검사
2. 본문을 64KiB 한도 안에서 읽음
3. API로 넘기고 본문 없이 상태만 돌려줌
*/
import { readBody } from "@/lib/link-proxy";
import { apiUrl, NOTION_WEBHOOK_BODY_BYTES as LIMIT, NOTION_WEBHOOK_TIMEOUT_MS } from "@/lib/server-config";
import { serverWarning, serverRefusal } from "@/lib/server-log";
export const dynamic = "force-dynamic";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HEADERS = { "Cache-Control": "no-store", "Content-Type": "application/json" };

/**
 * Notion 웹훅을 받아 API로 넘김
 *
 * @param request Notion이 보낸 요청, 서명은 X-Notion-Signature 헤더(sha256=<64자리 16진수>)
 * @param context 경로의 binding: Notion 웹훅 구독 ID(UUID)
 * @returns 본문 없는 응답: API가 받으면 200, 거절하면 API 상태, 형식·한도·연결 문제면 400·403·404·413·502·503
 */
export async function POST(request: Request, context: { params: Promise<{ binding: string }> }) {
  // 1. 구독 ID와 서명 헤더 형식
  const { binding } = await context.params;
  if (!UUID.test(binding)) return new Response(null, { status: 404, headers: HEADERS });
  const base = apiUrl();
  if (!base) return new Response(null, { status: 503, headers: HEADERS });
  const signature = request.headers.get("x-notion-signature");
  if (signature && !/^sha256=[0-9a-f]{64}$/.test(signature)) { serverRefusal("NOTION_SIGNATURE_FORMAT_REFUSED"); return new Response(null, { status: 403, headers: HEADERS }); }
  // 2. 본문을 한도 안에서 읽는다
  const incoming = await readBody(request, LIMIT);
  if (incoming.kind !== "ok") return new Response(null, { status: incoming.kind === "too-large" ? 413 : 400, headers: HEADERS });
  const body = incoming.bytes;
  // 3. API로 넘긴다
  try {
    const response = await fetch(new URL(`/api/v1/hooks/notion/${binding}`, base), {
      method: "POST", body, cache: "no-store", redirect: "error",
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(NOTION_WEBHOOK_TIMEOUT_MS)]),
      headers: { "Content-Type": "application/json", ...(signature ? { "X-Notion-Signature": signature } : {}) },
    });
    // API가 받아 저장한 뒤에만 200으로 응답한다. 외부·오류 응답 본문은 전달하지 않는다
    await response.body?.cancel();
    return new Response(null, { status: response.ok ? 200 : response.status, headers: HEADERS });
  } catch { serverWarning("NOTION_WEBHOOK_UPSTREAM_FAILED");
    return new Response(null, { status: 502, headers: HEADERS });
  }
}

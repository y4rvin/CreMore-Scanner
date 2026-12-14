/* 공개 Slack Events API 입구. 원문 바이트·서명만 별도 수신기에 전달하며 관리자 토큰은 붙이지 않는다. */
import { readBody } from "@/lib/link-proxy";
import { slackReceiverUrl, SLACK_WEBHOOK_BODY_BYTES as LIMIT, SLACK_WEBHOOK_TIMEOUT_MS } from "@/lib/server-config";
import { serverWarning, serverRefusal } from "@/lib/server-log";
export const dynamic = "force-dynamic";

const HEADERS = { "Cache-Control": "no-store", "Content-Type": "application/json" };

/**
 * Slack Events API 수신 (공개 입구)
 * https://api.slack.com/apis/events-api
 *
 * 1. 서명·시각 헤더의 모양과 콘텐츠 유형을 검사
 * 2. 본문을 한도(LIMIT) 안에서 원문 바이트로 읽음 (서명은 원문으로 검증하므로 다시 직렬화하지 않는다)
 * 3. 내부 수신기에 전달하고 challenge나 ok만 되돌림
 *
 * @param request Slack이 보낸 요청
 * @returns challenge 또는 ok JSON, 검사·수신기 오류는 내용 없는 403·413·415·502·503 응답
 */
export async function POST(request: Request) {
  const base = slackReceiverUrl();
  if (!base) return new Response(null, { status: 503, headers: HEADERS });
  // 1. 서명·시각 헤더의 모양과 콘텐츠 유형 검사
  const signature = request.headers.get("x-slack-signature") ?? "";
  const timestamp = request.headers.get("x-slack-request-timestamp") ?? "";
  if (!/^v0=[0-9a-f]{64}$/.test(signature) || !/^[0-9]{10,12}$/.test(timestamp))
    { serverRefusal("SLACK_SIGNATURE_FORMAT_REFUSED"); return new Response(null, { status: 403, headers: HEADERS }); }
  if (request.headers.get("content-type")?.split(";", 1)[0].trim().toLowerCase() !== "application/json" ||
      ![null, "identity"].includes(request.headers.get("content-encoding")))
    return new Response(null, { status: 415, headers: HEADERS });
  // 2. 본문을 한도 안에서 원문 그대로 읽음
  const incoming = await readBody(request, LIMIT);
  if (incoming.kind !== "ok") return new Response(null, { status: incoming.kind === "too-large" ? 413 : 400, headers: HEADERS });
  const body = incoming.bytes;
  try {
    // 3. 내부 수신기에 전달
    const response = await fetch(new URL("/api/v1/hooks/slack", base), {
      method: "POST", body, cache: "no-store", redirect: "error",
      signal: AbortSignal.any([request.signal, AbortSignal.timeout(SLACK_WEBHOOK_TIMEOUT_MS)]),
      headers: { "Content-Type": "application/json", "X-Slack-Signature": signature, "X-Slack-Request-Timestamp": timestamp },
    });
    if (!response.ok) {
      await response.body?.cancel();
      return new Response(null, { status: response.status, headers: { ...HEADERS, ...(response.status === 503 ? { "Retry-After": "1" } : {}) } });
    }
    // 신뢰하는 내부 수신기의 challenge만 반환한다. 본문·내부 오류·설정을 외부로 보내지 않는다.
    const value: unknown = await response.json();
    if (value && typeof value === "object" && "challenge" in value && typeof value.challenge === "string" && value.challenge.length <= 512)
      return Response.json({ challenge: value.challenge }, { headers: HEADERS });
    if (value && typeof value === "object" && "ok" in value && value.ok === true)
      return Response.json({ ok: true }, { headers: HEADERS });
    return new Response(null, { status: 502, headers: HEADERS });
  } catch { serverWarning("SLACK_WEBHOOK_UPSTREAM_FAILED"); return new Response(null, { status: 503, headers: { ...HEADERS, "Retry-After": "1" } }); }
}

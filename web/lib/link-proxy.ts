/* 프록시 요청 검사
 * 1. 본문을 제한까지 읽고 원문 바이트를 보존한다.
 * 2. 라우트별 선언 길이·취소 실패 정책을 유지한다.
 */
import { serverWarning } from "@/lib/server-log";

type BodyResult = { kind: "ok"; bytes: Uint8Array<ArrayBuffer> } | { kind: "invalid-length" | "too-large" | "unreadable" };
type BodyOptions = { length?: "ignore" | "small" | "strict"; ignoreCancelFailure?: boolean };

/**
 * 본문을 한도까지 읽고 요청 스트림을 해제한다.
 *
 * @param request 들어온 요청. 웹훅은 서명 검증을 위해 바이트 그대로 사용한다.
 * @param limit 허용하는 본문 바이트 수.
 * @param options 기존 라우트의 선언 길이 및 취소 실패 처리 정책.
 * @returns 원문 바이트 또는 고정 오류 종류. 응답 상태는 라우트가 결정한다.
 */
export async function readBody(request: Request, limit: number, options: BodyOptions = {}): Promise<BodyResult> {
  const policy = options.length ?? "ignore";
  const declared = request.headers.get("content-length");
  const cancel = async (body: ReadableStream | ReadableStreamDefaultReader<Uint8Array> | null) => {
    if (options.ignoreCancelFailure) await body?.cancel().catch(() => undefined);
    else await body?.cancel();
  };
  if (policy === "strict" && declared !== null && (!/^\d+$/.test(declared) || !Number.isSafeInteger(Number(declared))))
    return { kind: "invalid-length" };
  if (policy !== "ignore" && declared !== null && ((policy === "small" && !/^\d+$/.test(declared)) || Number(declared) > limit)) {
    await cancel(request.body);
    return { kind: "too-large" };
  }
  const reader = request.body?.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    if (reader) while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > limit) { await cancel(reader); return { kind: "too-large" }; }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    return { kind: "ok", bytes };
  } catch {
    serverWarning("PROXY_BODY_READ_FAILED");
    return { kind: "unreadable" };
  } finally { reader?.releaseLock(); }
}

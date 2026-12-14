/* 배포물 올리기 전달: 콘솔에 끌어다 놓은 빌드 파일을 /api/v1/scans/artifact로 흘려 보낸다(본문을 모으지 않는다)

1. Host·같은 출처·본문 형식(application/octet-stream)만(lib/local-access). 이 경로는 proxy.ts가 건너뛰므로(본문을 복사해 큰 파일이
   잘린다) Host도 여기서 본다
2. 쿼리는 파일 이름 name과 크기 size만 넘기고 본문은 그대로 흘려 보낸다(서버가 받기 전에 디스크 여유를 본다). Authorization·Cookie·
   브라우저 X-Forwarded-For는 넘기지 않고, 출발 주소는 앞단 수만큼 고른 값 하나만
3. 응답은 본문·상태만 돌려준다
*/
import { apiUrl } from "@/lib/server-config";
import { failure, forwardedFor, hostAllowed, mutationRefusal, refusal } from "@/lib/local-access";
import { serverRefusal, serverWarning } from "@/lib/server-log";
import { NextRequest, NextResponse } from "next/server";

/** 응답을 요청마다 새로 만든다(API 응답은 캐시하면 안 된다) */
export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" };

/**
 * 올린 빌드 파일을 백엔드 검사 API로 흘려 보내고 그 응답을 돌려줌
 *
 * @param request 브라우저가 보낸 요청(본문은 파일 그대로, 쿼리 name·size)
 * @returns 백엔드 응답, 설정·Host·출처·본문 형식·쿼리 검사에 걸리거나 API에 닿지 못하면 중계가 만든 오류 응답(api와 같은 꼴)
 */
export async function POST(request: NextRequest) {
  const base = apiUrl();
  if (!base) return failure(503, "BACKEND_API_NOT_CONFIGURED");
  // 1. Host와 같은 출처·본문 형식
  if (!hostAllowed(request.headers.get("host"), request.nextUrl.pathname, process.env)) {
    serverRefusal("REQUEST_HOST_REFUSED");
    return refusal(421, "REQUEST_HOST_REFUSED");
  }
  const refused = mutationRefusal("POST", request.headers, true);
  if (refused) {
    serverRefusal(refused.code);
    return refusal(refused.status, refused.code, refused.details);
  }
  // 2. 파일 이름·크기만 넘기고 본문은 흘려 보낸다
  const name = request.nextUrl.searchParams.get("name") ?? "";
  const size = request.nextUrl.searchParams.get("size") ?? "";
  if (!request.body || !name || name.length > 256 || !/^\d{1,16}$/.test(size)) {
    return failure(400, "artifact name, size and body are required");
  }
  const upstream = new URL("/api/v1/scans/artifact", base);
  upstream.searchParams.set("name", name);
  upstream.searchParams.set("size", size);
  const headers = new Headers({ Accept: "application/json", "Content-Type": request.headers.get("content-type") ?? "" });
  const source = forwardedFor(request.headers, process.env);
  if (source) headers.set("X-Forwarded-For", source);
  const init = { method: "POST", headers, body: request.body, cache: "no-store", redirect: "error", signal: request.signal, duplex: "half" };
  try {
    const response = await fetch(upstream, init as RequestInit);
    // 3. 본문·상태만
    return new NextResponse(response.body, {
      status: response.status,
      headers: { "Content-Type": response.headers.get("Content-Type") ?? "application/json", ...NO_STORE, "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff" },
    });
  } catch {
    serverWarning("BACKEND_API_UNAVAILABLE");
    return failure(502, "BACKEND_API_UNAVAILABLE");
  }
}

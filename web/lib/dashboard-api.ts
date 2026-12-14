import { AWS_READ_MAX_POLLS, AWS_READ_POLL_MS } from "@/lib/client-config";
/* 대시보드의 API 호출과 실패할 때 던지는 DashboardAPIError
 *
 * 1. 대시보드의 모든 호출은 Next.js 프록시(/api/backend)로 간다. API로 직접 가지 않는다
 * 2. 2xx가 아니면 상태 코드를 담은 DashboardAPIError를 던진다. 대시보드가 상태에 반응하기 때문이다
 *    (409는 다른 사람이 이미 같은 일을 하는 중)
 * 3. 수집기에서 도는 AWS 격리 읽기(202 응답)는 그 요청의 결과 경로만 따라가 기다린다
 *
 * DashboardAPIError는 던지는 코드와 문장으로 바꾸는 코드가 서로 import하지 않고 함께 쓰도록 이 모듈에 둔다.
 */

/** JSON·파일 요청이 공유하는 동일 출처 프록시 전송. */
function request(path: string, init?: RequestInit): Promise<Response> {
  return fetch(`/api/backend/${path}`, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    cache: "no-store",
  });
}

/** 프록시로 한 번 요청한다. 2xx가 아니면 상태 코드를 담은 DashboardAPIError를 던진다 */
async function readOnce<T>(path: string, init?: RequestInit): Promise<{ data: T; headers: Headers; status: number }> {
  const response = await request(path, init);
  const data = await response
    .json()
    .catch(() => ({ error: "Invalid server response" }));
  if (!response.ok) throw new DashboardAPIError(reasonOf(data), response.status, data?.details);
  return { data: data as T, headers: response.headers, status: response.status };
}

/**
 * AWS 격리 읽기는 수집기에서 돈다. 202 응답이면 응답이 알려 준 로컬 요청 경로(/api/v1/aws/requests/{UUID})와 정확히
 * 같을 때만 1초 간격으로 최대 120번 다시 읽고, 그래도 끝나지 않으면 AWS_READ_PENDING(409)을 던진다
 */
async function read<T>(path: string, init?: RequestInit): Promise<{ data: T; headers: Headers }> {
  let result = await readOnce<T>(path, init);
  const queued = result.data as { request_id?: string; poll_url?: string } | null;
  if (result.status !== 202 || !queued?.request_id || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(queued.request_id)
    || queued.poll_url !== `/api/v1/aws/requests/${queued.request_id}`) return result;
  const poll = `aws/requests/${queued.request_id}`;
  for (let attempt = 0; attempt < AWS_READ_MAX_POLLS; attempt++) {
    init?.signal?.throwIfAborted();
    await new Promise<void>((resolve, reject) => {
      const done = () => { init?.signal?.removeEventListener("abort", abort); resolve(); };
      const timer = setTimeout(done, AWS_READ_POLL_MS);
      const abort = () => { clearTimeout(timer); init?.signal?.removeEventListener("abort", abort); reject(init?.signal?.reason); };
      init?.signal?.addEventListener("abort", abort, { once: true });
    });
    result = await readOnce<T>(poll, { signal: init?.signal });
    if (result.status !== 202) return result;
  }
  throw new DashboardAPIError("AWS_READ_PENDING: collection is still running; check the worker before requesting again", 409);
}

/**
 * 대시보드 프록시로 API를 호출
 *
 * @param path /api/backend 아래 경로, v2/로 시작하지 않으면 /api/v1 (예: 'findings/{id}/annotations')
 * @param init fetch 옵션 (method·body·headers·signal)
 * @returns 응답 본문(JSON)
 * @throws DashboardAPIError 2xx가 아니거나 AWS 격리 읽기가 끝나지 않았을 때 (상태 코드 포함)
 */
export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  return (await read<T>(path, init)).data;
}

/**
 * 프록시로 첨부 파일 하나를 받는다(예: Terraform 묶음)
 *
 * @param path /api/backend 아래 경로
 * @returns 응답 본문
 * @throws DashboardAPIError 2xx가 아니면 JSON 오류 본문의 사유와 상태 코드
 */
export async function apiFile(path: string): Promise<Blob> {
  const response = await request(path);
  if (!response.ok) {
    const data = await response.json().catch(() => ({ error: "Invalid server response" }));
    throw new DashboardAPIError(reasonOf(data), response.status, data?.details);
  }
  return response.blob();
}

/**
 * 무작위 UUID(RFC 4122 버전 4)
 *
 * crypto.randomUUID는 보안 컨텍스트가 필요한데, 다른 호스트에서 평문 http로 여는 설치는 보안 컨텍스트가 아니다.
 * getRandomValues는 어디서나 동작한다.
 *
 * @returns 소문자 UUID 문자열(예: "3f2b8c1e-9a4d-4e7f-8b21-0c5d6e7f8a9b")
 */
export function randomId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}


/** 실패한 /api/backend 호출의 오류: 서버의 이유 문구, HTTP 상태 코드, 제어면 API의 details(통과하지 못한 조건 등) */
export class DashboardAPIError extends Error {
  constructor(message: string, readonly status: number, readonly details?: unknown) {
    super(message);
  }
}

/**
 * 오류 본문의 이유: CreMore API는 error, 제어면 API는 detail(코드)과 message
 *
 * @param data 오류 응답 본문
 * @returns "CODE: 문장" 또는 코드
 */
function reasonOf(data: { error?: string; detail?: unknown; message?: string } | null): string {
  if (typeof data?.error === "string") return data.error;
  if (typeof data?.detail === "string") return data.message && data.message !== data.detail ? `${data.detail}: ${data.message}` : data.detail;
  return "Request failed";
}

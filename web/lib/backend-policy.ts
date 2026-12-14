/* 백엔드 API의 본문 정책: 프록시는 읽기·전달을 맡고 리소스별 한도는 여기서 고른다. */
import { BACKEND_BODY_BYTES, BACKEND_SCOPE_BODY_BYTES } from "@/lib/server-config";

/** 범위 프로필·선택 초안·리소스 검색은 큰 본문 한도를 사용한다. */
export function bodyLimit(method: string, path: string[]) {
  const scopeWrite = (method === "PATCH" && path.length === 2 && path[0] === "scan-scope-profiles") ||
    (method === "POST" && path.length === 4 && path[0] === "connections" && ["scan-scope-profiles", "selection-drafts"].includes(path[3])) ||
    (method === "POST" && path.length === 5 && path[0] === "connections" && ["aws", "source"].includes(path[1]) && path[3] === "resources" && path[4] === "search");
  return scopeWrite ? BACKEND_SCOPE_BODY_BYTES : BACKEND_BODY_BYTES;
}

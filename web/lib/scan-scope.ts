import { SCOPE_CATALOG_PAGE_MAX, SCOPE_DEFAULT_BYTES, SCOPE_DEFAULT_REQUESTS, SCOPE_DEFAULT_SECONDS, SCOPE_LIST_MAX, SCOPE_ROOT_MAX, SCOPE_STRING_MAX, SCOPE_TOPIC_MAX } from "@/lib/client-contract";
/* 콘솔이 읽고 보내는 검사 범위의 모양
 *
 * 연결이 나열한 resource 목록(catalog)은 도착할 때 검사해, 모양이 틀리거나 다른 연결의 답이면 보여 주지 않고 거절한다.
 * 새 검사 범위 프로필의 빈 시작값도 여기서 만든다. 순수 model이 import할 수 있도록 순수 데이터와 함수만 둔다.
 */

/** 범위를 고를 연결(kind가 aws면 AWS 계정, source면 콘텐츠 source 연결) */
type ScopeConnection = { kind: "aws" | "source"; connection_id: string; display_name?: string; provider?: string };
/** catalog의 resource 하나(S3 버킷·GitHub 저장소·Notion 페이지 등) */
export type ScopeResource = { id: string; provider_resource_id: string; resource_type: string; display_name: string; canonical_reference: string; provider_instance_id: string; account_id?: string; region?: string; organization_id?: string; workspace_id?: string; parent_id?: string; known_root_ids?: string[]; visibility: string; archived?: boolean; fork?: boolean; language?: string; topics?: string[] | null; default_branch?: string; last_edited_at?: string; last_sync_status?: string; last_synced_at?: string; last_scan_status?: string; last_scan_at?: string; scan_status_basis?: string; subtree_expansion_allowed?: boolean; list_visibility: string; content_readiness: string; reason_code?: string; layout?: string; folder?: boolean };
/** 연결 하나의 resource 목록 한 쪽과 그 완전성·개수 정확도 */
export type ScopeCatalog = ScopeConnection & { catalog_snapshot_id: string; auth_revision: string; items: ScopeResource[]; catalog_completeness: string; reason_code?: string; last_refreshed_at: string; known_count: number; folder_count?: number; count_accuracy: string; has_more: boolean; next_cursor?: string; available_filters: string[]; metadata_search_enabled?: boolean };
/** 선택한 resource 하나 안에서 검사할 범위(접두사·경로·하위 페이지와 그 제외) */
export type ScopeSelection = { resource_id: string; all_current_objects: boolean; prefixes: string[]; excluded_prefixes: string[]; ref?: string; paths: string[]; excluded_paths: string[]; page_mode?: string; descendant_ids: string[]; include_future_descendants: boolean };
/** 검사 한 번의 바이트·요청·시간(초) 예산 */
type ScopeBudgets = { bytes: number; requests: number; seconds: number };
/** 서버에 보내는 검사 범위 프로필. expected_version은 읽을 때의 판(새 프로필은 0)이며 그사이 바뀌었으면 서버가 409로 거절한다 */
type ScopeProfileInput = { expected_version: number; name: string; selected_roots: ScopeSelection[]; excluded_ids: string[]; budgets: ScopeBudgets; schedule_minutes: number; full_scan_minutes?: number | null; event_mode: string; change_reason: string; catalog_snapshot_id: string };
const object = (value: unknown): Record<string, unknown> => value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
const string = (value: unknown) => typeof value === "string" && value.length <= SCOPE_STRING_MAX;
const integer = (value: unknown) => Number.isSafeInteger(value) && Number(value) >= 0;
const strings = (value: unknown, max = SCOPE_LIST_MAX): value is string[] => Array.isArray(value) && value.length <= max && value.every(item => string(item) && item.length > 0);
const list = (value: unknown): unknown[] => value === null ? [] : Array.isArray(value) ? value : (() => { throw Error("SCOPE_RESPONSE_INVALID"); })();
/** 답이 요청한 연결의 것인지 확인한다(아니면 SCOPE_RESPONSE_MISMATCH) */
function identity(value: unknown, connection: ScopeConnection) {
  const data = object(value);
  if (data.kind !== connection.kind || data.connection_id !== connection.connection_id) throw Error("SCOPE_RESPONSE_MISMATCH");
  return data;
}
/** resource 하나의 필수 문자열·선택 필드 모양을 검사한다(아니면 SCOPE_RESPONSE_INVALID) */
function resource(value: unknown): ScopeResource {
  const data = object(value);
  if (![data.id, data.provider_resource_id, data.resource_type, data.display_name, data.canonical_reference, data.provider_instance_id, data.list_visibility, data.content_readiness].every(string) || !data.id || !data.provider_resource_id) throw Error("SCOPE_RESPONSE_INVALID");
  if (["language", "last_sync_status", "last_scan_status", "scan_status_basis"].some(key => data[key] !== undefined && !string(data[key])) || ["last_edited_at", "last_synced_at", "last_scan_at"].some(key => data[key] !== undefined && !Number.isFinite(Date.parse(String(data[key])))) || data.topics != null && !strings(data.topics, SCOPE_TOPIC_MAX) || data.known_root_ids !== undefined && !strings(data.known_root_ids, SCOPE_ROOT_MAX) || data.subtree_expansion_allowed !== undefined && typeof data.subtree_expansion_allowed !== "boolean" || data.folder !== undefined && typeof data.folder !== "boolean") throw Error("SCOPE_RESPONSE_INVALID");
  return data as unknown as ScopeResource;
}
/**
 * 연결의 resource 목록 응답을 검사해 화면에서 쓸 catalog로 만든다
 *
 * @param value 연결의 resources 응답 본문
 * @param connection 요청한 연결(답의 kind·connection_id가 같아야 한다)
 * @returns 검사한 catalog(items와 available_filters는 null이면 빈 배열)
 * @throws Error SCOPE_RESPONSE_MISMATCH(다른 연결의 답), SCOPE_RESPONSE_INVALID(항목이 200개를 넘거나 id가 겹치거나,
 *   필수 필드·has_more와 next_cursor·필터 모양이 틀림)
 */
export function projectScopeCatalog(value: unknown, connection: ScopeConnection): ScopeCatalog {
  const data = identity(value, connection), items = list(data.items).map(resource), filters = list(data.available_filters);
  if (items.length > SCOPE_CATALOG_PAGE_MAX || new Set(items.map(item => item.id)).size !== items.length || ![data.catalog_snapshot_id, data.auth_revision, data.catalog_completeness, data.count_accuracy, data.last_refreshed_at].every(string) || !integer(data.known_count) || typeof data.has_more !== "boolean" || (data.has_more && (!string(data.next_cursor) || !data.next_cursor)) || !filters.every(string)) throw Error("SCOPE_RESPONSE_INVALID");
  if (data.metadata_search_enabled !== undefined && typeof data.metadata_search_enabled !== "boolean") throw Error("SCOPE_RESPONSE_INVALID");
  // Jenkins 목록의 폴더 수(작업을 담는 것): 맞는 수를 넘지 않는다 — 화면은 작업만 센다
  if (data.folder_count !== undefined && (!integer(data.folder_count) || Number(data.folder_count) > Number(data.known_count))) throw Error("SCOPE_RESPONSE_INVALID");
  return { ...data, items, available_filters: filters } as unknown as ScopeCatalog;
}
/**
 * 새 검사 범위 프로필의 빈 시작값을 만든다
 *
 * 예산은 백엔드 cremore/engine/scanning/scope_engine.py의 DEFAULT_BUDGET(500 GiB·요청 200만 회·6시간)과 같고,
 * 주기 실행과 변경 이벤트 검사는 꺼져 있다.
 * @returns 판 0, 선택 없음, 기본 예산의 프로필
 */
export const defaultScopeInput = (): ScopeProfileInput => ({ expected_version: 0, name: "", selected_roots: [], excluded_ids: [], budgets: { bytes: SCOPE_DEFAULT_BYTES, requests: SCOPE_DEFAULT_REQUESTS, seconds: SCOPE_DEFAULT_SECONDS }, schedule_minutes: 0, event_mode: "DISABLED", change_reason: "", catalog_snapshot_id: "" });

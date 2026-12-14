/* SaaS·클라우드 메타데이터 API 응답의 타입과 도착 시 모양 검사
 *
 * SaaS·클라우드 이벤트 기록(GET /api/v2/coverage/events, cremore/controller/metadata_coverage_controller.py)처럼
 * 페이지로 오는 응답을 그리기 전에 검사하고, 모양이 틀린 응답은 보여 주지 않고 오류로 거절한다.
 * metadataProviders·metadataKinds는 cremore/engine/coverage/metadata_model.py의 Provider·ObjectKind와 같아야 한다.
 */

/** 메타데이터를 수집하는 SaaS·클라우드 */
const METADATA_PROVIDERS = ["github", "okta", "entra", "gitlab", "gcp", "notion", "slack"] as const;
/** 메타데이터 객체 종류 */
const METADATA_KINDS = ["credential", "principal", "installation", "policy", "request", "context", "public_key", "trust", "runner", "resource", "unknown"] as const;
/** SaaS·클라우드가 알려 준 사실 하나와 그 하위 사실 */
type MetadataFact = { name: string; state: string; value?: string | number | boolean | (string | number | boolean)[] | null; container?: string | null; children: MetadataFact[]; reason?: string | null };
/** offset 기반 페이지 응답 */
type MetadataPage<T> = { items: T[]; total: number; offset: number; limit: number; next_offset?: number | null };
const object = (v: unknown): Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v) ? v as Record<string, unknown> : {};
const count = (v: unknown) => Number.isSafeInteger(v) && Number(v) >= 0;
/** facets가 있으면 각 키가 문자열 배열인지 검사한다(아니면 METADATA_FACETS_INVALID) */
function checkFacets(value: unknown, keys: string[]) {
  if (value !== undefined && keys.some(key => !Array.isArray(object(value)[key])
    || !(object(value)[key] as unknown[]).every(item => typeof item === "string"))) throw Error("METADATA_FACETS_INVALID");
}

/**
 * 페이지 응답의 모양을 검사한다
 *
 * 항목 하나하나의 모양은 호출자가 따로 검사한다.
 * @param v 서버 응답 본문
 * @returns 검사한 페이지
 * @throws Error METADATA_PAGE_INVALID: items가 배열이 아니거나 500개를 넘을 때, total·offset·limit이 0 이상의 정수가 아니거나
 *   limit이 1~500 밖일 때, 항목 수가 limit이나 total보다 많을 때
 */
function metadataPage<T>(v: unknown): MetadataPage<T> {
  const p = object(v);
  if (!Array.isArray(p.items) || p.items.length > 500 || ![p.total, p.offset, p.limit].every(count) || Number(p.limit) < 1 || Number(p.limit) > 500 || p.items.length > Number(p.limit) || p.items.length > Number(p.total)) throw Error("METADATA_PAGE_INVALID");
  return p as unknown as MetadataPage<T>;
}
/** 이벤트의 주체나 대상 엔터티 */
type MetadataEventSubject = { entity_id: string; object_id: string; object_kind: string };
/** SaaS·클라우드 이벤트 하나. match_basis·confidence는 SaaS·클라우드가 이벤트를 객체에 이은 근거와 확신 정도이며, 후보로 맞춘 이벤트는 그 객체에 관한 이벤트가 아니다 */
type MetadataEvent = {
  id: string; provider: string; connection_id: string; connection_name?: string | null; run_id: string;
  event_type: string; event_id: string; occurred_at: string | null; observed_at: string;
  match_basis: string; confidence: string;
  subject: MetadataEventSubject | null; target: MetadataEventSubject | null; facts: MetadataFact[];
};
/** SaaS·클라우드 이벤트 기록 한 쪽. boundary는 CreMore에서 한 일이 아니라 SaaS·클라우드가 알려 준 기록임을 밝힌다 */
export type MetadataEvents = MetadataPage<MetadataEvent> & {
  schema_version: 2; event_types: string[]; boundary: "PROVIDER_REPORTED_NOT_CREMORE_ACTIONS";
  facets?: Record<"provider" | "event_type", string[]>;
  facets_truncated?: boolean; event_types_truncated?: boolean;
};

/**
 * SaaS·클라우드 이벤트 기록 응답을 검사한다
 *
 * @param v GET /api/v2/coverage/events 응답 본문
 * @returns 검사한 이벤트 기록
 * @throws Error METADATA_PAGE_INVALID(페이지 모양), METADATA_EVENTS_INVALID(schema_version·boundary·event_types나
 *   항목의 SaaS·클라우드·근거·확신·주체/대상이 틀림), METADATA_FACETS_INVALID(facets나 잘림 표시가 틀림)
 */
export function metadataEvents(v: unknown): MetadataEvents {
  const page = metadataPage<MetadataEvent>(v), body = object(v);
  // boundary는 응답의 일부다. SaaS·클라우드가 알려 준 기록이라고 밝히지 않은 응답은 그리지 않고 거절한다.
  // 로컬 감사 기록 옆에 그려지면 여기서 누군가 한 일로 읽히기 때문이다.
  if (body.schema_version !== 2 || body.boundary !== "PROVIDER_REPORTED_NOT_CREMORE_ACTIONS"
    || !Array.isArray(body.event_types) || !body.event_types.every(v => typeof v === "string")) throw Error("METADATA_EVENTS_INVALID");
  checkFacets(body.facets, ["provider", "event_type"]);
  if ([body.facets_truncated, body.event_types_truncated].some(value => value !== undefined && typeof value !== "boolean")) throw Error("METADATA_FACETS_INVALID");
  for (const item of page.items) {
    const e = object(item);
    if (typeof e.id !== "string" || typeof e.event_type !== "string" || typeof e.event_id !== "string"
      || !METADATA_PROVIDERS.includes(e.provider as typeof METADATA_PROVIDERS[number])
      || !["PROVIDER_ID", "PROVIDER_EXPLICIT", "AUDIT_REFERENCE", "IDENTIFIER", "CANDIDATE", "POLICY", "UNKNOWN"].includes(String(e.match_basis))
      || !["EXACT", "IDENTIFIER", "CANDIDATE", "UNKNOWN"].includes(String(e.confidence))) throw Error("METADATA_EVENTS_INVALID");
    for (const side of ["subject", "target"] as const) {
      if (e[side] === null) continue;
      const s = object(e[side]);
      if (typeof s.entity_id !== "string" || typeof s.object_id !== "string"
        || !METADATA_KINDS.includes(s.object_kind as typeof METADATA_KINDS[number])) throw Error("METADATA_EVENTS_INVALID");
    }
  }
  return v as MetadataEvents;
}

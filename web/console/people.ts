/* 노출 파일의 소유자·작성자·읽기 권한 맥락. */

/* finding의 노출 파일에 대해 코드 호스트가 알려 주는 것(GET findings/{id}/context):
 * 파일마다 CODEOWNERS 소유자와 마지막 작성자, 저장소마다 읽을 수 있는 사람 */
/** 저장소에 접근할 수 있는 계정·주체 하나 */
type ContextPerson = { login: string; name: string | null; role: string | null; read_access?: "REPORTED" | "UNKNOWN";
  principal_id?: string; principal_kind?: "USER" | "GROUP" | "SERVICE_PRINCIPAL" | "PUBLIC" | "AUTHENTICATED" | "POLICY" | "UNKNOWN";
  permission?: string | null; effect?: "ALLOW" | "DENY" | "RESTRICT" | "UNKNOWN" };
/** 저장소 하나의 접근 정보: 상태, 근거, 완전성, 한계, 공개 범위 */
type ContextRepository = {
  access_key?: string; source_connection_id?: string | null; source_label?: string | null;
  source_type: string; repository: string; status: string; basis: string | null;
  people?: ContextPerson[]; truncated?: boolean; evidence_kind?: string; observed_at?: string | null;
  completeness?: "COMPLETE" | "PARTIAL" | "UNKNOWN" | "UNSUPPORTED";
  limitations?: string[]; visibility?: "PUBLIC" | "INTERNAL" | "PRIVATE" | "UNKNOWN";
};
/** finding 맥락 응답: 노출 위치별 CODEOWNERS·작성자와 저장소별 접근 정보 */
export type FindingContext = {
  status: "NOT_COLLECTED" | "COMPLETE" | "PARTIAL" | "UNSUPPORTED" | "FAILED";
  locations: {
    exposure_id: string; source_type: string; repository: string; path: string; commit: string;
    access_key?: string; source_connection_id?: string | null; source_label?: string | null; context_status?: string;
    codeowners: { status: string; path?: string; owners?: { owner: string; kind: string; line: number }[] };
    author: { status: string; name?: string | null; login?: string | null; email?: string | null; at?: string | null; commit?: string | null; revision?: string | null };
  }[];
  repositories: ContextRepository[];
  reasons: string[]; collected_at: string | null; job_id?: string; job_status?: string;
  location_count?: number; queried_locations?: number; unqueried_locations?: number; omitted_locations?: number;
};

/**
 * 노출 위치에 맞는 저장소 접근 정보
 *
 * 소스 연결에 묶인 access_key가 정확히 같을 때만 잇는다. 예전 방식의 이름만으로는 코드 호스트를 특정할 수 없다.
 *
 * @param context finding 맥락
 * @param place 노출 위치
 * @returns 연결·access_key·소스 종류·저장소가 모두 같은 저장소가 하나뿐이면 그것, 아니면 undefined
 */
function locationAccess(context: FindingContext, place: FindingContext["locations"][number]): ContextRepository | undefined {
  if (!place.access_key || !place.source_connection_id) return undefined;
  const matches = context.repositories.filter(repository => repository.access_key === place.access_key
    && repository.source_connection_id === place.source_connection_id && repository.source_type === place.source_type
    && repository.repository === place.repository);
  return matches.length === 1 ? matches[0] : undefined;
}

/**
 * 저장소에 접근할 수 있는 계정 목록
 *
 * @param repository 저장소 접근 정보
 * @returns 관측했거나(OBSERVED) 관측 시각이 있는 부분 수집이면 계정 목록, 아니면 빈 배열
 */
function repositoryPeople(repository: ContextRepository | undefined): ContextPerson[] {
  return repository && (repository.status === "OBSERVED" || repository.completeness === "PARTIAL" && repository.observed_at)
    ? repository.people ?? [] : [];
}

/**
 * 노출 위치의 접근 정보 상태
 *
 * @param place 노출 위치
 * @param repository locationAccess가 찾은 저장소
 * @returns 저장소 상태, 없으면 OBSERVED가 아닌 위치의 맥락 상태, 소스 연결 정보가 없으면 REFRESH_REQUIRED,
 *   그 밖에는 UNAVAILABLE
 */
function locationAccessStatus(place: FindingContext["locations"][number], repository: ContextRepository | undefined): string {
  if (repository) return repository.status;
  if (place.context_status && place.context_status !== "OBSERVED") return place.context_status;
  return !place.access_key || !place.source_connection_id ? "REFRESH_REQUIRED" : "UNAVAILABLE";
}

/**
 * 접근 정보의 CSV 내보내기 표
 *
 * 위치·계정마다 한 행이다. 빈 관측, 부분 수집, 미지원 관측도 출처를 지닌 채 남는다.
 *
 * @param context finding 맥락
 * @returns 첫 행이 열 이름인 문자열 표
 */
export function accessRows(context: FindingContext, locations = context.locations): string[][] {
  const rows = [["source_type", "source_connection_id", "source_label", "access_key", "exposure_id", "repository", "path", "status",
    "completeness", "visibility", "login", "name", "role", "read_access", "basis", "evidence_kind", "observed_at", "limitations",
    "location_count", "queried_locations", "unqueried_locations", "omitted_locations", "principal_id", "principal_kind", "permission", "effect"]];
  for (const place of locations) {
    const repository = locationAccess(context, place);
    const people = repositoryPeople(repository);
    for (const person of people.length ? people : [undefined]) {
      rows.push([place.source_type, place.source_connection_id ?? "", place.source_label ?? "", place.access_key ?? "", place.exposure_id,
        place.repository, place.path, locationAccessStatus(place, repository),
        repository?.completeness ?? "UNKNOWN", repository?.visibility ?? "UNKNOWN", person?.login ?? "", person?.name ?? "", person?.role ?? "",
        person?.read_access ?? "UNKNOWN", repository?.basis ?? "", repository?.evidence_kind ?? "", repository?.observed_at ?? "",
        (repository?.limitations ?? []).join(";"), ...[context.location_count, context.queried_locations,
          context.unqueried_locations, context.omitted_locations].map(value => value === undefined ? "" : String(value)),
        person?.principal_id ?? "", person?.principal_kind ?? "UNKNOWN", person?.permission ?? "", person?.effect ?? "UNKNOWN"]);
    }
  }
  return rows;
}

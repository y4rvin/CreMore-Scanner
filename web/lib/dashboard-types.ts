/* 콘솔이 `/api/v1`에서 받아 읽는 응답의 모양
 *
 * 타입만 둔다: 컴포넌트도 helper도 실행되는 코드도 없다. 화면과 떼어 두어 응답에 무엇이 들어 있는지를
 * 그리는 화면을 뒤지지 않고 읽을 수 있고, 화면을 다른 모듈로 옮길 때 계약 전체를 함께 끌고 가지 않는다.
 *
 * 각 타입은 API(cremore/controller의 route와 그 service)가 돌려주는 응답을 옮긴 것이다.
 * API가 빠뜨릴 수 있는 필드는 여기서도 선택 필드로 두어, "수집하지 않음"이 0이 아니라 값 없음으로 화면에 닿는다.
 */

/** 사용 이벤트가 가리킨 리소스 */
type CredentialUsageResource = {
  type?: string;
  name?: string;
};
/** AWS 자격증명 사용 이벤트 하나와 그 근거 출처(Event History·CloudTrail Lake·검사기 자신의 확인 호출 등) */
export type CredentialUsageEvent = {
  event_id: string;
  event_time: string;
  region: string;
  evidence_source: "EVENT_HISTORY" | "CLOUDTRAIL_LAKE" | "SCANNER_MARKER_OBSERVED" | "SCANNER_VERIFICATION" | "CONFIRMED_VERIFICATION_EVENT";
  event_category: "MANAGEMENT" | "DATA" | "UNKNOWN";
  event_source: string;
  event_name: string;
  access_mode: "READ" | "WRITE" | "UNKNOWN";
  outcome: "SUCCEEDED" | "DENIED" | "UNKNOWN";
  error_code?: string;
  source_address?: string;
  source_address_kind?: "IPV4" | "IPV6" | "HOSTNAME" | "AWS_INTERNAL";
  principal_arn?: string;
  principal_name?: string;
  session_issuer_arn?: string;
  source_identity?: string;
  workload_identity?: string;
  session_created_at?: string;
  resources: CredentialUsageResource[];
  // 이 호출이 속한 기법. 스냅샷을 읽을 때 붙인다. 없으면 분류되지 않은 호출이며 일반 트래픽은 대부분 그렇다.
  technique_id?: string;
};
/** 관측한 호출을 기법별로 센 요약 */
type ObservedCallTechniques = {
  revision: string;
  observed: { technique_id: string; technique_name: string; events: number }[];
  classified_events: number;
  total_events: number;
};
/** 리전 하나의 Event History 수집 범위와 상태 */
type CredentialUsageCoverage = {
  region: string;
  status: "COMPLETE" | "CAPPED" | "PARTIAL" | "FAILED" | "PENDING";
  event_scope: string;
  evidence_source: "EVENT_HISTORY";
  events_collected: number;
  error_code?: string;
  window_start: string;
  window_end: string;
  collected_at: string;
};
/** CloudTrail Lake 수집 범위와 상태(설정하지 않았으면 NOT_CONFIGURED) */
type CloudTrailLakeCoverage = {
  configured: boolean;
  status: "NOT_CONFIGURED" | "COMPLETE" | "CAPPED" | "FAILED";
  region?: string;
  event_scope: "MANAGEMENT_AND_DATA";
  evidence_source: "CLOUDTRAIL_LAKE";
  events_collected: number;
  error_code?: string;
  window_start?: string;
  window_end?: string;
  collected_at?: string;
};
/** 정책 시뮬레이션으로 정한 작업 하나의 잠재 허용 여부(실제 세션의 권한 검증이 아니다) */
export type CredentialPotentialAction = {
  action: string;
  service: string;
  decision: "ALLOWED" | "EXPLICIT_DENY" | "IMPLICIT_DENY";
  risk: string;
  missing_context_values: string[];
  organizations_allowed?: boolean;
  permissions_boundary_allowed?: boolean;
  // NAMED(평가 v3): 주체 자신의 Allow 문장이 가리키는 이 ARN(resources)에서만 허용된다.
  resource_scope?: "ALL" | "NAMED";
  resources?: string[];
};
/** 주체의 Allow 문장이 가리키는 ARN 하나에서 `*`가 허용하지 않은 작업을 다시 시뮬레이션한 결과(평가 v3) */
type CredentialNamedResource = {
  resource: string; actions: string[]; allowed: string[]; explicit_deny: string[]; missing_context_values: string[];
  resource_policy: "EVALUATED" | "NONE" | "NOT_READ" | "NOT_SUPPORTED";
  // KMS 키의 경우: 신원 정책은 허용하지만 키 정책이 IAM 정책에 위임하지도, 사용자나 모두에게 직접 허용하지도 않는 작업
  key_policy_blocks?: string[];
  // 조건에 요청 맥락이 필요해 답을 정하지 못한 작업(필요한 키는 resource별 missing_context_values)
  conditional?: string[];
};
/** 신원 정책 문장 하나의 요약(조건은 키 이름만) */
export type IdentityPolicyStatement = { sid: string; effect: "Allow" | "Deny"; actions: string[]; not_actions: string[]; resources: string[]; not_resources: string[]; condition_keys: string[]; truncated: boolean };
/** 주체에 적용되는 신원 정책 하나와 그 문장 */
type IdentityPolicy = { source: string; name: string; arn?: string; aws_managed?: boolean; group?: string; statements: IdentityPolicyStatement[] };
/** 주체의 신원 정책 수집 결과와 요약 */
export type CredentialIdentityPolicies = {
  collection_status: string;
  principal_arn: string;
  principal_type: string;
  collected_at?: string;
  policies: IdentityPolicy[];
  errors: { step: string; error_code: string }[];
  statements_truncated?: boolean;
  summary?: { quarantine_policies?: string[]; deny_all_policies: string[]; allow_all_policies: string[]; permissions_boundary: boolean; boundary_limits_allow_all: boolean; allow_statements: number; deny_statements: number; conditional_statements: number; allowed_actions: string[]; allowed_actions_truncated: boolean };
};
/** IAM SimulatePrincipalPolicy로 평가한 잠재 권한. 실제 STS 세션의 서비스 사용 권한 검증이 아니다 */
export type CredentialPotentialAccess = {
  assessment_version?: number;
  effective_access?: "NOT_EVALUATED";
  resource_arns?: string[];
  request_context?: "NOT_SUPPLIED";
  assessment_status?: "MISSING_CONTEXT" | "SIMULATION_ONLY";
  // PARTIAL: 오류 전에 일부 작업만 결정됐다(cremore/engine/aws/investigation/potential_access_engine.py).
  collection_status: "NOT_COLLECTED" | "NOT_CONFIGURED" | "COMPLETE" | "PARTIAL" | "FAILED" | "UNSUPPORTED";
  evidence_level: "POTENTIAL";
  method: "IAM_SIMULATE_PRINCIPAL_POLICY";
  scope: "CURATED_HIGH_IMPACT_ACTIONS_ON_ALL_RESOURCES" | "CURATED_HIGH_IMPACT_ACTIONS_ON_ALL_AND_NAMED_RESOURCES";
  named_resources?: CredentialNamedResource[];
  named_resources_complete?: boolean;
  principal_arn?: string;
  // 임시 STS 세션이면 실제로 시뮬레이션한, 그 세션이 맡은 역할
  evaluated_role_arn?: string;
  evaluated_at?: string;
  error_code?: string;
  limitations: string[];
  actions: CredentialPotentialAction[];
};
/** 사용 시나리오 그래프의 노드 */
type CredentialScenarioNode = {
  id: string;
  kind: "EXPOSURE" | "CREDENTIAL" | "IDENTITY" | "SESSION" | "WORKLOAD" | "ACTION" | "RESOURCE";
  provider?: string;
  label: string;
  detail?: string;
  account_id?: string;
  region?: string;
  resource_type?: string;
  resource_name?: string;
  location?: string;
  resource_ref?: string;
};
/** 노드 사이의 관계와 그 근거 수준(OBSERVED·INFERRED) */
type CredentialScenarioEdge = {
  from: string;
  to: string;
  relationship: string;
  evidence_level: "OBSERVED" | "INFERRED";
  evidence_source: string;
  event_count: number;
  first_observed_at?: string;
  last_observed_at?: string;
};
/** 관측한 사용 이벤트를 묶은 시나리오 하나 */
type CredentialScenario = {
  id: string;
  provider: string;
  title: string;
  summary: string;
  primary: boolean;
  evidence_level: "OBSERVED" | "INFERRED";
  impact: "WRITE_OBSERVED" | "READ_OBSERVED" | "ATTEMPT_ONLY" | "ACTIVITY_OBSERVED";
  first_observed_at: string;
  last_observed_at: string;
  event_count: number;
  read_count: number;
  write_count: number;
  denied_count: number;
  service_count: number;
  resource_count: number;
  nodes: CredentialScenarioNode[];
  edges: CredentialScenarioEdge[];
};
/** AWS 자격증명 사용 근거 전체(수집 상태·리전 범위·이벤트·시나리오·잠재 권한) */
export type CredentialUsage = {
  credential_class: "LONG_LIVED" | "TEMPORARY_STS" | "UNKNOWN";
  collection_status: "NOT_COLLECTED" | "COMPLETE" | "PARTIAL" | "FAILED" | "ACCOUNT_UNVERIFIED";
  recorded_collection_status?: string;
  collected_account_id?: string | null;
  collected_via?: string;
  region_discovery_status?: "COMPLETE" | "FALLBACK";
  region_discovery_error?: string;
  event_scope: "MANAGEMENT" | "MANAGEMENT_AND_DATA";
  window_start?: string;
  window_end?: string;
  collected_at?: string;
  last_used?: {
    status: "AVAILABLE" | "NO_INFORMATION" | "DENIED" | "FAILED" | "NOT_REQUESTED";
    observed_at: string;
    error_code?: string;
    at?: string;
    service?: string;
    region?: string;
  };
  regions_discovered: number;
  regions_complete: number;
  regions_failed: number;
  regions_capped: number;
  events_per_region?: number;
  requests_used?: number;
  request_limit?: number;
  refresh_job?: { id: string; status: string; error_code?: string | null };
  summary?: { events: number; denied: number;
    services: Record<string, { service: string; calls: number; writes: number; denied: number; last: string | null }>;
    techniques: Record<string, number> };
  events: CredentialUsageEvent[];
  coverage: CredentialUsageCoverage[];
  scenarios: CredentialScenario[];
  cloudtrail_lake: CloudTrailLakeCoverage;
  potential_access: CredentialPotentialAccess;
  techniques?: ObservedCallTechniques;
};

/** 원본 위치(줄·페이지·블록)와 그 좌표의 근거, 원본 링크를 열 수 있는지 */
export type SourceLocation = {
  provider_instance_id?: string; source_api_version?: string; source_server_version?: string; source_deployment?: string;
  source_provider: string; coordinate_basis: "EXACT_ORIGINAL" | "EXTRACTED_TEXT" | "UNCONFIRMED";
  revision?: string; revision_kind?: string; line_start?: number; line_end?: number; extracted_line_start?: number;
  page_id?: string; block_id?: string; block_path?: string; observed_modified_at?: string;
  transform_chain?: string[]; context_status: string;
  original_link: { status: "AVAILABLE" | "CURRENT_ONLY" | "UNAVAILABLE"; url?: string; reason_code?: string; requires_source_auth: boolean; historical_content: boolean };
};

import { Purpose, Renewal, CheckItem, ProviderConnection, HealthItem, healthKey } from "@/console/connection-model";
/* 연동: 마법사가 쓰는 SaaS·클라우드 카탈로그, 마법사가 만드는 SaaS·클라우드 연결, 연결이 맡은 기록의 상태
 * 여기에는 데이터와 규칙만 있고 화면은 page.tsx와 feature-setup.tsx에 있다. 한 SaaS·클라우드에만 있는 규칙은 provider-rules.ts의 rulesOf로 받는다.
 *
 * 카탈로그(GET provider-connections/catalog)가 SaaS·클라우드가 제공하는 것의 유일한 출처다: edition, 대상 필드, 용도별 권한
 * 체크리스트와 4단계 계획 옵션, 추천 순서의 인증 방식. 아래 함수들은 서버와 같은 방식으로 그 규칙을 적용해
 * (cremore/engine/onboarding/connection_catalog_engine.py, onboarding_model.py) 서버가 거절할 것을 마법사가 내놓지 않게 한다. */

import { failureCodeLabel } from "@/components/labels";
import { SERVER_IDENTITY_FAILURES } from "@/console/labels";
import { serviceName } from "@/console/logos";
import { type CredentialRecord, liveIssued } from "@/console/records";
import { fmtDT, josa, type Say } from "@/console/text";
import { ISSUERS, rulesOf, SCAN_RECORD_KINDS } from "@/console/views/integrations/provider-rules";
// 권한 확인에서 빠진 권한을 개수로 보이는 서비스(나머지는 "확인 필요")
const COUNTED_MISSING = new Set(["gitlab"]);
/** 마법사의 용도 순서: 발급 목록을 먼저, 그다음 노출 탐지 */
export const PURPOSE_ORDER: Purpose[] = ["inventory", "exposure"];

/** 필드 입력 종류 */
type FieldKind = "text" | "name" | "url" | "id" | "list" | "secret" | "multiline" | "choice" | "choices" | "number" | "bool";
/** 선택지 하나 (영어·한국어 이름) */
type Option = { id: string; label: string; label_ko: string };
/** 카탈로그가 선언한 입력 필드 (대상·계획·인증) */
export type FieldSpec = {
  product?: boolean;
  schedule?: boolean;
  /** 기본 인증정보와 분리해 접어 두는 선택 설정 */
  advanced?: boolean;
  name: string; label: string; label_ko: string; kind?: FieldKind; required?: boolean; optional?: boolean;
  editions?: string[]; hint?: string; when?: Record<string, string[]>; default?: unknown; options?: Option[];
  description?: string; description_ko?: string;
  /** 이 edition들에서 `default` 대신 쓰는 계획 필드의 기본값 (planFields가 적용한다) */
  edition_defaults?: Record<string, unknown>;
  target_default?: string;
  /** 비워 두면 권한 확인이 찾아 채우는 칸(서버가 하나면 채우고, 여럿이면 화면이 그 값에서 고르게 한다 — setup-rules.ts) */
  filled_by_check?: boolean;
  /** 호환 저장용 필드: 입력·요약에서는 숨기고 계획 본문에는 보존한다. 맥락 칸이면 연결 확인이 물을 때만 그 SaaS·클라우드의
   * 확인 칸(providers.ts signIn.Panel)이 보인다 */
  hidden?: boolean;
  min?: number; max?: number; secret?: boolean; public?: boolean;
  item_kind?: "url" | "text" | "host";
  /** 권한 확인이 찾은 값을 칸에 채우지 않고 '더하기' 제안으로만 보인다(setup-rules.ts suggested), 화면이 붙인 그 제안 */
  suggest_found?: boolean; suggestions?: string[];
  /** 자격 칸: 이 로그인 방법일 때만 보인다(providers.ts signIn.shown), 선택 칸이어도 "(선택)"을 붙이지 않는다,
   * 화면이 파일을 읽어 넣는다(base64면 바이너리, max 바이트까지), 한 줄을 다 쓴다(옆 칸과 나란히 두지 않는다) */
  show?: string; quiet?: boolean; file?: { accept: string; encoding: "text" | "base64"; max: number; pem?: boolean }; wide?: boolean;
  /** 자격 칸: 주 자격(credential) 밖에 따로 봉인하는 역할(선택 칸만 — 칸마다 저장 여부·지우기), 연동 계약 칸이 봉인되는 역할들 */
  role?: string; roles?: string[];
};
/** 용도의 권한 하나. `option`: 그 bool 계획 선택을 켰을 때만 필요, `unless`: 그 선택을 껐거나 없을 때만 필요
 * (점검은 그래도 답한다), `partial`: 없어도 기능은 돌고 그 부분만 빠진다(준비 상태 PARTIAL) */
type Permission = { id: string; label: string; label_ko: string; methods?: string[]; when?: Record<string, string[]>; option?: string; unless?: string; nonempty?: string; selected_types?: string[]; required?: boolean; partial?: boolean };
/** 인증 방식 하나 */
export type Method = {
  id: string; label: string; label_ko: string; renewal: Renewal; purposes: Purpose[]; fields?: FieldSpec[];
  advanced?: boolean; editions?: string[];
  /** 용도별로 이 방식이 쓰이는 edition (방식 전체보다 좁을 때, connection_catalog_engine.methods_for) */
  purpose_editions?: Partial<Record<Purpose, string[]>>;
  /** CreMore가 직접 만드는 자격증명(서비스 앱 키): 필드는 무엇에 쓰는지만 적는다. */
  generated?: boolean;
  auth_first?: { context: string[] };
  /** false면 이미 이 방식으로 인증한 기존 연결에서만 쓸 수 있다 */
  new_setup?: boolean;
  /** 계정 연결 입구에서 계산한 값: 지금은 인증만 하고 콘텐츠는 따로 고른다 */
  authentication_only?: boolean;
  /** OAuth 앱 방식(GitLab): 앱에 적을 돌아오는 주소(서버가 콘솔 주소로 만든다)와 범위 */
  oauth?: { redirect_uri: string; scopes: string[] };
};
/** SaaS·클라우드 분류 */
type Category = "code" | "cloud" | "saas" | "identity";
/** 발급 자격증명의 핵심 메타데이터 (발급 목록 유형의 support 문자열이 주는 순서) */
export const INVENTORY_FIELDS = ["id", "name", "created", "expires", "scopes", "creator", "owner", "last_used", "state"] as const;
export type InventoryField = typeof INVENTORY_FIELDS[number];
/** 수집 유형의 역할: 자격증명, 매칭용 공개 자료, 관련 맥락 */
export const INVENTORY_ROLES = ["credential", "public", "context"] as const;
type InventoryRole = typeof INVENTORY_ROLES[number];
/** 수집 유형의 역할 (선언이 없으면 credential) */
export const inventoryRole = (type: InventoryType): InventoryRole => type.role ?? "credential";
/** 수집 유형 역할의 이름 */
export const inventoryRoleLabel = (role: InventoryRole, L: Say): string => role === "credential"
  ? L("자격증명", "Credentials") : role === "public" ? L("매칭용 공개 자료", "Public material for matching") : L("관련 맥락", "Related context");
/** 유형을 수집하는 방법: 항상(`when`·`editions`가 맞을 때), 또는 계획 옵션으로 */
type Binding = { always?: boolean; field?: string; option?: string; when?: Record<string, string[]>; editions?: string[] };
/** 발급 목록이 수집하는 유형 하나 */
export type InventoryType = {
  id: string; label: string; label_ko: string; description?: string; description_ko?: string; permission?: string;
  credential_type?: string; editions?: string[]; when?: Record<string, string[]>; plan?: Binding[];
  snapshot_only?: boolean; export_type?: string;
  role?: InventoryRole;
  support: string; reasons: Partial<Record<InventoryField, [string, string]>>;
  /** 목록 항목이 이 유형인 수집 (그 SaaS·클라우드 등의 조건) */
  match?: { provider?: string | string[] }[];
};
/** SaaS·클라우드가 선언한, 노출 검사가 읽는 것 */
type ScanItem = {
  id: string; label: string; label_ko: string; description?: string; description_ko?: string; editions?: string[];
  when?: Record<string, string[]>;
};
/** 카탈로그의 SaaS·클라우드 하나 (descriptor) */
export type Descriptor = {
  provider: string; label: string; label_ko: string; category: Category;
  /** 새 연결은 대신 이 SaaS·클라우드로 만든다. 기존 연결은 계속 돈다 */
  replaced_by?: string;
  /** "연결 확인" 한 번: 인증 작업이 대상 찾기·권한 확인·목록까지 잇는다(단추 하나) */
  check_on_sign_in?: boolean;
  editions: (Option & { origin?: boolean; new_setup?: boolean })[]; target?: FieldSpec[];
  purposes: Partial<Record<Purpose, { editions?: string[]; permissions?: Permission[]; plan?: FieldSpec[]; types?: InventoryType[]; scans?: ScanItem[] }>>;
  auth_methods: Method[];
};
/** GET provider-connections/catalog 응답 */
export type Catalog = { purposes: Purpose[]; providers: Descriptor[] };
/** 카탈로그 경로 */
export const CATALOG_PATH = "provider-connections/catalog";

/**
 * 계획이 있고 꺼지지 않은 용도
 *
 * @param c 연결 (plans·feature_enabled)
 * @returns PURPOSE_ORDER 순서의 켜진 용도
 */
export function enabledPurposes(c: Pick<ProviderConnection, "plans" | "feature_enabled">): Purpose[] {
  return PURPOSE_ORDER.filter(p => c.plans[p] && c.feature_enabled?.[p] !== false);
}


/** 연결 상태 목록 경로 */
export const HEALTH_PATH = "operations/connections";

/* ---------- 카탈로그 규칙 ---------- */

/**
 * `when: {대상 필드: [값]}`이 있는 필드·권한이 대상에 적용되는지 (connection_catalog_engine.applies)
 *
 * 값 목록의 `"*"`는 설정된 아무 값이나 뜻한다. `when`이 없으면 늘 적용된다.
 *
 * @param item 필드·권한·유형 정의
 * @param target 연결 대상 값
 * @returns 조건이 모두 맞으면 true
 * @example applies({ when: { kind: ["org"] } }, { kind: "org" }) // true
 */
export function applies(item: { when?: Record<string, string[]> }, target: Record<string, unknown>) {
  return Object.entries(item.when ?? {}).every(([name, values]) => {
    const value = target[name];
    const set = value !== undefined && value !== null && value !== "" && !(Array.isArray(value) && !value.length);
    return values.includes(String(value ?? "")) || (values.includes("*") && set);
  });
}

/** edition 제한이 없거나 그 edition이 들어 있는지 */
const forEdition = (item: { editions?: string[] }, edition: string) => !item.editions?.length || item.editions.includes(edition);

/** 인증 방식 m이 edition에서 용도 p에 쓰이는지: p가 방식의 용도이고, 그 용도의 purpose_editions 안에 edition이 있다 */
const serves = (m: Method, p: Purpose, edition: string) =>
  m.purposes.includes(p) && (m.purpose_editions?.[p] ?? [edition]).includes(edition);

/**
 * edition에서 고른 용도를 모두 맡는 인증 방식 (추천 순, connection_catalog_engine.methods_for)
 *
 * @param d SaaS·클라우드
 * @param purposes 고른 용도 (비었으면 인증만 하는 방식도 낸다)
 * @param edition 제품
 * @param retainedMethod 새 설정에 쓰지 않는 방식이라도 기존 연결이 쓰는 방식이면 남긴다
 * @returns 인증 방식 (인증만 하는 방식은 뒤로)
 */
function methodsFor(d: Descriptor, purposes: Purpose[], edition: string, retainedMethod?: string): Method[] {
  if (purposes.some(p => !d.purposes[p] || (d.purposes[p]?.editions?.length && !d.purposes[p]!.editions!.includes(edition)))) return [];
  return d.auth_methods.filter(method => (method.new_setup !== false || method.id === retainedMethod)
    && (method.purposes.some(p => d.purposes[p] && forEdition(d.purposes[p]!, edition)) || !purposes.length && method.authentication_only)
    && purposes.every(p => serves(method, p, edition)) && forEdition(method, edition))
    .sort((a, b) => Number(Boolean(a.authentication_only)) - Number(Boolean(b.authentication_only)));
}

/** 계획의 선택 때문에 권한이 필요 없는지: `option`이 꺼졌거나, `unless`가 켜졌거나, `nonempty` 필드가 비었다 */
const optedOut = (p: Permission, plan: Values) => Boolean((p.option && plan[p.option] !== true) || (p.unless && plan[p.unless] === true)
  || (p.nonempty && (!plan[p.nonempty] || !plan[p.nonempty].toString().trim()))
  || (p.selected_types && Array.isArray(plan.inventory_types) && !p.selected_types.some(type => (plan.inventory_types as string[]).includes(type))));

/**
 * 인증 방식과 대상에 맞는 용도의 권한 체크리스트 (connection_catalog_engine.permissions_for)
 *
 * @param d SaaS·클라우드
 * @param purpose 용도
 * @param method 인증 방식 id
 * @param target 연결 대상 값
 * @param plan 계획의 선택 (알면 선택 때문에 필요 없는 권한을 뺀다)
 * @returns 권한 목록
 */
export function permissionsFor(d: Descriptor, purpose: Purpose, method: string, target: Record<string, unknown>, plan?: Values): Permission[] {
  // 대상별 발급 목록 유형을 고른 계획이면 이 대상의 선택으로 본다(SaaS·클라우드 규칙 targetKey)
  const targetKey = rulesOf(d.provider).targetKey;
  if (targetKey && purpose === "inventory" && plan?.inventory_types_by_target) {
    const key = targetKey(target);
    const selected = (plan.inventory_types_by_target as unknown as Record<string, unknown>)[key ?? ""];
    if (Array.isArray(selected)) plan = { ...plan, inventory_types: selected };
  }
  return (d.purposes[purpose]?.permissions ?? []).filter(p => (!p.methods?.length || p.methods.includes(method)) && applies(p, target)
    && (!plan || !optedOut(p, plan)));
}

/** SaaS·클라우드가 제공하는 용도 (PURPOSE_ORDER 순) */
function purposesOf(d: Descriptor): Purpose[] {
  return PURPOSE_ORDER.filter(p => d.purposes[p]);
}

/**
 * edition에서 쓸 수 있는 인증 방식이 있는 용도
 *
 * 화면에 보일 자격만 따진다. 권한과 사용 자격은 SaaS·클라우드 점검이 확인한다.
 *
 * @param d SaaS·클라우드
 * @param edition 제품
 * @returns 용도 목록
 */
export function purposesForEdition(d: Descriptor, edition: string): Purpose[] {
  return purposesOf(d).filter(p => methodsFor(d, [p], edition).length > 0);
}

/** 연동 화면의 입구: 계정(발급 목록) 또는 노출 검사 */
export type CollectionEntry = "account" | "exposure";
/**
 * 입구에 맞게 용도를 나눈 descriptor
 *
 * 새 발급 목록 연결과 콘텐츠 검사를 나누되 기존 연결의 소유는 바꾸지 않는다. 계정 입구에서, 남은 용도를 하나도 맡지 않고
 * 노출 검사를 맡는 auth_first 방식은 인증만 하는 방식(authentication_only)이 된다.
 *
 * @param d SaaS·클라우드
 * @param entry 입구
 * @returns 그 입구의 용도만 남긴 descriptor
 */
export function forCollectionEntry(d: Descriptor, entry: CollectionEntry): Descriptor {
  const purposes = Object.fromEntries(Object.entries(d.purposes).filter(([p]) => entry === "exposure" ? p === "exposure" : p !== "exposure"));
  return { ...d, purposes, auth_methods: d.auth_methods.map(method => ({ ...method,
    authentication_only: entry === "account" && Boolean(method.auth_first) && method.purposes.includes("exposure")
      && !method.purposes.some(p => purposes[p]),
  })) };
}

/** 용도가 카드의 입구에 속하는지: 콘텐츠 검사는 exposure, 다른 기능은 account (입구가 없으면 모두) */
export const inEntryView = (p: Purpose, entry?: CollectionEntry) => !entry || (p === "exposure") === (entry === "exposure");
/**
 * 콘텐츠 검사 카드의 이름과 로고
 *
 * @param d SaaS·클라우드
 * @param L 문구 고르기 함수
 * @returns SaaS·클라우드가 정한 이름(SaaS·클라우드 규칙 scanEntry), 없으면 서비스 이름 — 카드가 놓인 구역 제목이 이미 "콘텐츠 검사 위치 연동"이다
 *   ("GitHub · 콘텐츠 검사"처럼 되풀이하고 Amazon S3·Slack만 붙지 않아 들쭉날쭉, "Subversion(SVN) · 콘텐츠 검사"는 두 줄로 꺾였다)
 */
export function scanEntryOf(d: Descriptor, L: Say): { title: string; logo: string } {
  return namedScanEntry(d) ?? { title: label(d, L), logo: d.provider };
}

/** 콘텐츠 검사가 SaaS·클라우드 이름 대신 쓰는 제 이름과 로고, 없으면 null */
export const namedScanEntry = (d: Descriptor): { title: string; logo: string } | null => rulesOf(d.provider).scanEntry ?? null;


/** 입력 값 (필드 이름별 문자열·bool·문자열 배열) */
export type Values = Record<string, string | boolean | string[]>;

/** 필드 종류에 맞는 입력 기본값 (목록은 쉼표로 이은 글) */
function defaultOf(field: FieldSpec): string | boolean | string[] {
  const kind = field.kind ?? "text";
  if (kind === "bool") return field.default === true;
  if (kind === "choices") return Array.isArray(field.default) ? field.default.map(String) : [];
  if (field.default === undefined || field.default === null) return "";
  return Array.isArray(field.default) ? field.default.join(", ") : String(field.default);
}

/**
 * 필드들의 입력 기본값
 *
 * @param fields 필드 정의
 * @returns 필드 이름별 기본값
 */
function defaults(fields: FieldSpec[]): Values {
  return Object.fromEntries(fields.map(field => [field.name, defaultOf(field)]));
}

/**
 * 저장된 대상·계획 값을 입력이 갖는 모양으로 바꿈 (목록은 쉼표로 이은 글)
 *
 * @param fields 필드 정의
 * @param stored 저장된 값
 * @returns 입력 값 (저장된 값이 없으면 기본값)
 */
export function valuesOf(fields: FieldSpec[], stored: Record<string, unknown>): Values {
  const out = defaults(fields);
  for (const field of fields) {
    const value = stored[field.name];
    if (value === undefined || value === null) continue;
    if (field.kind === "bool") out[field.name] = value === true;
    else if (field.kind === "choices") out[field.name] = Array.isArray(value) ? value.map(String) : [];
    else out[field.name] = Array.isArray(value) ? value.join(", ") : String(value);
  }
  return out;
}





/**
 * 적용되는 계획 필드 (기본값을 맞춘다)
 *
 * 새 계획은 edition 기본값으로 시작한다(onboarding_model.validated_fields). 저장된 계획에 나중에 생긴 옵션이 없으면 기본
 * default를 쓴다. target_default가 있고 대상에 그 값이 있으면 그 값을 기본값으로 쓴다.
 *
 * @param d SaaS·클라우드
 * @param purpose 용도
 * @param edition 제품
 * @param target 연결 대상 값
 * @param saved 저장된 계획인지
 * @returns 계획 필드
 */
export function planFields(d: Descriptor, purpose: Purpose, edition: string, target: Record<string, unknown>, saved = false): FieldSpec[] {
  return (d.purposes[purpose]?.plan ?? []).filter(field => forEdition(field, edition) && applies(field, target))
    .map(field => field.target_default && field.target_default in target ? { ...field, default: target[field.target_default] }
      : !saved && field.edition_defaults && edition in field.edition_defaults ? { ...field, default: field.edition_defaults[edition] } : field);
}

/** 대상에 대한 발급 목록 유형 하나: 늘 수집하거나(필드 없음) 계획 옵션이 켜진 동안 수집한다 */
type TypeChoice = { type: InventoryType; field?: FieldSpec; option?: string; on: boolean };

/**
 * edition과 대상에서 발급 목록이 수집하는 유형과, 각각 켜는 방법
 *
 * 처음 맞는 binding이 정한다. binding이 있는데 맞는 것이 없는 유형은 넣지 않는다.
 *
 * @param d SaaS·클라우드
 * @param edition 제품
 * @param target 연결 대상 값
 * @param fields 계획 필드
 * @param values 계획 입력 값
 * @returns 유형과 그 필드·옵션, 지금 켜져 있는지
 */
export function typeChoices(d: Descriptor, edition: string, target: Record<string, unknown>, fields: FieldSpec[], values: Values): TypeChoice[] {
  const out: TypeChoice[] = [];
  for (const type of d.purposes.inventory?.types ?? []) {
    if (!forEdition(type, edition) || !applies(type, target)) continue;
    if (!type.plan?.length) { out.push({ type, on: true }); continue; }
    const binding = type.plan.find(item => item.always ? forEdition(item, edition) && applies(item, target) : fields.some(field => field.name === item.field));
    if (!binding) continue;
    const field = binding.always ? undefined : fields.find(item => item.name === binding.field);
    if (!field) { out.push({ type, on: true }); continue; }
    const value = values[field.name];
    const on = binding.option ? Array.isArray(value) && value.includes(binding.option)
      : field.kind === "bool" ? value === true : Array.isArray(value) ? value.length > 0 : typeof value === "string" && Boolean(value.trim());
    out.push({ type, field, option: binding.option, on });
  }
  return out;
}





const split = (text: string) => text.split(/[\s,]+/).map(part => part.trim()).filter(Boolean);

/**
 * 입력 값을 API가 받는 모양으로 바꿈
 *
 * 빈 필드는 빼고, 목록은 나누고, 숫자는 정수로, 여러 줄 글은 그대로, 나머지 글은 앞뒤 공백을 지운다.
 *
 * @param fields 필드 정의
 * @param values 입력 값
 * @returns API 본문의 필드 값
 */
export function payload(fields: FieldSpec[], values: Values): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const field of fields) {
    const value = values[field.name];
    const kind = field.kind ?? "text";
    if (kind === "bool") { if (typeof value === "boolean") out[field.name] = value; continue; }
    if (kind === "choices") { if (Array.isArray(value)) out[field.name] = value; continue; }
    if (typeof value !== "string" || !value.trim()) continue;
    if (kind === "list") out[field.name] = split(value);
    else if (kind === "number") { const n = Number(value); out[field.name] = Number.isInteger(n) ? n : value; }
    else if (kind === "multiline") out[field.name] = value;
    else out[field.name] = value.trim();
  }
  return out;
}

/**
 * 계획을 API 본문으로 바꾼다. SaaS·클라우드 규칙(planBody)이 본문을 고친다.
 *
 * @param provider SaaS·클라우드 코드
 * @param purpose 수집 목적
 * @param fields 계획 필드
 * @param values 입력값
 * @returns API 계획 본문
 */
export function planPayload(provider: string, purpose: Purpose, fields: FieldSpec[], values: Values): Record<string, unknown> {
  const body = payload(fields, values);
  rulesOf(provider).planBody?.(purpose, values, body);
  return body;
}



/** 카탈로그 항목의 화면 언어 이름 */
// 서비스(카탈로그 항목)이고 한국어·영어 이름이 같은 브랜드 이름이면 로고 표의 서비스 이름(`serviceName`) — 연동 화면만 카탈로그 이름
// "Amazon Web Services"를 보여 대시보드·발급·알림의 "AWS"와 섞였다. 서버 카탈로그 값은 그대로 둔다:
// 이미 만든 연결의 기본 이름("Amazon Web Services · …")을 connectionTitle이 그 값으로 알아본다. 화면 언어 이름이 따로 있는 서비스(S3 호환 저장소)는 그대로
export const label = (item: { label: string; label_ko: string; provider?: string }, L: Say) =>
  item.provider && item.label === item.label_ko ? serviceName(item.provider, item.label) : L(item.label_ko, item.label);

/**
 * 권한 이름: 화면 언어로. 한국어 이름표가 원래 이름(IAM 동작·범위·역할)을 함께 싣기 때문이다. 그 SaaS·클라우드 화면의 이름이
 * 번역되지 않는 곳(GitHub 권한 이름)만 영문 그대로
 *
 * @param provider SaaS·클라우드 ID
 * @param permission 카탈로그 권한 항목
 * @param L 언어 선택 함수
 * @returns 보일 이름
 */
export function permissionName(provider: string, permission: { label: string; label_ko: string }, L: Say) {
  return rulesOf(provider).nativePermissionNames ? permission.label : L(permission.label_ko, permission.label);
}

/** 점검 항목(권한) 이름. 카탈로그에 없는 옛 응답은 ID로 보인다 */
export function checkLabel(provider: string, id: string, permission: { label: string; label_ko: string } | undefined, L: Say) {
  return permission ? permissionName(provider, permission, L) : id;
}

/**
 * 연결이 가리키는 대상을 몇 낱말로 (예: "acme", "123456789012 +1")
 *
 * @param d SaaS·클라우드
 * @param c 연결 (target·name)
 * @returns 첫 대상 필드 값(목록이면 '첫 값 +나머지 수'), 여러 루트(version 2)면 루트마다의 요약을 쉼표로, 없으면 연결 이름
 */
function targetSummary(d: Descriptor | undefined, c: Pick<ProviderConnection, "target" | "name">): string {
  if (c.target.version === 2 && Array.isArray(c.target.roots)) {
    const roots: { target: Record<string, unknown> }[] = c.target.roots;
    const each = roots.map(r => targetSummary(d, { name: c.name, target: r.target }));
    // 대상마다 같은 값(자체 운영 GitLab의 호스트)만 나오면 한 번만 보이고 대상마다 다른 값(그룹)을 잇는다 — 호스트가 그룹 수만큼
    // 되풀이됐다("GitLab · host, host, host")
    const own = roots.map(r => Object.entries(r.target).filter(([key, value]) => typeof value === "string" && value && !(key in c.target))
      .map(([, value]) => value).join("/"));
    if (each.length > 1 && each.every(value => value === each[0]) && own.every(Boolean)) return `${each[0]} · ${own.join(", ")}`;
    return each.join(", ");
  }
  for (const field of d?.target ?? []) {
    const value = c.target[field.name];
    if (typeof value === "string" && value && field.kind !== "choice" && field.kind !== "multiline") return value;
    if (Array.isArray(value) && value.length) return value.length > 1 ? `${value[0]} +${value.length - 1}` : String(value[0]);
  }
  return c.name;
}


/**
 * 연결 행의 둘째 줄
 *
 * 운영자가 붙인 이름, 기본 이름("<서비스> · org")이면 연결이 가리키는 대상, 서비스 이름만 되풀이하게 되면 "".
 *
 * @param d SaaS·클라우드
 * @param c 연결 (name·target)
 * @returns 둘째 줄 글
 */
export function shortName(d: Descriptor | undefined, c: Pick<ProviderConnection, "name" | "target">) {
  // 관리자가 붙인 이름을 그대로 보인다(서비스 이름 머리만 뗀다). 이름이 서비스 이름뿐이면 대상으로 가른다
  const prefix = d ? `${d.label} · ` : "";
  if (!prefix) return c.name;
  // 서버 기본 이름의 대상 주소는 "https://"를 떼고 보인다(줄마다 되풀이 — "Jenkins · https://ci.corp"). http://는 남긴다(암호화 안 됨을 알림)
  const rest = c.name.startsWith(prefix) ? c.name.slice(prefix.length).replace(/^https:\/\//i, "") : c.name;
  // 이름이 UUID(예: Notion 워크스페이스 ID)면 앞 8자만 — 전체는 줄 이름 풍선에(36자 ID가 잘려 보였다)
  const short = rest.replace(/^([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=$|\s)/i, "$1…");
  return rest === d!.label ? targetSummary(d, c) : short;
}

/** 수집 이름 끝의 용도 코드(예: 'GitHub · org · inventory', 'GitLab · host · tokens', 'Slack · ws · apps')를 화면 말로 — 알림·운영 상태·수집 선택 창이 같이 쓴다 */
const PURPOSE_WORD: Record<string, [string, string]> = {
  inventory: ["발급 목록", "Inventory"], tokens: ["발급 목록", "Inventory"], exposure: ["노출 탐지", "Exposure detection"],
  apps: ["앱", "Apps"], audit: ["감사 로그", "Audit log"], "SSO authorizations": ["SSO 승인", "SSO authorizations"],
  "site admin": ["사이트 관리자", "Site admin"],
};

/**
 * 연결 이름의 " · "로 나뉜 마디 가운데 용도 코드만 화면 말로 바꾼다(모르는 마디는 그대로)
 *
 * @example purposeWords("GitHub · example-org · inventory", L) // "GitHub · example-org · 발급 목록"
 */
export function purposeWords(raw: string, L: Say): string {
  return raw.split(" · ").map(part => PURPOSE_WORD[part] ? L(...PURPOSE_WORD[part]) : part).join(" · ");
}

/**
 * 수집 선택 창·첫 수집 알림의 수집 이름: 뒤에 기능 이름("발급 목록 수집")이 붙으므로 끝의 발급 목록 코드는 떼고, 나머지 용도 코드는 화면 말로
 *
 * @example collectionTitle("GitLab · gitlab.corp/acme · tokens", L) // "GitLab · gitlab.corp/acme"
 * @example collectionTitle("Slack · acme · apps", L) // "Slack · acme · 앱"
 */
export function collectionTitle(raw: string, L: Say): string {
  return purposeWords(raw.replace(/ · (?:inventory|tokens)$/, ""), L);
}

/** 하위 대상 이름이 연동 이름을 되풀이하면("GitHub · 조직" › "GitHub · 조직 · identities") 남는 부분만(수집 실행 상세·감사 SaaS·클라우드 이벤트 탭이 같이 쓴다), 용도 코드는 화면 말로
 * ("inventory"·"identities"가 원문으로 남았다) */
export function childPart(parent: string, child: string, L: Say) {
  // 접두는 구분자까지 본다 — "GitHub · acme"가 "GitHub · acme-labs · …"의 앞이라 "-labs · …"가 남았다
  if (child === parent || child.startsWith(`${parent} `)) return purposeWords(child.slice(parent.length).replace(/^\s*[·›]\s*/, ""), L);
  // 하위 위치 이름이 연결 이름과 같은 대상을 다시 말하면 되풀이하지 않는다("Jenkins · https://ci.corp › https://ci.corp",
  // "Subversion(SVN) · 주소 › SVN · 주소"). 빈 글이면 부르는 쪽이 › 를 붙이지 않는다
  // 연결 이름은 "https://"를 뗀 채 보이므로(shortName) 대상도 떼고 견준다
  const target = (child.split(" · ").pop() ?? child).replace(/^https:\/\//i, "");
  return parent.endsWith(target) ? "" : purposeWords(child, L);
}

/**
 * 연결을 가리키는 한 줄 이름(연동 서비스 목록과 같은 이름): 화면 언어의 서비스 이름 · 둘째 줄(`shortName`)
 *
 * 서버 기본 이름은 "<카탈로그 영어 이름> · 대상"이라 그대로 보이면 한국어 화면에 "S3-compatible storage · …"처럼 영어가 섞이고
 * 테넌트 UUID가 통째로 보였다.
 *
 * @param d SaaS·클라우드(카탈로그), 모르거나 이름이 카탈로그 이름으로 시작하지 않으면 연결 이름 그대로
 * @param c 연결 (name·target)
 * @param L 화면 언어 문구 고르기
 * @example connectionTitle(s3Compatible, { name: "S3-compatible storage · https://minio.corp:9000", target }, L) // "S3 호환 저장소 · https://minio.corp:9000"
 */
export function connectionTitle(d: Descriptor | undefined, c: Pick<ProviderConnection, "name" | "target">, L: Say): string {
  // 카탈로그 영어 이름으로 시작하는 서버 기본 이름만 고친다 — 하위 위치 이름("SVN · 주소"·"S3 호환 · 이름")과 관리자가 붙인 이름은 그대로
  if (!d || !(c.name === d.label || c.name.startsWith(`${d.label} · `))) return c.name;
  const title = label(d, L), rest = shortName(d, c);
  // 둘째 줄이 이미 서비스 이름으로 시작하면 그것만("AWS · AWS 조직 (prod)"처럼 서비스가 두 번 나오지 않게)
  return rest && rest !== title ? rest.startsWith(`${title} `) ? rest : `${title} · ${rest}` : title;
}

/**
 * 연동 현황 표의 "대상" 칸과 연동 서비스 추가 카드의 연결 고르기 메뉴: 서비스 이름 없이 이 연결이 보는 곳만
 *
 * 대상은 카탈로그의 대상 칸 순서로 "종류 낱말 + 값"(종류 낱말은 칸 이름에서 — "최상위 그룹 경로" → "그룹"), 주소·호스트 칸은 값만
 * ("https://"를 뗀다). 이 판에 쓰지 않는 칸(GitLab.com의 호스트처럼 서버가 채운 기본 공개 주소)은 뺀다. 값이 셋 이상이면 앞 둘 + "외 n".
 * 이름은 관리자가 붙인 것만(서버 기본 이름 "<카탈로그 이름> · …"은 대상과 같은 말이라 빈 글).
 *
 * @param d SaaS·클라우드(카탈로그)
 * @param c 연결 (name·target·edition)
 * @param L 화면 언어 문구 고르기
 * @returns name 관리자가 붙인 이름, text 보일 대상 글, full 값을 다 적은 대상 글(풍선)
 * @example connectionTarget(gitlab, { name: "GitLab", edition: "cloud", target: { host: "gitlab.com", version: 2, roots } }, L)
 *   // { name: "", text: "그룹 example-org, example-group", full: "그룹 example-org, example-group" }
 */
export function connectionTarget(d: Descriptor | undefined, c: Pick<ProviderConnection, "name" | "target"> & { edition?: string }, L: Say) {
  const named = !d || !(c.name === d.label || c.name.startsWith(`${d.label} · `));
  const { version, roots, ...context } = c.target;
  const records: Record<string, unknown>[] = version === 2 && Array.isArray(roots) ? roots.map(r => ({ ...context, ...r.target })) : [c.target];
  const bare = (text: string) => text.replace(/\s*\([^)]*\)/g, "").trim();
  const word = (text: string) => bare(text).replace(/\s+(IDs?|경로|이름|path|name)$/i, "").split(/\s+/).pop() ?? "";
  const parts = (d?.target ?? []).filter(f => !f.hidden && !["bool", "choice", "multiline"].includes(f.kind ?? "")
    && (!f.editions || !c.edition || f.editions.includes(c.edition))).flatMap(f => {
    const values = [...new Set(records.flatMap(r => r[f.name]).filter((v): v is string => typeof v === "string" && Boolean(v)))]
      .map(v => v.replace(/^https:\/\//i, ""));
    if (!values.length) return [];
    const kind = /(주소|호스트)$/.test(bare(f.label_ko)) ? "" : L(word(f.label_ko), word(f.label).replace(/^./, s => s.toUpperCase()));
    const shown = values.map(v => v.replace(/^([0-9a-f]{8})-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i, "$1…"));
    const list = shown.length > 2 ? L(`${shown[0]}, ${shown[1]} 외 ${shown.length - 2}`, `${shown[0]}, ${shown[1]} +${shown.length - 2} more`) : shown.join(", ");
    return [[kind ? `${kind} ${list}` : list, kind ? `${kind} ${values.join(", ")}` : values.join(", ")]];
  });
  // 대상 칸에서 읽을 값이 없으면 서버 기본 이름의 뒷부분
  const rest = named || parts.length ? "" : shortName(d, c);
  const text = parts.map(p => p[0]).join(" · ") || (rest === d?.label ? "" : rest);
  return { name: named ? c.name : "", text, full: parts.map(p => p[1]).join(" · ") || text };
}

/**
 * 서비스 이름이 앞에 붙은 연결 이름(대시보드 연동 필요 띠·알림·통합 검색): 관리자가 붙인 이름("prod")에도 서비스가 보이게
 * "AWS · prod", 이미 서비스 이름으로 시작하면 그대로
 *
 * @param d 그 서비스의 카탈로그 서술자(없으면 서버 이름 그대로에 서비스만 붙인다)
 * @param c 연결 이름·대상
 * @param provider 서비스 ID
 * @param L 화면 언어 문구 고르기
 */
export function serviceConnectionTitle(d: Descriptor | undefined, c: Pick<ProviderConnection, "name" | "target">, provider: string, L: Say): string {
  const title = connectionTitle(d, c, L), service = serviceName(provider);
  const starts = [service, d?.label, d?.label_ko].some(word => word && (title === word || title.startsWith(`${word} · `) || title.startsWith(`${word} `)));
  return starts ? title : `${service} · ${title}`;
}

/* ---------- 권한 점검 ---------- */

/** 지금의 연결에 대해 점검이 답했는지 (마지막 요청 뒤에 점검했고 낡지 않았다) */
export function checked(c: ProviderConnection) {
  const at = Date.parse(c.checks.checked_at ?? ""), asked = Date.parse(c.checks.requested_at ?? "");
  return Boolean(c.checks.checked_at) && !c.checks.stale && (Number.isNaN(asked) || at >= asked);
}

/**
 * 연결의 점검 결과 항목
 *
 * descriptor가 있으면 꺼진 옵션 때문에 필요 없는 권한 항목은 뺀다.
 *
 * @param c 연결
 * @param purposes 볼 용도 (기본은 연결의 용도)
 * @param d SaaS·클라우드
 * @param plans 지금 고르는 계획, 없으면 저장된 계획이나 그 기본값
 * @returns 점검 항목
 */
export function checkItems(c: ProviderConnection, purposes: Purpose[] = c.purposes, d?: Descriptor,
  plans?: Partial<Record<Purpose, Values>>): CheckItem[] {
  return purposes.flatMap(p => {
    const items = c.checks.results[p]?.items ?? [];
    if (!d) return items;
    const plan = plans?.[p] ?? valuesOf(planFields(d, p, c.edition, c.target ?? {}, p in (c.plans ?? {})), c.plans?.[p] ?? {});
    // 권한 하나가 여러 옵션(또는 방식)에 선언될 수 있다: 이 연결의 방식과 대상에 해당하는 선언 가운데 어느 것도
    // 필요로 하지 않을 때만 숨긴다(permissionsFor가 고르는 방식과 같다)
    const declared = (d.purposes[p]?.permissions ?? []).filter(item => (!item.methods?.length || item.methods.includes(c.auth_method))
      && applies(item, c.target ?? {}));
    const needed = new Set(declared.filter(item => item.required !== false && !optedOut(item, plan)).map(item => item.id));
    const off = new Set(declared.map(item => item.id).filter(id => !needed.has(id)));
    return items.filter(item => !off.has(item.permission));
  });
}

/**
 * 점검 항목의 요약
 *
 * @param items 점검 항목
 * @returns 항목이 없으면 none, 하나라도 MISSING이면 missing, ERROR면 error, NOT_REPORTED면 unreported, 그 밖에는 ok
 */
export function checkSummary(items: { status: string }[]): "ok" | "missing" | "error" | "unreported" | "none" {
  if (!items.length) return "none";
  if (items.some(item => item.status === "MISSING")) return "missing";
  if (items.some(item => item.status === "ERROR")) return "error";
  if (items.some(item => item.status === "NOT_REPORTED")) return "unreported";
  return "ok";
}

/**
 * 보류된 권한 확인의 요약. 확인하지 못한 것을 실제 권한 거부로 표시하지 않는다.
 *
 * @param summary 점검 항목의 요약
 * @param L 문구 선택 함수
 * @returns 권한 부족·확인 실패·미확인을 구분한 짧은 표시
 */
export function checkIssueText(summary: ReturnType<typeof checkSummary>, L: Say): string {
  return summary === "missing" ? L("권한 부족", "Access missing")
    : summary === "error" ? L("확인 실패", "Check failed") : L("권한 미확인", "Access unverified");
}


// 점검 항목 detail 코드의 문구
const DETAILS: Record<string, [string, string]> = {
  S3_COMPATIBLE_LIST_BUCKETS_DENIED: ["이 키는 버킷 목록을 읽지 못합니다. 검사할 버킷 이름을 고급 설정의 '버킷 이름' 칸에 한 줄에 하나씩 적으세요.", "This key cannot list buckets. Enter the buckets to scan in the 'Bucket names' field under advanced settings, one per line."],
  S3_COMPATIBLE_BUCKET_REQUIRED: ["읽을 버킷이 없습니다. 고급 설정의 '버킷 이름' 칸에 검사할 버킷을 적거나 키에 버킷 목록 권한을 주세요.", "No bucket to read. Enter the buckets to scan in the 'Bucket names' field under advanced settings, or let the key list buckets."],
  S3_COMPATIBLE_ACCESS_DENIED: ["버킷 읽기가 거절되었습니다. 이 키에 s3:ListBucket·s3:GetObject를 주세요.", "Reading the bucket was denied. Grant this key s3:ListBucket and s3:GetObject."],
  S3_COMPATIBLE_BUCKET_NOT_FOUND: ["그런 버킷이 없습니다. 버킷 이름을 확인하세요.", "No such bucket. Check the bucket name."],
  S3_COMPATIBLE_KEY_REJECTED: ["저장소가 이 접근 키를 거절했습니다. 접근 키·비밀 키를 다시 넣으세요(오래된 저장소면 서명 방식을 v2로 바꿔 보세요).", "The storage rejected this access key. Enter the access key and secret key again (for older storage, try signature v2)."],
  S3_COMPATIBLE_UNREACHABLE: ["저장소에 닿지 않습니다. 주소·포트와 CreMore 서버에서 그 주소로 나가는 방화벽을 확인하세요.", "The storage cannot be reached. Check the address, port and the firewall from the CreMore server to it."],
  S3_COMPATIBLE_ADDRESSING_UNDETECTED: ["버킷이 경로 방식·가상 호스트 방식 어느 쪽으로도 답하지 않았습니다. 주소가 S3 API 주소인지 확인하세요.", "The bucket answered neither path-style nor virtual-hosted requests. Check that the address is the S3 API address."],
  S3_COMPATIBLE_ADDRESS_WRONG: ["이 주소에서 S3 API가 답하지 않습니다. 웹 콘솔 주소가 아니라 저장소의 S3 API 주소·포트를 적으세요(MinIO 기본 API 포트는 9000).", "No S3 API answers at this address. Enter the storage S3 API address and port, not its web console (MinIO's default API port is 9000)."],
  S3_COMPATIBLE_HOST_READ_AS_BUCKET: ["저장소가 이 주소의 호스트 이름을 버킷 이름으로 읽었습니다. 저장소에 설정된 S3 주소 이름(Ceph는 rgw_dns_name)이나 IP 주소를 적으세요.", "The storage read this host name as a bucket name. Enter the S3 host name set on the storage (Ceph: rgw_dns_name) or its IP address."],
  S3_COMPATIBLE_SIGNATURE_V2_REQUIRED: ["이 저장소는 서명 v4를 받지 않습니다. 고급 설정의 서명 방식을 v2로 바꿨으니 '권한 확인'을 다시 누르세요.", "This storage does not accept signature v4. The signature under advanced settings is now v2; run the permission check again."],
  JENKINS_TOKEN_REJECTED: ["Jenkins가 이 사용자·API 토큰을 거절했습니다. Jenkins › 검사용 사용자 › Security › API Token에서 토큰을 새로 만들어 넣으세요.", "Jenkins refused this user and API token. Create a new token under the scanning user's Security › API Token in Jenkins and enter it."],
  JENKINS_ADDRESS_REFUSED: ["이 주소는 CreMore가 닿지 않는 주소(자기 자신·링크 로컬·클라우드 메타데이터)로 풀립니다. Jenkins 서버의 주소를 적으세요.", "This address resolves to a place CreMore does not reach (itself, link-local or cloud metadata). Enter the Jenkins server's address."],
  JENKINS_UNREACHABLE: ["Jenkins에 닿지 않습니다. 주소·포트와 CreMore 서버에서 그 주소로 나가는 방화벽을 확인하세요.", "Jenkins cannot be reached. Check the address, port and the firewall from the CreMore server to it."],
  JENKINS_ADDRESS_WRONG: ["이 주소에서 Jenkins API가 답하지 않습니다. 브라우저로 Jenkins 첫 화면을 여는 주소 그대로 적으세요(하위 경로 포함, 예: ci.example.com/jenkins).", "No Jenkins API answers at this address. Enter the address that opens the Jenkins home page in a browser (include any sub-path, e.g. ci.example.com/jenkins)."],
  JENKINS_NO_JOBS_VISIBLE: ["검사용 사용자에게 보이는 작업이 없습니다. Jenkins에서 이 사용자에게 Overall/Read와 Job/Read를 주세요.", "The scanning user sees no jobs. Give this user Overall/Read and Job/Read in Jenkins."],
  JENKINS_CONFIG_READ_DENIED: ["작업 설정(config.xml)은 건너뜁니다. 작업 설정도 검사하려면 검사용 사용자에게 Job/ExtendedRead를 주세요.", "Job settings (config.xml) are skipped. To scan them too, give the scanning user Job/ExtendedRead."],
  GIT_HOST_TOKEN_REJECTED: ["서버가 이 접근 토큰을 거절했습니다. 토큰이 만료·삭제되지 않았는지 보고 새로 만들어 넣으세요.", "The server refused this access token. Check that it has not expired or been deleted, then create a new one and enter it."],
  GIT_HOST_SCOPE_MISSING: ["토큰에 저장소 읽기 권한이 없습니다. 저장소 읽기 토큰을 새로 만들어 넣으세요(Gitea·Forgejo: read:repository, Bitbucket: Repository Read 또는 read:repository:bitbucket, Data Center: 프로젝트·저장소 읽기).", "The token cannot read repositories. Create a repository read token and enter it (Gitea/Forgejo: read:repository, Bitbucket: Repository Read or read:repository:bitbucket, Data Center: project or repository read)."],
  GIT_HOST_UNREACHABLE: ["서버에 닿지 않습니다. 주소·포트와 CreMore 서버에서 그 주소로 나가는 방화벽을 확인하세요.", "The server cannot be reached. Check the address, port and the firewall from the CreMore server to it."],
  GIT_HOST_ADDRESS_WRONG: ["이 주소에서 Git 서버 API(Gitea·Forgejo·Bitbucket)가 답하지 않습니다. 브라우저로 첫 화면을 여는 주소 그대로 적으세요(하위 경로 포함, 예: git.example.com/gitea).", "No Git server API (Gitea, Forgejo or Bitbucket) answers at this address. Enter the address that opens the home page in a browser (include any sub-path, e.g. git.example.com/gitea)."],
  GIT_HOST_WORKSPACE_NOT_FOUND: ["그런 워크스페이스가 없거나 이 토큰으로 볼 수 없습니다. bitbucket.org/<워크스페이스>의 이름을 확인하세요.", "No such workspace, or this token cannot see it. Check the name in bitbucket.org/<workspace>."],
  GIT_HOST_NO_REPOSITORIES: ["이 토큰에 보이는 저장소가 없습니다. 검사할 저장소를 읽을 수 있는 토큰인지 확인하세요(사용자 토큰이면 그 사용자를 조직·저장소에 넣고, 워크스페이스·프로젝트·저장소 토큰이면 그 범위에서 만드세요).", "This token sees no repositories. Check that it can read the repositories to scan (for a user token add that user to the organizations or repositories; for a workspace, project or repository token create it in that scope)."],
  GIT_HOST_PROTOCOL_V2_MISSING: ["서버가 git 프로토콜 v2를 쓰지 않아 예전 커밋은 건너뜁니다. 서버의 git을 2.18 이상으로 올리고 v2를 켜세요(Gitea·Forgejo: [git] ENABLE_AUTO_GIT_WIRE_PROTOCOL).", "The server does not speak git protocol v2, so earlier commits are skipped. Use git 2.18 or later on the server and turn v2 on (Gitea/Forgejo: [git] ENABLE_AUTO_GIT_WIRE_PROTOCOL)."],
  GIT_HOST_GIT_DENIED: ["서버가 git 받기를 거절해 예전 커밋은 건너뜁니다. 서버의 git HTTP 받기가 켜져 있는지, 토큰이 git으로 저장소를 읽을 수 있는지 확인하세요.", "The server refused git downloads, so earlier commits are skipped. Check that git over HTTP is on and that the token can read repositories with git."],
  GIT_HOST_TOKEN_BROADER_THAN_NEEDED: ["이 토큰은 저장소에 쓰기(push)도 됩니다. 읽기만 되는 토큰으로 바꾸세요.", "This token can also write (push) to repositories. Replace it with a read-only token."],
  GIT_HOST_ADDRESS_REFUSED: ["이 주소는 CreMore가 닿지 않는 주소(자기 자신·링크 로컬·클라우드 메타데이터)로 풀립니다. 사내 Git 서버의 주소를 적으세요.", "This address resolves to a place CreMore does not reach (itself, link-local or cloud metadata). Enter your Git server's address."],
  TEAMS_TOKEN_REFUSED: ["Microsoft가 앱 로그인을 거절했습니다. 내려받은 인증서를 그 앱 등록의 인증서 및 암호 › 인증서에 올리고 테넌트 ID·클라이언트 ID를 확인하세요(올린 직후면 몇 분 뒤 다시 확인하세요).", "Microsoft refused the app sign-in. Upload the downloaded certificate under the app registration's Certificates & secrets › Certificates and check the tenant ID and client ID (right after uploading, check again in a few minutes)."],
  TEAMS_UNREACHABLE: ["Microsoft에 닿지 않습니다. CreMore 서버에서 login.microsoftonline.com·graph.microsoft.com(443)으로 나가는 방화벽을 여세요.", "Microsoft cannot be reached. Open the firewall from the CreMore server to login.microsoftonline.com and graph.microsoft.com (443)."],
  TEAMS_TEAM_LIST_DENIED: ["팀 목록은 읽지 못합니다. 팀을 모두 보려면 앱 등록의 API 권한에 Microsoft Graph 애플리케이션 권한 Team.ReadBasic.All을 더하고 관리자 동의를 누르세요. 아니면 고급 설정의 '팀 링크 또는 팀 ID' 칸에 팀 링크를 넣으세요.", "Teams cannot be listed. To see every team, add the Microsoft Graph application permission Team.ReadBasic.All to the app registration and grant admin consent. Or paste team links in the 'Team links or team IDs' field under advanced settings."],
  TEAMS_APP_NOT_ADDED: ["앱이 읽을 수 있는 팀이 없습니다. 내려받은 Teams 앱 패키지를 Teams 관리 센터 › Teams 앱 › 앱 관리 › 새 앱 업로드로 올리고 검사할 팀에 추가하세요.", "The app can read no team yet. Upload the downloaded Teams app package in the Teams admin center under Teams apps › Manage apps › Upload new app, then add it to the teams to scan."],
  TEAMS_NO_TEAMS: ["검사할 팀을 찾지 못했습니다. 고급 설정의 '팀 링크 또는 팀 ID' 칸에 팀 링크(Teams › 팀 옆 ••• › 팀 링크 받기)를 넣거나 앱 등록에 Team.ReadBasic.All을 주세요.", "No team to scan was found. Paste team links (Teams › ••• next to the team › Get link to team) in the 'Team links or team IDs' field under advanced settings, or give the app registration Team.ReadBasic.All."],
  HTTP_401: ["인증이 만료되었거나 거절되었습니다. 다시 인증하세요.", "Authentication expired or was rejected. Sign in again."],
  HTTP_403: ["이 조회가 거절되었습니다. 표시된 작업의 권한·리소스 공유·조직 정책을 확인하세요.", "This read was denied. Check access for the named operation, resource sharing and organization policy."],
  HTTP_429: ["SaaS·클라우드 호출 한도에 도달했습니다. 잠시 뒤 다시 확인하세요.", "The provider rate limit was reached. Try again shortly."],
  NOT_CHECKED: ["확인 전", "Not checked"],
  // GitLab 읽기 연결: 넓은 토큰은 받되 경고한다(역할은 "멤버 역할 읽기" 줄, 범위는 "그룹 읽기" 줄)
  GITLAB_ROLE_BROADER_THAN_NEEDED: ["토큰 역할이 Reporter보다 넓습니다. Reporter 토큰으로 바꾸세요.", "The token's role is broader than Reporter. Replace it with a Reporter token."],
  GITLAB_SCOPE_BROADER_THAN_NEEDED: ["토큰에 read_api 밖의 범위가 있습니다. read_api만 가진 토큰으로 바꾸세요.", "The token has scopes beyond read_api. Replace it with a read_api-only token."],
  // Google Cloud 연결: 끝까지 읽은 0개 목록은 빈 목록으로 저장하지만, 부를 대상이 없던 권한은 확인했다고 하지 않는다
  GCP_NO_SAMPLE_RESOURCE: ["확인할 서비스 계정이나 사용자 관리 키가 없어 확인하지 못했습니다. 프로젝트에 키가 생기면 다시 확인하세요.",
    "There is no service account or user-managed key to check with. Check again once the project has one."],
  GCP_NO_SERVICE_ACCOUNTS: ["프로젝트에 서비스 계정이 없어 빈 목록으로 저장했습니다. 키 목록·공개 인증서 읽기는 부를 대상이 없어 아직 확인하지 않았습니다.",
    "The project has no service accounts, so an empty list was saved. Key list and public certificate reads were not checked because there was nothing to call."],
  GCP_NO_USER_MANAGED_KEYS: ["프로젝트의 서비스 계정에 사용자 관리 키가 없습니다. 공개 인증서 읽기는 부를 키가 없어 아직 확인하지 않았습니다.",
    "No service account in the project has user-managed keys. The public certificate read was not checked because there was no key to call."],
  GCP_PUBLIC_KEY_NOT_SAMPLED: ["확인한 서비스 계정에는 사용자 관리 키가 없었고 나머지 계정은 확인하지 않았습니다. 공개 인증서 읽기는 아직 확인 전입니다(수집은 계정마다 따로 확인합니다).",
    "The service accounts checked had no user-managed keys and the rest were not checked. The public certificate read is not verified yet (collection checks each account)."],
  GCP_PUBLIC_KEY_READ_DENIED: ["공개 인증서 읽기가 거절됐습니다. 키 목록은 수집하고 공개키 지문만 빠집니다. iam.serviceAccountKeys.get을 주세요(공개키만 읽습니다).",
    "The public certificate read was denied. Keys are still listed, only their public-key fingerprints are missing. Grant iam.serviceAccountKeys.get (it reads public keys only)."],
  GCP_API_KEYS_NOT_SAMPLED: ["조직 연결은 API 키 읽기 권한을 미리 확인하지 않습니다. 찾은 Google API 키의 프로젝트에서 읽어 보고, 권한이 없으면 키만으로 확인합니다(할 일 없음).",
    "Organization connections do not pre-check API key reads. Found Google API keys are read in their own project; without access they are checked with the key alone."],
  GCP_API_KEYS_READ_DENIED: ["API 키 읽기가 거절됐습니다. 찾은 Google API 키는 키만으로 확인합니다. 키가 있는 프로젝트에서 API Keys API를 켜고 roles/serviceusage.apiKeysViewer를 주세요.",
    "Reading API keys was denied. Found Google API keys are checked with the key alone. Enable the API Keys API and grant roles/serviceusage.apiKeysViewer on the projects that hold the keys."],
  GCP_AUTHENTICATION_FAILED: ["Google이 서비스 계정 키를 거부했습니다. 키가 지워졌거나 꺼졌는지 확인하세요.", "Google rejected the service account key. Check whether it was deleted or disabled."],
  GCP_AUTH_TEMPORARILY_UNAVAILABLE: ["Google 로그인 응답 없음 · 잠시 뒤 다시 확인", "Google sign-in did not answer · check again shortly"],
  GCP_AUTH_REQUEST_FAILED: ["Google 로그인 연결 실패 · 잠시 뒤 다시 확인", "Could not reach Google sign-in · check again shortly"],
  // 서버 기본 신원: 연결의 인증 확인과 설치 진단(cloud_identity_gcp의 마지막 실패, cloud_identity_aws의 역할마다 마지막 실패)이
  // 같은 코드를 낸다 — 문구는 공용 labels.ts
  ...SERVER_IDENTITY_FAILURES,
  // GitLab 발급 목록: 읽기 토큰과 따로 받는 수집용 토큰으로만 확인한다
  GITLAB_COLLECT_TOKEN_REQUIRED: ["수집용 토큰(역할 Owner, 범위 read_api)을 넣으면 발급 목록을 가져옵니다. 읽기 토큰으로는 대신 읽지 않습니다.",
    "Add a collection token (role Owner, scope read_api) to pull the issued token list. The read token is not used instead."],
  GITLAB_AUDIT_EVENTS_UNAVAILABLE: ["이 그룹의 요금제에는 감사 이벤트가 없습니다(GitLab Premium, Ultimate 요금제만). 토큰 감사 기록 가져오기를 끄거나 요금제를 확인하세요. 함께 켠 발급 목록은 그대로 수집합니다.",
    "This group's plan has no audit events (GitLab Premium or Ultimate only). Turn off token audit records or check the plan. An inventory turned on with it is still collected."],
  GITLAB_AUDIT_EVENTS_AUTH_FAILED: ["GitLab 감사 이벤트 API가 이 토큰의 인증을 거절했습니다(401). 발급 목록은 그대로 수집합니다. 수집용 토큰이 만료·폐기되지 않았는지 확인하세요.",
    "GitLab's audit events API refused this token's authentication (401). The token list is still collected. Check that the collection token has not expired or been revoked."],
  GITLAB_AUDIT_EVENTS_ACCESS_DENIED: ["GitLab이 이 토큰의 감사 이벤트 읽기를 거절했습니다(그룹 토큰 목록도 거절된 토큰 — 그룹 Owner가 아닙니다). 발급 목록은 그대로 수집합니다. 수집용 토큰의 역할·범위를 확인하세요.",
    "GitLab refused this token's audit event read (its group token list was refused too — it is not a group Owner). The token list is still collected. Check the collection token's role and scope."],
  GITLAB_AUDIT_EVENTS_UNCONFIRMED: ["감사 이벤트를 읽지 못했습니다(까닭 미확인). 요금제가 Premium 이상인지 확인하세요. 발급 목록은 그대로 수집합니다.",
    "Audit events could not be read (reason not confirmed). Check that the plan is Premium or higher. The token list is still collected."],
  GITLAB_AUDIT_GROUP_SCOPE_UNCONFIRMED: ["감사 이벤트는 읽혔지만 이 토큰이 그룹 Owner인지 확인하지 못해 그룹 전체 이벤트로 보지 않습니다(Owner가 아니면 자기 활동만 보입니다). 그룹 전체를 읽으려면 수집 토큰을 그룹 Owner로 만드세요.", "Audit events were readable, but the token is not confirmed as a group Owner, so they are not treated as group-wide (non-Owners only see their own activity). To read the whole group, make the collection token a group Owner."],
  GITLAB_COLLECT_SCOPE_INSUFFICIENT: ["수집용 토큰의 범위에 read_api가 없습니다. 역할이 Owner여도 범위를 넘을 수 없습니다. read_api 토큰으로 바꾸세요.",
    "The collection token's scopes lack read_api. An Owner role cannot exceed the token's scopes. Replace it with a read_api token."],
  GITLAB_GROUP_HAS_NO_PROJECTS: ["그룹에 프로젝트가 없어 이 권한은 부를 대상이 없어 아직 확인하지 않았습니다.", "The group has no projects, so this permission was not checked yet (nothing to call)."],
  GITLAB_ROLE_INSUFFICIENT: ["토큰의 역할이 모자랍니다. 그룹 액세스 토큰 목록은 그룹 Owner, 프로젝트 액세스 토큰 목록은 Maintainer 이상이 읽습니다.",
    "The token's role is too low. Group access tokens need a group Owner; project access tokens need Maintainer or higher."],
  GITLAB_REPOSITORY_ROLE_INSUFFICIENT: ["이 그룹에서 토큰의 역할이 Reporter보다 낮아(Guest 등) 저장소 파일을 읽지 못합니다. 노출 탐지는 그룹 Reporter 이상이 필요합니다. 그룹 멤버 역할을 Reporter 이상으로 올리거나 이 그룹을 대상에서 빼고 계속하세요.",
    "The token's role in this group is below Reporter (for example Guest), so it cannot read repository files. Exposure scanning needs Reporter or higher in the group. Raise the member role to Reporter or higher, or leave this group out and continue."],
  GITLAB_TLS_UNTRUSTED: ["GitLab 서버 인증서를 믿을 수 없습니다. 회사 CA로 서명했으면 그 CA를 설치의 회사 CA 파일(secrets/PRIVATE_CA, 격리 설치는 COMPANY_CA_PATH)에 넣고 api와 작업 서비스(worker)를 다시 시작하세요.",
    "The GitLab server certificate is not trusted. If a company CA signed it, put that CA in the installation's company CA file (secrets/PRIVATE_CA, COMPANY_CA_PATH for the isolated install) and restart api and worker."],
  GITLAB_REDIRECTED: ["GitLab 주소가 다른 주소로 넘깁니다(로그인 앞단·https 전환 등). 브라우저로 GitLab에 들어갔을 때 주소창에 보이는 주소를 넣으세요.",
    "The GitLab address redirects elsewhere (a sign-in proxy, an https switch). Enter the address shown in the browser after opening GitLab."],
  GITLAB_TIMEOUT: ["GitLab 응답이 늦습니다. GitLab 서버의 부하와 CreMore 서버에서 GitLab으로 가는 프록시를 확인하세요.",
    "GitLab is answering too slowly. Check the GitLab server's load and the proxy from the CreMore server to GitLab."],
  GITLAB_API_NOT_FOUND: ["그 주소에서 GitLab API를 찾지 못했습니다. GitLab을 하위 경로에 설치했으면 그 경로까지 적으세요(예: gitlab.example.com/gitlab — 브라우저로 GitLab을 여는 주소 그대로).",
    "No GitLab API was found at that address. If GitLab is installed under a sub-path (relative URL), include it (e.g. gitlab.example.com/gitlab — the address you open GitLab with in a browser)."],
  GITLAB_HOST_NAME_UNRESOLVED: ["CreMore 서버가 이 이름을 찾지 못했습니다(방화벽 문제가 아닙니다). 사내 DNS에 그 이름이 있는지, CreMore 컨테이너가 쓰는 DNS가 사내 DNS인지 확인하거나 IP 주소를 적으세요.",
    "The CreMore server could not resolve this name (not a firewall problem). Check that the name is in your internal DNS and that the CreMore containers use that DNS, or enter the IP address."],
  GITLAB_HOST_LOOPBACK: ["127.0.0.1·localhost는 CreMore 컨테이너 자신을 가리킵니다. GitLab 서버의 사내 이름이나 IP를 적으세요(같은 PC의 GitLab이면 그 PC의 사내 IP).",
    "127.0.0.1 and localhost point to the CreMore container itself. Enter the GitLab server's internal name or IP (for GitLab on the same machine, that machine's internal IP)."],
  GITLAB_GROUP_REPOSITORIES_EMPTY: ["그룹 프로젝트의 저장소가 비어 있어(커밋 없음) 이 권한은 아직 확인하지 않았습니다. 커밋이 생기면 다음 검사에서 읽습니다.", "The group's project repositories are empty (no commits), so this permission was not checked yet. They are read in the next scan once they have commits."],
  GITLAB_PLAN_NOT_SUPPORTED: ["예전 확인 결과입니다. 권한 확인을 다시 하세요.", "This is an earlier check result. Run the access check again."],
  GITLAB_PLAN_PREMIUM_FEATURE: ["이 요금제에는 없어 가져오지 않습니다(GitLab Premium 이상). 할 일 없음.", "Not in this plan, so it is not collected (GitLab Premium or higher). Nothing to do."],
  GITLAB_PLAN_UNREADABLE: ["GitLab 요금제를 확인하지 못했습니다. 잠시 뒤 권한 다시 확인을 누르세요.", "Could not verify the GitLab plan. Check access again shortly."],
  GITLAB_VERSION_UNSUPPORTED: ["GitLab 판이 너무 낮습니다. GitLab을 14.10 이상으로 올리세요.", "This GitLab version is too old. Upgrade GitLab to 14.10 or later."],
  NOTION_INTERNAL_CONNECTION_REQUIRED: ["내부 연결 토큰을 입력하세요.", "Enter the internal connection token."],
  NOTION_ORG_TOKEN_REQUIRED: ["조직 토큰을 입력하세요.", "Enter the organization token."],
  CUSTOMER_CLI_REPORTS_ON_UPLOAD: ["CLI가 업로드할 때 확인", "Reported when the CLI uploads"],
  INSTALLED_ON_ANOTHER_ACCOUNT: ["App이 다른 계정에 설치되어 있습니다. 연결할 조직·계정에 App을 설치하세요.", "The App is installed on another account. Install it on the organization or account to connect."],
  SCANNER_ACCESS_REQUIRED: ["계정 접근이 막혀 이 권한은 아직 확인하지 못했습니다. 위의 계정 접근을 먼저 고치세요.", "Account access failed, so this permission has not been checked yet. Fix the account access above first."],
  IAM_POLICY_COLLECTION_DISABLED: ["설치 설정 IAM_POTENTIAL_ACCESS_MODE=disabled가 IAM 정책 조회를 차단하고 있습니다.", "The installation setting IAM_POTENTIAL_ACCESS_MODE=disabled blocks IAM policy reads."],
  IAM_POLICY_READ_DENIED: ["IAM 사용자·그룹 정책 읽기가 거절됐습니다. 수집 역할의 GetUser·List/GetUserPolicy·List/GetGroupPolicy·GetPolicy·GetPolicyVersion 권한을 확인하세요.", "IAM user/group policy reads were denied. Check the collection role's GetUser, user/group policy list/read, GetPolicy and GetPolicyVersion permissions."],
  IAM_POLICY_READ_FAILED: ["IAM 정책 읽기를 확인하지 못했습니다. 연결 상태를 확인한 뒤 다시 시도하세요.", "IAM policy reads could not be verified. Check the connection and retry."],
  IAM_POLICY_NO_USER_TO_CHECK: ["정책 읽기를 점검할 IAM 사용자가 없습니다. IAM 정책 메타데이터 수집을 끄고 진행하세요. 사용자를 등록한 뒤 다시 켤 수 있습니다.", "No IAM user is available to verify policy reads. Turn off IAM policy metadata collection for now and enable it after adding a user."],
  IAM_POLICY_CHECK_LIMIT: ["정책 권한 점검의 호출 한도에 도달했습니다. 수집 역할과 정책 구성을 확인하세요.", "The policy preflight reached its request limit. Review the collection role and policy configuration."],
  IAM_LAST_USED_NOT_PROBED: ["STS 키 조회는 확인했습니다. 이 계정에 IAM 사용자 키가 없어 iam:GetAccessKeyLastUsed는 수집 때 확인합니다.", "STS key lookup is confirmed. This account has no IAM user key, so iam:GetAccessKeyLastUsed is confirmed during collection."],
  ASSUME_ROLE_DENIED: ["서버가 수집 역할을 맡지 못했습니다. 수집 역할의 신뢰 대상·ExternalId와 서버의 sts:AssumeRole 권한을 아래 역할 설정값과 비교하세요.", "The server could not assume the collection role. Compare its trusted principal and ExternalId, and the server's sts:AssumeRole permission, with the role setup below."],
  NO_REPOSITORY_TO_READ: ["읽을 저장소 없음", "No repository to read"],
  NO_PAGE_SHARED_WITH_INTEGRATION: ["연결에 공유된 페이지가 없습니다. 맨 위 페이지의 ••• › 연결에서 이 연결을 한 번 추가하세요. 그 아래 페이지는 따라옵니다.",
    "No page is shared with the connection. Add this connection once to the top page under ••• › Connections; the pages below it follow."],
  NOTION_COMMENTS_CAPABILITY_OFF: ["연결의 댓글 읽기 기능이 꺼져 있어 댓글은 검사하지 않습니다. Notion 연결 설정의 기능에서 댓글 읽기를 켜세요.",
    "The connection's read comments capability is off, so comments are not scanned. Turn on Read comments in the Notion connection's capabilities."],
  RATE_LIMITED: ["요청 한도 초과 · 잠시 뒤 다시 확인", "Rate limited · check again shortly"],
  INSTALLATION_UNREADABLE: ["App 설치 정보를 읽지 못했습니다. 잠시 뒤 다시 확인하세요.", "The App installation could not be read. Check again shortly."],
  GITHUB_APP_READ_ONLY_REFUSED: ["GitHub의 읽기 전용 토큰 거절 · App 권한 확인", "GitHub refused a read-only token · check the App's permissions"],
  GITHUB_APP_TOKEN_NOT_READ_ONLY: ["읽기 전용이 아닌 토큰이 와서 쓰지 않았습니다.", "A token that was not read-only came back and was not used."],
  GITHUB_APP_REJECTED: ["GitHub가 App이나 그 설치를 거절했습니다.", "GitHub refused the App or its installation."],
  ACCESS_DENIED: ["접근이 거부되었습니다. 이 항목의 권한을 주세요.", "Access was denied. Grant the access this item needs."],
  CREDENTIAL_UNAVAILABLE: ["자격증명 읽기 실패", "Credential unavailable"],
  SECRET_RESOLVER_UNAVAILABLE: ["비밀 저장소 사용 불가", "Secret store unavailable"],
  REQUEST_FAILED: ["요청이 실패했습니다. 잠시 뒤 다시 확인하세요.", "The request failed. Check again shortly."],
  CATALOG_REFRESH_TIMEOUT: ["목록 가져오기 미완료", "Reading the list did not finish"],
  SCOPE_CATALOG_NOT_COLLECTED: ["목록 가져오기 전", "The list is not read yet"],
  CONNECTION_PAUSED: ["연동 중지", "The integration is stopped"],
  SCOPE_CATALOG_CHANGED: ["목록 변경", "The list changed"],
  SCOPE_VERSION_CONFLICT: ["다른 사람이 먼저 바꿨습니다.", "Someone changed it first."],
  UNREACHABLE: ["서버 연결 실패", "Could not reach the server"],
  OKTA_TOKEN_REFUSED: ["Okta 로그인 거절 · 서비스 앱의 공개 키·클라이언트 ID·권한 확인", "Okta refused the sign-in · check the service app's public key, client ID and grants"],
  OKTA_TOKEN_UNAVAILABLE: ["Okta 로그인 응답 없음 · 잠시 뒤 다시 확인", "Okta sign-in did not answer · check again shortly"],
  OKTA_ACCESS_DENIED: ["Okta 읽기 거절 · 선택한 기능의 Okta 읽기 scope와 관리자 역할 확인", "Okta refused the read · check the Okta read scopes and admin role for the selected features"],
  ENTRA_TOKEN_REFUSED: ["Entra 로그인 거절 · 앱 등록의 인증서·클라이언트 ID 확인", "Entra refused the sign-in · check the app registration's certificate and client ID"],
  ENTRA_TOKEN_UNAVAILABLE: ["Entra 로그인 응답 없음 · 잠시 뒤 다시 확인", "Entra sign-in did not answer · check again shortly"],
  ENTRA_ACCESS_DENIED: ["Graph 읽기 거절 · 선택한 기능의 애플리케이션 권한과 관리자 동의 확인", "Graph refused the read · check the selected features' application permissions and admin consent"],
  ENTRA_CERTIFICATE_INVALID: ["인증서와 개인 키가 짝이 아니거나 RSA PEM이 아닙니다.", "The certificate and private key do not match or are not RSA PEM."],
  GITHUB_ORG_AUDIT_LOG_UNAVAILABLE: ["GitHub가 이 조직의 감사 로그를 주지 않았습니다. 조직 감사 로그는 GitHub Enterprise Cloud 조직만 읽을 수 있습니다. 조직이 Enterprise Cloud인지와 App의 조직 관리 읽기 권한을 확인한 뒤 다시 확인하세요.",
    "GitHub did not return this organization's audit log. Only GitHub Enterprise Cloud organizations have it. Check that the organization is on Enterprise Cloud and that the App has Organization administration: read, then check again."],
  GITHUB_IDENTITY_INVALID: ["GitHub App 정보 응답을 확인하지 못했습니다. App ID와 개인 키를 확인한 뒤 다시 확인하세요.", "The GitHub App response could not be verified. Check the App ID and private key, then check again."],
  CONFIRMED_WHEN_USED: ["발견한 토큰을 확인할 때 쓰여 그때 확인됩니다. 할 일 없음.", "It is used, and so confirmed, when a found token is checked. Nothing to do."],
  GITHUB_TOKEN_CHECK_CLIENT_REQUIRED: ["토큰 확인에 쓸 앱의 클라이언트 시크릿이 없습니다. 인증 단계에 그 앱의 클라이언트 ID와 시크릿을 넣으세요.", "The token-check app's client secret is missing. Enter that app's client ID and secret in authentication."],
  GITHUB_SITE_ADMIN_LISTS_SERVER_ONLY: ["사이트 관리자 목록은 Enterprise Server에만 있습니다. 할 일 없음.", "Site administrator lists exist on Enterprise Server only. Nothing to do."],
  GITHUB_SITE_ADMIN_TOKEN_REQUIRED: ["사이트 관리자 목록을 읽으려면 사이트 관리자의 classic PAT가 필요합니다. 토큰을 넣으세요.", "Reading the site administrator lists needs a site administrator's classic PAT. Enter the token."],
  GITHUB_ENTERPRISE_INSTALLATION_UNVERIFIED: ["엔터프라이즈 App 설치를 확인하지 못했습니다. 잠시 뒤 권한 다시 확인을 누르세요.", "The enterprise App installation could not be verified. Check access again shortly."],
  SCANNER_ROLE_ASSUMED: ["수집 역할을 맡았습니다. 할 일 없음.", "The collection role was assumed. Nothing to do."],
  AWS_LOGIN_REQUIRED: ["CreMore의 AWS 로그인이 끝났습니다. AWS 연동의 서버 신원 안내대로 다시 로그인하세요.", "CreMore's AWS sign-in has ended. Sign in again as the AWS integration's server identity panel shows."],
};

/**
 * 저장된 자격을 바꾸는 창·단추의 이름(서술자로 가른다): 스스로 토큰을 받는 방식(renewal AUTOMATIC — App·키·인증서)은 "자격 바꾸기",
 * 승인 창으로 받은 연결(OAuth)은 "다시 연결", 만료가 있는 토큰 등 그 밖은 "인증 갱신"
 */
export function renewLabel(method: Method | undefined, L: Say): string {
  if (method?.oauth) return L("다시 연결", "Reconnect");
  return method?.renewal === "AUTOMATIC" ? L("자격 바꾸기", "Change credentials") : L("인증 갱신", "Renew sign-in");
}

/**
 * CreMore가 만든 자격의 공개 값 — 서버는 만든 공개 값을 그대로 `generated`에 준다(방식 이름 아래가 아니다)
 *
 * @param generated 세션·연결의 generated (Okta `{public_jwk, kid}`, Entra·Teams `{certificate, thumbprint, expires_at}`)
 * @returns 붙여 넣을 공개 키(JWK)와 올릴 인증서(PEM), 없으면 undefined
 */
export function madePublic(generated: unknown): { publicKey?: Record<string, string>; certificate?: string } {
  const made = (generated && typeof generated === "object" ? generated : {}) as { public_jwk?: unknown; certificate?: unknown };
  return {
    publicKey: made.public_jwk && typeof made.public_jwk === "object" ? made.public_jwk as Record<string, string> : undefined,
    certificate: typeof made.certificate === "string" && made.certificate ? made.certificate : undefined,
  };
}

/**
 * 점검 항목 detail 코드의 문구
 *
 * @param code detail 코드 (예: 'HTTP_403')
 * @param L 문구 고르기 함수
 * @returns 표의 문구, HTTP_nnn이면 'HTTP nnn', 그 밖에는 코드 그대로, 없으면 ""
 */
export function detailText(code: string | undefined, L: Say): string {
  if (!code) return "";
  const known = DETAILS[code] ?? CODES[code];
  if (known) return L(known[0], known[1]);
  const http = /^HTTP_(\d{3})$/.exec(code);
  return http ? `HTTP ${http[1]}` : code;
}

/* ---------- 자격 바꾸기의 결과 ---------- */

/** 쓰이는 연결의 새 자격(후보)이 어디까지 왔나: 확인 중·거절(지금 자격 그대로)·바뀜(후보가 없다 — 통과했거나 바로 바꾼 연결) */
type RenewOutcome = "checking" | "rejected" | "changed";

/**
 * 인증 갱신·자격 바꾸기를 보낸 뒤 연결이 말하는 결과 (서버 onboarding_service의 credential_candidate)
 *
 * @param c 다시 읽은 연결
 * @returns checking·rejected·changed
 */
export function renewOutcome(c: Pick<ProviderConnection, "credential_candidate">): RenewOutcome {
  const state = c.credential_candidate?.state;
  return state === "CHECKING" ? "checking" : state === "REJECTED" ? "rejected" : "changed";
}

/** 후보 확인이 바꾸지 않은 까닭 가운데 점검 항목 문구(detailText)에 없는 것 */
const CANDIDATE_PROBLEMS: Record<string, [string, string]> = {
  PROVIDER_CHECK_ENDED_WITHOUT_RESULT: ["확인이 결과 없이 끝났습니다. 새 값을 다시 넣어 확인하세요.", "The check ended without a result. Enter the new value again."],
  AUTHENTICATION_NOT_CONFIRMED: ["새 자격으로 로그인을 확인하지 못했습니다. 값과 권한을 확인하세요.", "Sign-in with the new credentials was not confirmed. Check the value and its access."],
};

/**
 * 새 자격이 거절된 까닭의 문구 (서버가 남긴 problem — 점검 항목 detail이거나 확인 오류 코드)
 *
 * @param code 거절 까닭 코드
 * @param L 문구 고르기 함수
 * @returns 쉬운 말 한 문장(모르는 코드는 공통 문장 — 코드를 그대로 보이지 않는다)
 */
export function candidateProblem(code: string | null | undefined, L: Say): string {
  const own = code ? CANDIDATE_PROBLEMS[code] : undefined;
  if (own) return L(own[0], own[1]);
  const text = detailText(code ?? undefined, L);
  return text && text !== code && !/^HTTP \d{3}$/.test(text) ? text
    : L("새 자격이 지금 켠 기능의 권한 확인을 통과하지 못했습니다.", "The new credentials did not pass the access check of the features turned on.");
}

/* ---------- 연결의 상태 ---------- */

/** 연결 행 상태의 색 */
type Tone = "ok" | "warn" | "partial" | "running" | "setup" | "off";
/** 연결 행의 상태: 색, 이름, 안내, 고치는 방법(scope — 검사 대상 창을 열어 범위를 다시 승인) */
export type RowState = { tone: Tone; label: string; note?: string; fix?: "resume" | "reauth" | "recheck" | "logs" | "scope" };
/** 수집 기록의 지연(operations/connections): 정한 주기보다 오래 걸린 마지막 완료와 걸린 분, 사용량 제한으로 미룬 다음 시도 */
type Delay = { slow?: boolean; slow_minutes?: number | null; deferred_until?: string | null };

/**
 * 연결이 맡은 기록의 상태 항목 (꺼진 기능의 기록은 뺀다)
 *
 * @param c 연결
 * @param health operations/connections 항목
 * @param scan 콘텐츠 검사 칸에서 보는지 (계정 기록이면 발급 목록 수집 대신 그 계정의 콘텐츠 검사 상태)
 * @returns 상태 항목
 */
export function healthOf(c: ProviderConnection, health: HealthItem[] | undefined, scan = false): HealthItem[] {
  if (!health) return [];
  // 계정 기록의 콘텐츠 검사 상태는 첫 기능(purpose)이 아니라 노출 검사 기능이 켜졌는지로 고른다(SaaS·클라우드 규칙 scanRecordKinds)
  const on = (child: ProviderConnection["children"][number]) =>
    c.feature_enabled?.[scan && SCAN_RECORD_KINDS.has(child.kind) ? "exposure" : child.purpose] !== false;
  const keys = new Set(c.children.filter(on).map(child => healthKey(child, scan)));
  return health.filter(item => keys.has(item.key));
}



/**
 * 고른 날의 끝(보는 사람 시간대의 23:59:59)을 operations API가 받는 ISO 시각으로 바꿈 (운영 화면과 같은 방식)
 *
 * @param day 'YYYY-MM-DD'
 * @returns ISO 시각, 비었거나 잘못된 날이면 null
 */
export function expiryAt(day: string): string | null {
  const end = new Date(`${day}T23:59:59`);
  return day && !Number.isNaN(end.getTime()) ? end.toISOString() : null;
}
/**
 * 시각을 보는 사람 시간대의 날짜로 되돌림 (expiryAt의 반대)
 *
 * @param at ISO 시각
 * @returns 'YYYY-MM-DD', 없거나 읽을 수 없으면 ""
 */
export function expiryDay(at: string | null | undefined): string {
  const when = at ? new Date(at) : null;
  if (!when || Number.isNaN(when.getTime())) return "";
  return `${when.getFullYear()}-${String(when.getMonth() + 1).padStart(2, "0")}-${String(when.getDate()).padStart(2, "0")}`;
}



/**
 * 기록들의 마지막 성공 수집 시각
 *
 * @param items 상태 항목
 * @returns 가장 늦은 last_success_at, 없으면 null
 */
export function lastRun(items: HealthItem[]): string | null {
  const times = items.map(item => item.last_success_at).filter((value): value is string => Boolean(value));
  return times.length ? times.reduce((a, b) => (Date.parse(a) >= Date.parse(b) ? a : b)) : null;
}

// 인증 실패 이유 코드의 문구
const FAILURES: Record<string, [string, string]> = {
  AUTH_EXPIRED: ["인증이 만료됐습니다", "The sign-in has expired"],
  GITLAB_OAUTH_REFRESH_FAILED: ["GitLab이 저장된 승인을 더 받지 않음 · 다시 연결", "GitLab no longer accepts the saved approval · connect again"],
  AUTH_EXPIRING: ["인증 만료가 다가옵니다", "The sign-in expires soon"],
  SECRET_UNAVAILABLE: ["저장한 인증 정보를 읽지 못했습니다", "The stored credential could not be read"],
  AWS_LOGIN_REQUIRED: ["CreMore의 AWS 로그인이 필요합니다", "CreMore needs to sign in to AWS"],
  AWS_SCANNER_IDENTITY_CHANGED: ["승인한 AWS 신원과 지금 신원이 다릅니다", "The AWS identity differs from the approved one"],
};

/** 인증 실패 이유 코드의 문구 (모르면 코드 그대로) */
function failureText(code: string | null, L: Say) {
  if (!code) return "";
  // 재인증 이유는 서버 기본 신원의 실패 코드(서명 도우미 갱신 실패 등)일 수 있다
  const known = FAILURES[code] ?? SERVER_IDENTITY_FAILURES[code];
  return known ? L(known[0], known[1]) : code;
}

/** 수집 실패 코드의 짧은 이름(인증 문구 표 → 수집 실패 표의 앞부분, 모르면 코드) */
function runFailure(code: string, L: Say) {
  const auth = failureText(code, L);
  return auth !== code ? auth : failureCodeLabel(code, L("ko", "en") as "ko" | "en").split(" · ")[0] || code;
}

/**
 * 연결 행의 상태
 *
 * 중지, 인증만 연결, 기능 모두 꺼짐, 점검 중, 초안, 점검 실패, 점검 완료(수집 전), 재인증 필요, 만료 임박,
 * 일부 실패, 권한 부족, 첫 수집 대기, 정상 순으로 처음 맞는 것을 고른다.
 *
 * @param c 연결
 * @param items 연결이 맡은 기록의 상태 항목 (healthOf)
 * @param L 문구 고르기 함수
 * @param now 기준 시각 (ms)
 * @param d SaaS·클라우드 (있으면 꺼진 옵션의 점검 항목을 뺀다)
 * @returns 색, 이름, 안내, 고치는 방법
 */
export function rowState(c: ProviderConnection, items: HealthItem[], L: Say, now = Date.now(), d?: Descriptor): RowState {
  if (c.status === "DISABLED") return { tone: "off", label: L("중지", "Stopped") };
  if (c.checks?.authentication_only && !Object.keys(c.plans).length) {
    const own = rulesOf(c.provider).authOnlyState?.(c, L);
    if (own) return own;
    return { tone: "ok", label: L("계정 연결", "Account connected"),
      note: L("검사 위치와 읽기 권한은 콘텐츠 연결에서 선택하세요", "Select locations and read access under content connections") };
  }
  if (c.status === "ACTIVE" && Object.keys(c.plans).length && !enabledPurposes(c).length) return { tone: "off",
    label: L("기능 모두 중지", "All features off"), fix: "resume" };
  // 쓰이는 연결의 새 자격(후보): 확인 중이거나 거절됐으면 지금 저장된 자격으로 계속 수집한다는 것까지 줄에 보인다 — 거절이
  // 어디에도 보이지 않아 운영자가 바꾼 줄 알고 옛 토큰을 지울 수 있었다
  const candidate = renewOutcome(c);
  if (candidate === "rejected") return { tone: "warn", label: L("새 인증 거절됨", "New sign-in rejected"),
    note: L(`${candidateProblem(c.credential_candidate?.problem, L)} 지금 저장된 인증으로 계속 수집합니다`,
      `${candidateProblem(c.credential_candidate?.problem, L)} Collection keeps using the saved sign-in`), fix: "reauth" };
  if (candidate === "checking") return { tone: "running", label: L("새 인증 확인 중", "Checking the new sign-in"),
    note: L("확인이 끝날 때까지 지금 저장된 인증으로 계속 수집합니다", "Collection keeps using the saved sign-in until the check ends") };
  const results = c.purposes.filter(p => c.feature_enabled?.[p] !== false).flatMap(p => {
    const items = checkItems(c, [p], d);
    // Optional observations can remain NOT_REPORTED (for example an audit PAT
    // that was never configured). They must not make a healthy connection look
    // as though one of its required permissions failed.
    const definitions = d?.purposes[p]?.permissions ?? [];
    const required = new Set(definitions.filter(item => item.required !== false).map(item => item.id));
    const optionalOnly = new Set(definitions.filter(item => item.required === false && !required.has(item.id)).map(item => item.id));
    return items.filter(item => !optionalOnly.has(item.permission));
  });
  const missing = results.filter(item => item.status === "MISSING").length;
  if (c.status === "CHECKING" || (c.checks.job_id && !checked(c) && c.checks.requested_at))
    return { tone: "running", label: L("권한 확인 중", "Checking access") };
  if (c.status === "DRAFT") return { tone: "setup", label: L("설정 중", "Setting up"), note: L("권한을 아직 확인하지 않았습니다", "Access has not been checked yet"), fix: "resume" };
  const summary = checkSummary(results);
  // 저장된 승인이 더는 통하지 않는다(승인한 사람이 떠났거나 앱을 지움) — 권한 다시 확인이 아니라 다시 연결
  if (c.checks.error && rulesOf(c.provider).reconnectErrors?.includes(c.checks.error)) return { tone: "warn", label: L("확인 필요", "Needs attention"),
    note: failureText(c.checks.error, L), fix: "reauth" };
  if (c.checks.error || summary === "error" || summary === "unreported") return {
    tone: c.status === "CHECKED" ? "setup" : "warn", label: L("확인 필요", "Needs attention"),
    note: summary === "unreported" && !c.checks.error ? L("필수 권한을 확인하지 못했습니다 · 다시 확인하세요", "Required access is unverified · check again")
      : L("권한 확인에 실패했습니다 · 다시 확인하세요", "Access check failed · check again"),
    fix: c.status === "CHECKED" ? "resume" : "recheck",
  };
  if (c.status === "CHECKED") return { tone: "setup", label: L("설정 중", "Setting up"),
    note: missing ? L(`권한 ${missing}개가 없습니다 · 수집 범위를 정하면 시작합니다`, `${missing} permission${missing > 1 ? "s" : ""} missing · starts once you choose what to collect`)
      : L("권한을 확인했습니다 · 수집 범위를 정하면 시작합니다", "Access checked · starts once you choose what to collect"), fix: "resume" };
  const worst = (states: HealthItem["auth_state"][]) => items.find(item => states.includes(item.auth_state));
  const reauth = worst(["REAUTH_REQUIRED", "SECRET_UNAVAILABLE"]);
  if (reauth) return { tone: "warn", label: L("확인 필요", "Needs attention"), note: failureText(reauth.auth_reason, L) || L("다시 인증해야 합니다", "Sign in again"), fix: "reauth" };
  // 인증이 바뀌어 승인한 검사 범위를 다시 승인해야 한다 — 그동안 정기 검사·변경 검사가 돌지 않는다
  if (items.some(item => item.scope_review && item.auth_state !== "DISABLED")) return { tone: "warn",
    label: L("검사 범위 다시 승인 필요", "Scan scope needs approval"),
    note: L("연동 인증이 바뀌어 정기 검사와 변경 검사가 멈췄습니다 · 검사 대상을 열어 확인하고 저장하세요",
      "The sign-in changed, so scheduled and change scans stopped · open the scan targets, review them and save"), fix: "scope" };
  const expiring = worst(["EXPIRING"]);
  if (expiring) {
    const days = expiring.expires_at ? Math.max(0, Math.ceil((Date.parse(expiring.expires_at) - now) / 86_400_000)) : null;
    // 까닭을 상태 이름에 둔다 — 연결 고르기 메뉴처럼 이름만 보이는 곳에 "확인 필요"만 남지 않게
    return { tone: "warn",
      label: days === null ? L("만료 임박", "Expiring soon") : days === 0 ? L("오늘 만료", "Expires today") : L(`${days}일 뒤 만료`, `Expires in ${days} day${days === 1 ? "" : "s"}`),
      note: expiring.expires_at ? L(`연동 인증 만료 ${fmtDT(expiring.expires_at, "ko", undefined, now)}`, `Sign-in expires ${fmtDT(expiring.expires_at, "en", undefined, now)}`)
        : failureText("AUTH_EXPIRING", L), fix: "reauth" };
  }
  const limited = worst(["PERMISSION_LIMITED"]) ?? items.find(item => item.last_status === "FAILED" || item.last_status === "PARTIAL");
  if (items.some(item => item.last_status === "PARTIAL" && item.last_failure_code === "LOG_SIZE_LIMIT"))
    return { tone: "partial", label: L("일부 수집", "Partly collected"),
      note: L("크기가 50 MiB를 넘는 trail 로그 파일을 건너뛰었습니다.", "Skipped trail log files larger than 50 MiB."), fix: "logs" };
  if (limited) return { tone: "partial", label: L("일부 실패", "Partly failed"),
    note: limited.auth_state === "PERMISSION_LIMITED" ? L("권한이 모자라 일부를 읽지 못했습니다", "Some reads were refused for missing permissions")
      : limited.last_status === "PARTIAL" && (limited.last_failure_code === "NOTION_ATTACHMENT_ADDRESS_BLOCKED" || limited.last_failure_code === "NOTION_ATTACHMENT_DNS_FAILED")
        ? failureCodeLabel(limited.last_failure_code, L("ko", "en") as "ko" | "en")
      : limited.last_status === "PARTIAL" ? L("마지막 수집이 일부만 끝났습니다", "The last run finished partly")
        // 실패 코드는 화면 말로(모르는 코드만 원문) — "· TEAMS_ACCESS_DENIED"가 그대로 붙었다
        : L(`마지막 수집이 실패했습니다${limited.last_failure_code ? ` · ${runFailure(limited.last_failure_code, L)}` : ""}`, `The last run failed${limited.last_failure_code ? ` · ${runFailure(limited.last_failure_code, L)}` : ""}`), fix: "logs" };
  if (missing && checked(c)) return { tone: "warn", label: COUNTED_MISSING.has(c.provider)
    ? L(`권한 ${missing}개 누락`, `${missing} permission${missing > 1 ? "s" : ""} missing`)
    : L("확인 필요", "Needs attention"),
    note: L(`권한 확인에서 ${missing}개가 없었습니다`, `${missing} permission${missing > 1 ? "s were" : " was"} missing in the check`), fix: "recheck" };
  // 지연은 그대로 보인다(주기를 스스로 바꾸지 않는다): 사용량 제한으로 미룬 다음 시도, 정한 주기보다 오래 걸린 마지막 완료
  const delays = items as (HealthItem & Delay)[];
  const deferred = delays.find(item => item.deferred_until && Date.parse(item.deferred_until) > now);
  if (deferred) return { tone: "running", label: L("수집 미룸", "Collection deferred"),
    note: L(`SaaS·클라우드의 사용량 제한으로 ${fmtDT(deferred.deferred_until, "ko", undefined, now)}까지 미뤘습니다`,
      `Held back by the provider's rate limit until ${fmtDT(deferred.deferred_until, "en", undefined, now)}`) };
  const slow = delays.find(item => item.slow);
  if (slow) return { tone: "warn", label: L("수집 지연", "Collection delayed"),
    note: L(`수집이 정한 주기보다 오래 걸립니다(마지막 완료 ${fmtDT(slow.last_success_at, "ko", undefined, now)}, ${slow.slow_minutes}분 걸림)`,
      `Collection takes longer than its interval (last completed ${fmtDT(slow.last_success_at, "en", undefined, now)}, took ${slow.slow_minutes} min)`) };
  const collecting = items.filter(item => item.auth_state !== "DISABLED");
  if (collecting.length && collecting.every(item => !item.last_success_at && item.last_status === "NOT_COLLECTED"))
    return { tone: "running", label: L("수집 중", "Collecting"), note: L("첫 수집을 기다리고 있습니다", "Waiting for the first run") };
  return { tone: "ok", label: L("정상", "Healthy") };
}

/* ---------- 연결이 찾은 것 ---------- */

/** 발급 목록 SaaS·클라우드의 카탈로그 SaaS·클라우드 이름 (SaaS·클라우드 규칙 issuers) */
export const issuerProvider = (provider: string) => ISSUERS[provider] ?? provider;

/**
 * 연결의 발급 목록이 가져오는 발급처
 *
 * 연결의 SaaS·클라우드와, 연결 대상에 적용되는 자격증명 유형이 match로 가리키는 수집의 SaaS·클라우드 목록이다.
 *
 * @param d SaaS·클라우드
 * @param c 연결 (provider·target)
 * @returns 발급처 SaaS·클라우드 이름 집합
 */
function inventoryProviders(d: Descriptor | undefined, c: Pick<ProviderConnection, "provider" | "target">): Set<string> {
  const out = new Set([c.provider]);
  for (const type of d?.purposes.inventory?.types ?? []) {
    if (!applies(type, c.target) || inventoryRole(type) !== "credential") continue;
    for (const rule of type.match ?? []) for (const provider of [rule.provider ?? []].flat()) out.add(issuerProvider(provider));
  }
  return out;
}

/**
 * 연결의 발급 목록이 가져온 자격증명 수
 *
 * 자격증명이 아닌 유형과 만료가 지난 STS 세션(liveIssued)은 뺀다.
 *
 * @param d SaaS·클라우드
 * @param c 연결
 * @param records 자격증명 목록의 행
 * @returns 수
 */
export function inventoryCount(d: Descriptor | undefined, c: Pick<ProviderConnection, "provider" | "target">, records: CredentialRecord[] | undefined) {
  const issuers = inventoryProviders(d, c);
  const otherTypes = new Set((d?.purposes.inventory?.types ?? []).filter(type => inventoryRole(type) !== "credential").map(type => type.id));
  return (records ?? []).filter(r => r.issued && !otherTypes.has(r.issued.type ?? "") && liveIssued(r) && issuers.has(issuerProvider(r.issued.provider))).length;
}

/* ---------- 거절 이유 ---------- */

// SaaS·클라우드 연결 API가 거절할 때의 코드별 문구
const CODES: Record<string, [string, string]> = {
  GITHUB_PURPOSE_INVALID: ["GitHub 연결은 노출 탐지와 발급 목록을 수집합니다. 지원하는 기능을 고르세요.", "This GitHub connection collects exposures and inventory. Choose a supported feature."],
  S3_COMPATIBLE_ENDPOINT_INVALID: ["저장소의 S3 API 주소를 적으세요(예: minio.example.com:9000, 10.0.0.5:9000 — 경로 없이).", "Enter the storage S3 API address (e.g. minio.example.com:9000, 10.0.0.5:9000 — no path)."],
  S3_COMPATIBLE_PLAIN_HTTP_UNCONFIRMED: ["암호화되지 않은 http 주소입니다. 그대로 읽으려면 '암호화되지 않은 연결(http://)로 읽기'를 체크하세요.", "This is an unencrypted http address. To read it as is, check 'Read over an unencrypted connection (http://)'."],
  S3_COMPATIBLE_REGION_INVALID: ["리전은 비워 두거나 저장소에 정한 이름을 적으세요(예: us-east-1).", "Leave the region empty or enter the one set on the storage (e.g. us-east-1)."],
  S3_COMPATIBLE_KEY_INVALID: ["접근 키와 비밀 키를 공백 없이 넣으세요.", "Enter the access key and secret key without spaces."],
  S3_COMPATIBLE_BUCKET_INVALID: ["버킷 이름을 한 줄에 하나씩 적으세요(100개까지, 영문·숫자·점·줄표).", "Enter one bucket name per line (up to 100; letters, digits, dots, hyphens)."],
  JENKINS_URL_INVALID: ["Jenkins 주소를 브라우저에서 Jenkins를 여는 주소 그대로 적으세요(예: ci.example.com, ci.example.com:8443/jenkins, 10.0.0.5:8080).", "Enter the address you open Jenkins with in a browser (e.g. ci.example.com, ci.example.com:8443/jenkins, 10.0.0.5:8080)."],
  JENKINS_ARTIFACT_HOST_INVALID: ["산출물 저장소 주소는 경로 없이 호스트(와 포트)만 쉼표로 나눠 적으세요(20개까지, 예: my-bucket.s3.ap-northeast-2.amazonaws.com, minio.example.com:9000).", "Enter artifact storage addresses as hosts (and ports) without a path, separated by commas (up to 20; e.g. my-bucket.s3.ap-northeast-2.amazonaws.com, minio.example.com:9000)."],
  JENKINS_PLAIN_HTTP_UNCONFIRMED: ["암호화되지 않은 http 주소입니다. 그대로 읽으려면 '암호화되지 않은 연결(http://)로 읽기'를 체크하세요.", "This is an unencrypted http address. To read it as is, check 'Read over an unencrypted connection (http://)'."],
  JENKINS_TOKEN_INVALID: ["Jenkins 사용자와 API 토큰을 공백 없이 넣으세요.", "Enter the Jenkins user and API token without spaces."],
  GIT_HOST_URL_INVALID: ["서버 주소를 브라우저에서 여는 주소 그대로 적으세요(예: git.example.com, git.example.com:8443/gitea, 10.0.0.5:3000).", "Enter the address you open the server with in a browser (e.g. git.example.com, git.example.com:8443/gitea, 10.0.0.5:3000)."],
  GIT_HOST_PLAIN_HTTP_UNCONFIRMED: ["암호화되지 않은 http 주소입니다. 그대로 읽으려면 '암호화되지 않은 연결(http://)로 읽기'를 체크하세요.", "This is an unencrypted http address. To read it as is, check 'Read over an unencrypted connection (http://)'."],
  GIT_HOST_WORKSPACE_INVALID: ["워크스페이스 이름을 bitbucket.org/<워크스페이스> 주소에 보이는 그대로 적으세요.", "Enter the workspace name as it appears in bitbucket.org/<workspace>."],
  GIT_HOST_TOKEN_INVALID: ["접근 토큰을 공백 없이 넣으세요.", "Enter the access token without spaces."],
  TEAMS_TENANT_ID_INVALID: ["디렉터리(테넌트) ID를 Microsoft Entra 관리 센터 › 개요에서 복사해 넣으세요(GUID).", "Copy the Directory (tenant) ID from the Microsoft Entra admin center overview (a GUID)."],
  TEAMS_CLIENT_ID_INVALID: ["애플리케이션(클라이언트) ID를 앱 등록의 개요에서 복사해 넣으세요(GUID).", "Copy the Application (client) ID from the app registration's overview (a GUID)."],
  TEAMS_CERTIFICATE_INVALID: ["저장한 인증서를 쓸 수 없습니다. '다시 설정'으로 인증서를 새로 만들어 앱 등록에 올리세요.", "The saved certificate cannot be used. Choose Start over to make a new certificate and upload it to the app registration."],
  TEAMS_TEAM_ID_INVALID: ["팀 링크를 한 줄에 하나씩 그대로 붙여 넣으세요(Teams › 팀 옆 ••• › 팀 링크 받기).", "Paste one team link per line as is (Teams › ••• next to the team › Get link to team)."],
  AWS_S3_ENDPOINT_INVALID: ["S3 주소에는 VPC 콘솔의 S3 엔드포인트 DNS 이름(…vpce.amazonaws.com)을 그대로 넣으세요. 주소를 넣었으면 주소 종류는 '기본'으로 두세요.", "Paste the S3 endpoint DNS name from the VPC console (…vpce.amazonaws.com) as the S3 address. If you enter an address, leave the address type at 'Standard'."],
  GITLAB_HOST_INVALID: ["GitLab 주소를 브라우저에서 GitLab을 여는 주소 그대로 적으세요(예: gitlab.example.com, gitlab.example.com:8443, example.com/gitlab, gitlab:8929/gitlab, 10.0.0.5).", "Enter the address you open GitLab with in a browser (e.g. gitlab.example.com, gitlab.example.com:8443, example.com/gitlab, gitlab:8929/gitlab, 10.0.0.5)."],
  GITLAB_PLAIN_HTTP_UNCONFIRMED: ["암호화되지 않은 http 주소입니다. 그대로 읽으려면 '암호화되지 않은 연결(http://)로 읽기'를 체크하세요.", "This is an unencrypted http address. To read it as is, check 'Read over an unencrypted connection (http://)'."],
  GITLAB_GROUP_INVALID: ["최상위 그룹 경로를 확인하세요(슬래시 없이).", "Check the top-level group path (no slashes)."],
  GITLAB_TOKEN_INVALID: ["토큰 모양이 맞지 않습니다. GitLab에서 만든 토큰을 공백 없이 그대로 넣으세요.", "The token format is not valid. Enter the token made in GitLab exactly, without spaces."],
  // GitLab OAuth: 교환은 작업자가 해 세션의 오류로 돌아온다(연결 창이 이 표로 보인다 — API 거절 문구는 data.ts REASONS)
  GITLAB_OAUTH_STATE_INVALID: ["이 브라우저에서 시작한 연결이 아니거나 시간이 지났습니다. 연결 창에서 다시 시작하세요.", "This connection did not start in this browser or has expired. Start again from the connection window."],
  GITLAB_OAUTH_APP_INVALID: ["Application ID나 Secret이 맞지 않습니다. GitLab 앱 화면의 값을 다시 넣으세요.", "The Application ID or Secret does not match. Enter the values from the GitLab application page again."],
  GITLAB_OAUTH_CODE_REJECTED: ["GitLab이 승인 코드를 받지 않았습니다. Redirect URI와 Secret을 확인하고 다시 연결하세요.", "GitLab rejected the code. Check the Redirect URI and Secret, then connect again."],
  GITLAB_OAUTH_UNAVAILABLE: ["GitLab에 닿지 못했습니다. 잠시 뒤 다시 연결하세요.", "GitLab could not be reached. Try again shortly."],
  OAUTH_RECONNECT_REQUIRED: ["OAuth 앱 연결은 연결 창에서 다시 연결하세요. GitLab에서 Secret을 새로 만들었으면 그 창의 Secret 칸에 넣으세요.", "Reconnect OAuth application connections from the connection window. If you created a new Secret in GitLab, enter it there."],
  GITLAB_OAUTH_SCOPE_INVALID: ["GitLab이 read_api가 아닌 권한으로 승인했습니다. OAuth 앱의 Scopes를 read_api 하나로 고친 뒤 다시 연결하세요.", "GitLab granted a scope other than read_api. Set the OAuth application's Scopes to read_api only, then connect again."],
  SVN_AUTH_FAILED: ["로그인하지 못했습니다. 사용자 이름과 암호를 확인하세요.", "Could not sign in. Check the user name and password."],
  SVN_TLS_UNTRUSTED: ["서버 인증서를 믿을 수 없습니다. 회사 CA 인증서 파일(.pem·.crt·.cer)을 올리세요.", "The server certificate is not trusted. Upload the company CA certificate (.pem, .crt, .cer)."],
  SVN_PLAIN_HTTP_UNCONFIRMED: ["암호화되지 않은 http 주소입니다. 그대로 읽으려면 '암호화되지 않은 연결로 읽기'를 체크하세요.", "This is an unencrypted http address. To read it as is, check 'Read over an unencrypted connection'."],
  SVN_SSH_KEY_REQUIRED: ["svn+ssh 주소는 SSH 키나 SSH 암호로 로그인합니다. 둘 중 하나를 넣으세요.", "svn+ssh addresses sign in with an SSH key or an SSH password. Enter one of them."],
  SVN_SSH_KEY_INVALID: ["SSH 개인 키를 읽지 못했습니다. 키와 키 암호를 확인하세요.", "Could not read the SSH private key. Check the key and its passphrase."],
  SVN_SSH_HOST_KEY_UNCONFIRMED: ["SVN 서버의 SSH 키 지문을 확인하세요. 서버 관리자에게 받은 지문과 같으면 '맞습니다'를 누릅니다.", "Check the SVN server's SSH key fingerprint. If it matches the one from the server administrator, choose 'It matches'."],
  SVN_SSH_HOST_KEY_CHANGED: ["SVN 서버의 SSH 키가 확인한 것과 다릅니다. 서버 관리자에게 바뀐 지문을 받아 같으면 '맞습니다'를 누릅니다.", "The SVN server's SSH key differs from the confirmed one. Get the new fingerprint from the server administrator and choose 'It matches' if it is the same."],
  SVN_SSH_FINGERPRINT_INVALID: ["SSH 키 지문 모양이 맞지 않습니다. '연결 확인'을 다시 눌러 보인 지문을 확인하세요.", "The SSH key fingerprint format is not valid. Choose 'Check connection' again and confirm the fingerprint shown."],
  SVN_TLS_NAME_MISMATCH: ["서버 인증서의 이름과 주소의 호스트가 다릅니다. 주소를 인증서의 이름으로 넣으세요.", "The server certificate's name does not match the address host. Enter the address with the certificate's name."],
  SVN_CA_UNCONFIRMED: ["서버 인증서를 낸 회사 CA를 확인하세요. 회사 CA가 맞으면 '이 회사 CA를 믿습니다'를 누릅니다.", "Check the company CA that issued the server certificate. If it is your company CA, choose 'Trust this company CA'."],
  SVN_CA_INVALID: ["회사 CA 인증서를 읽지 못했습니다. 인증서 파일(.pem·.crt·.cer)이 맞는지 확인하세요.", "Could not read the company CA certificate. Check that the file is a certificate (.pem, .crt, .cer)."],
  SVN_CA_FINGERPRINT_INVALID: ["회사 CA 지문 모양이 맞지 않습니다. '연결 확인'을 다시 눌러 보인 지문을 확인하세요.", "The company CA fingerprint format is not valid. Choose 'Check connection' again and confirm the fingerprint shown."],
  SVN_KERBEROS_KEYTAB_INVALID: ["keytab 파일을 읽지 못했습니다. 서비스 계정의 keytab과 사용자를 확인하세요.", "Could not read the keytab file. Check the service account's keytab and principal."],
  SVN_KERBEROS_FAILED: ["keytab으로 Kerberos 로그인을 하지 못했습니다. keytab·사용자와 KDC 주소를 확인하세요.", "Could not sign in to Kerberos with the keytab. Check the keytab, principal and KDC address."],
  SVN_KDC_INVALID: ["KDC 주소를 확인하세요(예: dc1.corp.local).", "Check the KDC address (for example dc1.corp.local)."],
  SVN_CLIENT_CERT_INVALID: ["클라이언트 인증서를 열지 못했습니다. .p12 파일과 인증서 암호를 확인하세요.", "Could not open the client certificate. Check the .p12 file and its password."],
  SVN_PROXY_AUTH_REQUIRED: ["송신 프록시가 로그인을 요구합니다. 프록시 사용자 이름과 암호를 넣으세요.", "The outbound proxy requires a sign-in. Enter the proxy user name and password."],
  SVN_PROXY_INVALID: ["프록시 주소는 호스트:포트로 적습니다(예: proxy.corp.local:8080).", "Write the proxy as host:port (for example proxy.corp.local:8080)."],
  SVN_FILE_ROOT_REFUSED: ["이 폴더는 읽을 수 없습니다. 설치에서 저장소 폴더를 작업 서비스(worker)에 붙이고 SVN_FILE_ROOTS에 넣어야 합니다.", "This folder cannot be read. The installation must mount the repository folder on the worker and list it in SVN_FILE_ROOTS."],
  SVN_AUTHZ_UNREADABLE: ["저장소의 접근 규칙을 읽지 못했습니다. conf/svnserve.conf의 authz-db 파일이 SVN_FILE_ROOTS 아래에 있는지 확인하거나, 계정 칸을 비워 모든 경로를 읽으세요.", "Could not read the repository's access rules. Check that the authz-db file in conf/svnserve.conf is under SVN_FILE_ROOTS, or leave the account empty to read every path."],
  SVN_REPOSITORY_NAME_INVALID: ["저장소 이름은 같은 서버의 이름이나 주소로, 한 줄에 하나씩 적으세요.", "Write repository names, or addresses on the same server, one per line."],
  SVN_URL_INVALID: ["주소를 확인하세요(예: https://svn.example.local/svn/game).", "Check the address (for example https://svn.example.local/svn/game)."],
  SVN_NOT_A_REPOSITORY: ["이 주소에서 저장소를 찾지 못했습니다. 저장소 주소(예: svn://svn.example.local/game)를 넣거나 '저장소 이름' 칸에 이 서버의 저장소 이름을 넣으세요.", "No repository was found at this address. Enter a repository address (for example svn://svn.example.local/game) or the server's repository names under 'Repository names'."],
  SVN_CA_KEY_USAGE_MISSING: ["회사 CA 인증서에 키 용도(keyUsage) 확장이 없어 저장소 목록을 읽지 못했습니다. 저장소 주소(예: https://svn.example.local/svn/game)를 직접 넣거나 keyUsage를 넣은 CA를 쓰세요.", "The company CA certificate has no key usage (keyUsage) extension, so the repository list could not be read. Enter a repository address directly (for example https://svn.example.local/svn/game) or use a CA that includes keyUsage."],
  SVN_WINDOWS_AUTH_ONLY: ["서버가 Windows 통합 인증만 받습니다. Kerberos로 연결하려면 서비스 계정의 keytab 파일을 올리세요.", "The server accepts Windows integrated authentication only. To connect with Kerberos, upload the service account's keytab file."],
  SVN_UNENCRYPTED_PROTOCOL: ["svn:// 연결은 저장소 내용이 암호화되지 않습니다. 가능하면 https나 svn+ssh 주소를 쓰세요.", "svn:// connections do not encrypt repository contents. Use an https or svn+ssh address where you can."],
  SVN_CONNECT_FAILED: ["서버에 연결하지 못했습니다. 주소·포트와 방화벽(svn:// 3690, https:// 443)을 확인하세요.", "Could not connect to the server. Check the address, port and firewall (svn:// 3690, https:// 443)."],
  SVN_ACCESS_DENIED: ["이 계정으로 저장소를 읽을 수 없습니다. 읽기 권한을 주세요.", "This account cannot read the repository. Give it read access."],
  SVN_ADDRESS_REFUSED: ["이 주소로는 연결할 수 없습니다.", "This address cannot be connected to."],
  SVN_PROXY_AUTH_UNSUPPORTED: ["인증이 필요한 송신 프록시는 쓸 수 없습니다.", "An outbound proxy that needs authentication cannot be used."],
  SVN_UNAVAILABLE: ["작업 서비스(worker)에 svn 프로그램이 없습니다. 작업 서비스 이미지를 새 판으로 올리세요.", "The worker has no svn program. Update the worker image to the new release."],
  SVN_TIMEOUT: ["서버가 제때 답하지 않았습니다. 잠시 뒤 다시 확인하세요.", "The server did not answer in time. Check again shortly."],
  SVN_ACCOUNT_INVALID: ["사용자 이름·암호 모양이 맞지 않습니다. 공백·줄바꿈 없이 다시 넣으세요.", "The user name or password format is not valid. Enter them again without spaces or line breaks."],
  SVN_PURPOSE_INVALID: ["Subversion 연결은 노출 탐지만 합니다. 다른 기능은 끄세요.", "The Subversion connection detects exposures only. Turn off the other features."],
  SVN_WORKDIR_FAILED: ["작업 서비스(worker) 임시 폴더에 저장소 목록을 쓰지 못했습니다. 작업 서비스 디스크 공간을 확인하세요.", "The worker could not write the repository list to its temporary folder. Check the worker's disk space."],
  GITLAB_NO_TOP_LEVEL_GROUPS: ["수집 토큰이 볼 수 있는 최상위 그룹이 없습니다. 서비스 계정을 최상위 그룹에 Reporter 이상으로 초대하거나, 그룹 액세스 토큰이면 하위 그룹이 아닌 최상위 그룹에서 만드세요.", "The collection token can’t see any top-level groups. Invite the service account to a top-level group as Reporter or higher, or make the group access token on the top-level group, not a subgroup."],
  NOTION_TOKEN_REQUIRED: ["내부 연결 토큰이나 조직 토큰을 입력하세요.", "Enter an internal connection or organization token."],
  NOTION_ORG_TOKEN_INVALID: ["조직 토큰을 확인하세요.", "Check the organization token."],
  NOTION_WORKSPACE_INVALID: ["워크스페이스 ID를 확인하세요.", "Check the workspace ID."],
  NOTION_CONNECTION_WORKSPACE_UNKNOWN: ["내부 연결의 워크스페이스를 확인하지 못했습니다. 내부 연결 토큰을 다시 넣으세요.", "Could not identify the internal connection's workspace. Enter the internal connection token again."],
  NOTION_WORKSPACES_UNAVAILABLE: ["워크스페이스 목록을 읽지 못했습니다. 잠시 뒤 다시 확인하세요.", "Could not read the workspace list. Check again shortly."],
  NOTION_WORKSPACES_INVALID: ["워크스페이스 목록 응답을 확인하지 못했습니다. 목록을 다시 불러오세요.", "Could not verify the workspace list response. Reload the list."],
  NOTION_NO_WORKSPACES: ["연결할 워크스페이스가 없습니다. 조직 토큰이 워크스페이스를 볼 수 있는지 확인하세요.", "No workspaces are available to connect. Check that the organization token can see a workspace."],
  GITLAB_PURPOSE_INVALID: ["GitLab 연결은 노출 탐지와 발급 목록을 수집합니다. 지원하는 기능을 고르세요.", "This GitLab connection collects exposures and inventory. Choose a supported feature."],
  GCP_PROJECT_ID_INVALID: ["프로젝트 ID를 확인하세요(소문자로 시작, 6~30자).", "Check the project ID (starts with a lowercase letter, 6 to 30 characters)."],
  GCP_SERVICE_ACCOUNT_JSON_REQUIRED: ["서비스 계정 JSON 키 파일의 내용을 붙여 넣으세요.", "Paste the contents of the service account JSON key file."],
  GCP_SERVICE_ACCOUNT_JSON_INVALID: ["서비스 계정 JSON 키가 아닙니다. Google Cloud에서 받은 파일 그대로인지 확인하세요.", "This is not a service account JSON key. Check that it is the file Google Cloud gave you, unchanged."],
  GCP_DUPLICATE_JSON_FIELD: ["JSON 키에 같은 칸이 두 번 있습니다. Google Cloud에서 받은 파일 그대로 넣으세요.", "The JSON key has a field twice. Paste the file exactly as Google Cloud gave it."],
  GITLAB_COLLECT_TOKEN_INVALID: ["수집용 토큰 모양이 맞지 않습니다.", "The collection token format is not valid."],
  GITLAB_COLLECT_TOKEN_REQUIRED: ["수집용 토큰을 넣어야 발급 목록을 가져옵니다.", "A collection token is needed to pull the issued token list."],
  AWS_SERVER_WORKLOAD_IDENTITY_REQUIRED: ["API와 작업 서비스(worker)에 EC2·ECS·EKS 역할 또는 온프레미스 워크로드 신원을 연결하고 AWS 신원 설정에서 승인하세요. 개인 SSO·고정 키는 새 서버 연결에 사용할 수 없습니다.", "Configure and approve a server workload identity for the API and worker (EC2, ECS, EKS, or on-premises workload federation). Personal SSO and static keys cannot create a new server connection."],
  AWS_ORGANIZATIONS_ACCESS_DENIED: ["AWS Organizations 계정 목록 조회가 거절되었습니다. 위임 관리자 계정(권장) 또는 관리 계정의 서버 역할에 organizations:ListAccounts와 조직·OU 구조를 읽는 DescribeOrganization·ListRoots·ListAccountsForParent·ListOrganizationalUnitsForParent가 필요합니다. 목록 조회 없이 연결하려면 인증 단계의 ‘계정 ID로 직접 연결’을 사용하세요.", "AWS Organizations account listing was denied. The server role in a delegated administrator account (preferred) or the management account needs organizations:ListAccounts and, to read the organization's OU structure, DescribeOrganization, ListRoots, ListAccountsForParent and ListOrganizationalUnitsForParent. To connect without listing the organization, use ‘Connect by account ID’ in the authentication step."],
  AWS_ORGANIZATIONS_NOT_AVAILABLE: ["Organizations 목록은 조회하지 못했습니다. 기존 등록 계정과 현재 서버의 계정을 보여 줍니다. 이 목록은 조직 전체가 아니며, 선택한 계정의 수집 역할 접근을 다음 단계에서 확인합니다.", "Organizations could not be listed. Showing registered accounts and the server's account. This is not the full organization; collection-role access is checked for the accounts you select."],
  ONBOARDING_SCHEDULE_INVALID: ["수집 주기는 0(수동) 또는 허용된 범위의 5분 이상으로 설정하세요.", "Use 0 for manual collection, or an allowed interval of at least 5 minutes."],
  AWS_MEMBER_ROLE_SETUP_REQUIRED: ["선택한 계정에 수집용 멤버 역할 또는 StackSet과 동일한 ExternalId를 먼저 구성하세요.", "Configure the scanner member role or StackSet in the selected account with the matching ExternalId first."],
  AWS_ACCOUNT_SETTINGS_CHANGED: ["역할·승인·조직 설정이 변경되었습니다. 다시 인증하고 계정 목록을 조회하세요.", "Role, approval, or organization settings changed. Authenticate and list accounts again."],
  AWS_ACCOUNT_NOT_DISCOVERED: ["인증된 계정 목록에서 확인되지 않은 계정입니다. 목록을 다시 조회하세요.", "This account was not confirmed in the authenticated list. Refresh the list."],
  AWS_ORGANIZATIONS_RESPONSE_INVALID: ["AWS 조직 목록 응답을 확인하지 못했습니다. 잠시 뒤 다시 조회하세요.", "The AWS organization list could not be verified. Retry shortly."],
  AWS_ORGANIZATIONS_PAGINATION_INVALID: ["AWS 조직 목록의 다음 페이지를 확인하지 못했습니다. 목록을 다시 조회하세요.", "The next AWS organization page could not be verified. Refresh the list."],
  AUTH_METHOD_RETIRED_FOR_NEW_CONNECTIONS: ["이 인증 방식은 기존 연결 유지용입니다. 서버에서 지속 실행할 수 있는 역할·워크로드·앱 인증을 선택하세요.", "This sign-in method is only for maintaining an existing connection. Choose a role, workload identity, or app credential suitable for unattended server use."],
  TARGET_EDIT_NO_ACTIVE_FEATURES: ["수집 기능이 모두 꺼져 있습니다. 연동 설정에서 필요한 기능을 먼저 켠 뒤 범위를 수정하세요.", "All collection features are off. Turn on a feature in integration settings before editing its scope."],
  TARGET_EDIT_PAUSED_FEATURE: ["꺼진 기능의 범위는 유지됩니다. 해당 기능을 먼저 켠 뒤 범위를 수정하세요.", "An off feature keeps its scope. Turn it on before editing its scope."],
  CORE_FEATURE_CANNOT_BE_PAUSED: ["핵심 기능은 기능별로 끄지 않습니다. 권한이 없으면 그 기능만 자동으로 보류됩니다. 수집을 멈추려면 연동 전체를 중지하세요.",
    "Core features are not turned off one by one. A feature without access is held automatically. To stop collecting, stop the whole integration."],
  CORE_FEATURE_SWITCH_REQUIRED: ["아직 준비하지 않은 핵심 기능은 여기서 켜지 않습니다. 연결 설정의 ‘핵심 기능 설정 확인 필요’에서 전환하면 권한을 확인한 뒤 준비합니다.",
    "A core feature not prepared yet is not started here. Switch it under ‘Core features need a settings review’ in connection settings; its access is checked first."],
  ONBOARDING_SESSION_TARGET_MISMATCH: ["이 설정 창의 연동 대상이 바뀌었습니다. 창을 닫고 다시 열어 주세요. 입력한 값은 저장하지 않았습니다.",
    "This setup's target changed. Close this window and open it again. The value you entered was not saved."],
  // 준비된 기능으로 계속하면(onboarding_session_service.inspect가 좁힌다) 고치는 연동이 이미 돌리는 기능은 그대로 남는다
  TARGET_EDIT_KEEP_FEATURES: ["이미 수집 중인 기능은 보류할 수 없습니다. 권한을 부여한 뒤 다시 확인하세요.", "A feature that is already collecting cannot be held. Grant its access and check again."],
  ONBOARDING_TARGETS_INVALID: ["선택한 대상이 이 초안의 목록에 없거나 남은 기능에 쓰이지 않습니다. 대상을 다시 고르세요.", "A selected target is not in this draft's list or serves none of the remaining features. Choose the targets again."],
  AUTH_FIRST_NOT_SUPPORTED: ["이 인증 방식은 자동 대상 조회를 지원하지 않습니다. 기존 설정을 사용하세요.", "Automatic discovery is unavailable for this sign-in method. Use existing setup."],
  ONBOARDING_SESSION_EXPIRED: ["인증 초안이 만료되었습니다. 인증부터 다시 시작하세요.", "This draft expired. Start authentication again."],
  ONBOARDING_SESSION_CHANGED: ["초안이 변경되었습니다. 다시 열어 최신 선택을 확인하세요.", "The draft changed. Reopen it to review the latest selection."],
  ONBOARDING_TARGET_LIMIT: ["대상 목록 한도에 도달했습니다. 접근 대상이 더 적은 연결을 사용하세요.", "The target limit was reached. Use a credential with a narrower scope."],
  ONBOARDING_REQUEST_LIMIT: ["호출 한도에 도달했습니다. 범위를 줄여 다시 확인하세요.", "The request limit was reached. Narrow the scope and retry."],
  ONBOARDING_TIME_LIMIT: ["시간 한도를 넘었습니다. 범위를 줄이거나 잠시 뒤 다시 확인하세요.", "The time limit was reached. Narrow the scope or retry shortly."],
  ONBOARDING_RESOURCE_LIMIT: ["검사 대상 목록 한도에 도달했습니다. 상위 대상 수를 줄여 다시 확인하세요.", "The resource limit was reached. Select fewer parent targets and retry."],
  ONBOARDING_EACH_FEATURE_NEEDS_TARGET: ["선택한 기능마다 대상을 하나 이상 고르세요. 그 기능을 맡을 대상(예: 조직)이 아직 연동에 없으면 대상을 먼저 연결하세요.", "Choose at least one target for each selected feature. If the integration has no target that can serve it yet (an organization, for example), connect one first."],
  ONBOARDING_EACH_TARGET_NEEDS_RESOURCES: ["연동 대상마다 검사할 항목을 하나 이상 고르세요.", "Choose at least one scan resource for each target."],
  ONBOARDING_MULTIPLE_SCOPES_USE_EDITOR: ["이 연결은 검사 범위가 여러 개입니다. 기존 검사 대상 화면에서 수정하세요.", "This connection has multiple scope profiles. Use the existing scan target editor."],
  ONBOARDING_EXISTING_SCOPE_NOT_LISTED: ["기존 검사 대상 일부를 조회하지 못했습니다. 접근 권한을 확인하거나 기존 검사 대상 화면에서 제외할 항목을 직접 선택하세요.", "Some existing scan targets were not listed. Check access or explicitly remove them in the existing scan target editor."],
  ONBOARDING_EXISTING_TARGET_NOT_LISTED: ["이 연결이 지금 수집하는 대상 일부가 이번 목록에 없습니다. 대상을 더 불러오거나 SaaS·클라우드에서 설치 상태와 권한을 확인하세요. 그 대상을 그만 수집하려면 '수집 범위 및 인증 설정' → '유지할 기존 대상'에서 직접 빼세요.", "Some targets this integration collects from are not in this listing. Load more targets, or check the installation and access at the provider. To stop collecting one, remove it yourself under 'Collection scope and sign-in' → 'Existing targets to keep'."],
  TARGETS_REQUIRE_DIFFERENT_OPTIONS: ["선택한 대상의 옵션 구조가 다릅니다. 같은 종류의 대상끼리 연결하세요.", "These targets require different options. Connect targets of the same kind together."],
  REQUIRED_PERMISSIONS_NOT_GRANTED: ["필수 권한을 확인하지 못했습니다. 권한 결과를 확인하고 다시 검사하세요.", "Required access is unverified. Review the results and check again."],
  PERMISSION_CHECK_REQUIRED: ["현재 선택의 권한을 다시 확인해야 합니다.", "Check access again for the current selection."],
  SCOPE_CATALOG_RECHECK_REQUIRED: ["인증 또는 목록이 변경·만료되었습니다. 목록을 새로 고치고 권한을 다시 확인하세요.", "Authentication or the catalog changed or expired. Refresh the list and recheck access."],
  AWS_REGIONS_ACCESS_DENIED: ["현재 서버 역할의 활성 리전 조회(ec2:DescribeRegions)가 거절되었습니다. 인증 단계의 ‘CreMore 신원에 읽기 정책 넣기’를 확인하세요. 권한이 이미 있다면 권한 경계·조직 정책도 확인하세요.", "Active-region listing (ec2:DescribeRegions) by the current server role was denied. Check ‘Give CreMore’s identity the read policy’ in the authentication step. If access is already granted, also check permission boundaries and organization policies."],
  GITHUB_ORGANIZATIONS_HTTP_403: ["App 설치 목록 조회(GET /app/installations)가 거절되었습니다. 조직·Enterprise의 IP 허용 목록이나 접근 정책이 CreMore 서버를 막는지 확인하세요.", "Listing the App's installations (GET /app/installations) was denied. Check whether an organization or enterprise IP allow list or access policy blocks the CreMore server."],
  GITHUB_HOST_INVALID: ["선택한 GitHub 제품의 HTTPS 호스트를 입력하세요. GHE.com은 전용 *.ghe.com 주소, Server는 자체 서버 주소를 사용합니다.", "Enter the HTTPS host for the selected GitHub product: its dedicated *.ghe.com address or self-hosted Server address."],
  GITHUB_FINE_GRAINED_PAT_REQUIRED: ["github_pat_로 시작하는 세분 PAT를 넣으세요. classic PAT는 받지 않습니다.", "Use a fine-grained PAT starting with github_pat_. Classic PATs are not accepted."],
  GITHUB_PAT_EXPOSURE_ONLY: ["세분 PAT는 조직 하나의 노출 탐지만 연결합니다. 발급 목록·감사·App 전용 기능을 끄고 엔터프라이즈 이름은 비우세요.", "A fine-grained PAT connects exposure scans for one organization only. Turn off inventory, audit, and App-only features, and leave the enterprise name empty."],
  GITHUB_PAT_REPOSITORY_READ_UNCONFIRMED: ["읽을 저장소를 확인하지 못했습니다. 조직·선택 저장소·Contents 읽기 권한을 확인하세요.", "Repository read access could not be confirmed. Check the organization, selected repositories, and Contents read permission."],
  GITHUB_PAT_NO_REPOSITORY_VISIBLE: ["이 토큰으로 보이는 저장소가 없습니다. 조직이 세분 PAT 승인을 요구하면 조직 소유자가 승인한 뒤, 토큰의 Repository access에 저장소가 들었는지 보고 다시 확인하세요.", "No repository is visible with this token. If the organization requires approval for fine-grained PATs, check again after an organization owner approves it, and make sure the token's Repository access includes the repositories."],
  GITHUB_SSO_AUTHORIZATION_REQUIRED: ["이 토큰이 그 조직의 SSO 승인을 받지 않았습니다. GitHub에서 승인한 뒤 다시 확인하세요.", "This token is not authorized for the organization's SSO. Authorize it on GitHub, then check again."],
  GITHUB_APP_AUTHENTICATION_REQUIRED: ["이 GitHub 인증 방식은 지원하지 않습니다. GitHub App 또는 서버 노출 전용 세분 PAT로 다시 연결하세요.", "This GitHub sign-in method is unsupported. Reconnect with a GitHub App or a fine-grained PAT for server exposure scans only."],
  GITHUB_ORGANIZATIONS_HTTP_401: ["GitHub가 App 인증을 거절했습니다. App ID와 개인 키가 같은 App의 것인지 확인하세요.", "GitHub rejected the App authentication. Check that the App ID and private key belong to the same App."],
  GITHUB_ORGANIZATIONS_HTTP_404: ["GitHub 조직 목록 경로를 찾지 못했습니다. 서버 주소와 접근 권한을 확인하세요.", "The GitHub organization listing endpoint was not found. Check the server address and access."],
  GITHUB_ORGANIZATIONS_REQUEST_FAILED: ["GitHub 조직 목록을 읽지 못했습니다. 잠시 뒤 다시 확인하세요.", "The GitHub organization list could not be read. Try again shortly."],
  GITHUB_ORGANIZATIONS_INVALID: ["GitHub 조직 목록 또는 요청 형식을 확인하지 못했습니다. 목록을 다시 불러오세요.", "The GitHub organization list or request is invalid. Reload the list."],
  GITHUB_ORGANIZATIONS_LIMIT: ["GitHub 조직 목록의 조회 한도에 도달했습니다. 접근 조직이 더 적은 인증을 사용하세요.", "The GitHub organization listing limit was reached. Use a credential with a narrower organization scope."],
  GITHUB_APP_IDENTITY_MISMATCH: ["입력한 App ID와 개인 키의 App이 다릅니다. 같은 App의 정보를 입력하세요.", "The App ID and private key belong to different Apps. Enter credentials from the same App."],
  GITHUB_APP_ID_INVALID: ["GitHub App 설정의 App ID를 입력하세요.", "Enter the App ID from the GitHub App settings."],
  GITHUB_ENTERPRISE_SEALED_CREDENTIAL_REQUIRED: ["다른 조직에 설치하려면 이 연결에 App 개인 키를 저장해야 합니다.", "Installing on other organizations requires an App private key stored in this connection."],
  MALFORMED_RESPONSE: ["SaaS·클라우드의 응답 형식을 확인할 수 없습니다. 잠시 뒤 다시 확인하세요.", "The provider returned an unexpected response. Check again shortly."],
  AUTHENTICATION_REQUIRED: ["인증을 확인하지 못했습니다. 인증정보와 접속 대상을 확인하세요.", "Authentication is unverified. Check the credential and sign-in target."],
  PROVIDER_UNKNOWN: ["지원하지 않는 서비스입니다. 목록에서 서비스를 다시 고르세요.", "That service is not supported. Choose the service from the list again."],
  EDITION_UNKNOWN: ["지원하지 않는 제품입니다. 목록에서 제품을 다시 고르세요.", "That edition is not supported. Choose the edition from the list again."],
  GITHUB_ENTERPRISE_OWNER_MISMATCH: ["입력한 엔터프라이즈가 소유한 App의 ID와 키를 입력하세요.", "Enter credentials for an App owned by the selected enterprise."],
  GITHUB_SERVER_VERSION_UNSUPPORTED: ["GitHub Enterprise Server를 3.17 이상으로 올리세요.", "Upgrade GitHub Enterprise Server to 3.17 or later."],
  GITHUB_SERVER_VERSION_UNREADABLE: ["GitHub Enterprise Server 판을 읽지 못했습니다. 연결은 계속하며, 3.17보다 낮으면 서버를 올리세요.", "The GitHub Enterprise Server version could not be read. Setup continues; upgrade the server if it is older than 3.17."],
  GITHUB_ORGANIZATION_OWNER_MISMATCH: ["조직 설정 › Developer settings › GitHub Apps에서 연결할 조직이 소유한 App을 만들고 그 App의 ID와 키를 입력하세요.", "Create the App in the organization's settings › Developer settings › GitHub Apps and enter that App's ID and key."],
  GITHUB_ORGANIZATION_INVALID: ["조직 이름은 GitHub 주소의 조직 부분만 입력하세요(github.com/acme이면 acme).", "Enter only the organization part of its GitHub address (acme for github.com/acme)."],
  GITHUB_APP_UNAVAILABLE: ["GitHub에 연결하지 못했습니다. 잠시 뒤 다시 시도하세요.", "GitHub could not be reached. Try again shortly."],
  EDITION_RETIRED_FOR_NEW_CONNECTIONS: ["새 연결에서는 사용 중인 제품·요금제를 선택하세요. 기존 연결은 그대로 관리할 수 있습니다.", "Select your current product or plan for a new connection. Existing connections can still be maintained."],
  PURPOSES_INVALID: ["수집 기능을 하나 이상 고르세요.", "Choose at least one feature."],
  AUTH_METHOD_NOT_FOR_PURPOSES: ["고른 기능을 이 인증 방식으로 함께 쓸 수 없습니다.", "This sign-in method cannot serve the chosen features together."],
  ACTIVE_PURPOSE_CANNOT_BE_REMOVED: ["이미 수집 중인 기능은 여기서 해제할 수 없습니다.", "A feature already collecting cannot be removed here."],
  NAME_INVALID: ["이름은 120자 이내로 입력하세요.", "Use a name of up to 120 characters."],
  CREDENTIAL_FIELD_UNKNOWN: ["이 방식에 없는 입력이 있습니다. 화면을 새로 불러온 뒤 다시 넣으세요.", "It has a field this method does not take. Reload and enter it again."],
  CREDENTIAL_FIELD_INVALID: ["입력한 인증 정보의 형식이 맞지 않습니다.", "The credential is not in the expected format."],
  CREDENTIAL_INVALID: ["입력한 인증 정보의 형식이 맞지 않습니다.", "The credential is not in the expected format."],
  PROVIDER_NOT_READY: ["이 설치는 아직 이 연동을 받을 수 없습니다.", "This installation cannot take this integration yet."],
  AWS_SCANNER_IDENTITY_NOT_APPROVED: ["먼저 CreMore가 쓸 AWS 신원을 승인하세요.", "Approve the AWS identity CreMore uses first."],
  RUNTIME_IDENTITY_IS_ONE_ACCOUNT: ["이 설치의 AWS 신원으로는 계정 하나만 연결합니다. 여러 계정은 계정마다 수집 역할로 연결하세요.", "The installation's own AWS identity connects one account. Connect several accounts with a collection role in each."],
  AWS_ACCOUNT_IDS_INVALID: ["계정 ID는 12자리 숫자로 입력하세요.", "Enter 12-digit account IDs."],
  AWS_PERMISSION_SET_INVALID: ["권한 세트 이름을 확인하세요.", "Check the permission set name."],
  AWS_REGIONS_INVALID: ["리전 이름을 확인하세요.", "Check the region names."],
  AWS_TRAIL_SCOPE_INVALID: ["trail 버킷과 AWSLogs 또는 조직 ID까지의 경로, KMS 키 ARN을 확인하세요.", "Check the trail bucket, prefix through AWSLogs or the organization ID, and KMS key ARN."],
  AWS_TRAIL_REQUIRES_SERVER_COLLECTION: ["기존 trail은 계정 수집 역할로 읽습니다.", "Select an account collection role to read the existing trail."],
  AWS_CLOUDTRAIL_NEEDS_REGIONS: ["CloudTrail 수집 리전을 하나 이상 고르거나 사용 기록 수집을 끄세요.", "Choose at least one CloudTrail collection region or turn off usage collection."],
  AWS_KEY_OWNER_LOOKUP_NEEDS_SERVER_COLLECTION: ["노출 키 소유 계정 조회는 서버 수집에서만 씁니다. 사내 CLI 연결이면 이 옵션을 끄세요.", "The exposed key owner lookup works only with server collection. Turn it off for an on-premises CLI connection."],
  AWS_APPROVED_READ_PLAN_INVALID: ["승인한 AWS 읽기 범위를 확인하세요. 시크릿은 선택한 계정·리전에 속해야 하며 SMTP 비밀 버전을 명시해야 합니다. root 감사에는 다른 관리자 계정과 일반 AWS 리전별 STS가 필요하고, 세션 근거는 전체 CloudTrail 조회가 필요합니다.", "Check the approved AWS read scope. Secrets must belong to selected accounts and regions; specify SMTP secret versions. Root audit requires a separate admin account and commercial regional STS; session evidence requires full CloudTrail events."],
  AWS_ROOT_AUDIT_NEEDS_SERVER_COLLECTION: ["root 감사는 등록·승인한 관리자 원본 계정이 있는 서버 수집 전용입니다. 사내 CLI 연결에서는 끄세요.", "Root audit is server-only and requires a registered, approved admin source account. Disable it for on-premises CLI connections."],
  AWS_ROOT_ADMIN_NOT_APPROVED: ["다른 활성화된 관리/위임 관리자 계정을 등록·승인하고 sts:AssumeRoot 및 IAM 정책 시뮬레이션 권한을 확인하세요. 사전 점검은 root 세션을 발급하지 않습니다.", "Register and approve a different enabled management/delegated admin account and check sts:AssumeRoot and IAM simulation permissions. Preflight never issues root sessions."],
  AWS_NAMED_INVENTORY_NEEDS_SERVER: ["새 서비스 발급 목록은 승인된 서버 수집 연결에서만 씁니다. 사내 CLI 연결이면 해당 옵션을 끄세요.", "New service inventories require an approved server collection connection. Turn them off for on-premises CLI connections."],
  AWS_SERVICE_SCOPE_INVALID: ["선택한 AWS 서비스의 계정·리전·리소스 ARN과 별도로 승인한 비밀 ARN을 확인하세요. 기능별 명시적 대상이 필요합니다.", "Check the selected AWS services' accounts, regions, resource ARNs and separately approved secret ARNs. Features require explicit scopes."],
  AWS_NAMED_INVENTORY_INCOMPLETE: ["선택한 리소스의 읽기가 모두 완료되지 않았습니다. 정확한 ARN·리전·서비스별 권한·값 읽기 승인과 요청 한도를 확인하세요.", "Reads for the selected resources did not all complete. Check exact ARNs, regions, service permissions, value-read approval and request limits."],
  AWS_NAMED_INVENTORY_CHECK_FAILED: ["명시 리소스 점검을 완료하지 못했습니다. 연결 범위와 승인한 비밀 설정을 확인하세요.", "The named-resource check could not complete. Check connection scope and approved secret settings."],
  // 역할 정책 시뮬레이션(cremore.engine.aws.onboarding_engine._simulated — root 자격 감사, 서버 검사는 SERVER_SCAN_으로 바뀐다)과
  // 역할 이름 검사(account_session_engine.value_reader_arn)
  VALUE_READER_ROLE_INVALID: ["역할 이름이 IAM 역할 이름 형식(영문·숫자와 +=,.@_-, 64자 이내)이 아닙니다.", "The role name is not an IAM role name (letters, digits and +=,.@_-, up to 64)."],
  VALUE_READER_POLICY_DENIES: ["역할의 정책이 확인한 대상 가운데 하나 이상을 허용하지 않습니다. 그 역할의 정책을 갱신하세요.", "The role's policy does not allow one or more of the checked targets. Update that role's policy."],
  VALUE_READER_POLICY_EXPLICITLY_DENIED: ["권한 경계, 조직의 SCP 또는 다른 명시적 거부 정책이 이 작업을 막습니다. 그 거부를 고치세요.", "A permissions boundary, an organization SCP or another explicit deny blocks this action. Change that deny."],
  VALUE_READER_SIMULATION_DENIED: ["수집 역할에 iam:SimulatePrincipalPolicy 권한이 없어 역할의 정책을 확인하지 못했습니다.", "The collection role lacks iam:SimulatePrincipalPolicy, so the role's policy could not be checked."],
  VALUE_READER_SIMULATION_FAILED: ["역할의 정책 시뮬레이션에 실패했습니다. 잠시 뒤 다시 확인하세요.", "Simulating the role's policy failed. Check again shortly."],
  VALUE_READER_SIMULATION_NEEDS_CONTEXT: ["정책에 시뮬레이션이 판단할 수 없는 조건이 있어 허용 여부를 확인하지 못했습니다.", "The policy has conditions the simulation cannot evaluate, so access could not be confirmed."],
  // EC2 서버 안 키 검사의 서버 검사 역할 (cremore.engine.aws.onboarding_engine의 server_scan_items, account_session_engine의 server_scanner)
  SERVER_SCAN_NEEDS_ROLE_ACCESS: ["EC2 서버 검사는 계정별 수집 역할로 연결한 계정에서만 씁니다. 다른 접근 방식이면 서버 검사를 끄세요.", "Server scanning works only for accounts connected with per-account collection roles. Turn it off for other access methods."],
  SERVER_SCAN_ASSUME_DENIED: ["수집 역할이 서버 검사 역할(CreMoreServerScan)을 맡지 못했습니다. 계정 역할 스택을 EnableServerScan=true로 갱신하고 server-scan.yaml 스택을 같은 ExternalId로 만드세요.", "The collection role could not assume the server-scan role (CreMoreServerScan). Update the account role stack with EnableServerScan=true and create the server-scan.yaml stack with the same ExternalId."],
  SERVER_SCAN_ROLE_INVALID: ["계정의 수집 역할 ARN이 없어 서버 검사 역할을 찾지 못했습니다. 계정을 계정별 수집 역할로 다시 연결하세요.", "The account has no collection role ARN, so the server-scan role cannot be found. Connect the account again with a per-account collection role."],
  SERVER_SCAN_ROLE_TOO_BROAD: ["서버 검사 역할이 CreMore 문서 말고 다른 문서(AWS-RunShellScript 등)나 고르지 않은 리전에도 보낼 수 있어 쓰지 않습니다. 그 역할에 따로 붙인 정책을 떼고 server-scan.yaml 스택을 최신 템플릿으로 갱신하세요.", "The server-scan role can send documents other than CreMore's (such as AWS-RunShellScript) or reach Regions that were not chosen, so CreMore does not use it. Detach the extra policies attached to that role and update the server-scan.yaml stack to the latest template."],
  SERVER_SCAN_POLICY_DENIES: ["서버 검사 역할의 정책이 CreMore 문서 보내기나 결과 읽기를 허용하지 않습니다. server-scan.yaml 스택을 최신 템플릿으로 갱신하세요.", "The server-scan role's policy does not allow sending CreMore's document or reading its results. Update the server-scan.yaml stack to the latest template."],
  SERVER_SCAN_POLICY_EXPLICITLY_DENIED: ["권한 경계·조직 SCP 같은 명시적 거부가 서버 검사 역할을 막습니다. 그 거부를 고치세요.", "An explicit deny such as a permissions boundary or an organization SCP blocks the server-scan role. Change that deny."],
  SERVER_SCAN_SIMULATION_DENIED: ["수집 역할이 서버 검사 역할의 정책을 확인하지 못했습니다(iam:SimulatePrincipalPolicy). 계정 역할 스택을 EnableServerScan=true로 갱신하세요.", "The collection role could not check the server-scan role's policy (iam:SimulatePrincipalPolicy). Update the account role stack with EnableServerScan=true."],
  SERVER_SCAN_SIMULATION_FAILED: ["서버 검사 역할의 정책 시뮬레이션에 실패했습니다. 잠시 뒤 다시 확인하세요.", "Simulating the server-scan role's policy failed. Check again shortly."],
  SERVER_SCAN_SIMULATION_NEEDS_CONTEXT: ["서버 검사 역할의 정책에 시뮬레이션이 판단할 수 없는 조건이 있습니다. 그 역할에 따로 붙인 조건을 확인하세요.", "The server-scan role's policy has conditions the simulation cannot evaluate. Check the conditions added to that role."],
  SERVER_SCAN_DOCUMENT_MISSING: ["고른 리전에 서버 검사 스택이 만든 CreMore-ServerScan 문서가 없거나, 그 리전이 ServerScanRegions에 없습니다. 그 리전에 server-scan.yaml 스택을 Scope=RegionOnly로 만들고 ServerScanRegions에 넣으세요.", "A chosen Region has no CreMore-ServerScan document made by the server-scan stack, or the Region is not in ServerScanRegions. Create the server-scan.yaml stack there with Scope=RegionOnly and list the Region in ServerScanRegions."],
  SERVER_SCAN_DOCUMENT_CHANGED: ["고른 리전의 CreMore-ServerScan 문서가 템플릿이 만드는 것과 달라 보내지 않습니다. server-scan.yaml 스택을 최신 템플릿으로 갱신하고 누가 문서를 바꿨는지 확인하세요.", "The CreMore-ServerScan document in a chosen Region is not what the template makes, so CreMore will not send it. Update the server-scan.yaml stack to the latest template and find out who changed the document."],
  SERVER_SCAN_BUCKET_MISMATCH: ["고른 리전의 cremore-server-scan 버킷이 서버 검사 스택이 만든 그대로가 아닙니다(태그·판 관리·버킷 정책). server-scan.yaml 스택을 갱신하고, 따로 만든 같은 이름 버킷이면 지우세요.", "The cremore-server-scan bucket in a chosen Region is not the one the server-scan stack made (tags, versioning or bucket policy). Update the server-scan.yaml stack, and delete a same-named bucket made by hand."],
  SERVER_SCAN_KEY_MISMATCH: ["서버 검사 스택의 공개 키가 CreMore에 없는 키입니다. ServerScanPublicKey를 배포 안내의 값으로 갱신하세요.", "The server-scan stack holds a public key CreMore does not have. Update ServerScanPublicKey to the value in the deployment guide."],
  SERVER_SCAN_ACCESS_DENIED: ["서버 검사 역할이 문서를 읽지 못했습니다. server-scan.yaml 스택을 최신 템플릿으로 갱신하고, 고른 리전이 ServerScanRegions에 있는지 확인하세요.", "The server-scan role could not read the document. Update the server-scan.yaml stack to the latest template and check that the chosen Regions are in ServerScanRegions."],
  ACCOUNT_ALREADY_REGISTERED: ["다른 연동이 이미 이 AWS 계정을 쓰고 있습니다.", "Another integration already uses this AWS account."],
  ACCOUNT_REGISTERED_WITH_ANOTHER_ACCESS: ["이 AWS 계정은 다른 접근 방식으로 등록돼 있습니다.", "This AWS account is registered with another access mode."],
  RECORD_OWNED_BY_ANOTHER_CONNECTION: ["다른 연동이 이미 같은 대상을 쓰고 있습니다.", "Another integration already uses the same target."],
  CONTENT_SOURCE_ALREADY_EXISTS: ["같은 대상의 노출 탐지 연결이 이미 있습니다.", "An exposure detection connection for the same target already exists."],
  PROVIDER_CONNECTION_NOT_FOUND: ["연동을 찾을 수 없습니다. 목록을 새로 불러오세요.", "The integration was not found. Reload the list."],
  PROVIDER_CONNECTION_DISABLED: ["중지된 연동입니다. 먼저 다시 켜세요.", "This integration is stopped. Turn it on first."],
  PROVIDER_CONNECTION_NOT_CHECKED: ["권한 확인을 마친 뒤에 시작할 수 있습니다.", "Finish the access check first."],
  PROVIDER_CONNECTION_NOT_ACTIVE: ["수집 중인 연동에서만 수집 설정을 바꿀 수 있습니다.", "Collection settings change only on a collecting integration."],
  CONNECTION_REVISION_CONFLICT: ["이 화면을 연 뒤 수집 설정이 바뀌었습니다. 새로 불러온 뒤 다시 저장하세요.", "A collection changed after you opened this screen. Reload and save again."],
  COLLECTION_SPEC_INVALID: ["이 설정으로는 수집을 만들 수 없습니다. 입력한 값을 확인하세요.", "A collection cannot run with these settings. Check what you entered."],
  PROVIDER_CONNECTION_CHANGED: ["다른 사람이 먼저 바꿨습니다. 새로 불러온 뒤 다시 적용하세요.", "Someone changed it first. Reload and apply again."],
  AUTH_SETTINGS_FIXED_WHILE_IN_USE: ["연결된 수집이 있는 동안에는 인증 방식을 바꿀 수 없습니다.", "The sign-in method cannot change while collections use it."],
  GITHUB_ENTERPRISE_INVENTORY_TARGET_REQUIRED: ["조직 없이 엔터프라이즈만 가리키는 연동은 Enterprise Cloud의 GitHub App으로 발급 목록만 수집합니다. 다른 기능은 연동 메뉴의 ‘Organization 목록 및 설치 상태’에서 조직을 연결한 뒤 더하세요.", "An integration that names only an enterprise, without an organization, collects the credential inventory with a GitHub App on Enterprise Cloud and nothing else. Connect an organization under ‘Organization list and installation status’ first, then add other features."],
  GITHUB_ENTERPRISE_INVENTORY_ONLY: ["엔터프라이즈 대상은 발급 목록만 수집합니다. 다른 기능은 조직 대상에서 켜세요.", "The enterprise target collects the credential inventory only. Turn other features on for organization targets."],
  PLAN_INVALID: ["수집 옵션을 읽지 못했습니다. 화면을 새로 불러온 뒤 다시 저장하세요.", "The collection options could not be read. Reload and save again."],
  ONBOARDING_SESSION_CLOSED: ["이 연동 설정은 이미 끝났거나 취소됐습니다. 창을 닫고 다시 시작하세요.", "This setup already finished or was cancelled. Close the window and start again."],
  ONBOARDING_AUTHENTICATION_UNAVAILABLE: ["지금 단계에서는 인증을 다시 확인할 수 없습니다. 진행 중인 확인이 끝난 뒤 다시 시도하거나 창을 닫고 다시 시작하세요.", "Authentication cannot be checked again at this step. Retry after the running check finishes, or close the window and start again."],
  ONBOARDING_PAGE_UNAVAILABLE: ["더 불러올 목록이 없습니다.", "There is nothing more to load."],
  ONBOARDING_SNAPSHOT_CHANGED: ["권한을 확인한 뒤 대상 목록이 바뀌었습니다. 이전 단계에서 권한을 다시 확인한 뒤 범위를 고르세요.", "The target list changed after the access check. Check access again in the previous step, then choose the scope."],
  ONBOARDING_REVIEW_REQUIRED: ["수집 범위를 먼저 고르세요. 이전 단계의 ‘선택 검토’를 누른 뒤 저장할 수 있습니다.", "Choose the collection scope first. Use ‘Review selection’ in the previous step before saving."],
  ONBOARDING_AUTHENTICATION_ONLY_UNAVAILABLE: ["기능이나 대상을 이미 고른 설정은 계정 연결만으로 저장할 수 없습니다. 끝까지 진행해 저장하세요.", "A setup that already has features or targets cannot be saved as an account connection only. Continue to the end and save."],
  TARGET_EDIT_NOT_SUPPORTED: ["이 연동은 여기서 대상을 고칠 수 없습니다. 수집 중인 연동인지 확인하고, 이 서비스의 대상은 연결 설정에서 고치세요.", "Targets cannot be edited here for this integration. Check that it is collecting, and edit this service's targets in connection settings."],
  GITHUB_AUDIT_TOKEN_NEEDS_AN_ENTERPRISE: ["감사 로그 토큰은 엔터프라이즈를 지정할 때만 씁니다. 연동 대상에 엔터프라이즈를 넣거나 토큰 칸을 비우세요.", "The audit log token needs an enterprise. Enter the enterprise in the target or clear the token field."],
  GITHUB_OWNER_TOKEN_NEEDS_AN_ENTERPRISE: ["엔터프라이즈 소유자 토큰을 쓰려면 연동 대상에 엔터프라이즈를 입력하세요.", "Enter the enterprise in the target to use an enterprise owner token."],
  GITHUB_ENTERPRISE_ROOT_LIMIT: ["연동 하나에 조직은 100개까지입니다. 기존 조직을 제외하거나 다른 연동을 사용하세요.", "An integration supports up to 100 organizations. Remove an existing organization or use another integration."],
  GITHUB_ENTERPRISE_CREDENTIALS_READ_REQUIRED: ["엔터프라이즈에 설치된 App에 Enterprise credentials: read 권한을 부여하고 변경을 승인하세요. 조직 설치 권한만으로는 전체 목록을 읽을 수 없습니다.", "Grant Enterprise credentials: read to the Enterprise installation and approve the change. Organization installation access alone cannot read the Enterprise inventory."],
  ENTERPRISE_INSTALLATION_PERMISSION_CONFIRMED: ["엔터프라이즈 설치의 자격증명 목록 읽기 권한을 확인했습니다.", "Credential inventory read access is confirmed on the Enterprise installation."],
  GITHUB_ENTERPRISE_EXPORT_EDITION_UNSUPPORTED: ["현재 확인된 Enterprise 전체 자격증명 목록 API는 Enterprise Cloud·GHE.com용입니다. 이 Server 버전의 지원을 확인할 수 없어 전체 목록을 활성화하지 않습니다. 조직 목록 수집을 쓰세요.", "The verified Enterprise credential inventory API is for Enterprise Cloud and GHE.com. This Server version is not verified, so full inventory cannot be enabled. Use organization inventory instead."],
  GITHUB_ENTERPRISE_AUDIT_TOKEN_REQUIRED: ["엔터프라이즈 설정에서 이 App을 엔터프라이즈 계정에 설치하세요.", "Install this App on the enterprise account in enterprise settings."],
  ENTERPRISE_INSTALLATION_GITHUB_HTTP_403: ["엔터프라이즈 설치 조회가 거절되었습니다. App 소유·설치와 관리자 승인 상태를 확인하세요.", "Enterprise installation lookup was denied. Check App ownership, installation and administrator approval."],
  ENTERPRISE_INSTALLATION_SUSPENDED: ["엔터프라이즈 App 설치가 중지되었습니다. GitHub에서 설치를 재개하세요.", "The Enterprise App installation is suspended. Resume it in GitHub."],
  INSTALLATION_NOT_AUTHORIZED: ["확인된 App 설치가 선택한 엔터프라이즈·조직과 일치하지 않습니다.", "The verified App installation does not match the selected Enterprise or organization."],
  GITHUB_AUDIT_TOKEN_MUST_BE_A_CLASSIC_PAT: ["감사 로그 토큰은 클래식 PAT여야 합니다. classic PAT를 만들어 넣으세요.", "The audit log token must be a classic PAT. Create a classic PAT and enter it."],
  GITHUB_TOKEN_DIGESTS_NEED_THE_AUDIT_TOKEN: ["토큰 해시는 감사 로그 토큰이 있을 때만 켤 수 있습니다.", "Token hashes need the audit log token."],
  OKTA_CLIENT_ID_INVALID: ["클라이언트 ID는 서비스 앱의 General 탭에서 복사하세요(예: 0oa…).", "Copy the client ID from the service app's General tab (0oa…)."],
  ENTRA_CLIENT_ID_INVALID: ["애플리케이션(클라이언트) ID는 앱 등록의 개요에서 복사하세요(GUID).", "Copy the Application (client) ID from the app registration's overview (a GUID)."],
  ENTRA_TENANT_ID_INVALID: ["디렉터리(테넌트) ID는 GUID입니다. Entra 관리 센터 개요에서 복사하세요.", "The Directory (tenant) ID is a GUID. Copy it from the Entra admin center overview."],
  ENTRA_AUTH_METHOD_INVALID: ["인증 방식을 다시 고르세요(CreMore가 만든 인증서 또는 회사 인증서).", "Choose the sign-in method again (a certificate made by CreMore or your company certificate)."],
  ENTRA_CERTIFICATE_INVALID: ["인증서와 개인 키(PEM)를 읽지 못했습니다. 같은 쌍의 인증서와 개인 키 PEM을 다시 넣으세요.", "Could not read the certificate and private key (PEM). Enter the PEM certificate and private key of the same pair again."],
  ENTRA_PURPOSE_INVALID: ["Microsoft Entra ID 연결은 발급 목록만 수집합니다. 다른 기능은 끄세요.", "The Microsoft Entra ID connection collects the issued key list only. Turn off the other features."],
  GITHUB_SITE_ADMIN_INVENTORY_NEEDS_A_SERVER_ENTERPRISE_AND_TOKEN: ["사이트 관리자 목록은 Enterprise Server의 엔터프라이즈와 사이트 관리자 토큰이 있어야 합니다.", "The site administrator inventory needs an Enterprise Server enterprise and a site administrator token."],
  GITHUB_SITE_ADMIN_TOKEN_MUST_BE_A_CLASSIC_PAT: ["사이트 관리자 토큰은 classic PAT여야 합니다. classic PAT를 만들어 넣으세요.", "The site administrator token must be a classic PAT. Create a classic PAT and enter it."],
  GITHUB_SITE_ADMIN_TOKEN_NEEDS_ENTERPRISE_SERVER: ["사이트 관리자 토큰은 Enterprise Server에서만 씁니다. 토큰 칸을 비우세요.", "A site administrator token is for Enterprise Server only. Clear the token field."],
  GITHUB_TOKEN_CHECK_NEEDS_CLIENT_ID_AND_SECRET: ["토큰 확인에는 그 앱의 클라이언트 ID와 시크릿을 인증 단계에 추가해야 합니다.", "Token checks need that app's client ID and secret added in authentication."],
  GITHUB_APP_KEY_FINGERPRINT_INVALID: ["App 소유자·관리자가 확인한 Base64 SHA-256 키 지문을 입력하세요.", "Enter the Base64 SHA-256 key fingerprint confirmed by the App owner/manager."],
  GITHUB_TOKEN_DIGESTS_EDITION_UNSUPPORTED: ["토큰 해시는 Enterprise Cloud·GHE.com 감사 로그에서만 받습니다.", "Token hashes come from Enterprise Cloud and GHE.com audit logs only."],
  GITHUB_PERSONAL_ALLOWLIST_INVALID: ["개인 계정의 소유자/저장소와 사용자 로그인 목록을 확인하세요.", "Check the personal account's owner/repository names and user logins."],
  GITHUB_PERSONAL_INVENTORY_ONLY: ["개인 계정은 별도로 봉인한 자격증명으로 발급 목록만 연결합니다.", "Personal accounts use a separately sealed inventory-only connection."],
  GITHUB_PERSONAL_APPROVAL_REQUIRED: ["계획에서 개인 계정 수집을 명시적으로 승인하세요.", "Explicitly approve personal account collection in the plan."],
  GITHUB_PERSONAL_OPTIONS_INVALID: ["개인 계정 계획에는 개인 리소스 옵션만 사용하세요.", "Use only personal-resource options for a personal account plan."],
  GITHUB_PERSONAL_USER_TOKEN_REQUIRED: ["단일 토큰 관측에는 그 사용자의 토큰이 필요합니다.", "Single-token observation needs that user's token."],
  GITHUB_PERSONAL_ACCOUNT_MISMATCH: ["인증된 사용자 또는 App 설치가 승인한 개인 계정과 다릅니다.", "The authenticated user or App installation differs from the approved personal account."],
  GITHUB_PERSONAL_SCOPE_REQUIRED: ["승인한 개인 사용자 범위를 하나 지정하세요.", "Specify one approved personal user scope."],
  GITHUB_PERSONAL_SECRET_ROLES_INVALID: ["개인 연결의 봉인 자격증명 역할을 확인하세요.", "Check the personal connection's sealed credential roles."],
  GITHUB_PERSONAL_PUBLIC_KEYS_CAPABILITY_REQUIRED: ["공개키 수집 권한을 승인하세요.", "Approve the public-key collection capability."],
  GITHUB_PERSONAL_REPOSITORY_OUT_OF_SCOPE: ["응답 저장소가 승인한 개인 저장소 목록 밖입니다.", "The returned repository is outside the approved personal repository list."],
  GITHUB_PERSONAL_REPOSITORY_PERMISSION_REQUIRED: ["지정한 개인 저장소의 메타데이터·Administration 읽기 권한이 필요합니다.", "Named personal repositories need metadata and Administration read permissions."],
  GITHUB_PERSONAL_RESPONSE_INVALID: ["개인 계정 응답이 허용된 메타데이터 형식과 다릅니다.", "The personal account response is not in the allowed metadata format."],
  GITHUB_PERSONAL_RECORD_INVALID: ["개인 계정 관측의 승인 범위를 확인할 수 없습니다.", "The personal observation's approved scope could not be confirmed."],
  AWS_SCANNER_IDENTITY_CHANGED: ["승인한 AWS 신원과 지금 신원이 다릅니다. AWS 신원 설정에서 지금 신원을 승인하세요.", "The AWS identity differs from the approved one. Approve the current identity in AWS identity settings."],
  AWS_PARTITION_UNAVAILABLE: ["승인한 AWS 신원의 파티션을 확인하지 못했습니다. AWS 신원 설정에서 신원을 다시 승인하세요.", "The approved AWS identity's partition could not be confirmed. Approve the identity again in AWS identity settings."],
  AWS_REGIONS_RESPONSE_INVALID: ["AWS 리전 목록 응답을 확인하지 못했습니다. 잠시 뒤 다시 확인하세요.", "The AWS Region list could not be verified. Check again shortly."],
  AWS_ACCESS_REVISION_CHANGED: ["이 화면을 연 뒤 계정 접근 설정이 바뀌었습니다. 권한을 다시 확인하세요.", "The account access settings changed after you opened this screen. Check access again."],
  GCP_ORGANIZATION_ID_INVALID: ["조직 ID를 확인하세요(숫자만, 프로젝트 ID와 함께 넣지 않음).", "Check the organization ID (digits only, not together with a project ID)."],
  GCP_AUTH_METHOD_INVALID: ["로그인 방법을 서버 인증서 연합이나 수집 서비스 계정 JSON 키 가운데서 다시 고르세요.", "Choose the sign-in method again: server certificate federation or a collection service account JSON key."],
  GCP_PURPOSE_INVALID: ["Google Cloud 연결은 발급 목록만 수집합니다. 다른 기능은 끄세요.", "The Google Cloud connection collects the issued key list only. Turn off the other features."],
  GITHUB_ENTERPRISE_INVALID: ["엔터프라이즈 이름은 GitHub 주소의 엔터프라이즈 부분만 적으세요(github.com/enterprises/acme이면 acme).", "Enter only the enterprise part of its GitHub address (acme for github.com/enterprises/acme)."],
  GITHUB_TOKEN_CHECK_CLIENT_INVALID: ["토큰 확인용 앱의 클라이언트 ID와 시크릿을 GitHub 앱 설정에서 그대로 복사해 넣으세요.", "Copy the token-check app's client ID and secret exactly from its GitHub app settings."],
  GITHUB_INVENTORY_TYPE_REQUIRED: ["엔터프라이즈 발급 목록에서 가져올 종류를 하나 이상 고르세요.", "Choose at least one type to collect from the enterprise inventory."],
  GITLAB_GROUPS_INVALID: ["GitLab 그룹 목록 응답을 확인하지 못했습니다. 목록을 다시 불러오세요.", "The GitLab group list could not be verified. Reload the list."],
  GITLAB_GROUPS_UNAVAILABLE: ["GitLab 그룹 목록을 읽지 못했습니다. GitLab 주소와 수집 토큰의 read_api 범위를 확인하세요.", "The GitLab group list could not be read. Check the GitLab address and the collection token's read_api scope."],
  GITLAB_GROUPS_LIMIT: ["최상위 그룹이 너무 많아 목록을 끝까지 읽지 못했습니다. 연결할 그룹만 볼 수 있는 토큰을 쓰세요.", "There are too many top-level groups to list. Use a token that sees only the groups to connect."],
  NOTION_PURPOSE_INVALID: ["Notion 연결에 없는 기능입니다. 노출 탐지·발급 목록 가운데서 고르세요.", "Notion does not offer that feature. Choose exposure detection or the issued token list."],
  OKTA_ORGANIZATION_HOST_INVALID: ["Okta 조직 호스트를 적으세요(예: acme.okta.com — https:// 없이).", "Enter the Okta organization host (e.g. acme.okta.com — no https://)."],
  OKTA_AUTH_METHOD_INVALID: ["Okta 로그인 방법을 다시 고르세요.", "Choose the Okta sign-in method again."],
  OKTA_PRIVATE_KEY_INVALID: ["서비스 앱의 개인 키(PEM 또는 JWK)를 그대로 붙여 넣으세요.", "Paste the service app's private key (PEM or JWK) exactly."],
  OKTA_PURPOSE_INVALID: ["Okta 연결은 발급 목록만 수집합니다. 다른 기능은 끄세요.", "The Okta connection collects the issued token list only. Turn off the other features."],
  FEATURE_OPTION_UNKNOWN: ["이 기능에 없는 선택이 있습니다. 화면을 새로 불러온 뒤 다시 고르세요.", "An option this feature does not have was sent. Reload and choose again."],
  FEATURE_OPTION_REQUIRED: ["검사할 곳을 하나도 고르지 않았습니다. ‘선택한 기능 상세’에서 하나 이상 켜세요.", "Nothing to scan is chosen. Turn on at least one under “Selected feature details”."],
  FEATURE_UNKNOWN: ["이 서비스에 없는 기능이 있습니다. 화면을 새로 불러온 뒤 다시 고르세요.", "A feature this service does not have was sent. Reload and choose again."],
  FEATURE_UNSUPPORTED: ["고른 제품에서는 이 기능을 쓸 수 없습니다. 다른 기능이나 제품을 고르세요.", "This feature is not available on the chosen edition. Choose another feature or edition."],
  FEATURE_CREDENTIALS_SPLIT: ["고른 기능들이 서로 다른 로그인 방법을 씁니다. 같은 로그인 방법을 쓰는 기능끼리 고르세요.", "The chosen features use different sign-in methods. Choose features that share one sign-in method."],
  SLACK_WORKSPACE_INVALID: ["워크스페이스 ID를 확인하세요(T로 시작하는 영문 대문자·숫자).", "Check the workspace ID (capital letters and digits starting with T)."],
  SLACK_TOKEN_REQUIRED: ["Slack 토큰을 넣으세요.", "Enter the Slack token."],
  SLACK_TOKEN_INVALID: ["Slack 토큰은 xoxb- 또는 xoxp-로 시작합니다. 앱 설정의 OAuth 토큰을 그대로 넣으세요.", "Slack tokens start with xoxb- or xoxp-. Enter the OAuth token from the app settings exactly."],
  SLACK_WORKSPACES_INVALID: ["Slack 워크스페이스 목록 응답을 확인하지 못했습니다. 목록을 다시 불러오세요.", "The Slack workspace list could not be verified. Reload the list."],
  SLACK_WORKSPACES_UNAVAILABLE: ["Slack 워크스페이스 목록을 읽지 못했습니다. 토큰을 확인하고 잠시 뒤 다시 확인하세요.", "The Slack workspace list could not be read. Check the token and check again shortly."],
  SLACK_NO_WORKSPACES: ["이 토큰으로 볼 수 있는 워크스페이스가 없습니다. 앱을 워크스페이스에 설치한 뒤 다시 확인하세요.", "This token sees no workspace. Install the app in a workspace, then check again."],
  SLACK_PURPOSE_INVALID: ["Slack 연결에 없는 기능입니다. 발급 목록을 고르세요.", "Slack does not offer that feature here. Choose the issued token list."],
  ISOLATED_PLAIN_HTTP_REFUSED: ["격리 설치에서는 https 주소만 연결할 수 있습니다. 서버에 TLS를 켜고 https 주소를 넣으세요.", "An isolated install connects to https addresses only. Turn on TLS on the server and enter its https address."],
};

/**
 * SaaS·클라우드 연결 API의 거절을 화면 언어의 안내로 (가리키는 필드는 그 필드 이름으로)
 *
 * @param message 오류 문구 ('CODE' 또는 'CODE:필드 …')
 * @param fields 필드 정의 (필드 이름을 찾는다)
 * @param L 문구 고르기 함수
 * @returns 안내 문구, 모르는 코드면 null
 */
export function onboardingText(message: string, fields: FieldSpec[], L: Say): string | null {
  const code = message.split(/[\s]/, 1)[0].trim();
  const [head, arg] = code.split(":", 2);
  const known = CODES[head];
  if (known) return L(known[0], known[1]);
  const field = arg ? fields.find(item => item.name === arg) : undefined;
  // 칸을 찾지 못해도 내부 칸 이름은 보이지 않는다
  const name = field ? label(field, L) : null;
  if (/^(TARGET|PLAN|CREDENTIAL)_FIELD_REQUIRED$/.test(head)) return name ? L(`${josa(name, "을/를")} 입력하세요.`, `Enter ${name}.`)
    : L("필요한 칸을 모두 입력하세요.", "Fill in every required field.");
  if (head === "FIELD_INVALID" || head === "CREDENTIAL_FIELD_INVALID") return name ? L(`${name}의 형식이 맞지 않습니다.`, `${name} is not in the expected format.`)
    : L("입력한 값의 형식을 확인하세요.", "Check the format of the values you entered.");
  if (/^(TARGET|PLAN)_FIELD_UNKNOWN$/.test(head)) return name ? L(`${name}은(는) 지금 고른 설정에서 쓰지 않습니다. 비워 두세요.`, `${name} does not apply to these settings. Leave it empty.`)
    : L("지금 고른 설정에서 쓰지 않는 칸이 있습니다. 비워 두세요.", "A field does not apply to these settings. Leave it empty.");
  if (head === "PURPOSE_ALREADY_ACTIVE") return L("이미 수집 중인 기능입니다.", "That feature is already collecting.");
  if (head === "PURPOSE_NOT_ACTIVE") return L("아직 수집하지 않는 기능입니다. 먼저 시작하세요.", "That feature is not collecting yet. Start it first.");
  if (/^[A-Z][A-Z0-9_]+_INVALID$/.test(head)) return L(`입력한 값을 확인하세요. (${head})`, `Check the value you entered. (${head})`);
  return null;
}

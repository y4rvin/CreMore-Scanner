/* 연동 데이터 규칙(model.ts)이 한 SaaS·클라우드에만 있는 화면 없는 규칙에 닿는 곳
 *
 * model.ts는 SaaS·클라우드 이름으로 갈라지지 않고 rulesOf(SaaS·클라우드)로 받은 것만 쓴다. 없는 항목은 그 SaaS·클라우드에 없는 규칙이다.
 * SaaS·클라우드 화면 파일이 model.ts를 import하므로 model.ts는 providers.ts를 부를 수 없다(순환). 그래서 화면 없는 규칙은 여기,
 * 화면 칸은 providers.ts에 등록한다. 규칙 파일(`<SaaS·클라우드>-rules.ts`)은 model.ts를 실행 시점에 import하지 않는다. */

import type { ProviderConnection, Purpose } from "@/console/connection-model";
import type { Say } from "@/console/text";
import type { FieldSpec, RowState, Values } from "@/console/views/integrations/model";
import { AWS_RULES } from "@/console/views/integrations/aws-rules";
import { GITHUB_RULES } from "@/console/views/integrations/github-rules";

/** 한 SaaS·클라우드의 연동 규칙 */
export type ProviderRules = {
  /** 권한 이름을 그 SaaS·클라우드 화면의 이름 그대로(카탈로그 영문) 보인다 — 그 화면이 번역되지 않아 한국어 이름표로는 찾을 수 없을 때.
   * 없으면 화면 언어(model.ts permissionName) */
  nativePermissionNames?: boolean;
  /** 저장한 계획을 편집할 입력값으로 고침(공통 변환 뒤) */
  planInput?: (purpose: Purpose, fields: FieldSpec[], stored: Record<string, unknown>, values: Values) => Values;
  /** 계획 입력 하나를 바꿀 때 함께 바꿀 값 */
  planChange?: (purpose: Purpose, field: string) => Values | null;
  /** 입력·필수 검사에 쓰는 계획 필드 */
  planFields?: (purpose: Purpose, fields: FieldSpec[], values: Values) => FieldSpec[];
  /** API 계획 본문을 고침(공통 변환 뒤, 제자리에서) */
  planBody?: (purpose: Purpose, values: Values, body: Record<string, unknown>) => void;
  /** 콘텐츠 검사 카드가 SaaS·클라우드 이름 대신 쓰는 이름과 로고 */
  scanEntry?: { title: string; logo: string };
  /** 대상별 계획(발급 목록 유형 등)의 대상 키 */
  targetKey?: (target: Record<string, unknown>) => string | null;
  /** 수집 계획 없이 인증만 저장한 연결의 상태, 공통 상태면 null */
  authOnlyState?: (c: Pick<ProviderConnection, "target">, L: Say) => RowState | null;
  /** 자격증명 목록이 이 SaaS·클라우드를 부르는 다른 이름 */
  issuers?: string[];
  /** 이 SaaS·클라우드가 검사하는 콘텐츠 소스 유형 */
  sources?: string[];
  /** 콘텐츠 검사 칸에서 노출 검사 기능을 따르는 기록 종류 */
  scanRecordKinds?: string[];
  /** 연결 확인 오류 가운데 권한 다시 확인이 아니라 다시 연결로 고치는 코드 */
  reconnectErrors?: string[];
};

/** GitLab OAuth 갱신이 거절되면 같은 승인으로는 다시 읽지 못한다 */
const GITLAB_RULES: ProviderRules = { reconnectErrors: ["GITLAB_OAUTH_REFRESH_FAILED"] };
const RULES: Record<string, ProviderRules> = { aws: AWS_RULES, github: GITHUB_RULES, gitlab: GITLAB_RULES };

/**
 * SaaS·클라우드의 연동 규칙
 *
 * @param provider SaaS·클라우드 ID
 * @returns 그 SaaS·클라우드의 규칙, 따로 없는 SaaS·클라우드는 빈 묶음
 */
export const rulesOf = (provider: string | undefined): ProviderRules => provider && Object.hasOwn(RULES, provider) ? RULES[provider] : {};

const named = (pick: (rules: ProviderRules) => string[] | undefined) =>
  Object.fromEntries(Object.entries(RULES).flatMap(([provider, rules]) => (pick(rules) ?? []).map(name => [name, provider])));
/** 자격증명 목록이 부르는 발급 SaaS·클라우드 이름 → 카탈로그 SaaS·클라우드 */
export const ISSUERS: Record<string, string> = named(rules => rules.issuers);
/** 콘텐츠 검사 칸에서 노출 검사 기능을 따르는 기록 종류 */
export const SCAN_RECORD_KINDS = new Set(Object.values(RULES).flatMap(rules => rules.scanRecordKinds ?? []));

/* 고른 기능마다 권한 점검이 찾은 것: 준비됨, 또는 무엇이 빠졌는지(권한, 대상, 주체, 이유)와 함께 보류
 * 표시만 한다. 고르기와 완료는 서버의 관문(permission_requirement_engine.require)이 정하고, 보류한 기능은 빠질 뿐
 * 통과되는 일은 없다. */
import { permissionsFor, type Descriptor, type Values } from "./model";
import { type CheckItem, type ProviderConnection, type Purpose, type PurposeCheck } from "@/console/connection-model";

/** 초안이 주는 점검 답: 여러 대상 초안의 답은 그 대상(target_id)을 지닌다 */
type Answer = CheckItem & { target_id?: string };
/** 서버의 막는 이유 (permission_requirement_engine.blockers): GRANTED가 아닌 답, 점검이 답하지 않은 주체, 또는
 * 용도 없이 선택 전체의 근거가 없거나 낡았다는 것 */
type Blocker = { purpose?: Purpose; permission?: string; status: string; detail?: string; subject?: string; target_id?: string };
/** 기능이 보류된 이유 하나 */
type Missing = { permission?: string; status: string; detail?: string; subject?: string; target_id?: string };
/** 기능 하나의 점검 결과. `passing`: 필요한 권한을 모두 받은, 그 기능의 고른 대상 */
type FeatureOutcome = { purpose: Purpose; ok: boolean; missing: Missing[]; passing: string[] };
/** 기능의 대상 하나 (id와 대상 값) */
type OutcomeTarget = { id: string; target: Record<string, unknown> };

const pick = (item: Missing): Missing => Object.fromEntries(Object.entries({ permission: item.permission, status: item.status,
  detail: item.detail, subject: item.subject, target_id: item.target_id }).filter(([, value]) => value !== undefined)) as Missing;

/**
 * 고른 기능마다 준비됐는지, 아니면 무엇이 빠졌는지
 *
 * 서버의 막는 이유가 있으면 그것을, 없으면 대상마다 필요한 권한의 답을 본다(답이 없으면 NOT_REPORTED).
 *
 * @param d SaaS·클라우드
 * @param method 인증 방식 id
 * @param purposes 고른 기능
 * @param targetsOf 기능의 고른 대상을 돌려주는 함수
 * @param planOf 기능의 계획 값을 돌려주는 함수
 * @param results 용도별 점검 결과
 * @param blockers 서버의 막는 이유
 * @returns 기능마다 준비 여부, 빠진 것, 통과한 대상
 */
function featureOutcomes(d: Descriptor, method: string, purposes: Purpose[], targetsOf: (p: Purpose) => OutcomeTarget[],
  planOf: (p: Purpose) => Values, results: Partial<Record<Purpose, PurposeCheck>> | undefined, blockers: Blocker[]): FeatureOutcome[] {
  // 근거가 낡았거나 없으면 어느 기능도 답하지 않은 것이다: 선택을 다시 점검하기 전에는 아무것도 준비되지 않는다
  const stale = blockers.find(b => b.detail === "PERMISSION_CHECK_REQUIRED");
  return purposes.map(p => {
    if (stale) return { purpose: p, ok: false, missing: [pick(stale)], passing: [] };
    const targets = targetsOf(p);
    const answers = (results?.[p]?.items ?? []) as Answer[];
    const failed = new Map<string, Missing[]>();
    for (const t of targets) {
      const out: Missing[] = [];
      // 일부만 막는 권한(partial)은 기능을 막지 않는다(준비 상태가 '일부 충족'으로 보인다)
      for (const permission of permissionsFor(d, p, method, t.target, planOf(p)).filter(item => item.required !== false && !item.partial)) {
        // 대상이 하나인 초안의 답에는 대상이 없고, 여러 대상 초안의 답은 대상마다 이름을 단다
        const found = answers.filter(a => a.permission === permission.id && (a.target_id ?? t.id) === t.id);
        if (!found.length) out.push({ permission: permission.id, status: "NOT_REPORTED", detail: "NOT_CHECKED", target_id: t.id });
        // 해당 없음(부를 대상이 없음 등)은 서버가 막는 이유로 줄 때만 막는다
        out.push(...found.filter(a => a.status !== "GRANTED" && a.status !== "NOT_APPLICABLE").map(a => pick({ ...a, target_id: a.target_id ?? t.id })));
      }
      if (out.length) failed.set(t.id, out);
    }
    const server = blockers.filter(b => !b.purpose || b.purpose === p).map(pick);
    // 대상을 가리키지 않는 막는 이유(점검이 답하지 않은 주체)는 여러 대상 가운데 하나에 붙일 수 없다
    const unplaced = targets.length > 1 && server.some(b => !b.target_id);
    const passing = unplaced ? [] : targets.filter(t => !failed.has(t.id) && !server.some(b => (b.target_id ?? t.id) === t.id)).map(t => t.id);
    const missing = server.length ? server : [...failed.values()].flat();
    if (!targets.length && !missing.length) missing.push({ status: "MISSING", detail: "ONBOARDING_EACH_FEATURE_NEEDS_TARGET" });
    return { purpose: p, ok: !missing.length, missing, passing };
  });
}

/**
 * 권한 문제가 있는 루트 대상 수 (여러 루트 연결, 권한 답의 수가 아니다)
 *
 * 선택 권한이나 계획 밖의 권한은 세지 않는다.
 *
 * @param c 연결
 * @param d SaaS·클라우드
 * @returns 문제가 있는 루트 수, 여러 루트가 아니거나 점검이 낡았거나 없으면 0
 */
export function rootProblemCount(c: ProviderConnection, d: Descriptor | undefined): number {
  if (!d || c.target.version !== 2 || !Array.isArray(c.target.roots) || c.checks.stale || !c.checks.checked_at) return 0;
  const roots = c.target.roots as (OutcomeTarget & { purposes?: Purpose[] })[];
  const purposes = c.purposes.filter(p => c.checks.results[p] && c.feature_enabled?.[p] !== false);
  const outcomes = featureOutcomes(d, c.auth_method, purposes,
    p => roots.filter(root => !root.purposes || root.purposes.includes(p)).map(root => ({ id: root.id, target: { ...c.target, ...root.target } })),
    p => (c.checks.requested_plans?.[p] ?? c.plans[p] ?? {}) as Values, c.checks.results, []);
  return new Set(outcomes.flatMap(outcome => outcome.missing.map(item => item.target_id).filter(Boolean))).size;
}

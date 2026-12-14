"use client";

/* 서비스가 자기 범위(scope)를 주지 않지만 사용 기록 조회가 읽어 온 권한 카드의 줄
 *
 * AWS 액세스 키의 주체 정책(IAM이 가진 사용자·역할의 정책, cremore/engine/aws/investigation/identity_policy_sync.py)과,
 * 설치가 허용하면 IAM 정책 시뮬레이터가 허용하는 고위험 작업(잠재 권한: 실제로 한 일이 아니라 정책이 허용하는 것,
 * cremore/engine/aws/investigation/potential_access_engine.py). */

import type { CredentialPotentialAccess, CredentialPotentialAction, IdentityPolicyStatement } from "@/lib/dashboard-types";
import { useLocale } from "@/components/locale";
import { DetailPopover } from "@/console/layer";
import { awsPermissionEvidence, type CredentialRecord, iamPolicyLabel } from "@/console/records";
import { fmtDT, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { Banner } from "@/console/ui";

type Usage = NonNullable<CredentialRecord["aws_permissions"]> & { collection_status?: string };

type Row = { key: string; service: string; permission: string; source: string; allows: string; tag: string | null };
type Note = { tone: "bad" | "ok" | "warn" | undefined; text: string };

/**
 * 주체 정책은 action을 허용하지만 키 정책이 IAM 정책의 허용을 받아 주지 않는 KMS 키
 * (cremore/engine/aws/investigation/potential_access_engine.py의 NamedResource.key_policy_blocks)
 *
 * @param potential 잠재 권한 평가 결과
 * @param action IAM 작업 이름(예: "kms:Decrypt")
 * @returns KMS 키 ARN 목록
 */
const blockedKeys = (potential: CredentialPotentialAccess | undefined, action: string) =>
  (potential?.named_resources ?? []).filter(named => named.key_policy_blocks?.includes(action)).map(named => named.resource);

/**
 * action을 시뮬레이션했지만 키 정책을 읽지 못한 KMS 키: 주체 정책만으로 판단했다
 *
 * @param potential 잠재 권한 평가 결과
 * @param action IAM 작업 이름
 * @returns KMS 키 ARN 목록
 */
const unreadKeys = (potential: CredentialPotentialAccess | undefined, action: string) =>
  (potential?.named_resources ?? []).filter(named => named.resource.split(":")[2] === "kms" && named.resource_policy === "NOT_READ"
    && named.actions.includes(action)).map(named => named.resource);

/**
 * 조건에 필요한 요청 맥락이 시뮬레이션에 없어 action의 답을 얻지 못한 지정 리소스
 *
 * @param potential 잠재 권한 평가 결과
 * @param action IAM 작업 이름
 * @returns 지정 리소스 목록
 */
const conditionalOn = (potential: CredentialPotentialAccess | undefined, action: string) =>
  (potential?.named_resources ?? []).filter(named => named.conditional?.includes(action));

/**
 * 시뮬레이션한 작업 하나의 판단 문구
 *
 * @param action 시뮬레이션한 작업
 * @param L 언어 선택 함수
 * @param blocked 키 정책에 막힌 KMS 키 수
 * @returns 판단 문구, 빠진 조건 입력이 있으면 그 키를 앞에 붙인다
 */
function simulationDecision(action: CredentialPotentialAction, L: Say, blocked = 0) {
  const named = action.resource_scope === "NAMED" ? action.resources?.length ?? 0 : 0;
  const decision = action.decision === "ALLOWED" ? (named ? L(`지정 리소스 ${named}개에서 허용 (잠재 권한)`, `Allowed on ${named} named resource${named === 1 ? "" : "s"} (potential)`)
    : L("허용 (잠재 권한)", "Allowed (potential)"))
    : action.decision === "EXPLICIT_DENY" ? L("명시적 거부 (시뮬레이션)", "Explicit deny (simulation)")
      : blocked ? L(`IAM 정책은 허용, KMS 키 ${blocked}개의 키 정책에 막힘 (시뮬레이션)`, blocked === 1
        ? "The IAM policy allows it; the key policy of 1 KMS key blocks it (simulation)"
        : `The IAM policy allows it; the key policies of ${blocked} KMS keys block it (simulation)`)
        : L("허용 근거 없음 (시뮬레이션)", "No allow found (simulation)");
  return action.missing_context_values?.length
    ? `${L("조건 입력 부족 · ", "Missing context · ")}${action.missing_context_values.join(", ")} · ${decision}` : decision;
}

/**
 * 발급 목록이 읽은 IAM 정책 요약, 정책 이름이 있으면 펼쳐 보인다
 *
 * @param c 자격증명 행
 */
export function IAMPolicySummary({ c }: { c: CredentialRecord }) {
  const L = useL();
  const names = c.issued?.iam_policies?.policy_names;
  if (!names?.length) return <span>{iamPolicyLabel(c, L)}</span>;
  return <DetailPopover label={iamPolicyLabel(c, L)}>
    <ul>{names.map(name => <li key={name}>{name}</li>)}</ul>
  </DetailPopover>;
}

/**
 * 발급 목록의 IAM 정책 요약으로 그린 권한 카드 본문: 발급 목록 항목에는 발견한 자격증명이나 사용 기록 조회가 없다
 *
 * @param c 자격증명 행
 */
export function InventoryPermissions({ c }: { c: CredentialRecord }) {
  const L = useL();
  const p = c.issued?.iam_policies;
  return <div className="card-body perm-notes">
    <IAMPolicySummary c={c} />
    {p && c.issued?.current === false ? <p className="tone-warn small">{L("이전 수집에서 확인한 정책입니다. 현재 범위의 수집을 완료해야 최신 상태를 확인할 수 있습니다.",
      "Policies from an earlier collection. Finish collection in the current scope to confirm the latest state.")}</p> : null}
    {p && ["COMPLETE", "PARTIAL"].includes(p.status) ? <>
      {p.allow_actions.length ? <DetailPopover label={L(`Allow 문장에 적힌 작업 · ${p.allow_actions.length}개`, `Actions named in Allow statements · ${p.allow_actions.length}`)}>
        <ul>{p.allow_actions.map(action => <li key={action}><code>{action}</code></li>)}</ul>
      </DetailPopover> : null}
      <p>{L(`거부 문장 ${p.deny_statements}개 · 조건부 문장 ${p.conditional_statements}개 · 권한 경계 ${p.permissions_boundary ? "있음" : "관측 없음"}`,
        `${p.deny_statements} deny statements · ${p.conditional_statements} conditional statements · Permissions boundary ${p.permissions_boundary ? "present" : "not observed"}`)}</p>
    </> : null}
    <p className="subtle small">{L("IAM 사용자·그룹 정책 조회 결과 · 실제 접근 권한 미평가",
      "IAM user and group policy metadata · effective access not evaluated")}</p>
  </div>;
}

// 주체 정책의 출처
const SOURCES: Record<string, [string, string]> = {
  INLINE_USER: ["사용자 인라인 정책", "User inline policy"], MANAGED_USER: ["사용자 관리형 정책", "User managed policy"],
  INLINE_GROUP: ["그룹 인라인 정책", "Group inline policy"], MANAGED_GROUP: ["그룹 관리형 정책", "Group managed policy"],
  INLINE_ROLE: ["역할 인라인 정책", "Role inline policy"], MANAGED_ROLE: ["역할 관리형 정책", "Role managed policy"],
  PERMISSIONS_BOUNDARY: ["권한 경계", "Permissions boundary"],
};
// 시뮬레이션한 작업의 위험 종류(시뮬레이터의 작업 목록이 붙인 이름), 읽기 작업에는 붙이지 않는다
const RISKS: Record<string, [string, string]> = {
  PRIVILEGE_ESCALATION: ["권한 상승", "Privilege escalation"], DESTRUCTIVE: ["삭제", "Destructive"], SECRET_ACCESS: ["비밀 읽기", "Secret access"],
  CODE_MODIFICATION: ["코드 변경", "Code change"], EXECUTION: ["실행", "Execution"], RESOURCE_CREATION: ["리소스 생성", "Resource creation"],
  WRITE: ["쓰기", "Write"],
};
// IAM 작업 이름은 대소문자를 가리지 않는다
const READ = /^(Get|List|Describe|Head|Lookup|Search|Select|Scan|Query|BatchGet|View)/i;

/**
 * 조건 없는 `*` 작업·`*` 리소스 문장인지 확인: 모든 것을 덮는 문장에 대한 백엔드 판단과 같다
 * (cremore/engine/aws/investigation/identity_policy_sync.py의 _everything)
 *
 * @param s 정책 문장
 * @returns 모든 작업·리소스를 조건·제외 없이 덮으면 true
 */
const everything = (s: IdentityPolicyStatement) =>
  s.actions.includes("*") && s.resources.includes("*") && !(s.condition_keys.length || s.not_actions.length || s.not_resources.length);

/**
 * 정책 하나의 문장이 허용하는 것을 짧게: 모든 작업, 이름 붙은 작업, 일부를 뺀 모든 작업·리소스
 *
 * @param statements 정책 문장
 * @param L 언어 선택 함수
 * @returns " · "로 이은 요약(조건부·거부 문장 수 포함), 없으면 "—"
 */
function allowsText(statements: IdentityPolicyStatement[], L: Say) {
  const allow = statements.filter(s => s.effect === "Allow");
  const deny = statements.filter(s => s.effect === "Deny");
  const list = (items: string[]) => items.slice(0, 4).join(", ") + (items.length > 4 ? L(` 외 ${items.length - 4}개`, ` and ${items.length - 4} more`) : "");
  const count = (n: number, ko: string, en: string) => L(`${ko} ${n}개`, `${n} ${en}${n === 1 ? "" : "s"}`);
  const parts: string[] = [];
  if (allow.some(everything)) parts.push(L("모든 작업", "Every action"));
  else {
    const named = (s: IdentityPolicyStatement) => s.resources.length > 0 && !s.resources.includes("*") && !s.not_resources.length;
    // `*`는 조건 없이 허용한 문장에서만 모든 작업으로 읽고, 지정한 리소스에만 허용하면 그렇게 적는다
    const star = allow.filter(s => s.actions.includes("*")), plain = star.filter(s => !s.condition_keys.length);
    if (star.length) parts.push(!plain.length ? L("조건이 맞을 때 모든 작업", "Every action when a condition matches")
      : plain.every(named) ? L("지정한 리소스에서 모든 작업", "Every action on named resources") : L("모든 작업", "Every action"));
    const actions = [...new Set(allow.flatMap(s => s.actions))].filter(action => action !== "*");
    if (actions.length) parts.push(list(actions));
    const exceptActions = [...new Set(allow.flatMap(s => s.not_actions))];
    if (exceptActions.length) parts.push(L(`${list(exceptActions)} 제외 모든 작업`, `Every action except ${list(exceptActions)}`));
    // NotResource는 적힌 리소스를 뺀 모든 것을 허용한다. "지정한 리소스에만"으로 읽지 않는다
    const exceptResources = [...new Set(allow.flatMap(s => s.not_resources))];
    if (exceptResources.length) parts.push(L(`${list(exceptResources)} 제외 모든 리소스`, `Every resource except ${list(exceptResources)}`));
    else if (allow.length && allow.every(named) && !(plain.length && plain.every(named))) parts.push(L("지정한 리소스에만", "On named resources only"));
  }
  const conditional = allow.filter(s => s.condition_keys.length).length;
  if (conditional) parts.push(count(conditional, "조건부 문장", "conditional statement"));
  if (deny.length) parts.push(count(deny.length, "거부 문장", "deny statement"));
  return parts.join(" · ") || "—";
}

/**
 * 조회가 읽은 줄: 주체 정책마다 한 줄, 이어서 시뮬레이션 판단마다 한 줄
 *
 * 권한 경계는 아무것도 허용하지 않고, 다른 정책이 허용할 수 있는 최대 범위로 읽는다.
 *
 * @param u 사용 기록 조회 결과
 * @param L 언어 선택 함수
 * @returns 표 줄 목록
 */
function permissionRows(u: Usage | undefined, L: Say): Row[] {
  const rows: Row[] = [];
  const policies = u?.identity_policies;
  if (policies && ["COMPLETE", "PARTIAL"].includes(policies.collection_status)) {
    policies.policies.forEach((policy, index) => {
      const boundary = policy.source === "PERMISSIONS_BOUNDARY";
      const writes = !boundary && policy.statements.some(s => s.effect === "Allow"
        && (s.not_actions.length > 0 || s.actions.some(action => action === "*" || !READ.test(action.split(":")[1] ?? action))));
      const source = SOURCES[policy.source] ? L(...SOURCES[policy.source]) : policy.source;
      // 서비스는 AWS가 작업 이름에 쓰는 이름(iam, s3)으로, 시뮬레이션 줄·사용 기록 카드와 같게 적는다.
      // 같은 관리형 정책이 두 그룹으로 붙을 수 있고, 그러면 각각 한 줄이다.
      // 문장이 모두 저장한 300개 밖에 있는 정책은 보일 것이 없다(잘림 안내가 이유를 적는다).
      const cut = policies.statements_truncated && !policy.statements.length;
      rows.push({ key: `policy:${index}`, service: "iam", permission: policy.name, source: policy.group ? `${source} · ${policy.group}` : source,
        allows: cut ? L("앞의 300개 문장 밖이라 보여 주지 않습니다", "Past the first 300 statements; not shown")
          : `${boundary ? L("최대 범위: ", "At most: ") : ""}${allowsText(policy.statements, L)}`, tag: writes ? L("쓰기", "Write") : null });
    });
  }
  const potential = u?.potential_access;
  // 도중에 멈춘 시뮬레이션도 판단한 작업은 남긴다(안내가 멈췄다고 적는다)
  if (potential?.collection_status === "COMPLETE" || potential?.collection_status === "PARTIAL") {
    for (const action of potential.actions) {
      rows.push({ key: `potential:${action.action}`, service: action.service, permission: action.action, source: L("정책 시뮬레이션", "Policy simulation"),
        allows: simulationDecision(action, L, blockedKeys(potential, action.action).length),
        tag: action.decision === "ALLOWED" && !action.missing_context_values?.length && RISKS[action.risk] ? L(...RISKS[action.risk]) : null });
    }
  }
  return rows;
}

/**
 * 줄 밖에 알릴 안내, 무거운 것부터
 *
 * 루트 키, 연결된 격리 정책, 모두 허용·모두 거부 정책, 그다음 읽은 범위의 한계(확인 전의 소유 계정, 도중에 멈추거나
 * 잘린 읽기, 세션 키의 역할, 돌지 않은 시뮬레이션), 마지막으로 읽을 것이 있었는지.
 *
 * @param u 사용 기록 조회 결과
 * @param L 언어 선택 함수
 * @returns 안내 목록(색·문구)
 */
function permissionNotes(u: Usage | undefined, L: Say): Note[] {
  const policies = u?.identity_policies, potential = u?.potential_access;
  const notes: Note[] = [];
  const root = policies?.principal_type === "ROOT";
  if (root) notes.push({ tone: "bad", text: L("루트 사용자의 키입니다. IAM 정책으로 제한되지 않습니다.", "This is the root user's key; IAM policies do not limit it.") });
  const summary = policies?.summary;
  if (summary?.quarantine_policies?.length) notes.push({ tone: "warn", text: L(`주체에 AWS 격리 정책이 연결되어 있습니다: ${summary.quarantine_policies.join(", ")}`,
    `An AWS quarantine policy is attached to the principal: ${summary.quarantine_policies.join(", ")}`) });
  if (summary?.allow_all_policies.length) notes.push({ tone: summary.boundary_limits_allow_all ? "warn" : "bad", text: summary.boundary_limits_allow_all
    ? L(`모든 작업을 허용하는 정책(${summary.allow_all_policies.join(", ")})이 있지만 권한 경계가 좁힙니다.`, `A policy allows every action (${summary.allow_all_policies.join(", ")}), narrowed by a permissions boundary.`)
    : L(`모든 작업을 허용하는 정책이 있습니다: ${summary.allow_all_policies.join(", ")}`, `A policy allows every action: ${summary.allow_all_policies.join(", ")}`) });
  if (summary?.deny_all_policies.length) notes.push({ tone: "warn", text: L(`모든 작업을 거부하는 정책 문장이 관측되었습니다: ${summary.deny_all_policies.join(", ")}`, `A policy statement denying every action was observed: ${summary.deny_all_policies.join(", ")}`) });
  if (potential?.actions.some(action => action.missing_context_values?.length)) notes.push({ tone: "warn", text: L(
    "조건 입력 없이 낸 거부 결과입니다.",
    "Denials were computed without condition context.") });
  if (potential && ["COMPLETE", "PARTIAL"].includes(potential.collection_status) && (potential.assessment_version ?? 0) < 2) notes.push({ tone: "warn", text: L(
    "이전 시뮬레이션은 누락된 조건 정보를 보존하지 않았습니다. 현재 평가를 위해 다시 수집해야 합니다.",
    "This older simulation did not preserve missing condition context. Recollect for a current assessment.") });
  if (u?.collection_status === "ACCOUNT_UNVERIFIED" && (policies || potential?.collection_status === "COMPLETE" || potential?.collection_status === "PARTIAL")) {
    notes.push({ tone: "warn", text: L("소유 계정을 확인하기 전에 읽은 정책입니다.", "Read before the owning account was confirmed.") });
  }
  if (policies && ["PARTIAL", "FAILED"].includes(policies.collection_status)) {
    const codes = [...new Set(policies.errors.map(item => item.error_code).filter(Boolean))].join(", ");
    notes.push({ tone: "warn", text: policies.collection_status === "FAILED"
      ? L(`이 키 주체의 정책을 읽지 못했습니다${codes ? ` (${codes})` : ""}.`, `The key principal's policies could not be read${codes ? ` (${codes})` : ""}.`)
      : L(`정책 일부를 읽지 못했습니다${codes ? ` (${codes})` : ""}.`, `Some policies could not be read${codes ? ` (${codes})` : ""}.`) });
  }
  // 문장은 모두 읽어 판단하고 앞의 300개만 저장한다(cremore/engine/aws/investigation/identity_policy_sync.py의 MAX_STATEMENTS)
  if (policies?.statements_truncated) notes.push({ tone: "warn", text: L("정책 문장이 많아 앞의 300개만 보여 줍니다.",
    "Only the first 300 statements are shown.") });
  if ((potential?.collection_status === "COMPLETE" || potential?.collection_status === "PARTIAL") && potential.evaluated_role_arn) notes.push({ tone: undefined,
    text: L(`세션 키라서 맡은 역할(${potential.evaluated_role_arn})의 잠재 권한입니다. 세션 정책이 더 좁힐 수 있습니다.`,
      `A session key: this is the potential of the role it assumed (${potential.evaluated_role_arn}); a session policy can narrow it.`) });
  if (potential?.collection_status === "FAILED") notes.push({ tone: "warn", text: L(`권한 시뮬레이션을 마치지 못했습니다${potential.error_code ? ` (${potential.error_code})` : ""}.`,
    `The permission simulation did not finish${potential.error_code ? ` (${potential.error_code})` : ""}.`) });
  if (potential?.collection_status === "PARTIAL") notes.push({ tone: "warn", text: L(`권한 시뮬레이션이 일부 작업만 판단했습니다${potential.error_code ? ` (${potential.error_code})` : ""}.`,
    `The permission simulation decided only some actions${potential.error_code ? ` (${potential.error_code})` : ""}.`) });
  if (potential?.collection_status === "UNSUPPORTED" && !root) notes.push({ tone: undefined, text: L("이 주체는 권한 시뮬레이션을 하지 않습니다.", "This principal is not simulated.") });
  if (policies?.collection_status === "UNSUPPORTED") notes.push({ tone: undefined, text: L("이 주체 유형은 IAM 정책을 읽지 않습니다.", "IAM policies are not read for this kind of principal.") });
  if (policies?.collection_status === "COMPLETE" && !policies.policies.length) notes.push({ tone: undefined,
    text: L("이 키 주체에 붙은 IAM 정책이 없습니다.", "No IAM policy is attached to this key's principal.") });
  return notes;
}

/**
 * 사용 기록 하나로 그린 권한 카드 본문: 안내, 그다음 줄. 아직 읽은 것이 없으면 어떻게 읽는지 알린다
 *
 * @param u 사용 기록 조회 결과
 */
function PermissionsView({ u }: { u: Usage }) {
  const L = useL();
  const locale = useLocale();
  const rows = permissionRows(u, L);
  const policies = rows.filter(row => row.key.startsWith("policy:"));
  const simulated = rows.filter(row => row.key.startsWith("potential:"));
  const hasSimulation = ["COMPLETE", "PARTIAL"].includes(u.potential_access?.collection_status ?? "");
  const notes = permissionNotes(u, L);
  if (!rows.length && !notes.length && !hasSimulation) return <div className="card-body muted">{L("사용 기록을 조회하면 이 키 주체의 IAM 정책을 읽습니다.", "A usage lookup reads the IAM policies of this key's principal.")}</div>;
  return <>
    {notes.length ? <div className="card-body perm-notes">{notes.map(note => <Banner key={note.text} tone={note.tone}
      icon={note.tone === "ok" ? "checkCircle" : note.tone ? "alert" : "info"}>{note.text}</Banner>)}</div> : null}
    {policies.length ? <div className="sub-scroll"><table className="sub-tbl">
      <thead><tr><th>{L("서비스", "Service")}</th><th>{L("정책", "Policy")}</th><th>{L("허용 범위", "Allowed scope")}</th></tr></thead>
      <tbody>{policies.map(row => <tr key={row.key}>
        <td className="nowrap" data-label={L("서비스", "Service")}>{row.service}</td>
        <td data-label={L("정책", "Policy")}><code className="mono cell-wrap">{row.permission}</code>{row.tag ? <> <span className="vis vis-org small">{row.tag}</span></> : null}
          <div className="subtle small">{row.source}</div></td>
        <td className="cell-wrap" data-label={L("허용 범위", "Allowed scope")}>{row.allows}</td>
      </tr>)}</tbody>
    </table></div> : null}
    {hasSimulation ? <div className="card-body"><DetailPopover label={L(`정책 시뮬레이션 · 평가 ${simulated.length}개`, `Policy simulation · ${simulated.length} evaluated`)}>
      {u.potential_access?.evaluated_at ? <p className="subtle small">{fmtDT(u.potential_access.evaluated_at, locale)}</p> : null}
      {u.potential_access?.named_resources ? <>
        <p className="small">{L(`선별한 작업 · 리소스 *와 주체 정책에 적힌 리소스 ${u.potential_access.named_resources.length}개 · 요청 조건 없음 · 실제 접근 권한 미평가`,
          `Selected actions · resource * and ${u.potential_access.named_resources.length} resource${u.potential_access.named_resources.length === 1 ? "" : "s"} the principal's policies name · no request context · effective access not evaluated`)}</p>
        {u.potential_access.named_resources_complete === false ? <p className="tone-warn small">{L("정책에 적힌 리소스가 많아 앞의 25개만 시뮬레이션했습니다.", "The policies name more resources than the 25 simulated.")}</p> : null}
        <p className="small">{L("미평가: 리소스 *·ARN 패턴 작업의 리소스 정책, 읽지 못한 리소스 정책, RCP, 다른 계정이 준 권한, 실제 세션 정책·태그, KMS grant·암호화 조건.",
          "Not evaluated: resource policies for actions on * or an ARN pattern, unreadable resource policies, RCPs, access other accounts grant, actual session policies/tags, KMS grants/encryption context.")}</p>
      </> : <>
        <p className="small">{L("선별한 작업 · 리소스 * · 요청 조건 없음 · 실제 접근 권한 미평가. 지정 리소스에만 허용된 권한은 빠질 수 있습니다.",
          "Selected actions · resource * · no request context · effective access not evaluated. Grants limited to named resources can be missed.")}</p>
        <p className="small">{L("미평가: 리소스 정책과 RCP, 실제 세션 정책·태그, KMS 키 정책·grant·암호화 조건.",
          "Not evaluated: resource policies and RCPs, actual session policies/tags, KMS key policies/grants/encryption context.")}</p>
      </>}
      {u.potential_access?.collection_status === "PARTIAL" ? <p className="tone-warn small">{L("일부 작업만 평가했습니다.", "Only some actions were evaluated.")}</p> : null}
      <ul className="simulation-actions">{simulated.map((row, index) => {
        const action = u.potential_access!.actions[index];
        const blocked = blockedKeys(u.potential_access, action.action);
        const unread = unreadKeys(u.potential_access, action.action);
        const conditional = conditionalOn(u.potential_access, action.action);
        const layer = (value: boolean | undefined) => value === true ? L("허용", "allows") : value === false ? L("미허용", "does not allow") : L("미확인", "unknown");
        return <li key={row.key}><code>{row.permission}</code>
          <span className="small">{row.allows}{row.tag ? ` · ${row.tag}` : ""}</span>
          {action.resource_scope === "NAMED" && action.resources?.length ? <span className="small subtle mono cell-wrap">{action.resources.join(", ")}</span> : null}
          {blocked.length ? <span className="small subtle mono cell-wrap">{L("키 정책에 막힌 키: ", "Keys whose key policy blocks it: ")}{blocked.join(", ")}</span> : null}
          {unread.length ? <span className="small subtle mono cell-wrap">{L("키 정책을 읽지 못한 키(주체 정책만으로 판단): ", "Keys whose key policy could not be read (judged by the identity policies alone): ")}{unread.join(", ")}</span> : null}
          {conditional.length ? <span className="small subtle mono cell-wrap">{L("요청 조건에 따라 다름: ", "Depends on request conditions: ")}{conditional.map(named => `${named.resource} (${named.missing_context_values.join(", ")})`).join(", ")}</span> : null}
          <span className="small subtle">{L("조직: ", "Organizations: ")}{layer(action.organizations_allowed)} · {L("권한 경계: ", "Boundary: ")}{layer(action.permissions_boundary_allowed)}</span></li>;
      })}</ul>
      {!simulated.length ? <p>{L("작업별 판단 미수집", "Action decisions not collected")}</p> : null}
    </DetailPopover></div> : null}
  </>;
}

/**
 * 발견한 AWS 키의 권한 카드 본문: 사용 기록 카드와 같은 사용 기록을 읽는다
 *
 * @param c 자격증명 행
 */
export function LookupPermissions({ c }: { c: CredentialRecord }) {
  const evidence = awsPermissionEvidence(c);
  const u = c.aws_permissions ?? {};
  const failedPolicies = u.identity_policies?.collection_status === "FAILED" ? u.identity_policies : undefined;
  const display = evidence.fromInventory ? { potential_access: u.potential_access, identity_policies: failedPolicies } : u;
  return <>
    {evidence.fromInventory ? <InventoryPermissions c={c} /> : null}
    {(!evidence.fromInventory || display.potential_access || failedPolicies) ? <PermissionsView u={display} /> : null}
  </>;
}

"use client";

/* 공통 연동 마법사 안의 AWS 칸(AWS도 SaaS·클라우드 하나다: 마법사 자신의 단계 안에 들어가는 칸들)
 *
 * 모든 AWS 연동이 함께 쓰는 설치의 AWS 설정을 다룬다.
 *   수집할 것     자동 발급 목록 수집과 기능마다 제공하는 조사
 *                 (발급 목록과 함께 키 사용 내역·잠재 권한)
 *   인증(설정)    AWS Organizations 전체의 멤버 역할, IAM Identity Center 권한 세트가 할당된 계정
 * 설정 변경은 API가 감사 기록으로 남긴다(INSTALLATION_SETTING_CHANGED). */

import { useEffect, useState } from "react";

import { useLocale } from "@/components/locale";
import { copyText } from "@/console/clipboard";
import { codeText, reasonText, send, useApi, useSaved } from "@/console/data";
import { Ic } from "@/console/icons";
import { useToast } from "@/console/layer";
import { type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { Banner, ChipField, ErrorLine, Loading, SelectField, StateChip, Switch, TextField } from "@/console/ui";
import { deploymentQuery } from "@/console/views/integrations/aws-rules";
import { type Changed, Row, useSave, whoChanged } from "@/console/settings-form";
import { api } from "@/lib/dashboard-api";

/** AWS Organizations 설정 응답(settings/aws-organizations) */
type OrgView = Changed & {
  enabled: boolean; effective: boolean; interval_minutes: number;
  external_id: string | null; ou_ids: string[]; excludes: string[];
  control_tower_enabled: boolean; control_tower_region: string; lifecycle_queue_url: string; lifecycle_queue_acknowledged: boolean;
};
type OrgDeployment = {
  region: string; stack_set_name: string; template_file: string; template_path: string; parameters_file: string;
  parameters: { ParameterKey: string; ParameterValue: string }[]; targets: string[]; excludes: string[]; commands: string[];
  // 서버 검사를 고르면 붙는 두 번째 StackSet(server-scan.yaml)
  server_scan?: { stack_set_name: string; template_file: string; template_path: string; parameters_file: string;
    parameters: { ParameterKey: string; ParameterValue: string }[]; commands: string[] };
};
// 응답한 확인은 사유 코드를, 요청이 실패한 확인은 거절 문구(text)를 싣는다
type Probe = { available: boolean; reason: string | null; total: number; text?: string };
type Sweep = { registered: unknown[] | null; changed: unknown[] | null; skipped: number | null; error: string | null; adopted: number };
type Account = { account_id: string; name: string; discovery_context?: { organization?: { organization_id?: string } } };

// AWS와 멤버 역할 템플릿이 받는 값의 형식(cremore/engine/aws/organization_setting_store.py,
// deploy/cloudformation/member-account-role.yaml)
/** 멤버 역할 템플릿의 ExternalId (16~128자) */
const TEMPLATE_EXTERNAL_ID = /^[A-Za-z0-9+=,.@:/_-]{16,128}$/;
/** 조직 단위(OU) ID 또는 루트 ID */
const OU_ID = /^(ou-[0-9a-z]{4,32}-[0-9a-z]{8,32}|r-[0-9a-z]{4,32})$/;
/** AWS 계정 ID (12자리 숫자) */
const ACCOUNT_ID = /^[0-9]{12}$/;
/** AWS 조직 ID (예: o-abcde12345) */
const ORGANIZATION_ID = /^o-[a-z0-9]{10,32}$/;
/** AWS 리전 이름 (예: ap-northeast-2) */
const REGION = /^[a-z]{2,4}(-[a-z]+)+-[0-9]+$/;

/**
 * 글로 입력한 목록을 쉼표·공백·줄바꿈으로 나눔, 빈 항목은 뺀다
 *
 * @param text 입력한 글
 * @returns 항목 목록
 * @example words("ou-a1, r-b2\n") // ["ou-a1", "r-b2"]
 */
function words(text: string): string[] {
  return text.split(/[\s,]+/).map(item => item.trim()).filter(Boolean);
}

/**
 * Organizations 저장 본문: 바뀐 것만 싣고 설치가 고정한 항목은 넣지 않는다
 *
 * 고정한 항목이 본문에 있기만 해도 API가 거절한다.
 *
 * @param view 폼을 채운 시점의 저장된 설정
 * @param form 폼 값
 * @returns 바뀐 항목만 담은 본문
 */
function orgChanges(view: OrgView, form: OrgForm): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  const same = (a: string[], b: string[]) => [...a].sort().join(",") === [...b].sort().join(",");
  if (form.external_id.trim() !== (view.external_id ?? "")) out.external_id = form.external_id.trim();
  if (!same(words(form.ou_ids), view.ou_ids)) out.ou_ids = words(form.ou_ids);
  if (!same(words(form.excludes), view.excludes)) out.excludes = words(form.excludes);
  if (form.control_tower_enabled !== view.control_tower_enabled) out.control_tower_enabled = form.control_tower_enabled;
  if (form.control_tower_region.trim() !== view.control_tower_region) out.control_tower_region = form.control_tower_region.trim();
  if (form.lifecycle_queue_url.trim() !== view.lifecycle_queue_url) out.lifecycle_queue_url = form.lifecycle_queue_url.trim();
  if (form.lifecycle_queue_acknowledged !== view.lifecycle_queue_acknowledged) out.lifecycle_queue_acknowledged = form.lifecycle_queue_acknowledged;
  return out;
}
/** Organizations 설정 폼 값(목록은 쉼표로 이은 글) */
type OrgForm = {
  external_id: string; ou_ids: string; excludes: string; control_tower_enabled: boolean;
  control_tower_region: string; lifecycle_queue_url: string; lifecycle_queue_acknowledged: boolean;
};
/** 서버 응답을 폼 값으로 바꾼다 (목록은 쉼표로 이은 글로) */
const orgForm = (view: OrgView): OrgForm => ({
  external_id: view.external_id ?? "", ou_ids: view.ou_ids.join(", "), excludes: view.excludes.join(", "),
  control_tower_enabled: view.control_tower_enabled, control_tower_region: view.control_tower_region,
  lifecycle_queue_url: view.lifecycle_queue_url, lifecycle_queue_acknowledged: view.lifecycle_queue_acknowledged,
});

/**
 * Organizations 폼의 문제를 말로
 *
 * 새 ExternalId는 역할 템플릿에 맞아야 한다(16~128자). 이미 저장한 값은 그 값으로 배포한 역할이 정확히 그 값을 믿으므로
 * 폼이 거절하지 않는다. Control Tower 항목은 API를 따른다: 꺼져 있어도 리전은 리전 이름이어야 하고,
 * 수명주기 큐는 그 리전에 있어야 한다.
 *
 * @param view 저장된 설정
 * @param form 폼 값
 * @param L 언어 선택 함수
 * @returns 문제 문구, 저장할 수 있으면 null
 */
function orgProblem(view: OrgView, form: OrgForm, L: Say): string | null {
  const external = form.external_id.trim();
  if (external && external !== (view.external_id ?? "") && !TEMPLATE_EXTERNAL_ID.test(external)) {
    return L("ExternalId는 역할 템플릿이 받는 16~128자(영문·숫자와 +=,.@:/_-)로 넣습니다.", "The ExternalId is 16 to 128 characters the role template takes (letters, digits and +=,.@:/_-).");
  }
  if (words(form.ou_ids).some(id => !OU_ID.test(id))) return L("OU는 ou-로, 조직 루트는 r-로 시작하는 ID로 넣습니다.", "Enter OU IDs (ou-…) or the organization root ID (r-…).");
  if (words(form.excludes).some(id => !ACCOUNT_ID.test(id))) return L("제외 계정은 12자리 계정 ID로 입력하세요.", "Enter excluded accounts as 12-digit account IDs.");
  const region = form.control_tower_region.trim();
  if ((form.control_tower_enabled || region) && !REGION.test(region)) return L("Control Tower 홈 리전을 넣습니다(예: ap-northeast-2).", "Enter the Control Tower home Region (for example ap-northeast-2).");
  const queue = form.lifecycle_queue_url.trim();
  const host = (() => { try { return new URL(queue).hostname; } catch { return ""; } })();
  if (queue && host !== `sqs.${region}.amazonaws.com${region.startsWith("cn-") ? ".cn" : ""}`) {
    return L("수명주기 큐는 Control Tower 홈 리전의 SQS 큐 URL로 넣습니다.", "Enter a lifecycle queue URL in the Control Tower home Region.");
  }
  return null;
}

/**
 * AWS 계정 발견 확인이 읽지 못한 이유(cremore/service/aws_service.py의 역할 확인 코드)
 *
 * @param probe 확인 결과
 * @param L 언어 선택 함수
 * @returns 이유 문구
 */
function probeText(probe: Probe, L: Say): string {
  if (probe.text) return probe.text;
  const code = (probe.reason ?? "").split(/[\s:]/, 1)[0];
  return codeText(code, L) ?? L(`AWS에서 읽지 못했습니다 (${code || "알 수 없음"})`, `AWS could not be read (${code || "unknown"})`);
}

// 시작하지 못한 가져오기는 자기 코드로 답한다(cremore/engine/aws/organization_discovery_sync.py)
const SWEEP_ERRORS: Record<string, string> = { no_external_id: "EXTERNAL_ID_NOT_SET" };

/**
 * 가져오기가 한 일과 실패 여부
 *
 * @param sweep 가져오기 결과
 * @param L 언어 선택 함수
 * @returns [문구, 실패면 "bad"]
 */
function sweepText(sweep: Sweep, L: Say): [string, "bad" | undefined] {
  if (sweep.error) return [codeText(SWEEP_ERRORS[sweep.error], L) ?? L(`계정을 가져오지 못했습니다 (${sweep.error})`, `The accounts were not imported (${sweep.error})`), "bad"];
  const n = (value: unknown[] | null) => value?.length ?? 0;
  return [L(`등록 ${n(sweep.registered)} · 갱신 ${n(sweep.changed)} · 건너뜀 ${sweep.skipped ?? 0} · 연동에 추가 ${sweep.adopted}`,
    `${n(sweep.registered)} registered · ${n(sweep.changed)} updated · ${sweep.skipped ?? 0} skipped · ${sweep.adopted} added to integrations`), undefined];
}

/** 글을 복사하고 결과를 알린다 */
function copy(text: string, toast: (text: string, tone?: "ok" | "bad") => void, L: Say) {
  copyText(text).then(() => toast(L("복사했습니다", "Copied")), () => toast(L("복사하지 못했습니다", "Could not copy"), "bad"));
}

/** 거절된 가져오기는 코드로 읽는다. 그러지 않으면 "<CODE>: the discovery sweep could not be completed"가 영어로 보인다 */
function sweepRefusal(reason: unknown, L: Say) {
  const text = reason instanceof Error ? reason.message : "";
  if (text.endsWith("the discovery sweep could not be completed")) return L(`계정 발견을 마치지 못했습니다 (${text.split(":", 1)[0]})`, `The discovery sweep did not finish (${text.split(":", 1)[0]})`);
  return reasonText(reason, L);
}

/** 각 칸 아래 안내: 어느 AWS 연동에서 보든 설치의 설정이고, 저장하면 마법사를 마칠 때가 아니라 바로 적용된다 */
function Shared({ changed }: { changed?: Changed }) {
  const L = useL();
  const locale = useLocale();
  return <p className="meta aws-set-shared">{L("이 설치의 모든 AWS 연동에 바로 적용됩니다.", "Applies at once to every AWS integration of this installation.")}
    {changed?.updated_by ? ` ${whoChanged(changed, L, locale, "")}` : ""}</p>;
}


/* ---------- AWS Organizations: 조직 전체의 멤버 역할(설정, 멤버 역할 인증) ---------- */

/**
 * AWS Organizations 칸: 조직 정보 저장, 조직 전체 배포 명령, 새 계정 자동 등록
 *
 * @param regionOptions Control Tower 홈 리전 선택지
 * @param features 연동에서 고른 기능(배포 명령의 Enable* 매개변수)
 * @param choices 기능 선택(만든 사람 찾기·값 대조)
 */
export function AwsOrganizations({ regionOptions, features, choices, serverScanTargets = "all" }: {
  regionOptions: { id: string; label: string }[]; features: readonly string[]; choices: Record<string, Record<string, boolean>>;
  serverScanTargets?: string;
}) {
  const L = useL();
  const toast = useToast();
  const saved = useSaved();
  const view = useApi<OrgView>("settings/aws-organizations", { every: 0 });
  const accounts = useApi<Account[]>("aws/accounts", { every: 0 });
  const { busy, save } = useSave<OrgView>(view.replace);
  const [form, setForm] = useState<OrgForm | null>(null);
  // 폼을 채운 시점의 값: 변경은 이 폼이 바꾼 것이지, 그사이 다른 저장이 바꾼 것이 아니다
  const [base, setBase] = useState<OrgView | null>(null);
  // 처음 읽을 때와 저장한 뒤에만 다음 응답을 폼으로 삼는다. 그사이 폼(과 초점)을 버리지 않는다
  const [fresh, setFresh] = useState(true);
  const [orgId, setOrgId] = useState("");
  const [made, setDeployment] = useState<(OrgDeployment & { query: string }) | null>(null);
  const [probe, setProbe] = useState<Probe | null>(null);
  const [working, setWorking] = useState<"" | "deploy" | "probe" | "sweep">("");
  useEffect(() => { if (view.data && fresh) { setForm(orgForm(view.data)); setBase(view.data); setFresh(false); } }, [view.data, fresh]);
  // 계정의 발견 맥락에 적힌 조직 ID를 미리 채워 StackSet 명령이 다시 묻지 않게 한다
  useEffect(() => {
    const known = (accounts.data ?? []).map(account => account.discovery_context?.organization?.organization_id).find(id => id && ORGANIZATION_ID.test(id));
    if (known) setOrgId(current => current || known);
  }, [accounts.data]);
  if (view.error) return <ErrorLine onRetry={view.reload}>{reasonText(view.error, L)}</ErrorLine>;
  if (!view.data || !form || !base) return <Loading shape="form" />;
  const v = view.data;
  // 기능을 바꾸면 만든 명령은 낡은 것이다(고른 기능의 매개변수가 빠진 명령을 보이지 않는다)
  const query = deploymentQuery(orgId.trim(), features, choices, serverScanTargets);
  const deployment = made?.query === query ? made : null;
  const set = (change: Partial<OrgForm>) => {
    setForm(current => current ? { ...current, ...change } : current);
    // 명령은 저장된 값으로 만든다. 명령에 실리는 값을 고치면 명령은 낡은 것이 된다
    if ("external_id" in change || "ou_ids" in change || "excludes" in change) setDeployment(null);
  };
  const problem = orgProblem(base, form, L);
  const changes = orgChanges(base, form);
  const idSaved = Boolean(v.external_id);
  // 명령은 저장된 값을 싣고, 역할 템플릿은 16~128자의 ExternalId만 받는다. 저장된 값이 없으면 서버가 만든다
  const deployBlock = ["external_id", "ou_ids", "excludes"].some(name => name in changes) ? L("바꾼 ExternalId·OU·제외 계정을 먼저 저장하세요.", "Save the changed ExternalId, OUs or excluded accounts first.")
    : !idSaved || TEMPLATE_EXTERNAL_ID.test(v.external_id ?? "") ? null : codeText("EXTERNAL_ID_TEMPLATE_LENGTH", L);
  const orgIdOk = ORGANIZATION_ID.test(orgId.trim());
  const importing = working === "sweep" ? L("가져오는 중", "Importing") : L("지금 가져오기", "Import now");
  const store = async () => { if (await save("settings/aws-organizations", changes)) { setFresh(true); setDeployment(null); } };
  const commands = async () => {
    setWorking("deploy");
    // ExternalId가 없었으면 서버가 만들어 저장했으므로 설정을 다시 읽는다
    try { setDeployment({ ...await send<OrgDeployment>(`aws/onboarding/organization?${query}`, "POST", {}), query }); if (!idSaved) { setFresh(true); view.reload(); } }
    catch (reason) { toast(reasonText(reason, L), "bad"); } finally { setWorking(""); }
  };
  const check = async () => {
    setWorking("probe");
    try { setProbe(await send<Probe>("aws/accounts/discoverable?source=org", "POST", {})); }
    catch (reason) { setProbe({ available: false, reason: null, total: 0, text: reasonText(reason, L) }); } finally { setWorking(""); }
  };
  const sweep = async () => {
    setWorking("sweep");
    try { const result = await send<Sweep>("aws/accounts/discover?source=org", "POST", {}); saved(); accounts.reload(); toast(...sweepText(result, L)); }
    catch (reason) { toast(sweepRefusal(reason, L), "bad"); } finally { setWorking(""); }
  };
  return <div className="aws-set-part">
    <Shared changed={v} />

    <h4 className="aws-set-step">{L("조직 정보", "The organization")}</h4>
    <div className="row2">
      <TextField label={L("StackSet의 공유 ExternalId", "The StackSet's shared ExternalId")} value={form.external_id} onChange={value => set({ external_id: value })}
        disabled={busy} placeholder={L("비우면 명령을 만들 때 생성", "Generated with the commands when empty")} maxLength={128}
        tip={L("16~128자. 이미 배포한 StackSet이 있으면 그 값을 넣습니다.",
          "16 to 128 characters. If a StackSet is already deployed, enter its value.")} />
      <ChipField label={L("대상 OU (선택, 하위 OU 포함)", "Organizational units (optional; nested OUs included)")} value={form.ou_ids} onChange={value => set({ ou_ids: value })}
        disabled={busy} placeholder="ou-abcd-11111111" mono
        hint={L("비우면 조직 전체를 봅니다.", "Empty reads the whole organization.")}
        tip={L("배포 명령에는 조직 루트 ID(r-…)나 OU가 필요합니다.", "The deployment command needs the root ID (r-…) or OUs.")} />
      <ChipField label={L("제외 계정", "Excluded accounts")} value={form.excludes} onChange={value => set({ excludes: value })}
        disabled={busy} placeholder="111111111111" mono
        hint={L("제외한 계정은 이미 등록돼 있어도 수집을 멈춥니다.", "Collection stops for excluded accounts, even if already registered.")}
        tip={L("제외한 계정은 배포 명령에서도 빠집니다.", "Excluded accounts are left out of the deployment command.")} />
    </div>
    <details className="aws-set-more">
      <summary>{L("Control Tower 정보와 수명주기 큐 (선택)", "Control Tower context and lifecycle queue (optional)")}</summary>
      <label className="set-check"><input type="checkbox" checked={form.control_tower_enabled} disabled={busy} onChange={event => set({ control_tower_enabled: event.target.checked })} />
        <span>{L("Control Tower 기준(baseline) 정보를 읽습니다.", "Read the Control Tower baseline context.")}</span></label>
      <div className="row2">
        <SelectField label={L("Control Tower 홈 리전", "Control Tower home Region")} value={form.control_tower_region} onChange={value => set({ control_tower_region: value })} disabled={busy}
          options={[{ id: "", label: L("리전을 선택하세요", "Select a region") }, ...regionOptions,
            ...form.control_tower_region && !regionOptions.some(option => option.id === form.control_tower_region) ? [{ id: form.control_tower_region, label: form.control_tower_region }] : []]} />
        <TextField label={L("전용 수명주기 SQS 큐 URL (선택)", "Dedicated lifecycle SQS queue URL (optional)")} value={form.lifecycle_queue_url}
          onChange={value => set({ lifecycle_queue_url: value, lifecycle_queue_acknowledged: false })} disabled={busy} placeholder="https://sqs.<region>.amazonaws.com/<account>/<queue>" />
      </div>
      <label className="set-check"><input type="checkbox" checked={form.lifecycle_queue_acknowledged} disabled={busy || !form.lifecycle_queue_url.trim()}
        onChange={event => set({ lifecycle_queue_acknowledged: event.target.checked })} />
        <span>{L("이 큐는 CreMore 전용이며, 처리한 메시지는 CreMore가 지웁니다. 스캔 트리거의 SQS 큐와 다른 큐여야 합니다.", "This queue is CreMore's own and CreMore deletes the messages it handles. It must differ from the scan trigger's SQS queue.")}</span></label>
    </details>
    {problem ? <div className="ig-result bad"><Ic name="alert" size={16} />{problem}</div> : null}
    <div className="aws-set-acts">
      <button type="button" className="primary-btn" disabled={busy || Boolean(problem) || !Object.keys(changes).length} onClick={() => void store()}>{busy ? L("저장 중", "Saving") : L("조직 정보 저장", "Save the organization details")}</button>
    </div>

    <h4 className="aws-set-step">{L("조직 전체에 배포 (한 번)", "Deploy across the organization (once)")}</h4>
    <details className="aws-set-more aws-set-guide">
      <summary>{L("배포 전 확인 사항", "Before deployment")}</summary>
      <ul className="aws-set-notes">
        <li>{L("조직의 관리 계정이나 위임된 관리자 계정에서 실행합니다(위임된 관리자는 명령에 --call-as DELEGATED_ADMIN을 붙입니다).", "Run it from the organization's management account or a delegated administrator (add --call-as DELEGATED_ADMIN as a delegated administrator).")}</li>
        <li>{L("AWS Organizations에서 CloudFormation StackSets의 신뢰할 수 있는 액세스를 먼저 켜세요.", "Turn on trusted access for CloudFormation StackSets in AWS Organizations first.")}</li>
        <li>{L("서비스 관리형 StackSet은 관리 계정 자신에는 배포하지 않습니다. 관리 계정은 AWS 연동의 계정 목록에 넣어 따로 역할을 만드세요.", "A service-managed StackSet never deploys to the management account itself; add that account to an AWS integration's list and create its role there.")}</li>
        <li>{L("IAM 역할은 전역이라 한 리전에만 배포합니다.", "IAM roles are global, so one Region is enough.")}</li>
      </ul>
    </details>
    <div className="aws-set-inline">
      <TextField label={L("조직 ID", "Organization ID")} value={orgId} onChange={value => { setOrgId(value); setDeployment(null); }} placeholder="o-abcd123456" />
      <button type="button" className="ghost-btn" disabled={Boolean(working) || Boolean(deployBlock) || !orgIdOk} onClick={() => void commands()}>
        <Ic name="bolt" size={15} />{working === "deploy" ? L("만드는 중", "Making") : L("배포 명령 만들기", "Make the commands")}</button>
      <a className="ghost-btn" href="/api/backend/aws/onboarding/template" download="member-account-role.yaml"><Ic name="download" size={15} />{L("템플릿 받기", "Download template")}</a>
    </div>
    {deployBlock || (orgId.trim() && !orgIdOk) ? <p className="ig-sub">{deployBlock ?? codeText("AWS_ORGANIZATION_ID_INVALID", L)}</p> : null}
    {deployment ? <div className="aws-set-deploy">
      {!deployment.targets.length ? <Banner tone="warn" icon="alert">{L("배포할 OU가 없어 명령에 r-xxxx가 들어 있습니다. 위 OU 칸에 조직 루트 ID(r-…)나 OU를 넣고 저장한 뒤 다시 만드세요.",
        "No OU is set, so the command holds r-xxxx. Put the root ID (r-…) or OUs above, save, and make the commands again.")}</Banner> : null}
      {deployment.excludes.length ? <p className="ig-sub">{L(`제외한 계정 ${deployment.excludes.length}개는 배포 명령에서 뺐습니다. AWS 자동 배포는 이 제외를 따르지 않아, 나중에 대상 OU로 들어오거나 대상 OU 사이를 옮긴 계정에는 역할이 만들어집니다. 역할이 없어야 하는 계정은 대상 OU 밖에 둡니다.`,
        `The ${deployment.excludes.length} excluded account${deployment.excludes.length === 1 ? " is" : "s are"} left out of the deployment command. AWS automatic deployment does not follow this exclusion: an account that joins a target OU, or moves between target OUs, later gets the role. Keep an account that must have no role outside the target OUs.`)}</p> : null}
      <p className="ig-sub">{L(`매개변수 파일(${deployment.parameters_file})과 템플릿(${deployment.template_file})을 같은 폴더에 받고, 그 폴더에서 명령을 차례로 실행하세요.`,
        `Put the parameters file (${deployment.parameters_file}) and the template (${deployment.template_file}) in one folder and run the commands there in order.`)}</p>
      <div className="aws-set-acts">
        <a className="ghost-btn" href={`data:application/json;charset=utf-8,${encodeURIComponent(JSON.stringify(deployment.parameters, null, 2))}`} download={deployment.parameters_file}>
          <Ic name="download" size={15} />{L("매개변수 파일 받기", "Download the parameters file")}</a>
        <button type="button" className="ghost-btn" onClick={() => void copy(deployment.commands.join("\n"), toast, L)}><Ic name="copy" size={15} />{L("명령 복사", "Copy the commands")}</button>
      </div>
      <pre className="aws-set-code mono">{deployment.commands.join("\n\n")}</pre>
      {deployment.server_scan ? <>
        <h5 className="aws-set-step">{L("서버 검사 StackSet (두 번째)", "Server scan StackSet (second)")}</h5>
        <p className="ig-sub">{L(`매개변수 파일(${deployment.server_scan.parameters_file})과 템플릿(${deployment.server_scan.template_file})을 같은 폴더에 받고 명령을 차례로 실행하세요. 다른 리전도 검사하려면 ServerScanRegions에 그 리전을 더해 StackSet을 갱신하고, 마지막 명령의 <other-regions>를 그 리전으로 바꿔 실행합니다.`,
          `Put the parameters file (${deployment.server_scan.parameters_file}) and the template (${deployment.server_scan.template_file}) in one folder and run the commands in order. To scan more Regions, add them to ServerScanRegions, update the StackSet, and run the last command with <other-regions> set to those Regions.`)}</p>
        <div className="aws-set-acts">
          <a className="ghost-btn" href={`data:application/json;charset=utf-8,${encodeURIComponent(JSON.stringify(deployment.server_scan.parameters, null, 2))}`} download={deployment.server_scan.parameters_file}>
            <Ic name="download" size={15} />{L("매개변수 파일 받기", "Download the parameters file")}</a>
          <a className="ghost-btn" href="/api/backend/aws/onboarding/template?name=server-scan" download={deployment.server_scan.template_file}>
            <Ic name="download" size={15} />{L("서버 검사 템플릿 받기", "Download server scan template")}</a>
          <button type="button" className="ghost-btn" onClick={() => void copy(deployment.server_scan?.commands.join("\n") ?? "", toast, L)}><Ic name="copy" size={15} />{L("명령 복사", "Copy the commands")}</button>
        </div>
        <pre className="aws-set-code mono">{deployment.server_scan.commands.join("\n\n")}</pre>
      </> : null}
    </div> : null}


    <Row title={L("조직의 새 계정 자동 등록", "Register new organization accounts")}
      text={!idSaved && !v.effective
        ? L("ExternalId를 저장하거나 배포 명령을 만들어야 켤 수 있습니다.", "Save an ExternalId or make the deployment commands to turn it on.")
        : v.effective ? L(`작업 서비스가 ${v.interval_minutes}분마다 조직의 계정 목록을 읽습니다.`, `The worker reads the organization’s account list every ${v.interval_minutes} minutes.`)
          : L("켜면 작업 서비스가 조직의 계정 목록을 주기적으로 읽어 새 계정을 등록하고, 조직을 떠난 계정은 멈춥니다.", "New accounts are registered automatically. Collection stops for accounts that leave the organization.")}
      control={<Switch checked={v.enabled} label={L("조직 계정 자동 등록", "Organization account registration")}
        disabled={busy || (!v.enabled && !idSaved)} onChange={enabled => void save("settings/aws-organizations", { enabled })} />} />
    <div className="aws-set-acts">
      <button type="button" className="ghost-btn" disabled={Boolean(working)} onClick={() => void check()}><Ic name="shield" size={15} />{working === "probe" ? L("확인 중", "Checking") : L("조직 접근 확인", "Check organization access")}</button>
      <button type="button" className="ghost-btn" disabled={Boolean(working) || !idSaved} aria-label={L(`${importing}: 조직 계정`, `${importing}: organization accounts`)} onClick={() => void sweep()}>
        <Ic name="refresh" size={15} />{importing}</button>
      {probe ? probe.available ? <StateChip tone="ok">{L(`조직 계정 ${probe.total}개가 보입니다`, `${probe.total} organization accounts are listed`)}</StateChip>
        : <span className="ig-result bad"><Ic name="alert" size={15} />{probeText(probe, L)}</span> : null}
    </div>
  </div>;
}

/* ---------- IAM Identity Center: 권한 세트가 할당된 계정(설정, 권한 세트 인증) ---------- */


/* ---------- 두 마법사가 함께 쓰는 AWS 칸 ---------- */

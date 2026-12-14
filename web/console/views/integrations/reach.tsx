"use client";
import { AWS_DEPLOY_WAIT_MS, POLL_FAST_MS, POLL_STANDARD_MS } from "@/lib/client-config";

/* 연동 대상 현황: 연동이 닿는 대상을 하나씩, 그 대상 자신의 확인과 함께 보인다
 *
 * 자기 대상을 가진 모든 SaaS·클라우드의 연동이 같은 메뉴 하나를 쓴다. AWS 연동의 대상은 계정(스캔이 닿는지와 그 뒤의 역할
 * 확인·변경), GitHub 발급 목록의 대상은 조직(이 App의 설치와 마지막 수집)이다. */

import { type ReactNode, useEffect, useRef, useState } from "react";

import { failureCodeLabel } from "@/components/labels";
import { type Locale, useLocale } from "@/components/locale";
import { copyText } from "@/console/clipboard";
import { codeText, reasonText, send, useApi, useSaved } from "@/console/data";
import { Ic } from "@/console/icons";
import { Modal, useToast } from "@/console/layer";
import { Logo, serviceName } from "@/console/logos";
import { fmtDT, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { Banner, ErrorLine, Loading, StateChip } from "@/console/ui";
import { runText } from "@/console/views/credentials/issued";
import { AccountRole } from "@/console/views/integrations/aws-guide";
import { GitHubCollections } from "@/console/views/integrations/github-export";
import type { Child, ProviderConnection } from "@/console/connection-model";

/** GET /api/v1/aws/accounts가 주는 AWS 계정(cremore/service/aws_service.py의 present_aws_account) */
type AwsAccount = {
  id: string; account_id: string; name: string; access: string; enabled: boolean; source: string; org_blocks: string[];
  scanner_role_arn: string | null; sso_role_name: string | null;
  validation_status: string; validation_detail: string | null; validated_at: string | null;
};
type Tone = "ok" | "partial" | "bad" | "running" | undefined;

/**
 * 이 화면이 대상을 보일 연동인지와 그 종류
 *
 * @param c SaaS·클라우드 연동
 * @returns AWS 계정이 있으면 "aws", GitHub 발급 목록 수집이 있으면 "github", 아니면 null
 */
export function reachKind(c: ProviderConnection): "aws" | "github" | null {
  if (c.provider === "aws" && c.children.some(child => child.kind === "aws_account")) return "aws";
  if (c.provider === "github" && inventories(c).length) return "github";
  return null;
}

/**
 * 연동의 대상을 읽는 수집: GitHub 조직의 발급 목록 수집, 엔터프라이즈가 있으면 엔터프라이즈의 수집도
 *
 * @param c SaaS·클라우드 연동
 * @returns 발급 목록 메타데이터 수집
 */
function inventories(c: ProviderConnection) {
  return c.children.filter(child => child.kind === "metadata" && child.purpose === "inventory");
}

// 스캔 접근 확인 상태
const STATUS: Record<string, [string, string, Tone]> = {
  VALID: ["확인 완료", "Confirmed", "ok"], INVALID: ["확인 실패", "Failed", "bad"], PENDING: ["확인 전", "Not checked", "partial"],
  NOT_CONFIGURED: ["미설정", "Not set up", undefined],
};
// 계정에 닿는 방법, 연동 인증 방식의 이름으로(cremore/engine/aws/onboarding_engine.py의 auth_methods)
const ACCESS: Record<string, [string, string]> = {
  ROLE: ["멤버 역할(CloudFormation)", "Member role (CloudFormation)"], RUNTIME_IDENTITY: ["이 설치의 AWS 신원", "This installation's AWS identity"],
  SSO_PERMISSION_SET: ["IAM Identity Center 권한 세트", "IAM Identity Center permission set"],
};
// 작업자의 스캔 접근 확인을 기다리는 최대 시간(ms)
const WAIT_LIMIT = AWS_DEPLOY_WAIT_MS;

/**
 * 계정의 스캔 접근을 말로: 상태와, 확인되지 않은 이유
 *
 * @param status 확인 상태(VALID·INVALID·PENDING·NOT_CONFIGURED)
 * @param detail 사유 코드
 * @param L 언어 선택 함수
 * @returns { text, tone, why }, 확인됐거나 사유가 없으면 why는 null
 */
function accessText(status: string, detail: string | null, L: Say): { text: string; tone: Tone; why: string | null } {
  const known = STATUS[status];
  const why = status === "VALID" || !detail ? null : codeText(detail, L) ?? detail;
  return { text: known ? L(known[0], known[1]) : status, tone: known?.[2], why };
}

/**
 * 역할 확인 결과와 상관없이 CreMore가 지금 이 계정을 어디에도 쓰지 않는 이유
 *
 * 꺼짐, 또는 조직을 떠난 계정 같은 발견 사실(cremore/engine/aws/account_access_checker.py의 use_refusal).
 *
 * @param account AWS 계정
 * @returns 사유 코드 목록, 없으면 빈 목록
 */
function blocksOf(account: AwsAccount): string[] {
  return [...(account.enabled ? [] : ["ACCOUNT_DISABLED"]), ...(account.org_blocks ?? [])];
}

/**
 * 계정의 멤버 스택을 여기서 배포·갱신하는지: 쓰는 중인 멤버 역할 계정
 *
 * Organizations 계정의 스택은 StackSet이 배포한다. 확인을 마친 계정도 갱신 명령을 연다 — 권한 확인이 뒤에 찾은 버킷 KMS 키
 * (`EnableKmsDecrypt`·`KmsKeyArns`)나 바꾼 기능은 스택을 갱신해야 닿는다.
 *
 * @param account AWS 계정
 * @returns 여기서 배포할 계정이면 true
 */
function deployable(account: AwsAccount): boolean {
  return account.access === "ROLE" && account.source !== "ORGANIZATION" && !blocksOf(account).length;
}

/**
 * IAM Identity Center 로그인이 멤버 역할을 맡는 데 필요한 인라인 정책(GET aws/scanner-identity의 policy)
 *
 * 계정을 직접 읽도록 만든 권한 세트는 아무 역할도 맡지 않는다. 신원을 승인하기 전에는 계정 배포가 스스로 안내하므로
 * 그리지 않는다.
 */
function HubPolicy() {
  const L = useL();
  const toast = useToast();
  const view = useApi<{ approved: object | null; policy: unknown }>("aws/scanner-identity", { every: 0 });
  if (!view.data?.approved) return null;
  const policy = JSON.stringify(view.data.policy, null, 2);
  const copy = () => copyText(policy).then(() => toast(L("복사했습니다", "Copied")), () => toast(L("복사하지 못했습니다", "Could not copy"), "bad"));
  return <div className="reach-hub">
    <p className="ig-sub">{L("멤버 역할로 바꾼 계정은 CreMore가 로그인하는 권한 세트가 그 역할을 맡아 읽습니다. 권한 세트에 이 인라인 정책을 넣습니다.",
      "An account moved to a member role is read by the permission set CreMore signs in with assuming that role. Add this inline policy to the permission set.")}</p>
    <pre className="aws-set-code">{policy}</pre>
    <div className="aws-set-acts"><button type="button" className="ghost-btn" onClick={() => void copy()}><Ic name="copy" size={15} />{L("역할 맡기 정책 복사", "Copy the assume-role policy")}</button></div>
  </div>;
}

/**
 * AWS 연동이 닿는 계정 표: 스캔 접근 확인, 멤버 역할로 바꾸기, 역할 배포
 *
 * @param conn AWS 연동
 */
function AwsAccounts({ conn }: { conn: ProviderConnection }) {
  const L = useL();
  const toast = useToast();
  const saved = useSaved();
  const [checks, setChecks] = useState<Record<string, { id: string; since: number; previous: string | null }>>({});
  const accounts = useApi<AwsAccount[]>("aws/accounts");
  const [busy, setBusy] = useState<string | null>(null);
  // 멤버 스택 배포를 펼친 계정: 사용자가 펼쳤거나 멤버 역할로 바꾼 뒤 열렸다
  const [deploy, setDeploy] = useState<string[]>([]);
  const [confirm, setConfirm] = useState<string | null>(null);
  // 성공한 뒤의 읽기가 실패해도 표·펼친 배포·열린 질문은 그대로 둔다
  if (accounts.error && !accounts.data) return <ErrorLine onRetry={accounts.reload}>{reasonText(accounts.error, L)}</ErrorLine>;
  if (!accounts.data) return <Loading />;
  const ids = new Set(conn.children.filter(child => child.kind === "aws_account").map(child => child.id));
  const rows = accounts.data.filter(account => ids.has(account.id)).sort((a, b) => a.account_id.localeCompare(b.account_id));
  const open = (id: string) => setDeploy(current => current.includes(id) ? current : [...current, id]);
  const act = async (key: string, work: () => Promise<string>) => {
    setBusy(key);
    try { toast(await work()); saved(); accounts.reload(); } catch (reason) { toast(reasonText(reason, L), "bad"); } finally { setBusy(null); }
  };
  // 스캔 접근 확인은 보통 작업자가 비동기로 한다
  const check = (account: AwsAccount) => act(`scanner:${account.id}`, async () => {
    const result = await send<{ status: string; detail: string | null; check: string; check_job_id: string }>(`aws/accounts/${account.id}/validate?purpose=scanner`, "POST", {});
    if (result.check === "QUEUED") {
      setChecks(current => ({ ...current, [account.id]: { id: result.check_job_id, since: Date.now(), previous: account.validated_at } }));
      return L("노출 탐지 접근 확인을 요청했습니다.", "Asked to check scanning access.");
    }
    const state = accessText(result.status, result.detail, L);
    return `${L("노출 탐지 접근", "Scanning access")}: ${state.text}${state.why ? ` · ${state.why}` : ""}`;
  });
  const promote = (account: AwsAccount) => act(`promote:${account.id}`, async () => {
    await send(`aws/accounts/${account.id}/promote`, "POST", {});
    setConfirm(null);
    open(account.id);
    return L("멤버 역할로 바꿨습니다. 아래 배포로 역할을 만든 뒤 스캔 접근을 확인하세요.", "Moved to a member role. Create it with the deployment below, then check scanning access.");
  });
  // IAM Identity Center 로그인은 역할 맡기 정책이 있어야 멤버 역할에 닿는다. 표 위에 한 번만 보인다
  const hub = conn.auth_method === "sso" && rows.some(account => account.access === "ROLE" && deploy.includes(account.id));
  if (!rows.length) return <p className="ig-sub">{L("이 연동이 닿는 AWS 계정이 아직 없습니다.", "This integration reaches no AWS account yet.")}</p>;
  return <>
    {hub ? <HubPolicy /> : null}
    <div className="sub-scroll"><table className="sub-tbl reach-tbl">
      <thead><tr><th>{L("계정", "Account")}</th><th>{L("노출 탐지 접근", "Scanning access")}</th></tr></thead>
      <tbody>{rows.map(account => <AwsAccountRow key={account.id} account={account} busy={busy !== null} check={checks[account.id]} refresh={accounts.reload}
        confirming={confirm === account.id} opened={deploy.includes(account.id)}
        deployment={deploy.includes(account.id) ? <AccountRole id={account.id} update={account.validation_status === "VALID"} /> : null}
        onCheck={() => void check(account)}
        onPromote={() => confirm === account.id ? void promote(account) : setConfirm(account.id)} onCancel={() => setConfirm(null)}
        onDeploy={() => setDeploy(current => current.includes(account.id) ? current.filter(id => id !== account.id) : [...current, account.id])} />)}</tbody>
    </table></div>
  </>;
}

/**
 * 계정 한 줄: 닿는 방법, 스캔이 닿는지와 아니면 그 이유, 다음에 할 일
 *
 * @param confirming true면 멤버 역할로 바꿀지 묻는다
 * @param opened 배포를 펼쳤는지
 * @param deployment 펼친 배포 내용
 */
function AwsAccountRow({ account, busy, check, refresh, confirming, opened, deployment, onCheck, onPromote, onCancel, onDeploy }: {
  check?: { id: string; since: number; previous: string | null }; refresh: () => void;
  account: AwsAccount; busy: boolean; confirming: boolean; opened: boolean; deployment: ReactNode;
  onCheck: () => void; onPromote: () => void; onCancel: () => void; onDeploy: () => void;
}) {
  const L = useL();
  const locale = useLocale();
  // 바꾸기 질문은 초점을 가져가고(취소 단추), 취소로 답하면 초점을 바꾸기 단추로 돌려준다.
  // 계정을 바꾼 뒤 열리는 배포는 다음 할 일이므로 초점을 가져간다.
  const promoteButton = useRef<HTMLButtonElement>(null);
  const toggleButton = useRef<HTMLButtonElement>(null);
  const cancelled = useRef(false);
  const wasOpened = useRef(opened);
  useEffect(() => {
    if (!confirming && cancelled.current) { cancelled.current = false; promoteButton.current?.focus(); }
  }, [confirming]);
  useEffect(() => {
    if (opened && !wasOpened.current) toggleButton.current?.focus();
    wasOpened.current = opened;
  }, [opened]);
  const [timedOutAt, setTimedOutAt] = useState<number | null>(null);
  const [finished, setFinished] = useState<{ since: number; failed: boolean } | null>(null);
  const pending = Boolean(check && timedOutAt !== check.since && finished?.since !== check.since);
  const job = useApi<{ id: string; status: string }>(check && pending ? `scan-jobs/${check.id}` : null, { every: POLL_FAST_MS });
  useEffect(() => {
    if (!check || !pending) return;
    const timer = setTimeout(() => setTimedOutAt(check.since), Math.max(0, check.since + WAIT_LIMIT - Date.now()));
    return () => clearTimeout(timer);
  }, [check, pending]);
  useEffect(() => {
    if (!check || !pending || job.data?.id !== check.id || !["SUCCEEDED", "FAILED", "CANCELLED"].includes(job.data.status)) return;
    setFinished({ since: check.since, failed: job.data.status !== "SUCCEEDED" });
    refresh();
  }, [check, pending, job.data, refresh]);
  const delay = check && check.previous === account.validated_at && timedOutAt === check.since;
  const scan = accessText(account.validation_status, account.validation_detail, L);
  const blocks = blocksOf(account);
  const sso = account.access === "SSO_PERMISSION_SET";
  // 꺼졌거나 발견 사실로 막힌 계정은 마지막 확인 결과와 상관없이 어디에도 쓰지 않는다
  const notUsed = <StateChip tone="bad">{L("미사용", "Not used")}</StateChip>;
  return <>
    <tr>
      <td data-label={L("계정", "Account")}><b className="mono">{account.account_id}</b>{account.name && account.name !== account.account_id ? <div className="cell-wrap">{account.name}</div> : null}
        <div className="subtle small">{ACCESS[account.access] ? L(...ACCESS[account.access]) : account.access}{account.source === "ORGANIZATION" ? " · Organizations StackSet" : ""}</div>
        {blocks.length ? <div className="ig-sub">{blocks.map(code => code === "ACCOUNT_DISABLED" ? L("이 계정은 꺼져 있습니다.", "This account is turned off.") : codeText(code, L) ?? code).join(" ")}</div> : null}
        {opened || deployable(account) ? <div><button type="button" className="link-btn small" ref={toggleButton} aria-expanded={opened} onClick={onDeploy}>{opened ? L("배포 닫기", "Hide the deployment") : L("배포 보기", "Show the deployment")}</button></div> : null}</td>
      <td data-label={L("노출 탐지 접근", "Scanning access")}>{blocks.length ? notUsed : <StateChip tone={scan.tone} tip={account.validated_at ? fmtDT(account.validated_at, locale) : undefined}>{scan.text}</StateChip>}
        {pending ? <span role="status">{L("새 확인 결과 대기 중", "Waiting for the new check")}</span>
          : delay ? <span role="status">{L("2분 동안 새 결과 없음", "No new result after 2 minutes")}</span>
          : check && finished?.since === check.since && finished.failed ? <span role="status">{L("확인 작업 실패", "Check job failed")}</span> : null}
        {scan.why ? <div className="ig-sub">{scan.why}</div> : null}
        <div><button type="button" className="link-btn small" disabled={busy || pending} onClick={onCheck}>{L("노출 탐지 접근 확인", "Check scanning access")}</button></div>
        {sso ? <>
        <div role="status">{confirming ? <Banner tone="warn" icon="alert">{L("멤버 역할로 바꾸면 계정에 역할을 배포하고 확인할 때까지 이 계정을 스캔하지 않습니다. 권한 세트 방식으로 되돌릴 수 없습니다.",
          "Once moved, this account is not scanned until its role is deployed and checked. It cannot be moved back to the permission set.")}</Banner> : null}</div>
        {confirming ? <div className="aws-set-acts">
          <button type="button" className="primary-btn" disabled={busy} onClick={onPromote}>{L("멤버 역할로 바꾸기", "Move to a member role")}</button>
          <button type="button" className="ghost-btn" disabled={busy} autoFocus onClick={() => { cancelled.current = true; onCancel(); }}>{L("취소", "Cancel")}</button>
        </div> : <>
          <button type="button" className="link-btn small" ref={promoteButton} disabled={busy} onClick={onPromote}>{L("멤버 역할로 바꾸기", "Move to a member role")}</button></>}</> : null}</td>
    </tr>
    {deployment ? <tr className="reach-deploy"><td colSpan={2}>{deployment}</td></tr> : null}
  </>;
}
/* ---------- GitHub: 발급 목록이 읽는 조직과 조직마다의 이 App 설치 ---------- */

/** GET .../github-organizations가 주는 조직(cremore/engine/github/metadata/snapshot_engine.py의 organization_roster,
 * permission_checker.py의 organization_health) */
type GitHubOrg = {
  org: string; status: string; reasons: string[];
  health: { status: string; reason: string; checked_at: string | null; repository_selection: string; sources: { kind: string; missing: string[]; status: string }[] };
};
type GitHubRoster = { run: { id: string; status: string; finished_at: string | null } | null; current_revision: boolean; items: GitHubOrg[]; total: number; next_offset: number | null;
  discovery: { status: string; reasons: string[] } };
type AuditLinks = { counts: { events: number; linked: number; unmatched: number };
  sources?: { connection_id: string; current_revision: boolean; inventory: boolean; audit: boolean;
    run: { status: string; finished_at: string | null; reasons: string[] } | null }[] };

/**
 * 감사 로그 연결에 쓴 수집 근거: 수집마다 완료 여부·시각·사유
 *
 * @param sources 근거로 쓴 수집, 없으면 그리지 않는다
 */
function GitHubAuditSources({ sources }: { sources: AuditLinks["sources"] }) {
  const L = useL(), locale = useLocale();
  if (!sources?.length) return null;
  return <section className="ig-section"><b>{L("감사 연결 수집 근거", "Collection evidence for audit links")}</b>
    <dl className="md-kv">{sources.map(source => <div key={source.connection_id}>
      {/* 다른 화면과 같은 말 "발급 목록" */}
      <dt>{source.inventory && source.audit ? L("발급 목록·감사 로그", "Inventory and audit")
        : source.audit ? L("감사 로그", "Audit") : L("발급 목록", "Inventory")}</dt>
      <dd className="cell-wrap">{source.run ? <>
        {source.run.status === "COMPLETE" ? L("수집 완료", "Complete collection") : L("부분 수집", "Partial collection")}
        {source.run.finished_at ? ` · ${fmtDT(source.run.finished_at, locale)}` : ""}
        {!source.current_revision ? ` · ${L("설정 변경 전 근거", "Evidence from an earlier configuration")}` : ""}
        {source.run.reasons.length ? <div className="ig-sub">{source.run.reasons.map(code => codeText(code, L)).join(" · ")}</div> : null}
      </> : L("사용 가능한 수집 근거 없음", "No eligible collection evidence")}</dd>
    </div>)}</dl>
    <p className="ig-sub">{L("서로 다른 시점의 관측을 식별자로 연결한 결과입니다.",
      "Observations from different times are linked by identifiers.")}</p>
  </section>;
}

// App 설치 상태의 이름과 칩 색
const HEALTH: Record<string, [string, string, Tone]> = {
  permissions_present: ["권한 있음", "Permissions present", "ok"], limited: ["권한 부족", "Missing permissions", "partial"],
  suspended: ["설치 정지", "Installation suspended", "bad"], not_installed: ["설치 안 됨", "Not installed", "bad"],
  unknown: ["확인 안 됨", "Not confirmed", undefined],
};
// 설치를 확인하지 못한 이유
const HEALTH_REASONS: Record<string, [string, string]> = {
  installation_not_checked: ["아직 설치를 확인하지 않았습니다", "The installation is not checked yet"],
  installation_permissions_unavailable: ["설치의 권한 정보를 받지 못했습니다", "The installation's permissions were not returned"],
};

/**
 * 조직에 있는 이 App 설치를 말로: 상태와, 모자라면 빠진 권한이나 이유
 *
 * @param health 조직의 설치 상태
 * @param L 언어 선택 함수
 * @param locale 표시 언어(사유 코드 이름에 쓴다)
 * @returns { text, tone, why }
 */
function healthText(health: GitHubOrg["health"], L: Say, locale: Locale): { text: string; tone: Tone; why: string | null } {
  const known = HEALTH[health.status];
  const missing = [...new Set(health.sources.flatMap(source => source.missing))];
  const why = health.status === "limited" ? L(`없는 권한: ${missing.join(", ")}`, `Missing: ${missing.join(", ")}`)
    : health.status === "not_installed" ? L("App의 전체 설치 목록에 없습니다", "Not in the App's complete installation list")
      : health.status === "unknown" ? (HEALTH_REASONS[health.reason] ? L(...HEALTH_REASONS[health.reason]) : failureCodeLabel(health.reason, locale))
        : null;
  return { text: known ? L(known[0], known[1]) : health.status, tone: known?.[2], why };
}

/**
 * 조직 표: 조직마다 이 App의 설치, 마지막 수집 결과, 확인할 수 있으면 설치 다시 확인
 *
 * @param ready true면 설치 다시 확인 단추를 보인다
 * @param onCheck 조직의 설치 확인을 요청하는 함수
 */
function GitHubOrgTable({ items, ready, busy, onCheck }: { items: GitHubOrg[]; ready: boolean; busy: boolean; onCheck: (org: string) => void }) {
  const L = useL();
  const locale = useLocale();
  return <div className="sub-scroll"><table className="sub-tbl reach-tbl">
    <thead><tr><th>{L("조직", "Organization")}</th><th>{L("App 설치", "App installation")}</th><th>{L("마지막 수집", "Last collection")}</th></tr></thead>
    <tbody>{items.map(org => {
      const health = healthText(org.health, L, locale);
      const [run, tone] = runText(org.status, L);
      return <tr key={org.org}>
        <td data-label={L("조직", "Organization")}><b>{org.org}</b></td>
        <td data-label={L("App 설치", "App installation")}><StateChip tone={health.tone} tip={org.health.checked_at ? fmtDT(org.health.checked_at, locale) : undefined}>{health.text}</StateChip>
          {health.why ? <div className="ig-sub">{health.why}</div> : null}
          {ready ? <div><button type="button" className="link-btn small" disabled={busy} onClick={() => onCheck(org.org)}>{L("설치 다시 확인", "Check the installation again")}</button></div> : null}</td>
        <td data-label={L("마지막 수집", "Last collection")}><StateChip tone={tone}>{run}</StateChip>
          {org.reasons.length ? <div className="ig-sub">{org.reasons.map(code => failureCodeLabel(code, locale)).join(" · ")}</div> : null}</td>
      </tr>;
    })}</tbody>
  </table></div>;
}

/**
 * 발급 목록 수집 하나(조직 또는 엔터프라이즈)의 조직, 감사 로그 연결 근거와 설치 확인
 *
 * @param child 발급 목록 수집 하나(조직 또는 엔터프라이즈)
 */
function GitHubOrgs({ child }: { child: Child }) {
  const L = useL();
  const locale = useLocale();
  const toast = useToast();
  const saved = useSaved();
  const base = `v2/coverage/connections/${child.id}`;
  const [offset, setOffset] = useState(0);
  const roster = useApi<GitHubRoster>(`${base}/github-organizations?limit=100&offset=${offset}`);
  const audit = useApi<AuditLinks>(`${base}/github-audit-links?limit=1`, { every: POLL_STANDARD_MS });
  const [busy, setBusy] = useState(false);
  if (roster.error && !roster.data) return <ErrorLine onRetry={roster.reload}>{reasonText(roster.error, L)}</ErrorLine>;
  if (!roster.data) return <Loading />;
  const r = roster.data;
  // 설치 확인은 이 App의 설치만 다시 읽는다(조직 하나, 또는 설치 목록 전체)
  const check = async (org?: string) => {
    setBusy(true);
    try {
      await send(`${base}/github-installation-check`, "POST", org ? { org } : {});
      toast(org ? L(`${org}의 설치 확인을 요청했습니다`, `Asked to check the installation on ${org}`) : L("App의 설치 목록 확인을 요청했습니다", "Asked to check the App's installation list"));
      saved();
    } catch (reason) { toast(reasonText(reason, L), "bad"); } finally { setBusy(false); }
  };
  const ready = Boolean(r.run && r.run.status !== "RUNNING" && r.current_revision);
  const counts = audit.data?.counts;
  return <>
    <GitHubCollections connections={[child]} />
    {audit.error ? <ErrorLine onRetry={audit.reload}>{reasonText(audit.error, L)}</ErrorLine> : <GitHubAuditSources sources={audit.data?.sources} />}
    {!r.run ? <p className="ig-sub">{L("아직 수집하지 않았습니다. 첫 수집이 끝나면 조직과 설치가 보입니다.", "Not collected yet. The organizations and installations show after the first collection.")}</p>
      : !r.current_revision ? <p className="ig-sub">{L("설정을 바꾼 뒤 아직 수집하지 않았습니다. 설치 확인은 다음 수집이 끝난 뒤에 합니다.", "Not collected since the settings changed. Installations can be checked once the next collection finishes.")}</p> : null}
    {/* 엔터프라이즈의 조직 목록을 끝까지 읽지 못한 경우(조직 수집은 목록을 읽지 않아 NOT_COLLECTED다) */}
    {r.run && (r.discovery.status === "PARTIAL" || r.discovery.status === "FAILED") ? <p className="ig-sub">{L("조직 목록을 다 읽지 못했습니다", "The organization list was not read in full")} ({runText(r.discovery.status, L)[0]}){r.discovery.reasons.length ? ` · ${r.discovery.reasons.map(code => failureCodeLabel(code, locale)).join(" · ")}` : ""}</p> : null}
    {r.items.length ? <GitHubOrgTable items={r.items} ready={ready} busy={busy} onCheck={org => void check(org)} />
      : r.run ? <p className="ig-sub">{L("이 수집이 읽은 조직이 없습니다", "This collection read no organization")}{r.run.status !== "COMPLETE" ? ` (${runText(r.run.status, L)[0]})` : ""}.</p> : null}
    {offset > 0 || r.next_offset != null ? <div className="aws-set-acts">
      <button type="button" className="ghost-btn" disabled={!offset} onClick={() => setOffset(Math.max(0, offset - 100))}>{L("이전", "Previous")}</button>
      <span>{r.items.length ? `${offset + 1}–${offset + r.items.length} / ${r.total}` : `0 / ${r.total}`}</span>
      <button type="button" className="ghost-btn" disabled={r.next_offset == null} onClick={() => setOffset(r.next_offset ?? offset)}>{L("다음", "Next")}</button>
    </div> : null}
    <div className="aws-set-acts">
      {ready ? <button type="button" className="ghost-btn" disabled={busy} onClick={() => void check()}>{L("App 설치 목록 다시 확인", "Check the App's installation list again")}</button> : null}
      {counts && counts.events ? <span className="ig-sub">{L(`감사 로그 이벤트 ${counts.events}건 중 자격증명에 연결 ${counts.linked}건 · 미연결 ${counts.unmatched}건`,
        `Audit log: ${counts.linked} of ${counts.events} events linked to a credential · ${counts.unmatched} not linked`)}</span> : null}
    </div>
  </>;
}

/**
 * 연동 대상 현황 창: AWS 계정 표나 GitHub 조직 표
 *
 * @param conn 연동 (AWS면 계정 표, GitHub면 조직 표를 보인다)
 * @param onClose 창을 닫는 함수
 */
/** @param title 화면 연결 이름(`connectionTitle` — 서버 기본 이름 "Amazon Web Services · …"를 그대로 쓰지 않는다), 없으면 저장 이름 */
export function ReachModal({ conn, onClose, title }: { conn: ProviderConnection; onClose: () => void; title?: string }) {
  const L = useL();
  const kind = reachKind(conn);
  return <Modal onClose={onClose} labelledBy="reach-title" className="integ">
    <h2 id="reach-title"><Logo id={conn.provider} size={26} />{L("연동 대상 현황", "Connected targets")} <small>{title || conn.name || serviceName(conn.provider)}</small></h2>
    {kind === "aws" ? <AwsAccounts conn={conn} />
      // 엔터프라이즈의 발급 목록은 따로 된 수집이다. 수집마다 그 이름 아래 조직을 보인다
      : kind === "github" ? <GitHubReach conn={conn} /> : null}
    <div className="modal-foot"><button type="button" className="ghost-btn" onClick={onClose}>{L("닫기", "Close")}</button></div>
  </Modal>;
}

/** 수집 연결의 실제 대상 이름을 읽어 내부 연결 ID 대신 보여 준다. */
function GitHubReach({ conn }: { conn: ProviderConnection }) {
  const L = useL();
  const collections = useApi<{ items: { id: string; spec: { tenant?: string; options?: { enterprise_only?: boolean } } }[] }>("v2/coverage/connections");
  if (collections.error) return <ErrorLine onRetry={collections.reload}>{reasonText(collections.error, L)}</ErrorLine>;
  if (!collections.data) return <Loading />;
  const byId = new Map(collections.data.items.map(row => [row.id, row.spec]));
  const children = inventories(conn);
  return children.map(child => {
    const spec = byId.get(child.id);
    const title = spec?.tenant
      ? `${spec.options?.enterprise_only ? "Enterprise" : L("조직", "Organization")}: ${spec.tenant}`
      : child.name ?? L("대상 확인 필요", "Target unavailable");
    return children.length > 1
      ? <div className="ig-section" key={child.id}><div className="ig-section-head"><h3>{title}</h3></div><GitHubOrgs child={child} /></div>
      : <GitHubOrgs key={child.id} child={child} />;
  });
}

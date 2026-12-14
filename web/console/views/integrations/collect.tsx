"use client";
import { POLL_FAST_MS } from "@/lib/client-config";

/* 연동의 수집 시작: 수집 선택 창(지금 수집)과 요청한 수집의 진행 표시. 연동 마법사의 마지막 단계도 같은 함수를 쓴다 */

import { useEffect, useMemo, useRef, useState } from "react";

import { codeText, reasonText, send, useApi, useSaved } from "@/console/data";
import { Modal } from "@/console/layer";
import { Ic } from "@/console/icons";
import { Banner, ErrorLine, Loading } from "@/console/ui";
import { supersededRun } from "@/components/labels";
import { useLocale } from "@/components/locale";
import { fmtDT } from "@/console/text";
import { useL } from "@/console/use-language";
import { featureName } from "@/console/views/integrations/copy";
import { type EnterpriseExport, GitHubExportStatus } from "@/console/views/integrations/github-export";
import { awsCollectionName, type ProviderConnection, type Purpose } from "@/console/connection-model";
import { collectionTitle, connectionTitle, type Descriptor } from "@/console/views/integrations/model";
import { readProfiles, scopeTargets } from "@/console/views/integrations/scope";

/** 수집 요청 하나의 결과: 작업 ID, 기존 실행 합류 여부, 거절 코드 */
type CollectionRequest = { key: string; purpose: Purpose; name: string; provider?: string; jobId?: string; joinedExisting?: boolean; error?: string };

/**
 * 연동에서 바로 시작할 수 있는 수집 목록: 메타데이터 수집과 노출 검사 대상
 *
 * @param c SaaS·클라우드 연동
 * @param purposes 있으면 그 기능의 수집만
 * @returns 수집 선택지(요청 키·ID·종류·기능·이름), 꺼진 기능은 뺀다
 */
function collectionOptions(c: ProviderConnection, purposes?: Purpose[]) {
  const options: { key: string; id: string; kind: string; purpose: Purpose; name: string; provider?: string }[] = [];
  for (const child of c.children) {
    const key = child.kind === "metadata" ? `v2/coverage/connections/${child.id}/collect`
      : child.kind === "coverage" ? `coverage/connections/${child.id}/collect` : null;
    if (key && c.feature_enabled?.[child.purpose] !== false && (!purposes || purposes.includes(child.purpose)))
      // 수집에 이름이 없으면 내부 ID 대신 연동 이름과 계정으로 부른다
      options.push({ key, id: child.id, kind: child.kind, purpose: child.purpose, provider: child.provider,
        name: child.name ?? (child.account_id ? `${c.name} · ${child.account_id}` : c.name) });
  }
  if (c.feature_enabled?.exposure !== false && (!purposes || purposes.includes("exposure"))) {
    for (const target of scopeTargets(c)) options.push({ key: `exposure:${target.id}`, id: target.id,
      kind: target.kind === "aws" ? "aws_account" : "content", purpose: "exposure", name: target.name || target.id });
  }
  return options;
}

/**
 * 연동의 수집을 요청함, 연동 마법사와 지금 수집이 함께 쓴다
 *
 * 승인과 작업 중복 제거는 기존 API가 맡는다.
 *
 * @param c SaaS·클라우드 연동
 * @param retry 시작할 수집이나 실패한 범위 프로필의 키, 없으면 전부
 * @param purposes 있으면 연동을 그 기능 칸으로 좁힌다
 * @returns 요청마다 작업 ID·기존 실행 합류 여부 또는 거절 코드
 */
export async function collectConnection(c: ProviderConnection, retry?: Set<string>, purposes?: Purpose[], skipUnscoped = false): Promise<CollectionRequest[]> {
  const requests: CollectionRequest[] = [];
  const tasks = new Map<string, { purpose: Purpose; name: string; provider?: string; run: () => Promise<{ job_id?: string; id?: string; joined_existing?: boolean; enqueued?: boolean }> }>();
  for (const option of collectionOptions(c, purposes)) {
    if (option.kind === "metadata" || option.kind === "coverage")
      tasks.set(option.key, { purpose: option.purpose, name: option.name, provider: option.provider, run: () => send(option.key, "POST") });
  }
  for (const target of c.feature_enabled?.exposure === false || (purposes && !purposes.includes("exposure")) ? [] : scopeTargets(c)) {
    const key = `exposure:${target.id}`;
    const requestedProfiles = retry ? [...retry].filter(value => value.startsWith(`${key}:`)) : [];
    if (retry && !retry.has(key) && !requestedProfiles.length) continue;
    try {
      const profiles = (await readProfiles(target)).profiles.filter(p => p.selected_roots.length);
      if (!profiles.length) {
        if (skipUnscoped && !requestedProfiles.length) continue;
        throw new Error("SCOPE_SELECTION_REQUIRED");
      }
      for (const profile of profiles) tasks.set(`${key}:${profile.id}`, { purpose: "exposure", name: `${target.name} · ${profile.name}`, run: async () => {
        const plan = await send<{ plan_id: string; executable: boolean }>(`scan-scope-profiles/${profile.id}/preview`, "POST");
        if (!plan.executable) throw new Error("SCOPE_PLAN_NOT_EXECUTABLE");
        return send<{ id: string }>("scan-runs", "POST", { plan_id: plan.plan_id, profile_version: profile.version, mode: "BASELINE" });
      } });
      for (const request of requestedProfiles) {
        if (!tasks.has(request)) requests.push({ key: request, purpose: "exposure", name: target.name, error: "SCOPE_SELECTION_REQUIRED" });
      }
    } catch (error) {
      for (const request of requestedProfiles.length ? requestedProfiles : [key]) {
        requests.push({ key: request, purpose: "exposure", name: target.name, error: error instanceof Error ? error.message : "REQUEST_FAILED" });
      }
    }
  }
  for (const [key, task] of tasks) {
    if (retry && !retry.has(key) && !(task.purpose === "exposure" && retry.has(key.slice(0, key.lastIndexOf(":"))))) continue;
    try {
      const result = await task.run();
      if (!result.job_id && !result.id) throw new Error("REQUEST_FAILED");
      requests.push({ key, purpose: task.purpose, name: task.name, provider: task.provider, jobId: result.job_id ?? result.id,
        joinedExisting: result.joined_existing === true || result.enqueued === false });
    } catch (error) {
      requests.push({ key, purpose: task.purpose, name: task.name, provider: task.provider, error: error instanceof Error ? error.message : "REQUEST_FAILED" });
    }
  }
  return requests;
}

/**
 * GitHub Enterprise credentials Export 수집이 새 Export를 만들 수 있다는 경고와 생성 한도
 *
 * @param state 마지막으로 읽은 Export 상태
 */
function ExportCollectionWarning({ state }: { state?: EnterpriseExport }) {
  const L = useL(), locale = useLocale();
  return <Banner tone="warn" icon="alert">
    <b>{L("Enterprise 자격증명 목록", "Enterprise credential inventory")}</b>
    <p>{state?.reuse_available ? L("이번 수집은 GitHub가 이미 만든 목록을 다시 읽습니다.", "This collection reads an existing inventory generated by GitHub.")
      : state?.creation_allowed && !state.request_blocked_reason ? L("이번 수집은 GitHub에 새 목록 생성을 요청합니다.", "This collection requests a new inventory from GitHub.")
      : state?.creation_allowed === false || state?.request_blocked_reason ? L("현재 GitHub에 새 목록 생성을 요청할 수 없습니다.", "A new inventory cannot currently be requested from GitHub.")
      : L("이번 수집에서 GitHub에 새 자격증명 목록을 요청할 수 있습니다.", "This collection may request a new credential inventory from GitHub.")}</p>
    <p>{L("CreMore는 설치별 24시간에 한 번 생성을 허용합니다. GitHub의 일일 생성 한도와 요청 한도도 적용됩니다.",
      "CreMore allows creation once per installation per 24 hours. GitHub's daily creation quota and rate limits also apply.")}</p>
    {state?.next_create_at ? <p>{L("다음 생성 가능 시각", "Next creation eligibility")}: {fmtDT(state.next_create_at, locale)}</p> : null}
    {state?.request_blocked_reason ? <p>{L("현재 요청 제한", "Current request restriction")}: {codeText(state.request_blocked_reason, L)} ({state.request_blocked_reason})</p> : null}
  </Banner>;
}

/**
 * 수집 선택 창: 고른 수집만 시작하고 주기는 바꾸지 않는다
 *
 * @param purposes 있으면 그 기능의 수집만 보인다
 */
export function CollectModal({ connection, descriptor, purposes, onClose }: {
  connection: ProviderConnection; descriptor?: Descriptor; purposes?: Purpose[]; onClose: () => void;
}) {
  const L = useL(), saved = useSaved();
  const baseOptions = useMemo(() => collectionOptions(connection, purposes), [connection, purposes]);
  const [profiles, setProfiles] = useState<Record<string, { id: string; name: string }[]>>({});
  const [profileErrors, setProfileErrors] = useState<Record<string, string>>({});
  const [scopeAttempt, setScopeAttempt] = useState(0);
  useEffect(() => {
    let live = true;
    setProfiles({}); setProfileErrors({});
    const targets = new Map(scopeTargets(connection).map(target => [target.id, target]));
    for (const option of baseOptions) {
      if (option.purpose !== "exposure") continue;
      const target = targets.get(option.id);
      if (!target) {
        setProfiles(previous => ({ ...previous, [option.key]: [] }));
        continue;
      }
      readProfiles(target).then(page => {
        if (live) setProfiles(previous => ({ ...previous, [option.key]: page.profiles.filter(profile => profile.selected_roots.length) }));
      }).catch(error => {
        if (live) setProfileErrors(previous => ({ ...previous, [option.key]: reasonText(error, L) }));
      });
    }
    return () => { live = false; };
  }, [baseOptions, connection, scopeAttempt, L]);
  const unresolved = baseOptions.filter(option => option.purpose === "exposure" && !(option.key in profiles) && !(option.key in profileErrors));
  const options = baseOptions.flatMap(option => option.purpose === "exposure"
    ? (profiles[option.key] ?? []).map(profile => ({ ...option, key: `${option.key}:${profile.id}`, name: `${option.name} · ${profile.name}` }))
    : [option]);
  const [selection, setSelection] = useState<Set<string> | null>(null);
  const selected = new Set(options.filter(option => !selection || selection.has(option.key)).map(option => option.key));
  const [requests, setRequests] = useState<CollectionRequest[] | null>(null);
  const [busy, setBusy] = useState(false);
  const submitting = useRef(false);
  const github = connection.provider === "github" && options.some(option => option.kind === "metadata");
  const collections = useApi<{ items: { id: string; spec?: { tenant?: string; options?: { enterprise_only?: boolean } }; enterprise_export?: EnterpriseExport }[] }>(
    github ? "v2/coverage/connections" : null);
  const loading = github && !collections.data && !collections.error;
  const collectionName = (option: (typeof options)[number]) => {
    const row = collections.data?.items.find(item => item.id === option.id);
    // 서버 기본 이름 끝의 용도 코드("· tokens"·"· apps"·"· audit")는 화면 말로
    if (!github || option.kind !== "metadata" || !row?.spec?.tenant) return collectionTitle(option.name, L);
    // 화면 말로 "조직: 이름"(영어 이름표 "Organization: …"가 한국어 화면에 섞였다 — Export 행의 "조직: "과 같게). Enterprise는 GitHub 제품 이름이라 그대로
    const target = row.spec.options?.enterprise_only ? "Enterprise" : L("조직", "Organization");
    return `${target}: ${row.spec.tenant}`;
  };
  const failed = requests?.filter(request => request.error) ?? [];
  const submit = async (keys: Set<string>) => {
    if (submitting.current || !keys.size || loading || unresolved.length) return;
    submitting.current = true; setBusy(true);
    try {
      const results = await collectConnection(connection, keys, purposes);
      const normalized = results.map(result => {
        const option = options.find(item => item.key === result.key);
        return option ? { ...result, name: collectionName(option) } : result;
      });
      setRequests(previous => [...(previous ?? []).filter(request => !keys.has(request.key)), ...normalized]);
      saved();
    } finally { submitting.current = false; setBusy(false); }
  };
  return <Modal onClose={onClose} labelledBy="ig-collect-title" size="narrow" dismissable={!busy}>
    <form onSubmit={event => { event.preventDefault(); if (!requests) void submit(selected); }}>
      <div className="modal-head"><h2 id="ig-collect-title">{L("수집 선택", "Choose collections")}</h2>
        {/* 다른 창과 같은 닫기 아이콘 */}
        <button type="button" className="icon-btn" disabled={busy} aria-label={L("닫기", "Close")} data-tip={L("닫기", "Close")} onClick={onClose}><Ic name="close" size={17} /></button></div>
      <p className="re-cap">{connectionTitle(descriptor, connection, L)} · {L("선택한 수집만 시작합니다.", "Only selected collections will start.")}</p>
      {loading || unresolved.length ? <Loading /> : null}
      {Object.keys(profileErrors).length ? <ErrorLine onRetry={() => setScopeAttempt(value => value + 1)}>
        {L("검사 범위를 읽지 못한 대상", "Scopes unavailable")}: {baseOptions.filter(option => option.key in profileErrors)
          .map(option => `${option.name} (${profileErrors[option.key]})`).join(", ")}
      </ErrorLine> : null}
      {collections.error ? <ErrorLine onRetry={collections.reload}>{L("GitHub 수집 대상 상태를 확인하지 못했습니다.",
        "Could not read the GitHub collection targets.")} {reasonText(collections.error, L)}</ErrorLine> : null}
      {options.map(option => {
        const row = collections.data?.items.find(item => item.id === option.id);
        const warn = github && option.kind === "metadata" && option.purpose === "inventory" && (!row || row.enterprise_export !== undefined);
        const taskName = awsCollectionName(option.provider);
        return <section className="ig-section" key={option.key}>
          <label><input type="checkbox" checked={selected.has(option.key)} disabled={busy || unresolved.length > 0 || requests !== null}
            onChange={() => setSelection(previous => { const next = new Set(previous ?? selected); if (next.has(option.key)) next.delete(option.key); else next.add(option.key); return next; })} />{" "}
            <b>{collectionName(option)}</b> {taskName ? L(...taskName) : featureName(option.purpose, L)}</label>
          {warn ? <ExportCollectionWarning state={row?.enterprise_export} /> : null}
        </section>;
      })}
      {!options.length && !unresolved.length ? <p>{L("여기서 바로 실행할 수집이 없습니다.", "Nothing here runs on demand.")}</p> : null}
      {requests ? <CollectionProgress requests={requests} /> : null}
      <div className="modal-foot">
        {failed.length ? <button type="button" className="ghost-btn" disabled={busy || unresolved.length > 0}
          onClick={() => void submit(new Set(failed.map(request => request.key)))}>{L("실패한 요청만 재시도", "Retry failed requests")}</button> : null}
        <button type="button" className="ghost-btn" disabled={busy} onClick={onClose}>{requests ? L("닫기", "Close") : L("취소", "Cancel")}</button>
        {!requests ? <button type="submit" className="primary-btn" disabled={busy || loading || unresolved.length > 0 || !selected.size}>
          {busy ? L("요청 중…", "Requesting…") : L("선택한 수집 시작", "Start selected collections")}</button> : null}
      </div>
    </form>
  </Modal>;
}

/** 수집 요청 하나의 진행: 접수·거절, 실행 상태, 다음 예약 시각 */
function CollectionRun({ request }: { request: CollectionRequest }) {
  const L = useL();
  const locale = useLocale();
  const run = useApi<{ status: string; error?: string | null; enterprise_export?: EnterpriseExport | null;
    schedule: { minutes: number; next_due_at: string | null; enabled: boolean } | null }>(
    request.jobId ? `scan-runs/${request.jobId}` : null, { every: POLL_FAST_MS });
  const names: Record<string, string> = { QUEUED: L("수집 대기", "Queued"), RUNNING: L("수집 중", "Collecting"),
    SUCCEEDED: L("수집 완료", "Completed"), PARTIAL: L("부분 수집", "Partial"), FAILED: L("수집 실패", "Failed"),
    CANCELLED: L("취소", "Cancelled"), CANCELLING: L("취소 중", "Cancelling"),
    // 수집 도중 연결 설정이 바뀌어 새 수집으로 이어졌다 — 실패가 아니다(수집·탐지 현황과 같은 이름)
    SUPERSEDED: L("대체됨 · 설정이 바뀌어 새 수집으로 이어짐", "Superseded · settings changed; a new collection follows") };
  const status = run.data && supersededRun(run.data.status, run.data.error) ? "SUPERSEDED" : run.data?.status;
  const schedule = run.data?.schedule;
  const taskName = awsCollectionName(request.provider);
  return <div className="ig-section">
        <b>{taskName ? L(...taskName) : featureName(request.purpose, L)} · {request.name}</b>
        {/* 원문 코드는 풍선으로 */}
        <p>{request.error ? <span data-tip={request.error}>{L("거절", "Refused")}: {reasonText(new Error(request.error), L)}</span>
          : request.joinedExisting ? L("이미 대기 중인 수집으로 시작합니다", "Starts with the collection already queued") : L("수집 시작 접수", "Collection started")}</p>
        {!request.error ? <p>{run.error ? L("실행 상태를 확인하지 못했습니다", "Could not read run status")
          : status ? names[status] ?? status : L("실행 요청 접수 · 상태 확인 중", "Run requested · checking status")}</p> : null}
        {schedule?.enabled && schedule.next_due_at ? <p className="ig-sub">{L("다음 정기 수집", "Next scheduled collection")}: {fmtDT(schedule.next_due_at, locale)}</p> : null}
        {schedule?.enabled && !schedule.next_due_at ? <p className="ig-sub">{L("다음 정기 수집", "Next scheduled collection")}: {L(
          `현재 수집 종료 후 ${schedule.minutes.toLocaleString(locale)}분 뒤`, `${schedule.minutes.toLocaleString(locale)} minutes after the current collection ends`)}</p> : null}
        {schedule && !schedule.enabled ? <p className="ig-sub">{L("자동 수집이 꺼져 있거나 일시 중지되었습니다.", "Automatic collection is off or paused.")}</p> : null}
        {run.data?.enterprise_export ? <GitHubExportStatus state={run.data.enterprise_export} /> : null}
  </div>;
}

/**
 * 요청한 수집들의 진행
 *
 * @param requests 시작한 수집 요청들, 요청마다 실행 상태를 따라가 보인다
 */
function CollectionProgress({ requests }: { requests: CollectionRequest[] }) {
  return <div className="ig-section" aria-live="polite">{requests.map(request => <CollectionRun key={request.key} request={request} />)}</div>;
}

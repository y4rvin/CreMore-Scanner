"use client";
import { POLL_FAST_MS, POLL_SLOW_MS } from "@/lib/client-config";

/* GitHub Enterprise credentials Export 수집의 상태·주기와 스냅샷 관측 행 */

import { useState } from "react";

import { failureCodeLabel } from "@/components/labels";
import { useLocale } from "@/components/locale";
import { codeText, reasonText, useApi } from "@/console/data";
import { fmtDT } from "@/console/text";
import { useL } from "@/console/use-language";
import { ErrorLine, Loading, StateChip } from "@/console/ui";
import { type Child, scheduleLabel } from "@/console/connection-model";
import { capName } from "@/console/views/integrations/copy";

/** Enterprise Export 상태의 공개 응답: Export 핸들·서명 URL·토큰 digest는 싣지 않는다 */
export type EnterpriseExport = {
  stage?: string; as_of?: string; submitted_at?: string; next_create_at?: string; last_success_at?: string;
  error?: string; creation_allowed?: boolean; reuse_available?: boolean; request_blocked_reason?: string | null;
  last_attempt_at?: string;
  installation?: { app_id?: string; installation_id?: string; credential_identity?: string };
  creator?: { app_id?: string; installation_id?: string; credential_identity?: string; unknown?: boolean };
};

/**
 * 연결의 Enterprise Export 단계·시각·생성 한도
 *
 * @param state Enterprise Export 상태 응답
 */
export function GitHubExportStatus({ state }: { state: EnterpriseExport }) {
  const L = useL();
  const locale = useLocale();
  const names: Record<string, string> = {
    reserved: L("생성 요청 대기", "Awaiting submission"), submitting: L("생성 요청 중", "Submitting"),
    queued: L("GitHub에서 준비 중", "Preparing at GitHub"), reading: L("결과 수집 중", "Reading inventory"),
    complete: L("결과 수집 완료", "Inventory collected"), quota_wait: L("생성 한도 대기", "Waiting for inventory allowance"),
    submission_unknown: L("생성 요청 결과 미확인", "Submission outcome unknown"),
    rejected: L("생성 요청 거절", "Submission rejected"), failed: L("결과 수집 실패", "Inventory collection failed"),
  };
  const stage = state.stage;
  return <div className="ig-section" aria-live="polite">
    <b>{L("Enterprise 자격증명 목록 상태", "Enterprise credential inventory status")}</b>{" "}
    <StateChip tone={stage === "complete" ? "ok" : ["failed", "rejected"].includes(stage ?? "") ? "bad" : "partial"}>
      {names[stage ?? ""] ?? L("수집 전", "Not collected yet")}
    </StateChip>
    <dl className="md-kv">
      {state.last_attempt_at ? <div><dt>{L("마지막 시도", "Last attempt")}</dt><dd>{fmtDT(state.last_attempt_at, locale)}</dd></div> : null}
      {state.submitted_at ? <div><dt>{L("생성 요청 시각", "Submitted at")}</dt><dd>{fmtDT(state.submitted_at, locale)}</dd></div> : null}
      {state.creator ? <div><dt>{L("목록 생성 App 설치", "App installation used to generate the inventory")}</dt><dd>
        {state.creator.app_id && state.creator.installation_id
          ? `App ${state.creator.app_id} · ${L("설치", "Installation")} ${state.creator.installation_id}`
          : L("이전 기록의 설치 확인 불가", "Installation unavailable in the previous record")}
      </dd></div> : null}
      {state.as_of ? <div><dt>{L("데이터 기준 시각", "Data as of")}</dt><dd>{fmtDT(state.as_of, locale)}</dd></div> : null}
      {state.last_success_at ? <div><dt>{L("마지막 수집 성공", "Last successful collection")}</dt><dd>{fmtDT(state.last_success_at, locale)}</dd></div> : null}
      {state.next_create_at && !state.creation_allowed ? <div><dt>{L("새 결과 생성 가능 시각", "Next inventory generation eligibility")}</dt><dd>{fmtDT(state.next_create_at, locale)}</dd></div> : null}
    </dl>
    {state.reuse_available ? <p className="ig-sub">{L("지금 다시 수집하면 위 기준 시각의 기존 결과를 읽습니다. 새 결과는 생성 가능 시각 이후 요청합니다.",
      "Collecting now reads the inventory generated at the time above. A new inventory can be requested after the eligibility time.")}</p> : null}
    {state.request_blocked_reason ? <p className="ig-sub">{codeText(state.request_blocked_reason, L)}</p> : null}
    {state.error ? <p className="ig-sub">{L("마지막 오류", "Last error")}: {codeText(state.error.toUpperCase(), L)}</p> : null}
  </div>;
}

type Collection = {
  id: string; enabled: boolean; spec: { name: string; provider: string; schedule_minutes: number };
  enterprise_export?: EnterpriseExport;
};

/**
 * GitHub 발급 목록 수집별 주기와 현황: 실제 하위 수집의 주기를 읽으므로 나중에 고친 주기도 정확히 보인다
 *
 * @param connections 연동의 하위 수집
 * @param snapshotType 있으면 그 자격증명 유형의 Export 관측 행만 보인다
 */
export function GitHubCollections({ connections, snapshotType }: { connections: Child[]; snapshotType?: string }) {
  const L = useL();
  const collections = useApi<{ items: Collection[] }>("v2/coverage/connections", { every: POLL_FAST_MS });
  if (collections.error) return <ErrorLine onRetry={collections.reload}>{reasonText(collections.error, L)}</ErrorLine>;
  if (!collections.data) return <Loading />;
  const ids = new Set(connections.filter(c => c.kind === "metadata" && c.purpose === "inventory").map(c => c.id));
  const rows = collections.data.items.filter(c => c.spec.provider === "github" && ids.has(c.id));
  if (snapshotType && !rows.some(row => row.enterprise_export !== undefined)) {
    return <p className="meta">{L("관측 행을 보려면 GitHub Enterprise Export가 설정된 발급 목록 연결이 필요합니다.",
      "A credential inventory connection configured for GitHub Enterprise Export is required to view observations.")}</p>;
  }
  return <section className="ig-section">
    {!snapshotType ? <b>{L("수집별 주기와 현황", "Collection schedules and status")}</b> : null}
    {rows.filter(row => !snapshotType || row.enterprise_export !== undefined).map(row => <div className="ig-section" key={row.id}>
      {/* 서버가 지은 이름 끝의 용도 코드(" · inventory")는 화면 말로 — 원문 코드가 보였다 */}
      <b>{row.spec.name.replace(/ · inventory$/, ` · ${capName("inventory", L)}`)}</b><p className="ig-sub">{L("수집 주기", "Schedule")}: {scheduleLabel(row.spec.schedule_minutes, L)}
        {!row.enabled ? ` · ${L("중지", "Disabled")}` : ""}</p>
      {!snapshotType && row.enterprise_export ? <GitHubExportStatus state={row.enterprise_export} /> : null}
      {row.enterprise_export !== undefined ? <GitHubExportRows key={snapshotType ?? "all"} connectionId={row.id} credentialType={snapshotType} /> : null}
    </div>)}
  </section>;
}

type ExportRows = {
  run: { id: string; status: string; finished_at: string | null; reasons: string[] } | null;
  current_revision: boolean; latest_known?: boolean; total: number; next_offset: number | null;
  items: { id: string; kind: string; as_of: string | null; metadata: Record<string, unknown>;
    permissions?: { kind?: string; name: string; actions: string[] }[] }[];
};

/**
 * 고정 ID가 없는 Export 스냅샷 관측 행(50행씩)
 *
 * 행 ID는 넘겨 보기 위한 위치일 뿐 자격증명의 신원이나 고유함의 근거가 아니다.
 *
 * @param connectionId 수집 연결 ID
 * @param credentialType 있으면 그 자격증명 유형만
 */
function GitHubExportRows({ connectionId, credentialType }: { connectionId: string; credentialType?: string }) {
  const L = useL(), locale = useLocale();
  const [page, setPage] = useState<{ offset: number; run?: string }>({ offset: 0 });
  const query = new URLSearchParams({ offset: String(page.offset), limit: "50" });
  if (page.run) query.set("run_id", page.run);
  if (credentialType) query.set("credential_type", credentialType);
  const result = useApi<ExportRows>(`v2/coverage/connections/${connectionId}/github-export-rows?${query}`,
    { every: page.run ? undefined : POLL_SLOW_MS });
  if (result.error) return <ErrorLine onRetry={result.reload}>{reasonText(result.error, L)}</ErrorLine>;
  if (!result.data) return <Loading />;
  const data = result.data;
  const names: Record<string, string> = {
    github_app_installation: L("GitHub App Installation Records (Enterprise 목록)", "GitHub App Installation Records (Enterprise inventory)"),
    federated_jti: L("Federated Credentials (Enterprise 인증 기록)", "GitHub-Reported Federated Credential Records (Enterprise inventory)"),
    classic_pat: "PAT (classic)", fine_grained_pat: "Fine-grained PAT", oauth_app_user_token: "OAuth app access token",
    github_app_user_token: "GitHub App user access token", ssh_key: "User SSH key",
  };
  // 모든 행의 기준 시각이 같으면 머리에 한 번만
  const sharedAsOf = data.items.length > 1 && data.items.every(item => item.as_of && item.as_of === data.items[0].as_of) ? data.items[0].as_of : null;
  // SaaS·클라우드가 보고한 상태·소유 종류 낱말(모르는 값은 원문)
  const stateWord = (value: unknown) => typeof value !== "string" ? null : ({ active: L("활성", "Active"), suspended: L("일시 중지", "Suspended"),
    revoked: L("폐기", "Revoked"), expired: L("만료", "Expired") } as Record<string, string>)[value.toLowerCase()] ?? value;
  const ownerWord = (value: unknown) => typeof value !== "string" ? null
    : value.replace(/^Organization:\s*/i, L("조직: ", "Organization: ")).replace(/^User:\s*/i, L("사용자: ", "User: "));
  return <section className="ig-section" aria-label={L("식별자 없는 Enterprise 목록 관측", "Enterprise inventory observations without stable identifiers")}>
    <b>{L("스냅샷 관측 행", "Snapshot observations")}</b>
    <p className="ig-sub">{L("고정 ID가 없어 고유 자격증명 수에 더하지 않습니다.",
      "These rows have no stable ID and do not increase unique credential counts.")}</p>
    {data.run ? <>
      <p className="ig-sub">{L(`관측 ${data.total}행`, `${data.total} observed rows`)} · {data.run.status === "COMPLETE" ? L("수집 완료", "Complete collection") : L("부분 수집", "Partial collection")}
        {data.run.finished_at ? ` · ${fmtDT(data.run.finished_at, locale)}` : ""}</p>
      {data.run.reasons?.length ? <p className="meta tone-warn">{data.run.reasons.map(code => failureCodeLabel(code, locale)).join(" · ")}</p> : null}
      {/* 설치 항목 설명·같은 데이터 기준 시각은 카드마다 되풀이하지 않고 여기 한 번 */}
      {data.items.some(item => item.metadata.credential_type === "github_app_installation") ? <p className="ig-sub">{L("App 설치 항목은 토큰을 발급할 수 있는 설치입니다.",
        "App installation rows are installations that can issue tokens.")}</p> : null}
      {sharedAsOf ? <p className="ig-sub">{L("데이터 기준 시각", "Data as of")} {fmtDT(sharedAsOf, locale)}</p> : null}
      {data.latest_known === false ? <p className="meta tone-warn">{L("설치 이력이 많아 가장 최근 수집을 찾지 못했습니다. 이 표는 고른 실행의 결과입니다.", "Too much installation history to find the latest collection. This table shows the selected run.")}</p>
        : !data.current_revision ? <p className="meta tone-warn">{L("과거 수집 결과입니다.", "Historical collection.")}</p> : null}
      {data.items.map(item => {
        const installation = item.metadata.credential_type === "github_app_installation";
        const selection = String(item.metadata.repository_selection ?? "");
        const expiry = String(item.metadata.expiry_status ?? "");
        const reportedPermissions = installation ? item.permissions?.filter(permission => permission.kind === "permission") : item.permissions;
        return <section className="md-tok" key={item.id}>
        {/* 제목은 이 항목의 이름(App 설치는 App 이름 + App ID), 종류 이름은 아래 줄 — 같은 종류 제목 카드가 줄지어 구분되지 않았다 */}
        <b>{(installation ? item.metadata.application : item.metadata.display_name) as string || names[String(item.metadata.credential_type)] || L("유형 미확인", "Unknown type")}
          {installation && item.metadata.application_id != null ? <span className="ig-sub"> · App ID {String(item.metadata.application_id)}</span> : null}</b>
        <p className="ig-sub">{names[String(item.metadata.credential_type)] ?? L("유형 미확인", "Unknown type")}</p>
        <dl className="md-kv">
          {item.as_of && !sharedAsOf ? <div><dt>{L("데이터 기준 시각", "Data as of")}</dt><dd>{fmtDT(item.as_of, locale)}</dd></div> : null}
          {(installation
            ? [["application", L("GitHub App", "GitHub App")], ["application_id", "App ID"],
                ["owner", L("목록상 소유 계정", "Inventory owning account")],
                ["credential_state", L("SaaS·클라우드 보고 상태", "Provider-reported state")],
                ["created_at", L("목록상 생성 시각", "Inventory creation time")]]
            : [["display_name", L("이름", "Name")], ["owner", L("소유 계정", "Owning account")],
                ["application", L("앱", "Application")],
                ["credential_state", L("SaaS·클라우드 보고 상태", "Provider-reported state")],
                ["created_at", L("생성 시각", "Created")],
                ["expires_at", L("만료 시각", "Expires")],
                ["last_used_at", L("마지막 사용", "Last used")]]).map(([key, label]) =>
            <div key={key}><dt>{label}</dt><dd className="cell-wrap">{typeof item.metadata[key] === "string"
              ? key.endsWith("_at") ? fmtDT(String(item.metadata[key]), locale) : key === "credential_state" ? stateWord(item.metadata[key]) : key === "owner" ? ownerWord(item.metadata[key]) : String(item.metadata[key])
              : typeof item.metadata[key] === "number" ? String(item.metadata[key]) : L("미제공", "Not provided")}</dd></div>)}
          {installation ? <>
            <div><dt>{L("저장소 선택 범위", "Repository selection")}</dt><dd>{selection === "all" ? L("모든 저장소", "All repositories")
              : selection === "subset" ? L("일부 저장소", "Selected repositories")
              : selection === "none" ? L("접근 저장소 없음", "No repositories") : L("미제공", "Not provided")}</dd></div>
            <div><dt>{L("Enterprise 직접 승인", "Enterprise authorization")}</dt><dd>
              {typeof item.metadata.enterprise_authorized === "boolean"
                ? item.metadata.enterprise_authorized ? L("직접 승인 있음", "Directly authorized") : L("직접 승인 없음", "No direct authorization")
                : L("미제공", "Not provided")}</dd></div>
            <div><dt>{L("승인 경로 수", "Authorization count")}</dt><dd>{typeof item.metadata.authorization_count === "number"
              ? String(item.metadata.authorization_count) : L("미제공", "Not provided")}</dd></div>
            <div><dt>{L("설치 항목 만료", "Installation expiry")}</dt><dd>{expiry === "never"
              ? L("만료 없음 (발급된 설치 토큰은 별도 만료)", "Does not expire (issued installation tokens expire separately)")
              : expiry === "expires" && typeof item.metadata.expires_at === "string"
                ? fmtDT(String(item.metadata.expires_at), locale)
                : L("미확인", "Unknown")}</dd></div>
          </> : null}
          <div><dt>{L("보고된 권한", "Reported permissions")}</dt><dd className="cell-wrap">
            {/* 권한은 작은 안쪽 스크롤 칸(160px)에서 잘렸다 → 가로로 흐르는 칩 */}
            {reportedPermissions?.length ? <span className="md-perms">
              {reportedPermissions.map((permission, i) => <span key={i} className="tag mono">{permission.name}{permission.actions.length ? `: ${permission.actions.join(", ")}` : ""}</span>)}
            </span> : L("미제공", "Not provided")}
          </dd></div>
        </dl>
      </section>;})}
      {!data.items.length ? <p className="ig-sub">{L("이 수집 결과에 해당 관측 행이 없습니다.", "No matching rows in this collection.")}</p> : null}
      <div className="modal-foot">
        <button className="ghost-btn" type="button" disabled={page.offset === 0} onClick={() => setPage({ run: data.run!.id, offset: Math.max(0, page.offset - 50) })}>{L("이전", "Previous")}</button>
        <button className="ghost-btn" type="button" disabled={data.next_offset === null} onClick={() => setPage({ run: data.run!.id, offset: data.next_offset! })}>{L("다음", "Next")}</button>
        <button className="ghost-btn" type="button" onClick={() => { setPage({ offset: 0 }); result.reload(); }}>{L("최근 수집 보기", "View latest collection")}</button>
      </div>
    </> : <p className="ig-sub">{L("아직 Enterprise 자격증명 목록 수집 결과가 없습니다.", "No Enterprise credential inventory has been collected yet.")}</p>}
  </section>;
}

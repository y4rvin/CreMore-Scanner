"use client";
import { POLL_FAST_MS } from "@/lib/client-config";

/* 자격증명 패널의 사용 기록
 * 핵심 정보는 모든 자격증명에 마지막 사용과 그 출처(발급 목록의 마지막 사용 필드, 조직 감사 로그)를 보인다.
 * 서비스에 자격증명 하나를 그때그때 물어볼 수 있는 경우(발견한 AWS 액세스 키: 승인된 검사 신원으로 읽는 CloudTrail 이벤트
 * 기록(소유 계정에서 켜 둔 리전의 최근 90일 관리 이벤트)과 IAM 마지막 사용 기록) 이 카드가 그 조회를 실행하고 본 것을
 * 보인다: 언제, 어떤 기간과 리전에서, 서비스별 호출, 호출이 하는 일, 최근 호출. 끝나지 않은 조회를 "호출 없음"으로
 * 읽지 않는다. */

import { useEffect, useRef, useState } from "react";

import { useLocale } from "@/components/locale";
import type { CredentialIdentityPolicies, CredentialUsage, CredentialUsageEvent } from "@/lib/dashboard-types";
import { reasonText, send, useApi, useSaved } from "@/console/data";
import { Ic } from "@/console/icons";
import { useToast } from "@/console/layer";
import { type CredentialRecord, sourceLabel } from "@/console/records";
import { fmtDT, groupNum, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { Banner, Card, CardBody, ErrorLine, Fact, Facts, Loading, Pager, StateChip } from "@/console/ui";

/** API가 주는 사용 기록 스냅숏: 리전 발견 상태는 CAPPED·FAILED일 수도 있고, 조회는 주체의 IAM 정책도 함께 담는다 */
type Usage = Omit<CredentialUsage, "region_discovery_status"> & {
  region_discovery_status?: string; identity_policies?: CredentialIdentityPolicies;
};

/**
 * 이 자격증명의 서비스에 지금 사용 기록을 물어볼 수 있는지
 *
 * @param c 자격증명 행
 * @returns 발견한 AWS 액세스 키(AKIA·ASIA)면 true
 */
export function usageLookup(c: CredentialRecord): boolean {
  return c.provider === "aws" && Boolean(c.credential_id) && /^(AKIA|ASIA)/.test(c.hint ?? "");
}

/**
 * 조회에 발급 주체가 필요한데 아직 없는지
 *
 * 세션 키(ASIA)는 검증이 알려 준 주체의 계정에서 조회하므로 주체가 없으면 물어볼 계정이 없다. 장기 키(AKIA)는
 * 연결한 계정들의 IAM에서 찾는다.
 *
 * @param c 자격증명 행
 * @param principal 검증이 알려 준 주체 (상세를 읽기 전에는 undefined)
 * @returns 세션 키인데 주체가 없으면 true
 */
function needsPrincipal(c: CredentialRecord, principal: string | null | undefined): boolean {
  return /^ASIA/.test(c.hint ?? "") && !principal;
}

const service = (event: CredentialUsageEvent) => event.event_source.replace(/\.amazonaws\.com$/, "") || "?";

/**
 * 호출을 받은 서비스별로 묶음 (호출이 많은 순)
 *
 * @param events 사용 기록의 호출
 * @returns 서비스마다 호출 수, 쓰기 수, 거부 수, 마지막 시각
 */
function byService(events: CredentialUsageEvent[]) {
  const out = new Map<string, { service: string; calls: number; writes: number; denied: number; last: string | null }>();
  for (const event of events) {
    const row = out.get(service(event)) ?? { service: service(event), calls: 0, writes: 0, denied: 0, last: null };
    row.calls += 1;
    if (event.access_mode === "WRITE") row.writes += 1;
    if (event.outcome === "DENIED") row.denied += 1;
    if (event.event_time && (!row.last || event.event_time > row.last)) row.last = event.event_time;
    out.set(row.service, row);
  }
  return [...out.values()].sort((a, b) => b.calls - a.calls || a.service.localeCompare(b.service));
}

/**
 * 조회가 끝나지 못한 이유 코드 (리전 발견과 리전마다 기록한 코드, 중복 제거)
 *
 * @param u 사용 기록 스냅숏
 * @returns 오류 코드 목록
 */
function failureCodes(u: Usage): string[] {
  return [...new Set([u.region_discovery_error, ...(u.coverage ?? []).map(item => item.error_code)].filter((code): code is string => Boolean(code)))];
}

/**
 * 조회 상태가 이 카드에 뜻하는 바의 문구
 *
 * 다시 조회하라는 안내는 조회를 실행할 수 있는 사람에게만 한다.
 *
 * @param u 사용 기록 스냅숏
 * @param L 문구 고르기 함수
 * @param canLookup 조회를 실행할 수 있는지
 * @returns 상태 문구, 요청대로 끝났으면 null
 */
function usageStatusText(u: Usage, L: Say, canLookup: boolean): string | null {
  if (u.refresh_job?.status === "CANCELLING") return L("수집 중지를 요청했습니다. 진행 중인 요청이 종료되기를 기다립니다.", "Stop requested. Waiting for the current request to finish.");
  if (u.refresh_job && ["QUEUED", "RUNNING"].includes(u.refresh_job.status)) {
    if (u.refresh_job.error_code && u.refresh_job.error_code !== "USAGE_PAGINATION_PENDING")
      return L(`수집이 대기 중입니다 (${u.refresh_job.error_code}).`,
        `Collection is waiting (${u.refresh_job.error_code}).`);
    return L("수집 중입니다. 이 화면을 닫아도 계속됩니다.",
      "Collecting. It continues after this panel closes.");
  }
  if (u.refresh_job && ["FAILED", "CANCELLED"].includes(u.refresh_job.status))
    return L(`수집이 중단됐습니다${u.refresh_job.error_code ? ` (${u.refresh_job.error_code})` : ""}.`,
      `Collection stopped${u.refresh_job.error_code ? ` (${u.refresh_job.error_code})` : ""}.`);
  switch (u.collection_status) {
    case "NOT_COLLECTED": return canLookup
      ? L("아직 조회하지 않았습니다. 조회하면 최근 90일 CloudTrail 관리 이벤트와 IAM 마지막 사용 기록을 읽습니다.",
        "Not looked up yet. A lookup reads the last 90 days of CloudTrail management events and IAM's last-used record.")
      : L("아직 조회하지 않았습니다.", "Not looked up yet.");
    case "ACCOUNT_UNVERIFIED": return L("이 기록은 키를 가진 계정을 확인하기 전에 모았습니다.", "This record was gathered before the account holding the key was confirmed.")
      + (canLookup ? L(" 다시 조회하면 그 계정에서 새로 모읍니다.", " Looking it up again gathers it from that account.") : "");
    case "PARTIAL": {
      const parts = [L(`리전 ${u.regions_discovered}곳 중 ${u.regions_complete}곳을 다 읽었습니다`, `${u.regions_complete} of ${u.regions_discovered} Regions were read in full`)];
      if (u.region_discovery_status === "FALLBACK") parts.push(L("켜 둔 리전 목록을 읽지 못해 기본 리전을 읽었습니다", "the enabled Regions could not be listed, so the default ones were read"));
      if (u.region_discovery_status === "CAPPED") parts.push(L(`켜 둔 리전 가운데 ${u.regions_discovered}곳까지만 읽었습니다`, `only ${u.regions_discovered} of the enabled Regions were read`));
      if (u.regions_failed) parts.push(L(`${u.regions_failed}곳은 읽지 못했습니다`, `${u.regions_failed} could not be read`));
      const codes = failureCodes(u);
      if (u.regions_capped) {
        const limit = u.events_per_region ?? 100; // 한도를 올리기 전에 저장한 스냅숏
        if (codes.includes("TIME_LIMIT_REACHED")) {
          parts.push(L("수집 시작 후 6시간이 지나 중단했습니다", "Collection stopped six hours after it began"));
        } else if (codes.includes("REQUEST_LIMIT_REACHED")) {
          parts.push(L(`조회 예산 ${u.request_limit}회에 도달했습니다`, `The ${u.request_limit}-request budget was reached`));
        } else if (codes.includes("BYTE_LIMIT_REACHED") || codes.includes("PAGE_LIMIT_REACHED")) {
          parts.push(L(`${u.regions_capped}곳은 페이지 또는 저장 크기 한도에 도달했습니다`,
            `${u.regions_capped} reached the page or saved-size limit`));
        } else parts.push(L(`${u.regions_capped}곳은 리전마다 호출 ${limit}건까지만 담았습니다`,
          `${u.regions_capped} ${u.regions_capped === 1 ? "holds" : "hold"} only ${u.regions_capped === 1 ? "its" : "their"} first ${limit} calls`));
      }
      if (codes.length) parts.push(L(`사유: ${codes.join(", ")}`, `Reasons: ${codes.join(", ")}`));
      return `${parts.join(" · ")}.`;
    }
    case "FAILED": {
      const codes = failureCodes(u);
      return L("조회하지 못했습니다", "The lookup did not finish") + (codes.length ? ` (${codes.join(", ")})` : "")
        + (canLookup ? L(". 다시 조회해 보세요.", ". Look it up again.") : ".");
    }
    default: return null;
  }
}

/**
 * 조회가 본 것: 스냅숏만으로 그린다 (스냅숏은 카드가 읽는다)
 *
 * @param u 사용 기록 스냅숏
 * @param canLookup 조회를 실행할 수 있는지 (다시 조회 안내에 쓴다)
 */
function storedCalls(events: CredentialUsageEvent[], onlyDenied: boolean, page: number, size = 20) {
  const filtered = onlyDenied ? events.filter(event => event.outcome === "DENIED") : events;
  const pages = Math.max(1, Math.ceil(filtered.length / size));
  const current = Math.min(page, pages - 1);
  const latest = filtered.slice(current * size, (current + 1) * size);
  return { filtered, current, pages, latest };
}

function UsageBody({ u, canLookup }: { u: Usage; canLookup: boolean }) {
  const L = useL();
  const locale = useLocale();
  const status = usageStatusText(u, L, canLookup);
  // 셀 것이 없으면 수를 보이지 않는다: 실패한 조회, 또는 호출이 없는 미확인 기록
  const failed = u.collection_status === "FAILED" || (u.collection_status === "ACCOUNT_UNVERIFIED" && !u.events.length);
  const services = u.summary ? Object.values(u.summary.services).sort((a, b) => b.calls - a.calls || a.service.localeCompare(b.service)) : byService(u.events);
  const total = u.summary?.events ?? u.events.length;
  const [eventPage, setEventPage] = useState(0);
  const [eventPageSize, setEventPageSize] = useState(25);
  const [onlyDenied, setOnlyDenied] = useState(false);
  const { filtered, current: shownPage, pages, latest } = storedCalls(u.events, onlyDenied, eventPage, eventPageSize);
  const start = shownPage * eventPageSize;
  const denied = u.summary?.denied ?? u.events.filter(event => event.outcome === "DENIED").length;
  const observed = u.techniques?.observed ?? [];
  return <>
    {status ? u.collection_status === "NOT_COLLECTED" ? <p className="ig-sub">{status}</p>
      : u.collection_status === "PARTIAL" && !["QUEUED", "RUNNING", "CANCELLING"].includes(u.refresh_job?.status ?? "") ? <details className="usage-status">
        <summary>
          <StateChip tone="warn">{L("부분 수집", "Partial collection")}</StateChip>
          <span className="usage-status-counts">
            <span>{L(`리전 완료 ${u.regions_complete}/${u.regions_discovered}`, `Regions complete ${u.regions_complete}/${u.regions_discovered}`)}</span>
            {u.regions_failed ? <span>{L(`조회 실패 ${u.regions_failed}`, `${u.regions_failed} failed`)}</span> : null}
            {u.regions_capped ? <span>{L(`한도 도달 ${u.regions_capped}`, `${u.regions_capped} capped`)}</span> : null}
          </span>
          <span className="usage-status-toggle">{L("상세 사유", "Details")}<Ic name="down" size={14} /></span>
        </summary>
        <p>{status}</p>
      </details> : <Banner tone="warn" icon="alert">{status}</Banner> : null}
    {u.collection_status !== "NOT_COLLECTED" ? <Facts>
      <Fact label={L("조회 기간", "Window")}>{u.window_start && u.window_end ? `${fmtDT(u.window_start, locale)} ~ ${fmtDT(u.window_end, locale)}` : "—"}</Fact>
      <Fact label={L("읽은 리전", "Regions read")}>{`${u.regions_complete}/${u.regions_discovered}`}</Fact>
      <Fact label={L("관측된 호출", "Calls observed")}>{failed && !total ? "—" : L(`${groupNum(total)}건${denied ? ` · 거부 ${groupNum(denied)}건` : ""}`, `${groupNum(total)}${denied ? ` · ${groupNum(denied)} denied` : ""}`)}</Fact>
    </Facts> : null}
    {services.length ? <div className="usage-block">
      <h4 className="usage-head">{L("서비스별 호출", "Calls by service")}</h4>
      <ul className="pill-wrap usage-services">{services.map(row => <li className="tag" key={row.service}>
        {row.service} · {L(`${groupNum(row.calls)}건`, groupNum(row.calls))}{row.writes ? L(` · 쓰기 ${groupNum(row.writes)}`, ` · ${groupNum(row.writes)} write`) : ""}{row.denied ? L(` · 거부 ${groupNum(row.denied)}`, ` · ${groupNum(row.denied)} denied`) : ""}
        {row.last ? L(` · 마지막 ${fmtDT(row.last, locale)}`, ` · last ${fmtDT(row.last, locale)}`) : ""}</li>)}</ul>
    </div> : null}
    {observed.length ? <div className="usage-block">
      <h4 className="usage-head">{L("호출 기법", "Call techniques")}</h4>
      <ul className="pill-wrap usage-services">{observed.map(item => <li className="tag" key={item.technique_id}>{item.technique_name} · {L(`${groupNum(item.events)}건`, groupNum(item.events))}
        <span className="subtle"> ({item.technique_id})</span></li>)}</ul>
    </div> : null}
    {u.events.length ? <label className="check-line"><input type="checkbox" checked={onlyDenied}
      onChange={event => { setOnlyDenied(event.target.checked); setEventPage(0); }} />{L("거부만", "Denied only")}</label> : null}
    {onlyDenied && !latest.length ? <p>{L("거부된 호출이 없습니다.", "No denied calls.")}</p> : null}
    {latest.length ? <div className="usage-block">
      <h4 className="usage-head">{L(`수집된 호출 · ${start + 1}–${start + latest.length} / ${filtered.length}`, `Collected calls · ${start + 1}–${start + latest.length} / ${filtered.length}`)}</h4>
      <div className="sub-scroll"><table className="sub-tbl">
        <thead><tr><th>{L("시각", "Time")}</th><th>{L("서비스", "Service")}</th><th>{L("동작", "Action")}</th><th>{L("리전", "Region")}</th><th>{L("출처", "Source")}</th><th>{L("결과", "Result")}</th></tr></thead>
        <tbody>{latest.map((event, index) => <tr key={event.event_id || `${event.event_time}-${event.event_name}-${index}`}>
          <td className="num nowrap" data-label={L("시각", "Time")}>{fmtDT(event.event_time, locale)}</td>
          <td className="nowrap" data-label={L("서비스", "Service")}>{service(event)}</td>
          <td data-label={L("동작", "Action")}><code className="mono cell-wrap">{event.event_name}</code>{event.access_mode === "WRITE" ? <> <span className="vis vis-org small">{L("쓰기", "Write")}</span></> : null}</td>
          <td className="nowrap" data-label={L("리전", "Region")}>{event.region}</td>
          <td className="nowrap" data-label={L("출처", "Source")}>{event.source_address ? <span className="mono">{sourceLabel(event.source_address, event.source_address_kind, L)}</span> : <span className="subtle">—</span>}</td>
          <td className="nowrap" data-label={L("결과", "Result")}>{event.outcome === "DENIED" ? <span className="tone-warn">{L("거부", "Denied")}</span>
            : event.outcome === "SUCCEEDED" ? L("성공", "Succeeded") : <span className="subtle">—</span>}</td>
        </tr>)}</tbody>
      </table></div>
      {filtered.length > 25 ? <Pager page={shownPage} pages={pages} size={eventPageSize} total={filtered.length}
        onPage={setEventPage} onSize={size => { setEventPageSize(size); setEventPage(0); }} /> : null}
      {total > u.events.length ? <p className="meta">{L(`이 응답에서 호출 세부 기록 ${u.events.length}건을 확인할 수 있습니다.`,
        `Details for ${u.events.length} calls are available in this response.`)}</p> : null}
    </div> : u.collection_status === "COMPLETE" ? <p className="ig-sub">{L("조회 기간의 관리 이벤트에 이 키로 한 호출이 없습니다.", "No management event in the window was made with this key.")}</p> : null}
  </>;
}

/**
 * 사용 기록 카드: 스냅숏을 5초마다 다시 읽고, 조회를 백그라운드로 접수하거나 진행 중인 수집을 멈춘다
 *
 * 새 근거(IAM 정책·잠재 권한 평가·수집 상태)가 생기면 콘솔의 다른 화면도 다시 읽게 한다.
 *
 * @param c 자격증명 행 (발견한 AWS 액세스 키가 아니면 그리지 않는다)
 * @param canLookup 조회를 실행할 수 있는지
 * @param principal 검증이 알려 준 주체 (상세를 읽기 전에는 undefined)
 */
export function UsageCard({ c, canLookup, principal }: { c: CredentialRecord; canLookup: boolean; principal?: string | null }) {
  const L = useL();
  const locale = useLocale();
  const toast = useToast();
  const saved = useSaved();
  const view = useApi<Usage>(usageLookup(c) ? `credentials/${c.credential_id}/usage` : null, { every: POLL_FAST_MS });
  const [busy, setBusy] = useState(false);
  const [stopRequested, setStopRequested] = useState<string | null>(null);
  const u = view.data;
  const evidenceRevision = JSON.stringify([c.credential_id, u?.identity_policies?.collected_at,
    u?.potential_access?.evaluated_at, u?.refresh_job?.status]);
  const seenEvidence = useRef<string | null>(null);
  useEffect(() => {
    if (!u) return;
    if (seenEvidence.current !== null && seenEvidence.current !== evidenceRevision) saved();
    seenEvidence.current = evidenceRevision;
  }, [evidenceRevision, saved, u]);
  if (!usageLookup(c)) return null;
  const blocked = needsPrincipal(c, principal);
  // 세션 키의 주체는 상세를 읽어야 알 수 있다(그 전에는 undefined). 그동안에는 안내를 보이지 않는다
  const pending = blocked && principal === undefined;
  const lookup = async () => {
    setBusy(true);
    try {
      await send(`credentials/${c.credential_id}/usage/refresh?background=true`, "POST", {});
      saved();  // 스냅숏과 자격증명의 마지막 사용을 다시 읽는다
      toast(L("사용 기록 수집을 접수했습니다", "Usage collection queued"));
    } catch (reason) { toast(reasonText(reason, L), "bad"); } finally { setBusy(false); }
  };
  const running = Boolean(u?.refresh_job && ["QUEUED", "RUNNING", "CANCELLING"].includes(u.refresh_job.status));
  const stopping = u?.refresh_job?.status === "CANCELLING" || (running && stopRequested === u?.refresh_job?.id);
  const stop = async () => {
    setBusy(true);
    const jobId = u!.refresh_job!.id;
    try {
      await send(`source-scan-jobs/${jobId}/cancel`, "POST", {});
      setStopRequested(jobId); view.reload(); saved();
    }
    catch (reason) { toast(reasonText(reason, L), "bad"); } finally { setBusy(false); }
  };
  return <Card level={3} headClass="wrap" title={L("사용 기록", "Usage")}
    meta={u?.collected_at ? L(`${fmtDT(u.collected_at, locale)} 조회 · AWS CloudTrail·IAM`, `Looked up ${fmtDT(u.collected_at, locale)} · AWS CloudTrail and IAM`) : L("AWS CloudTrail·IAM", "AWS CloudTrail and IAM")}
    right={canLookup && !blocked ? <button type="button" className="ghost-btn" disabled={busy || stopping}
      onClick={() => void (running ? stop() : lookup())}>
      <Ic name={running ? "stop" : "refresh"} size={15} />{busy ? L("처리 중", "Working") : stopping ? L("중지 요청 완료", "Stop requested") : running ? L("수집 중지", "Stop collection") : L("지금 조회", "Look up now")}</button> : undefined}>
    <CardBody>
      {canLookup && blocked && !pending ? <p className="ig-sub">{L("세션 키는 검증으로 발급 주체를 확인한 뒤 조회할 수 있습니다.", "A session key can be looked up once its verification names its principal.")}</p> : null}
      {view.error ? <ErrorLine onRetry={view.reload}>{reasonText(view.error, L)}</ErrorLine>
        : !u ? <Loading shape="facts" /> : <UsageBody u={u} canLookup={canLookup && !blocked} />}
    </CardBody>
  </Card>;
}

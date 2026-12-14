"use client";
import { CONNECTIONS_PATH, type ProviderConnection } from "@/console/connection-model";

/* Audit Log: 추가 전용 기록(GET audit/page)에 남은 사람·CreMore의 행위를 누가 · 언제 · 어디서 · 무엇을 · 어떻게 됐는지로 보인다.
 * SaaS·클라우드가 자기 자격증명에 대해 보고한 것은 따로 보인다(v2/coverage/events, CreMore 자신의 작업과 섞지 않는다).
 * ?tab=은 events | provider를 고르고, ?id=는 기록 하나를, ?subject=는 대상 하나의 기록을 보인다. */

import { Fragment, type ReactNode, useEffect, useState } from "react";

import { auditActionText, auditTargetLabel } from "@/components/labels";
import { type AuditRow, displayZone, offHours, outcome, whatText, whereText, whoText } from "@/console/audit-text";
import { childPart } from "./integrations/model";
import { enumLabel, useLocale } from "@/components/locale";
import { reasonText, send, useApi } from "@/console/data";
import { getDisplayTimezone, useDisplayTimezone } from "@/components/display-timezone";
import { displayDateTimeInput, downloadCsv, groupNum, parseDisplayDateTimeInput } from "@/console/text";
import { PageNavigation, usePageHistory } from "@/console/pagination";
import { Ic } from "@/console/icons";
import { Drawer, Menu, MenuItem, MenuSep, Modal, useMenu, useToast } from "@/console/layer";
import { Logo, serviceName } from "@/console/logos";
import type { ViewProps } from "@/console/shell";
import { fmtDay, fmtDT, rel, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { AreaField, Banner, Card, CardBody, EmptyRow, ErrorLine, Fact, Facts, FilterChip, ListValue, Loading, PageHead, Pager, SearchBox, Seg, SelectField, StateChip, Tabs, TextField, Tile, Tiles } from "@/console/ui";
import { api } from "@/lib/dashboard-api";
import { metadataEvents, type MetadataEvents } from "@/lib/provider-metadata";

/** GET audit/signals: 이상 징후 후보 (대량 개인정보 조회·내려받기, 거절·실패 반복, 업무시간 밖 행위) */
type SignalActor = { actor: string; actor_name: string | null; actor_email: string | null };
type Signals = {
  bulk: (SignalActor & { day: string; reads: number; rows: number })[];
  failures: (SignalActor & { count: number; first_at: string; last_at: string })[];
  off_hours: (SignalActor & { count: number; last_at: string })[];
  thresholds: { bulk_reads: number; bulk_rows: number; failures: number; work_hours: [number, number] };
};
/** GET audit/status: 보존·마지막 점검·시각 차 */
type KeepStatus = {
  retention: { policy: "KEEP"; oldest_at: string | null };
  review: { every_days: number; due_at: string | null; overdue: boolean;
    last: { id: string; at: string; actor_id: string; actor_name: string | null; since: string; until: string; result: string; findings: string; actions: string } | null };
  clock: { server_at: string; db_at: string | null; skew_ms: number | null; warn_ms: number };
};
const REVIEW_RESULT: Record<string, [string, string]> = { NO_ISSUES: ["이상 없음", "No issues"], ACTION_TAKEN: ["조치함", "Action taken"], FOLLOW_UP: ["추가 확인 필요", "Follow-up needed"] };
/**
 * 코드 글을 "_" 뒤에서 꺾이게: 좁은 원문 칸에서 "METADATA_COLLECTION_SCHEDULE|D"처럼 낱말 중간에서 꺾였다.
 * 글자는 그대로고 꺾일 자리(<wbr>)만 더한다
 *
 * @param code 작업 코드(예: 'METADATA_COLLECTION_SCHEDULED')
 */
function underscoreBreaks(code: string): ReactNode {
  return code.split("_").map((part, index, parts) => <Fragment key={index}>{part}{index < parts.length - 1 ? <>_<wbr /></> : null}</Fragment>);
}

/** 결과 필터: 요청 행의 결과 종류 → 작업 코드 */
const RESULTS: Record<string, { codes: string[]; name: [string, string] }> = {
  ok: { codes: ["API_REQUEST_SUCCEEDED", "API_REQUEST_ACCEPTED"], name: ["성공", "Succeeded"] },
  denied: { codes: ["API_REQUEST_DENIED"], name: ["거절", "Denied"] },
  failed: { codes: ["API_REQUEST_FAILED"], name: ["실패", "Failed"] },
  open: { codes: ["API_REQUEST_STARTED"], name: ["결과 기록 없음", "No result recorded"] },
};

type Tab = "events" | "provider";
type Key = "action" | "actor" | "target";
const KEYS: Key[] = ["action", "actor", "target"];
type AuditPage = { items: AuditRow[]; next_cursor: string | null };
type ActorGroup = NonNullable<AuditRow["actor_group"]>;
type Facets = Record<Key, Record<string, number>> & { total: number; people?: number; actor_groups: Record<string, ActorGroup | null> };
/** 이상 징후 표가 처음에 보이는 줄 수(나머지는 "모두 보기") — 표가 아래 감사 기록을 밀어내지 않게 */
const SIGNAL_ROWS = 5;

/** 목록과 같은 시간대에서 시작일 자정부터 종료일 다음 날 자정 직전까지 조회한다. */
function dayBoundary(value: string, end: boolean) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return null;
  const day = new Date(value + "T00:00:00Z");
  if (!Number.isFinite(day.getTime()) || day.toISOString().slice(0, 10) !== value) return null;
  if (end) day.setUTCDate(day.getUTCDate() + 1);
  return parseDisplayDateTimeInput(day.toISOString().slice(0, 10) + "T00:00", getDisplayTimezone());
}

function zoneLabel() {
  const zone = displayZone();
  return zone === "Asia/Seoul" ? "KST" : zone;
}

function AuditTime({ value }: { value: string }) {
  const stamp = displayDateTimeInput(value, getDisplayTimezone());
  if (!stamp) return <>—</>;
  const seconds = String(new Date(value).getUTCSeconds()).padStart(2, "0");
  return <time className="audit-time" dateTime={value} data-zone={zoneLabel()} data-tip={value}>
    <span>{stamp.slice(0, 10).replaceAll("-", ".")}</span> <strong>{stamp.slice(11)}:{seconds}</strong>
  </time>;
}

/**
 * 내려받기 사유를 API가 받는 한 줄로 만듦 (메모에는 줄바꿈을 남기지 않는다)
 *
 * @param text 입력한 이유
 * @returns 연속 공백을 하나로 줄이고 앞뒤 공백을 지운 문자열
 * @example oneLine(' a\n b ') // 'a b'
 */
function oneLine(text: string) {
  return text.replace(/\s+/g, " ").trim();
}

/** 수행자 이름: 기계 신원은 종류(수집기 등), CreMore 프로세스는 이름으로(scanner, 오탐 정책 등), 그 밖에는 콘솔의 표시 이름 */
function who(actor: string, locale: "ko" | "en", L: Say) {
  return whoText({ actor_id: actor }, locale, L);
}

/** 상세 원문의 요청: 메서드와 서버 경로 */
function requestText(row: AuditRow) {
  return row.activity ? `${row.activity.method} ${row.activity.route}` : "";
}

/**
 * Audit Log 화면: CreMore 기록, SaaS 이벤트 두 탭
 *
 * @param route 현재 주소의 화면과 쿼리 매개변수 (탭·필터를 주소에서 읽는다)
 * @param setParams 주소의 쿼리 매개변수를 바꾸는 함수 (고른 탭·필터를 주소에 남긴다)
 */
/** 감사 상세 요청 대상(경로 변수 — activity_audit_middleware.py)의 칸 이름 */
const TARGET_PARAM: Record<string, [string, string]> = {
  connection_id: ["연결 ID", "Connection ID"], finding_id: ["탐지 ID", "Finding ID"], run_id: ["실행 ID", "Run ID"],
  credential_id: ["자격증명 ID", "Credential ID"], account_id: ["계정 ID", "Account ID"], job_id: ["작업 ID", "Job ID"], hook_id: ["알림 수신 ID", "Hook ID"],
  task_id: ["할 일 ID", "Task ID"], profile_id: ["프로필 ID", "Profile ID"], binding_id: ["연결 묶음 ID", "Binding ID"],
  rule_id: ["룰 ID", "Rule ID"], action_id: ["조치 ID", "Action ID"],
  event_id: ["이벤트 ID", "Event ID"], draft_id: ["초안 ID", "Draft ID"], review_id: ["검토 ID", "Review ID"], session_id: ["세션 ID", "Session ID"],
};

export function Audit({ route, setParams }: ViewProps) {
  const L = useL();
  const locale = useLocale();
  useDisplayTimezone();
  const p = route.params;
  const group = p.get("actor_group");
  const actorGroup = group === "operator" || group === "system" ? group : null;
  const tab: Tab = p.get("tab") === "provider" ? "provider" : "events";
  const start = p.get("from") ?? "", end = p.get("to") ?? "";
  const subject = p.get("subject");
  const dates = new URLSearchParams();
  const since = dayBoundary(start, false), until = dayBoundary(end, true);
  if (since) dates.set("since", since);
  if (until) dates.set("until", until);
  const facets = useApi<Facets>("audit/facets?" + dates, { every: 0 });
  const signals = useApi<Signals>(`audit/signals?${dates}&zone=${encodeURIComponent(displayZone())}`, { every: 0 });
  const keep = useApi<KeepStatus>("audit/status", { every: 0 });
  const [modal, setModal] = useState<"review" | "export" | null>(null);
  const filters = Object.fromEntries(KEYS.map(key => [key, (p.get(`f.${key}`) ?? "").split(",").filter(Boolean)])) as Record<Key, string[]>;
  const q = p.get("q") ?? "", selected = p.get("id");
  const nameOf = (key: Key, value: string) => {
    if (key === "action") return auditActionText(value, locale).label;
    if (key === "target") return auditTargetLabel(value, locale);
    const row = all.find(item => item.actor_id === value && (item.actor_name || item.actor_email));
    return row ? [whoText(row, locale, L), row.actor_email !== row.actor_name ? row.actor_email : null].filter(Boolean).join(" · ") : who(value, locale, L);
  };
  const params = new URLSearchParams(dates);
  if (subject) params.set("subject", subject);
  if (actorGroup) params.set("actor_group", actorGroup);
  const needle = q.trim().toLowerCase();
  if (needle) params.set("q", q);
  for (const key of KEYS) {
    for (const value of filters[key]) params.append(key, value);
    if (needle && facets.data) for (const value of Object.keys(facets.data[key])) {
      // id·프로필은 서버에서 찾는다. 번역한 종류·시스템 수행자 이름만 원래 코드로 연결한다.
      const label = key === "actor" ? who(value, locale, L) : nameOf(key, value);
      if (label !== value && label.toLowerCase().includes(needle)) params.append("alias", key + ":" + value);
    }
  }
  const path = "audit/page?" + params;
  const history = usePageHistory<string | null>(path, null);
  const rows = useApi<AuditPage>(path + (history.position ? "&cursor=" + encodeURIComponent(history.position) : ""), { every: 0 });
  const all = rows.data?.items ?? [];
  const here = all.find(row => row.id === selected);
  const single = useApi<AuditPage>(selected && !here ? "audit/page?record_id=" + encodeURIComponent(selected) : null, { every: 0 });
  const menu = useMenu();
  const [menuKey, setMenuKey] = useState<Key>("action");

  const title = L("감사 기록", "Audit log");
  const kinds = <Tabs className="section-tabs" value={tab} label={L("기록 종류", "Record kind")} onChange={next => setParams({ tab: next === "events" ? null : next, id: null })}
    items={[{ id: "events" as const, label: L("CreMore 기록", "CreMore records"), count: facets.data?.total },
      { id: "provider" as const, label: L("SaaS·클라우드 이벤트", "Provider events") }]} />;

  const shown = all;
  const set = setParams;
  const toggle = (key: Key, value: string) => {
    const next = filters[key].includes(value) ? filters[key].filter(item => item !== value) : [...filters[key], value];
    set({ [`f.${key}`]: next.length ? next.join(",") : null });
  };
  const counts = facets.error ? null : facets.data;
  const menuValues = (key: Key) => Object.entries(counts?.[key] ?? {})
    .filter(([value]) => key !== "actor" || !actorGroup || counts?.actor_groups?.[value] === actorGroup)
    .sort((a, b) => b[1] - a[1]);
  const offered = KEYS.filter(key => filters[key].length || menuValues(key).length > 1);
  const responses = counts ? counts.target.finding ?? 0 : "—";
  const showSummary = (target: string | null) => set({ tab: null, id: null, actor_group: null, q: null,
    "f.action": null, "f.actor": null, "f.target": target, subject: null, subject_name: null });
  const open = here ?? single.data?.items[0];
  const keyName = (key: Key) => ({ action: L("작업", "Action"), actor: L("수행자", "Actor"), target: L("대상", "Target") }[key]);
  const resultOn = Object.keys(RESULTS).filter(key => RESULTS[key].codes.every(code => filters.action.includes(code)));
  const toggleResult = (key: string) => {
    const codes = RESULTS[key].codes, on = resultOn.includes(key);
    const next = on ? filters.action.filter(code => !codes.includes(code)) : [...new Set([...filters.action, ...codes])];
    set({ "f.action": next.length ? next.join(",") : null });
  };
  const [resultMenu, setResultMenu] = useState(false);
  const watchActor = (actor: string, extra: Record<string, string | null> = {}) => set({ tab: null, id: null, actor_group: null, "f.actor": actor, ...extra });
  const zoneHours = signals.data?.thresholds.work_hours ?? [8, 20];
  const signalCount = signals.data ? signals.data.bulk.length + signals.data.failures.length + signals.data.off_hours.length : 0;
  const signalName = (row: SignalActor) => whoText({ actor_id: row.actor, actor_name: row.actor_name, actor_email: row.actor_email }, locale, L);
  const [allSignals, setAllSignals] = useState(false);
  const limits = signals.data?.thresholds;
  const denials = { "f.action": [...RESULTS.denied.codes, ...RESULTS.failed.codes].join(",") };
  const signalRow = (key: string, chip: ReactNode, row: SignalActor, detail: string, extra: Record<string, string> = {}) =>
    <tr key={key} tabIndex={0} onClick={() => watchActor(row.actor, extra)} onKeyDown={event => { if (event.key === "Enter") watchActor(row.actor, extra); }}>
      <td>{chip}</td><td>{signalName(row)}</td><td>{detail}</td></tr>;
  // 종류마다 무엇을 셌는지는 칩의 마우스 설명(기준값은 서버가 준 그대로)
  const signalRows = signals.data && limits ? [
    ...signals.data.bulk.map(row => signalRow(`bulk:${row.actor}:${row.day}`,
      <StateChip tone="warn" tip={L(`하루에 개인정보 목록을 ${limits.bulk_reads}번 이상 보거나 내려받았거나, 본 사람이 모두 ${limits.bulk_rows}명 이상입니다.`,
        `Viewed or downloaded personal-data lists ${limits.bulk_reads} or more times in a day, or saw ${limits.bulk_rows} or more people.`)}>{L("대량 조회·내려받기", "Bulk viewing")}</StateChip>,
      row, L(`${fmtDay(row.day.slice(0, 10), locale)} · 개인정보 조회 ${row.reads.toLocaleString("ko-KR")}번 · 본 사람 ${row.rows.toLocaleString("ko-KR")}명`,
        `${fmtDay(row.day.slice(0, 10), locale)} · ${row.reads.toLocaleString("en-US")} personal-data views · ${row.rows.toLocaleString("en-US")} people seen`))),
    ...signals.data.failures.map(row => signalRow(`fail:${row.actor}`,
      <StateChip tone="bad" tip={L(`이 기간에 거절·실패가 ${limits.failures}번 이상입니다.`, `${limits.failures} or more denials or failures in this period.`)}>{L("거절·실패 반복", "Repeated denials")}</StateChip>,
      row, L(`${row.count.toLocaleString("en-US")}번 · 마지막 ${rel(row.last_at, locale)}`, `${row.count.toLocaleString("en-US")} times · last ${rel(row.last_at, locale)}`), denials)),
    ...signals.data.off_hours.map(row => signalRow(`late:${row.actor}`,
      <StateChip tone="warn" tip={L(`평일 ${limits.work_hours[0]}~${limits.work_hours[1]}시 밖이나 주말에 한 작업입니다.`, `Activity outside ${limits.work_hours[0]}:00–${limits.work_hours[1]}:00 on weekdays, or at weekends.`)}>{L("업무시간 외", "Outside work hours")}</StateChip>,
      row, L(`${row.count.toLocaleString("en-US")}번 · 마지막 ${rel(row.last_at, locale)}`, `${row.count.toLocaleString("en-US")} times · last ${rel(row.last_at, locale)}`))),
  ] : [];

  return <>
    <PageHead title={title} />
    <Tiles className="sk-summary">
      {/* 아래 띠는 무엇을 센 수인지 짧게 — SaaS 이벤트 탭에서도 CreMore 기록의 수임을 알 수 있게 */}
      <Tile icon="list" tone="blue" label={L("기록", "Records")} value={counts?.total ?? "—"} sub={L("CreMore 기록", "CreMore records")} onClick={() => showSummary(null)} />
      <Tile icon="checkList" tone="amber" label={L("탐지 대응", "Finding actions")} value={responses}
        onClick={() => showSummary("finding")} tip={L("탐지 건에 남은 처리 기록 수입니다. 태그·담당 지정·오탐·예외 한 번이 1건이고, CreMore의 자동 갱신도 셉니다.",
          "Records left on findings: each tag, assignment, false positive or exception counts once, plus CreMore's automatic updates.")}
        sub={L("탐지 건 처리 기록", "Records on findings")} />
    </Tiles>
    {kinds}

    {tab !== "provider" && keep.data ? <Card title={L("점검·보존", "Review and retention")} className="list-card"
      right={<div className="md-actions">
        {true ? <button type="button" className="primary-btn" onClick={() => setModal("review")}><Ic name="checkCircle" size={15} />{L("점검 기록", "Record a review")}</button> : null}
        <button type="button" className="ghost-btn" onClick={() => setModal("export")}><Ic name="download" size={15} />{L("내려받기", "Download")}</button></div>}>
      <CardBody><Facts>
        <Fact label={L("마지막 점검", "Last review")}>{keep.data.review.last
          ? <>{rel(keep.data.review.last.at, locale)} · {keep.data.review.last.actor_name ?? who(keep.data.review.last.actor_id, locale, L)} · {L(...(REVIEW_RESULT[keep.data.review.last.result] ?? [keep.data.review.last.result, keep.data.review.last.result]))}</>
          : L("기록 없음", "None recorded")}</Fact>
        <Fact label={L("다음 점검", "Next review")}>{keep.data.review.overdue ? <StateChip tone="warn">{keep.data.review.due_at ? L(`${fmtDT(keep.data.review.due_at, locale)} 지남`, `Overdue since ${fmtDT(keep.data.review.due_at, locale)}`) : L("점검 필요", "Review needed")}</StateChip>
          : fmtDT(keep.data.review.due_at, locale)}<span className="subtle"> · {L(`${keep.data.review.every_days}일마다`, `every ${keep.data.review.every_days} days`)}</span></Fact>
        <Fact label={L("보존", "Retention")}>{L("지우지 않음", "Kept, never deleted")}{keep.data.retention.oldest_at ? <span className="subtle"> · {L(`${fmtDT(keep.data.retention.oldest_at, locale)}부터`, `since ${fmtDT(keep.data.retention.oldest_at, locale)}`)}</span> : null}</Fact>
        <Fact label={L("시각", "Clock")}>{keep.data.clock.skew_ms == null ? "—" : keep.data.clock.skew_ms > keep.data.clock.warn_ms
          ? <StateChip tone="warn">{L(`서버와 DB ${(keep.data.clock.skew_ms / 1000).toFixed(1)}초 차이`, `Server and database ${(keep.data.clock.skew_ms / 1000).toFixed(1)} s apart`)}</StateChip>
          : L("서버와 DB 시각 맞음", "Server and database agree")}
          {Math.abs(Date.parse(keep.data.clock.server_at) - Date.now()) > 60_000 ? <span className="subtle"> · {L("이 PC 시각과 1분 넘게 다름", "More than a minute off this PC")}</span> : null}</Fact>
      </Facts></CardBody>
    </Card> : null}
    {tab !== "provider" && signalCount ? <Card title={L("이상 징후", "Unusual activity")} className="list-card"
      meta={L(`${groupNum(signalCount)}건`, groupNum(signalCount))}>
      <div className="table-wrap"><table className="tbl">
        <thead><tr><th>{L("종류", "Kind")}</th><th>{L("수행자", "Actor")}</th><th>{L("내용", "Detail")}</th></tr></thead>
        <tbody>
          {signalRows.slice(0, allSignals ? undefined : SIGNAL_ROWS)}
        </tbody>
      </table></div>
      {signalRows.length > SIGNAL_ROWS ? <p className="meta list-more"><button type="button" className="link-btn" aria-expanded={allSignals} onClick={() => setAllSignals(!allSignals)}>
        {allSignals ? L("접기", "Show less") : L(`모두 보기 (${signalRows.length})`, `Show all (${signalRows.length})`)}</button></p> : null}
    </Card> : null}
    {tab === "provider" ? <ProviderEvents params={p} set={setParams} />
      : <Card className="list-card audit-log">
      {/* 표도 못 읽었으면 표 안 한 줄만, 필터 선택지만 못 읽었으면 무엇을 못 읽었는지 — 같은 "찾을 수 없습니다"가 위·표 안 두 번 떴다 */}
      {facets.error && !rows.error ? <ErrorLine onRetry={facets.reload}>{L("필터 선택지를 불러오지 못했습니다", "Could not load the filter options")} · {reasonText(facets.error, L)}</ErrorLine> : null}
      <div className="list-tools">
        <SearchBox id="audit-search" value={q} onChange={value => set({ q: value || null })} label={L("기록 검색", "Search records")}
          placeholder={L("작업·수행자·대상·메모로 검색", "Search by action, actor, target or note")} />
        <label className="audit-date">{L("시작일", "From")}<input type="date" value={start} max={end || undefined} onChange={event => set({ from: event.target.value || null })} /></label>
        <label className="audit-date">{L("종료일", "Through")}<input type="date" value={end} min={start || undefined} onChange={event => set({ to: event.target.value || null })} /></label>
      </div>
      <div className="chips-row audit-filters">
        <Seg<ActorGroup | "all"> className="setting-options audit-groups" label={L("수행 주체", "Actor type")} value={actorGroup ?? "all"}
          options={[{ id: "all", label: L("전체", "All") }, { id: "operator", label: L("보안 담당자", "Security operator") },
            { id: "system", label: L("시스템", "System") }]}
          onChange={next => {
            if (next !== (actorGroup ?? "all")) set({ actor_group: next === "all" ? null : next, "f.actor": null, id: null });
          }} />
        <FilterChip icon="activity" label={L("결과", "Result")} count={resultOn.length}
          onOpen={anchor => { setResultMenu(true); setMenuKey("action"); menu.open(anchor); }}
          onClear={() => set({ "f.action": filters.action.filter(code => !Object.values(RESULTS).some(r => r.codes.includes(code))).join(",") || null })} />
        {offered.map(key => {
          const n = filters[key].length;
          return <FilterChip key={key} icon={key === "action" ? "checkCircle" : key === "actor" ? "users" : "grid"} label={keyName(key)} count={n}
            onOpen={anchor => { setResultMenu(false); setMenuKey(key); menu.open(anchor); }} onClear={() => set({ [`f.${key}`]: null })} />;
        })}
      </div>
      {subject ? <div className="applied"><span className="applied-chip"><span className="wrap-t">{L("대상: ", "Target: ")}{p.get("subject_name") || subject}</span>
        <button type="button" onClick={() => set({ subject: null, subject_name: null })} aria-label={L("대상 지우기", "Clear target")}><Ic name="close" size={13} /></button></span></div> : null}
      {q ? <div className="applied"><span className="applied-chip"><span className="wrap-t">{L("검색: ", "Search: ")}{q}</span>
        <button type="button" onClick={() => set({ q: null })} aria-label={L("검색 지우기", "Clear search")}><Ic name="close" size={13} /></button></span></div> : null}
      <div className="table-wrap"><table className="tbl audit-table">
        <thead><tr><th>{L("시각", "Time")} <span className="audit-zone">{zoneLabel()}</span></th><th>{L("수행자", "Actor")}</th><th>{L("출처", "Source")}</th>
          <th>{L("작업", "Action")}</th><th>{L("결과", "Result")}</th></tr></thead>
        <tbody>
          {rows.error ? <EmptyRow colSpan={5}><ErrorLine onRetry={rows.reload}>{reasonText(rows.error, L)}</ErrorLine></EmptyRow>
            : !rows.data ? <EmptyRow colSpan={5}><Loading /></EmptyRow> : shown.length ? shown.map(row => <tr key={row.id} tabIndex={0} aria-selected={selected === row.id} onClick={() => set({ id: row.id })}
            onKeyDown={event => { if (event.key === "Enter") set({ id: row.id }); }}>
            <td><AuditTime value={row.created_at} />
              {offHours(row, zoneHours) ? <span className="audit-off" role="img" aria-label={L("업무시간 외", "Outside work hours")} data-tip={L("업무시간 외", "Outside work hours")}><Ic name="moon" size={13} /></span> : null}</td>
            <td><div className="audit-actor">
              <span className={`audit-avatar ${row.actor_group ?? ""}`} role="img"
                aria-label={row.actor_group === "operator" ? L("보안 담당자", "Security operator") : row.actor_group === "system" ? L("시스템", "System") : L("미확인", "Unknown")}>
                <Ic name={row.actor_group === "operator" ? "user" : row.actor_group === "system" ? "server" : "userQ"} size={15} />
              </span>
              <ListValue detail={row.actor_email !== whoText(row, locale, L) ? row.actor_email : undefined}>{whoText(row, locale, L)}</ListValue>
            </div></td>
            <td className="audit-source">{whereText(row, L)}</td>
            <td><ListValue className="cred-name" detail={row.recovered_from_connection ? L("저장된 연결 기록", "Saved connection record") : undefined}>
              {whatText(row, locale, L)}</ListValue></td>
            {/* 결과 열은 모두 색 점 + 글자 한 모양(초록 "성공" 칩과 맨 글자 "기록 완료"가 섞였다 — 상태 없는 줄은 회색 점) */}
            <td>{(() => { const out = outcome(row, locale, L); return <StateChip tone={out.tone}>{out.text}</StateChip>; })()}</td>
          </tr>) : <EmptyRow colSpan={5}>{counts?.total === 0 ? L("아직 기록이 없습니다.", "Nothing has been recorded yet.") : L("조건에 맞는 기록이 없습니다.", "No records match.")}</EmptyRow>}
        </tbody>
      </table></div>
      <PageNavigation label={L("CreMore 기록", "CreMore records")} {...history} loading={rows.loading} hasNext={!!rows.data?.next_cursor}
        next={() => { if (rows.data?.next_cursor) history.next(rows.data.next_cursor); }} />
    </Card>}
    {modal === "review" ? <ReviewModal onClose={() => setModal(null)} onDone={() => { setModal(null); keep.reload(); rows.reload(); }} /> : null}
    {modal === "export" ? <ExportModal filters={filters} actorGroup={actorGroup} since={since} until={until} subject={subject} onClose={() => setModal(null)} /> : null}
    {menu.anchor && resultMenu ? <Menu anchor={menu.anchor} onClose={menu.close} restore={menu.opener} label={L("결과", "Result")}>
      {Object.entries(RESULTS).map(([key, value]) => <MenuItem key={key} checked={resultOn.includes(key)} onSelect={() => toggleResult(key)}>{L(...value.name)}</MenuItem>)}
    </Menu> : menu.anchor ? <Menu anchor={menu.anchor} onClose={menu.close} restore={menu.opener} label={keyName(menuKey)}>
      {menuValues(menuKey).map(([value, count]) => <MenuItem key={value} checked={filters[menuKey].includes(value)}
        end={<span className="num">{groupNum(count)}</span>} onSelect={() => toggle(menuKey, value)}>{nameOf(menuKey, value)}</MenuItem>)}
      {filters[menuKey].length ? <><MenuSep /><MenuItem className="pri" onSelect={() => { set({ [`f.${menuKey}`]: null }); menu.close(); }}>{L("선택 해제", "Clear selection")}</MenuItem></> : null}
    </Menu> : null}

    {open && tab === "events" ? <RecordDrawer row={open} onClose={() => set({ id: null })}
        onSubject={(id, name) => set({ id: null, subject: id, subject_name: name })} /> : null}
  </>;
}

// 결과 칸의 처리 상태 칩: 자격증명 목록 처리 상태 칸과 같은 점 색. 그 밖의 상태(미해결·연결 상태 등)는 글자만
const RESULT_TONE: Record<string, string> = { IGNORED: "st-ignored", FALSE_POSITIVE: "st-fp", RESOLVED: "st-done" };

/**
 * 감사 기록 하나의 상세 서랍
 *
 * 기본 정보(대상·결과·수행자·시각·출처를 이름·값 한 줄씩, 대상 이름을 맨 위에) → 사유·메모 → 원문(번역하지 않은 코드값).
 * 제목과 같은 '작업' 줄은 두지 않고, 수행자·시각은 머리가 아니라 기본 정보 안에 둔다.
 * onSubject: '같은 대상 기록'을 누르면 그 대상의 기록만 본다
 */
function RecordDrawer({ row, onClose, onSubject }: { row: AuditRow; onClose: () => void;
  onSubject: (id: string, name: string) => void }) {
  const L = useL();
  const locale = useLocale();
  const action = auditActionText(row.action, locale);
  const actor = whoText(row, locale, L);
  const what = whatText(row, locale, L), result = outcome(row, locale, L);
  const isRequest = row.target_type === "api_request";
  // 같은 대상 기록: 요청 행은 경로의 첫 대상, 그 밖은 기록의 대상
  const firstTarget = Object.entries(row.activity?.targets ?? {})[0];
  const subjectId = isRequest ? firstTarget?.[1] : row.target_id || undefined;
  const subjectName = firstTarget ? row.target_names?.[firstTarget[0]] ?? firstTarget[1] : row.target_name ?? row.target_id;
  // 대상 줄: 이름(모르면 ID) 뒤에 옅게 대상 종류
  const targetName = isRequest ? (firstTarget ? row.target_names?.[firstTarget[0]] : undefined) : row.target_name ?? undefined;
  const targetKind = isRequest && firstTarget ? (TARGET_PARAM[firstTarget[0]] ? L(...TARGET_PARAM[firstTarget[0]]) : firstTarget[0])
    : auditTargetLabel(row.target_type, locale);
  const none = <span className="subtle">{L("기록 없음", "Not recorded")}</span>;
  const after = (value: string | null) => !value ? none : RESULT_TONE[value]
    ? <span className={`st ${RESULT_TONE[value]}`} data-tip={value}>{enumLabel(value, locale)}</span> : <span data-tip={value}>{enumLabel(value, locale)}</span>;
  const changed = !isRequest && Boolean(row.from_status || row.to_status);
  const basics: [string, ReactNode][] = [
    [L("대상", "Target"), targetName ? <>{targetName}<span className="subtle">{targetKind}</span></>
      : subjectId ? <><span className="mono">{subjectId}</span><span className="subtle">{targetKind}</span></> : targetKind],
    [L("결과", "Result"), changed ? <>{row.from_status ? <span className="subtle" data-tip={row.from_status}>{enumLabel(row.from_status, locale)}</span> : none}
      <span className="ar-flow" aria-hidden="true">→</span>{after(row.to_status)}</>
      : result.tone ? <StateChip tone={result.tone}>{result.text}</StateChip> : result.text],
    [L("수행자", "Actor"), <>{actor}{row.actor_email && row.actor_email !== actor ? <span className="subtle">{row.actor_email}</span> : null}</>],
    [L("시각", "Time"), <><AuditTime value={row.created_at} /> <span className="subtle">{zoneLabel()}{offHours(row) ? ` · ${L("업무시간 외", "Outside work hours")}` : ""}</span></>],
    [L("출처", "Source"), <span className="mono">{whereText(row, L)}</span>],
  ];
  // 원문: 화면 말로 옮기지 않은 저장값 그대로(작업 코드·수행자 ID·대상 종류·상태 코드·ISO 시각)
  const code = (value: string | null | undefined) => value ? <span className="mono">{value}</span> : none;
  const raw: [string, ReactNode][] = [
    [L("작업 코드", "Action code"), <span className="mono">{underscoreBreaks(row.action)}</span>],
    [L("수행자", "Actor"), code(row.actor_id)],
    [L("대상", "Target"), code(row.target_type)],
    [L("대상 ID", "Target ID"), code(row.target_id)],
    // 상태가 바뀌지 않은 기록(API 요청 등)은 변경 전·후 두 줄 대신 한 줄
    ...(row.from_status || row.to_status ? [[L("변경 전", "Before"), code(row.from_status)], [L("변경 후", "After"), code(row.to_status)]] as [string, ReactNode][]
      : [[L("상태 변경", "State change"), <span className="subtle">{L("없음", "None")}</span>]] as [string, ReactNode][]),
    [L("시각", "Time"), code(row.created_at)],
    [L("기록 ID", "Record ID"), code(row.id)],
    [L("기록 종류", "Record kind"), row.recovered_from_connection ? L("저장된 연결 기록(원래 감사 기록 없음)", "Saved connection record (no audit row of its own)") : L("감사 기록", "Audit record")],
  ];
  if (row.activity) raw.push(
    [L("요청", "Request"), <span className="mono">{requestText(row)}</span>],
    [L("HTTP 결과", "HTTP result"), row.activity.status ? <span className="mono">{row.activity.status}</span> : L("아직 결과 없음", "No result yet")],
    // 요청 대상 칸 이름은 서버 경로 변수("connection_id")가 아니라 화면 말로 — 모르는 이름만 원문
    ...Object.entries(row.activity.targets).map(([key, value]): [string, ReactNode] => [TARGET_PARAM[key] ? L(...TARGET_PARAM[key]) : key, <span className="mono">{value}</span>]),
  );
  const note = row.activity ? "" : row.note;
  return <Drawer label={L(`${action.label} 기록`, `${action.label} record`)} onClose={onClose}>
    <div className="drawer-head">
      <div className="dh-top">
        <div className="dh-logo"><span className="ig-cm"><Ic name="list" size={20} /></span></div>
        <div className="dh-main">
          <div className="md-crumb">{L("감사 기록", "Audit log")}</div>
          <h2 className="dh-title">{what}</h2>
        </div>
        <div className="dh-actions"><button type="button" className="icon-btn" aria-label={L("상세 닫기", "Close details")} data-tip={L("상세 닫기", "Close details")} onClick={onClose}><Ic name="panelClose" size={19} /></button></div>
      </div>
    </div>
    <div className="drawer-body audit-rec" id="drawer-body">
      <section className="card"><div className="card-head"><h3>{L("기본 정보", "Overview")}</h3>
        {subjectId ? <button type="button" className="ghost-btn" onClick={() => onSubject(subjectId, subjectName ?? subjectId)}>{L("같은 대상 기록", "Records for this target")}</button> : null}
      </div><div className="card-body">
        <dl className="ar-rows">{basics.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
        {/* 설명 한 줄은 따로 카드를 두지 않고 기본 정보 아래에(문장 하나만 든 카드가 떠 있었다) */}
        {action.description ? <p className="ar-desc">{action.description}</p> : null}
        {row.note === "LOCATIONS_REMOVED_KEY_RETIREMENT_UNCONFIRMED" ? <p className="ar-desc">{L("기록된 노출 위치가 모두 없어졌습니다. 자격증명 자체의 폐기는 확인되지 않았습니다.", "Every recorded exposure location is gone. The credential itself was not confirmed retired.")}</p> : null}
      </div></section>
      <section className="card"><div className="card-head"><h3>{L("사유·메모", "Reason or note")}</h3></div><div className="card-body">
        <p className={note ? "ar-note" : "subtle"}>{note || L("기록된 사유·메모 없음", "No reason or note recorded")}</p>
      </div></section>
      <section className="card"><div className="card-head"><h3>{L("원문", "Raw record")}</h3></div><div className="card-body">
        <dl className="ar-raw">{raw.map(([label, value], index) => <Fragment key={index}><dt>{label}</dt><dd>{value}</dd></Fragment>)}</dl>
      </div></section>
    </div>
  </Drawer>;
}

/* ---------- SaaS·클라우드가 보고한 것 ---------- */

// SaaS·클라우드가 이벤트를 대상과 이은 근거와 그 확신 정도 (둘 다 lib/provider-metadata.ts가 검사한다)
const BASIS: Record<string, [string, string]> = {
  PROVIDER_ID: ["SaaS·클라우드 ID", "Provider ID"], PROVIDER_EXPLICIT: ["SaaS·클라우드가 명시", "Named by the provider"],
  AUDIT_REFERENCE: ["감사 로그 참조", "Audit log reference"], IDENTIFIER: ["식별자", "Identifier"], CANDIDATE: ["후보", "Candidate"],
  POLICY: ["정책", "Policy"], UNKNOWN: ["알 수 없음", "Unknown"],
};
const CONFIDENCE: Record<string, [string, string]> = {
  EXACT: ["정확히 일치", "Exact"], IDENTIFIER: ["식별자 일치", "Identifier match"], CANDIDATE: ["후보", "Candidate"], UNKNOWN: ["알 수 없음", "Unknown"],
};

/** 연동 이름 앞의 서비스 이름("GitHub · ")을 뺀 나머지, 남는 것이 없으면 원래 이름 */
function trimService(name: string | null | undefined, service: string): string {
  if (!name) return "";
  const rest = name.startsWith(service) ? name.slice(service.length).replace(/^\s*[·/›]\s*/, "") : name;
  return rest || name;
}

// SaaS·클라우드 이벤트 코드의 이름(원문 코드는 풍선에 — 표에 `personal_access_token.access_granted`가 그대로 보였다). 모르는 코드는 원문
const PROVIDER_EVENT_NAMES: Record<string, [string, string]> = {
  "personal_access_token.request_created": ["개인 토큰 접근 요청", "PAT access requested"],
  "personal_access_token.access_granted": ["개인 토큰 접근 허용", "PAT access granted"],
  "personal_access_token.request_denied": ["개인 토큰 요청 거절", "PAT request denied"],
  "personal_access_token.access_revoked": ["개인 토큰 접근 취소", "PAT access revoked"],
  "personal_access_token.request_cancelled": ["개인 토큰 요청 취소", "PAT request cancelled"],
  "org_credential_authorization.grant": ["조직 SSO 자격증명 승인", "Org SSO credential authorized"],
  "org_credential_authorization.deauthorize": ["조직 SSO 자격증명 승인 해제", "Org SSO credential deauthorized"],
  token_activity: ["토큰 사용 기록", "Token activity"],
};

const UNREADABLE = "UNREADABLE";

/** SaaS 이벤트 탭: SaaS·클라우드·이벤트 이름으로 거르고 offset으로 페이지를 넘긴다 */
function ProviderEvents({ params, set }: { params: URLSearchParams; set: (params: Record<string, string | null>) => void }) {
  const L = useL();
  const locale = useLocale();
  const provider = params.get("pe.provider") ?? "", eventType = params.get("pe.event") ?? "";
  const connection = params.get("pe.connection") ?? "";
  const registry = useApi<ProviderConnection[]>(CONNECTIONS_PATH, { every: 0 });
  const connectionNames = new Map((registry.data ?? []).flatMap(parent => [
    [parent.id, parent.name] as const,
    // 하위 위치는 수집 실행 상세와 같은 childPart로 " › " 뒤에("부모 / 자식"은 앞부분이, Jenkins·SVN은 대상이 되풀이됐다)
    ...parent.children.map(child => {
      const rest = child.name ? childPart(parent.name, child.name, L) : "";
      return [child.id, rest ? `${parent.name} › ${rest}` : parent.name] as const;
    }),
  ]));
  const size = [25, 50, 100].includes(Number(params.get("pe.size"))) ? Number(params.get("pe.size")) : 50;
  const rawPage = Number(params.get("pe.page") ?? 0);
  const page = Number.isSafeInteger(rawPage) && rawPage >= 0 && rawPage <= Math.floor(Number.MAX_SAFE_INTEGER / size) ? rawPage : 0;
  const [data, setData] = useState<MetadataEvents | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [tick, setTick] = useState(0);
  const [eventQuery, setEventQuery] = useState(eventType);
  const menu = useMenu();
  const [menuKey, setMenuKey] = useState<"provider" | "event" | "connection">("provider");
  useEffect(() => { setEventQuery(eventType); }, [eventType]);
  useEffect(() => {
    let live = true;
    const query = new URLSearchParams({ offset: String(page * size), limit: String(size) });
    if (provider) query.set("provider", provider);
    if (connection) query.set("connection_id", connection);
    if (eventType) query.set("event_type", eventType);
    setError(null); setData(null);  // 이전 필터의 행이 새 필터 아래에 남지 않게 한다
    api<unknown>(`v2/coverage/events?${query}`).then(value => {
      if (!live) return;
      try {
        const next = metadataEvents(value);
        const lastPage = Math.max(0, Math.ceil(next.total / size) - 1);
        if (page > lastPage) set({ "pe.page": lastPage ? String(lastPage) : null });
        else setData(next);
      } catch { setError(UNREADABLE); }
    }).catch(reason => { if (live) setError(reason); });
    return () => { live = false; };
  }, [provider, eventType, connection, page, size, tick, set]);

  if (error) return <Card className="list-card"><CardBody>
    <ErrorLine onRetry={() => setTick(value => value + 1)}>{error === UNREADABLE ? L("SaaS·클라우드 이벤트 응답을 읽지 못했습니다.", "The provider events answer could not be read.") : reasonText(error, L)}</ErrorLine>
    {provider || eventType || connection ? <button type="button" className="ghost-btn" style={{ marginTop: 10 }} onClick={() => set({ "pe.provider": null, "pe.event": null, "pe.connection": null, "pe.page": null })}>
      {L("필터 지우기", "Clear filters")}</button> : null}
  </CardBody></Card>;
  if (!data) return <Loading />;
  const providers = data.facets?.provider ?? [];
  const events = data.facets?.event_type ?? data.event_types;
  const partialChoices = data.facets_truncated === true || data.event_types_truncated === true;
  const ids = [...new Set([...(registry.data ?? []).filter(parent => !provider || parent.provider === provider)
    .flatMap(parent => parent.children.filter(child => child.kind === "metadata").map(child => child.id)),
    ...data.items.map(item => item.connection_id).filter(Boolean), ...(connection ? [connection] : [])])];
  const connectionLabel = (id: string) => connectionNames.get(id) ?? id;
  // 이벤트 거르개 메뉴·칩도 표와 같은 이름(모르는 코드만 원문) — 표는 "개인 토큰 접근 허용"인데 거르개는 원문 코드였다
  const optionLabel = (key: "provider" | "event" | "connection", value: string) =>
    key === "provider" ? serviceName(value, value) : key === "connection" ? connectionLabel(value) : PROVIDER_EVENT_NAMES[value] ? L(...PROVIDER_EVENT_NAMES[value]) : value;
  const filterValues = { provider: providers, event: events, connection: ids };
  const selectedValues = { provider, event: eventType, connection };
  const chips: { key: "provider" | "event" | "connection"; name: string; on: string; values: string[] }[] = [
    { key: "provider" as const, name: L("SaaS·클라우드", "Provider"), on: provider, values: providers },
    { key: "connection" as const, name: L("연동 대상", "Collection connection"), on: connection, values: ids },
    { key: "event" as const, name: L("이벤트", "Event"), on: eventType, values: events },
  ].filter(chip => chip.on || chip.values.length > (chip.key === "connection" ? 0 : 1) || (partialChoices && chip.key === "event"));
  const choose = (key: "provider" | "event" | "connection", value: string | null) => set({
    [`pe.${key}`]: value, "pe.page": null,
    ...(key === "provider" ? { "pe.connection": null, "pe.event": null }
      : key === "connection" ? { "pe.event": null } : {}),
  });
  return <Card className="list-card">
    {connection ? <div className="applied"><span className="applied-chip"><span className="wrap-t">{L("연동 대상: ", "Connection: ")}{data.items.find(item => item.connection_id === connection)?.connection_name || connectionLabel(connection)}</span>
      <button type="button" onClick={() => set({ "pe.connection": null, "pe.page": null })} aria-label={L("연동 대상 필터 해제", "Clear connection filter")}><Ic name="close" size={13} /></button></span></div> : null}
    {partialChoices || (eventType && !events.includes(eventType)) ? <CardBody>
      {partialChoices ? <Banner tone="warn" icon="info">{L("필터 선택지가 일부만 보입니다. 없는 이벤트는 이름으로 조회하세요.",
        "Filter choices are partial. Look up an unlisted event by its name.")}</Banner> : null}
      <form onSubmit={event => { event.preventDefault(); choose("event", eventQuery || null); }}>
        <TextField label={L("이벤트 이름 직접 조회", "Look up an event by name")} value={eventQuery} onChange={setEventQuery} maxLength={128}
          placeholder={L("SaaS·클라우드가 기록한 정확한 이벤트 이름", "Exact event name recorded by the provider")} />
        <div className="md-actions">
          <button type="submit" className="ghost-btn" disabled={!eventQuery || eventQuery === eventType}>{L("조회", "Look up")}</button>
          {eventType ? <button type="button" className="ghost-btn" onClick={() => choose("event", null)}>{L("이벤트 필터 해제", "Clear event filter")}</button> : null}
        </div>
      </form>
    </CardBody> : null}
    {chips.length ? <div className="chips-row">
      {/* CreMore 기록 탭과 같은 거르개 칩(고른 값 · 지우기) */}
      {chips.map(chip => <FilterChip key={chip.key} icon={chip.key === "provider" ? "grid" : "activity"} label={chip.on ? `${chip.name}: ${optionLabel(chip.key, chip.on)}` : chip.name}
        count={chip.on ? 1 : 0} onOpen={anchor => { setMenuKey(chip.key); menu.open(anchor); }} onClear={() => choose(chip.key, null)} />)}
    </div> : null}
    <div className="table-wrap"><table className="tbl">
      <thead><tr><th>{L("발생 시각", "Occurred")} <span className="audit-zone">{zoneLabel()}</span></th><th>{L("SaaS·클라우드", "Provider")}</th><th>{L("이벤트", "Event")}</th>
        <th className="col-md">{L("주체", "Subject")}</th><th className="col-md">{L("대상", "Object")}</th>
        <th className="col-sm">{L("연결 근거", "Match basis")}</th></tr></thead>
      <tbody>
        {data.items.length ? data.items.map(item => {
          return <tr key={item.id}>
            <td className="nowrap">{item.occurred_at ? <AuditTime value={item.occurred_at} /> : <span className="subtle">{L("보고 없음", "Not reported")}</span>}</td>
            <td><div className="cred-cell"><Logo id={item.provider} size={24} /><div className="cred-text"><div className="cred-name">{serviceName(item.provider, item.provider)}</div>
              <button type="button" className="link-btn audit-conn" data-tip={[item.connection_name, item.connection_id].filter(Boolean).join(" · ")} onClick={() => set({ "pe.connection": item.connection_id, "pe.page": null })}>
                {/* 연동 이름이 바로 위 서비스 이름으로 시작하면 그 앞말은 빼고("GitHub" 아래 "GitHub · 조직 · …"가 되풀이됐다) */}
                {trimService(item.connection_name, serviceName(item.provider, item.provider)) || item.connection_id}</button></div></div></td>
            <td>{PROVIDER_EVENT_NAMES[item.event_type] ? <span className="wrap-t" data-tip={item.event_type}>{L(...PROVIDER_EVENT_NAMES[item.event_type])}</span>
              : <span className="mono wrap-t">{item.event_type}</span>}</td>
            {/* 주체 ID 앞의 "principal:"은 종류 표시라 빼고 보인다(전체는 풍선) */}
            <td className="col-md">{item.subject ? <span className="mono wrap-t" data-tip={item.subject.object_id}>{item.subject.object_id.replace(/^principal:/, "")}</span> : <span className="subtle">—</span>}</td>
            <td className="col-md">{item.target ? <span className="mono wrap-t">{item.target.object_id}</span> : <span className="subtle">{L("지목한 대상 없음", "No object named")}</span>}</td>
            {/* 근거·확실도 둘 다 모르면 "알 수 없음 · 알 수 없음" 대신 한 낱말 */}
            <td className="col-sm"><span className="subtle">{item.match_basis === "UNKNOWN" && item.confidence === "UNKNOWN" ? L("미확인", "Unknown")
              : `${L(...(BASIS[item.match_basis] ?? [item.match_basis, item.match_basis]))} · ${L(...(CONFIDENCE[item.confidence] ?? [item.confidence, item.confidence]))}`}</span></td>
          </tr>;
        }) : <EmptyRow colSpan={6}>{connection || provider || eventType ? L("조건에 맞는 이벤트가 없습니다.", "No events match.")
          : L("SaaS·클라우드 이벤트가 없습니다.", "No provider events.")}</EmptyRow>}
      </tbody>
    </table></div>
    <Pager page={page} pages={Math.max(1, Math.ceil(data.total / size))} size={size} total={data.total}
      onPage={next => set({ "pe.page": next ? String(next) : null })} onSize={next => set({ "pe.size": next === 50 ? null : String(next), "pe.page": null })} />
    {menu.anchor ? <Menu anchor={menu.anchor} onClose={menu.close} restore={menu.opener} label={chips.find(chip => chip.key === menuKey)?.name ?? L("이벤트", "Event")}>
      {filterValues[menuKey].map(value => <MenuItem key={value} checked={selectedValues[menuKey] === value}
        onSelect={() => { choose(menuKey, value); menu.close(); }}>{optionLabel(menuKey, value)}</MenuItem>)}
      {selectedValues[menuKey] ? <><MenuSep /><MenuItem className="pri" onSelect={() => { choose(menuKey, null); menu.close(); }}>{L("선택 해제", "Clear selection")}</MenuItem></> : null}
    </Menu> : null}
  </Card>;
}

/** 감사 기록 점검 한 번을 남기는 창: 점검한 기간·결과·발견한 것·한 조치 (점검자는 보안 담당자) */
function ReviewModal({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const L = useL();
  const toast = useToast();
  const today = new Date(), monthAgo = new Date(Date.now() - 30 * 86400_000);
  const day = (value: Date) => `${value.getFullYear()}-${String(value.getMonth() + 1).padStart(2, "0")}-${String(value.getDate()).padStart(2, "0")}`;
  const [from, setFrom] = useState(day(monthAgo)), [to, setTo] = useState(day(today));
  const [result, setResult] = useState("NO_ISSUES");
  const [findings, setFindings] = useState(""), [actions, setActions] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const since = dayBoundary(from, false), until = dayBoundary(to, true);
  const submit = async () => {
    setBusy(true); setError(null);
    try {
      await send("audit/reviews", "POST", { since, until, result, findings: findings.trim(), actions: actions.trim() });
      toast(L("점검을 기록했습니다", "Review recorded"));
      onDone();
    } catch (reason) { setError(reasonText(reason, L)); } finally { setBusy(false); }
  };
  return <Modal onClose={onClose} labelledBy="review-title" dismissable={!busy}>
    <h2 id="review-title">{L("점검 기록", "Record a review")}</h2>
    {error ? <Banner tone="bad" icon="alert">{error}</Banner> : null}
    <div className="row2">
      <TextField label={L("점검 시작일", "From")} type="date" value={from} max={to} onChange={setFrom} />
      <TextField label={L("점검 종료일", "Through")} type="date" value={to} min={from} onChange={setTo} />
    </div>
    <div style={{ marginTop: 14 }}><SelectField label={L("결과", "Result")} value={result} onChange={setResult}
      options={Object.entries(REVIEW_RESULT).map(([id, name]) => ({ id, label: L(...name) }))} /></div>
    <div style={{ marginTop: 14 }}><AreaField label={L("발견한 것", "Findings")} value={findings} onChange={setFindings} rows={3} maxLength={1000} /></div>
    <div style={{ marginTop: 14 }}><AreaField label={L("한 조치", "Actions taken")} value={actions} onChange={setActions} rows={3} maxLength={1000} /></div>
    <div className="modal-foot">
      <button type="button" className="ghost-btn" onClick={onClose} disabled={busy}>{L("취소", "Cancel")}</button>
      <button type="button" className="primary-btn" disabled={busy || !since || !until || (result !== "NO_ISSUES" && !findings.trim())} onClick={() => void submit()}>{L("기록", "Record")}</button>
    </div>
  </Modal>;
}

/** 지금 목록 조건의 감사 기록을 사유와 함께 CSV로 내려받는 창 (내려받기도 사유·건수와 함께 기록된다) */
function ExportModal({ filters, actorGroup, since, until, subject, onClose }: { actorGroup: ActorGroup | null; filters: Record<Key, string[]>; since: string | null; until: string | null;
  subject: string | null; onClose: () => void }) {
  const L = useL();
  const toast = useToast();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async () => {
    setBusy(true); setError(null);
    try {
      const answer = await send<{ items: Record<string, string | number | null>[]; truncated: boolean }>("audit/export", "POST", {
        reason: oneLine(reason), since, until, action: filters.action, actor_group: actorGroup ?? undefined, actor: filters.actor, target: filters.target, subject: subject || undefined });
      const keys = ["created_at", "actor_name", "actor_email", "actor_id", "ip", "action", "method", "route", "targets", "status", "target_type", "target_id", "target_name", "from_status", "to_status", "note"];
      const head = [L("시각", "Time"), L("이름", "Name"), L("이메일", "Email"), L("수행자 ID", "Actor ID"), L("접속 IP", "IP"), L("작업 코드", "Action code"), L("메서드", "Method"),
        L("경로", "Route"), L("경로 대상", "Route targets"), L("HTTP 상태", "HTTP status"), L("대상 종류", "Target type"), L("대상 ID", "Target ID"), L("대상 이름", "Target name"),
        L("변경 전", "Before"), L("변경 후", "After"), L("메모", "Note")];
      downloadCsv(`cremore-audit-${new Date().toISOString().slice(0, 10)}.csv`, [head, ...answer.items.map(row => keys.map(key => row[key]))]);
      toast(answer.truncated ? L(`${groupNum(answer.items.length)}건을 내려받았습니다. 나머지는 기간을 나눠 받으세요`, `Downloaded ${groupNum(answer.items.length)} rows. Narrow the period for the rest`) : L(`${groupNum(answer.items.length)}건을 내려받았습니다`, `Downloaded ${groupNum(answer.items.length)} rows`));
      onClose();
    } catch (reason) { setError(reasonText(reason, L)); } finally { setBusy(false); }
  };
  return <Modal onClose={onClose} labelledBy="export-title" dismissable={!busy}>
    <h2 id="export-title">{L("감사 기록 내려받기", "Download audit records")}</h2>
    <p className="ig-sub">{L("지금 목록의 기간·필터로 내려받습니다. 사유와 건수가 감사 기록에 남습니다.", "Uses the list's period and filters. The reason and row count are recorded.")}</p>
    {error ? <Banner tone="bad" icon="alert">{error}</Banner> : null}
    <AreaField label={L("사유", "Reason")} value={reason} onChange={setReason} rows={3} maxLength={500}
      placeholder={L("예: 11월 접속기록 월간 점검 증거", "e.g. evidence for the November access log review")} />
    <div className="modal-foot">
      <button type="button" className="ghost-btn" onClick={onClose} disabled={busy}>{L("취소", "Cancel")}</button>
      <button type="button" className="primary-btn" disabled={busy || oneLine(reason).length < 2} onClick={() => void submit()}>{L("내려받기", "Download")}</button>
    </div>
  </Modal>;
}

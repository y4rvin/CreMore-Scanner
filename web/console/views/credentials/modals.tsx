"use client";

/* 자격증명 상세의 코멘트, 위험 규칙, 접근 관계와 노출 위치 재검사 창 */

import { useState } from "react";

import { useLocale } from "@/components/locale";
import { api, DashboardAPIError } from "@/lib/dashboard-api";
import { reasonText, send } from "@/console/data";
import { Ic } from "@/console/icons";
import { Modal, useToast } from "@/console/layer";
import { Logo, placeName } from "@/console/logos";
import { type Contact, type CredentialRecord, locationCount } from "@/console/records";
import { groupNum } from "@/console/text";
import { useL } from "@/console/use-language";
import { cls, Field } from "@/console/ui";
import { AccessGraph, EdgeLegend, edgeTone, edgeWord, graphData, GraphNodePanel, MotionToggle, nextZoom, type PlaceFinding, useNoInventory, ZoomControl } from "@/console/views/credentials/graph";
import { FOCUS_ZOOM } from "@/console/views/credentials/graph-focus";
import { remediationFor, type Rule } from "@/console/views/credentials/risk";

// 이전에 보낸 연락 기록은 이력에서 계속 읽을 수 있다.
const CONTACT_LABELS: Record<Contact["template"], [string, string]> = {
  info: ["정보 요청", "Information request"], revoke: ["폐기·교체 요청", "Revoke and replace"],
  purpose: ["사용 목적 확인", "Business justification"], scope: ["권한·만료 조정 요청", "Reduce access and set expiry"],
};

export function templateLabel(template: string, L: (ko: string, en: string) => string) {
  return Object.hasOwn(CONTACT_LABELS, template) ? L(...CONTACT_LABELS[template as Contact["template"]]) : L("기타", "Other");
}

/**
 * 글 한 개를 입력받는 창 (태그·코멘트 등)
 *
 * @param ok 저장 버튼 문구
 * @param multi true면 여러 줄 입력
 * @param subject 제목 옆에 작게 보일 대상 이름
 * @param onSave 앞뒤 공백을 지운 값을 저장하는 함수
 * @param maxLength 최대 글자 수 (기본 2000)
 */
export function TextModal({ title, label, initial, ok, multi, subject, onClose, onSave, maxLength = 2000 }: {
  title: string; label: string; initial: string; ok: string; multi?: boolean; subject?: string; onClose: () => void; onSave: (value: string) => Promise<void>; maxLength?: number;
}) {
  const L = useL();
  const [value, setValue] = useState(initial);
  const [busy, setBusy] = useState(false);
  return <Modal onClose={onClose} labelledBy="text-title" size="narrow">
    <h2 id="text-title">{title}{subject ? <small><span className="clip">{subject}</span></small> : null}</h2>
    <Field label={label} htmlFor="t-input">
      {multi ? <textarea id="t-input" className="short" value={value} onChange={event => setValue(event.target.value)} maxLength={maxLength} data-autofocus />
        : <input id="t-input" value={value} onChange={event => setValue(event.target.value)} maxLength={maxLength} data-autofocus />}
    </Field>
    <div className="modal-foot">
      <button type="button" className="ghost-btn" onClick={onClose}>{L("취소", "Cancel")}</button>
      <button type="button" className="primary-btn" disabled={busy || !value.trim()}
        onClick={async () => { setBusy(true); try { await onSave(value.trim()); } finally { setBusy(false); } }}>{ok}</button>
    </div>
  </Modal>;
}

/**
 * 위험 규칙 하나의 설명 창: 분류, 판단, 근거, 권장 조치
 *
 * @param onGuide 조치 가이드 id를 받아 그 가이드를 여는 함수
 */
export function RuleModal({ c, rule, name, onClose, onGuide }: { c: CredentialRecord; rule: Rule; name: string; onClose: () => void; onGuide: (id: string) => void }) {
  const L = useL();
  const locale = useLocale();
  const axisName = { exposure: L("노출 정도", "Exposure"), likelihood: L("악용 가능성", "Exploitability"), unknown: L("확인하지 못한 항목", "Unconfirmed details") }[rule.axis];
  const toneText = { bad: L("위험 증가", "Raises risk"), warn: L("위험 증가", "Raises risk"), good: L("위험 감소", "Lowers risk"), unknown: L("판단 보류", "On hold") }[rule.tone];
  const fix = rule.remedy ? remediationFor(c, L, locale).find(item => item.id === rule.remedy) : undefined;
  const total = rule.axis === "exposure" ? locationCount(c) : 0;
  const places = c.exposures.filter(e => e.current && !e.removal_pending).slice(0, Math.min(total, 4));
  const more = total - places.length;
  return <Modal onClose={onClose} labelledBy="rule-title" size="narrow">
    <h2 id="rule-title">{rule.label} <small><Logo id={c.provider} size={18} /><span className="clip">{name}</span></small></h2>
    <dl className="kv">
      {total > 0 ? <>
        <dt>{L(`관련 노출 위치 ${groupNum(total)}곳`, `Related locations (${groupNum(total)})`)}</dt>
        <dd className="pill-wrap">{places.map((e, index) => <span key={e.exposure_id ?? index} className={cls("rule", e.visibility === "public" ? "bad" : "warn", "small-rule")}>
          <Ic name="alert" size={14} /><span className="clip">{e.resource_name}{e.location && !/^https?:\/\//i.test(e.location) ? ` · ${e.location}` : ""}</span></span>)}
          {more > 0 ? <span className="tag">{L(`+${groupNum(more)}곳`, `+${groupNum(more)} more`)}</span> : null}
        </dd>
      </> : null}
      <dt>{L("규칙 분류", "Rule category")}</dt><dd className="pill-wrap"><span className="tag">{axisName}</span> <span className="tag">{rule.cat}</span></dd>
      <dt>{L("판단", "Assessment")}</dt><dd>{toneText}</dd>
      <dt>{L("설명", "Description")}</dt><dd>{rule.desc}</dd>
      <dt>{L("근거", "Evidence")}</dt><dd>{rule.evidence}</dd>
      <dt>{L("권장 조치", "Recommended action")}</dt>
      <dd>{fix ? <>{fix.title}<div className="kv-action"><button type="button" className="ghost-btn" onClick={() => onGuide(fix.id)}><Ic name="wand" size={15} />{L("조치 가이드 보기", "View remediation guide")}</button></div></>
        : <span className="subtle">{L("따로 필요한 조치 없음", "No separate action needed")}</span>}</dd>
    </dl>
    <div className="modal-foot"><button type="button" className="ghost-btn" onClick={onClose}>{L("닫기", "Close")}</button></div>
  </Modal>;
}

/**
 * 관계 그래프(상세 창의 "크게 보기"): 그 자격증명 하나의 관계를 크게 그리고, 노드를 고르면 오른쪽 칸에 근거와 연결 관계를 보인다.
 * 그리는 것은 상세 창이 이미 가진 그 행의 데이터뿐이라 보는 사람의 권한이 같고 더 보이는 이웃 객체가 없다.
 * 실선은 확인된 관계, 점선은 확인할 수 없는 연결(확인 불가)이며 표로 보기에도 그 구분과 사유가 있다
 *
 * @param c 자격증명 행
 * @param name 창 제목에 보일 이름
 * @param view 지금 보는 그림: exposure(노출 경로) 또는 access(권한 범위)
 * @param setView 보기를 바꾸는 함수
 * @param onClose 창을 닫는 함수
 */
export function GraphModal({ c, name, view, setView, onClose, findings }: { c: CredentialRecord; name: string; view: "exposure" | "access"; setView: (view: "exposure" | "access") => void; onClose: () => void;
  /** 노출 위치 설명 칸의 파일·메시지(상세 창의 노출 위치 표 값) */
  findings?: PlaceFinding[] }) {
  const L = useL();
  const [zoom, setZoom] = useState(1);
  const [picked, setPicked] = useState<string | null>(null);
  const [table, setTable] = useState(false);
  const noInventory = useNoInventory(c.provider);
  const g = graphData(c, view, L, name, noInventory);
  const byId = new Map(g.cols.flat().map(n => [n.id, n]));
  const links = g.edges.flatMap(([from, to, dashed]) => {
    const a = byId.get(from), b = byId.get(to);
    return a && b ? [{ a, b, word: edgeWord(edgeTone(b), Boolean(dashed || a.unknown || b.unknown), L), confirmed: !(dashed || a.unknown || b.unknown) }] : [];
  });
  const node = picked ? byId.get(picked) : undefined;
  // 노드를 누르면 그 노드로 확대하고 설명 칸을 연다. 같은 노드·빈 곳·닫기로 풀면 원래 크기로
  const pick = (id: string) => { if (picked === id) { setPicked(null); setZoom(1); } else { setPicked(id); setZoom(value => Math.max(value, FOCUS_ZOOM)); } };
  const clear = () => { setPicked(null); setZoom(1); };
  return <Modal onClose={onClose} labelledBy="graph-title" size="wide">
    <h2 id="graph-title" className="graph-title">{L("접근 관계", "Access relationships")} <small><Logo id={c.provider} size={18} /><span className="clip">{name}</span></small></h2>
    <div className={cls("rg", node && "has-panel")}>
      <div className="rg-bar"><GraphToggle view={view} setView={next => { setView(next); setZoom(1); setPicked(null); }} />
        <span className="graph-title-right"><MotionToggle />
          <button type="button" className="ghost-btn rg-opt" aria-pressed={table} onClick={() => setTable(value => !value)}><Ic name="columns" size={15} />{L("표", "Table")}</button></span></div>
      <div className="rg-stage">
        <div className="rg-canvas">
          <ZoomControl onZoom={direction => setZoom(current => nextZoom(current, direction))} />
          <AccessGraph c={c} view={view} big zoom={zoom} name={name} selected={picked} onSelect={pick} onClear={clear} />
          <EdgeLegend />
        </div>
        {table ? <div className="rg-table table-wrap"><table className="tbl rg-tbl" aria-label={L("관계 표", "Relationship table")}>
          <colgroup><col className="rg-c1" /><col className="rg-c2" /><col /></colgroup>
          <thead><tr><th>{L("관계", "Relation")}</th><th>{L("대상", "Item")}</th><th>{L("근거", "Basis")}</th></tr></thead>
          <tbody>{links.map(link => <tr key={`${link.a.id}>${link.b.id}`} className={cls("rg-row", picked === link.b.id && "sel")} onClick={() => pick(link.b.id)}>
            <td>{link.confirmed ? link.word : <span className="subtle">{link.word}</span>}</td>
            <td><span className="cell-wrap">{link.a.label} → {link.b.label}</span></td><td className="meta cell-wrap">{link.b.tip}</td></tr>)}</tbody>
        </table></div> : null}
      </div>
      {node ? <GraphNodePanel g={g} id={node.id} onClose={clear} findings={findings} /> : null}
    </div>
    <div className="modal-foot"><button type="button" className="ghost-btn" onClick={onClose}>{L("닫기", "Close")}</button></div>
  </Modal>;
}

/**
 * 접근 지도의 보기 전환: 노출 경로 · 권한 범위
 *
 * @param view 지금 보는 그림: exposure(노출 경로) 또는 access(권한 범위)
 * @param setView 눌린 보기로 바꾸는 함수
 */
export function GraphToggle({ view, setView }: { view: "exposure" | "access"; setView: (view: "exposure" | "access") => void }) {
  const L = useL();
  return <div className="seg" role="group" aria-label={L("그림 보기", "Map view")}>
    <button type="button" aria-pressed={view === "exposure"} onClick={() => setView("exposure")}>{L("노출 경로", "Exposure path")}</button>
    <button type="button" aria-pressed={view === "access"} onClick={() => setView("access")}>{L("권한 범위", "Access scope")}</button>
  </div>;
}

type RescanExposure = { id: string; source_type: string; resource_name: string; location: string; status: string; source_connection_ids?: string[]; pending_rescan_ids?: string[]; rescan_targets?: { exposure_id: string; connection_id: string; history_commit?: string }[]; metadata?: Record<string, unknown>; history_commit?: string };
type Profile = { id: string; name: string; version: number; state?: string };

/**
 * 다시 검사할 노출 위치: 등록된 연동으로 찾았고 아직 제거되지 않은 곳, 같은 위치(원천·리소스·경로)는 한 번만
 *
 * @param exposures finding의 노출
 */
export function rescanPlaces(exposures: RescanExposure[]): RescanExposure[] {
  const places = new Map<string, RescanExposure>();
  for (const exposure of exposures) {
    const targets: NonNullable<RescanExposure["rescan_targets"]> = exposure.rescan_targets ?? (exposure.pending_rescan_ids?.length
      ? exposure.pending_rescan_ids.map(id => ({ exposure_id: id, connection_id: "" }))
      : exposure.status !== "REMOVED" && exposure.source_connection_ids?.length
        ? [{ exposure_id: exposure.id, connection_id: exposure.source_connection_ids[0] }] : []);
    for (const target of targets) places.set(target.exposure_id, { ...exposure, id: target.exposure_id,
      source_connection_ids: target.connection_id ? [target.connection_id] : exposure.source_connection_ids,
      history_commit: target.history_commit });
  }
  return [...places.values()];
}

/**
 * 위치 하나의 다시 검사 요청: 예전 커밋에서 본 위치만 SaaS·클라우드 확인을 함께 요청한다(그 토큰을 확인할 다른 길이 없다)
 *
 * @param place rescanPlaces의 위치
 */
function rescanRequest(place: Pick<RescanExposure, "history_commit">): { verify: boolean } {
  return { verify: Boolean(place.history_commit) };
}

/**
 * 남은 노출 위치를 모두 한 번에 다시 검사하는 창
 *
 * 위치마다 담당자 회신 뒤 자동 재검사와 같은 길을 밟는다: 승인된 검사 범위(rescan-profiles)를 차례로 써 보며
 * 실행 계획(rescan-preview)을 만들고 바로 시작한다(rescan). 범위 밖이거나 막힌 위치는 건너뛰고 몇 곳인지 알린다.
 *
 * @param findingId finding id
 * @param exposures finding의 노출 (제거됐거나 연결이 없는 위치는 빼고, 같은 위치는 한 번만)
 * @param onStarted 검사를 하나라도 시작한 뒤 부르는 함수
 */
export function RescanModal({ findingId, exposures, onClose, onStarted }: { findingId: string; exposures: RescanExposure[]; onClose: () => void; onStarted: () => void }) {
  const L = useL();
  const toast = useToast();
  const places = rescanPlaces(exposures);
  const tasks = places.map(place => ({ id: place.id, place }));
  const [results, setResults] = useState<Record<string, { state: "started" | "no_scope" | "failed"; message?: string }>>({});
  const [busy, setBusy] = useState(false);
  const remaining = tasks.filter(task => results[task.id]?.state !== "started");
  const start = async (place: RescanExposure): Promise<boolean> => {
    const { profiles } = await api<{ profiles: Profile[] }>(`findings/${findingId}/rescan-profiles?exposure_id=${encodeURIComponent(place.id)}`);
    for (const profile of profiles) {
      let plan: { plan_id: string; profile_version: number };
      try {
        plan = await send(`findings/${findingId}/rescan-preview`, "POST",
          { exposure_id: place.id, profile_id: profile.id, ...rescanRequest(place) });
      } catch (reason) {
        if (reason instanceof DashboardAPIError && /^RESCAN_OUT_OF_SCOPE\b/.test(reason.message)) continue;
        throw reason;
      }
      await send(`findings/${findingId}/rescan`, "POST", { plan_id: plan.plan_id, profile_version: plan.profile_version, confirm: true });
      return true;
    }
    return false;
  };
  const run = async () => {
    if (busy) return;
    setBusy(true);
    let started = 0;
    try {
      for (const task of remaining) {
        try {
          const accepted = await start(task.place);
          if (accepted) started++;
          setResults(previous => ({ ...previous, [task.id]: { state: accepted ? "started" : "no_scope" } }));
        } catch (reason) {
          setResults(previous => ({ ...previous, [task.id]: { state: "failed", message: reasonText(reason, L) } }));
        }
      }
      if (started) {
        toast(L(`재검사 요청 ${started}건을 접수했습니다.`, `Accepted ${started} rescan requests.`));
        onStarted();
      }
    } finally { setBusy(false); }
  };
  return <Modal onClose={onClose} labelledBy="rescan-title" size="narrow" dismissable={!busy}>
    <h2 id="rescan-title">{L("노출 위치 다시 검사", "Rescan the exposed locations")}</h2>
    {!tasks.length ? <p className="re-cap">{L("등록된 연동으로 찾은 재검사 대상이 없습니다.", "There are no rescan targets found through a registered integration.")}</p>
      : <ul className="re-cap">{tasks.map(({ id, place }) => {
        const result = results[id];
        const label = result?.state === "started" ? L("요청 접수", "Accepted") : result?.state === "no_scope"
          ? L("승인된 검사 범위 없음", "No approved scan scope") : result?.message;
        return <li key={id}>{`${placeName(place.source_type, L)} · ${place.resource_name} · ${place.location}`}
          {place.history_commit ? <div className="subtle small">{L(`예전 커밋 ${place.history_commit.slice(0, 7)} 내용으로 검사`,
            `Checks the content of earlier commit ${place.history_commit.slice(0, 7)}`)}</div> : null}
          {label ? <div className={result?.state === "failed" ? "tone-bad" : "subtle"}>{label}</div> : null}</li>;
      })}</ul>}
    <div className="modal-foot">
      <button type="button" className="ghost-btn" disabled={busy} onClick={onClose}>{L("닫기", "Close")}</button>
      {remaining.length ? <button type="button" className="primary-btn" onClick={run} disabled={busy}><Ic name="scan" size={16} />
        {busy ? L("시작하는 중", "Starting") : Object.keys(results).length
          ? L("남은 위치 다시 시도", "Retry remaining locations") : L("다시 검사", "Start rescans")}</button> : null}
    </div>
  </Modal>;
}

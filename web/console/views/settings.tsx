"use client";
import { type Changed, whoChanged, Row, useSave } from "@/console/settings-form";

/* 환경 설정: 이 설치의 동작
 *
 * 이 기기의 표시 시간대, 발견한 자격증명을 검증할지와
 * 검증된 토큰을 어디에 쓸지, 스캔을 시작하는 조건(예약·변경 감지·고객 자신의 큐),
 * 이 설치가 직접 보유한 것(settings/local-credentials), 위험도 기준(settings/risk-criteria: 노출된 자격증명의 등급을 정하는
 * 판정 방식·요소 가중치·반영 비율·등급 기준 점수·조건 규칙 — 저장 즉시 적용하며, 저장된 노출을 새 기준으로 다시 매긴다).
 * 모든 변경은 API가 감사 기록에 남긴다. ?section=으로 login(표시) | verification | triggers | local | risk를 고른다.
 * 이전 section=slack 주소는 연동 서비스의 같은 Slack 탭으로 넘긴다. */

import { type ReactNode, useEffect, useRef, useState } from "react";

import { setDisplayTimezone, useDisplayTimezone } from "@/components/display-timezone";
import { useLocale } from "@/components/locale";
import { reasonText, sendKeyed, useApi, useSaved } from "@/console/data";
import { Ic } from "@/console/icons";
import { Modal, useToast } from "@/console/layer";
import { actorLabel } from "@/console/labels";
import { PageNavigation, usePageHistory } from "@/console/pagination";
import type { ViewProps } from "@/console/shell";
import { NotionWebhooks } from "@/console/views/notion-webhooks";
import { SVN_HOOK_SETTING } from "@/console/views/integrations/svn-hook";
import { useConnectionStatus } from "@/console/connection-status";
import { scanWindow } from "@/console/views/integrations/targets-model";
import { fmtDT, josa, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { Banner, Card, CardBody, cls, EmptyRow, ErrorLine, InfoTip, ListValue, Loading, MultiSelectField, PageHead, type Risk, riskLabel, RiskTag, Seg, SelectField, StateChip, Switch, Tabs } from "@/console/ui";
import { RISK_CONDITIONS, RISK_MODE_TEXT as MODE_TEXT, ruleChoices as cellText, type RiskCondition, type RiskCriteria as CriteriaValue, type RiskMode, type RiskRule } from "@/console/views/credentials/risk";

type Section = "login" | "verification" | "triggers" | "local" | "risk";
const SECTIONS: Section[] = ["login", "verification", "triggers", "local", "risk"];
/** 켜고 끄는 설정: 실제 적용 여부(enabled), 관리자 스위치(switch), 설치가 허용하는지 */
type Toggle = Changed & { enabled: boolean; switch: boolean; installation_allows: boolean;
  /** 찾은 키 확인 스위치만: 무료 확인 호출이 없는 서비스의 과금되는 확인 호출(키마다 한 번) */
  billable?: boolean; intrusive?: boolean;
  /** 찾은 키 확인 스위치만: 회사가 등록한 확인 허용 주소(호스트[:포트]) */
  allowed_hosts?: string[] };

/** 고객 큐 종류, 지금은 sqs뿐이다 */
type QueueKind = "sqs";
/** 고객 큐 설정 */
type Queue = { enabled: boolean; switch: boolean; profile_id: string; profile_name?: string | null; profile_bindable?: boolean; dedicated_acknowledged: boolean; blocked_by: string | null } & Record<string, unknown>;
/** 스캔 시작 조건 응답(settings/scan-triggers): 고정된 예약·변경 감지 주기와 큐 */
type Triggers = Changed & {
  schedules: { full_scan_default_minutes: number; full_scan_start_minute: number };
  change_feeds: { minutes: Record<string, number> };
} & Record<QueueKind, Queue>;
type Bindable = { id: string; name: string; version: number; connection: string; schedule_minutes: number };

/** CreMore가 읽을 수 있는 큐마다: 주소를 담은 항목, 그 큐로 오는 것, 읽는 쪽에 필요한 권한 */
const QUEUES: Record<QueueKind, { address: string; name: string; placeholder: string; text: [string, string] }> = {
  sqs: { address: "queue_url", name: "Amazon SQS", placeholder: "https://sqs.<region>.amazonaws.com/<account>/<queue>",
    text: ["S3 이벤트 알림이나 코드 저장소 push 웹훅 메시지를 읽어 바뀐 곳만 검사합니다. 작업 서비스(worker)에는 이 큐의 ReceiveMessage·DeleteMessage·ChangeMessageVisibility 권한이 필요합니다.",
      "Reads S3 event notifications and relayed code host push webhooks, and scans only what changed. The worker needs ReceiveMessage, DeleteMessage and ChangeMessageVisibility on this queue."] },
};
/**
 * 켠 큐를 아직 읽지 않는 이유(cremore/engine/scanning/trigger_setting_store.py의 blocked_by)
 *
 * @param code 막힌 사유 코드, 없으면 null
 * @param L 언어 선택 함수
 * @returns 안내 문구, 코드가 없으면 null, 모르는 코드면 그대로
 */
function blockedText(code: string | null, L: Say): string | null {
  if (!code) return null;
  if (code.endsWith("_NOT_ACKNOWLEDGED")) return L("이 큐가 CreMore 전용임을 확인해야 읽습니다.", "Confirm the queue is CreMore's own before it is read.");
  if (code.endsWith("_PROFILE_INACTIVE")) return L("이 범위는 승인 및 변경 검사 조건을 충족하지 않습니다.", "This scope is no longer approved and enabled for event scans.");
  if (code.endsWith("_PROFILE_NOT_BOUND")) return L("승인된 검사 범위를 고르면 그 범위의 알림만 받습니다.", "Choose an approved scan scope; only its notifications are accepted.");
  if (code.endsWith("_MISSING")) return L("알림을 받으려면 큐 주소를 입력하세요.", "Enter the queue address.");
  return code;
}

/**
 * 스위치를 막을지: 설치가 잠근 스위치도 켜져 있으면 끌 수는 있다(잠금이 풀리기 전에 관리자가 선택을 지울 수 있게)
 *
 * @param allows 설치가 허용하는지
 * @param on 지금 켜져 있는지
 * @returns 설치가 막았고 꺼져 있으면 true
 */
function switchLocked(allows: boolean, on: boolean) {
  return !allows && !on;
}

/**
 * 환경 설정 화면: 영역 탭과 고른 영역
 *
 * @param route 현재 주소의 화면과 쿼리 매개변수 (고른 탭·필터를 주소에서 읽는다)
 * @param setParams 주소의 쿼리 매개변수를 바꾸는 함수 (고른 탭·필터를 주소에 남긴다)
 * @param go 다른 화면으로 이동하는 함수
 */
export function Settings({ route, setParams, go, can }: ViewProps) {
  const L = useL();
  const asked = route.params.get("section") ?? "";
  const section: Section = (SECTIONS as string[]).includes(asked) ? asked as Section : "login";
  // Slack 설정은 연동 서비스에 있다. 예전 주소(북마크 · 알림 링크)는 같은 탭으로 넘긴다.
  const slackTab = route.params.get("slack_tab");
  const slackInstalled = route.params.get("slack_installed") === "1";
  useEffect(() => {
    if (asked !== "slack") return;
    const legacyTab = window.location.hash === "#slack-monitor" ? "monitor" : window.location.hash === "#set-alerts" ? "alerts" : "connection";
    go("sources", { service: "slack", slack_tab: slackTab ?? legacyTab,
      ...(slackInstalled ? { slack_installed: "1" } : {}) }, { replace: true });
  }, [asked, slackTab, slackInstalled, go]);
  return <>
    <PageHead title={L("환경 설정", "Settings")}>{can("rules") ? <div className="topbar-right"><button type="button" className="ghost-btn" onClick={() => go("rules")}>{L("탐지 룰", "Detection rules")}</button></div> : null}</PageHead>
    <Tabs className="sk-settings-tabs section-tabs" value={section} label={L("설정 영역", "Settings area")} onChange={next => setParams({ section: next === "login" ? null : next })}
      items={[{ id: "login" as const, label: L("표시", "Display") }, { id: "verification" as const, label: L("노출 자격증명 유효성 확인", "Exposed credential check") },
        { id: "triggers" as const, label: L("검사 시작 조건", "Scan triggers") },
        { id: "local" as const, label: L("비밀값 보관 위치", "Where secrets are held") },
        { id: "risk" as const, label: L("위험도 기준", "Risk criteria") }]} />
    {section === "login" ? <Display /> : section === "verification" ? <Verification /> : section === "triggers" ? <div className="scan-settings"><ScanTriggers /><FileSizeLimit /></div>
      : section === "risk" ? <RiskCriteria /> : <HeldHere />}
  </>;
}

function Display() {
  const L = useL();
  const zone = useDisplayTimezone();
  return <Card title={L("화면 표시", "Display")} className="list-card"><CardBody>
    <Row title={L("표시 시간대", "Display timezone")} text={L("이 기기의 화면에만 적용됩니다.", "Applies to this device's screen only.")}
      control={<Seg className="setting-options" value={zone} label={L("표시 시간대", "Display timezone")} onChange={setDisplayTimezone}
        options={[{ id: "Asia/Seoul", label: "KST" }, { id: "UTC", label: "UTC" }, { id: "LOCAL", label: L("기기 시간", "Device") }]} />} />
  </CardBody></Card>;
}

type Level = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
// 규칙과 기본 등급이 고를 수 있는 등급(정보는 노출 없는 발급 목록 항목의 등급이라 고르지 않는다)
const LEVELS: Level[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
/** 위험도 기준 응답(settings/risk-criteria): 지금 값(판정 방식·가중치·반영 비율·기준 점수·조건 규칙·기본 등급), 기본, 규칙 수 상한, 바꾼 기록(바뀐 칸만 이전 → 새 값) */
type RiskCriteriaView = Changed & CriteriaValue & { custom: boolean; default: CriteriaValue; max_rules: number;
  history: { at: string; actor: string; changes: Partial<Record<keyof CriteriaValue, [unknown, unknown]>>; reason: string | null }[] };
const gradeLabel = (grade: string, L: Say) => riskLabel(grade.toLowerCase() as Risk, L);
// 판정 방식은 둘 중 하나(토글)
const MODES: RiskMode[] = ["rules", "score"];
const THRESHOLD_KEYS = ["critical", "high", "medium"] as const;
/** 조회 화면과 편집 창은 같은 방식 선택기와 설명을 쓴다. 조회 화면에서 다른 방식을 고르면 편집 창이 열린다. */
function RiskMethod({ mode, choose, meta }: { mode: RiskMode; choose: (mode: RiskMode) => void; meta?: ReactNode }) {
  const L = useL();
  return <div className="risk-method">
    <div className="risk-heading"><h3>{L("판정 방식", "Method")}</h3>{meta}</div>
    <Seg className="setting-options risk-mode" value={mode} label={L("판정 방식", "Method")} onChange={choose}
      options={MODES.map(id => ({ id, label: L(...MODE_TEXT[id][0]) }))} />
    <p className="risk-help">{L(...MODE_TEXT[mode][1])}</p>
  </div>;
}

function RuleGuide() {
  const L = useL();
  return <div className="risk-guide">
    <p className="risk-help">{L("노출된 자격증명에만 적용합니다. 한 항목에서 여러 값을 선택하면 하나만 일치해도 됩니다. 여러 항목을 설정하면 각 항목의 조건을 모두 충족해야 합니다.",
      "Only exposed credentials are evaluated. Match any selected value within a factor and all factors that have a condition.")}</p>
    <details>
      <summary>{L("적용 예시", "Example")}</summary>
      <p>{L("유효성에서 ‘활성’과 ‘거절됨’을, 노출 위치에서 ‘공개’를 선택하면 두 상태 중 하나이면서 공개된 경우에만 규칙을 적용합니다.",
        "For example, select Active and Rejected under Validity and Public under Exposure location. Either status matches, but the exposure must also be public.")}</p>
    </details>
  </div>;
}

/** 조건이 없는 첫 규칙은 그 아래 규칙이나 기본 등급보다 우선한다. */
function RuleFallback({ rules, level }: { rules: RiskRule[]; level: string }) {
  const L = useL();
  const index = rules.findIndex(rule => RISK_CONDITIONS.every(spec => !rule.when[spec.id]?.length));
  return <div className="risk-nomatch">
    <RiskTag level={(index < 0 ? level : rules[index].level).toLowerCase() as Risk} />
    <span>{index < 0 ? L("일치하는 규칙이 없을 때의 기본 등급", "Default level when no rule matches")
      : L(`조건이 없는 ${index + 1}번 규칙이 나머지 항목에 적용됩니다.`,
        `Rule ${index + 1} has no conditions and applies to all remaining items.`)}</span>
  </div>;
}

/** 미사용 기준은 기존 값을 유지하고, 필요할 때 펼쳐서 비교하거나 편집한다. */
function RiskSections({ mode, rules, score, error }: { mode: RiskMode; rules: ReactNode; score: ReactNode; error?: string | null }) {
  const L = useL();
  const other = mode === "rules" ? "score" : "rules";
  return <>
    {mode === "rules" ? rules : score}
    <details className="risk-inactive" key={other}>
      <summary>{L(...MODE_TEXT[other][0])}<span className="risk-origin">{L("지금 쓰지 않음", "Not in use")}</span>
        {other === "score" && error ? <span className="tone-bad">{error}</span> : null}
      </summary>
      {mode === "rules" ? score : rules}
    </details>
  </>;
}

function RiskCriteria() {
  const L = useL(), locale = useLocale(), toast = useToast(), saved = useSaved();
  const view = useApi<RiskCriteriaView>("settings/risk-criteria");
  // 바꾸기 창: 연 방식(토글에서 다른 방식을 누르면 그 방식으로 연다 — 저장 전에는 적용하지 않는다)
  const [open, setOpen] = useState<RiskMode | null>(null);
  const data = view.data;
  const from = (changed: boolean) => <span className={changed ? "risk-origin changed" : "risk-origin"}>
    {changed ? L("화면에서 변경", "Changed here") : L("기본값", "Default")}
  </span>;
  const historyLabels = [L("변경 시각", "When"), L("변경자", "By"), L("변경 내용", "Change")];
  const change = (key: string, [before, after]: [unknown, unknown]) => key === "default_level"
    ? L(`기본 등급 ${gradeLabel(String(before), L)} → ${gradeLabel(String(after), L)}`, `Default level ${gradeLabel(String(before), L)} → ${gradeLabel(String(after), L)}`)
    : key === "mode" ? L(`판정 방식 ${MODE_TEXT[before as RiskMode]?.[0][0] ?? before} → ${MODE_TEXT[after as RiskMode]?.[0][0] ?? after}`,
      `Method ${MODE_TEXT[before as RiskMode]?.[0][1] ?? before} → ${MODE_TEXT[after as RiskMode]?.[0][1] ?? after}`)
    : key === "rules" && Array.isArray(after) ? L(`조건 규칙 바뀜(${after.length}개)`, `Rules changed (${after.length})`)
    : key === "weights" ? L("가중치 바뀜", "Weights changed") : key === "ratios" ? L("반영 비율 바뀜", "Ratios changed")
    : key === "thresholds" ? L("등급 기준 점수 바뀜", "Level scores changed") : key;
  if (view.error) return <LoadFailed title={L("위험도 기준", "Risk criteria")} error={view.error} onRetry={view.reload} />;
  const base = data?.default;
  return <Card title={L("위험도 기준", "Risk criteria")} id="set-risk" className="list-card"
    right={data ? <button type="button" className="ghost-btn" onClick={() => setOpen(data.mode)}><Ic name="pencil" size={15} />{L("기준 변경", "Edit criteria")}</button> : null}>
    <CardBody className="risk-content">
      {!data || !base ? <Loading shape="settings" /> : <>
        <RiskMethod mode={data.mode} choose={next => { if (next !== data.mode) setOpen(next); }}
          meta={<><InfoTip text={L(`기본값 · ${MODE_TEXT[base.mode][0][0]}`, `Default · ${MODE_TEXT[base.mode][0][1]}`)} />{from(data.mode !== base.mode)}</>} />
        <RiskSections mode={data.mode} rules={<section className="risk-band">
          <div className="risk-heading">
            <h3>{L("조건 규칙", "Condition rules")} <InfoTip text={L(`기본값 · 규칙 ${base.rules.length}개`, `Default · ${base.rules.length} rules`)} /></h3>
            <span className="risk-count">{L(`${data.rules.length}개`, String(data.rules.length))}</span>
            {from(!sameRules(data.rules, base.rules) || data.default_level !== base.default_level)}
          </div>
          <RuleGuide />
          <RiskMatrixView rules={data.rules} />
          <RuleFallback rules={data.rules} level={data.default_level} />
        </section>} score={<ScoreBands value={data} base={base} origin={from} />} />
        <section className="risk-band risk-history">
          <h3>{L("변경 이력", "Change history")}</h3>
          <p className="set-note">{L("바꾸면 지금까지 찾은 노출의 위험도를 새 기준으로 다시 매깁니다. 등급이 바뀐 발견은 SIEM에 등급 갱신으로 나가고 Slack·웹훅 알림은 보내지 않습니다.",
            "A change re-rates the exposures found so far. Findings whose level changes go to the SIEM as updates; no Slack or webhook alert is sent.")}</p>
          {data.history.length ? <div className="table-wrap"><table className="tbl">
            <thead><tr>{historyLabels.map(label => <th scope="col" key={label}>{label}</th>)}</tr></thead>
            <tbody>{data.history.map(item => <tr key={`${item.at}:${item.actor}`}>
              <td data-label={historyLabels[0]}>{fmtDT(item.at, locale)}</td>
              <td data-label={historyLabels[1]}>{actorLabel(item.actor, L)}</td>
              <td data-label={historyLabels[2]}>{Object.entries(item.changes).map(([key, pair]) => change(key, pair as [unknown, unknown])).join(", ")}</td>
            </tr>)}</tbody>
          </table></div> : <p className="meta">{L("아직 바꾼 기록이 없습니다.", "Not changed yet.")}</p>}
        </section>
      </>}
    </CardBody>
    {open && data ? <RiskCriteriaForm data={data} initialMode={open} onClose={() => setOpen(null)}
      onDone={() => { setOpen(null); toast(L("위험도 기준을 바꿨습니다.", "Risk criteria changed.")); view.reload(); saved(); }} /> : null}
  </Card>;
}

/** 조건 규칙 표(보기): 순서 · 요소 넷 · 등급 */
function RiskMatrixView({ rules }: { rules: RiskRule[] }) {
  const L = useL();
  return <div className="risk-table"><table className="tbl risk-matrix">
    <thead><tr><th scope="col" className="col-sm">{L("순서", "Order")}</th>
      {RISK_CONDITIONS.map(spec => <th scope="col" key={spec.id}>{L(...spec.label)}</th>)}<th scope="col" className="col-sm">{L("등급", "Level")}</th></tr></thead>
    <tbody>{rules.length ? rules.map((rule, index) => <tr key={index}>
      <td className="col-sm num" data-label={L("순서", "Order")}>{index + 1}</td>
      {RISK_CONDITIONS.map(spec => <td key={spec.id} data-label={L(...spec.label)} className={rule.when[spec.id]?.length ? "risk-picked" : "risk-any"}>{cellText(rule, spec.id, L)}</td>)}
      <td className="col-sm" data-label={L("등급", "Level")}><RiskTag level={rule.level.toLowerCase() as Risk} /></td>
    </tr>) : <EmptyRow colSpan={6}>{L("규칙이 없습니다.", "No rules.")}</EmptyRow>}</tbody>
  </table></div>;
}

/** 고치는 중인 규칙(목록 순서를 바꿔도 칸이 섞이지 않게 key를 붙인다) */
type DraftRule = RiskRule & { key: number };
const anyWhen = (): RiskRule["when"] => ({ validity: [], exposure: [], privilege: [], credential_kind: [] });
const plainRules = (rules: RiskRule[]) => rules.map(({ when, level }) => ({ when, level }));
/** 0~100 정수 글이면 그 수, 아니면 NaN */
const whole = (text: string) => /^\d{1,3}$/.test(text.trim()) && Number(text) <= 100 ? Number(text) : NaN;

/** 규칙 순서는 판정에 영향을 주지만 JSON 객체의 키 순서는 무관하다. */
const sameRules = (a: RiskRule[], b: RiskRule[]) => a.length === b.length && a.every((row, i) =>
  row.level === b[i].level && RISK_CONDITIONS.every(({ id }) =>
    JSON.stringify(row.when[id] ?? []) === JSON.stringify(b[i].when[id] ?? [])));

function scoreTexts(value: CriteriaValue) {
  return {
    weights: Object.fromEntries(RISK_CONDITIONS.map(spec => [spec.id, String(value.weights[spec.id])])) as Record<RiskCondition, string>,
    ratios: Object.fromEntries(RISK_CONDITIONS.map(spec => [spec.id, Object.fromEntries(spec.choices.map(([choice]) => [choice, String(value.ratios[spec.id][choice])]))])) as Record<RiskCondition, Record<string, string>>,
    thresholds: Object.fromEntries(THRESHOLD_KEYS.map(key => [key, String(value.thresholds[key])])) as Record<typeof THRESHOLD_KEYS[number], string>,
  };
}
type ScoreTexts = ReturnType<typeof scoreTexts>;
type ScoreEdit = { numbers: ScoreTexts; change: (next: ScoreTexts) => void; busy: boolean;
  sumError: string | null; ratioError: boolean; orderError: string | null };

function RiskNumber({ label, unit, value, disabled, change }: {
  label: string; unit: string; value: string; disabled?: boolean; change?: (text: string) => void;
}) {
  const L = useL();
  const invalid = Number.isNaN(whole(value));
  const Field = change ? "label" : "span";
  return <Field className={cls("risk-number", !!change && "editable", invalid && "invalid")}>
    {change ? <input aria-label={label} value={value} inputMode="numeric" maxLength={3} disabled={disabled}
      aria-invalid={invalid} data-tip={invalid ? L("0~100 정수", "Whole number from 0 to 100") : undefined}
      onChange={event => change(event.target.value)} /> : <b>{value}</b>}
    <span>{unit}</span>
  </Field>;
}

/** 조회·편집에서 같은 순서로 가중치, 비율, 실제 반영 점수를 보여 준다. 엔진과 같이 소수 첫째 자리로 반올림한다. */
function ScoreBands({ value, base, origin, edit }: {
  value: CriteriaValue; base: CriteriaValue; origin?: (changed: boolean) => ReactNode; edit?: ScoreEdit;
}) {
  const L = useL();
  const n = edit?.numbers ?? scoreTexts(value);
  const changed = RISK_CONDITIONS.some(({ id, choices }) => value.weights[id] !== base.weights[id]
    || choices.some(([key]) => value.ratios[id][key] !== base.ratios[id][key]));
  const points = L("점", " pts");
  return <>
    <section className="risk-band">
      <div className="risk-heading">
        <h3>{L("가중치와 반영 비율", "Weights and ratios")} <InfoTip text={L(
          `기본값 · ${RISK_CONDITIONS.map(spec => `${spec.label[0]} ${base.weights[spec.id]}점`).join(" · ")}`,
          `Default · ${RISK_CONDITIONS.map(spec => `${spec.label[1]} ${base.weights[spec.id]}`).join(" · ")}`)} /></h3>
        {origin?.(changed)}
        <span className={cls("risk-total", !!edit?.sumError && "bad")} role="status">
          <Ic name={edit?.sumError ? "alert" : "checkCircle"} size={16} />
          {edit?.sumError ?? L("가중치 합계 100점", "Total weight 100 pts")}
        </span>
      </div>
      <p className="risk-help">{L("요소 점수 = 가중치 × 반영 비율(%)", "Factor score = weight × ratio (%)")}</p>
      <div className="risk-factor-grid">
        {RISK_CONDITIONS.map(({ id, label, choices }) => <div key={id} className="risk-factor">
          <div className="risk-weight">
            <b>{L(...label)}</b>
            <RiskNumber label={L(`${label[0]} 가중치(점)`, `${label[1]} weight (pts)`)} unit={points} value={n.weights[id]} disabled={edit?.busy}
              change={edit && (text => edit.change({ ...n, weights: { ...n.weights, [id]: text } }))} />
          </div>
          <div className="risk-ratios">
            {choices.map(([key, ko, en]) => {
              const score = Math.round(value.weights[id] * value.ratios[id][key] / 10) / 10;
              return <div key={key} className="risk-ratio">
                <span>{L(ko, en)}</span>
                <div className="risk-calculation">
                  <RiskNumber label={L(`${label[0]} ${ko} 반영 비율(%)`, `${label[1]} ${en} ratio (%)`)} unit="%" value={n.ratios[id][key]} disabled={edit?.busy}
                    change={edit && (text => edit.change({ ...n, ratios: { ...n.ratios, [id]: { ...n.ratios[id], [key]: text } } }))} />
                  <span aria-hidden="true">→</span>
                  <span className="risk-points">{Number.isFinite(score) ? `${score}${points}` : "…"}</span>
                </div>
              </div>;
            })}
          </div>
        </div>)}
      </div>
      {edit?.ratioError ? <p className="risk-error" role="alert">{L("반영 비율(%) · 0~100 정수", "Ratios (%) · Whole numbers from 0 to 100")}</p> : null}
    </section>
    <section className="risk-band risk-level-band">
      <div className="risk-heading">
        <h3>{L("등급 기준 점수", "Level scores")} <InfoTip text={L(
          `기본값 · 심각 ${base.thresholds.critical} · 높음 ${base.thresholds.high} · 보통 ${base.thresholds.medium}`,
          `Default · Critical ${base.thresholds.critical} · High ${base.thresholds.high} · Medium ${base.thresholds.medium}`)} /></h3>
        {origin?.(THRESHOLD_KEYS.some(key => value.thresholds[key] !== base.thresholds[key]))}
      </div>
      <div className="risk-limits">
        {THRESHOLD_KEYS.map(key => <div key={key} className={key}>
          <b>{riskLabel(key, L)}</b>
          <RiskNumber label={L(`${riskLabel(key, L)} (점 이상)`, `${riskLabel(key, L)} (pts or more)`)}
            unit={L("점 이상", "+ pts")} value={n.thresholds[key]} disabled={edit?.busy}
            change={edit && (text => edit.change({ ...n, thresholds: { ...n.thresholds, [key]: text } }))} />
        </div>)}
        <div className="low"><b>{riskLabel("low", L)}</b>
          <output className="risk-number">{Number.isNaN(value.thresholds.medium) ? "…" : <>
            {L("", "Below ")}<b>{value.thresholds.medium}</b><span>{L("점 미만", "pts")}</span>
          </>}</output>
        </div>
      </div>
      {edit?.orderError ? <p className="risk-error" role="alert">{edit.orderError}</p> : null}
    </section>
  </>;
}

function RiskCriteriaForm({ data, initialMode, onClose, onDone }: { data: RiskCriteriaView; initialMode: RiskMode; onClose: () => void; onDone: () => void }) {
  const L = useL(), toast = useToast();
  const keys = useRef(0);
  const draft = (rules: RiskRule[]): DraftRule[] => rules.map(rule => ({ when: { ...anyWhen(), ...rule.when }, level: rule.level, key: keys.current++ }));
  const [mode, setMode] = useState<RiskMode>(initialMode);
  const [numbers, setNumbers] = useState(() => scoreTexts(data));
  const [rules, setRules] = useState(() => draft(data.rules));
  const [fallback, setFallback] = useState<Level>(data.default_level as Level);
  const [busy, setBusy] = useState(false);
  const weights = Object.fromEntries(RISK_CONDITIONS.map(spec => [spec.id, whole(numbers.weights[spec.id])])) as Record<RiskCondition, number>;
  const ratios = Object.fromEntries(RISK_CONDITIONS.map(spec => [spec.id, Object.fromEntries(spec.choices.map(([choice]) => [choice, whole(numbers.ratios[spec.id][choice])]))])) as CriteriaValue["ratios"];
  const thresholds = Object.fromEntries(THRESHOLD_KEYS.map(key => [key, whole(numbers.thresholds[key])])) as CriteriaValue["thresholds"];
  const sum = Object.values(weights).reduce((total, value) => total + value, 0);
  const badRatio = Object.values(ratios).some(row => Object.values(row).some(Number.isNaN));
  const sumProblem = Number.isNaN(sum) ? L("가중치는 0~100 정수입니다", "Weights are whole numbers from 0 to 100")
    : sum !== 100 ? L(`가중치 합이 100이어야 합니다(지금 ${sum})`, `The weights must add up to 100 (now ${sum})`) : null;
  const orderProblem = THRESHOLD_KEYS.some(key => Number.isNaN(thresholds[key])) ? L("기준 점수는 0~100 정수입니다", "Scores are whole numbers from 0 to 100")
    : !(thresholds.critical > thresholds.high && thresholds.high > thresholds.medium) ? L("심각 > 높음 > 보통 순서여야 합니다", "Must be Critical > High > Medium") : null;
  const value = { mode, weights, ratios, thresholds, rules: plainRules(rules), default_level: fallback };
  const same = mode === data.mode && fallback === data.default_level && sameRules(rules, data.rules)
    && THRESHOLD_KEYS.every(key => thresholds[key] === data.thresholds[key])
    && RISK_CONDITIONS.every(({ id, choices }) => weights[id] === data.weights[id]
      && choices.every(([key]) => ratios[id][key] === data.ratios[id][key]));
  const update = (key: number, change: Partial<RiskRule>) => setRules(list => list.map(rule => rule.key === key ? { ...rule, ...change } : rule));
  const move = (index: number, by: number) => setRules(list => {
    const next = [...list];
    [next[index], next[index + by]] = [next[index + by], next[index]];
    return next;
  });
  const levelOptions = LEVELS.map(id => ({ id, label: gradeLabel(id, L) }));
  const submit = async () => {
    setBusy(true);
    try { await sendKeyed("settings/risk-criteria", "PUT", value); onDone(); }
    catch (error) { toast(reasonText(error, L), "bad"); } finally { setBusy(false); }
  };
  const scoreError = sumProblem ?? orderProblem ?? (badRatio ? L("반영 비율(%) · 0~100 정수", "Ratios (%) · Whole numbers from 0 to 100") : null);
  const body = useRef<HTMLDivElement>(null);
  const choose = (next: RiskMode) => {
    if (busy || next === mode) return;
    setMode(next);
    body.current?.scrollTo({ top: 0 });
  };
  const reset = () => {
    setMode(data.default.mode);
    setNumbers(scoreTexts(data.default));
    setRules(draft(data.default.rules));
    setFallback(data.default.default_level as Level);
    body.current?.scrollTo({ top: 0 });
  };
  const ruleEditor = <section className="risk-band">
    <div className="risk-heading">
      <h3>{L("조건 규칙", "Condition rules")}</h3>
      <span className="risk-count">{rules.length} / {data.max_rules}</span>
    </div>
    <RuleGuide />
    <div className="risk-table"><table className="tbl risk-matrix risk-matrix-edit">
      <thead><tr><th scope="col" className="col-sm">{L("순서", "Order")}</th>
        {RISK_CONDITIONS.map(spec => <th scope="col" key={spec.id}>{L(...spec.label)}</th>)}<th scope="col">{L("등급", "Level")}</th><th scope="col"><span className="vh">{L("지우기", "Delete")}</span></th></tr></thead>
      <tbody>{rules.length ? rules.map((rule, index) => {
        const name = L(`규칙 ${index + 1}`, `Rule ${index + 1}`);
        return <tr key={rule.key} className="risk-rule-edit" aria-label={name}>
          <td className="col-sm" data-label={L("순서", "Order")}><div className="risk-rule-head"><b>{index + 1}</b>
            <button type="button" className="icon-btn" disabled={busy || index === 0} aria-label={L(`${name} 위로`, `Move ${name} up`)} data-tip={L("위로", "Up")}
              onClick={() => move(index, -1)}><Ic name="up" size={16} /></button>
            <button type="button" className="icon-btn" disabled={busy || index === rules.length - 1} aria-label={L(`${name} 아래로`, `Move ${name} down`)} data-tip={L("아래로", "Down")}
              onClick={() => move(index, 1)}><Ic name="down" size={16} /></button></div></td>
          {RISK_CONDITIONS.map(spec => <td key={spec.id} data-label={L(...spec.label)}
            className={rule.when[spec.id].length ? "risk-picked" : "risk-any"}
            data-tip={rule.when[spec.id].length > 2 ? cellText(rule, spec.id, L) : undefined}><MultiSelectField label={L(`${name} ${spec.label[0]}`, `${name} ${spec.label[1]}`)} value={rule.when[spec.id]}
            emptyText={L("조건 없음", "No condition")} disabled={busy} options={spec.choices.map(([id, ko, en]) => ({ id, label: L(ko, en) }))}
            onChange={picked => update(rule.key, { when: { ...rule.when, [spec.id]: spec.choices.map(([id]) => id).filter(id => picked.includes(id)) } })} /></td>)}
          <td className={`risk-grade ${rule.level.toLowerCase()}`} data-label={L("등급", "Level")}><SelectField label={L(`${name} 등급`, `${name} level`)} value={rule.level as Level} options={levelOptions} disabled={busy} onChange={level => update(rule.key, { level })} /></td>
          <td><button type="button" className="icon-btn" disabled={busy} aria-label={L(`${name} 지우기`, `Delete ${name}`)} data-tip={L("지우기", "Delete")}
            onClick={() => setRules(list => list.filter(item => item.key !== rule.key))}><Ic name="trash" size={16} /></button></td>
        </tr>;
      }) : <EmptyRow colSpan={7}>{L("규칙이 없습니다.", "No rules.")}</EmptyRow>}</tbody>
    </table></div>
    <div className="risk-rule-tools">
      <button type="button" className="ghost-btn" disabled={busy || rules.length >= data.max_rules}
        onClick={() => setRules(list => [...list, { when: anyWhen(), level: "MEDIUM", key: keys.current++ }])}><Ic name="plus" size={16} />{L("규칙 추가", "Add rule")}</button>
      <SelectField label={L("기본 등급", "Default level")} tip={L("기본 등급(조건 없음 줄이 없을 때)", "Default level without a no-condition row")}
        value={fallback} options={levelOptions} disabled={busy} onChange={setFallback} />
    </div>
    <RuleFallback rules={rules} level={fallback} />
  </section>;
  return <Modal onClose={onClose} labelledBy="set-risk-form" size="wide" className="risk-editor" dismissable={!busy}>
    <div className="risk-editor-head">
      <h2 id="set-risk-form">{L("위험도 기준 변경", "Edit risk criteria")}</h2>
      <RiskMethod mode={mode} choose={choose} />
    </div>
    <div className="risk-content risk-editor-body" ref={body}>
      <RiskSections mode={mode} error={scoreError} rules={ruleEditor} score={<ScoreBands value={value} base={data.default}
        edit={{ numbers, change: setNumbers, busy, sumError: sumProblem, ratioError: badRatio, orderError: orderProblem }} />} />
    </div>
    <div className="modal-foot">
      <button type="button" className="ghost-btn" disabled={busy} onClick={reset}><Ic name="refresh" size={15} />{L("기본값으로 되돌리기", "Reset to defaults")}</button>
      {mode === "rules" && scoreError ? <button type="button" className="risk-error" onClick={() => choose("score")}>{scoreError}</button> : null}
      <button type="button" className="ghost-btn" disabled={busy} onClick={onClose}>{L("취소", "Cancel")}</button>
      <button type="button" className="primary-btn" disabled={busy || same || !!scoreError} onClick={() => void submit()}>
        {busy ? L("저장 중", "Saving") : L("저장", "Save")}
      </button>
    </div>
  </Modal>;
}

/** 역할에 묶인 IdP 그룹 한 줄 */
function LoadFailed({ title, error, onRetry }: { title: string; error: unknown; onRetry: () => void }) {
  const L = useL();
  return <Card title={title} className="list-card"><CardBody>
    <ErrorLine onRetry={onRetry}>{L(`${josa(title, "을/를")} 불러오지 못했습니다`, `Could not load ${title}`)} · {reasonText(error, L)}</ErrorLine>
  </CardBody></Card>;
}

/* ---------- 검증 ---------- */

/** 노출 자격증명 유효성 확인 스위치: 활성 여부 확인(확인 방법이 있는 모든 탐지 룰을 한 번에), 유료 조회 허용, 회사 서버 주소, 로그인해서 확인, GitHub 추가 호스트 확인 */
function Verification() {
  const L = useL();
  const locale = useLocale();
  const verify = useApi<Toggle>("settings/credential-verification");
  const cross = useApi<Toggle>("settings/cross-host-verification");
  const saves = { verify: useSave<Toggle>(verify.replace), cross: useSave<Toggle>(cross.replace) };
  const failed = verify.error || cross.error;
  if (failed) return <LoadFailed title={L("노출 자격증명 유효성 확인", "Exposed credential check")} onRetry={() => { verify.reload(); cross.reload(); }} error={failed} />;
  if (!verify.data || !cross.data) return <Loading shape="settings" />;
  const on = verify.data.enabled;
  const locked = L("설치 설정 CREDENTIAL_VERIFICATION_MODE=disabled로 꺼 두었습니다.", "The installation's CREDENTIAL_VERIFICATION_MODE=disabled keeps it off.");
  // 첫 줄 스위치가 꺼지면 아래 줄은 돌지 않는다 — 스위치·상태 글도 줄 제목과 같은 이름(결정 뒤 "SaaS·클라우드 검증"·"교차 호스트 확인"·"검증이 꺼져"가 남았다)
  const offText = L("‘활성 여부 확인’이 꺼져 있어 실행하지 않습니다.", "‘Activity check’ is off, so this does not run.");
  // 이름: 노출된(찾은) 자격증명을 그 서비스에 물어 유효성·권한·주인 계정을 알아낸다 — "발견 자격증명 검증"·"찾은 키 확인"이 섞였다
  // 줄 이름은 말투 대신 짧은 라벨: "서비스에 물어 확인"→"활성 여부 확인"(목록·상세의 "활성 여부"와 같은 말), "과금되는 확인 호출"→"유료 조회 허용",
  // "다른 GitHub 호스트 확인"→"GitHub 추가 호스트 확인"
  return <Card title={L("노출 자격증명 유효성 확인", "Exposed credential check")} id="set-verification" className="list-card">
    <CardBody>
      <Row title={<>{L("활성 여부 확인", "Activity check")} <InfoTip text={L(
        "기본값 · 활성화\n확인 방법이 있는 모든 탐지 룰에 한 번에 적용됩니다. 발견한 토큰으로 인증하면 마지막 사용 시각과 접속 IP가 서비스에 남아 실제 사용 기록과 구분하기 어려울 수 있습니다.",
        "Enabled by default. Applies to all rules with a check. Read-only checks may record the time and IP address in the issuing service’s usage history.")} /></>}
        text={L("확인한 유효성과 권한을 위험도에 반영합니다.", "Validity and permissions are used to assess risk.")}
        state={!verify.data.installation_allows ? locked : whoChanged(verify.data, L, locale, "")}
        control={<Switch checked={verify.data.switch} label={L("활성 여부 확인", "Activity check")} disabled={saves.verify.busy || switchLocked(verify.data.installation_allows, verify.data.switch)}
          onChange={enabled => void saves.verify.save("settings/credential-verification", { enabled })} />} />
      {verify.data.billable !== undefined ? <Row title={<>{L("유료 조회 허용", "Allow paid lookups")} <InfoTip text={L(
        "기본값 · 활성화\nX 사용자 토큰, 월 요청 한도를 쓰는 Beamer 등", "Enabled by default. Examples include X user tokens and Beamer requests that count toward the monthly quota.")} /></>}
        text={<><span className="set-para">{L("무료로 확인할 수 없는 자격증명은 발급 서비스에 한 번만 조회합니다.",
          "If no free check is available, the issuing service is queried once per credential.")}</span>
          <span className="set-para">{L("서비스에 따라 요금이 발생하거나 월 사용량이 차감됩니다.",
            "The service may charge a fee or count the request against your monthly allowance.")}</span></>}
        state={!on ? offText : whoChanged(verify.data, L, locale, "")}
        control={<Switch checked={verify.data.billable} label={L("유료 조회 허용", "Allow paid lookups")} disabled={saves.verify.busy || !verify.data.installation_allows}
          onChange={billable => void saves.verify.save("settings/credential-verification", { billable })} />} /> : null}
      {verify.data.allowed_hosts !== undefined ? <Row
        title={<><label htmlFor="verify-allowed-hosts">{L("회사 서버 주소", "Company server addresses")}</label> <InfoTip text={L(
          "기본값 · 비어 있음\n자체 설치 서비스(Vault·SonarQube 등)와 DB의 키는 같은 파일에 적힌 주소가 여기 있을 때만 그 주소로 확인합니다. 주소를 승인하기 전에는 원문 키를 그곳으로 보내지 않습니다.",
          "Empty by default. For self-hosted services and databases, a check is only sent to an address found in the same file if the address is approved here.")} />
          {on ? <span className="verify-host-count">{L(`${verify.data.allowed_hosts.length}개`, `${verify.data.allowed_hosts.length} listed`)}</span> : null}</>}
        text={L("등록한 서버에서만 사내 서비스와 DB 자격증명의 유효성을 확인합니다. 클라우드 DB도 포함됩니다.",
          "Credentials for internal services and databases, including cloud databases, are checked only on listed servers.")}
        state={!on ? offText : undefined}>
        <AllowedHosts hosts={verify.data.allowed_hosts} busy={saves.verify.busy || !verify.data.installation_allows}
          save={hosts => void saves.verify.save("settings/credential-verification", { allowed_hosts: hosts })} />
      </Row> : null}
      {verify.data.intrusive !== undefined ? <Row title={<>{L("로그인해서 확인", "Check by signing in")} <InfoTip text={L(
        "기본값 · 비활성화\n확인 호출이 없는 일부 키는 그 키로 로그인하거나 데이터를 조금 읽어야 확인됩니다.",
        "Disabled by default. Some credentials can only be checked by signing in or reading a small amount of data.")} /></>}
        text={L("서비스에 로그인 기록이 남고 계정이 잠길 수 있습니다.", "The service logs the sign-in and may lock the account.")}
        state={!on ? offText : whoChanged(verify.data, L, locale, "")}
        control={<Switch checked={verify.data.intrusive} label={L("로그인해서 확인", "Check by signing in")} disabled={saves.verify.busy || !verify.data.installation_allows}
          onChange={intrusive => void saves.verify.save("settings/credential-verification", { intrusive })} />} /> : null}
      <Row title={<>{L("GitHub 추가 호스트 확인", "Additional GitHub hosts")} <InfoTip text={L(
        "기본값 · 비활성화\n등록한 다른 GitHub 호스트(Enterprise Server 포함)에도 확인합니다.",
        "Disabled by default. Includes registered GitHub Enterprise Server hosts.")} /></>}
        text={L("확인이 거부되면 등록된 다른 GitHub 서버에도 토큰을 보냅니다.",
          "If the original host rejects the token, it is sent to another registered GitHub server.")}
        state={!cross.data.installation_allows ? locked
          : cross.data.switch && !on ? offText
            : whoChanged(cross.data, L, locale, "")}
        control={<Switch checked={cross.data.switch} label={L("GitHub 추가 호스트 확인", "Additional GitHub hosts")} disabled={saves.cross.busy || switchLocked(cross.data.installation_allows, cross.data.switch)}
          onChange={enabled => void saves.cross.save("settings/cross-host-verification", { enabled })} />} />
    </CardBody>
  </Card>;
}

/**
 * 회사 서버 주소 입력: 한 줄에 하나, 칸을 벗어나면 저장(바뀐 때만)
 *
 * @param hosts 저장된 주소
 * @param busy 저장 중이거나 잠김
 * @param save 저장
 */
function AllowedHosts({ hosts, busy, save }: { hosts: string[]; busy: boolean; save: (hosts: string[]) => void }) {
  const L = useL();
  const [typed, setTyped] = useState<string | null>(null);
  const text = typed ?? hosts.join("\n");
  const commit = () => {
    if (typed === null) return;
    const next = typed.split(/[\s,]+/).map(item => item.trim().toLowerCase()).filter(Boolean);
    setTyped(null);
    if (next.join("\n") !== hosts.join("\n")) save(next);
  };
  return <div className="field">
    <textarea id="verify-allowed-hosts" aria-label={L("회사 서버 주소", "Company server addresses")} aria-describedby="verify-host-help"
      rows={Math.min(5, Math.max(2, text.split("\n").length))} value={text} spellCheck={false}
      autoComplete="off" disabled={busy} onChange={event => setTyped(event.target.value)} onBlur={commit} />
    <span className="meta" id="verify-host-help">{L("서버 주소와 포트를 한 줄에 하나씩 입력하세요.", "Enter one server address and port per line.")} <code>db.example.com:5432</code></span>
  </div>;
}

/* ---------- 스캔 시작 조건 ---------- */

/** 스캔 시작 조건: 주기적 검사, 변경 감지, Notion 변경 알림, 고객 큐, 탐지 알림 */
function ScanTriggers() {
  const L = useL();
  const locale = useLocale();
  const zone = useDisplayTimezone();
  const view = useApi<Triggers>("settings/scan-triggers");
  const { busy, save } = useSave<Triggers>(view.replace);
  if (view.error) return <LoadFailed title={L("검사 시작 조건", "Scan triggers")} onRetry={view.reload} error={view.error} />;
  if (!view.data) return <Loading shape="settings" />;
  const t = view.data;
  const put = (body: Record<string, unknown>) => save("settings/scan-triggers", body);
  const intervals = Object.values(t.change_feeds.minutes).filter(min => min > 0);
  const feedMinutes = intervals.length ? Math.min(...intervals) : 0;
  const { full_scan_default_minutes: minutes, full_scan_start_minute: start } = t.schedules;
  const schedule = scanWindow(minutes, start, zone, L);
  const active = <span className="igs ok" data-tip={L("설치 시 지정한 설정입니다.", "Configured at installation.")}>
    <span className="dot" />{L("활성화", "Enabled")}</span>;
  const inactive = <StateChip>{L("비활성화", "Disabled")}</StateChip>;
  return <div id="set-triggers">
    <Card title={L("검사 일정", "Scan schedule")}>
      <CardBody className="scan-panel">
        <div className="st-row">
          <div className="st-row-t">
            <b>{L("주기적 검사", "Scheduled scans")} <InfoTip text={L("승인된 범위를 각 범위에 지정한 주기로 검사합니다. ‘직접 시작할 때만’을 선택한 범위는 제외합니다.",
              "Scans each approved scope on its own schedule. Scopes set to 'Only when started' are excluded.")} /></b>
            <div className="st-row-x">{schedule}</div>
          </div>
          {minutes ? active : inactive}
        </div>
        <div className="st-row">
          <div className="st-row-t">
            <b>{L("변경 내역 조회", "Change feeds")}</b>
            {feedMinutes ? <div className="st-row-x">{L(`${feedMinutes}분마다 ‘변경 지점만 검사’ 대상의 변경 내역을 확인합니다.`,
              `Checks for updates every ${feedMinutes} minutes for targets set to “Scan changes only”.`)}</div> : null}
          </div>
          {feedMinutes ? active : inactive}
        </div>
      </CardBody>
    </Card>
    <Card title={L("변경 알림", "Change notifications")}>
      <CardBody className="scan-panel">
        {(Object.keys(QUEUES) as QueueKind[]).map(kind => <QueueRow key={kind} kind={kind} queue={t[kind]} busy={busy} put={put} />)}
        <NotionWebhooks />
        <SvnHookRow />
        {t.updated_by ? <p className="meta">{whoChanged(t, L, locale, "")}</p> : null}
      </CardBody>
    </Card>
  </div>;
}

/**
 * 변경점 검사의 SVN 커밋 직후 알림 한 줄: 상태와 설정 창(연동 서비스 › 기타 설정과 같은 창, 같은 API) — 같은 종류인 Notion 변경 알림·
 * 메시지 큐는 이 묶음에 있는데 SVN만 연동 서비스에 있었다. 연동 서비스처럼 SVN 연결이 있을 때만
 */
function SvnHookRow() {
  const L = useL();
  const { connections } = useConnectionStatus();
  const [open, setOpen] = useState(false);
  if (!connections.data?.some(c => c.provider === "svn")) return null;
  const { State, Modal: HookModal } = SVN_HOOK_SETTING;
  return <>
    <div className="st-row">
      <div className="st-row-t"><b>{SVN_HOOK_SETTING.title(L)} <InfoTip text={SVN_HOOK_SETTING.text(L)} /></b>
        <div className="st-row-x"><State /></div></div>
      <button type="button" className="ghost-btn" onClick={() => setOpen(true)}>{L("설정 열기", "Open settings")}</button>
    </div>
    {open ? <HookModal onClose={() => setOpen(false)} /> : null}
  </>;
}

/** 설치 파일 크기 상한 응답(settings/collector-limits) */
type FileLimit = Changed & { max_object_mib: number; choices: number[] };

/** 설치 파일 크기 상한: 이보다 큰 파일은 읽지 못한 것으로 센다(다시 시작 없이 다음 검사부터) */
function FileSizeLimit() {
  const L = useL();
  const locale = useLocale();
  const view = useApi<FileLimit>("settings/collector-limits");
  const { busy, save } = useSave<FileLimit>(view.replace);
  if (view.error) return <LoadFailed title={L("파일 크기 상한", "File size limit")} onRetry={view.reload} error={view.error} />;
  if (!view.data) return <Loading shape="settings" />;
  const v = view.data;
  return <Card id="set-file-limit" title={L("검사 한도", "Scan limits")}>
    <CardBody className="scan-panel">
      <Row title={L("최대 파일 크기", "Maximum file size")}
        text={<>{L("이보다 큰 파일은 읽지 못한 것으로 집계합니다.", "Larger files are counted as unread.")}{" "}<br />
          {L("연동별 상한은 이 값까지만 지정할 수 있습니다. 상한을 높이면 메모리 사용량이 늘어납니다.",
            "Each integration can set a limit up to this value. Increasing the limit uses more worker memory.")}</>}
        state={whoChanged(v, L, locale, L(`기본값 · ${v.choices[0]} MiB`, `Default · ${v.choices[0]} MiB`))}
        control={<Seg className="setting-options" value={String(v.max_object_mib)} label={L("최대 파일 크기", "Maximum file size")}
          options={v.choices.map(mib => ({ id: String(mib), label: `${mib} MiB` }))}
          onChange={mib => { if (!busy) void save("settings/collector-limits", { max_object_mib: Number(mib) }); }} />} />
    </CardBody>
  </Card>;
}

/** 고객 큐 한 줄: 켜기, 묶을 범위 프로필, 정확한 주소, 전용 큐 확인 */
function QueueRow({ kind, queue, busy, put }: {
  kind: QueueKind; queue: Queue; busy: boolean; put: (body: Record<string, unknown>) => Promise<boolean>;
}) {
  const L = useL();
  const spec = QUEUES[kind];
  const address = String(queue[spec.address] ?? "");
  const [typed, setTyped] = useState<string | null>(null);
  const path = "settings/scan-triggers/bindable-profiles/page";
  const pages = usePageHistory<string | null>(queue.profile_id, null);
  const query = new URLSearchParams();
  if (queue.profile_id) query.set("selected", queue.profile_id);
  if (pages.position) query.set("cursor", pages.position);
  const candidates = useApi<{ items: Bindable[]; next_cursor: string | null; selected: Bindable | null }>(`${path}?${query}`);
  const profiles = candidates.data?.items ?? null;
  const current = candidates.data?.selected;
  const listed = current && !profiles?.some(p => p.id === current.id) ? [current, ...(profiles ?? [])] : profiles ?? [];
  // 목록을 읽는 중이거나 읽지 못했을 때 묶인 프로필이 더 이상 유효하지 않다고 단정하지 않는다.
  const bound = queue.profile_id && !listed.some(p => p.id === queue.profile_id)
    ? queue.profile_name ?? (queue.profile_bindable === false
      ? L("조건에서 벗어난 검사 범위", "Scope no longer eligible")
      : L("지금 묶인 검사 범위", "Currently bound scope")) : null;
  const commit = async () => {
    if (typed === null || typed.trim() === address) { setTyped(null); return; }
    if (await put({ [`${kind}_${spec.address}`]: typed.trim() })) setTyped(null);
  };
  const blocked = queue.switch ? blockedText(queue.blocked_by, L) : null;
  const missingAddress = Boolean(blocked && queue.blocked_by?.endsWith("_MISSING"));
  return <>
    <div className="st-row">
      <div className="st-row-t">
        <b>{L("메시지 큐 알림", "Queue notifications")} <InfoTip text={`${spec.name} · ${L(...spec.text)} ${L("켜려면 승인된 검사 범위와 큐 주소가 필요합니다.", "Turning it on needs an approved scan scope and a queue address.")}`} /></b>
        <div className="st-row-x">{L(`${spec.name}로 알림을 받으면 변경된 부분만 검사합니다.`,
          `Scans only the changes reported through ${spec.name}.`)}</div>
        {blocked && !missingAddress ? <div className="set-warn" role="status">{blocked}</div> : null}
      </div>
      <Switch checked={queue.switch} label={L(`메시지 큐 알림 · ${spec.name}`, `Queue notifications · ${spec.name}`)}
        disabled={busy} onChange={next => void put({ [`${kind}_enabled`]: next })} />
    </div>
    {queue.switch ? <div className="set-grid wide queue-grid">
      <div className="field">
        <label htmlFor={`${kind}-profile`}>{L("승인된 검사 범위", "Approved scan scope")}</label>
        <select id={`${kind}-profile`} value={queue.profile_id} disabled={busy}
          onChange={event => void put({ [`${kind}_profile_id`]: event.target.value })}>
          <option value="">{L("검사 범위 고르기", "Choose a scan scope")}</option>
          {bound ? <option value={queue.profile_id}>{bound}</option> : null}
          {listed.map(p => <option key={p.id} value={p.id}>{p.connection ? `${p.connection} · ` : ""}{p.name} · v{p.version}</option>)}
        </select>
        {profiles && !profiles.length && !bound ? <div className="subtle small">{L("묶을 수 있는 승인된 검사 범위가 없습니다.", "No approved scan scope can be bound.")}</div> : null}
        {candidates.error ? <ErrorLine onRetry={candidates.reload}>{reasonText(candidates.error, L)}</ErrorLine> : null}
        {pages.page > 1 || candidates.data?.next_cursor ? <PageNavigation {...pages} label={L("검사 범위", "Scan scopes")} loading={candidates.loading}
          hasNext={Boolean(candidates.data?.next_cursor)} next={() => { if (candidates.data?.next_cursor) pages.next(candidates.data.next_cursor); }} /> : null}
      </div>
      <div className="field">
        <label htmlFor={`${kind}-address`}>{L("큐 주소", "Queue address")}</label>
        <input id={`${kind}-address`} className="mono" value={typed ?? address} placeholder={spec.placeholder} maxLength={512} autoComplete="off" spellCheck={false}
          aria-invalid={missingAddress ? true : undefined} aria-describedby={missingAddress ? `${kind}-address-help` : undefined}
          disabled={busy} onChange={event => setTyped(event.target.value)} onBlur={() => void commit()}
          onKeyDown={event => { if (event.key === "Enter") event.currentTarget.blur(); }} />
        {missingAddress ? <div className="set-warn" id={`${kind}-address-help`} role="status"><Ic name="alert" size={15} />{blocked}</div> : null}
      </div>
      <label className="set-check">
        <input type="checkbox" checked={queue.dedicated_acknowledged} disabled={busy}
          onChange={event => void put({ [`${kind}_dedicated_acknowledged`]: event.target.checked })} />
        <span>{L("이 큐는 CreMore 전용이며 업무 시스템이 쓰는 큐가 아닙니다.", "This queue exists only for CreMore, not for a business workload.")}</span>
      </label>
    </div> : null}
  </>;
}

/* ---------- 이 설치가 보유한 것 ---------- */

/** 이 설치의 입력 하나: 이름, 출처, 이 설치가 값을 직접 가졌는지, 교체할 수 있는지, 이유 */
type LocalCredentialItem = { name: string; where: string; held_here: boolean; rotatable: boolean; reason: string };
/** 이 설치가 보유한 것 응답(settings/local-credentials): 암호화 마스터 키, 입력 목록, 경고 사유 */
type LocalCredentials = {
  sealing: { root: string; held_here: boolean; key_id: string | null; openers: number | null; unreachable: string | null };
  items: LocalCredentialItem[]; reasons: string[];
};
// 암호화 마스터 키 출처의 이름 [영어, 한국어]
const ROOTS: Record<string, [string, string]> = {
  KMS: ["AWS KMS", "AWS KMS"], PASSPHRASE: ["Configured passphrase", "설정된 패스프레이즈"],
  FILE: ["Key file", "키 파일"],
  ENVIRONMENT: ["Environment variable", "환경 변수"], FINGERPRINT_KEY: ["Derived from the credential comparison key", "자격증명 비교 키에서 파생"],
};
// 보유 상태 경고 [영어, 한국어]
const REASONS: Record<string, [string, string]> = {
  SEALING_MASTER_CANNOT_ROTATE: ["No sealing key is set, so the master is derived from the credential comparison key — which cannot rotate.", "암호화 마스터 키를 따로 정하지 않아 자격증명 비교 키에서 만듭니다 — 자격증명 비교 키는 교체할 수 없습니다."],
  SEALING_MASTER_HELD_HERE: ["The current sealing master is derived from secret material in this installation's configuration.", "현재 암호화 마스터 키는 이 설치의 설정에 있는 비밀값에서 파생됩니다."],
  SEALING_KEY_HELD_HERE: ["A displaced sealing key remains configured as an opener.", "이전 마스터 키가 복호화용으로 설정에 남아 있습니다."],
  SEALING_PASSPHRASE_HELD_HERE: ["A displaced passphrase remains configured as an opener.", "이전 마스터 키의 패스프레이즈가 복호화용으로 설정에 남아 있습니다."],
  SEALING_KEY_PREVIOUS_HELD_HERE: ["Previous sealing keys remain in configuration.", "이전 마스터 키 여러 개가 복호화용으로 설정에 남아 있습니다."],
  SEALING_PASSPHRASE_PREVIOUS_HELD_HERE: ["Previous passphrases remain in configuration.", "이전 마스터 키의 패스프레이즈 여러 개가 복호화용으로 설정에 남아 있습니다."],
  SEALING_ROOT_UNREACHABLE: ["The configured root could not be reached, so the key in use could not be named.", "암호화 마스터 키의 출처(KMS 등)에 연결하지 못해 사용 중인 키를 확인하지 못했습니다."],
};
// 입력마다 목록에 오른 이유의 한국어 문장. 영어는 API의 문장을 그대로 쓴다(cremore/engine/secretstore/credential_source_engine.py)
const MASTER_WHY: Record<string, string> = {
  KMS: "설정에는 암호문이 있고, 여는 데 kms:Decrypt가 필요하며 프로세스 메모리에서 씁니다.",
  PASSPHRASE: "설정한 패스프레이즈로 프로세스 메모리에서 암호화 마스터 키를 만듭니다. 그 패스프레이즈가 디스크에 남았는지는 이 프로세스가 알 수 없습니다.",
  FILE: "암호화 마스터 키가 이 설치의 키 파일(secrets/SEALING_KEY)에 있습니다. DB 백업과 다른 곳에 백업하세요.",
  ENVIRONMENT: "암호화 마스터 키가 이 설치의 환경 변수에 있습니다.",
  FINGERPRINT_KEY: "암호화 마스터 키를 따로 정하지 않아 자격증명 비교 키(FINGERPRINT_KEY)에서 만듭니다. 이 키는 바꾸면 저장된 지문이 모두 끊겨 교체할 수 없습니다.",
};
// 항목 이름(원문 변수 이름은 아래 줄에 작게 — 한 표에 "암호화 마스터 키"와 FINGERPRINT_KEY 원문이 섞였다)
// 키 이름은 "암호화 마스터 키"와 "이전 마스터 키" 둘로(봉인 키·마스터·봉인 원본·키 원본·이전 복호화 키가 섞였고 SEALING_* 줄은 원문 변수 이름만 보였다)
const ITEM_NAMES: Record<string, [string, string]> = {
  FINGERPRINT_KEY: ["자격증명 비교 키", "Credential comparison key"], DATABASE_URL: ["DB 연결 문자열", "Database URL"], POSTGRES_PASSWORD: ["DB 비밀번호", "Database password"],
  SEALING_KEY: ["이전 마스터 키 · 키 값", "Previous master key · key"], SEALING_KEY_PREVIOUS: ["이전 마스터 키 · 키 값", "Previous master key · key"],
  SEALING_PASSPHRASE: ["이전 마스터 키 · 패스프레이즈", "Previous master key · passphrase"], SEALING_PASSPHRASE_PREVIOUS: ["이전 마스터 키 · 패스프레이즈", "Previous master key · passphrase"],
  SEALING_KEY_CIPHERTEXT: ["이전 마스터 키 · KMS 암호문", "Previous master key · KMS ciphertext"], SEALING_KEY_CIPHERTEXT_PREVIOUS: ["이전 마스터 키 · KMS 암호문", "Previous master key · KMS ciphertext"],
  CONTROL_SEALING_KEY: ["제어용 암호화 키", "Control encryption key"],
  "connector public recipient policy": ["연결 암호화 공개 키 정책", "Connector public key policy"], "connector private keys": ["연결 복호화 개인 키", "Connector private keys"],
};
const ITEM_WHY: Record<string, string> = {
  FINGERPRINT_KEY: "여러 곳에서 찾은 자격증명이 같은지 비교할 때 사용합니다.",
  DATABASE_URL: "데이터베이스 연결 문자열입니다. 비밀번호가 들어 있을 수 있습니다.",
  POSTGRES_PASSWORD: "DATABASE_URL에 비밀번호가 없을 때 붙이는 데이터베이스 비밀번호입니다.",
};
/**
 * 입력이 목록에 오른 이유
 *
 * @param item 입력
 * @param root 암호화 마스터 키의 출처
 * @param locale 표시 언어, 영어면 API의 문장을 그대로 쓴다
 * @returns 이유 문장
 */
function itemWhy(item: LocalCredentialItem, root: string, locale: "ko" | "en"): string {
  if (locale !== "ko") return item.reason;
  if (item.name === "sealing master") return MASTER_WHY[root] ?? item.reason;
  if (item.name.startsWith("SEALING_")) return item.held_here ? "예전에 암호화한 값을 열기 위해 남은 이전 마스터 키입니다. 디스크 저장 여부는 알 수 없습니다." : "외부(KMS 등)에 있는 이전 마스터 키를 가리킵니다. 받아 온 값은 프로세스 메모리에서 씁니다.";
  return ITEM_WHY[item.name] ?? item.reason;
}

/**
 * 출처 이름: 추측이 아니라 API가 정해진 값 가운데 하나로 알려 준 기록 값
 *
 * @param value 출처 코드(KMS·PASSPHRASE·FILE·ENVIRONMENT·FINGERPRINT_KEY)
 * @param locale 표시 언어
 * @returns 이름, 모르는 값이면 그대로
 */
function rootLabel(value: string, locale: "ko" | "en") {
  return ROOTS[value]?.[locale === "ko" ? 1 : 0] ?? value;
}
/**
 * 보유 상태 경고 문구
 *
 * @param code 사유 코드
 * @param locale 표시 언어
 * @returns 문구, 모르는 코드면 그대로
 */
function localCredentialReason(code: string, locale: "ko" | "en") {
  return REASONS[code]?.[locale === "ko" ? 1 : 0] ?? code;
}
/**
 * 이 설치가 가리키기만 하지 않고 값을 직접 가진 입력 수
 *
 * @param view 이 설치가 보유한 것
 * @returns 직접 가진 입력 수
 */
function keptLocally(view: LocalCredentials) {
  return view.items.filter(item => item.held_here).length;
}
// 형식이 맞는 입력 하나, 아니면 null
const localItem = (value: unknown): LocalCredentialItem | null => {
  const one = value as LocalCredentialItem;
  return one && typeof one.name === "string" && typeof one.where === "string" && typeof one.held_here === "boolean"
    && typeof one.rotatable === "boolean" && typeof one.reason === "string" ? one : null;
};
/**
 * 응답을 검사해 돌려줌
 *
 * 이 API가 만들 수 없는 모양이면 null이다. 빈 목록으로 바꾸면 "여기 저장된 것 없음"으로 읽혀 기본 설치의 실제와 정반대가 된다.
 *
 * @param value API 응답
 * @returns 이 설치가 보유한 것, 모양이 틀리면 null
 */
function projectLocalCredentials(value: unknown): LocalCredentials | null {
  const view = value as LocalCredentials;
  if (!view || typeof view !== "object" || Array.isArray(view)) return null;
  if (!view.sealing || typeof view.sealing.root !== "string" || typeof view.sealing.held_here !== "boolean") return null;
  if (!Array.isArray(view.items) || !Array.isArray(view.reasons)) return null;
  const items = view.items.map(localItem);
  if (items.some(one => one === null)) return null;
  if (view.reasons.some(reason => typeof reason !== "string")) return null;
  return { sealing: view.sealing, items: items as LocalCredentialItem[], reasons: view.reasons };
}

/** 이 설치가 직접 보유한 것: 암호화 마스터 키와 입력 목록, 경고 */
function HeldHere() {
  const L = useL();
  const locale = useLocale();
  const raw = useApi<unknown>("settings/local-credentials");
  if (raw.error) return <LoadFailed title={L("비밀값 보관 위치", "Where secrets are held")} onRetry={raw.reload} error={raw.error} />;
  if (raw.data === undefined) return <Loading shape="settings" />;
  const view = projectLocalCredentials(raw.data);
  if (!view) return <ErrorLine onRetry={raw.reload}>{L("설치의 설정을 읽지 못했습니다.", "The installation's configuration could not be read.")}</ErrorLine>;
  const held = keptLocally(view);
  return <>
    {view.reasons.length ? <Banner tone="warn" icon="alert"><span className="set-reasons">{view.reasons.map(code => <span key={code}>{localCredentialReason(code, locale)}</span>)}</span></Banner> : null}
    <Card title={L("비밀값 보관 위치", "Where secrets are held")} className="list-card" id="set-local"
      meta={L(`전체 ${view.items.length}개`, `${view.items.length} total`)}
      right={<div className="storage-counts">
        <span>{L("설정에 보관", "In configuration")} <b>{held}</b></span>
        <span>{L("외부 보관", "External")} <b>{view.items.length - held}</b></span>
      </div>}>
      {!view.items.some(item => item.name === "sealing master") ? <p className="storage-note">
        {L("암호화 마스터 키", "Sealing master")} · {rootLabel(view.sealing.root, locale)} {view.sealing.key_id}
      </p> : null}
      <div className="table-wrap"><table className="tbl set-tbl">
        <thead><tr>
          <th scope="col">{L("항목", "Item")}</th>
          <th scope="col">{L("출처", "Source")}</th>
          <th scope="col">{L("보관 위치", "Storage")}</th>
        </tr></thead>
        <tbody>
          {view.items.length ? view.items.map(item => {
            const master = item.name === "sealing master";
            const label = master ? L("암호화 마스터 키", "Sealing master")
              : ITEM_NAMES[item.name] ? L(...ITEM_NAMES[item.name]) : item.name;
            const id = master ? view.sealing.key_id : ITEM_NAMES[item.name] ? item.name : null;
            return <tr key={item.name}>
              <td>
                <ListValue className="cred-name" detail={itemWhy(item, view.sealing.root, locale)}>{label}</ListValue>
                {id ? <div className="storage-id">{master ? L("키 ID", "Key ID") + " · " : null}{id}</div> : null}
              </td>
              <td data-label={L("출처", "Source")}>{rootLabel(item.where, locale)}</td>
              <td>{item.held_here ? <StateChip tone="warn">{L("설정에 보관", "In configuration")}</StateChip>
                : <StateChip tone="ok">{L("외부 보관", "External")}</StateChip>}</td>
            </tr>;
          }) : <EmptyRow colSpan={3}>{L("설정에 값을 직접 둔 항목이 없습니다.", "No item keeps its value in the configuration.")}</EmptyRow>}
        </tbody>
      </table></div>
      {view.items.some(item => item.name.startsWith("SEALING_")) ? <p className="storage-note">
        {L("지금 마스터 키를 옮겨도 이전 마스터 키는 설정에 남습니다.", "Moving the current master key does not remove the previous ones.")}
      </p> : null}
    </Card>
  </>;
}

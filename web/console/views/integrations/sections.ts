/* 연동 화면의 두 가지 연결(계정·발급 목록, 콘텐츠 검사 위치)을 카탈로그와 연결 목록에 대한 규칙으로 정한다:
 * 어느 카탈로그 카드가 '연동 완료'인지, 연결이 어느 칸에 나오는지, 그 칸에서 기능마다 무엇을 하는지. */

import type { Say } from "@/console/text";
import { capName, featureName, featureState } from "@/console/views/integrations/copy";
import { checked, checkIssueText, checkItems, checkLabel, checkSummary, type CollectionEntry, type Descriptor, detailText, forCollectionEntry, healthOf, inEntryView, inventoryRole, label, planFields, PURPOSE_ORDER, purposesForEdition, rowState, type RowState, typeChoices, valuesOf } from "@/console/views/integrations/model";
import { type HealthItem, type ProviderConnection, type Purpose, type Readiness } from "@/console/connection-model";
import { scopeTargets } from "@/console/views/integrations/scope";

/** 연동 현황과 연동 서비스 추가에서 콘텐츠 검사 위치를 먼저 표시한다. */
export const SECTIONS: CollectionEntry[] = ["exposure", "account"];

/**
 * 지금 도는 기능인지: 켜진(ACTIVE) 연결에 그 기능의 계획이 있고 꺼 두지 않았다
 *
 * @param c SaaS·클라우드 연동
 * @param p 기능
 * @returns 돌고 있으면 true
 */
export const live = (c: ProviderConnection, p: Purpose) => c.status === "ACTIVE" && Boolean(c.plans[p]) && c.feature_enabled?.[p] !== false;
/**
 * 칸(entry)의 기능 가운데 하나라도 연결에서 도는지, entry가 없으면 모든 기능을 본다
 *
 * @param c SaaS·클라우드 연동
 * @param entry 칸
 * @returns 하나라도 돌면 true
 */
export const liveIn = (c: ProviderConnection, entry?: CollectionEntry) => PURPOSE_ORDER.some(p => inEntryView(p, entry) && live(c, p));
/**
 * 칸의 기능을 켰거나 권한이 모자라 보류한 연결인지 — 연동 서비스 추가 카드의 "설정 변경"과 그 메뉴가 내놓는 연결(기능 설정 창이 처음에 체크하는 기능과 같은 뜻)
 *
 * @param c SaaS·클라우드 연동
 * @param entry 칸
 * @returns 그 칸의 기능을 하나라도 켰거나 보류했으면 true
 */
export const featuredIn = (c: ProviderConnection, entry: CollectionEntry) => PURPOSE_ORDER.some(p => inEntryView(p, entry)
  && ((Boolean(c.plans[p]) && c.feature_enabled?.[p] !== false) || Boolean(c.checks.held_purposes?.includes(p))));

/**
 * 제품이 연결에 제공하는 계정 기능
 *
 * @param d SaaS·클라우드 설명
 * @param edition 제품
 * @returns 계정 칸 기능 목록
 */
const accountFeaturesFor = (d: Descriptor, edition: string) => purposesForEdition(forCollectionEntry(d, "account"), edition);

/**
 * 계정 카드의 기능: 새로 설정할 수 있는 제품이 제공하는 계정 기능
 *
 * @param d SaaS·클라우드 설명
 * @returns 기능 목록, 없으면 그 SaaS·클라우드에는 계정 카드가 없다
 */
export function accountFeatures(d: Descriptor): Purpose[] {
  const offered = new Set(d.editions.filter(e => e.new_setup !== false).flatMap(e => accountFeaturesFor(d, e.id)));
  return PURPOSE_ORDER.filter(p => offered.has(p));
}

/**
 * 계정 기능이 일부 제품에만 있으면 그 안내(예: "Enterprise 전용: 발급 목록", 제품은 요금제가 아니라 상품일 수 있다)
 *
 * 제품이 여럿이고 이름이 같은 낱말로 시작하면(GitHub Enterprise Cloud·…·Server) 카드에는 그 앞말("GitHub Enterprise 전용")만,
 * 제품 이름 전체는 풍선 — 세 이름이 이어져 카드 한 장만 세 줄이었다. 앞말이 빠진 제품 이름과도 겹치면 줄이지 않는다
 *
 * @param d SaaS·클라우드 설명
 * @param L 언어 선택 함수
 * @returns 카드 글과 풍선 글, 새로 설정할 수 있는 모든 제품이 모든 계정 기능을 제공하면 null
 */
export function accountNote(d: Descriptor, L: Say): { text: string; tip?: string } | null {
  const editions = d.editions.filter(e => e.new_setup !== false);
  const groups = new Map<string, { names: string[]; purposes: Purpose[] }>();
  for (const p of accountFeatures(d)) {
    const on = editions.filter(e => accountFeaturesFor(d, e.id).includes(p));
    if (on.length === editions.length) continue;
    const names = on.map(e => label(e, L)), key = names.join(", ");
    groups.set(key, { names, purposes: [...(groups.get(key)?.purposes ?? []), p] });
  }
  if (!groups.size) return null;
  const others = (names: string[]) => editions.map(e => label(e, L)).filter(name => !names.includes(name));
  const line = (who: string, purposes: Purpose[]) => L(`${who} 전용: ${purposes.map(p => capName(p, L)).join("·")}`, `${who} only: ${purposes.map(p => capName(p, L)).join(" · ")}`);
  const parts = [...groups.values()].map(({ names, purposes }) => {
    const lead = names.length > 1 ? commonLead(names) : "";
    const short = lead && !others(names).some(name => name === lead || name.startsWith(`${lead} `)) ? lead : "";
    return { text: line(short || names.join(", "), purposes), full: line(names.join(", "), purposes), short: Boolean(short) };
  });
  const text = parts.map(part => part.text).join(" ");
  return parts.some(part => part.short) ? { text, tip: parts.map(part => part.full).join("\n") } : { text };
}

/** 이름들이 함께 시작하는 낱말(두 낱말 이상일 때만, 아니면 빈 글) */
function commonLead(names: string[]): string {
  const words = names.map(name => name.split(" "));
  const lead: string[] = [];
  for (let i = 0; words.every(w => i < w.length - 1 && w[i] === words[0][i]); i++) lead.push(words[0][i]);
  return lead.length > 1 ? lead.join(" ") : "";
}

/**
 * 콘텐츠 카드를 열 수 있는지: 다시 쓸 자격증명 주인이 있거나, 먼저 인증하고 콘텐츠 검사를 하는 새 설정 방식이 있다
 *
 * AWS는 S3를 계정의 역할로 읽으므로 새 설정 방식으로 열지 않는다.
 *
 * @param d SaaS·클라우드 설명
 * @param owners 다시 쓸 수 있는 연결 수
 * @returns 열 수 있으면 true
 */
export function contentStartable(d: Descriptor, owners: number): boolean {
  return owners > 0 || (d.provider !== "aws" && d.auth_methods.some(m => Boolean(m.auth_first) && m.new_setup !== false && m.purposes.includes("exposure")));
}

/**
 * 콘텐츠 카드가 다시 쓸 수 있는 자격증명 주인인지: 이미 콘텐츠를 검사하거나, 연결된(켜졌거나 계정 인증만 마친) 계정
 *
 * @param c SaaS·클라우드 연동
 * @returns 다시 쓸 수 있으면 true
 */
export const contentOwner = (c: ProviderConnection) => c.purposes.includes("exposure")
  || (c.status !== "DISABLED" && (c.status === "ACTIVE" || c.checks.authentication_only === true));

/**
 * 칸 안에서 연결의 기능: 확인했거나 고른 것(purposes), 또는 계획이 있는 것
 *
 * @param c SaaS·클라우드 연동
 * @param entry 칸
 * @returns 기능 목록(표시 순서)
 */
const sectionPurposes = (c: ProviderConnection, entry: CollectionEntry) =>
  PURPOSE_ORDER.filter(p => inEntryView(p, entry) && (c.purposes.includes(p) || c.plans[p] !== undefined));

/**
 * 연결이 나오는 칸
 *
 * 기능이 없는 연결(계정 인증만 마친 주인)은 그 제품이 계정 기능을 제공하면 계정 칸에, 아니면 콘텐츠 칸에 둔다.
 *
 * @param c SaaS·클라우드 연동
 * @param d SaaS·클라우드 설명
 * @returns 칸 목록
 */
export function sectionsOf(c: ProviderConnection, d: Descriptor | undefined): CollectionEntry[] {
  const found = SECTIONS.filter(entry => sectionPurposes(c, entry).length);
  if (found.length) return found;
  return [!d || accountFeaturesFor(d, c.edition).length ? "account" : "exposure"];
}

/**
 * 계정 카드가 제안할 연결인지: 계정 칸에 나오거나, 계정 기능이 있는 제품의 연결
 *
 * @param c SaaS·클라우드 연동
 * @param d SaaS·클라우드 설명
 * @returns 제안하면 true
 */
export const accountOwner = (c: ProviderConnection, d: Descriptor | undefined) => sectionsOf(c, d).includes("account") || Boolean(d && accountFeaturesFor(d, c.edition).length);

/**
 * 칸 하나가 보는 연결: 그 칸의 기능·계획·확인과 가진 기록만 남긴다
 *
 * 콘텐츠 칸은 검사가 거쳐 읽는 기록(어느 기능이 만들었든 AWS 계정)도 가진다.
 *
 * @param c SaaS·클라우드 연동
 * @param entry 칸
 * @returns 그 칸만 남긴 연결
 */
export function sectionView(c: ProviderConnection, entry: CollectionEntry): ProviderConnection {
  function pick<T>(record: Partial<Record<Purpose, T>> | undefined) {
    return record && Object.fromEntries(Object.entries(record).filter(([p]) => inEntryView(p as Purpose, entry))) as Partial<Record<Purpose, T>>;
  }
  const scanned = new Set(entry === "exposure" ? scopeTargets(c).map(target => target.id) : []);
  return { ...c, purposes: c.purposes.filter(p => inEntryView(p, entry)), plans: pick(c.plans) ?? {}, feature_enabled: pick(c.feature_enabled),
    children: c.children.filter(child => inEntryView(child.purpose, entry) || scanned.has(child.id)), checks: { ...c.checks, results: pick(c.checks.results) ?? {} } };
}

/**
 * 칸 줄의 "지금 수집"이 돌릴 것이 있는지: 그 칸 기능의 서버 수집, 콘텐츠 칸이면 도는 노출 검사의 검사 대상
 * (collectConnection도 같은 것을 읽는다)
 *
 * @param c SaaS·클라우드 연동
 * @param entry 칸
 * @returns 돌릴 것이 있으면 true
 */
export function runnableIn(c: ProviderConnection, entry: CollectionEntry): boolean {
  return c.children.some(child => inEntryView(child.purpose, entry) && c.feature_enabled?.[child.purpose] !== false && ["content", "metadata", "coverage"].includes(child.kind))
    || (entry === "exposure" && live(c, "exposure") && scopeTargets(c).length > 0);
}

/** 기능 배지 상태: 실행·꺼짐·권한 부족·요청 실패·미확인·시작 전 */
type BadgeState = "on" | "off" | "missing" | "error" | "unreported" | "pending";
/** 기능 배지. 보류 사유는 실제 권한 부족, 요청 실패, 미확인으로 나눠 표시한다.
 *  핵심 기능은 준비 상태의 짧은 말(word)과 까닭(tip)을 지닌다. */
type Badge = { purpose: Purpose; state: BadgeState; count?: number; missing: string[]; word?: string; tip?: string; enabled?: boolean };

/** 준비 상태가 배지에서 보이는 모양(색·아이콘은 기존 배지 상태를 그대로 쓴다) */
const READINESS_BADGE: Record<Readiness["state"], BadgeState> = { READY: "on", PARTIAL: "unreported", CHECKING: "pending", AUTH_UNCONFIRMED: "missing",
  NEEDS_ACTION: "missing", UNSUPPORTED: "unreported", CHECK_FAILED: "error", NOT_APPLICABLE: "off", REVIEW_REQUIRED: "off" };

/**
 * 핵심 기능 하나의 준비 상태를 한 줄로: 짧은 말과, 할 일이 있으면 그 까닭
 *
 * 까닭이 다르면 말도 다르다: 권한·자격증명이 없는 것, 확인 요청이 실패한 것, 아직 지원 전인 구성, 해당 없는 대상,
 * 관리자가 꺼 두었던 기능을 하나로 묶지 않는다.
 *
 * @param r 준비 상태
 * @param c SaaS·클라우드 연동
 * @param d SaaS·클라우드 설명(빠진 권한의 이름에 쓴다)
 * @param L 언어 선택 함수
 * @param health 연결 상태 목록(첫 수집 전인지 본다)
 * @returns 짧은 말, 까닭(없으면 "")
 */
const HOLD_STATES = new Set<Readiness["state"]>(["AUTH_UNCONFIRMED", "NEEDS_ACTION", "UNSUPPORTED", "CHECK_FAILED"]);
/** 확인 요청이 실패한 것이 아니라 아직 묻지 못한 답(일시 실패로 출처를 고르지 못했거나 확인을 다시 해야 함) */
const notYetChecked = (r: Readiness) => r.state === "CHECK_FAILED" && (!r.detail || r.detail === "PERMISSION_CHECK_REQUIRED" || r.detail.endsWith("NOT_CHECKED"));

function readinessLine(r: Readiness, c: ProviderConnection, d: Descriptor | undefined, L: Say, health?: HealthItem[]): { word: string; reason: string; enabled?: boolean } {
  const permissionName = (id: string) => checkLabel(c.provider, id, d?.purposes[r.purpose]?.permissions?.find(item => item.id === id), L);
  const requirement = r.permission ? permissionName(r.permission) : "";
  const orgs = r.held_targets?.length ? L(`대상 ${r.held_targets.length}곳 보류`, `held on ${r.held_targets.length} target${r.held_targets.length === 1 ? "" : "s"}`) : "";
  const reason = r.detail && r.detail !== "PERMISSION_CHECK_REQUIRED" && r.detail !== "NOT_CHECKED" ? detailText(r.detail, L) : "";
  // 부를 대상이 없어 아직 확인하지 않은 권한: 막지 않지만 '확인 완료'라고 쓰지 않는다
  const unverified = (r.unverified ?? []).map(item => {
    return `${permissionName(item.permission)} · ${item.detail ? detailText(item.detail, L) : L("확인 전", "not checked")}`;
  });
  // 그 요금제에 없어 빠진 일부(GitLab Free·CE의 감사 로그): 할 일이 아니라 사실로 까닭 줄에만
  const unavailable = (r.unavailable ?? []).map(item => `${permissionName(item.permission)} · ${
    item.detail ? detailText(item.detail, L) : L("이 요금제에서 사용 불가", "Not available on this plan")}`);
  if (r.state === "READY") {
    const mine = healthOf({ ...c, children: c.children.filter(child => child.purpose === r.purpose) }, health);
    const first = r.active && mine.length > 0 && mine.every(item => !item.last_success_at);
    // 권한 확인이나 첫 수집을 기다리는 중에는 활성화 표시 대신 해당 상태를 보여 준다.
    const disabled = c.status === "DISABLED" || c.feature_enabled?.[r.purpose] === false;
    const waiting = disabled ? "" : !r.active ? L("시작 대기", "Starting") : first ? L("첫 수집 대기", "Awaiting first run") : "";
    const ready = waiting || featureState(!disabled, L);
    const issue = orgs || (unverified.length ? L(`권한 ${unverified.length}개 미확인`, `${unverified.length} permission${unverified.length === 1 ? "" : "s"} unverified`) : "");
    return { word: issue || ready, enabled: issue || waiting ? undefined : !disabled,
      reason: [issue ? ready : "", orgs, ...unverified, ...unavailable].filter(Boolean).join("\n") };
  }
  if (r.state === "PARTIAL") {
    const partial = orgs || (unverified.length ? L(`권한 ${unverified.length}개 미확인`, `${unverified.length} permission${unverified.length === 1 ? "" : "s"} unverified`) : "")
      || (r.active ? L("부분 수집", "Partial") : L("부분 충족", "Partly ready"));
    return { word: partial,
      reason: [requirement, reason, orgs, ...unverified, ...unavailable].filter(Boolean).join("\n") };
  }
  const status = {
    CHECKING: L("확인 중", "Checking"),
    AUTH_UNCONFIRMED: L("인증 확인 필요", "Verify sign-in"),
    NEEDS_ACTION: L("설정 필요", "Setup required"),
    UNSUPPORTED: L("지원 전 구성", "Not supported yet"),
    CHECK_FAILED: notYetChecked(r) ? L("확인 전", "Not checked") : L("확인 실패", "Check failed"),
    NOT_APPLICABLE: L("적용 대상 아님", "Not applicable"),
    REVIEW_REQUIRED: L("설정 확인 필요", "Needs a settings review"),
  }[r.state];
  // 권한이 모자라 아직 켜지 않은 기능(보류)은 보류라고 먼저 말한다: 고른 기능이고 확인되면 켜진다
  const word = !r.active && HOLD_STATES.has(r.state) ? L(`보류 · ${status}`, `On hold · ${status}`) : status;
  const fallback = {
    CHECKING: "", NOT_APPLICABLE: L("이 연동의 대상에는 해당하지 않는 기능입니다.", "This feature does not apply to this integration's targets."),
    AUTH_UNCONFIRMED: L("연동의 기본 인증이나 설치를 확인하지 못했습니다. 인증을 확인한 뒤 다시 확인하세요.", "The integration's sign-in or installation could not be verified. Check it, then check again."),
    NEEDS_ACTION: L("설정을 확인한 뒤 ‘권한 다시 확인’을 누르세요.", "Review the setup, then check access again."),
    UNSUPPORTED: L("이 구성은 아직 지원하지 않습니다. 권한을 더 주어도 바뀌지 않습니다.", "This setup is not supported yet. Granting more access does not change it."),
    CHECK_FAILED: L("확인 요청이 실패했거나 답을 받지 못했습니다. 다시 확인하세요.", "The check failed or got no answer. Check again."),
    REVIEW_REQUIRED: L("예전에 꺼 두었거나 고르지 않은 핵심 기능입니다. 연동 설정에서 확인하고 저장하기 전에는 읽지 않습니다.", "A core feature that was turned off or never chosen. Nothing is read until you review and save it in the integration's settings."),
  }[r.state];
  const pending = notYetChecked(r) ? L("아직 확인하지 않았습니다. 권한 다시 확인을 누르세요.", "Not checked yet. Check access again.") : fallback;
  return { word, reason: [requirement, reason || pending, orgs, ...unverified].filter(Boolean).join("\n") };
}

/**
 * 기능이 하는 일: 도는 중, 꺼짐(연결이 멈춘 경우 포함), 확인에서 보류됨, 아직 시작 전
 *
 * @param c SaaS·클라우드 연동
 * @param p 기능
 * @returns 배지 상태
 */
function badgeState(c: ProviderConnection, p: Purpose): BadgeState {
  if (c.plans[p]) return c.feature_enabled?.[p] === false || c.status === "DISABLED" ? "off" : c.status === "ACTIVE" ? "on" : "pending";
  const status = c.checks.results?.[p]?.status;
  return status === "MISSING" ? "missing" : status === "ERROR" ? "error" : status === "NOT_REPORTED" ? "unreported" : "pending";
}

/**
 * 줄이 기능마다 세는 수: 켠 발급 목록 유형 수, 승인된 범위의 콘텐츠 위치 수(scoped, 결과 화면과 같은 값)
 *
 * 검사가 읽는 소스 종류의 수가 아니다.
 *
 * @param d SaaS·클라우드 설명
 * @param c SaaS·클라우드 연동
 * @param scoped 승인된 범위의 위치 수
 * @returns 기능별 수
 */
export function sectionCounts(d: Descriptor | undefined, c: ProviderConnection, scoped?: number): Partial<Record<Purpose, number>> {
  if (!d) return { exposure: scoped };
  const fields = planFields(d, "inventory", c.edition, c.target);
  return { inventory: typeChoices(d, c.edition, c.target, fields, valuesOf(fields, c.plans.inventory ?? {})).filter(choice => choice.on && inventoryRole(choice.type) === "credential").length, exposure: scoped };
}

/**
 * 칸의 기능마다 배지 하나
 *
 * @param c SaaS·클라우드 연동
 * @param entry 칸
 * @param d SaaS·클라우드 설명(빠진 권한의 이름에 쓴다)
 * @param L 언어 선택 함수
 * @param counts 기능별 수
 * @returns 배지 목록
 */
export function badges(c: ProviderConnection, entry: CollectionEntry, d: Descriptor | undefined, L: Say, counts: Partial<Record<Purpose, number>> = {},
  health?: HealthItem[]): Badge[] {
  // 계정 칸의 핵심 기능은 켜짐·꺼짐이 아니라 준비 상태로 보인다(서버가 권한 확인 결과에서 정한 것)
  const core = entry === "account" ? c.readiness ?? [] : [];
  if (core.length) return core.map(r => {
    const line = readinessLine(r, c, d, L, health);
    const state = line.enabled === false ? "off" : r.state === "READY" && !r.active ? "pending"
      : notYetChecked(r) ? "unreported" : READINESS_BADGE[r.state];
    return { purpose: r.purpose, state, count: counts[r.purpose], missing: [],
      word: line.word, tip: line.reason, enabled: line.enabled };
  });
  return sectionPurposes(c, entry).map(p => {
    const state = badgeState(c, p);
    const names = ["missing", "error", "unreported"].includes(state) ? checkItems(c, [p], d).filter(item => item.status !== "GRANTED" && item.status !== "NOT_APPLICABLE").map(item => {
      const permission = d?.purposes[p]?.permissions?.find(entry => entry.id === item.permission);
      return checkLabel(c.provider, item.permission, permission, L);
    }) : [];
    return { purpose: p, state, count: counts[p], missing: [...new Set(names)], enabled: state === "on" || state === "off" ? state === "on" : undefined };
  });
}

/** 칸 줄의 상태, choose면 검사 위치를 아직 고르지 않았다 */
type SectionState = RowState & { choose?: boolean };
/** 연결 전체에 작용하는 조치: 연결의 첫 칸 줄에만 보인다 */
export const CONNECTION_FIXES: Partial<Record<NonNullable<RowState["fix"]>, true>> = { resume: true, reauth: true };

/**
 * 칸 줄의 상태: 연결 자신의 문제(멈춤·설정·로그인·만료)가 먼저, 없으면 그 칸 기능의 상태
 *
 * 콘텐츠 칸에 나온, 계정 인증만 마친 주인은 아직 검사 위치를 고르지 않은 것이다.
 *
 * @param c SaaS·클라우드 연동
 * @param entry 칸
 * @param health 연결 상태 목록
 * @param L 언어 선택 함수
 * @param d SaaS·클라우드 설명
 * @param now 기준 시각(ms)
 * @returns 줄 상태
 */
export function sectionState(c: ProviderConnection, entry: CollectionEntry, health: HealthItem[] | undefined, L: Say, d?: Descriptor, now = Date.now()): SectionState {
  if (entry === "exposure" && c.status !== "DISABLED" && c.checks.authentication_only === true && !Object.keys(c.plans).length)
    return { tone: "setup", label: L("계정 인증만 완료", "Account sign-in only"), note: L("검사할 위치를 아직 고르지 않았습니다", "No scan location chosen yet"), choose: true };
  // 연동 전체의 문제는 모든 기록을 함께 보고, 인증 갱신 등의 조치는 첫 번째 행에만 표시한다.
  const whole = rowState(c, healthOf(c, health), L, now, d);
  const checking = Boolean(c.checks.job_id && !checked(c) && c.checks.requested_at);
  if (c.status !== "ACTIVE" || checking || (whole.fix && CONNECTION_FIXES[whole.fix])) return whole;
  const view = sectionView(c, entry);
  // 콘텐츠 칸의 AWS 계정은 발급 목록 수집이 아니라 그 계정의 S3 검사 상태로 본다
  const state = rowState(view, healthOf(view, health, entry === "exposure"), L, now, d);
  if (state.fix && CONNECTION_FIXES[state.fix]) return state;
  // 핵심 기능 가운데 할 일이 남은 것이 있으면 연결은 저장된 채로, 기능마다 무엇이 남았는지 계속 보인다
  const core = entry === "account" ? c.readiness ?? [] : [];
  const open = core.filter(r => !["READY", "NOT_APPLICABLE"].includes(r.state) || (r.held_targets?.length ?? 0) > 0);
  if (open.length) {
    const note = core.filter(r => r.state !== "NOT_APPLICABLE").map(r => `${capName(r.purpose, L)}: ${readinessLine(r, c, d, L, health).word}`).join(" · ");
    if (open.every(r => r.state === "CHECKING")) return { tone: "running", label: L("권한 확인 중", "Checking access"), note };
    const running = core.some(r => (r.state === "READY" || r.state === "PARTIAL") && r.active);
    const unverifiedCount = open.filter(r => r.state === "AUTH_UNCONFIRMED").length;
    const unverified = unverifiedCount > 0;
    const review = open.every(r => r.state === "REVIEW_REQUIRED");
    return { tone: unverified || !running ? "warn" : "partial",
      label: c.provider === "gitlab"
        ? unverified ? L(`인증 ${unverifiedCount}건 확인 필요`, `${unverifiedCount} sign-in check${unverifiedCount === 1 ? "" : "s"} needed`)
          : review ? L(`설정 ${open.length}건 확인 필요`, `${open.length} setting${open.length === 1 ? "" : "s"} needs review`)
            : L(`기능 ${open.length}개 확인 필요`, `${open.length} feature${open.length === 1 ? "" : "s"} needs review`)
        : unverified ? L("확인 필요", "Needs attention") : review ? L("설정 확인 필요", "Review settings")
          : L("일부 기능 확인 필요", "Review features"),
      note, fix: review ? "resume" : "recheck" };
  }
  if (core.length) return state;
  const list = badges(c, entry, d, L);
  const held = list.filter(b => ["missing", "error", "unreported"].includes(b.state));
  if (held.length) {
    const on = list.some(b => b.state === "on");
    const issue = checkIssueText(checkSummary(held.map(b => ({ status: b.state === "missing" ? "MISSING" : b.state === "error" ? "ERROR" : "NOT_REPORTED" }))), L);
    const names = held.map(b => `${featureName(b.purpose, L)} · ${checkIssueText(b.state as "missing" | "error" | "unreported", L)}${b.missing.length ? ` (${b.missing.join(", ")})` : ""}`).join(", ");
    return { tone: on ? "partial" : "warn", label: on && c.provider === "gitlab"
      ? L(`기능 ${held.length}개 · ${issue}`, `${held.length} feature${held.length === 1 ? "" : "s"} · ${issue}`)
      : on ? L(`일부 기능 · ${issue}`, `Some features · ${issue}`) : issue,
      note: L(`점검을 통과하지 못해 시작하지 않았습니다: ${names}`, `Not started because checks did not pass: ${names}`), fix: "recheck" };
  }
  if (list.length && list.every(b => b.state === "pending")) return { tone: "setup", label: L("설정 중", "Setting up"), note: L("아직 시작하지 않은 기능입니다", "Not started yet") };
  return state;
}

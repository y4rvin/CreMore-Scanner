"use client";

import { useEffect, useRef, useState } from "react";
import { copyText } from "@/console/clipboard";
import { downloadText } from "@/console/text";
import { type ProviderConnection, type Purpose } from "@/console/connection-model";
import { reasonText, send, useApi, useSaved } from "@/console/data";
import { Modal, useToast } from "@/console/layer";
import { useL } from "@/console/use-language";
import { Ic, Tick } from "@/console/icons";
import { Banner, Check, Loading, MultiSelectField, Seg, SelectField, TextField } from "@/console/ui";
import { collectConnection } from "@/console/views/integrations/collect";
import { CredentialField, FieldGrid } from "@/console/views/integrations/fields";
import { checkLabel, collectionTitle, connectionTitle, detailText, label, madePublic, onboardingText, payload, permissionName, planFields, planPayload, renewLabel, valuesOf,
  type CollectionEntry, type Descriptor, type FieldSpec, type Values } from "@/console/views/integrations/model";
import { capName } from "@/console/views/integrations/copy";
import { partsOf, type CredentialRow, type SetupStep, type SetupWay, type StepChip } from "@/console/views/integrations/providers";
import { checkedValues, choosable, foundValues, keptPlan, permissionKind, resultView, rootLabel, shownPermissions, slowCheckHint,
  keptFeatures, suggested, suggestedFeatures, toggleFeature, togglePlace, withoutBlockedTargets, type CheckAnswer, type Found } from "@/console/views/integrations/setup-rules";
import { josa } from "@/console/text";
import { type ScopeResource, type ScopeSelection } from "@/lib/scan-scope";
import { ONBOARDING_POLL_MS } from "@/lib/client-config";
import { useConnectTour } from "@/console/onboarding/gitlab-tour";

type Name = { label: string; label_ko: string };
// summary: 카드 이름 아래 한 줄(무엇을 대상으로 하는지), description: 카드 풍선과 선택한 기능 상세(판으로 가를 수 없는 조건 — GitLab 감사
// 로그의 요금제 — 도 여기, 줄바꿈 \n). 둘 다 서버 계약(feature_contract_model)이 준다
type Feature = Name & { id: string; editions: string[]; description?: string; description_ko?: string; summary?: string; summary_ko?: string;
  requires?: Record<string, string[]>; suggests?: Record<string, string[]>;
  // 선택의 description: 이름 아래 한 줄(무엇을 읽는지·권한이 없으면)
  options: (Name & { name: string; default: boolean; required?: boolean; description?: string; description_ko?: string })[]; at_least_one?: string[] };
type FeatureOptions = Record<string, Record<string, boolean>>;
type SetupCatalog = {
  features: (Name & { id: string })[];
  services: (Name & { provider: string; editions: (Name & { id: string })[]; features: Feature[] })[];
};
type Permission = Name & { id: string; features: string[]; conditional: boolean; partial: boolean };
type Requirements = {
  features: { id: string; state: "SELECTED" | "LOCKED" | "SUGGESTED" | "UNSUPPORTED"; needed_by: string[]; options?: Record<string, boolean> }[];
  credentials: (Name & { id: string; use: "read"; fields: FieldSpec[]; permissions: Permission[] })[];
};

/**
 * 자격증명 칸 제목과 아래 옅은 줄: 이름 끝의 띄어 쓴 풀이 괄호는 아래 줄로 — "수집 App(엔터프라이즈 소유, … 그 조직 소유)"가 제목 한 줄을
 * 차지했다. "개인 키(PEM)"처럼 띄어쓰기 없는 괄호는 이름이라 그대로
 *
 * @param text 칸 이름(화면 언어)
 * @returns [제목, 아래 줄(없으면 null)]
 * @example headingAndNote("관리자 classic PAT(토큰·키 감사 기록을 읽을 때 쓰는 토큰입니다.)") // ["관리자 classic PAT", "토큰·키 감사 기록을 읽을 때 쓰는 토큰입니다."]
 */
function headingAndNote(text: string): [string, string | null] {
  const found = /^(.+?)\s*\(([^()]*\s[^()]*)\)$/.exec(text);
  return found ? [found[1], found[2]] : [text, null];
}

/**
 * 자격 칸의 할 일: 번호 단계마다 "무엇을 한다 · 어디서(› 경로) · 고를 권한(칩)". 단계는 서비스 자료(credentialSteps)에서, 단계가 고르지 않은
 * 권한은 주는 곳(permissionStep)마다 한 단계로 붙는다. 꼭 필요한 권한이 먼저, 없어도 노출 탐지가 되는 권한·선택 권한은 흐린 칩으로 뒤에.
 * 갈래(ways)가 있으면 머리 아래에서 고르고, 고른 갈래의 단계와 맨 아래 한 줄만 보인다. 고른 갈래는 창이 들고 있어(wayIndex) 기능을 바꿔
 * 요구 권한을 다시 받아도 그대로다.
 * compact(저장된 연결 창의 자격 칸 카드 안): 모든 단계가 서비스 자료의 compact 제목을 가지면 단계마다 그 제목 하나, 지금 제품의 설정 위치
 * 한 줄, "필수 권한"·"선택 권한" 묶음(권한 하나 = 칸 하나, 오른쪽에 수준)으로 — "…에서 할 일 (1단계) › App 권한"이 같은 말을 되풀이하고,
 * 칩이 설명 글과 비슷해 보이지 않았다. 제목이 없는 서비스는 상자 테두리만 카드에 맞춘 원래 모양
 */
function SetupSteps({ steps: given, ways, waysLabel, wayIndex, onWay, paste, permissions, featureName, slot, provider, service, companions, compact, edition }: {
  steps: (SetupStep | "permissions")[]; ways?: SetupWay[]; waysLabel?: string; wayIndex: string; onWay: (index: string) => void; paste?: string;
  permissions: Permission[]; featureName: (id: string) => string; slot: string; provider: string; service: string; companions: Set<string>;
  compact?: boolean; edition?: string;
}) {
  const L = useL();
  const way = ways?.[Number(wayIndex)];
  const steps = way?.steps ?? given;
  const { impliedBy, permissionStep, chipName, permissionTips, optionalNote, compactHidden } = partsOf(provider);
  // 더 높은 권한에 들어 있는 권한은 따로 할 일이 아니다(그 높은 권한 하나로 묶는다). 높은 권한이 함께 켠 기능에만 필요하면 낮은
  // 권한은 꼭 필요한 것으로 남고, 높은 권한은 그 대신 올리는 값으로 보인다
  const shown = shownPermissions(permissions, impliedBy, companions);
  const name = (permission: Permission) => chipName?.[permission.id] ?? permissionName(provider, permission, L);
  // 노출 탐지가 함께 켠 기능만 쓰는 권한은 따로 묶는다: 없어도 노출 탐지는 된다(그 기능만 보류된다)
  const kind = (permission: Permission) => permissionKind(permission, companions);
  type Row = SetupStep & { items: typeof shown };
  const picked = new Set(steps.flatMap(step => step === "permissions" ? [] : step.pick ?? []));
  const placed: Row[] = [];
  for (const permission of shown.filter(item => !picked.has(item.id))) {
    const place = permissionStep?.(slot, permission.id, L) ?? { text: L("권한 주기", "Grant permissions") };
    const row = placed.find(item => item.text === place.text && item.at === place.at);
    if (row) row.items.push(permission);
    else placed.push({ ...place, items: [permission] });
  }
  // 자격 칸을 정한 갈래(fields)는 그 단계만: 서버가 요구한 다른 자격의 권한 줄을 덧붙이지 않는다
  const listed: Row[] = (steps.includes("permissions") || way?.fields ? steps : [...steps, "permissions" as const]).flatMap(step => step === "permissions" ? placed
    : !step.pick ? [{ ...step, items: [] }] : [{ ...step, items: shown.filter(item => step.pick!.includes(item.id)) }].filter(row => row.items.length));
  // 꼭 필요한 권한이 하나도 없는 단계는 흐리게 뒤로
  const extra = (row: Row) => row.items.length > 0 && row.items.every(item => kind(item) !== "required");
  const rows = [...listed.filter(row => !extra(row)), ...listed.filter(extra)];
  if (!rows.length) return null;
  const optionalTitle = (permission: (typeof shown)[number]) => kind(permission) === "companion"
    ? `${permission.features.map(featureName).join(" · ")} · ${L("없어도 노출 탐지는 됩니다", "Exposure scanning works without these")}`
    : `${L("선택", "Optional")} · ${permission.features.map(featureName).join(", ")}`;
  const why = (permission: (typeof shown)[number]) => [
    permission.conditional ? L("대상에 따라 필요", "Depends on target") : "",
    permission.partial ? L("추가 정보 조회", "For additional detail") : ""].filter(Boolean).join(" · ");
  // 서비스 화면의 원문 이름과 수준은 유지하고, 설명은 권한 ID와 표시 언어로 고른다.
  const levelPattern = /^(.+): (read|write|admin)$/i;
  const permissionText = (permission: Permission) => headingAndNote(name(permission))[0];
  const chip = (item: Permission | StepChip, optional = false, layout: "inline" | "grid" = "inline") => {
    const { id } = item;
    const permission = "features" in item ? item : undefined;
    const text = "text" in item ? item.text : permissionText(item);
    const [, title, level] = text.match(levelPattern) ?? [text, text, ""];
    const copy = permissionTips?.[id];
    const note = copy ? L(...copy) : permission && headingAndNote(label(permission, L))[1];
    const features = permission?.features.map(featureName).join(", ");
    const purpose = note || (features ? L(`사용 기능 · ${features}`, `Used by · ${features}`)
      : L("선택한 기능에 필요한 권한입니다.", "This permission is needed for the selected feature."));
    const tip = [purpose, optional && permission ? why(permission) : ""].filter(Boolean).join(" · ");
    const props = { "data-tip": tip, "aria-description": tip, tabIndex: 0 };
    const content = <><span>{title}</span> {level ? <span className="ig-perm-lv">{level}</span> : null}</>;
    return layout === "grid" ? <li key={id} className={optional ? "ig-perm-pill ig-perm-optional" : "ig-perm-pill"} {...props}>{content}</li>
      : <span key={id} className={optional ? "tag ig-chip ig-chip-optional" : "tag ig-chip"} {...props}>{content}</span>;
  };
  if (compact && !ways && rows.every(row => row.compact)) {
    // 선택 권한 묶음의 설명 한 줄: 서비스가 준 것, 함께 켠 기능만 쓰는 권한이면 그 기능에만 필요하다는 문장, 아니면 원래 꼬리표.
    // 같은 설명의 권한끼리 그 줄 아래에 모은다(설명 두 줄 아래 칸이 섞이면 어느 권한이 어느 설명인지 몰랐다)
    const noteOf = (permission: (typeof shown)[number]) => optionalNote?.[permission.id]?.(L) ?? (kind(permission) === "companion"
      ? L(`${permission.features.map(featureName).join(", ")}에만 필요합니다. 없어도 노출 탐지는 가능합니다.`,
        `Needed only for ${permission.features.map(featureName).join(", ")}. Exposure detection works without it.`)
      : optionalTitle(permission));
    const blocks = rows.map(row => {
      // 현재 제품 줄이 이미 말하는 권한은 빼고(compactHidden), 남은 것이 없는 단계는 숨긴다
      const items = row.items.filter(item => !compactHidden?.includes(item.id));
      if (!items.length && !row.chips?.length) return null;
      // 함께 켠 기능이 올린 역할(raises)은 낮은 역할 대신 그 높은 역할 하나로(아래 원래 모양과 같다)
      const need = items.filter(item => kind(item) === "required");
      const required = need.map(item => items.find(other => other.raises?.id === item.id) ?? item);
      const optional = items.filter(item => kind(item) !== "required" && !need.some(lower => lower.id === item.raises?.id));
      const where = row.paths?.find(item => !item.editions || item.editions.includes(edition ?? "")) ?? row.paths?.[0];
      const leveled = [...required, ...optional].some(item => levelPattern.test(permissionText(item)));
      if (!leveled) return <div key={row.compact} className="ig-perm-inline">
        <b className="ig-perm-h">{row.compact}</b>
        {required.map(item => chip(item, false))}{optional.map(item => chip(item, true))}
        {row.chips?.map(item => chip(item))}
        {row.note ? <small className="subtle ig-todo-note">{row.note}</small> : null}
      </div>;
      const byNote = new Map<string, typeof shown>();
      for (const item of optional) byNote.set(noteOf(item), [...byNote.get(noteOf(item)) ?? [], item]);
      return <div key={row.compact} className="ig-perm-step">
        <b className="ig-perm-h">{row.compact}</b>
        {where ? <p className="ig-perm-at">{L("설정 위치: ", "Where: ")}{where.path}</p> : null}
        {required.length ? <>
          <p className="ig-perm-group">{L("필수 권한", "Required permissions")}<span>{required.length}</span></p>
          <ul className="ig-perm-grid">{required.map(item => chip(item, false, "grid"))}</ul>
        </> : null}
        {optional.length ? <>
          <p className="ig-perm-group">{L("선택 권한", "Optional permissions")}<span>{optional.length}</span></p>
          {Array.from(byNote, ([text, items]) => <div key={text} className="ig-perm-sub">
            <p className="ig-perm-note">{text}</p>
            <ul className="ig-perm-grid">{items.map(item => chip(item, true, "grid"))}</ul>
          </div>)}
        </> : null}
        {row.note ? <small className="subtle ig-todo-note">{row.note}</small> : null}
      </div>;
    }).filter(Boolean);
    return blocks.length ? <div className="ig-perm">{blocks}</div> : null;
  }
  return <div className="ig-todo">
    <p className="ig-todo-head">{L(`${service}에서 할 일 (${rows.length}단계)`, `In ${service} (${rows.length} ${rows.length === 1 ? "step" : "steps"})`)}</p>
    {ways ? <Seg label={waysLabel ?? L("PAT를 만들 계정", "Account for the PAT")} value={wayIndex} onChange={onWay}
      options={ways.map((item, index) => ({ id: String(index), label: item.label }))} /> : null}
    <ol>{rows.map((row, index) => {
      // 함께 켠 기능이 더 높은 역할을 요구하면(raises) 칩은 그 높은 역할, 아래 줄에 노출 탐지만일 때의 낮은 역할
      const raisedBy = (item: (typeof shown)[number]) => row.items.find(other => other.raises?.id === item.id);
      const required = row.items.filter(item => kind(item) === "required");
      const more = new Map<string, typeof shown>();
      const add = (title: string, permission: (typeof shown)[number]) => more.set(title, [...more.get(title) ?? [], permission]);
      for (const item of required) if (raisedBy(item)) add(L("노출 탐지만이면", "Exposure scan alone:"), item);
      for (const permission of [...row.items.filter(item => kind(item) === "companion" && !required.some(lower => lower.id === item.raises?.id)),
        ...row.items.filter(item => kind(item) === "optional")]) add(optionalTitle(permission), permission);
      // 한 단계 = 번호 · 제목 · 내용(위에서 아래로: 경로 줄, 칩 줄, 함께 켠 기능·선택 줄, 덧붙임 — 모두 내용 열 왼쪽에 맞춘다)
      const paths = row.paths ?? (row.at ? [{ path: row.at }] : []);
      return <li key={`${row.text}-${paths.map(item => item.path).join("|")}`} className={extra(row) ? "ig-todo-extra" : undefined}>
        <span className="ig-todo-n" aria-hidden="true">{index + 1}</span>
        <b>{row.text}</b>
        <div className="ig-todo-body">
          {paths.map(item => <span key={item.path} className="ig-todo-at">{item.label ? <small className="ig-todo-tag">{item.label}</small> : null}{item.path}
            {item.open ? <a className="link-btn" href={item.open} target="_blank" rel="noopener noreferrer"><Ic name="ext" size={14} />{L("열기", "Open")}</a> : null}</span>)}
          {required.length ? <div className="ig-todo-chips">{required.map(item => chip(raisedBy(item) ?? item, false))}</div> : null}
          {/* 서버가 요구한 권한이 아니라 그 서비스 화면에서 고르는 이름 그대로(갈래의 토큰 만들기) */}
          {row.chips?.length ? <div className="ig-todo-chips">{row.chips.map(item => chip(item))}</div> : null}
          {Array.from(more, ([title, items]) => <div key={title} className="ig-todo-more">
            <small className="ig-todo-tag">{title}</small>
            <div className="ig-todo-chips">{items.map(item => chip(item, true))}</div>
          </div>)}
          {row.note ? <small className="subtle ig-todo-note">{row.note}</small> : null}
        </div>
      </li>;
    })}</ol>
    {way?.note ? <small className="subtle">{way.note}</small> : null}
    {paste ? <p className="ig-todo-paste">→ {paste}</p> : null}
  </div>;
}

/** 권한 확인 답이 실은 승인 주소(그 SaaS·클라우드가 허용한 것만 — partsOf().approvalLink)로 가는 새 탭 링크 */
function ApproveLink({ url }: { url?: string }) {
  const L = useL();
  return url ? <> <a className="link-btn" href={url} target="_blank" rel="noopener noreferrer"><Ic name="ext" size={14} />{L("SSO 승인하기", "Authorize SSO")}</a></> : null;
}

type Draft = {
  id: string; revision: number; state: string; error?: string; context?: Record<string, unknown>;
  provider?: string; edition?: string; auth_method?: string; features?: string[]; feature_options?: FeatureOptions;
  oauth?: { authorize_url: string; expires_at: string };
  authentication?: { status?: string; detail?: string; sso_url?: string; found?: Record<string, string[]> };
  purposes?: Purpose[];
  roots?: { id: string; label: string; target: Record<string, unknown>; purposes?: Purpose[]; moves?: boolean }[];
  has_more?: boolean;
  generated?: Record<string, unknown>;
  feature_results?: { feature: string; status: string; missing: CheckAnswer[]; unchecked?: CheckAnswer[]; partial?: CheckAnswer[] }[];
  blockers?: { purpose?: Purpose; target_id?: string }[];
  resources?: ScopeResource[];
  selected_resources?: string[];
  selected_roots?: ScopeSelection[];
  previous_target_ids?: string[];
  previous_unlisted?: number;
  snapshot_id?: string;
  plans?: Partial<Record<Purpose, Record<string, unknown>>>;
  checks?: { results?: Record<string, { items?: { found?: Found }[] }> };
  /** 뺀 기능만 쓰던 선택 비밀 칸 이름(저장할 때 지운다) */
  credential_drop?: string[];
};
type ResumedApp = { session: Draft; browser_key: string };

type TargetSelection = { ids: string[]; seen: string[] };

function listTargets(current: TargetSelection | undefined, draft: Draft, editing: boolean): TargetSelection {
  const previous = draft.previous_target_ids ?? [];
  const seen = current?.seen ?? [];
  // 이미 보인 기존 대상을 해제했으면 다음 쪽에서 다시 선택하지 않는다.
  const defaults = editing ? previous.filter(id => !seen.includes(id))
    : current ? [] : (draft.roots ?? []).slice(0, 100).map(root => root.id);
  return { ids: [...new Set([...(current?.ids ?? []), ...defaults])], seen: [...new Set([...seen, ...previous])] };
}

const FEATURE_GROUPS = [
  { ko: "탐지·조사", en: "Detection and investigation", ids: ["exposure", "inventory", "keys"] },
  { ko: "계정·감사", en: "Accounts and audit", ids: ["audit"] },
  { ko: "대응", en: "Response", ids: ["alerts"] },
];
const PATH = "onboarding-sessions";

/**
 * 도움말 문장 잇기: 마침표로 끝나지 않은 조각에만 마침표를 붙여 한 칸 띄워 잇는다 — ". "로 이으면 이미 "."으로 끝난 문장 뒤가
 * "대조합니다.. 포함: …"처럼 됐다
 *
 * @param parts 문장 조각(빈 것은 뺀다)
 */
function sentences(parts: string[]): string {
  // "(… 제외됩니다.)"처럼 괄호 안에서 끝난 문장도 끝난 것으로 본다
  return parts.filter(Boolean).map(part => /[.!?]\)?$/.test(part) ? part : `${part}.`).join(" ");
}

/** 기능 카드·상세 칸의 용도 칩: 연동 서비스 카드(.ig-caps)와 같은 모양·이름 — 노출 탐지·발급 목록만 */
const FEATURE_CAP: Record<string, { cls: string; icon: "scan" | "key"; purpose: "exposure" | "inventory" }> = {
  exposure: { cls: "scan", icon: "scan", purpose: "exposure" }, inventory: { cls: "inv", icon: "key", purpose: "inventory" } };

export function FeatureSetup({ descriptor, existing, entry, initialEdition, initialPurpose, initialTarget, onServiceSettings, onRenew, onClose }: {
  descriptor: Descriptor; existing?: ProviderConnection; entry?: CollectionEntry; initialEdition?: string; initialPurpose?: string;
  initialTarget?: Values; onServiceSettings?: () => void; onRenew?: () => void; onClose: () => void;
}) {
  const L = useL();
  const catalog = useApi<SetupCatalog>("integration-setup/catalog");
  const service = catalog.data?.services.find(item => item.provider === descriptor.provider);
  const { appSetup } = partsOf(descriptor.provider);
  const [resumed, setResumed] = useState<ResumedApp>();
  const [resumeReady, setResumeReady] = useState(!appSetup || Boolean(existing));
  const [resumeError, setResumeError] = useState("");
  const [resumeAttempt, setResumeAttempt] = useState(0);
  useEffect(() => {
    if (!appSetup || existing) return;
    let current = true;
    async function resume() {
      try {
        const value = await appSetup!.resume<Draft>();
        if (current && value) {
          setResumed(value);
          appSetup!.consume();
        }
      } catch (reason) {
        if (current) setResumeError(reason instanceof Error ? reason.message : String(reason));
      } finally { if (current) setResumeReady(true); }
    }
    void resume();
    return () => { current = false; };
  }, [appSetup, existing, resumeAttempt]);
  return <Modal labelledBy="integration-feature-title" size="wide" onClose={onClose} className="ig-wiz ig-feature-setup">
    <div className="modal-head"><h2 id="integration-feature-title">
      {existing ? L(`${label(descriptor, L)} 설정 변경`, `Edit ${label(descriptor, L)} settings`) : label(descriptor, L)}
    </h2></div>
    {resumeError ? <><Banner tone="bad" icon="alert">{reasonText(resumeError, L)}</Banner>
      <div className="modal-actions"><button type="button" className="primary-btn" onClick={() => {
        setResumeError(""); setResumeReady(false); setResumeAttempt(value => value + 1);
      }}>{L("다시 시도", "Try again")}</button><button type="button" className="ghost-btn" onClick={() => {
        appSetup?.consume(); setResumed(undefined); setResumeError(""); setResumeReady(true);
      }}>{L("새 연결 시작", "Start a new connection")}</button></div></>
      : !resumeReady ? <Loading shape="form" /> : !service ? catalog.error ? <Banner tone="bad" icon="alert">{reasonText(catalog.error, L)}</Banner> : <Loading shape="form" />
      : <FeatureForm descriptor={descriptor} service={service} catalog={catalog.data!} entry={entry} initialEdition={initialEdition}
          initialPurpose={initialPurpose} initialTarget={initialTarget} resumed={resumed} existing={existing} onServiceSettings={onServiceSettings} onRenew={onRenew} onClose={onClose} />}
  </Modal>;
}

function FeatureForm({ descriptor, service, catalog, existing, entry, initialEdition, initialPurpose, initialTarget, resumed, onServiceSettings, onRenew, onClose }: {
  descriptor: Descriptor; service: SetupCatalog["services"][number]; catalog: SetupCatalog;
  existing?: ProviderConnection; entry?: CollectionEntry; initialEdition?: string; initialPurpose?: string;
  initialTarget?: Values; onServiceSettings?: () => void; onRenew?: () => void; onClose: () => void;
  resumed?: ResumedApp;
}) {
  const L = useL();
  const saved = useSaved();
  const tour = useConnectTour();
  // 연동 튜토리얼이 이 서비스를 안내하면 그 이름(표지 앞머리). 튜토리얼은 표지로만 창의 요소를 찾는다
  const guide = partsOf(descriptor.provider).tour;
  const mark = (name: string) => guide ? `${guide}-${name}` : undefined;
  const toast = useToast();
  const { Preparation, preparationPlan, SettingsLink, serviceFeatures, existingFeatures, offFeatures, showPlanField, defaultScope, credentialSteps, credentialRows, credentialRequirement, checkedOrganizations, tokenShape, SetupHelp, targetNote, signIn, appSetup, authChoice, credentialContext, approvalLink } = partsOf(descriptor.provider);
  // 같은 자격 칸의 인증 방식 고르기(GitLab 토큰·OAuth 앱). 저장된 연결·이어 가는 세션은 그 방식으로 잠근다
  const [authMethod, setAuthMethod] = useState(() => existing?.auth_method ?? resumed?.session.auth_method ?? authChoice?.methods[0].id);
  const [wayBySlot, setWayBySlot] = useState<Record<string, string>>({});
  const methodFields = authChoice?.methods.find(method => method.id === authMethod)?.fields;
  const oauthChosen = Boolean(authChoice && authChoice.connect.method === authMethod);
  const oauthMethod = oauthChosen ? descriptor.auth_methods.find(method => method.id === authMethod) : undefined;
  const featureByPurpose: Record<string, string> = {
    exposure: "exposure", inventory: service.features.some(feature => feature.id === "keys") ? "keys" : "inventory",
  };
  // 붙여 넣은 값이 그 칸의 기대 모양이 아니면 그 자리에서 알린다(서버의 "모양이 맞지 않습니다"를 기다리지 않는다)
  const shapeWarning = (name: string) => {
    const value = credential[name]?.trim(), shape = tokenShape?.[name];
    return value && shape && !shape.pattern.test(value) ? shape.text(L) : undefined;
  };
  const [edition, setEdition] = useState(() => resumed?.session.edition ?? existing?.edition ?? service.editions.find(item => item.id === initialEdition)?.id ?? service.editions[0].id);
  // 함께 켤 수 있는 기능(노출 탐지 → 그 판의 발급 목록 — 기본 꺼짐). 둘 다 켜면 그것만 쓰는 권한을 따로 묶는다
  const suggestsOf = (id: string) => service.features.find(item => item.id === id)?.suggests?.[edition] ?? [];
  const [features, setFeatures] = useState(() => {
    if (resumed?.session.features) return resumed.session.features;
    // 권한이 모자라 보류한 기능도 고른 기능이다(확인되면 켜진다). 용도가 있어도 저장된 계획이 끈 기능(offFeatures — 감사 로그만 켠
    // 연결의 발급 목록)은 빼고, 연동 서비스 추가 카드가 연 기능(initialPurpose)은 켠다
    // 저장된 계획에 없는 선택은 서술자 계획 칸의 기본값이다(서버가 권한 확인·하위 수집에 채우는 값과 같다)
    const off = existing ? offFeatures?.(existing, descriptor) ?? [] : [];
    if (existing) return [...new Set([...existing.purposes.filter(p => (existing.plans[p] && existing.feature_enabled?.[p] !== false)
      || existing.checks.held_purposes?.includes(p))
      .map(p => featureByPurpose[p]).filter(id => !off.includes(id)), ...(existingFeatures?.(existing, descriptor) ?? []),
      ...(initialPurpose ? [featureByPurpose[initialPurpose]] : [])])]
      .filter(id => service.features.some(item => item.id === id));
    const feature = initialPurpose && featureByPurpose[initialPurpose];
    return feature && service.features.some(item => item.id === feature) ? [feature] : [];
  });
  const [choices, setChoices] = useState<FeatureOptions>(() => resumed?.session.feature_options ?? Object.fromEntries(
    (Object.entries(existing?.plans ?? {}) as [Purpose, Record<string, unknown>][]).flatMap(([purpose, plan]) => {
      const id = featureByPurpose[purpose];
      const options = service.features.find(feature => feature.id === id)?.options ?? [];
      const stored = preparationPlan && purpose === "inventory" ? { ...plan, creator: plan.cloudtrail_usage } : plan;
      return [[id, Object.fromEntries(options.filter(option => typeof stored[option.name] === "boolean")
        .map(option => [option.name, stored[option.name] as boolean]))]];
    })));
  const selected = new Set(features);
  const requiredBy = new Map<string, string[]>();
  for (const id of selected) {
    const feature = service.features.find(item => item.id === id);
    for (const dependency of feature?.requires?.[edition] ?? []) {
      selected.add(dependency);
      requiredBy.set(dependency, [...(requiredBy.get(dependency) ?? []), id]);
    }
  }
  const companions = suggestedFeatures(selected, suggestsOf, id => requiredBy.has(id));
  const optionOf = (feature: string, name: string) => service.features.find(item => item.id === feature)?.options.find(option => option.name === name);
  const optionOn = (feature: string, name: string) => {
    const option = optionOf(feature, name);
    return Boolean(option && (option.required || (choices[feature]?.[name] ?? option.default)));
  };
  // 하나는 켜야 하는 선택(AWS 노출 탐지의 S3 버킷·EC2 서버)이 모두 꺼진 기능: 권한을 계산하지 않고 그 자리에서 알린다
  const emptyChoice = service.features.filter(feature => selected.has(feature.id) && feature.at_least_one?.length
    && !feature.at_least_one.some(name => optionOn(feature.id, name)));
  const choiceNote = (feature: Feature) => {
    const names = (feature.at_least_one ?? []).map(name => optionOf(feature.id, name)).filter(option => option !== undefined)
      .map(option => headingAndNote(label(option, L))[0]);
    return L(`${names.join("·")} 가운데 하나 이상 켜세요.`, `Turn on at least one of: ${names.join(", ")}.`);
  };
  const [requirements, setRequirements] = useState<Requirements>();
  const [context, setContext] = useState<Values>(() => valuesOf(descriptor.target ?? [], resumed?.session.context ?? existing?.target ?? initialTarget ?? {}));
  const [preparedInventory, setPreparedInventory] = useState<Values>(() => preparationPlan?.(existing) ?? {});
  const [credential, setCredential] = useState<Record<string, string>>({});
  // 저장된 연결의 선택 자격 칸 가운데 바꾸려고 연 칸(저장된 칸은 잠겨 있다)
  const [openedFields, setOpenedFields] = useState<string[]>([]);
  // 연결 확인의 답이 알려 준 것(예: Windows 통합 인증만 → keytab 칸) — 창을 닫거나 주소를 바꿀 때까지 남는다
  const [learned, setLearned] = useState<Record<string, string>>({});
  const [edited, setEdited] = useState(false);
  const [name, setName] = useState(() => existing?.name ?? label(service, L));
  const [draft, setDraft] = useState<Draft | undefined>(resumed?.session);
  const [targetSelection, setTargetSelection] = useState<TargetSelection>();
  const targets = targetSelection?.ids ?? [];
  const [plans, setPlans] = useState<Partial<Record<Purpose, Values>>>({});
  const [resources, setResources] = useState<string[]>([]);
  const [selectionChanged, setSelectionChanged] = useState(false);
  // 권한 확인이 찾은 값으로 아직 확인하지 않은 칸(기존 S3 trail 등)을 채웠다: 다시 확인해야 한다
  const [refilled, setRefilled] = useState(false);
  const [first, setFirst] = useState(!existing);
  const [operation, setOperation] = useState<"check" | "save" | null>(null);
  const busy = operation !== null;
  const [error, setError] = useState("");
  const [requirementsError, setRequirementsError] = useState("");
  const [browser] = useState(() => resumed?.browser_key ?? Array.from(crypto.getRandomValues(new Uint8Array(32)), n => n.toString(16).padStart(2, "0")).join(""));
  const loading = draft?.state === "WORKING";
  // 확인 중이 된 때: 오래 걸리면 작업 서비스를 확인하라는 한 줄을 보인다(작업 서비스가 멈추면 끝나지 않는다)
  const [workingSince, setWorkingSince] = useState<number | null>(null);
  const [now, setNow] = useState(0);
  useEffect(() => {
    if (!loading) { setWorkingSince(null); return; }
    setWorkingSince(since => since ?? Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 5000);
    return () => window.clearInterval(timer);
  }, [loading]);
  const slowHint = loading && workingSince !== null ? slowCheckHint(now - workingSince, L) : "";
  const provider = descriptor.provider;
  const featureName = (id: string) => {
    const item = service.features.find(f => f.id === id);
    const named = item?.label ? item : catalog.features.find(f => f.id === id);
    return named ? label(named, L) : id;
  };
  // 카드 이름 아래 한 줄(서비스 계약의 summary — 없으면 두지 않는다)
  const featureSummary = (id: string) => {
    const item = service.features.find(f => f.id === id);
    return item?.summary ? L(item.summary_ko ?? item.summary, item.summary) : "";
  };
  // 카드·상세 칸의 용도 칩(노출 탐지·발급 목록): 기능마다 무엇에 쓰이는지 연동 서비스 카드와 같은 칩으로
  const featureCap = (id: string) => {
    const cap = FEATURE_CAP[id];
    return cap ? <span className={`cap ${cap.cls} ig-feat-cap`}><Ic name={cap.icon} size={14} /><span className="clip">{capName(cap.purpose, L)}</span></span> : null;
  };
  // 이 단계에서 확인하지 않은 기능이 어디서 확인되는지
  const notChecked = () => L("이번 권한 확인에 들어가지 않았습니다. 권한 확인을 다시 누르세요.", "Not part of this access check. Run the access check again.");
  function featureHelp(id: string) {
    const described = service.features.find(item => item.id === id);
    const note = described?.description ? L(described.description_ko ?? described.description, described.description) : "";
    const parents = requiredBy.get(id) ?? [];
    const required = parents.length ? L(`${parents.map(featureName).join(", ")}에 필요`, `Required for ${parents.map(featureName).join(", ")}`) : "";
    // 서비스 계약이 그 기능의 설명을 주면(GitLab) 그것만, 아니면 공통 대조 문장
    const matching = note ? "" : id === "exposure" ? L("다른 서비스에서 발급한 키는 해당 서비스의 발급 목록과 대조합니다.",
      "Keys issued elsewhere are matched against the issuing service’s inventory.")
      : id === "inventory" ? L("다른 서비스에서 발견한 키도 이 발급 목록과 대조합니다.", "This inventory also matches keys found in other services.") : "";
    const elsewhere = serviceFeatures?.includes(id) && SettingsLink
      ? L(`‘${SettingsLink(L)}’에서 켭니다`, `Turned on under “${SettingsLink(L)}”`) : "";
    // AWS 노출 탐지의 검사할 곳: S3 버킷 객체와 EC2 서버 안 파일 — 고른 것마다 무엇을 읽는지 알린다
    const buckets = id === "exposure" && optionOf(id, "s3_scan") ? optionOn(id, "s3_scan")
      ? L("S3 검사는 검사 범위에서 고른 버킷의 객체를 읽습니다.", "S3 scanning reads objects in the buckets chosen for the scan scope.")
      : L("S3 검사를 끄면 버킷 읽기 권한을 요청하지 않습니다.", "With S3 scanning off, no bucket read access is requested.") : "";
    // 서버에서 명령을 실행하는 선택(AWS EC2 서버 안 키 검사)은 켰을 때 무엇이 도는지 알린다
    const servers = id === "exposure" && optionOn(id, "server_scan")
      ? L("서버 검사를 켜면 CreMore가 전체 검사 때 Systems Manager로 서버에서 고정 읽기 전용 명령을 실행합니다. 설정 파일만 읽어 CreMore 공개 키로 잠가 내보내고, 서버에서는 아무것도 바꾸지 않습니다.",
        "With server scanning on, CreMore runs a fixed read-only command on your servers through Systems Manager during full scans. It reads configuration files only, locks them with CreMore's public key, and changes nothing on the server.") : "";
    // "…에 필요"(다른 기능이 잠가 켠 까닭)는 맨 앞: 줄바꿈이 있는 계약 설명 끝에 붙으면 둘째 줄 꼬리에 묻혔다
    return sentences([required, note, matching, buckets, servers, elsewhere]);
  }
  const methods = descriptor.auth_methods.filter(method => method.auth_first && method.new_setup !== false
    && (!method.editions || method.editions.includes(edition)));
  const contextNames = new Set(methods.flatMap(method => method.auth_first?.context ?? []));
  const declaredContext = (descriptor.target ?? []).filter(field => contextNames.has(field.name)
    && (!field.editions || field.editions.includes(edition)));
  // 자격 칸마다 그 서비스에서 할 일. 고른 갈래(또는 할 일)가 자격 칸을 정하면(fields) 나머지 칸은 숨기고 보내지 않는다
  const slotSteps = (slot: string) => credentialSteps?.[slot]?.(L, edition, context, { features, options: choices,
    way: wayBySlot[slot] ?? "0", method: existing?.auth_method ?? resumed?.session.auth_method });
  const hiddenFields = new Set((requirements?.credentials ?? []).flatMap(slot => {
    const step = slotSteps(slot.id), keep = (!existing && step?.ways?.[Number(wayBySlot[slot.id] ?? "0")]?.fields) || step?.fields;
    return keep ? slot.fields.map(field => field.name).filter(name => !keep.includes(name)) : [];
  }));
  const appContext = appSetup?.context?.(declaredContext, resumed?.session.context,
    Object.fromEntries(Object.entries(credential).filter(([name]) => !hiddenFields.has(name))), existing) ?? declaredContext;
  const contextFields = credentialContext?.(appContext, hiddenFields) ?? appContext;
  // 숨은 맥락 칸은 연결 확인이 물을 때 그 SaaS·클라우드의 확인 칸(signIn.Panel)이 보인다(값은 함께 보낸다)
  const shownContext = contextFields.filter(field => !field.hidden);
  // 고른 인증 방식의 칸만. 저장된 OAuth 연결은 앱 Secret만 다시 받는다(GitLab에서 새로 만들었을 때 — 다시 연결과 함께 보낸다)
  const credentialShown = (field: FieldSpec) => (signIn?.shown(field, context, learned) ?? true) && !hiddenFields.has(field.name)
    && (!methodFields || methodFields.includes(field.name)) && !(existing && oauthChosen && field.name !== "secret");
  const draftId = draft?.id;
  const completedCheck = !selectionChanged && (draft?.state === "CHECKED" || draft?.state === "SELECTED");
  // 권한 확인이 찾은 값이 여럿인 칸은 그 값에서 고른다
  const foundBy = foundValues(draft?.checks?.results);
  const previousTargets = new Set(draft?.previous_target_ids ?? []);
  // 기존 연결에 콘텐츠 검사 위치로 더한 새 대상은 노출 탐지만 한다(발급 목록·사람 수집 범위를 넓히지 않는다)
  const scanOnly = (id: string) => Boolean(existing && entry === "exposure" && !previousTargets.has(id));
  const availableRoots = (draft?.roots ?? []).filter(root =>
    !scanOnly(root.id) || (root.purposes ?? draft?.purposes)?.includes("exposure"));
  const selectedRoots = availableRoots.filter(root => targets.includes(root.id));
  // 기능 선택과 같은 이름의 계획 칸은 보이지 않는다: 세션 동안 기능·선택은 잠기고 서버가 그 값을 세션의 선택으로 덮는다(feature_plan).
  // 보이면 인증 뒤 그 칸("S3 버킷 객체 검사" 등)을 바꿔도 저장되지 않는다
  const shownPlans = (draft?.purposes ?? []).map(purpose => ({
    purpose,
    fields: [...new Map(selectedRoots.filter(root => !scanOnly(root.id) || purpose === "exposure")
      .flatMap(root => planFields(descriptor, purpose, edition, root.target))
      .map(field => [field.name, field])).values()].filter(field => !field.hidden && (showPlanField?.(field.name, features) ?? true)
        && !service.features.some(feature => feature.options.some(option => option.name === field.name))),
  }));

  // 검사할 곳(at_least_one 선택)이 둘 이상인 기능은 곳마다 카드 하나 — 그 선택은 '선택한 기능 상세'에 다시 두지 않는다
  type Option = Feature["options"][number];
  const placeCards = (feature: Feature): { feature: Feature; place?: Option }[] => {
    const places = (feature.at_least_one ?? []).flatMap(name => feature.options.filter(option => option.name === name));
    return places.length > 1 ? places.map(place => ({ feature, place })) : [{ feature }];
  };
  const shownOptions = (feature: Feature): Option[] => feature.options.filter(option =>
    !(placeCards(feature)[0].place && feature.at_least_one?.includes(option.name)));
  // 검사할 곳을 일부만 고른 기능은 고른 곳의 이름으로 부른다: AWS 노출 탐지 이름은 S3 객체·EC2 서버를 함께 말해, S3를 끄고 서버만
  // 검사해도 확인 결과 줄이 "S3 객체·EC2 서버에서 …"였다
  const checkedFeatureName = (id: string) => {
    const feature = service.features.find(item => item.id === id);
    const places = feature ? placeCards(feature).flatMap(card => card.place ? [card.place] : []) : [];
    const on = places.filter(place => optionOn(id, place.name));
    return on.length && on.length < places.length ? on.map(place => headingAndNote(label(place, L))[0]).join(" · ") : featureName(id);
  };
  const choiceMissing = emptyChoice.length > 0;
  const resumedOnce = useRef(false);
  useEffect(() => {
    if (resumedOnce.current) return;
    resumedOnce.current = true;
    if (resumed?.session.state === "AUTHENTICATED") void act(() => signedIn(resumed.session));
    // 돌아온 세션은 한 번만 이어 간다. 기능 변경은 아래 기존 흐름이 맡는다.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  useEffect(() => {
    if (!features.length || choiceMissing) return;
    let current = true;
    send<Requirements>("integration-setup/requirements", "POST", { provider, edition, features, options: choices })
      .then(result => { if (current) setRequirements(result); })
      .catch(reason => { if (current) setRequirementsError(reason instanceof Error ? reason.message : ""); });
    return () => { current = false; };
  }, [provider, edition, features, choices, choiceMissing]);

  const answer = draft?.authentication?.detail || draft?.error || error;
  useEffect(() => {
    if (signIn && answer) setLearned(old => signIn.learn(answer, old));
  }, [signIn, answer]);

  useEffect(() => {
    if (!draftId || !loading) return;
    let current = true, timer = 0;
    // 앞 읽기가 끝난 뒤에 다음 읽기를 잡는다(느린 응답이 겹쳐 쌓이지 않는다)
    async function poll() {
      try {
        const next = await send<Draft>(`${PATH}/${draftId}/read`, "POST", { browser_key: browser });
        if (!current) return;
        setError("");
        setDraft(next);
        forget(next.state);
        if (next.state === "LISTED") setTargetSelection(old => listTargets(old, next, Boolean(existing)));
        if (draft?.state === "WORKING" && next.state === "CHECKED") {
          // "연결 확인" 한 번(서술자 check_on_sign_in)이면 서버가 찾은 대상과 리소스를 모두 미리 고른다
          const oneCheck = Boolean(descriptor.check_on_sign_in) && !next.selected_resources?.length;
          if (oneCheck) setTargetSelection(old => old ?? { ids: (next.roots ?? []).map(root => root.id), seen: [] });
          setResources(oneCheck ? (next.resources ?? []).map(item => item.id) : next.selected_resources ?? []);
          // 확인이 찾은 값: 서버가 채운 칸은 보이고, 다른 칸은 미리 채운 뒤 다시 확인하게 한다(확인하는 동안은 입력이 잠겨 있다)
          const found = foundValues(next.checks?.results);
          const filled = shownPlans.map(({ purpose, fields }) => [purpose, checkedValues(fields,
            plans[purpose] ?? valuesOf(fields, existing?.plans[purpose] ?? {}), next.plans?.[purpose], found[purpose])] as const);
          const prepared = checkedValues(Object.keys(preparedInventory).map(name => ({ name, default: preparationPlan?.(undefined)[name] })),
            preparedInventory, next.plans?.inventory, found.inventory);
          setPlans(current => ({ ...current, ...Object.fromEntries(filled.map(([purpose, result]) => [purpose, result.values])) }));
          setPreparedInventory(prepared.values);
          if (prepared.changed || filled.some(([, result]) => result.changed)) {
            setSelectionChanged(true);
            setRefilled(true);
          }
        }
        // 인증이 끝나면 고를 단추가 하나뿐이니 대상을 바로 불러온다
        if (draft?.state === "WORKING" && next.state === "AUTHENTICATED") void act(() => signedIn(next));
      } catch (reason) {
        if (current) setError(reason instanceof Error ? reason.message : "");
      }
      if (current) timer = window.setTimeout(() => void poll(), ONBOARDING_POLL_MS);
    }
    timer = window.setTimeout(() => void poll(), ONBOARDING_POLL_MS);
    return () => { current = false; window.clearTimeout(timer); };
  }, [draftId, draft?.state, loading, browser, existing]);

  function updateFeatures(next: string[], nextChoices = choices) {
    setRequirements(undefined);
    setRequirementsError("");
    setFeatures(next);
    setChoices(nextChoices);
  }
  function editOption(feature: string, option: string, value: boolean) {
    updateFeatures(features, { ...choices, [feature]: { ...choices[feature], [option]: value } });
  }
  async function act(action: () => Promise<void>, phase: "check" | "save" = "check") {
    setOperation(phase);
    setError("");
    try { await action(); }
    catch (reason) { setError(reason instanceof Error ? reason.message : ""); }
    finally { setOperation(null); }
  }
  function advance<T = Draft>(action: string, body: object = {}, current = draft!) {
    return send<T>(`${PATH}/${current.id}/${action}`, "POST", { browser_key: browser, expected_revision: current.revision, ...body });
  }
  // 넣은 자격은 인증이 끝날 때까지 남긴다: 연결 확인이 확인받을 값(서버 키 지문 등)을 물으면 같은 자격으로 새로 확인한다
  function forget(state: string) {
    if (!existing && !["WORKING", "AUTH_FAILED", "FAILED"].includes(state)) setCredential({});
  }
  // 확인 칸이 값을 넣고 바로 다시 확인한다(예: 서버 키 지문 "맞습니다")
  function confirmSignIn(changes: Values) {
    const next = { ...context, ...changes };
    setContext(next);
    void act(() => authenticate(next, true));
  }
  async function authenticate(values: Values = context, changed = edited) {
    // 인증에 실패한 뒤 자격증명·맥락을 다시 넣었으면 새 값으로 처음부터, 아니면 같은 값으로 다시 확인한다
    const retyped = draft?.state === "AUTH_FAILED" && changed;
    setEdited(false);
    if (draft && !retyped) {
      setDraft(await advance("authenticate"));
      return;
    }
    if (draft) {
      await advance("cancel").catch(() => undefined);
      setDraft(undefined);
    }
    const next = await createDraft(values);
    if (next.state === "AUTHENTICATED") await signedIn(next);
  }
  async function createDraft(values: Values = context) {
    // 보이는 칸만 보낸다(주소를 바꿔 숨은 칸에 남은 값은 보내지 않는다)
    const allowed = requirements?.credentials.filter(slot => slot.use === "read").flatMap(slot => slot.fields).filter(credentialShown) ?? [];
    const given = Object.fromEntries(allowed.map(field => [field.name, credential[field.name]]).filter(([, value]) => value));
    // 그 SaaS·클라우드가 보낼 값을 다듬는다(예: svn+ssh 주소의 계정 → 사용자 이름). 문자열이면 보내지 않고 그 한 줄을 보인다
    const prepared = signIn?.prepare && !existing ? signIn.prepare(values, given, L) : { context: values, credential: given };
    if (typeof prepared === "string") throw new Error(prepared);
    const next = await send<Draft>(PATH, "POST", existing ? {
      connection_id: existing.id, expected_revision: existing.revision, browser_key: browser, features, feature_options: choices,
    } : {
      provider, edition, features, feature_options: choices, browser_key: browser,
      context: payload(contextFields, prepared.context), credential: prepared.credential,
    });
    forget(next.state);
    setDraft(next);
    return next;
  }
  // GitLab로 연결: 세션이 없으면(또는 실패 뒤 값을 다시 넣었으면) 만들고, 승인 주소를 받는다(oauth-start — state·PKCE는 서버가)
  async function prepareOAuth() {
    let current = draft;
    if (!current || (!existing && ["AUTH_FAILED", "FAILED"].includes(current.state) && edited)) {
      if (current) await advance("cancel").catch(() => undefined);
      setEdited(false);
      current = await createDraft();
    }
    const started = await advance<Draft>("oauth-start", existing && credential.secret ? { credential: { secret: credential.secret } } : {}, current);
    if (existing) setCredential({});
    setDraft(started);
    const authorize = started.oauth?.authorize_url ?? "";
    return { authorize_url: authorize, host: String(started.context?.host ?? ""), flow: {
      session_id: started.id, browser_key: browser, revision: started.revision,
      state: new URL(authorize).searchParams.get("state") ?? "", expires_at: started.oauth?.expires_at ?? "" } };
  }
  // 승인 창이 끝났다(결과를 알렸거나 닫혔다): 세션을 다시 읽어 이어 간다 — 교환·인증은 작업자가 하고, 끝나면 대상을 불러온다
  function oauthDone(code?: string) {
    void act(async () => {
      if (draft) {
        const next = await send<Draft>(`${PATH}/${draft.id}/read`, "POST", { browser_key: browser });
        setDraft(next);
        // 돌아오는 페이지가 교환·인증이 끝나길 기다렸으면 여기서 바로 대상을 불러온다(아직이면 확인 중 읽기가 이어 간다)
        if (!code && next.state === "AUTHENTICATED") await signedIn(next);
      }
      if (code) throw new Error(code);
    });
  }
  // 저장된 연결에 더 넣은 자격(예: 엔터프라이즈 관리자 classic PAT)은 인증이 끝난 세션에 더한 뒤 대상을 불러온다
  async function signedIn(next: Draft) {
    const extra = Object.fromEntries(Object.entries(credential).filter(([, value]) => value));
    let current = next;
    // OAuth 앱의 새 Secret은 더하는 자격이 아니라 다시 연결(oauth-start)과 함께 간다
    if (existing && !oauthChosen && Object.keys(extra).length) {
      current = await advance("supplement", { context: next.context, credential: extra }, next);
      setCredential({});
      setDraft(current);
    }
    await discover(false, current);
  }
  async function discover(more = false, current = draft!) {
    const next = await advance("discover", more ? { more: true } : {}, current);
    if (next.state === "LISTED") setTargetSelection(old => listTargets(more ? old : undefined, next, Boolean(existing)));
    else if (!more) setTargetSelection(undefined);
    setResources([]);
    setDraft(next);
  }
  async function inspect(purposes?: Purpose[], only?: string[]) {
    const given = Object.fromEntries(shownPlans.filter(item => !purposes || purposes.includes(item.purpose))
      .map(({ purpose, fields }) => {
        const body = planPayload(provider, purpose, fields, plans[purpose] ?? valuesOf(fields, existing?.plans[purpose] ?? {}));
        return [purpose, { ...keptPlan(existing?.plans[purpose], fields, body), ...(purpose === "inventory" ? preparedInventory : {}), ...body }];
      }));
    setRefilled(false);
    const chosen = only ?? targets;
    const ids = Object.hasOwn(given, "exposure") ? chosen : chosen.filter(id => !scanOnly(id));
    const scopes = Object.fromEntries(ids.filter(scanOnly).map(id => [id, ["exposure"]]));
    const next = await advance("inspect", { target_ids: ids, plans: given,
      ...(Object.keys(scopes).length ? { target_purposes: scopes } : {}) });
    if (ids !== targets) setTargetSelection(old => ({ ids, seen: old?.seen ?? [] }));
    setResources(next.selected_resources ?? []);
    setDraft(next);
    setSelectionChanged(false);
  }
  async function finish() {
    const savedRoots = new Map(draft?.selected_roots?.map(root => [root.resource_id, root]));
    const selectedRoots = resources.map(id => {
      const resource = draft?.resources?.find(item => item.id === id);
      return savedRoots.get(id) ?? { resource_id: id, all_current_objects: false, ...defaultScope?.(resource?.resource_type, resource) };
    });
    const selected = await advance("select", { snapshot_id: draft?.snapshot_id, resource_ids: resources, selected_roots: selectedRoots });
    setDraft(selected);
    const connection = await advance<ProviderConnection>("complete", { name }, selected);
    saved();
    if (guide && !existing) tour.saved(connection.id);
    onClose();
    if (first) void collectConnection(connection, undefined, selected.purposes ?? []).then(results => {
      const failed = results.filter(result => result.error);
      const accepted = results.length - failed.length;
      if (accepted) toast(L(`첫 수집 ${accepted}건을 접수했습니다.`, `Accepted ${accepted} first collection requests.`));
      for (const result of failed) toast(L(
        `첫 수집 요청 실패: ${collectionTitle(result.name, L)} · ${reasonText(new Error(result.error), L)}`,
        `First collection request failed: ${collectionTitle(result.name, L)} · ${reasonText(new Error(result.error), L)}`,
      ), "bad");
    }).catch(reason => toast(reasonText(reason, L), "bad"));
  }

  // CreMore가 만든 공개 키·인증서(개인 키는 봉인했다): 복사하거나 내려받아 그 서비스에 올린다.
  // 준비 칸을 따로 그리는 서비스(Teams)는 그 칸이 인증서를 내려받게 한다
  const made = madePublic(draft?.generated);
  const publicKey = made.publicKey;
  const madeCertificate = Preparation ? undefined : made.certificate;
  const choicesDisabled = Boolean(draft);
  const retrySignIn = draft?.state === "AUTH_FAILED";
  const granted = draft?.authentication?.status === "GRANTED";
  const messages = [requirementsError, error, draft?.error, draft?.authentication?.detail].filter(Boolean);
  const supported = service.features.filter(feature => feature.editions.includes(edition));
  const unsupported = service.features.filter(feature => !feature.editions.includes(edition));
  const groups = FEATURE_GROUPS.map(group => ({ ...group, items: group.ids.flatMap(id => supported.filter(f => f.id === id)) }));
  const other = supported.filter(feature => !FEATURE_GROUPS.some(group => group.ids.includes(feature.id)));
  if (other.length) groups.push({ ko: "기타 기능", en: "Other features", ids: [], items: other });
  const activeFeatures = supported.filter(feature => selected.has(feature.id)).map(feature => feature.id);
  const effectiveChoices = Object.fromEntries(supported.filter(feature => selected.has(feature.id)).map(feature =>
    [feature.id, Object.fromEntries(feature.options.map(option => [option.name,
      Boolean(option.required) || (choices[feature.id]?.[option.name] ?? option.default)]))]));
  const detailedFeatures = groups.flatMap(group => group.items).filter(feature => selected.has(feature.id))
    .map(feature => ({ feature, help: featureHelp(feature.id) })).filter(({ feature, help }) => shownOptions(feature).length || help);
  const permissionNames = new Map<string, Name>();
  for (const purpose of Object.values(descriptor.purposes)) {
    for (const permission of purpose?.permissions ?? []) permissionNames.set(permission.id, permission);
  }
  for (const slot of requirements?.credentials ?? []) {
    for (const permission of slot.permissions) permissionNames.set(permission.id, permission);
  }
  const ready = completedCheck && !(draft?.blockers?.length);
  // 기능을 빼 쓰지 않게 된 선택 비밀 칸의 이름(그 연결 방식의 칸 이름 그대로)
  const dropped = (draft?.credential_drop ?? []).map(field => descriptor.auth_methods.find(method => method.id === (draft?.auth_method ?? existing?.auth_method))?.fields
    ?.find(item => item.name === field)).filter((item): item is FieldSpec => Boolean(item)).map(item => label(item, L));
  const blockedPurposes = new Set(draft?.blockers?.map(item => item.purpose));
  // 함께 켠 기능(노출 탐지가 켜는 발급 목록 등)이 막히면 그것만 보류하고 통과한 기능은 저장한다
  const usable = (draft?.purposes ?? []).filter(purpose => !blockedPurposes.has(undefined) && !blockedPurposes.has(purpose));
  const held = (draft?.purposes ?? []).filter(purpose => blockedPurposes.has(purpose));
  const passedTargets = withoutBlockedTargets(targets, draft?.blockers);
  const noScanTargets = ready && Boolean(draft?.purposes?.includes("exposure")) && !draft?.resources?.length;
  const withoutExposure = (draft?.purposes ?? []).filter(purpose => purpose !== "exposure");
  const missingContext = shownContext.find(field => field.required && !String(context[field.name] ?? "").trim());
  // 다음 단추가 꺼져 있으면 왜 꺼졌는지 그 옆에 한 줄
  const waitReason = busy ? "" : !draft ? (!features.length ? L("사용할 기능을 고르세요.", "Choose the features to use.")
      : emptyChoice.length ? choiceNote(emptyChoice[0])
      : !requirements ? (requirementsError ? "" : L("필요한 권한을 계산하는 중입니다.", "Working out the permissions needed."))
      : !existing && missingContext ? L(`${josa(label(missingContext, L), "을/를")} 입력하세요.`, `Enter ${label(missingContext, L)}.`) : "")
    : draft.roots?.length && !ready && !completedCheck ? (!targets.length ? L("연동 대상을 고르세요.", "Choose the targets.")
      : targets.length > 100 ? L("대상은 한 번에 100개까지 확인합니다.", "Up to 100 targets are checked at a time.") : "")
    : ready ? (!name.trim() ? L("연동 이름을 입력하세요.", "Enter the integration name.")
      : draft.purposes?.includes("exposure") && !resources.length ? (draft.resources?.length ? L("검사 범위를 고르세요.", "Choose the scan scope.")
        : L("검사할 대상이 없습니다.", "There is nothing to scan.")) : "")
    : "";
  const needsAuth = !draft || ["AUTH_FAILED", "SETUP_REQUIRED"].includes(draft.state) || (draft.state === "FAILED" && !granted);
  const authLabel = descriptor.check_on_sign_in ? L("연결 확인", "Check connection") : L("인증 확인", "Check sign-in");
  const accessLabel = L("권한 확인", "Check access");
  const saveLabel = L("저장", "Save");
  // 한 번의 연결 확인으로 권한까지 점검하는 서비스는 실제로 다시 점검할 때만 중간 단계를 보인다.
  const separateCheck = !descriptor.check_on_sign_in || (!ready && !!draft?.roots?.length && !needsAuth && !loading);
  const steps = separateCheck ? [authLabel, accessLabel, saveLabel] : [authLabel, saveLabel];
  const step = ready ? steps.length - 1 : separateCheck && !needsAuth && (granted || draft?.roots?.length) ? 1 : 0;
  const failed = error || requirementsError || draft?.error || draft?.state === "FAILED" || draft?.state === "AUTH_FAILED";
  const blocked = completedCheck && !ready;
  const hint = ready && error ? L("저장 실패", "Save failed")
    : failed ? L("확인 실패", "Check failed")
    : draft?.previous_unlisted ? L("연동 대상 확인 필요", "Review the targets")
    : waitReason || (blocked ? L("권한 부족", "Insufficient access")
    : ready ? L("변경 사항을 저장하세요.", "Save your changes.")
    : step === 1 ? L("연동 대상의 권한을 확인하세요.", "Check access to the selected targets.")
    : L("인증을 확인하세요.", "Check your sign-in."));

  // 하단의 다음 동작과 본문에서 확인해야 할 항목을 함께 바꾼다. 입력할 때마다 스크롤하지 않는다.
  const body = useRef<HTMLDivElement>(null);
  const panel = !existing || busy || loading ? null : failed ? "error" : ready ? "save" : blocked ? "result"
    : draft?.roots?.length ? "targets" : !draft ? "features" : null;
  useEffect(() => {
    const view = body.current;
    if (!view || !panel) return;
    if (panel === "features") view.scrollTop = 0;
    else if (panel === "error") view.scrollTop = view.scrollHeight;
    else view.querySelector(`[data-edit-panel="${panel}"]`)?.scrollIntoView({ block: "start", behavior: "instant" });
  }, [panel]);

  const status: Record<string, string> = { PASSED: L("통과", "Passed"), LACKING: L("부족", "Lacking"),
    UNSUPPORTED: L("지원 안 함", "Unsupported"), UNAVAILABLE: L("이 요금제에서 사용 불가", "Not available on this plan"),
    UNCHECKED: L("확인 전", "Unchecked"), FAILED: L("확인 실패", "Check failed") };

  const checking = <><Loading tight label={L("확인 중", "Checking")} />{slowHint ? <span className="subtle" role="status">{slowHint}</span> : null}</>;
  return <>
    <div ref={body} className="modal-body ig-wiz-body" data-onboarding-form={guide}
      data-onboarding-busy={busy || loading}
      data-onboarding-token-ready={Boolean(credential.token?.trim())}
      data-onboarding-authenticated={granted}
      data-onboarding-checked={ready}
      data-onboarding-targets-ready={targets.length > 0 && targets.length <= 100}
      data-onboarding-resources-ready={resources.length > 0 && Boolean(name.trim())}>
      <fieldset className="ig-section" disabled={busy || choicesDisabled}>
        {/* 제품을 바꿔도 새 제품이 지원하는 기능 체크는 남긴다(자체 운영으로 바꾸면 체크가 다 풀려, 강조 밖을 막는 튜토리얼에서
            다시 체크할 수 없었다). 튜토리얼의 토큰 단계도 이 칸은 누를 수 있다(data-onboarding-owner) */}
        {service.editions.length > 1 ? <div data-onboarding-owner={mark("token")}><SelectField label={L("제품", "Edition")} value={edition} disabled={Boolean(existing)}
          options={service.editions.map(item => ({ id: item.id, label: label(item, L) }))}
          onChange={value => { setEdition(value); updateFeatures(keptFeatures(service.features, features, value), choices); setCredential({}); }} /></div> : null}
        <h3 className="ig-setup-h">{L("사용할 기능", "Features to use")}</h3>
        {choicesDisabled && !busy ? <p className="ig-feature-note">{L("기능을 바꾸려면 아래 '다시 설정'을 누르세요. 입력한 값은 남습니다.",
          "To change the features, choose Start over below. The values you entered are kept.")}</p> : null}
        {groups.filter(group => group.items.length).map(group => <fieldset key={group.en} className="ig-feature-group">
          <legend>{L(group.ko, group.en)}</legend>
          <div className="ig-feats">{group.items.flatMap(feature => placeCards(feature)).map(({ feature, place }) => {
            const parents = requiredBy.get(feature.id) ?? [];
            const checked = (features.includes(feature.id) || parents.length > 0) && (!place || optionOn(feature.id, place.name));
            const elsewhere = Boolean(serviceFeatures?.includes(feature.id));
            const locked = elsewhere || parents.length > 0;
            if (place) {
              // 검사할 곳마다 따로 고르는 카드
              const [title, note] = headingAndNote(label(place, L));
              const help = sentences([note ?? "", featureHelp(feature.id)]);
              return <button key={`${feature.id}:${place.name}`} type="button" className="ig-feat-card" role="checkbox" aria-checked={checked}
                aria-label={title} aria-disabled={locked} aria-description={help || undefined} data-tip={help || undefined}
                onClick={() => {
                  if (elsewhere) { onServiceSettings?.(); return; }
                  if (locked) return;
                  const [nextFeatures, nextChoices] = togglePlace(features, choices, feature.id, feature.at_least_one ?? [], place.name,
                    name => optionOn(feature.id, name));
                  updateFeatures(nextFeatures, nextChoices);
                }}>
                <Check on={checked} /><span className="ig-feat-text"><span className="t">{title}</span></span>{featureCap(feature.id)}
              </button>;
            }
            const title = featureName(feature.id);
            // 켜진 옵션은 카드 풍선에도 — GitHub 노출 탐지의 "Actions 실행 로그·산출물"이 접힌 상세 안에만 있어 이름이 비슷한
            // "Actions 시크릿 이름 대조" 카드가 그 일을 하는 것처럼 읽혔다
            const included = feature.options.filter(option => option.required || (choices[feature.id]?.[option.name] ?? option.default)).map(option => label(option, L));
            const help = sentences([featureHelp(feature.id), included.length ? L(`포함: ${included.join(", ")}`, `Includes: ${included.join(", ")}`) : ""]);
            return <button key={feature.id} type="button" className="ig-feat-card" role="checkbox" aria-checked={checked}
              aria-label={title} aria-disabled={locked} aria-description={help || undefined} data-tip={help || undefined}
              onClick={() => { if (elsewhere) onServiceSettings?.(); else if (!locked) updateFeatures(toggleFeature(features, feature.id, checked)); }}>
              <Check on={checked} /><span className="ig-feat-text"><span className="t">{title}</span>
                {featureSummary(feature.id) ? <span className="d">{featureSummary(feature.id)}</span> : null}</span>{featureCap(feature.id)}
            </button>;
          })}</div>
        </fieldset>)}
        {/* 선택한 기능 상세: 기능마다 칸 하나(칩·이름 → 설명 → 선택) — 이름·설명·선택이 한 줄씩 이어져 어디까지가 한 기능인지 안 보였다 */}
        {detailedFeatures.length ? <details className="ig-fold ig-setup-fold">
          <summary>{L("선택한 기능 상세", "Selected feature details")}</summary>
          <div className="ig-panels">{detailedFeatures.map(({ feature, help }) => <section className="ig-panel" key={feature.id} aria-label={featureName(feature.id)}>
            <div className="ig-panel-h">{featureCap(feature.id)}<span>{featureName(feature.id)}</span></div>
            {help && <p className="ig-panel-d">{help}</p>}
            {shownOptions(feature).length > 0 && <div className="ig-opts ig-panel-opts">{shownOptions(feature).map(option => <label key={option.name} className="ig-opt">
              <input type="checkbox" disabled={option.required}
                checked={effectiveChoices[feature.id]?.[option.name] ?? option.default}
                onChange={event => editOption(feature.id, option.name, event.currentTarget.checked)} />
              <span className="ig-opt-text"><span className="nm">{label(option, L)}</span>
                {option.description ? <span className="d">{L(option.description_ko ?? option.description, option.description)}</span> : null}</span>
            </label>)}</div>}
            {emptyChoice.includes(feature) ? <p className="ig-feature-note" role="alert">{choiceNote(feature)}</p> : null}
          </section>)}</div>
        </details> : null}
        {unsupported.length ? <details className="ig-fold ig-setup-fold" key={edition}>
          <summary>{L("이 제품의 미지원 기능", "Unavailable in this edition")} ({unsupported.length})</summary>
          <ul className="ig-unsupported">{unsupported.map(feature => <li key={feature.id}>{featureName(feature.id)}</li>)}</ul>
        </details> : null}
      </fieldset>
      {/* 창 안 블록은 ig-section의 세로 쌓기 간격 하나로 띄운다(단추가 위 기능 칸에 붙지 않게) */}
      {SettingsLink && onServiceSettings ? <div className="ig-section"><button type="button" className="ghost-btn" onClick={onServiceSettings}>{SettingsLink(L)}</button></div> : null}
      {activeFeatures?.length && Preparation ? <Preparation descriptor={descriptor} features={activeFeatures} choices={effectiveChoices} generated={draft?.generated}
        serverScanTargets={String((plans.exposure ?? existing?.plans.exposure ?? {}).server_scan_targets ?? "all")}
        inventoryPlan={preparedInventory} onPlanChange={(field, value) => {
          setPreparedInventory(current => ({ ...current, [field]: value }));
          setSelectionChanged(true);
        }} /> : null}
      {existing ? <p className="ig-feature-note">{L(`‘${connectionTitle(descriptor, existing, L)}’에 저장된 자격증명으로 권한을 확인합니다.`, `Access is checked with the credentials saved for “${connectionTitle(descriptor, existing, L)}”.`)}
        {onRenew && !draft ? <> <button type="button" className="link-btn" disabled={busy} onClick={onRenew}>{renewLabel(descriptor.auth_methods.find(method => method.id === existing.auth_method), L)}</button></> : null}
      </p> : null}
      {/* 튜토리얼의 토큰 단계는 주소 칸(자체 운영)과 자격 칸을 함께 강조한다 — 갈래(내 계정·서비스 계정)를 바꾸고 GitLab 페이지를
          여는 것도 이 안에서 한다. 주소 칸이 강조 밖이면 자체 운영 갈래는 주소를 넣지 못해 막혔다 */}
      {features.length ? <section className="ig-section" data-onboarding={oauthChosen ? undefined : mark("token")}>
        {!existing && shownContext.length > 0 ? <fieldset className="ig-section" disabled={busy || (choicesDisabled && !retrySignIn)}>
          <FieldGrid fields={shownContext} values={context} onChange={(key, value) => {
            const next = { ...context, [key]: value };
            const filled = signIn?.fill?.(next, context, credential);
            setEdited(true); setLearned({}); setContext(next);
            if (filled) setCredential(old => ({ ...old, ...filled }));
          }} />
        </fieldset> : null}
        {requirements?.credentials.map(slot => {
          const step = slotSteps(slot.id);
          // OAuth 앱을 고르면 토큰 만들기 안내 대신 그 방식의 이름
          const chosen = slot.use === "read" && oauthChosen ? authChoice?.methods.find(method => method.id === authMethod)?.label(L) : undefined;
          const titled = Boolean(step?.title && !(existing && slot.use === "read"));
          const [heading, note] = chosen ? [chosen, null] : titled ? [step!.title, null] : headingAndNote(label(slot, L));
          // 서버 계약의 칸 이름을 쓸 때(저장된 연결) 판·기능별로 필요한 자격 줄(GitLab·GitHub). 지금 제품의
          // 줄은 "현재 제품"으로 앞에, 나머지는 접는다(흐리게만 해서는 무엇이 지금 것인지 몰랐다). 맞는 줄이 없으면 모두 표로
          const rows = !chosen && !titled ? credentialRows?.[slot.id]?.(L) ?? [] : [];
          const current = rows.find(row => row.editions?.includes(edition));
          const others = rows.filter(row => row !== current);
          const rowList = (list: CredentialRow[]) => <dl className="ig-slot-rows">{list.map(row => <div key={row.when}><dt>{row.when}</dt><dd>{row.what}</dd></div>)}</dl>;
          const title = <h3 id={`ig-slot-${slot.id}`} className="ig-setup-h">{heading}</h3>;
          const createApp = step?.createApp && appSetup?.start && !existing && !draft ? <>
              <fieldset disabled={busy} className="ig-section"><FieldGrid fields={(descriptor.target ?? []).filter(field => field.name === step.createApp!.field)} values={context}
                onChange={(key, value) => setContext(old => ({ ...old, [key]: value }))} /></fieldset>
              <button type="button" className="ghost-btn" disabled={busy || loading
                || step.createApp.required.some(key => !String(context[key] ?? "").trim()) || Boolean(requirementsError) || choiceMissing}
                onClick={() => void act(() => appSetup.start!(edition, context, features, choices, browser))}>{step.createApp.label}</button>
            </> : null;
          const intro = note ? <p className={rows.length ? "ig-slot-note ig-slot-intro" : "subtle small ig-slot-note"}>{note}</p> : null;
          // 저장된 연결·OAuth 앱은 만들기 단계 없이 권한 단계만
          const steps = <SetupSteps steps={step?.steps && !existing && !chosen ? step.steps : []} ways={!existing && !chosen ? step?.ways : undefined} waysLabel={step?.waysLabel}
              wayIndex={wayBySlot[slot.id] ?? "0"} onWay={index => setWayBySlot(old => ({ ...old, [slot.id]: index }))} paste={!existing && !chosen ? step?.paste : undefined}
              permissions={slot.permissions} featureName={featureName} slot={slot.id} provider={provider} service={label(descriptor, L)} companions={companions}
              compact={rows.length > 0} edition={edition} />;
          return <section key={slot.id} className="ig-section ig-credential-step" aria-labelledby={`ig-slot-${slot.id}`}>
            {rows.length ? <div className="ig-slot-card">
              {title}{createApp}{intro}
              {current ? <div className="ig-slot-now">
                <div className="ig-slot-now-h"><span className="ig-slot-badge">{L("현재 제품", "Current edition")}</span><b>{current.when}</b></div>
                <span>{current.what}</span>
              </div> : rowList(rows)}
              {current && others.length ? <details className="ig-slot-more">
                <summary>{L(`다른 경우 보기 (${others.length})`, `Other cases (${others.length})`)}</summary>{rowList(others)}
              </details> : null}
              {steps}
            </div> : <>{title}{createApp}{intro}{steps}</>}
            {slot.use === "read" && authChoice ? <fieldset className="ig-section" disabled={busy || Boolean(existing) || choicesDisabled}>
              <Seg label={L("인증 방식", "Sign-in method")} value={authMethod ?? authChoice.methods[0].id}
                options={authChoice.methods.map(method => ({ id: method.id, label: method.label(L) }))}
                onChange={id => { setAuthMethod(id); setCredential({}); setEdited(true); }} />
            </fieldset> : null}
            {slot.use === "read" && slot.fields.some(field => (!existing || field.optional) && credentialShown(field)) ? <fieldset disabled={busy || (choicesDisabled && !retrySignIn)} className="ig-section row2 ig-fields ig-credential-inputs">{slot.fields.filter(field => (!existing || field.optional) && credentialShown(field)).map(field => <CredentialField key={field.name}
              requirement={credentialRequirement?.(slot.id, slot.permissions, L, Boolean(existing))}
              warning={shapeWarning(field.name)}
              // 저장된 연결에 이미 있는 선택 자격(그 칸이 봉인되는 역할이 모두 있음)은 잠그고 "키 변경"으로 연다
              stored={Boolean(existing && field.roles?.length && field.roles.every(role => existing.credential.roles.includes(role)))}
              open={openedFields.includes(field.name)} onOpen={() => setOpenedFields(old => [...old, field.name])}
              onKeep={() => { setOpenedFields(old => old.filter(name => name !== field.name)); setCredential(old => ({ ...old, [field.name]: "" })); }}
              field={field} value={credential[field.name] ?? ""} onChange={value => { setEdited(true); setCredential(old => ({ ...old, [field.name]: value })); }} />)}</fieldset> : null}
            {slot.use === "read" && authChoice && oauthChosen && oauthMethod ? <authChoice.connect.Panel method={oauthMethod}
              disabled={busy || loading || Boolean(requirementsError) || choiceMissing || !requirements
                || (existing ? !draft || !["AUTH_FAILED", "FAILED", "AUTHENTICATED"].includes(draft.state)
                  : (!draft || edited) && (Boolean(missingContext) || !credential.application_id?.trim() || !credential.secret?.trim()))}
              prepare={prepareOAuth} onDone={oauthDone} /> : null}
            {slot.use === "read" && signIn && !existing ? <fieldset className="ig-section ig-sign-in" disabled={busy || loading || (choicesDisabled && !retrySignIn)}>
              <signIn.Panel context={context} learned={learned} found={draft?.authentication?.found} disabled={busy || loading}
                onContext={(key, value) => { setEdited(true); setContext(old => ({ ...old, [key]: value })); }}
                onLearned={setLearned} confirm={confirmSignIn} />
            </fieldset> : null}
            {slot.use === "read" && SetupHelp && !existing ? <SetupHelp /> : null}
          </section>;
        })}
      </section> : null}
      {/* 복사는 공용 copyText로(클립보드 API가 막힌 곳에서도 복사 명령으로 다시 시도하고, 안 되면 알린다) */}
      {publicKey ? <button type="button" className="ghost-btn" onClick={() => void copyText(JSON.stringify(publicKey, null, 2)).then(() => toast(L("공개 키를 복사했습니다.", "Public key copied.")),
        () => toast(L("복사하지 못했습니다. 공개 키를 직접 복사하세요.", "Could not copy. Copy the public key by hand."), "bad"))}>
        {L("공개 키 복사", "Copy public key")}</button> : null}
      {madeCertificate ? <button type="button" className="ghost-btn" onClick={() => downloadText("cremore-certificate.cer", madeCertificate)}>
        {L("인증서 내려받기", "Download certificate")}</button> : null}
      {draft?.roots?.length ? <fieldset className="ig-section" disabled={busy || loading} data-edit-panel="targets" data-onboarding={mark("targets")}>
        <MultiSelectField label={L("연동 대상", "Targets")} value={targets}
          options={availableRoots.map(root => ({ id: root.id, label: rootLabel(root, L) }))} onChange={next => {
            setTargetSelection(old => ({ ids: next, seen: old?.seen ?? [] }));
            setSelectionChanged(true);
          }} />
        {selectedRoots.some(root => targetNote?.(root.target, L)) ? <div className="ig-perms">{selectedRoots.flatMap(root => {
          const note = targetNote?.(root.target, L);
          return note ? [<span key={root.id} className="tag">{rootLabel(root, L)} · {note}</span>] : [];
        })}</div> : null}
        {draft.has_more ? <button type="button" className="ghost-btn" onClick={() => void act(() => discover(true))}>
          {L("다음 목록 불러오기", "Load more targets")}</button> : null}
        {refilled ? <Banner icon="info">{L("권한 확인이 찾은 값으로 칸을 채웠습니다. 권한 확인을 다시 누르세요.",
          "The access check filled in what it found. Run the access check again.")}</Banner> : null}
        {shownPlans.filter(item => item.fields.length).map(({ purpose, fields }) => {
          const values = plans[purpose] ?? valuesOf(fields, existing?.plans[purpose] ?? {});
          const shown = suggested(choosable(fields, foundBy[purpose]), foundBy[purpose], values);
          // 고를 값이 여럿인 칸과 '더하기' 제안이 있는 칸은 고급 설정에 접지 않고 보인다
          const unfold = [...Object.entries(foundBy[purpose] ?? {}).filter(([, found]) => found.length > 1).map(([name]) => name),
            ...shown.filter(field => field.suggestions?.length).map(field => field.name)];
          return <FieldGrid key={purpose} fields={shown} fold unfold={unfold} values={values} onChange={(field, value) => {
            setSelectionChanged(true);
            setPlans(current => ({ ...current, [purpose]: { ...(current[purpose] ?? valuesOf(fields, existing?.plans[purpose] ?? {})), [field]: value } }));
          }} />;
        })}
        {draft.previous_unlisted ? <Banner tone="warn" icon="alert">{L(`이 연결이 지금 수집하는 대상 ${draft.previous_unlisted}개가 이번 목록에 없어 권한 확인을 할 수 없습니다. 대상을 더 불러오거나 SaaS·클라우드에서 설치 상태와 권한을 확인하세요. 그만 수집하려면 '수집 범위 및 인증 설정' → '유지할 기존 대상'에서 빼세요.`,
          `${draft.previous_unlisted} target(s) this integration collects from are not in this listing, so the access check is blocked. Load more targets, or check the installation and access at the provider. To stop collecting one, remove it under 'Collection scope and sign-in' → 'Existing targets to keep'.`)}</Banner> : null}
      </fieldset> : null}
      {completedCheck ? <section className="ig-section" data-edit-panel="result">
        {checkedOrganizations ? <p>{checkedOrganizations(draft?.roots ?? [], L)}</p> : null}
        {draft?.feature_results?.map(result => {
          const view = resultView(result, Object.fromEntries((draft.roots ?? []).map(root => [root.id, rootLabel(root, L)])));
          return <details key={result.feature} className="ig-perm-group" open={view.status !== "PASSED" && view.status !== "UNSUPPORTED"}>
            <summary>{checkedFeatureName(result.feature)} · {status[view.status] ?? view.status}</summary>
            {view.groups.map(group => <div key={group.subject ?? ""} className="ig-section">
              {group.subject ? <b>{group.subject}</b> : null}
              {group.rows.map((item, index) => <div key={index}>
                {item.detail === "NOT_CHECKED" && !item.permission ? notChecked()
                  : <>{item.permission && checkLabel(provider, item.permission, permissionNames.get(item.permission), L)} {item.detail ? detailText(item.detail, L) : null}</>}
                <ApproveLink url={approvalLink?.(item.sso_url, context.host)} />
              </div>)}
            </div>)}
          </details>;
        })}
      </section> : null}
      {ready ? <fieldset className="ig-section" disabled={busy || loading} data-edit-panel="save" data-onboarding={mark("resources")}>
        {draft?.resources?.length ? <MultiSelectField label={L("검사 범위", "Scan scope")} value={resources} onChange={setResources}
          options={draft.resources.map(item => ({ id: item.id, label: item.display_name || item.id }))} />
          : noScanTargets ? <Banner tone="warn" icon="alert">{L("검사할 대상(저장소·프로젝트·페이지·버킷)이 없습니다. 노출 탐지 없이 저장하거나, 대상을 만든 뒤 권한 확인을 다시 누르세요.",
            "There is nothing to scan (repositories, projects, pages or buckets). Save without exposure scanning, or create a target and check access again.")}
            {withoutExposure.length ? <> <button type="button" className="link-btn" onClick={() => void act(() => inspect(withoutExposure))}>
              {L("노출 탐지 없이 계속", "Continue without exposure scanning")}</button></> : null}</Banner> : null}
        <TextField label={L("연동 이름", "Integration name")} value={name} onChange={setName} />
        {dropped.length ? <p className="ig-feature-note" role="status">{L(`뺀 기능만 쓰던 ${josa(dropped.join(", "), "을/를")} 저장할 때 지웁니다.`,
          `Saving removes the ${dropped.join(", ")}, which only the removed features used.`)}</p> : null}
        <label className="ig-opt"><input type="checkbox" checked={first} onChange={event => setFirst(event.currentTarget.checked)} />
          {L("첫 수집 시작", "Start first collection")}</label>
      </fieldset> : null}
      {messages.length ? <Banner tone="bad" icon="alert">{signIn?.message?.(messages[0]!, context, L) ?? onboardingText(messages[0]!, [...contextFields, ...shownPlans.flatMap(item => item.fields),
        ...Object.values(descriptor.purposes).flatMap(purpose => purpose?.plan ?? [])], L) ?? detailText(messages[0], L)}
        {messages[0] === draft?.authentication?.detail ? <ApproveLink url={approvalLink?.(draft?.authentication?.sso_url, context.host)} /> : null}</Banner> : null}
    </div>
    <div className={existing ? "modal-foot ig-edit-foot" : "modal-foot"}>
      {existing ? <div className="ig-edit-progress">
        <ol className="ig-steps" aria-label={L("저장 단계", "Steps to save")}>
          {steps.map((text, index) => <li key={text} aria-current={index === step ? "step" : undefined} className={index < step ? "done" : undefined}>
            <span className="n">{index < step ? <Tick /> : index + 1}</span>{text}
          </li>)}
        </ol>
        <div className="ig-edit-hint" role="status" aria-atomic="true">
          {operation === "save" ? <Loading tight label={L("저장 중", "Saving")} /> : loading || busy ? checking : hint}
        </div>
      </div> : loading ? checking
        : waitReason || ready ? <span className={ready ? "subtle ig-save-status" : "subtle"} role="status">{waitReason}</span> : null}
      {/* 끝났거나 만료된 초안은 취소가 거절된다: 그래도 화면은 처음으로 돌린다 */}
      {draft ? <button type="button" className="ghost-btn" disabled={busy || loading} onClick={() => void act(async () => {
        await advance("cancel").catch(() => undefined);
        // 입력한 계획 값은 남긴다(기능을 바꿔 쓰지 않게 된 칸은 보내지 않는다)
        setDraft(undefined); setTargetSelection(undefined); setResources([]);
      })}>{L("다시 설정", "Start over")}</button> : null}
      {/* 저장 전에는 창을 닫는 단추가 따로 없으면 Esc만 남는다 — 보기만 한 경우에도 닫을 수 있게 */}
      {!draft ? <button type="button" className="ghost-btn" disabled={busy} onClick={onClose}>{L("닫기", "Close")}</button> : null}
      {/* OAuth 앱 새 연결은 위의 "GitLab로 연결"이 인증이다(저장된 연결은 지금 토큰으로 먼저 인증 확인) */}
      {!(oauthChosen && !existing) && needsAuth ? <button type="button" className="primary-btn" data-onboarding={mark("verify")}
        disabled={busy || loading || (!existing && contextFields.some(field => field.required && !String(context[field.name] ?? "").trim())) || !features.length || !requirements?.credentials.some(slot => slot.use === "read")}
        onClick={() => void act(authenticate)}>{authLabel}</button> : null}
      {draft?.state === "AUTHENTICATED" || (draft?.state === "FAILED" && granted && !draft.roots?.length) ? <button type="button" className="primary-btn" disabled={busy || loading}
        onClick={() => void act(() => discover())}>{L("대상 불러오기", "List targets")}</button> : null}
      {draft?.roots?.length && !ready ? <button type="button" className={completedCheck && usable.length ? "ghost-btn" : "primary-btn"} data-onboarding={mark("access")}
        disabled={busy || loading || !targets.length || targets.length > 100 || Boolean(draft.previous_unlisted)}
        onClick={() => void act(() => inspect())}>{accessLabel}</button> : null}
      {completedCheck && !ready && usable.length ? <button type="button" className={passedTargets ? "ghost-btn" : "primary-btn"} disabled={busy || loading}
        onClick={() => void act(() => inspect(usable))}>{L("통과한 기능으로 계속", "Continue with passed features")}</button> : null}
      {/* 대상 일부만 권한이 모자라면(GitLab Guest 그룹 등) 그 대상만 빼고 다시 확인한다 */}
      {completedCheck && !ready && passedTargets ? <button type="button" className="primary-btn" disabled={busy || loading}
        onClick={() => void act(() => inspect(undefined, passedTargets))}>{L(`권한이 모자란 대상 ${targets.length - passedTargets.length}곳 빼고 계속`,
          `Continue without the ${targets.length - passedTargets.length} target(s) lacking access`)}</button> : null}
      {completedCheck && !ready && usable.length && held.length ? <span className="subtle" role="status">{L(
        `보류: ${held.map(purpose => featureName(featureByPurpose[purpose] ?? purpose)).join(", ")} — 권한이 모자라 저장 뒤 보류됩니다. 권한을 준 뒤 다시 확인하면 켜집니다.`,
        `On hold: ${held.map(purpose => featureName(featureByPurpose[purpose] ?? purpose)).join(", ")} — lacking access, held after saving. They turn on once access is granted and checked again.`)}</span> : null}
      {ready ? <button type="button" className="primary-btn" data-onboarding={mark("save")} disabled={busy || loading || !name.trim() || (draft?.purposes?.includes("exposure") && !resources.length)}
        onClick={() => void act(finish, "save")}>{saveLabel}</button> : null}
    </div>
  </>;
}

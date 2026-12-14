"use client";
import { POLL_SLOW_MS } from "@/lib/client-config";

/* 메타데이터 수집 현황: 발급 목록이 나열하는 자격증명 유형마다 SaaS·클라우드 API가 주는 핵심 메타데이터
 * (SaaS·클라우드 모듈이 연결 카탈로그에 선언한 대로), 항목이 비는 이유, 수집한 토큰이 항목을 얼마나 채우는지,
 * 그 유형을 어떻게 수집하는지 */

import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";

import { useLocale } from "@/components/locale";
import { reasonText, useApi, useRunsFinished } from "@/console/data";
import { Ic, Tick } from "@/console/icons";
import { Drawer, Menu, MenuLabel, MenuSep, useMenu } from "@/console/layer";
import { Logo } from "@/console/logos";
import { CREDENTIAL_REASONS, type CredentialRecord, creatorLabel, iamPolicyLabel, issuedIAMKey, issuedSources, lastUseGap, liveIssued, RECORDS_PATH, type RecordsResponse } from "@/console/records";
import type { ViewProps } from "@/console/shell";
import { fmtDT, fmtDay, rel, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { Card, cls, DTabs, ErrorLine, Fact, Facts, FilterChip, ListValue, Loading, PageHead, SearchBox } from "@/console/ui";
import { ViewSkeleton } from "@/console/page-skeletons";
import { CreatorSummary, OrganizationAccessSignals, VerificationEvidence, verificationLabel } from "@/console/views/credentials/cells";
import { IAMPolicySummary } from "@/console/views/credentials/permissions";
import { methodShort } from "@/console/views/integrations/copy";
import { GitHubCollections } from "@/console/views/integrations/github-export";
import { type Catalog, CATALOG_PATH, connectionTitle, enabledPurposes, type Descriptor, HEALTH_PATH, INVENTORY_FIELDS, type InventoryField, type InventoryType, INVENTORY_ROLES, inventoryRole, inventoryRoleLabel, issuerProvider, label, lastRun } from "@/console/views/integrations/model";
import { CONNECTIONS_PATH, healthKey, type Health, type ProviderConnection, scheduleLabel } from "@/console/connection-model";

type State = "yes" | "part" | "no";
const STATE_OF: Record<string, State> = { Y: "yes", P: "part", N: "no" };
type Row = { key: string; d: Descriptor; t: InventoryType };
type Tab = "fields" | "tokens" | "method";

const FIELD_TEXT: Record<InventoryField, { key: string; name: [string, string]; type: [string, string]; about: [string, string] }> = {
  id: { key: "id", name: ["ID", "ID"], type: ["문자열", "String"], about: ["SaaS·클라우드가 붙인 식별자입니다.", "The provider's identifier."] },
  name: { key: "name", name: ["이름", "Name"], type: ["문자열", "String"], about: ["사람이 붙인 이름이나 설명입니다.", "The name or note someone gave it."] },
  created: { key: "created_at", name: ["생성일", "Created"], type: ["날짜", "Date"], about: ["발급된 날짜입니다.", "When it was issued."] },
  expires: { key: "expires_at", name: ["만료일", "Expires"], type: ["날짜", "Date"], about: ["쓸 수 없게 되는 날짜입니다.", "When it stops working."] },
  scopes: { key: "scopes", name: ["권한", "Scopes"], type: ["목록", "List"], about: ["SaaS·클라우드가 보고한 범위·제한·정책 요약으로, 실제 유효 권한은 아닙니다.", "Provider-reported scopes, restrictions and policy summaries, not effective permissions."] },
  creator: { key: "created_by", name: ["생성자", "Created by"], type: ["사람·신원", "Person/identity"], about: ["목록이나 생성 감사 기록이 알려 준 신원으로, 소유 계정·담당자와 별개입니다.", "Identity reported by the listing or creation audit event, separate from the owner and response owner."] },
  owner: { key: "owner", name: ["소유 계정", "Owning account"], type: ["사람·계정", "Person/account"], about: ["토큰이 묶인 사용자·봇·서비스 계정입니다.", "The user, bot or service account it belongs to."] },
  last_used: { key: "last_used_at", name: ["마지막 사용", "Last used"], type: ["날짜", "Date"], about: ["SaaS·클라우드 보고나 수집한 로그·사용량의 마지막 관측입니다. 빈 값은 미사용이 아닙니다.", "Last provider-reported or collected log/metric observation. A missing value does not mean unused."] },
  state: { key: "state", name: ["상태", "Status"], type: ["값", "Enum"], about: ["활성·폐기·만료 여부입니다.", "Whether it is active, revoked or expired."] },
};
const STATE_NAME: Record<State, [string, string]> = { yes: ["지원", "Supported"], part: ["일부", "Partial"], no: ["미지원", "Unsupported"] };
const STATE_TIP: Record<State, [string, string]> = {
  yes: ["SaaS·클라우드 API가 이 값을 줍니다.", "The provider API returns this value."],
  part: ["조건이 맞을 때만 줍니다(권한·요금제·감사 로그 등).", "Returned only under some conditions (permissions, plan, audit logs)."],
  no: ["지원하지 않습니다. 사유는 항목별로 확인하세요.", "Not supported; see the field reason."],
};

/**
 * 유형의 i번째 핵심 항목 지원 상태
 *
 * @param t 발급 목록 유형
 * @param i INVENTORY_FIELDS 안의 위치
 * @returns yes(지원)·part(일부)·no(미지원), 모르는 값은 no
 */
const stateAt = (t: InventoryType, i: number): State => STATE_OF[t.support[i]] ?? "no";
/**
 * 유형의 지원 상태별 핵심 항목 수
 *
 * @param t 발급 목록 유형
 * @param fields 목록에서는 표시 중인 열, 상세에서는 전체 항목
 * @returns { yes, part, no }
 */
const counts = (t: InventoryType, fields: readonly InventoryField[] = INVENTORY_FIELDS) => {
  const out = { yes: 0, part: 0, no: 0 };
  fields.forEach(field => { out[stateAt(t, INVENTORY_FIELDS.indexOf(field))]++; });
  return out;
};

/** 카탈로그 행마다 수집된(살아 있는) 발급 자격증명, 그 행이 맞추는 다른 SaaS·클라우드의 것도 넣는다 */
function tokensByType(records: CredentialRecord[], rows: Row[]): Map<string, CredentialRecord[]> {
  const issued = new Map<string, CredentialRecord[]>();
  for (const record of records) {
    if (!record.issued?.type || !liveIssued(record)) continue;
    const key = `${issuerProvider(record.issued.provider)}:${record.issued.type}`;
    const group = issued.get(key);
    if (group) group.push(record);
    else issued.set(key, [record]);
  }
  const out = new Map<string, CredentialRecord[]>();
  for (const { key, d, t } of rows) {
    if (inventoryRole(t) !== "credential") continue;
    const providers = new Set([d.provider, ...(t.match ?? []).flatMap(rule => [rule.provider ?? []].flat()).map(issuerProvider)]);
    const found = new Map<string, CredentialRecord>();
    for (const provider of providers) for (const record of issued.get(`${provider}:${t.id}`) ?? []) found.set(record.id, record);
    if (found.size) out.set(key, [...found.values()]);
  }
  return out;
}

// 같은 자격증명이 여러 카탈로그 행에 잡혀도 한 번만 센다
function collectedCount(rows: Row[], tokens: Map<string, CredentialRecord[]>): number {
  return new Set(rows.filter(row => inventoryRole(row.t) === "credential").flatMap(row => (tokens.get(row.key) ?? []).map(record => record.id))).size;
}

/** 항목이 그 상태인 이유: 유형이 적어 둔 사유, 없으면 상태의 기본 안내 */
function why(t: InventoryType, field: InventoryField, L: Say) {
  const reason = t.reasons[field];
  return reason ? L(reason[0], reason[1]) : L(...STATE_TIP[stateAt(t, INVENTORY_FIELDS.indexOf(field))]);
}

/**
 * 수집한 토큰의 핵심 항목 값
 *
 * @param c 자격증명 기록
 * @param field 핵심 항목
 * @param L 언어 선택 함수
 * @param locale 표시 언어
 * @returns 값 글자, 값이 없으면 null
 */
function valueOf(c: CredentialRecord, field: InventoryField, L: Say, locale: "ko" | "en"): string | null {
  switch (field) {
    case "id": {
      if (c.issued?.provider === "github" && c.issued.object_id?.startsWith("sso:")) return c.issued.display_id || null;
      const id = c.issued?.display_id ?? (c.issued?.object_id ? c.issued.object_id.split(":").pop() || c.issued.object_id : null);
      // ID가 곧 키 자신의 식별자인 경우(AWS 액세스 키 ID)는 목록처럼 가린 값을 보인다
      return id && c.hint && id.length > 8 && c.hint.startsWith(id.slice(0, 4)) && c.hint.endsWith(id.slice(-4)) ? c.hint : id;
    }
    case "name": return c.name;
    case "created": return c.created_at ? fmtDay(c.created_at, locale) : null;
    case "expires": return c.expiry === "none" ? L("만료일 없음", "No expiry") : c.expires_at ? fmtDay(c.expires_at, locale) : null;
    case "scopes": return c.scopes?.length ? c.scopes.map(scope => scope.name).join(", ")
      : c.issued?.iam_policies?.status === "COMPLETE" || c.issued?.iam_policies?.policy_names.length ? iamPolicyLabel(c, L) : null;
    case "creator": return issuedIAMKey(c) ? c.issued?.creator?.arn ?? null : c.issued?.creator_name ?? null;
    case "owner": return c.issuer?.name ?? null;
    case "last_used": return c.last_used ? `${rel(c.last_used.at, locale)}${c.last_used.basis === "AUDIT_OBSERVED"
      ? L(" · 수집된 감사 로그 기준", " · collected audit evidence") : ""}` : null;
    case "state": return c.verification.state !== "unknown" ? verificationLabel(c.verification, L) : null;
  }
}

/**
 * 토큰의 핵심 항목 칸에 보일 글: 값, 없으면 그 이유
 *
 * @param c 자격증명 기록
 * @param t 발급 목록 유형
 * @param field 핵심 항목
 * @param L 언어 선택 함수
 * @param locale 표시 언어
 * @returns 값이나 값이 없는 이유
 */
function fieldDisplay(c: CredentialRecord, t: InventoryType, field: InventoryField, L: Say, locale: "ko" | "en") {
  // 알려진 부재(IAM 장기 키에는 만료일이 없다)가 미지원보다 정확하다
  if (field === "expires" && c.expiry === "none") return L("만료일 없음", "No expiry");
  if (field === "creator" && issuedIAMKey(c)) return creatorLabel(c, L);
  const support = stateAt(t, INVENTORY_FIELDS.indexOf(field));
  if (support === "no") return t.reasons[field] ? why(t, field, L) : L("SaaS·클라우드 미제공", "Not provided by the provider");
  if (field === "state" && c.verification.state === "unknown") {
    const reason = c.verification.reason && CREDENTIAL_REASONS[c.verification.reason];
    return reason ? L(...reason) : L("발급 서비스 상태 확인 불가", "Issuer state unknown");
  }
  if (field === "scopes" && !c.scopes?.length && issuedIAMKey(c)) return iamPolicyLabel(c, L);
  const value = valueOf(c, field, L, locale);
  if (value !== null) return value;
  if (field === "id" && c.issued?.provider === "github" && c.issued.object_id?.startsWith("sso:")) return L("토큰 ID 없음", "Token ID unknown");
  if (field === "last_used") {
    const gap = lastUseGap(c, L);
    if (gap) return gap;
  }
  if (support === "part") return why(t, field, L);
  return (field === "created" || field === "last_used") && c.issued?.null_reported?.includes(field)
    ? L("SaaS·클라우드 응답 빈 값", "Empty in the provider response") : L("값 미확인", "Value not confirmed");
}

/** 지원 상태 칸 */
function Cell({ t, i, big }: { t: InventoryType; i: number; big?: boolean }) {
  const L = useL();
  const field = INVENTORY_FIELDS[i], state = stateAt(t, i);
  const tip = `${L(...FIELD_TEXT[field].name)} · ${L(...STATE_NAME[state])} — ${why(t, field, L)}`;
  if (state === "yes") return <span className="mdc yes" data-tip={tip}><Ic name="checkCircle" size={big ? 16 : 17} />{big ? <span>{L("지원", "Supported")}</span> : <span className="sr">{L("지원", "Supported")}</span>}</span>;
  if (state === "part") return <span className="mdc part" data-tip={tip}><Ic name="halfCircle" size={16} /><span>{L("일부", "Partial")}</span></span>;
  // 표 칸의 미지원은 옅은 "—"(뜻은 풍선·화면 읽기 글) — 회색 글자 상자 수백 개가 표에서 가장 시끄러웠다. 상세 창은 글자 그대로
  return big ? <span className="mdc no big" data-tip={tip}>{L("미지원", "Unsupported")}</span>
    : <span className="mdc no" data-tip={tip}><span aria-hidden="true">—</span><span className="sr">{L("미지원", "Unsupported")}</span></span>;
}

/**
 * 메타데이터 수집 현황 화면: 서비스 고르기, 요약 타일, 항목·지원 상태 필터, 유형 표와 상세 창
 *
 * @param route 현재 주소의 화면과 쿼리 매개변수 (고른 탭·필터를 주소에서 읽는다)
 * @param setParams 주소의 쿼리 매개변수를 바꾸는 함수 (고른 탭·필터를 주소에 남긴다)
 * @param go 다른 화면으로 이동하는 함수
 * @param can 그 화면을 열 수 있을 때만 링크를 보이도록 확인하는 함수
 */
function inventoryOptions(connections: ProviderConnection[]) {
  return connections.filter(c => c.plans.inventory)
    .sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
}

function supportsType(conn: ProviderConnection, row: Row) {
  return conn.provider === row.d.provider && (!row.t.editions?.length || row.t.editions.includes(conn.edition));
}

function inventoryEnabled(conn: ProviderConnection) {
  return conn.status === "ACTIVE" && enabledPurposes(conn).includes("inventory");
}

export function Metadata({ route, setParams, go, can }: ViewProps) {
  const L = useL();
  const locale = useLocale();
  const catalog = useApi<Catalog>(CATALOG_PATH);
  const connections = useApi<ProviderConnection[]>(CONNECTIONS_PATH, { every: POLL_SLOW_MS });
  const records = useApi<RecordsResponse>(RECORDS_PATH, { every: POLL_SLOW_MS });
  const health = useApi<Health>(HEALTH_PATH, { every: POLL_SLOW_MS });
  // 수집이 끝나면 곧바로 모두 다시 읽는다(마지막 수집·수집 상태)
  useRunsFinished();
  const svc = route.params.get("svc") ?? "all";
  const q = route.params.get("q") ?? "";
  const shownFields = (route.params.get("f.fields") ?? "").split(",").filter((f): f is InventoryField => (INVENTORY_FIELDS as readonly string[]).includes(f));
  const states = (route.params.get("f.states") ?? "").split(",").filter((s): s is State => s === "yes" || s === "part" || s === "no");
  const selected = route.params.get("id");
  const tab = (["fields", "tokens", "method"] as const).find(item => item === route.params.get("dtab")) ?? "fields";
  const menu = useMenu();
  const [menuKey, setMenuKey] = useState<"fields" | "states">("fields");

  const all = useMemo<Row[]>(() => (catalog.data?.providers ?? []).flatMap(d =>
    (d.purposes.inventory?.types ?? []).map(t => ({ key: `${d.provider}:${t.id}`, d, t }))), [catalog.data]);
  const knownConnections = Boolean(connections.data && !connections.error);
  const visible = shownFields.length ? INVENTORY_FIELDS.filter(f => shownFields.includes(f)) : [...INVENTORY_FIELDS];
  const inventoryConnections = useMemo(() => inventoryOptions(connections.data ?? []), [connections.data]);
  const tokens = useMemo(() => tokensByType(records.data?.items ?? [], all), [records.data, all]);

  if (catalog.error) return <><PageHead title={L("메타데이터 수집 현황", "Metadata collection")} /><ErrorLine onRetry={catalog.reload}>{reasonText(catalog.error, L)}</ErrorLine></>;
  if (!catalog.data) return <><PageHead title={L("메타데이터 수집 현황", "Metadata collection")} /><ViewSkeleton view="metadata" /></>;
  // 응답을 기다리거나 실패한 상태를 실제 0건 수집으로 표시하지 않는다.
  if (!records.data) return <><PageHead title={L("메타데이터 수집 현황", "Metadata collection")} />{records.error
    ? <ErrorLine onRetry={records.reload}>{reasonText(records.error, L)}</ErrorLine> : <Loading />}</>;

  const needle = q.trim().toLowerCase();
  const matches = (row: Row, skipStates = false) => {
    if (svc !== "all" && row.d.provider !== svc) return false;
    if (needle) {
      const names = [`${label(row.t, L)} ${label(row.d, L)} ${row.t.label}`];
      // The catalog adds the SSO condition inside the parentheses of PAT (classic).
      if (row.d.provider === "github" && row.t.id === "classic_pat") {
        names.push("PAT (classic)", "Personal access token (classic)");
      }
      if (!names.some(name => name.toLowerCase().includes(needle))) return false;
    }
    if (!skipStates && states.length) return visible.some(f => states.includes(stateAt(row.t, INVENTORY_FIELDS.indexOf(f))));
    return true;
  };
  const rows = all.filter(row => matches(row));
  const scoped = rows.filter(row => inventoryRole(row.t) === "credential");
  const total = { yes: 0, part: 0, no: 0 }, missing = new Map<InventoryField, number>();
  scoped.forEach(row => visible.forEach(field => {
    const state = stateAt(row.t, INVENTORY_FIELDS.indexOf(field));
    total[state]++;
    if (state === "no") missing.set(field, (missing.get(field) ?? 0) + 1);
  }));
  const cells = scoped.length * visible.length;
  const worst = [...missing.entries()].sort((a, b) => b[1] - a[1])[0];
  const collected = collectedCount(scoped, tokens);
  const collecting = (provider: string) => inventoryConnections.some(conn => conn.provider === provider && inventoryEnabled(conn));
  const optionsFor = (item: Row) => inventoryConnections.filter(conn => supportsType(conn, item));
  const notConnected = scoped.filter(item => !optionsFor(item).some(inventoryEnabled)).length;
  const services = [...new Map(all.map(row => [row.d.provider, row.d])).values()];
  const set = (params: Record<string, string | null>) => setParams(params);
  const toggle = (key: "fields" | "states", value: string) => {
    const current = key === "fields" ? visible : states;
    const next = current.includes(value as never) ? current.filter(item => item !== value) : [...current, value];
    if (key === "fields" && !next.length) return;
    set({ [`f.${key}`]: next.length && !(key === "fields" && next.length === INVENTORY_FIELDS.length) ? next.join(",") : null });
  };

  const tiles: { label: string; value: ReactNode; icon: "key" | "checkCircle" | "minusCircle" | "download"; tone: string; tip: string }[] = [
    { label: L("자격증명 유형", "Credential types"), value: scoped.length, icon: "key", tone: "t-blue",
      tip: !knownConnections ? L("발급 목록 연결 상태 미확인", "Inventory connection status unknown") : notConnected ? L(`현재 수집 설정에 포함되지 않은 유형 ${notConnected}종 포함`, `Includes ${notConnected} credential types without an active inventory connection`)
        : L("연동된 서비스의 자격증명 유형", "Credential types from connected services") },
    { label: L("대표 메타데이터 완전 지원", "Key metadata fully supported"), value: cells ? `${Math.round(total.yes / cells * 100)}%` : "—", icon: "checkCircle", tone: "t-green",
      tip: L(`표시 항목 ${visible.length}개 기준 · 완전 지원 ${total.yes} · 일부 지원 ${total.part} · 미지원 ${total.no}`, `Across ${visible.length} visible fields · ${total.yes} fully supported · ${total.part} partial · ${total.no} unsupported`) },
    { label: L("최다 누락 항목", "Most often missing"), value: worst ? L(...FIELD_TEXT[worst[0]].name) : "—", icon: "minusCircle", tone: "t-amber",
      tip: worst ? L(`${FIELD_TEXT[worst[0]].name[0]} · 자격증명 유형 ${worst[1]}종에서 미지원`, `${FIELD_TEXT[worst[0]].name[1]} · unsupported in ${worst[1]} credential types`) : L("미지원 항목이 없습니다.", "Nothing is unsupported.") },
    { label: L("수집한 기록", "Records collected"), value: records.data ? collected : "—", icon: "download", tone: "t-violet",
      tip: L("발급 목록과 조직 승인에서 연결한 기록 수입니다.", "Records linked from issuance inventories and organization approvals.") },
  ];

  const row = selected ? all.find(item => item.key === selected) : undefined;
  const options = row ? optionsFor(row) : [];
  const selectedConn = options.find(c => c.id === route.params.get("connection")) ?? options.find(inventoryEnabled) ?? options[0];

  return <>
    <PageHead title={L("메타데이터 수집 현황", "Metadata collection")} />
    {records.error ? <ErrorLine onRetry={records.reload}>
      {L("최신 자격증명 기록을 불러오지 못했습니다. 마지막 조회 결과를 표시합니다.", "Could not refresh credentials. Showing the last successful result.")}{" "}
      {L("조회 시각", "Last retrieved")} {fmtDT(records.data.generated_at, locale)}
    </ErrorLine> : null}
    {!records.data.complete ? <p className="meta">
      {L(`부분 목록 · 조회한 기록 ${records.data.items.length}건`, `Partial list · ${records.data.items.length} records retrieved`)}
    </p> : null}
    {connections.error ? <ErrorLine onRetry={connections.reload}>{L("발급 목록 연결 상태를 불러오지 못했습니다.", "Could not load inventory connection status.")} {reasonText(connections.error, L)}</ErrorLine>
      : !knownConnections ? <p className="meta" role="status">{L("발급 목록 연결 상태를 확인하고 있습니다.", "Checking inventory connections.")}</p> : null}
    <ServicePills services={services} all={all} collecting={collecting} knownConnections={knownConnections} value={svc} onChange={value => set({ svc: value === "all" ? null : value })} />
    <div className="tiles md-tiles">
      {tiles.map(tile => <div className="tile md-tile" tabIndex={0} key={tile.label}
        data-tip={scoped.length ? tile.tip : L("현재 조건에 해당하는 자격증명 유형이 없습니다.", "No credential types match the current filters.")}>
        <span className={`tile-ic ${tile.tone}`}><Ic name={tile.icon} size={19} /></span>
        <span className="tile-text"><span className="tile-label" style={{ display: "block" }}>{tile.label}<Ic name="info" size={13} className="tile-i" /></span>
          <span className="tile-value num" style={{ display: "block" }}>{tile.value}</span>
          {/* 다른 상단 카드(Tile)처럼 아래 띠를 비워 둔다(카드 높이·모양이 같게) */}
          <span className="tile-sub"><span className="tile-sub-t" /></span></span>
      </div>)}
    </div>
    <Card className="list-card md-card">
      <div className="list-tools">
        <SearchBox id="md-search" label={L("수집 유형 검색", "Search collection types")} placeholder={L("수집 항목·서비스로 검색", "Search by collection item or service")}
          value={q} onChange={value => set({ q: value || null })} />
        <div className="md-legend">{(["yes", "part", "no"] as State[]).map(state => <span key={state} data-tip={L(...STATE_TIP[state])}>
          {/* 범례도 표 칸과 같은 모양: 미지원은 옅은 "—" 옆에 낱말 */}
          {state === "yes" ? <><span className="mdc yes"><Ic name="checkCircle" size={15} /></span>{L(...STATE_NAME[state])}</>
            : state === "part" ? <><span className="mdc part"><Ic name="halfCircle" size={15} /></span>{L(...STATE_NAME[state])}</>
              : <><span className="mdc no" aria-hidden="true">—</span>{L(...STATE_NAME[state])}</>}</span>)}</div>
      </div>
      <div className="chips-row">
        {([["fields", "columns", L("메타데이터 항목", "Metadata fields"), shownFields.length], ["states", "halfCircle", L("지원 상태", "Support status"), states.length]] as const).map(([key, icon, name, n]) =>
          <FilterChip key={key} icon={icon} label={name} count={n}
            onOpen={anchor => { setMenuKey(key); menu.open(anchor); }} onClear={() => set({ [`f.${key}`]: null })} />)}
      </div>
      <div className="table-wrap"><table className="tbl md-tbl">
        <thead><tr>
          <th>{L("수집 항목", "Collection item")}</th>
          {visible.map(field => <th className="mdh" key={field}><span className="th-in">{L(...FIELD_TEXT[field].name)}</span></th>)}
          <th className="md-strip">{L("지원 현황", "Support")}</th><th className="col-sm">{L("수집", "Collected")}</th>
        </tr></thead>
          {rows.length ? INVENTORY_ROLES.map(role => {
            const group = rows.filter(item => inventoryRole(item.t) === role);
            return group.length ? <tbody key={role}>
              <tr className="md-group"><th scope="rowgroup" colSpan={visible.length + 3}>{inventoryRoleLabel(role, L)}</th></tr>
              {group.map(item => {
            const c = counts(item.t, visible), n = tokens.get(item.key)?.length ?? 0;
            const compatible = optionsFor(item);
            const on = compatible.some(inventoryEnabled);
            const otherEdition = !compatible.length && inventoryConnections.some(conn => conn.provider === item.d.provider);
            const edition = item.t.editions?.length ? item.d.editions.filter(e => item.t.editions!.includes(e.id)).map(e => label(e, L)).join(", ") : "";
            return <tr key={item.key} tabIndex={0} aria-selected={selected === item.key} onClick={() => set({ id: item.key, dtab: null })}
              onKeyDown={event => { if (event.key === "Enter") set({ id: item.key, dtab: null }); }}>
              <td><div className="md-type"><Logo id={item.d.provider} size={28} /><div className="md-type-text"><ListValue className="cred-name" detail={[label(item.d, L), edition].filter(Boolean).join(" · ")}>{label(item.t, L)}</ListValue>{on || !knownConnections ? null : <span className="tag" data-tip={otherEdition ? edition : L("발급 목록 수집 꺼짐", "Inventory collection off")}>{otherEdition ? L("해당 제품 미연동", "Edition not connected") : L("수집 꺼짐", "Collection off")}</span>}</div></div></td>
              {visible.map(field => <td className="mdc-td" key={field}><Cell t={item.t} i={INVENTORY_FIELDS.indexOf(field)} /></td>)}
              <td className="md-strip"><div className="md-strip-cells">{visible.map(field => {
                const state = stateAt(item.t, INVENTORY_FIELDS.indexOf(field));
                return <span key={field} className={`md-sq ${state}`} data-tip={`${L(...FIELD_TEXT[field].name)} · ${L(...STATE_NAME[state])}`} />;
              })}</div><span className="md-strip-n">{L(`미지원 ${c.no}`, `${c.no} unsupported`)}</span></td>
              <td className="col-sm md-sum"><span className="num">{L(`완전 지원 ${c.yes}/${visible.length}`, `${c.yes}/${visible.length} fully supported`)}</span><br />
                {item.t.snapshot_only && on ? L("스냅샷별 관측", "Snapshot observations")
                  // 공개 자료 묶음 줄마다 같은 문장이 되풀이됐다 → 짧은 "수 제외" + 풍선
                  : role !== "credential" ? <span className="subtle" data-tip={L("자격증명 수에서 제외", "Not counted as credentials")}>{L("수 제외", "Not counted")}</span>
                  : n || on ? L(`${n}건 수집`, `${n} collected`)
                  : <span className="subtle">{knownConnections ? L("미연동", "Not connected") : "—"}</span>}</td>
            </tr>;
              })}</tbody> : null;
          }) : <tbody><tr><td colSpan={visible.length + 3} className="empty-row">{L("조건에 맞는 수집 유형이 없습니다.", "No collection types match.")}</td></tr></tbody>}
      </table></div>
      <div className="list-foot"><span>{L(`자격증명 ${scoped.length}종 · 공개 자료·맥락은 별도 표시`, `${scoped.length} credential types · public material and context shown separately`)}</span></div>
    </Card>

    {menu.anchor ? <Menu anchor={menu.anchor} onClose={menu.close} restore={menu.opener} label={menuKey === "fields" ? L("메타데이터 항목", "Metadata fields") : L("지원 상태", "Support status")}>
      {menuKey === "fields" ? <>
        <MenuLabel>{L("표시 열", "Columns to show")}</MenuLabel>
        {INVENTORY_FIELDS.map(field => <button type="button" role="menuitemcheckbox" aria-checked={visible.includes(field)} disabled={visible.length === 1 && visible[0] === field} className="menu-item" key={field} onClick={() => toggle("fields", field)}>
          <span className={visible.includes(field) ? "check on" : "check"}>{visible.includes(field) ? <Tick /> : null}</span>
          <span className="mi-text"><span>{L(...FIELD_TEXT[field].name)}</span><span className="person-sub">{L(...FIELD_TEXT[field].about)}</span></span></button>)}
      </> : <>
        <MenuLabel>{L("표시 열 중 하나라도 해당", "Any shown column matches")}</MenuLabel>
        {(["no", "part", "yes"] as State[]).map(state => {
          const n = all.filter(item => matches(item, true) && visible.some(f => stateAt(item.t, INVENTORY_FIELDS.indexOf(f)) === state)).length;
          return <button type="button" role="menuitemcheckbox" aria-checked={states.includes(state)} className="menu-item" key={state} onClick={() => toggle("states", state)}>
            <span className={states.includes(state) ? "check on" : "check"}>{states.includes(state) ? <Tick /> : null}</span>
            <span className="mi-text"><span>{L(...STATE_NAME[state])}</span><span className="person-sub">{L(...STATE_TIP[state])}</span></span><span className="end num">{n}</span></button>;
        })}
      </>}
      {(menuKey === "fields" ? shownFields : states).length ? <><MenuSep /><button type="button" className="menu-item pri" onClick={() => { set({ [`f.${menuKey}`]: null }); menu.close(); }}>{menuKey === "fields" ? L("모든 열 표시", "Show all columns") : L("선택 해제", "Clear selection")}</button></> : null}
    </Menu> : null}

    {row ? <TypeDrawer row={row} tab={tab} conn={selectedConn} options={options} knownConnections={knownConnections} onConnection={value => set({ connection: value })} collecting={Boolean(tokens.get(row.key)?.length)} tokens={tokens.get(row.key) ?? []} health={health}
      onTab={value => set({ dtab: value === "fields" ? null : value })} onClose={() => set({ id: null, dtab: null, connection: null })}
      onOpenToken={id => go("inventory", { id })}
      onIntegrate={() => { const conn = selectedConn; go("sources", conn ? { edit: conn.id } : { connect: row.d.provider }); }}
      canIntegrate={can("sources")} locale={locale} /> : null}
  </>;
}

/** 서비스 고르기 알약 줄: 넘치면 좌우로 넘긴다 */
function ServicePills({ services, all, collecting, knownConnections, value, onChange }: {
  services: Descriptor[]; all: Row[]; collecting: (provider: string) => boolean; knownConnections: boolean; value: string; onChange: (value: string) => void;
}) {
  const L = useL();
  const scroller = useRef<HTMLDivElement>(null);
  const [edges, setEdges] = useState({ left: false, right: false });
  useEffect(() => {
    const el = scroller.current;
    if (!el) return;
    const measure = () => setEdges({ left: el.scrollLeft > 2, right: el.scrollLeft + el.clientWidth < el.scrollWidth - 2 });
    measure();
    el.addEventListener("scroll", measure, { passive: true });
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => { el.removeEventListener("scroll", measure); observer.disconnect(); };
  }, [services.length]);
  useEffect(() => {
    // 새로 고친 뒤나 좁은 화면에서도 고른 서비스가 보이게 한다
    scroller.current?.querySelector<HTMLElement>('[aria-pressed="true"]')?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [value]);
  const nudge = (direction: number) => { const el = scroller.current; if (el) el.scrollBy({ left: direction * Math.max(160, el.clientWidth * 0.7), behavior: "smooth" }); };
  const pills = [{ id: "all", d: null as Descriptor | null }, ...services.map(d => ({ id: d.provider, d }))];
  return <div className={cls("md-pills-wrap", edges.left && "can-l", edges.right && "can-r", !edges.left && !edges.right && "fits")}>
    <button type="button" className="md-pills-nav prev" onClick={() => nudge(-1)} disabled={!edges.left} aria-label={L("앞의 서비스 보기", "Previous services")}><Ic name="left" size={16} /></button>
    <div className="md-pills" ref={scroller} role="group" aria-label={L("서비스로 거르기", "Filter by service")}>
      {pills.map(pill => <button type="button" key={pill.id} className="md-pill" aria-pressed={value === pill.id} onClick={() => onChange(pill.id)}>
        {pill.d ? <Logo id={pill.d.provider} size={20} /> : <Ic name="grid" size={16} />}
        <span>{pill.d ? label(pill.d, L) : L("전체", "All")}</span>
        <span className="count num" aria-label={L("자격증명 유형 수", "Credential type count")}>{all.filter(row => inventoryRole(row.t) === "credential" && (!pill.d || row.d.provider === pill.id)).length}</span>
        {knownConnections && pill.d && !collecting(pill.d.provider) ? <span className="md-pill-off">{L("수집 꺼짐", "Off")}</span> : null}
      </button>)}
    </div>
    <button type="button" className="md-pills-nav next" onClick={() => nudge(1)} disabled={!edges.right} aria-label={L("뒤의 서비스 보기", "More services")}><Ic name="right" size={16} /></button>
  </div>;
}

/** 유형 상세 창: 핵심 메타데이터, 수집된 Credential(또는 관측 행), 수집 방법 탭 */
function TypeDrawer({ row, tab, conn, options, knownConnections, onConnection, collecting, tokens, health, onTab, onClose, onOpenToken, onIntegrate, canIntegrate, locale }: {
  options: ProviderConnection[]; knownConnections: boolean; onConnection: (id: string) => void;
  row: Row; tab: Tab; conn: ProviderConnection | undefined; collecting: boolean; tokens: CredentialRecord[]; health: ReturnType<typeof useApi<Health>>;
  onTab: (tab: Tab) => void; onClose: () => void; onOpenToken: (id: string) => void; onIntegrate: () => void; canIntegrate: boolean; locale: "ko" | "en";
}) {
  const L = useL();
  const { d, t } = row;
  const c = counts(t);
  const method = conn ? d.auth_methods.find(item => item.id === conn.auth_method) : undefined;
  const inventoryKeys = new Set(conn?.children.filter(child => child.purpose === "inventory").map(child => healthKey(child)));
  const last = lastRun((health.data?.items ?? []).filter(item => inventoryKeys.has(item.key)));
  const enabled = conn && inventoryEnabled(conn);
  const schedule = enabled ? conn?.plans.inventory?.schedule_minutes : undefined;
  const state = !knownConnections ? L("미확인", "Unknown") : conn ? enabled ? L("연동 완료", "Connected") : L("발급 목록 수집 꺼짐", "Inventory collection off")
    : collecting ? L("수집 기록 있음", "Collected before") : L("미연동", "Not connected");
  const permission = t.permission ? d.purposes.inventory?.permissions?.find(p => p.id === t.permission) : undefined;
  const tabs: { id: Tab; label: string; count?: number }[] = [
    { id: "fields", label: L("메타데이터 항목", "Metadata fields"), count: INVENTORY_FIELDS.length },
    ...(inventoryRole(t) === "credential" || t.snapshot_only ? [{ id: "tokens" as const, label: t.snapshot_only ? L("관측 행", "Observed rows") : L("수집된 자격증명", "Collected credentials"), count: t.snapshot_only ? undefined : tokens.length }] : []),
    { id: "method", label: L("수집 방법", "Collection method") },
  ];
  const integrate = canIntegrate && knownConnections ? <button type="button" className={conn ? "ghost-btn" : "primary-btn"} onClick={onIntegrate}>
    <Ic name={conn ? "sliders" : "plug"} size={16} />{conn ? L("연동 설정 열기", "Open integration settings") : L("연동하기", "Connect")}</button> : null;

  let body: ReactNode;
  if (tab === "tokens" && (inventoryRole(t) === "credential" || t.snapshot_only)) {
    body = t.snapshot_only && conn && knownConnections ? <GitHubCollections connections={conn.children} snapshotType={t.export_type} /> : tokens.length ? tokens.map(token => <section className="md-tok" key={token.id}>
      <div className="md-tok-head"><Logo id={token.provider} size={24} />
        <button type="button" className="link-btn" onClick={() => onOpenToken(token.id)}>{token.name || label(t, L)} <Ic name="right" size={14} /></button>
        {token.hint ? <span className="tag mono">{token.hint}</span> : null}</div>
      <dl className="md-kv">{INVENTORY_FIELDS.map((field, i) => {
        if (field === "name" && d.provider === "aws" && t.id === "access_key") return null;
        const state = stateAt(t, i);
        const reason = field === "state" && state !== "no" ? token.verification.reason : null;
        const tip = reason ? (CREDENTIAL_REASONS[reason] ? L(...CREDENTIAL_REASONS[reason]) : reason) : undefined;
        return <div key={field}><dt>{L(...FIELD_TEXT[field].name)}</dt>
          <dd className={state === "no" ? "subtle" : undefined}
            data-tip={tip}>{field === "scopes" && !token.scopes?.length && issuedIAMKey(token)
            ? <IAMPolicySummary c={token} /> : field === "creator" && issuedIAMKey(token)
              ? <CreatorSummary c={token} /> : fieldDisplay(token, t, field, L, locale)}
            {field === "state" && state !== "no" ? <VerificationEvidence c={token} /> : null}</dd></div>;
      })}</dl>
      <OrganizationAccessSignals signals={token.organization_access_signals} />
      {Array.from(new Set(issuedSources(token).flatMap(source => source.reasons ?? []))).map(reason =>
        <p className="subtle small cell-wrap" key={reason}>{CREDENTIAL_REASONS[reason] ? L(...CREDENTIAL_REASONS[reason]) : reason}</p>)}
    </section>) : <section className="card md-empty">
      <p>{t.snapshot_only ? L("스냅샷 관측은 연동의 Enterprise 자격증명 목록 화면에서 확인합니다.", "Snapshot observations are available in the integration's Enterprise credential inventory view.")
        : enabled || !knownConnections ? L("표시할 자격증명 기록이 없습니다.", "No credential records to show.") : L("서비스를 연동하면 이 종류의 자격증명을 가져옵니다.", "Connect the service to collect credentials of this type.")}</p>
      {!conn ? integrate : null}
    </section>;
  } else if (tab === "method") {
    const gaps = INVENTORY_FIELDS.map((field, i) => ({ field, state: stateAt(t, i) })).filter(item => item.state !== "yes");
    body = <>
      <section className="card"><div className="card-head"><h3>{L("수집 정보", "Collection details")}</h3></div><div className="card-body">
        <Facts>
          <Fact label={L("연동 상태", "Integration")}>{state}</Fact>
          <Fact label={L("연동 방식", "Method")}>{conn ? methodShort(method, L) : "—"}</Fact>
          {d.provider !== "github" ? <Fact label={L("수집 주기", "Schedule")}>{enabled && typeof schedule === "number" ? scheduleLabel(schedule, L) : "—"}</Fact> : null}
          <Fact label={L("필요 권한", "Permission needed")}>
            {permission ? <span className={cls("tag", /^[\x21-\x7e]+$/.test(permission.id) && permission.label === permission.id && "mono")}>{label(permission, L)}</span> : "—"}</Fact>
        </Facts>
        {t.description ? <p className="md-note">{L(t.description_ko ?? t.description, t.description)}</p> : null}
      </div></section>
      {d.provider === "github" && conn && knownConnections ? <section className="card"><div className="card-body"><GitHubCollections connections={conn.children} /></div></section> : null}
      {gaps.length ? <section className="card"><div className="card-head"><h3>{L("조건부·미지원 항목", "Conditional and unsupported fields")}</h3></div><div className="card-body">
        <ul className="md-gaps">{gaps.map(gap => <li key={gap.field}><b>{L(...FIELD_TEXT[gap.field].name)}</b> · {L(...STATE_NAME[gap.state])} — {why(t, gap.field, L)}</li>)}</ul>
      </div></section> : null}
      {integrate ? <section className="card"><div className="card-body md-actions">{integrate}</div></section> : null}
    </>;
  } else {
    body = <section className="card"><div className="card-head wrap"><h3>{L("대표 메타데이터", "Key metadata")}</h3>
      <span className="meta">{inventoryRole(t) !== "credential" ? L("매칭·관련 근거로 보존하며 자격증명 수에서 제외합니다", "Retained as matching or related evidence, not counted as credentials")
        : tokens.length ? L(`수집 ${tokens.length}건 기준 채움률`, `Fill rate across ${tokens.length} collected`) : L("수집한 자격증명 없음", "No credentials collected")}</span></div>
      <div className="card-body md-fields">{INVENTORY_FIELDS.map((field, i) => {
        const state = stateAt(t, i), filled = tokens.filter(token => valueOf(token, field, L, locale) !== null).length;
        const pct = tokens.length ? Math.round(filled / tokens.length * 100) : 0;
        return <div className={`md-field ${state}`} key={field}>
          <div className="mf-top"><span className="mono mf-name">{FIELD_TEXT[field].key}</span><span className="tag">{L(...FIELD_TEXT[field].type)}</span><Cell t={t} i={i} big /></div>
          <div className="mf-desc"><b>{L(...FIELD_TEXT[field].name)}</b> — {L(...FIELD_TEXT[field].about)}</div>
          {state !== "no" && tokens.length ? <div className="mf-fill"><span className="bar"><span style={{ width: `${pct}%` }} /></span>
            <span className="num">{L(`값 있음 ${filled}/${tokens.length}`, `${filled}/${tokens.length} filled`)}</span></div> : null}
          {state !== "yes" ? <div className="mf-why"><Ic name="info" size={14} /><span>{why(t, field, L)}</span></div> : null}
        </div>;
      })}</div></section>;
  }

  return <Drawer label={L(`${label(t, L)} 상세`, `${label(t, L)} details`)} onClose={onClose}>
    <div className="drawer-head">
      <div className="dh-top">
        <div className="dh-logo"><Logo id={d.provider} size={34} /></div>
        <div className="dh-main">
          <div className="md-crumb">{label(d, L)} › {L("발급 목록", "Inventory")} › {inventoryRoleLabel(inventoryRole(t), L)}</div>
          <h2 className="dh-title">{label(t, L)}</h2>
          <div className="dh-badges" role="group" aria-label={L("메타데이터 지원 현황", "Metadata support")}>
            <span className="tag"><span className="tone-ok">{L(`지원 ${c.yes}`, `Supported ${c.yes}`)}</span></span>
            <span className="tag tone-warn"><span className="tone-warn">{L(`일부 지원 ${c.part}`, `Partially supported ${c.part}`)}</span></span>
            <span className="tag">{L(`미지원 ${c.no}`, `Unsupported ${c.no}`)}</span>
          </div>
          <div className="dh-badges">
            <span className="tag">{state}</span>
            {last ? <span className="tag">{L("연결 기준 마지막 수집 ", "Connection last run ")}{rel(last, locale)}</span> : null}
          </div>
        </div>
        <div className="dh-actions"><button type="button" className="icon-btn" aria-label={L("상세 닫기", "Close details")} data-tip={L("상세 닫기", "Close details")} onClick={onClose}><Ic name="panelClose" size={19} /></button></div>
      </div>
      {knownConnections && inventoryKeys.size > 0 && health.error ? <ErrorLine onRetry={health.reload}>
        {last
          ? L("수집 이력을 갱신하지 못했습니다. 이전 조회 시점의 수집 시각입니다.", "Could not refresh collection history. The time shown is from the previous lookup.")
          : L("수집 이력을 불러오지 못했습니다.", "Could not load collection history.")}
      </ErrorLine> : null}
      {options.length ? <label className="field">{L("수집 연결", "Collection connection")}
        <select value={conn?.id ?? ""} onChange={event => onConnection(event.target.value)}>{options.map(item =>
          // 다른 화면과 같은 연결 이름 — "이름 · 대상 값 / 값"이나 연결 UUID가 보였다
          <option key={item.id} value={item.id}>{connectionTitle(row.d, item, L)}</option>)}</select></label> : null}
      <DTabs value={tabs.some(item => item.id === tab) ? tab : "fields"} items={tabs} onChange={onTab} label={L("상세 탭", "Detail tabs")} />
    </div>
    <div className="drawer-body" id="drawer-body">{body}</div>
  </Drawer>;
}

"use client";
import { RULE_PATTERN_MAX } from "@/lib/client-contract";
import { VALIDATION_DEBOUNCE_MS } from "@/lib/client-config";

/* 탐지 룰: CreMore가 함께 내놓는 탐지기와 이 조직이 쓴 룰을 필터·정렬·페이지가 있는 한 목록으로
 * 행을 열면 패턴을 쉬운 말과 조각으로 보인다. 조직 룰은 여기서 쓰고, 아무 룰에서나 복사하고, 브라우저에서 예시로 시험하고,
 * 고치고, 지운다. 룰을 끄면 다음 검사부터 빠진다. */

import { type CSSProperties, Fragment, type KeyboardEvent, type ReactNode, useEffect, useMemo, useRef, useState } from "react";

import { useLocale } from "@/components/locale";
import { reasonText, send, useApi, useSaved } from "@/console/data";
import { Ic, type IconName } from "@/console/icons";
import { actorLabel, ruleName } from "@/console/labels";
import { Menu, MenuItem, MenuLabel, MenuSep, Modal, useMenu, useToast } from "@/console/layer";
import { Logo, serviceName } from "@/console/logos";

import type { ViewProps } from "@/console/shell";
import { fmtDay, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { useFeatureAction } from "@/console/use-feature-action";
import { Banner, Card, cls, EmptyRow, ErrorLine, FilterChip, InfoTip, ListValue, PageHead, type Risk, riskLabel, RiskTag, SearchBox, Switch, Tile, Tiles } from "@/console/ui";
import { ViewSkeleton } from "@/console/page-skeletons";
import { RISK_CONDITIONS } from "@/console/views/credentials/risk";
import * as rx from "@/console/views/rules/regex";
import { specOf, type VerifyForm, VerifyRequestFields, verifyOf, type VerifySpec } from "@/console/views/rules/verify-request";
import { usePreview } from "@/console/views/rules/use-preview";
import { reasonWords } from "@/console/coverage-reasons";
import { api, DashboardAPIError } from "@/lib/dashboard-api";
import { CONTENT_SOURCE_TYPES } from "@/lib/source-types";

/** 룰의 자격증명 분류 */
type Category = "token" | "apikey" | "secret" | "account" | "privkey" | "conn" | "webhook" | "other";
/** 분류 목록 (표시 순서) */
const CATEGORIES: Category[] = ["token", "apikey", "secret", "account", "privkey", "conn", "webhook", "other"];
const TYPE_NAME: Record<Category, [string, string]> = {
  token: ["토큰", "Token"], apikey: ["API 키", "API key"], secret: ["시크릿", "Secret"], account: ["계정·비밀번호", "Account & password"],
  privkey: ["개인 키·인증서", "Private key & certificate"], conn: ["연결 문자열", "Connection string"], webhook: ["웹훅 URL", "Webhook URL"], other: ["기타", "Other"],
};
const TYPE_ABOUT: Record<Category, [string, string]> = {
  token: ["사람이나 봇 대신 API를 부르는 값입니다. PAT·봇 토큰·세션 토큰 등.", "Values that call APIs on behalf of a person or bot: PATs, bot tokens, session tokens."],
  apikey: ["서비스가 발급한 키 문자열입니다. 보통 계정이나 프로젝트 하나에 묶입니다.", "Key strings a service issues, usually tied to one account or project."],
  secret: ["앱·연동이 쓰는 비밀값입니다. 클라이언트 시크릿·서명 키 등.", "Secrets apps and integrations use: client secrets, signing keys."],
  account: ["아이디·비밀번호, 비밀번호 해시, URL 안의 계정 정보입니다.", "Usernames and passwords, password hashes, credentials inside URLs."],
  privkey: ["SSH·TLS·서명용 개인 키와 인증서입니다.", "Private keys and certificates for SSH, TLS or signing."],
  conn: ["DB·서비스 주소 안에 비밀값이 들어간 연결 문자열입니다.", "Connection strings with a secret inside the address."],
  webhook: ["주소만 알면 메시지를 보낼 수 있는 웹훅 URL입니다.", "Webhook URLs that let anyone with the address post messages."],
  other: ["위 분류에 들지 않는 값입니다.", "Values that fit none of the above."],
};
// 사내 룰의 등급: 위험도 기준으로 정함(AUTO — 새 룰의 기본) 또는 고정 등급
const SEVERITIES = ["AUTO", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;
type Severity = typeof SEVERITIES[number];
const severityName = (s: string, L: Say) => s === "AUTO" ? L("위험도 기준으로", "By risk criteria") : riskLabel(s.toLowerCase() as Risk, L);
// 위험도 기준으로 매길 때의 자격증명 유형(식별자만은 고르지 않는다 — 서버 custom_rule_engine.RULE_KINDS)
const ruleKinds = () => RISK_CONDITIONS.find(spec => spec.id === "credential_kind")!.choices.filter(([id]) => id !== "identifier_only");
// 소스 전용 Slack 룰도 같은 목록에서 관리하되 공통 검사 범위와 구분한다.
const PINNED = ["github", "aws", "slack"];
// 탐지기 방식(strategy)의 설명
const STRATEGY: Record<string, [string, string]> = {
  prefix: ["SaaS·클라우드가 공개한 고유 접두사와 길이로 찾습니다.", "Matches the provider's documented prefix and length."],
  label: ["설정 이름(예: DATADOG_API_KEY=) 바로 옆의 값을 찾습니다. 값 모양만으로는 구별하기 어려운 키에 씁니다.", "Finds the value right next to a config name (e.g. DATADOG_API_KEY=). Used for keys that can't be told apart by shape alone."],
  format: ["SaaS·클라우드가 공개한 값 형식으로 찾습니다.", "Matches the provider's documented value format."],
  "adjacent multipart assignment with exact token boundaries": ["나란히 적힌 여러 부분(예: 키 ID와 비밀 키)을 정확한 경계로 함께 찾습니다.", "Finds adjacent parts, such as a key ID and its secret, with exact boundaries."],
  "exact identifier boundaries; paired occurrences excluded": ["식별자를 정확한 경계로 찾고, 짝과 함께 적힌 경우는 짝 룰이 맡습니다.", "Finds the identifier with exact boundaries; occurrences next to their pair are left to the pair rule."],
  "AWS secret field with exact value boundaries; paired occurrences excluded": ["AWS 비밀 키 항목의 값을 정확한 경계로 찾고, 키 ID와 함께 적힌 경우는 짝 룰이 맡습니다.", "Finds the AWS secret key field's value with exact boundaries; occurrences next to a key ID are left to the pair rule."],
  "bounded labelled token; complete same-input session components linked separately": ["이름 붙은 토큰을 정해진 길이로 찾고, 같은 입력의 세션 구성요소는 따로 묶습니다.", "Finds a labelled token of bounded length; session components in the same input are linked separately."],
  // 서버 탐지기의 나머지 방식(기본 룰 320개의 "regex, entropy, path and allowlist filters"가 영어로 보였다)
  "regex, entropy, path and allowlist filters": ["정규식·엔트로피·경로로 찾고 허용 목록으로 거릅니다.", "Regex, entropy, path and allowlist filters."],
  "prefixed JWT shape": ["접두사가 붙은 JWT 모양으로 찾습니다.", "Prefixed JWT shape."],
  "operator rule": ["운영자가 정한 룰로 찾습니다.", "Operator rule."],
  "explicit trigger context": ["트리거 토큰을 쓰는 문맥 옆의 값을 찾습니다.", "Explicit trigger context."],
  "explicit registration context": ["러너 등록 같은 등록 문맥 옆의 값을 찾습니다.", "Explicit registration context."],
  "explicit job token label": ["잡 토큰 이름이 붙은 값을 찾습니다.", "Explicit job token label."],
  "explicit cookie name": ["쿠키 이름이 붙은 값을 찾습니다.", "Explicit cookie name."],
  "documented prefix and bounded body": ["공개된 접두사와 정해진 길이의 본문으로 찾습니다.", "Documented prefix and bounded body."],
  "bounded prefix body": ["접두사와 정해진 길이의 본문으로 찾습니다.", "Bounded prefix body."],
  "bounded legacy Slack heuristic": ["옛 Slack 토큰 모양을 정해진 길이로 찾습니다.", "Bounded legacy Slack heuristic."],
  "bounded explicit assignment or same-line service endpoint context": ["값을 넣는 줄이나 같은 줄의 서비스 주소 옆 값을 정해진 길이로 찾습니다.", "Bounded explicit assignment or same-line service endpoint context."],
  "bounded adjacent SMTP assignments or flat JSON object": ["나란히 적힌 SMTP 설정이나 한 단계 JSON 안의 값을 찾습니다.", "Bounded adjacent SMTP assignments or a flat JSON object."],
  "bounded JSON and private-key validation": ["JSON 안의 값을 찾고 개인 키 형식인지 확인합니다.", "Bounded JSON and private-key validation."],
  "bounded ID/password candidate": ["ID·비밀번호 짝 후보를 정해진 길이로 찾습니다.", "Bounded ID/password candidate."],
  "adjacent label and bounded hex value": ["이름 바로 옆의 정해진 길이 16진수 값을 찾습니다.", "Adjacent label and bounded hex value."],
};

/** CreMore가 함께 내놓는 탐지기 하나 (GET detection-engine) */
type Detector = {
  id: string; name: string; provider: string; credential_type: string; category: string; description: string; confidence: string;
  keywords: string[]; strategy: string; patterns: string[]; enabled: boolean; source_url?: string; switched_by?: string; switched_at?: string;
  scope_sources?: string[];
  /** 유효성 확인 값(서버 provider_verifier_engine.verification_support): 지원 갈래, 식별자 룰인지, 어디로 가는지, 서비스 고정 호스트 */
  verification?: { support: Support; identifier: boolean; by: string; hosts: string[] };
};
/** 유효성 확인 값: 지원, 로그인 필요, 유료, 회사 서버 주소 필요, 짝 필요, 미지원 */
type Support = "SUPPORTED" | "LOGIN" | "BILLABLE" | "COMPANY_HOST" | "PAIR" | "UNSUPPORTED";
const SUPPORT_NAME: Record<Support, [string, string]> = {
  SUPPORTED: ["지원", "Supported"], LOGIN: ["지원 · 로그인 필요", "Supported · sign-in"], BILLABLE: ["지원 · 유료", "Supported · paid"],
  COMPANY_HOST: ["지원 · 회사 서버 주소 필요", "Supported · company server"], PAIR: ["지원 · 짝 필요", "Supported · needs pair"],
  UNSUPPORTED: ["미지원", "Not supported"],
};
// 확인이 어디로 가는지(풍선): 서비스 호스트가 없을 때의 이름
const SUPPORT_TARGET: Record<string, [string, string]> = {
  COMPANY: ["회사 서버(환경 설정 › 회사 서버 주소)", "Company server (Settings › Company server addresses)"],
  VALUE: ["값만으로 판정(만료·체크섬·끝난 서비스)", "Judged from the value (expiry, checksum, retired service)"],
  JWT: ["JWT 발급자 공개 키", "JWT issuer's public keys"], SSH: ["SSH 서버(github.com·gitlab.com·bitbucket.org)", "SSH servers (github.com, gitlab.com, bitbucket.org)"],
};

/**
 * 룰 하나의 유효성 확인 값과 풍선(어디로 가는지)
 *
 * @param r 목록의 룰 (사내 룰은 확인 요청을 등록했으면 로그인 필요 — 회사 서버로 보낸다)
 * @returns [이름, 풍선 글]
 */
function supportOf(r: Rule, L: Say): [string, string] {
  if (!r.builtin) return r.org?.verification
    ? [L(...SUPPORT_NAME.LOGIN), L(...SUPPORT_TARGET.COMPANY)] : [L(...SUPPORT_NAME.UNSUPPORTED), L("확인 요청을 등록하지 않음", "No check request registered")];
  const v = r.detector?.verification;
  if (!v || v.support === "UNSUPPORTED") return [L(...SUPPORT_NAME.UNSUPPORTED), L("CreMore에 이 키를 확인할 방법이 없음", "CreMore has no way to check this key")];
  const target = SUPPORT_TARGET[v.by] ? L(...SUPPORT_TARGET[v.by]) : v.hosts.length ? v.hosts.join(", ") : catLabel(r.cat, L);
  return [L(...SUPPORT_NAME[v.support]), v.identifier ? L(`${target} · 같은 파일의 비밀 값으로`, `${target} · with the secret in the same file`) : target];
}
/** 이 조직이 쓴 룰 하나 (GET rules) */
type OrgRule = {
  id: string; name: string; description: string; enabled: boolean; keywords: string[]; pattern: string; severity: string; revision: number;
  scope_sources: string[]; include_globs: string[]; exclude_globs: string[]; exclude_words: string[]; provider_candidates: string[];
  category?: string | null; updated_by?: string | null; updated_at: string;
  /** 위험도 기준으로 매기는 규칙의 자격증명 유형(없으면 자체 서비스) */
  credential_kind?: string | null;
  /** 고정 인증값을 제외한 유효성 확인 요약(없으면 미지원) */
  verification?: { configured: true; method: VerifySpec["method"]; url: string } | null;
};
/** 목록의 룰 한 줄 (탐지기와 조직 룰을 같은 모양으로) */
type Rule = {
  id: string; builtin: boolean; name: string; desc: string; cat: string; type: Category; kw: string[]; patterns: string[]; on: boolean;
  detector?: Detector; org?: OrgRule;
};

/**
 * 공통 수집·값 대조 계약을 바꾸지 않는 Slack 실시간 전용 내장 룰인지
 *
 * @param r 목록의 룰
 * @returns 내장 탐지기이고 적용 소스가 slack 하나뿐이면 true
 */
const isSlackLiveRule = (r: Rule) => r.builtin && r.detector?.scope_sources?.length === 1 && r.detector.scope_sources[0] === "slack";

const asCategory = (value: string | null | undefined): Category => (CATEGORIES as string[]).includes(value ?? "") ? value as Category : "other";

/**
 * 조직 룰을 먼저, 그다음 탐지기를 목록의 한 모양으로
 *
 * @param detectors 탐지기
 * @param org 조직 룰
 * @param L 언어 선택 함수(내장 룰 이름)
 * @returns 목록의 룰
 */
function rulesOf(detectors: Detector[], org: OrgRule[], L: Say): Rule[] {
  return [
    ...org.map(r => ({ id: `custom-${r.id}`, builtin: false, name: r.name, desc: r.description, cat: r.provider_candidates[0] || "custom",
      type: asCategory(r.category), kw: r.keywords, patterns: [r.pattern], on: r.enabled, org: r })),
    ...detectors.map(d => ({ id: d.id, builtin: true, name: ruleName(d.name, L), desc: d.description, cat: d.provider || "generic",
      type: asCategory(d.category), kw: d.keywords, patterns: d.patterns, on: d.enabled, detector: d })),
  ];
}

/**
 * 룰 묶음(서비스)의 이름
 *
 * @param p 서비스 id 또는 custom · generic
 * @param L 문구 고르기 함수
 * @returns 묶음 이름
 */
function catLabel(p: string, L: Say) {
  if (p === "custom") return L("사내 자체 형식", "In-house format");
  if (p === "generic") return L("공통 형식", "Generic formats");
  if (p === "aws") return "AWS";
  return serviceName(p);
}

type FilterKey = "creator" | "type" | "cat" | "state";
const FILTER_KEYS: FilterKey[] = ["creator", "type", "cat", "state"];
type Filters = Partial<Record<FilterKey, string[]>>;
const FILTER_ICON: Record<FilterKey, IconName> = { creator: "users", type: "tag", cat: "grid", state: "checkCircle" };

/**
 * 필터 키에 대한 룰의 값
 *
 * @param key 필터 키 (만든 곳·분류·서비스·상태)
 * @param r 룰
 * @returns 필터 값 (예: 'builtin', 'on')
 */
function filterValue(key: FilterKey, r: Rule): string {
  return key === "creator" ? (r.builtin ? "builtin" : "org") : key === "type" ? r.type : key === "cat" ? r.cat : r.on ? "on" : "off";
}

/** 필터 값의 이름 */
function filterName(key: FilterKey, value: string, L: Say): string {
  // 조직이 만든 룰은 요약 칸과 같은 "사내" 하나, 상태는 "활성/비활성" 하나("우리 조직"·"활성화/비활성화"가 섞였다)
  if (key === "creator") return value === "builtin" ? L("CreMore 기본", "CreMore built-in") : L("사내", "In-house");
  if (key === "type") return L(...TYPE_NAME[asCategory(value)]);
  if (key === "state") return value === "on" ? L("활성", "Enabled") : L("비활성", "Disabled");
  return catLabel(value, L);
}

/**
 * 룰이 필터와 검색어에 맞는지
 *
 * @param r 룰
 * @param filters 고른 필터
 * @param q 검색어 (이름·id·서비스·키워드에서 찾는다)
 * @param L 문구 고르기 함수
 * @param except 무시할 필터 키 (그 필터 메뉴의 개수를 셀 때)
 * @returns 맞으면 true
 */
function matches(r: Rule, filters: Filters, q: string, L: Say, except?: FilterKey) {
  for (const key of FILTER_KEYS) {
    const chosen = filters[key];
    if (key !== except && chosen?.length && !chosen.includes(filterValue(key, r))) return false;
  }
  const needle = q.trim().toLowerCase();
  return !needle || `${r.name} ${r.id} ${catLabel(r.cat, L)} ${r.kw.join(" ")}`.toLowerCase().includes(needle);
}

type SortKey = "name" | "type" | "cat";

/**
 * 이름·유형·서비스 순서로 룰 목록 전체를 정렬한다.
 *
 * @param rows 룰
 * @param key 정렬 기준 (이름·분류·서비스)
 * @param dir 방향
 * @param L 문구 고르기 함수
 * @returns 정렬한 새 배열
 */
function sortRules(rows: Rule[], key: SortKey, dir: "asc" | "desc", L: Say) {
  const sign = dir === "asc" ? 1 : -1;
  const value = (r: Rule): string | number => key === "cat" ? catLabel(r.cat, L).toLowerCase() : key === "type" ? CATEGORIES.indexOf(r.type) : r.name.toLowerCase();
  return [...rows].sort((a, b) => {
    const x = value(a), y = value(b);
    return x < y ? -sign : x > y ? sign : 0;
  });
}

const SCOPES = CONTENT_SOURCE_TYPES.map(type => type);
const SCOPE_NAME: Record<string, string> = { s3: "Amazon S3" };
const scopeName = (type: string) => SCOPE_NAME[type] ?? serviceName(type);

// 출처 링크는 https 주소일 때만 연다
const safeUrl = (url: string | undefined) => url && /^https:\/\//i.test(url) ? url : null;
const hostOf = (url: string) => { try { return new URL(url).host; } catch { return url; } };

/**
 * 탐지 룰 화면
 *
 * @param route 현재 주소의 화면과 쿼리 매개변수 (고른 탭·필터를 주소에서 읽는다)
 * @param setParams 주소의 쿼리 매개변수를 바꾸는 함수 (고른 탭·필터를 주소에 남긴다)
 * @param go 다른 화면으로 이동하는 함수
 */
export function Rules({ route, setParams, go }: ViewProps) {
  const L = useL();
  const locale = useLocale();
  const toast = useToast();
  const saved = useSaved();
  const engine = useApi<{ detectors: Detector[] }>("detection-engine");
  const org = useApi<OrgRule[]>("rules");
  const p = route.params;
  const q = p.get("q") ?? "";
  const filters: Filters = Object.fromEntries(FILTER_KEYS.map(key => [key, (p.get(`f.${key}`) ?? "").split(",").filter(Boolean)]));
  const [sortKey, sortDir] = ((p.get("sort") ?? "name:asc").split(":") as [SortKey, "asc" | "desc"]);
  const size = [20, 50, 100].includes(Number(p.get("size"))) ? Number(p.get("size")) : 20;
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState<Set<string>>(new Set());
  const [modal, setModal] = useState<null | { kind: "edit"; mode: "regex" | "copy"; edit: Rule | null; from: Rule | null } | { kind: "delete" | "toggle"; rule: Rule }>(null);
  const [recollectionNeeded, setRecollectionNeeded] = useState(false);
  const filterMenu = useMenu();
  const [filterKey, setFilterKey] = useState<FilterKey>("creator");
  const [filterQ, setFilterQ] = useState("");
  const createButton = useRef<HTMLButtonElement>(null);
  useFeatureAction({ route, setParams }, Boolean(engine.data && org.data && !engine.error && !org.error), {
    "new-rule": () => { createButton.current?.focus({ preventScroll: true }); setModal({ kind: "edit", mode: "regex", edit: null, from: null }); },
    "copy-rule": () => { createButton.current?.focus({ preventScroll: true }); setModal({ kind: "edit", mode: "copy", edit: null, from: null }); },
  });

  const all = useMemo(() => rulesOf(engine.data?.detectors ?? [], org.data ?? [], L), [engine.data, org.data, L]);
  // 공개된 접두사가 있는 탐지기는 예시 안의 실제 값을 알아본다
  const realShapes = useMemo(() => (engine.data?.detectors ?? []).filter(d => d.strategy === "prefix")
    .flatMap(d => d.patterns.map(pattern => rx.toJsRe(pattern)).filter((re): re is RegExp => re !== null)), [engine.data]);

  const title = L("탐지 룰", "Detection rules");
  const loadError = engine.error || org.error;
  const errorLine = loadError ? <ErrorLine onRetry={() => { engine.reload(); org.reload(); }}>{reasonText(loadError, L)}</ErrorLine> : null;
  if (!engine.data || !org.data) return <><PageHead title={title} />{errorLine ?? <ViewSkeleton view="rules" />}</>;

  const set = (params: Record<string, string | null>) => setParams({ page: null, ...params });
  const rows = sortRules(all.filter(r => matches(r, filters, q, L)), sortKey, sortDir, L);
  const pages = Math.max(1, Math.ceil(rows.length / size));
  const page = Math.min(pages, Math.max(1, Number(p.get("page")) || 1));
  const shown = rows.slice((page - 1) * size, page * size);
  const off = all.filter(r => !r.on).length;
  const orgCount = all.filter(r => !r.builtin).length;
  const orgOff = all.filter(r => !r.builtin && !r.on).length;
  const toggleFilter = (key: FilterKey, value: string) => {
    const current = filters[key] ?? [];
    const next = current.includes(value) ? current.filter(v => v !== value) : [...current, value];
    set({ [`f.${key}`]: next.length ? next.join(",") : null });
  };
  const showUnfiltered = (selected?: { key: FilterKey; value: string }, targetPage = 1) => {
    set({ q: null, page: targetPage > 1 ? String(targetPage) : null, ...Object.fromEntries(FILTER_KEYS.map(key => [`f.${key}`, key === selected?.key ? selected.value : null])) });
  };
  const only = (key: FilterKey, value: string) => showUnfiltered({ key, value });
  const onSort = (key: SortKey) => set({ sort: sortKey === key ? `${key}:${sortDir === "asc" ? "desc" : "asc"}` : `${key}:asc` });
  const expand = (id: string) => setOpen(current => { const next = new Set(current); if (next.has(id)) next.delete(id); else next.add(id); return next; });

  const markBusy = (id: string, next: boolean) => setBusy(current => {
    const pending = new Set(current);
    if (next) pending.add(id);
    else pending.delete(id);
    return pending;
  });

  const openEditor = async (row: Rule) => {
    markBusy(row.id, true);
    try {
      const current = await api<OrgRule[]>("rules");
      const edit = rulesOf([], current, L).find(rule => rule.id === row.id);
      if (!edit) {
        org.reload();
        toast(L("룰이 삭제되었습니다.", "This rule was deleted."), "bad");
        return;
      }
      const latest = edit.org!;
      org.replace(previous => (previous ?? current).map(rule => rule.id === latest.id && rule.revision <= latest.revision ? latest : rule));
      setModal({ kind: "edit", mode: "regex", edit, from: null });
    } catch (error) { toast(reasonText(error, L), "bad"); }
    finally { markBusy(row.id, false); }
  };

  const toggle = async (r: Rule) => {
    markBusy(r.id, true);
    try {
      if (r.builtin) {
        await send(`detection-engine/detectors/${encodeURIComponent(r.id)}`, "PUT", { enabled: !r.on });
        engine.replace({ ...engine.data!, detectors: engine.data!.detectors.map(d => d.id === r.id ? { ...d, enabled: !r.on } : d) });
        if (!isSlackLiveRule(r)) setRecollectionNeeded(true);
        setModal(null);
      } else {
        const changed = await send<OrgRule>(`rules/${r.org!.id}`, "PUT", { enabled: !r.on });
        org.replace(current => (current ?? []).map(rule => rule.id === changed.id && rule.revision <= changed.revision ? changed : rule));
      }
      toast(isSlackLiveRule(r)
        ? L(`'${r.name}' 룰을 ${r.on ? "껐습니다" : "켰습니다"}. Slack의 다음 새 메시지 검사부터 반영합니다.`, `'${r.name}' ${r.on ? "disabled" : "enabled"}. Applies to the next eligible Slack message.`)
        : r.on ? L(`'${r.name}' 룰을 껐습니다. 다음 검사부터 쓰지 않습니다.`, `Disabled '${r.name}'. Skipped from the next scan.`)
          : L(`'${r.name}' 룰을 다시 켰습니다.`, `Enabled '${r.name}' again.`));
      saved();
    } catch (error) { toast(reasonText(error, L), "bad"); }
    finally { markBusy(r.id, false); }
  };

  // 아래 띠는 짧은 사실: 만든 쪽 카드는 활성·비활성 수, 상태 카드는 기본·사내 수(설명 문장은 풍선에만)
  const split = (a: [string, string], n: number, b: [string, string], m: number) => `${L(...a)} ${n} · ${L(...b)} ${m}`;
  const ON: [string, string] = ["활성", "Enabled"], OFF: [string, string] = ["비활성", "Disabled"];
  const BUILTIN: [string, string] = ["기본", "Built-in"], ORG: [string, string] = ["사내", "In-house"];
  const tiles: { id: string; label: string; value: number; icon: IconName; tone: "blue" | "violet" | "green" | "amber" | "gray"; tip: string; sub: string; act: () => void }[] = [
    { id: "builtin", label: L("기본 룰", "Built-in rules"), value: all.length - orgCount, icon: "shield", tone: "blue",
      tip: L("SaaS·클라우드 공개 문서를 기준으로 만든 기본 룰입니다.", "Built-in rules written from provider docs."),
      sub: split(ON, all.length - orgCount - (off - orgOff), OFF, off - orgOff), act: () => only("creator", "builtin") },
    { id: "org", label: L("사내 룰", "In-house rules"), value: orgCount, icon: "pencil", tone: "violet",
      tip: L("사내에서 발급하는 토큰·키 형식을 찾으려고 직접 만든 룰입니다.", "Rules you made for token and key formats issued in-house."),
      sub: split(ON, orgCount - orgOff, OFF, orgOff), act: () => only("creator", "org") },
    { id: "on", label: L("활성 룰", "Enabled rules"), value: all.length - off, icon: "checkCircle", tone: "green",
      tip: L("다음 검사에서 쓰는 룰입니다.", "Rules used from the next scan."),
      sub: split(BUILTIN, all.length - orgCount - (off - orgOff), ORG, orgCount - orgOff), act: () => only("state", "on") },
    { id: "off", label: L("비활성 룰", "Disabled rules"), value: off, icon: "minusCircle", tone: off ? "amber" : "gray",
      tip: L("다음 검사부터 쓰지 않는 룰입니다.", "Rules skipped from the next scan."),
      sub: split(BUILTIN, off - orgOff, ORG, orgOff), act: () => only("state", "off") },
  ];

  const menuValues = (key: FilterKey) => {
    const counts = new Map<string, number>();
    for (const r of all) {
      const value = filterValue(key, r);
      counts.set(value, (counts.get(value) ?? 0) + (matches(r, filters, q, L, key) ? 1 : 0));
    }
    return counts;
  };
  const menuItem = (key: FilterKey, value: string, count: number) => <MenuItem key={value} checked={(filters[key] ?? []).includes(value)}
    end={<span className="num">{count}</span>} onSelect={() => toggleFilter(key, value)}>
    {key === "cat" ? <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}><CatMark cat={value} size={20} />{catLabel(value, L)}</span>
      : key === "type" ? <><span>{filterName(key, value, L)}</span><span className="person-sub">{L(...TYPE_ABOUT[asCategory(value)])}</span></> : filterName(key, value, L)}
  </MenuItem>;
  // 값이 서비스(AWS·GitHub·사내 자체 형식)라 열·거르개·만들기 창 이름도 "서비스" — "카테고리"는 옆 "유형"과 헷갈렸고 검색 안내·풍선은 이미 서비스라 불렀다
  const filterLabel: Record<FilterKey, string> = { creator: L("생성자", "Created by"), type: L("유형", "Type"), cat: L("서비스", "Service"), state: L("상태", "Status") };
  const activeFilters = FILTER_KEYS.filter(key => filters[key]?.length);

  const th = (key: SortKey, label: string, className?: string) => <th className={className} aria-sort={sortKey === key ? (sortDir === "asc" ? "ascending" : "descending") : undefined}>
    <button type="button" onClick={() => onSort(key)}>{label}{sortKey === key ? <Ic name={sortDir === "asc" ? "up" : "down"} size={13} /> : null}</button></th>;
  const pageButton = (target: number, icon: IconName, label: string, disabled: boolean) =>
    <button type="button" className="icon-btn" aria-label={label} disabled={disabled} onClick={() => set({ page: target > 1 ? String(target) : null })}><Ic name={icon} size={16} /></button>;

  return <>
    <PageHead title={title} />
    {errorLine}
    {recollectionNeeded ? <div role="status"><Banner tone="warn" icon="alert">
      <strong>{L("재수집 필요", "Re-collection needed")}</strong>{" · "}{reasonWords("CONTRACT_CHANGED", L)}
      <p>{L("발급 목록을 다시 수집하고 현재 룰로 노출을 다시 검사하세요.",
        "Re-collect issuer inventories and rescan exposures with the current rules.")}</p>
      <button type="button" className="link-btn" onClick={() => go("sources")}>{L("연동 서비스로", "Go to Integrations")}</button>
    </Banner></div> : null}
    <Tiles className="rules-tiles">{tiles.map(tile => <Tile key={tile.id} icon={tile.icon} tone={tile.tone} label={tile.label} value={tile.value} tip={tile.tip} sub={tile.sub} onClick={tile.act} />)}</Tiles>
    {rows.length > 0 && rows.every(isSlackLiveRule) ? <Banner icon="info">
      <strong>{L("Slack 실시간 전용 룰", "Slack live-only rules")}</strong>{" · "}
      {L("자동 감시가 켜져 있을 때 선택한 채널의 새 메시지와 수정된 메시지에 적용됩니다.",
        "Applies to new and edited messages in watched channels while automatic monitoring is on.")}
      <p><button type="button" className="link-btn" onClick={() => go("sources", { service: "slack", slack_tab: "monitor" })}>{L("Slack 감시 설정으로", "Go to Slack monitoring")} <Ic name="right" size={14} /></button></p>
    </Banner> : null}
    <Card className="list-card rules-card">
      <div className="list-tools">
        <SearchBox id="rule-search" value={q} onChange={value => set({ q: value || null })} label={L("룰 검색", "Search rules")} placeholder={L("룰 이름·ID·서비스·키워드로 검색", "Search by name, ID, service or keyword")} />
        <div className="tool-btns">
          <button type="button" className="primary-btn"
            ref={createButton} onClick={() => setModal({ kind: "edit", mode: "regex", edit: null, from: null })}><Ic name="plus" size={16} />{L("룰 생성", "New rule")}</button>
        </div>
      </div>
      {/* 자격증명 목록처럼 앞에 '필터' 이름표 */}
      <div className="chips-row" role="group" aria-label={L("필터", "Filters")}>
        <span className="chips-lead" aria-hidden="true"><Ic name="filter" size={15} />{L("필터", "Filters")}</span>
        {FILTER_KEYS.map(key => {
          const n = filters[key]?.length ?? 0;
          return <FilterChip key={key} icon={FILTER_ICON[key]} label={filterLabel[key]} count={n}
            onOpen={anchor => { setFilterKey(key); setFilterQ(""); filterMenu.open(anchor); }} onClear={() => set({ [`f.${key}`]: null })} />;
        })}
      </div>
      {activeFilters.length || q ? <div className="applied">
        {activeFilters.map(key => {
          const values = filters[key]!;
          return <span className="applied-chip" key={key}><span className="wrap-t">{filterLabel[key]}: {values.slice(0, 3).map(v => filterName(key, v, L)).join(", ")}{values.length > 3 ? ` +${values.length - 3}` : ""}</span>
            <button type="button" onClick={() => set({ [`f.${key}`]: null })} aria-label={L("필터 해제", "Clear filter")}><Ic name="close" size={13} /></button></span>;
        })}
        {q ? <span className="applied-chip"><span className="wrap-t">{L("검색: ", "Search: ")}{q}</span>
          <button type="button" onClick={() => set({ q: null })} aria-label={L("검색 지우기", "Clear search")}><Ic name="close" size={13} /></button></span> : null}
        <button type="button" className="link-btn" onClick={() => set({ q: null, ...Object.fromEntries(FILTER_KEYS.map(key => [`f.${key}`, null])) })}>{L("모두 지우기", "Clear all")}</button>
      </div> : null}
      <div className="table-wrap"><table className="tbl rules-tbl">
        <thead><tr>
          <th className="rule-chev-h"><span className="sr">{L("펼치기", "Expand")}</span></th>
          {th("name", L("룰 이름", "Rule"))}{th("type", L("유형", "Type"), "col-md")}{th("cat", L("서비스", "Service"), "col-sm")}
          <th className="col-md">{L("유효성 확인", "Validity check")}</th>
          <th className="col-sm">{L("생성자", "Created by")}</th><th>{L("상태", "Status")}</th>
          <th className="rule-acts-h"><span className="sr">{L("작업", "Actions")}</span></th>
        </tr></thead>
        <tbody>
          {shown.length ? shown.map(r => <RuleRow key={r.id} rule={r} open={open.has(r.id)} busy={busy.has(r.id)} onExpand={() => expand(r.id)} onToggle={() => r.builtin ? setModal({ kind: "toggle", rule: r }) : void toggle(r)}
            onCopy={() => setModal({ kind: "edit", mode: "copy", edit: null, from: r })} onEdit={() => void openEditor(r)}
            onDelete={() => setModal({ kind: "delete", rule: r })} locale={locale} />)
            : <EmptyRow colSpan={8}>{L("조건에 맞는 룰이 없습니다.", "No rules match.")}</EmptyRow>}
        </tbody>
      </table></div>
      <div className="pager">
        <span className="num">{L(`총 ${rows.length}개`, `${rows.length} ${rows.length === 1 ? "rule" : "rules"}`)}</span>
        <div className="pager-r">
          <label className="pager-size">{L("페이지당", "Per page")} <select value={size} onChange={event => set({ size: event.target.value === "20" ? null : event.target.value })}>
            {[20, 50, 100].map(n => <option key={n} value={n}>{n}</option>)}</select></label>
          <span className="num">{L(`${page} / ${pages} 페이지`, `Page ${page} of ${pages}`)}</span>
          <span className="pager-btns">
            {pageButton(1, "first", L("첫 페이지", "First page"), page === 1)}
            {pageButton(page - 1, "left", L("이전 페이지", "Previous page"), page === 1)}
            {pageButton(page + 1, "right", L("다음 페이지", "Next page"), page === pages)}
            {pageButton(pages, "last", L("마지막 페이지", "Last page"), page === pages)}
          </span>
        </div>
      </div>
    </Card>

    {filterMenu.anchor ? <Menu anchor={filterMenu.anchor} onClose={filterMenu.close} restore={filterMenu.opener} label={filterLabel[filterKey]}>
      <FilterMenuBody filterKey={filterKey} counts={menuValues(filterKey)} query={filterQ} onQuery={setFilterQ} item={menuItem} />
      {filters[filterKey]?.length ? <><MenuSep /><MenuItem className="pri" onSelect={() => { set({ [`f.${filterKey}`]: null }); filterMenu.close(); }}>{L("선택 해제", "Clear selection")}</MenuItem></> : null}
    </Menu> : null}

    {modal?.kind === "toggle" ? <Modal onClose={() => setModal(null)} labelledBy="rule-toggle-title" size="narrow" dismissable={!busy.has(modal.rule.id)}>
      <h2 id="rule-toggle-title">{modal.rule.on ? L("룰 끄기", "Disable rule") : L("룰 켜기", "Enable rule")} <small>{modal.rule.name}</small></h2>
      <p className="re-cap">{isSlackLiveRule(modal.rule)
        ? L("Slack의 다음 새 메시지·대상 수정 검사부터 반영합니다. 끄면 이 룰의 새 탐지와 아직 발송되지 않은 댓글이 중단됩니다.",
          "Applies to the next eligible Slack message or edit. Disabling stops new matches and unsent warnings from this rule.")
        : L("룰을 바꾸면 기존 Secret 대조와 발급 목록의 값 연결을 다시 확인해야 합니다. 연결해 둔 수집 대상을 다시 수집하고 노출을 재검사하세요.",
          "Changing a rule requires rechecking existing secret comparisons and issuer-inventory value links. Recollect the connected sources and rescan exposures.")}</p>
      <div className="modal-foot">
        <button type="button" className="ghost-btn" disabled={busy.has(modal.rule.id)} onClick={() => setModal(null)}>{L("취소", "Cancel")}</button>
        <button type="button" className="primary-btn" disabled={busy.has(modal.rule.id)} onClick={() => void toggle(modal.rule)}>{L("확인하고 변경", "Confirm change")}</button>
      </div>
    </Modal> : null}
    {modal?.kind === "edit" ? <RuleModal key={`${modal.edit?.id ?? ""}:${modal.from?.id ?? ""}:${modal.mode}`} mode={modal.mode} edit={modal.edit} from={modal.from} all={all}
      realShapes={realShapes} onConflict={org.reload} onClose={() => setModal(null)}
      onSaved={(rule, created) => {
        setModal(null);
        saved();
        if (created) {
          const id = `custom-${rule.id}`;
          const next = sortRules([...all, ...rulesOf([], [rule], L)], sortKey, sortDir, L);
          setOpen(new Set([id]));
          showUnfiltered(undefined, Math.floor(next.findIndex(row => row.id === id) / size) + 1);
        }
        toast(created ? L(`'${rule.name}' 룰을 만들었습니다.`, `Created '${rule.name}'.`)
          : L(`'${rule.name}' 룰을 고쳤습니다(버전 ${rule.revision}). 다음 검사부터 적용합니다.`, `Updated '${rule.name}' (revision ${rule.revision}). It applies from the next scan.`));
      }} /> : null}
    {modal?.kind === "delete" ? <DeleteModal rule={modal.rule} onConflict={org.reload} onClose={() => setModal(null)} onDeleted={() => {
      const rule = modal.rule;
      setModal(null);
      setOpen(current => { const next = new Set(current); next.delete(rule.id); return next; });
      saved();
      toast(L(`'${rule.name}' 룰을 삭제했습니다.`, `Deleted '${rule.name}'.`));
    }} /> : null}
  </>;
}

/** 필터 메뉴의 항목: 서비스(cat)는 검색과 함께 사내·연동 서비스를 먼저, 나머지는 이름순으로 일부만 보인다 */
function FilterMenuBody({ filterKey, counts, query, onQuery, item }: {
  filterKey: FilterKey; counts: Map<string, number>; query: string; onQuery: (value: string) => void;
  item: (key: FilterKey, value: string, count: number) => ReactNode;
}) {
  const L = useL();
  if (filterKey !== "cat") {
    const order = filterKey === "creator" ? ["org", "builtin"] : filterKey === "type" ? CATEGORIES : ["on", "off"];
    return <>{order.filter(value => counts.has(value)).map(value => item(filterKey, value, counts.get(value)!))}</>;
  }
  const needle = query.trim().toLowerCase();
  const values = [...counts.keys()].filter(value => !needle || catLabel(value, L).toLowerCase().includes(needle));
  const pinned = values.filter(value => value === "custom" || PINNED.includes(value))
    .sort((a, b) => a === "custom" ? -1 : b === "custom" ? 1 : PINNED.indexOf(a) - PINNED.indexOf(b));
  const rest = values.filter(value => !pinned.includes(value)).sort((a, b) => catLabel(a, L).localeCompare(catLabel(b, L)));
  const limit = needle ? 80 : 40;
  return <>
    <label className="menu-search"><Ic name="search" size={15} /><span className="sr">{L("서비스 검색", "Search services")}</span>
      <input value={query} onChange={event => onQuery(event.target.value)} placeholder={L("서비스 검색", "Search services")} /></label>
    {pinned.length ? <><MenuLabel>{L("사내·연동 서비스", "In-house & integrations")}</MenuLabel>{pinned.map(value => item("cat", value, counts.get(value)!))}</> : null}
    {rest.length ? <><MenuLabel>{L("그 밖의 SaaS", "Other SaaS")}</MenuLabel>{rest.slice(0, limit).map(value => item("cat", value, counts.get(value)!))}</> : null}
    {rest.length > limit ? <MenuLabel>{L(`검색하면 ${rest.length - limit}곳을 더 볼 수 있습니다`, `Search to see ${rest.length - limit} more`)}</MenuLabel> : null}
    {!values.length ? <MenuLabel>{L("찾는 서비스가 없습니다", "No services found")}</MenuLabel> : null}
  </>;
}

/** 행의 아이콘 버튼 (disabledTip이 있으면 누를 수 없고 그 이유를 툴팁으로 보인다) */
function IconAction({ icon, label, onClick, disabledTip }: { icon: IconName; label: string; onClick?: () => void; disabledTip?: string }) {
  return disabledTip ? <button type="button" className="icon-btn" aria-disabled="true" aria-label={label} data-tip={disabledTip} onClick={event => event.stopPropagation()}><Ic name={icon} size={17} /></button>
    : <button type="button" className="icon-btn" aria-label={label} data-tip={label} onClick={event => { event.stopPropagation(); onClick?.(); }}><Ic name={icon} size={17} /></button>;
}

/** 묶음의 표시: 서비스 로고, 사내 자체 형식이면 연필 */
function CatMark({ cat, size }: { cat: string; size: number }) {
  const L = useL();
  return cat === "custom" ? <span className="logo glyph" style={{ "--s": `${size}px` } as CSSProperties}><Ic name="pencil" size={Math.round(size * 0.62)} /></span>
    : <Logo id={cat} size={size} label={catLabel(cat, L)} fallback="generic" />;
}

/** 목록의 묶음 칸 */
function CatCell({ cat }: { cat: string }) {
  const L = useL();
  // 사내 자체 형식도 다른 서비스처럼 마크 + 글자 — 한 줄에 보라색이 셋(왼쪽 띠·이 칩·"우리 조직" 칩)이었다
  return <span className="rule-cat"><CatMark cat={cat} size={20} /><span className="wrap-t">{catLabel(cat, L)}</span></span>;
}

/** 룰 한 행과 펼친 상세 (탐지기는 복사·켜고 끄기만, 조직 룰은 고치기·지우기도) */
function RuleRow({ rule: r, open, busy, onExpand, onToggle, onCopy, onEdit, onDelete, locale }: {
  rule: Rule; open: boolean; busy: boolean; onExpand: () => void; onToggle: () => void; onCopy: () => void; onEdit: () => void; onDelete: () => void; locale: "ko" | "en";
}) {
  const L = useL();
  const key = (event: KeyboardEvent) => { if ((event.key === "Enter" || event.key === " ") && event.target === event.currentTarget) { event.preventDefault(); onExpand(); } };
  const support = supportOf(r, L);
  return <>
    <tr className={cls("rule-row", !r.builtin && "org", !r.on && "off")} tabIndex={0} aria-expanded={open} onClick={onExpand} onKeyDown={key}>
      <td className="rule-chev"><Ic name={open ? "down" : "right"} size={16} /></td>
      <td><div className="rule-name"><ListValue detail={[r.id, catLabel(r.cat, L), L(...TYPE_NAME[r.type])].join(" · ")}>{r.name}</ListValue>{isSlackLiveRule(r) ? <> <span className="tag">{L("실시간", "Live")}</span></> : null}</div></td>
      <td className="col-md"><span className="tag" data-tip={L(...TYPE_ABOUT[r.type])}>{L(...TYPE_NAME[r.type])}</span></td>
      <td className="col-sm"><CatCell cat={r.cat} /></td>
      {/* 유효성 확인: 보기만(켜고 끄는 단추 없음 — 환경 설정 "활성 여부 확인" 하나로 모두). 풍선은 확인이 어디로 가는지 */}
      <td className="col-md"><span className={support[0] === L(...SUPPORT_NAME.UNSUPPORTED) ? "subtle" : undefined} data-tip={support[1]} tabIndex={0}>{support[0]}</span></td>
      {/* 기본 룰(대부분)은 옅은 글자, 사내 룰만 칩 — 한 줄에 칩 모양이 셋이었다 */}
      <td className="col-sm">{r.builtin ? <span className="subtle">CreMore</span> : <span className="tag org-tag">{L("사내", "In-house")}</span>}</td>
      <td onClick={event => event.stopPropagation()}><Switch checked={r.on} disabled={busy} onChange={onToggle} label={`${r.name} ${r.on ? L("끄기", "disable") : L("켜기", "enable")}`}
        tip={r.on ? L("켜져 있음 · 누르면 다음 검사부터 이 룰을 쓰지 않습니다", "On · click to skip this rule from the next scan") : L("꺼져 있음 · 누르면 다시 씁니다", "Off · click to use it again")} /></td>
      <td className="rule-acts">{r.builtin ? <>
        <IconAction icon="copy" label={L("가져와서 사내용으로 수정", "Copy and customize")} onClick={onCopy} />
        <IconAction icon="pencil" label={L("룰 수정", "Edit rule")} disabledTip={L("기본 룰은 직접 고칠 수 없습니다. 가져와서 사본을 수정하세요.", "Built-in rules can't be edited. Copy one and edit the copy.")} />
        <IconAction icon="trash" label={L("룰 삭제", "Delete rule")} disabledTip={L("기본 룰은 삭제할 수 없습니다. 끄기만 할 수 있습니다.", "Built-in rules can't be deleted, only disabled.")} />
      </> : <>
        <IconAction icon="copy" label={L("가져와서 새 룰로 수정", "Copy into a new rule")} onClick={onCopy} />
        <IconAction icon="pencil" label={L("룰 수정", "Edit rule")} onClick={onEdit} />
        <IconAction icon="trash" label={L("룰 삭제", "Delete rule")} onClick={onDelete} />
      </>}</td>
    </tr>
    {open ? <tr className="rule-more"><td colSpan={8}><RuleDetail rule={r} locale={locale} /></td></tr> : null}
  </>;
}

/** 패턴 하나의 쉬운 말 풀이와 조각 */
function Pattern({ expr, label }: { expr: string; label?: string }) {
  const L = useL();
  const tree = rx.parse(expr), words = rx.parts(tree, L);
  return <>
    <div className="rd-block"><div className="rd-lbl">{label ? `${L("값 형식 (쉽게 읽기)", "Value format (plain words)")} · ${label}` : L("값 형식 (쉽게 읽기)", "Value format (plain words)")}
      <InfoTip text={L("굵은 글씨가 찾아서 보고하는 값입니다.", "The bold part is the value that gets reported.")} /></div>
      <div className="rd-read">{words.value || "—"}</div>
      {words.label ? <div className="rd-sub">{L("앞에 오는 이름: ", "Preceded by: ")}{words.label}</div> : null}</div>
    <div className="rd-block"><div className="rd-lbl">{label ? `${L("정규식", "Pattern")} · ${label}` : L("정규식", "Pattern")}
      <InfoTip text={L("조각에 마우스를 올리면 뜻이 나옵니다. 파란 테두리가 값 부분, 점선은 묶음입니다.", "Hover a piece to see what it means. The blue outline is the value; dashed lines are groups.")} /></div>
      <div className="rx"><Chips alts={tree} /></div></div>
  </>;
}

/** 갈래들의 조각 (갈래 사이에 | ) */
function Chips({ alts }: { alts: rx.Alts }) {
  const L = useL();
  return <>{alts.map((list, index) => <Fragment key={index}>
    {index ? <span className="rxc alt" data-tip={L("또는: 양쪽 중 하나", "OR: either side")}>|</span> : null}
    {list.map((node, at) => <Chip key={at} node={node} />)}
  </Fragment>)}</>;
}

/** 노드 하나의 조각 (묶음은 안쪽 조각을 감싼다, secret 묶음·경계·앞뒤 살피기는 색으로 구별) */
function Chip({ node }: { node: rx.RxNode }) {
  const L = useL();
  const quant = node.q ? <span className="rxc q" data-tip={rx.quantTip(node.q, L)}>{node.q.raw}</span> : null;
  if (node.t === "group") {
    const tip = rx.groupTip(node, L);
    const tone = node.kind === "named" && node.name === "secret" ? "sec" : rx.isBound(node) ? "bd" : node.kind === "look" ? "bad" : null;
    return <span className={cls("rxg", tone)}><span className="rxc g" data-tip={tip}>{node.open}</span><Chips alts={node.alts} />
      {node.closed ? <span className="rxc g" data-tip={tip}>)</span> : null}{quant}</span>;
  }
  return <><span className={`rxc ${node.t}`} data-tip={rx.nodeTip(node, L)}>{node.raw}</span>{quant}</>;
}

/** 펼친 룰의 상세: 설명, 패턴, 키워드, 매칭 방식, 오탐 가능성과 룰 종류별 정보 */
function RuleDetail({ rule: r, locale }: { rule: Rule; locale: "ko" | "en" }) {
  const L = useL();
  const d = r.detector, o = r.org;
  const fp: [string, string] = o ? ["med", "—"] : ({ high: ["low", L("낮음", "Low")], medium: ["med", L("보통", "Medium")], low: ["high", L("높음", "High")] } as Record<string, [string, string]>)[d?.confidence ?? ""] ?? ["med", "—"];
  const strategy = o ? L("사내에서 직접 쓴 정규식으로 찾습니다.", "Matches with a pattern written in-house.")
    : STRATEGY[d?.strategy ?? ""] ? L(...STRATEGY[d!.strategy]) : d?.strategy ?? "—";
  const side: [string, ReactNode, string?][] = [
    [L("매칭 방식", "How it matches"), strategy],
    // 조직이 쓴 룰은 근거(탐지기 신뢰도)가 없어 "높음"으로 못 박지 않는다(근거 없는 고정값으로 읽혔다)
    [L("오탐 가능성", "False-positive risk"), o ? <span className="subtle" tabIndex={0} data-tip={L("조직이 쓴 룰은 오탐 가능성을 따로 재지 않습니다.", "Rules your organization wrote have no measured false-positive risk.")}>—</span>
      : <span className={`fp fp-${fp[0]}`}>{fp[1]}</span>,
      L("고유 접두사가 있으면 낮고, 설정 이름에 기대면 높습니다.", "Low with a unique prefix, higher when relying on a config name.")],
  ];
  if (o) {
    const kind = ruleKinds().find(([id]) => id === (o.credential_kind ?? "custom"));
    side.push([L("등급", "Level"), o.severity === "AUTO" ? `${severityName("AUTO", L)} · ${kind ? L(kind[1], kind[2]) : o.credential_kind}`
      : <RiskTag level={o.severity.toLowerCase() as Risk} />]);
    side.push([L("유효성 확인", "Validity check"), o.verification ? <span className="mono">{o.verification.method} {o.verification.url}</span> : L("등록 안 함 · 미지원", "None · not supported")]);
    side.push([L("검사 위치", "Scan locations"), o.scope_sources.length ? o.scope_sources.map(scopeName).join(", ") : L("연결된 모든 위치", "All connected locations")]);
    side.push([L("제외 단어", "Excluded words"), o.exclude_words.length ? o.exclude_words.join(", ") : "—", L("같은 줄에 이 단어가 있으면 무시합니다.", "Ignored when the same line contains one of these words.")]);
    side.push([L("제외 경로", "Excluded paths"), o.exclude_globs.length ? <span className="mono">{o.exclude_globs.join(", ")}</span> : "—"]);
    if (o.include_globs.length) side.push([L("검사 경로", "Included paths"), <span className="mono">{o.include_globs.join(", ")}</span>, L("이 경로 패턴에 맞는 파일에서만 씁니다.", "Only files matching these path patterns are checked.")]);
    side.push([L("최근 수정", "Last change"), [L(`버전 ${o.revision}`, `Revision ${o.revision}`), fmtDay(o.updated_at, locale), actorLabel(o.updated_by, L)].filter(Boolean).join(" · ")]);
  } else {
    if (isSlackLiveRule(r)) side.push([L("검사 위치", "Scan locations"), L("Slack 실시간 메시지", "Slack live messages"),
      L("자동 감시가 켜진 채널에만 적용합니다.", "Only channels with automatic monitoring on.")]);
    else if (d?.scope_sources?.length) side.push([L("검사 위치", "Scan locations"), d.scope_sources.map(scopeName).join(", "),
      L("이 소스에서만 이 룰을 돌립니다.", "This rule runs only on these sources.")]);
    const url = safeUrl(d?.source_url);
    if (url) side.push([L("근거 문서", "Source"), <a href={url} target="_blank" rel="noopener noreferrer">{hostOf(url)} <Ic name="ext" size={13} /></a>]);
    if (d?.switched_at) side.push([L("켜기·끄기 기록", "On/off change"), [r.on ? L("켬", "On") : L("끔", "Off"), fmtDay(d.switched_at, locale), actorLabel(d.switched_by, L)].filter(Boolean).join(" · ")]);
  }
  side.push([L("룰 ID", "Rule ID"), <span className="mono">{r.id}</span>]);
  return <div className="rule-detail">
    <div className="rd-main">
      <div className="rd-block"><div className="rd-lbl">{L("설명", "Description")}{r.builtin ? <span className="tag">{L("원문", "Original")}</span> : null}</div>
        <p>{r.desc || "—"}</p></div>
      {r.patterns.map((pattern, index) => <Pattern key={index} expr={pattern} label={r.patterns.length > 1 ? String(index + 1) : undefined} />)}
      <div className="rd-block"><div className="rd-lbl">{L("키워드", "Keywords")}
        <InfoTip text={L("검사할 내용에 이 단어 중 하나가 있을 때만 정규식을 돌립니다.", "The pattern only runs on content containing one of these words.")} /></div>
        {r.kw.length ? <div className="pill-wrap">{r.kw.map(word => <span className="tag mono" key={word}>{word}</span>)}</div>
          : <span className="subtle">{L("없음 · 모든 검사 입력에 정규식을 돌립니다", "None · the pattern runs on every input")}</span>}</div>
    </div>
    <dl className="rd-side">{side.map(([label, value, tip]) => <div key={label}><dt>{label}{tip ? <> <InfoTip text={tip} /></> : null}</dt><dd>{value}</dd></div>)}</dl>
  </div>;
}

/* ---------- 룰 생성·복사·고치기 ---------- */

type Form = { name: string; desc: string; type: Category; cat: string; sev: Severity; kind: string; verify: VerifyForm; expr: string; kw: string; scope: string[]; includePaths: string; exWords: string; exPaths: string };

/**
 * 룰 입력 창의 처음 값
 *
 * @param rule 고치거나 복사할 룰 (없으면 빈 입력)
 * @param copy 복사면 이름 뒤에 '(사내용)'을 붙인다
 * @param L 문구 고르기 함수
 * @returns 입력 값
 */
function formOf(rule: Rule | null, copy: boolean, L: Say): Form {
  if (!rule) return { name: "", desc: "", type: "token", cat: "custom", sev: "AUTO", kind: "custom", verify: verifyOf(null), expr: "", kw: "", scope: [], includePaths: "", exWords: "", exPaths: "" };
  const o = rule.org;
  const suffix = L(" (사내용)", " (custom)");
  return {
    name: copy ? [...rule.name].slice(0, 128 - suffix.length).join("") + suffix : rule.name, desc: rule.desc, type: rule.type, cat: rule.cat,
    sev: (SEVERITIES as readonly string[]).includes(o?.severity ?? "") ? o!.severity as Severity : o ? "HIGH" : "AUTO", kind: o?.credential_kind ?? "custom",
    // 서버는 저장된 고정 인증값을 읽기 응답에 싣지 않는다. 복사·수정 때도 새 입력만 받는다.
    verify: verifyOf(null), expr: rule.patterns[0] ?? "", kw: rule.kw.join(", "),
    scope: [...(o?.scope_sources ?? rule.detector?.scope_sources ?? [])], includePaths: o?.include_globs.join(", ") ?? "", exWords: o ? o.exclude_words.join(", ") : "", exPaths: o ? o.exclude_globs.join(", ") : "",
  };
}

/**
 * 입력을 룰 저장 요청 본문으로
 *
 * 서비스 선택을 유지하면 원본의 다른 서비스 후보도 보존한다.
 *
 * @param form 입력
 * @param source 수정하거나 복사한 원본 룰
 * @returns POST rules · PUT rules/{id} 본문
 */
function bodyOf(form: Form, source: Rule | null, includeVerification = true) {
  return {
    name: form.name.trim(), description: form.desc.trim(), category: form.type, provider_candidates: source?.org && source.cat === form.cat ? source.org.provider_candidates : form.cat === "custom" ? [] : [form.cat],
    severity: form.sev, credential_kind: form.kind === "custom" ? null : form.kind,
    ...(includeVerification ? { verification: specOf(form.verify) } : {}),
    pattern: form.expr.trim(), keywords: rx.splitList(form.kw), scope_sources: form.scope,
    exclude_words: rx.splitList(form.exWords), exclude_globs: rx.splitList(form.exPaths),
    include_globs: source?.org?.include_globs.join(", ") === form.includePaths ? source.org.include_globs : rx.splitList(form.includePaths),
  };
}

// 서버의 룰 거절 문구를 화면 문구로
const RULE_ERRORS: [RegExp, [string, string]][] = [
  [/^name is required/, ["룰 이름을 1~128자로 입력하세요.", "Enter a rule name of 1–128 characters."]],
  [/^(?:RULE_NAME_TAKEN|rule .+ already exists$|already exists)/, ["같은 이름의 룰이 이미 있습니다.", "A rule with that name already exists."]],
  [/^severity must be/, ["등급을 고르세요.", "Choose a level."]],
  [/^credential_kind must be/, ["위험도 유형을 고르세요.", "Choose a risk type."]],
  [/VERIFY_HOST_NOT_ALLOWED/, ["확인 주소의 호스트를 환경 설정 › 회사 서버 주소에 먼저 넣으세요.", "Add the check address host under Settings › Company server addresses first."]],
  [/^verification\.url/, ["확인 주소는 https:// 주소 하나입니다.", "The check address must be one https:// address."]],
  [/^\{key\} must appear exactly once/, ["키를 넣는 칸에 {key}를 한 번 쓰세요.", "Write {key} once where the key goes."]],
  [/^verification\.body needs POST/, ["본문에 넣으려면 요청 방법을 POST로 고르세요.", "Choose POST to send the key in the body."]],
  [/^verification\.body must be JSON/, ["본문 틀은 {key}를 따옴표 안에 둔 JSON입니다.", "The body template is JSON with {key} inside quotes."]],
  [/^verification\.headers/, ["고정 헤더는 5개까지 ‘이름: 값’으로 쓰세요.", "Use up to 5 fixed headers as ‘name: value’."]],
  [/^\{key\} must not be in a fixed header/, ["고정 헤더에는 {key}를 쓰지 마세요.", "Do not put {key} in a fixed header."]],
  [/status code|only one result|at least one status/, ["판정 상태 코드를 100~599 숫자로, 활성·거절됨은 하나 이상, 서로 겹치지 않게 쓰세요.", "Use status codes 100–599, at least one for active and auth failed, with no overlap."]],
  [/^verification\./, ["유효성 확인 칸을 다시 보세요.", "Check the validity check fields."]],
  [/^category must be/, ["유형을 고르세요.", "Choose a type."]],
  [/^keywords must be/, ["키워드는 32개까지, 각 64자 이하로 입력하세요.", "Use up to 32 keywords of 64 characters."]],
  [/must be up to 32 strings/, ["제외 단어와 경로는 32개까지, 각 256자 이하로 입력하세요.", "Use up to 32 excluded words or paths of 256 characters."]],
  [/^scope_sources may only/, ["검사 위치를 다시 고르세요.", "Choose the scan locations again."]],
  [/^pattern is required/, ["정규식을 입력하세요.", "Enter a pattern."]],
  [/RULE_CHANGED/, ["다른 사람이 룰을 수정했습니다. 초안을 복사해 두고 최신 룰을 다시 열어 주세요.", "This rule changed. Copy your draft and reopen the latest rule."]],
  [/regex engine/, ["서버에서 정규식 엔진을 쓸 수 없어 룰을 받지 않습니다.", "The server's regex engine is unavailable, so rules are refused."]],
  [/at most 1000/, ["정규식은 1000자 이하로 쓰세요.", "Keep the pattern to 1000 characters."]],
  [/lookaround/, ["앞뒤 살피기·역참조는 쓸 수 없습니다.", "Lookaround and backreferences are not allowed."]],
  [/does not compile/, ["정규식에 문법 오류가 있습니다.", "The pattern has a syntax error."]],
  [/trivial input|empty string/, ["정규식이 빈 값이나 흔한 문장에도 걸립니다.", "The pattern matches empty or everyday text."]],
];

/** 룰 저장 실패의 문구 (422·409는 표의 문구, 그 밖에는 일반 이유 문구) */
function ruleError(error: unknown, L: Say) {
  if (error instanceof DashboardAPIError && (error.status === 422 || error.status === 409)) {
    const found = RULE_ERRORS.find(([pattern]) => pattern.test(error.message));
    if (found) return L(...found[1]);
  }
  return reasonText(error, L);
}

/**
 * 룰 생성·복사·고치기 창
 *
 * @param mode regex는 직접 쓰기, copy는 기존 룰에서 가져오기
 * @param edit 고칠 조직 룰 (없으면 새 룰)
 * @param realShapes 실제 값처럼 보이는 예시를 알아볼 탐지기 패턴
 * @param onConflict 최신 룰 목록을 다시 읽는 함수
 * @param onSaved 저장한 룰과 새 룰이 생성됐는지 받는 함수
 */
type ValidationResult = { expr: string; error: string | null; unavailable?: unknown };
async function validatePattern(expr: string): Promise<ValidationResult> {
  try {
    await send("rules/new/test", "POST", { rule: { name: "pattern check", pattern: expr }, fixture_id: "NEUTRAL_TEXT" });
    return { expr, error: null };
  } catch (reason) {
    if (reason instanceof DashboardAPIError && reason.status === 422) return { expr, error: reason.message };
    return { expr, error: null, unavailable: reason };
  }
}

function RuleModal({ mode: initialMode, edit, from: initialFrom, all, realShapes, onConflict, onClose, onSaved }: {
  mode: "regex" | "copy"; edit: Rule | null; from: Rule | null; all: Rule[]; realShapes: RegExp[];
  onConflict: () => void; onClose: () => void; onSaved: (rule: OrgRule, created: boolean) => void;
}) {
  const L = useL();
  const toast = useToast();
  const [mode, setMode] = useState(initialMode);
  const [from, setFrom] = useState<Rule | null>(initialFrom);
  const [form, setForm] = useState<Form>(() => formOf(edit ?? initialFrom, Boolean(initialFrom), L));
  const [pick, setPick] = useState("");
  const [sample, setSample] = useState("");
  const [synthetic, setSynthetic] = useState(false);
  const [advanced, setAdvanced] = useState(Boolean(edit));
  const [verifyOpen, setVerifyOpen] = useState(Boolean(edit?.org?.verification || initialFrom?.org?.verification));
  const [verifyMode, setVerifyMode] = useState<"keep" | "edit">(edit?.org?.verification || initialFrom?.org?.verification ? "keep" : "edit");
  const [verdict, setVerdict] = useState<ValidationResult | null>(null);
  const [validationAttempt, setValidationAttempt] = useState(0);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const put = (changes: Partial<Form>) => { setForm(current => ({ ...current, ...changes })); setError(""); };

  // 서버가 패턴만 RE2로 컴파일해 받아들일지 알려 준다
  const expr = form.expr.trim();
  const judgeable = Boolean(expr) && expr.length <= RULE_PATTERN_MAX && !rx.UNSAFE.test(expr);
  useEffect(() => {
    if (!judgeable) return;
    let stale = false;
    const timer = window.setTimeout(() => {
      void validatePattern(expr).then(result => { if (!stale) setVerdict(result); });
    }, VALIDATION_DEBOUNCE_MS);
    return () => { stale = true; window.clearTimeout(timer); };
  }, [expr, judgeable, validationAttempt]);

  const taken = all.some(r => !r.builtin && r.org!.id !== edit?.org?.id && r.name === form.name.trim());
  const unavailable = verdict?.expr === expr && "unavailable" in verdict;
  const checks = rx.ruleChecks(form, taken, verdict?.expr === expr && !unavailable ? { state: "done", error: verdict.error } : { state: judgeable ? "pending" : "idle" }, L);
  const passed = checks.filter(check => check.ok === true);
  const valid = passed.length === checks.length;
  const tree = expr && expr.length <= RULE_PATTERN_MAX ? rx.parse(expr) : null, words = tree ? rx.parts(tree, L) : null;
  const preview = usePreview(expr, sample, form.exWords, form.kw);
  const found = preview.hits;
  const looksReal = !synthetic && Boolean(sample) && realShapes.some(re => { re.lastIndex = 0; return re.test(sample); });

  const save = async () => {
    if (!valid || saving) return;
    setSaving(true);
    try {
      const copySource = !edit && verifyMode === "keep" && from?.org?.verification
        ? { copy_verification_from: from.org.id, copy_verification_revision: from.org.revision } : {};
      const body = { ...bodyOf(form, edit ?? from, verifyMode !== "keep"), ...copySource,
        ...(edit ? { expected_revision: edit.org!.revision } : {}) };
      const result = await send<OrgRule>(edit ? `rules/${edit.org!.id}` : "rules", edit ? "PUT" : "POST", body);
      onSaved(result, !edit);
    } catch (reason) {
      if (reason instanceof DashboardAPIError && reason.status === 409 && /RULE_CHANGED/.test(reason.message)) onConflict();
      setError(ruleError(reason, L));
    }
    finally { setSaving(false); }
  };
  const synth = () => {
    if (expr.length > RULE_PATTERN_MAX || !rx.toJsRe(expr)) { toast(L("정규식을 먼저 고치세요.", "Fix the pattern first.")); return; }
    setSample(rx.synth(expr));
    setSynthetic(true);
  };
  const [copiedPattern, setCopiedPattern] = useState(0);
  const choose = (rule: Rule) => { setCopiedPattern(0); setFrom(rule); setForm(formOf(rule, true, L));
    setVerifyMode(rule.org?.verification ? "keep" : "edit"); setVerifyOpen(Boolean(rule.org?.verification));
    setSample(""); setSynthetic(false); setError(""); };

  const heading = <h2 id="rule-modal-title">{edit ? L("룰 수정", "Edit rule") : L("룰 생성", "New rule")}{edit ? <> <small title={edit.name}>{edit.name}</small></> : null}</h2>;
  const tabs = edit ? null : <div className="mtabs section-tabs" role="tablist" aria-label={L("룰 생성 방법", "Rule creation method")}>
    <button type="button" role="tab" aria-selected={mode === "regex"} data-tip={L("정규식을 직접 써서 새 형식을 찾습니다.", "Write a pattern for a new format.")}
      onClick={() => { setMode("regex"); if (from) { setFrom(null); setForm(formOf(null, false, L)); setVerifyMode("edit"); setVerifyOpen(false); } }}>{L("정규식 직접 입력", "Write a pattern")}</button>
    <button type="button" role="tab" aria-selected={mode === "copy"} data-tip={L("이미 있는 룰을 가져와 사본을 고칩니다. 원본은 그대로 둡니다.", "Copy an existing rule and edit the copy. The original stays as is.")}
      onClick={() => setMode("copy")}>{L("기존 룰 가져오기", "Customize an existing rule")}</button>
  </div>;
  const frame = (content: ReactNode, withSave = true) => <Modal onClose={onClose} labelledBy="rule-modal-title" className="rule-modal">
    <div className="re-head">{heading}{tabs}</div>
    <div className="re-content" key={withSave ? "editor" : "picker"}>{content}</div>
    <div className="modal-foot">
      {withSave && error ? <p className="ig-result bad" role="alert"><Ic name="alert" size={15} />{error}</p> : null}
      <button type="button" className="ghost-btn" onClick={onClose}>{L("취소", "Cancel")}</button>
      {withSave ? <button type="button" className="primary-btn" disabled={!valid || saving} onClick={save}>{edit ? L("변경 저장", "Save changes") : L("룰 생성", "Create rule")}</button> : null}
    </div>
  </Modal>;

  if (mode === "copy" && !from) {
    const needle = pick.trim().toLowerCase();
    const list = all.filter(r => !needle || `${r.name} ${r.id} ${catLabel(r.cat, L)}`.toLowerCase().includes(needle));
    const builtins = all.filter(r => r.builtin).length;
    return frame(<>
      <p className="re-cap">{L(`기본 룰 ${builtins}개와 사내 룰 중에서 고릅니다.`, `Pick from ${builtins} built-in rules and your own.`)}</p>
      <label className="search re-q"><Ic name="search" size={16} /><span className="sr">{L("가져올 룰 검색", "Search rules to copy")}</span>
        <input value={pick} data-autofocus onChange={event => setPick(event.target.value)} placeholder={L("예: GitHub, AWS", "e.g. GitHub, AWS")} /></label>
      <div className="re-pick">
        {list.length ? list.slice(0, 8).map(r => <button type="button" className="re-pick-row" key={r.id} data-tip={r.desc} onClick={() => choose(r)}>
          <CatMark cat={r.builtin ? r.cat : "custom"} size={24} />
          <span className="re-pick-text"><b>{r.name}</b><span className="ig-sub">{r.builtin ? catLabel(r.cat, L) : L("사내", "In-house")} · {L(...TYPE_NAME[r.type])}</span></span>
          <span className="re-pick-go">{L("가져오기", "Use")}<Ic name="right" size={14} /></span>
        </button>) : <div className="re-empty">{L("찾는 룰이 없습니다.", "No rules found.")}</div>}
        {list.length > 8 ? <div className="re-empty">{L(`전체 ${list.length}개 중 8개만 보입니다. 검색어를 더 입력하세요.`, `Showing 8 of ${list.length}. Type more to narrow down.`)}</div> : null}
      </div>
    </>, false);
  }

  const cats = ["custom", ...PINNED];
  if (!cats.includes(form.cat)) cats.push(form.cat);
  const status = !sample ? null
    : preview.state === "pending" ? <span className="ig-sub">{L("예시를 검사하고 있습니다…", "Checking sample…")}</span>
    : preview.state === "timeout" ? <span className="ig-sub">{L("예시 검사가 오래 걸려 중단했습니다. 패턴이나 예시를 줄여 주세요.", "Preview timed out. Simplify the pattern or shorten the sample.")}</span>
    : preview.state === "too-large" ? <span className="ig-sub">{L("패턴은 1,000자, 예시는 64 KiB 이하로 넣어 주세요.", "Use a pattern up to 1,000 characters and a sample up to 64 KiB.")}</span>
    : preview.state === "unavailable" ? <span className="ig-sub">{L("이 브라우저에서 예시 검사를 시작하지 못했습니다.", "Sample preview could not start in this browser.")}</span>
    : found === null ? <span className="ig-sub">{L("정규식을 먼저 고치세요.", "Fix the pattern first.")}</span>
      : (() => {
        const used = found.filter(hit => !hit.skip).length, skipped = found.length - used;
        let at = 0;
        const preview: ReactNode[] = [];
        found.forEach((hit, index) => {
          preview.push(sample.slice(at, hit.start), <mark key={index} className={hit.skip ? "skip" : undefined}>{sample.slice(hit.start, hit.end)}</mark>);
          at = hit.end;
        });
        preview.push(sample.slice(at));
        return <>
          {used ? <span className="ig-result ok"><Ic name="checkCircle" size={15} />{L(`일치 ${used}곳`, `${used} ${used === 1 ? "match" : "matches"}`)}{skipped ? L(` · 제외 단어로 무시 ${skipped}곳`, ` · ${skipped} ignored by excluded words`) : ""}</span>
            : <span className="ig-result none"><Ic name="minusCircle" size={15} />{skipped ? L("모두 제외 단어로 무시", "All ignored by excluded words") : L("일치 없음", "No match")}</span>}
          {found.length ? <pre className="re-preview">{preview}</pre> : null}
        </>;
      })();

  return frame(<>
    {mode === "copy" && from && from.patterns.length > 1 ? <label className="field">
      <span>{L("가져올 패턴", "Pattern to copy")}</span>
      <select value={copiedPattern} onChange={event => {
        const index = Number(event.target.value);
        setCopiedPattern(index);
        put({ expr: from.patterns[index] });
        setSample("");
      }}>
        {from.patterns.map((_, index) => <option key={index} value={index}>{L(`패턴 ${index + 1}`, `Pattern ${index + 1}`)}</option>)}
      </select>
      <small>{L("선택한 패턴 한 개만 저장합니다.", "Only the selected pattern is saved.")}</small>
    </label> : null}
    {from ? <div className="re-from"><Ic name="copy" size={15} /><span>{L("가져온 룰: ", "Based on: ")}<b>{from.name}</b> · {from.builtin ? catLabel(from.cat, L) : L("사내", "In-house")}</span>
      <button type="button" className="link-btn" onClick={() => { setFrom(null); setPick(""); }}>{L("다른 룰 고르기", "Pick another")}</button></div> : null}
    <div className="row2">
      <div className="field"><label htmlFor="re-name">{L("룰 이름", "Rule name")} <InfoTip text={L("128자까지, 다른 룰과 겹치지 않는 이름을 쓰세요.", "Up to 128 characters, unique among rules.")} /></label>
        <input id="re-name" maxLength={128} value={form.name} data-autofocus onChange={event => put({ name: event.target.value })} placeholder={L("예: 사내 결제 게이트웨이 키", "e.g. In-house payment gateway key")} /></div>
      <div className="field"><label htmlFor="re-type">{L("유형", "Type")} <InfoTip text={CATEGORIES.map(c => `${L(...TYPE_NAME[c])}: ${L(...TYPE_ABOUT[c])}`).join(" / ")} /></label>
        <select id="re-type" value={form.type} onChange={event => put({ type: event.target.value as Category })}>
          {CATEGORIES.map(c => <option key={c} value={c}>{L(...TYPE_NAME[c])}</option>)}</select></div>
    </div>
    <div className="field"><label htmlFor="re-desc">{L("설명", "Description")} <InfoTip text={L("무엇을 찾는 룰인지, 걸리면 누구에게 알릴지 적으세요.", "Say what the rule finds and who to tell when it fires.")} /></label>
      <textarea id="re-desc" className="short" rows={3} value={form.desc} onChange={event => put({ desc: event.target.value })}
        placeholder={L("예: 결제팀 게이트웨이 호출용 키. 발견되면 결제팀에 알립니다.", "e.g. Payments gateway key. Notify the payments team when found.")} /></div>
    <div className="row2">
      <div className="field"><label htmlFor="re-cat">{L("서비스", "Service")} <InfoTip text={L("값이 속한 서비스를 고르세요. 사내에서 만든 형식이면 '사내 자체 형식'을 고르세요.", "Choose the service the value belongs to, or 'In-house format' for your own formats.")} /></label>
        <select id="re-cat" value={form.cat} onChange={event => put({ cat: event.target.value })}>{cats.map(c => <option key={c} value={c}>{catLabel(c, L)}</option>)}</select></div>
      <div className="field"><label htmlFor="re-sev">{L("등급", "Level")} <InfoTip text={L("위험도 기준으로: 환경 설정 › 위험도 기준(유효성·노출 위치·권한 범위·유형)으로 매깁니다. 등급을 고르면 그 등급으로 고정합니다.",
        "By risk criteria: rated by Settings › Risk criteria (validity, exposure, permission, type). Pick a level to fix it.")} /></label>
        <select id="re-sev" value={form.sev} onChange={event => put({ sev: event.target.value as Severity })}>
          {SEVERITIES.map(s => <option key={s} value={s}>{severityName(s, L)}</option>)}</select></div>
    </div>
    {form.sev === "AUTO" ? <div className="field"><label htmlFor="re-kind">{L("위험도 유형", "Risk type")} <InfoTip text={L("위험도 요소 ‘자격증명 유형’의 하위 범주입니다. 사내 키는 보통 자체 서비스입니다.", "The ‘credential type’ sub-category used for risk. In-house keys are usually In-house service.")} /></label>
      <select id="re-kind" value={form.kind} onChange={event => put({ kind: event.target.value })}>
        {ruleKinds().map(([id, ko, en]) => <option key={id} value={id}>{L(ko, en)}</option>)}</select></div> : null}
    <div className="field"><label htmlFor="re-expr">{L("정규식", "Pattern")} <InfoTip text={L("RE2 문법을 씁니다. 앞뒤 살피기·역참조는 쓸 수 없습니다. (?P<secret>…)로 값 부분을 표시하면 그 부분만 지문으로 남기고, 표시가 없으면 걸린 부분 전체를 값으로 봅니다.", "Uses RE2 syntax, so no lookaround or backreferences. Mark the value with (?P<secret>…) to fingerprint only that part; otherwise the whole match is the value.")} /></label>
      <textarea id="re-expr" className="mono short" rows={3} spellCheck={false} value={form.expr} onChange={event => put({ expr: event.target.value })} placeholder="(?P<secret>demo_[A-Za-z0-9]{32})" /></div>
    <div className="re-live">
      {tree && words ? <div className="re-read">
        <b>{words.value || "—"}</b>
        {words.label ? <div className="ig-sub">{L("앞에 오는 이름: ", "Preceded by: ")}{words.label}</div> : null}
        <div className="rx"><Chips alts={tree} /></div>
      </div> : null}
      {unavailable ? <ErrorLine onRetry={() => { setVerdict(null); setValidationAttempt(attempt => attempt + 1); }}>{L("문법 검사를 마치지 못했습니다.", "Pattern check could not finish.")} {reasonText(verdict.unavailable, L)}</ErrorLine> : null}
      {checks.some(check => check.ok !== true) ? <ul className="re-checks" aria-live="polite">
        {checks.filter(check => check.ok !== true).map(check => <li key={check.label} className={check.ok === false ? "bad" : "na"}>
          <Ic name={check.ok === false ? "xCircle" : "minusCircle"} size={15} />
          <span>{check.label}{check.why && check.ok === false ? <span className="why">{check.why}</span> : null}</span>
        </li>)}
      </ul> : null}
      {passed.length ? <details className="re-passed">
        <summary><Ic name="checkCircle" size={15} />{L("검사 통과", "Checks passed")} <b className="num">{passed.length}/{checks.length}</b><Ic name="down" size={14} /></summary>
        <ul className="re-checks">{passed.map(check => <li key={check.label} className="ok">
          <Ic name="checkCircle" size={15} /><span>{check.label}</span>
        </li>)}</ul>
      </details> : null}
    </div>
    <div className="field"><label htmlFor="re-sample">{L("예시 문장으로 시험", "Test with a sample")} <InfoTip text={L("실제 값 대신 가짜 값을 쓰세요. '합성 예시 넣기'는 정규식에서 가짜 값을 만들어 줍니다. 예시 문장은 저장하지 않습니다.", "Use fake values instead of real ones. 'Insert synthetic sample' builds a fake value from the pattern. Samples are never saved.")} /></label>
      <textarea id="re-sample" className="mono short" rows={3} spellCheck={false} value={sample} onChange={event => { setSample(event.target.value); setSynthetic(false); }}
        placeholder={L("예: PAYMENT_KEY = (가짜 값)", "e.g. PAYMENT_KEY = (fake value)")} />
      <div className="re-test-bar">
        <button type="button" className="ghost-btn" onClick={synth}>
          <Ic name="wand" size={15} />{L("합성 예시 넣기", "Insert synthetic sample")}</button>
        <div className="re-test" aria-live="polite">
          {looksReal ? <span className="ig-result bad"><Ic name="alert" size={15} />{L("실제 값으로 보입니다. 가짜 값으로 시험하세요.", "This looks like a real value. Test with fake values.")}</span> : null}
          {status}
        </div>
      </div></div>
    <button type="button" className="re-adv-toggle" aria-expanded={advanced} onClick={() => setAdvanced(value => !value)}>
      <Ic name={advanced ? "up" : "down"} size={15} />{L("고급 설정", "Advanced")}</button>
    {advanced ? <div className="re-adv">
      <div className="field"><label htmlFor="re-kw">{L("키워드", "Keywords")} <InfoTip text={L("파일에 이 단어 중 하나가 있을 때만 정규식을 돌립니다. 쉼표로 구분, 최대 32개.", "The pattern only runs on files containing one of these words. Comma-separated, up to 32.")} /></label>
        <input id="re-kw" value={form.kw} onChange={event => put({ kw: event.target.value })} placeholder="demo_pay_, dpl_" /></div>
      <div className="field"><span className="lbl">{L("검사 위치", "Scan locations")} <InfoTip text={L("고른 곳에서만 이 룰을 씁니다. 하나도 고르지 않으면 연결된 모든 위치를 검사합니다.", "Use this rule only in the chosen places. Choose none to scan every connected location.")} /></span>
        <div className="re-scope">{SCOPES.map(type => {
          const on = form.scope.includes(type);
          return <button type="button" role="checkbox" aria-checked={on} key={type} onClick={() => put({ scope: on ? form.scope.filter(s => s !== type) : [...form.scope, type] })}>
            <Logo id={type} size={18} />{scopeName(type)}</button>;
        })}</div></div>
      <div className="field"><label htmlFor="re-incp">{L("검사 경로", "Included paths")}</label>
        <input id="re-incp" value={form.includePaths} onChange={event => put({ includePaths: event.target.value })} placeholder="src/**, config/**" /></div>
      <div className="row2">
        <div className="field"><label htmlFor="re-exw">{L("제외 단어", "Excluded words")} <InfoTip text={L("같은 줄에 이 단어가 있으면 무시합니다. 예: example, test, dummy", "Ignored when the same line has one of these words. e.g. example, test, dummy")} /></label>
          <input id="re-exw" value={form.exWords} onChange={event => put({ exWords: event.target.value })} placeholder="example, dummy" /></div>
        <div className="field"><label htmlFor="re-exp">{L("제외 경로", "Excluded paths")} <InfoTip text={L("이 경로 패턴에 맞는 파일은 검사하지 않습니다. 예: **/test/**, *.md", "Files matching these path patterns are skipped. e.g. **/test/**, *.md")} /></label>
          <input id="re-exp" value={form.exPaths} onChange={event => put({ exPaths: event.target.value })} placeholder="**/test/**, *.md" /></div>
      </div>
    </div> : null}
    <button type="button" className="re-adv-toggle" aria-expanded={verifyOpen} onClick={() => setVerifyOpen(value => !value)}>
      <Ic name={verifyOpen ? "up" : "down"} size={15} />{L("유효성 확인(선택)", "Validity check (optional)")} <span className="ig-sub">{verifyMode === "keep" || form.verify.on
        ? L("등록함 · 회사 서버로 보내 확인", "Registered · checked against a company server") : L("등록 안 함 · 탐지 룰 화면에 ‘미지원’", "Not registered · shown as ‘Not supported’")}</span></button>
    {verifyOpen ? verifyMode === "keep" ? <div className="re-verify re-keep">
      <p className="ig-sub">{edit
        ? L("저장된 고정 인증값은 다시 표시하지 않습니다. 다른 항목을 저장해도 기존 확인 요청은 유지됩니다.",
          "Stored fixed credentials are hidden. Saving other fields keeps the existing check request.")
        : L("원본 룰의 확인 요청을 서버 안에서 복사합니다. 고정 인증값은 화면에 표시되지 않습니다.",
          "The server copies the original rule's check request. Fixed credentials are never shown here.")}</p>
      <button type="button" className="ghost-btn" onClick={() => { setVerifyMode("edit"); put({ verify: { ...verifyOf(null), on: true } }); }}>
        {L("확인 요청 새로 입력", "Replace check request")}</button>
      <button type="button" className="ghost-btn re-remove" onClick={() => { setVerifyMode("edit"); put({ verify: verifyOf(null) }); }}>
        {L("확인 요청 제거", "Remove check request")}</button>
    </div> : <VerifyRequestFields value={form.verify} onChange={change => put({ verify: { ...form.verify, ...change } })} /> : null}
  </>);
}

/** 조직 룰 삭제 확인 창 (이미 찾은 탐지 결과와 이력은 남는다) */
function DeleteModal({ rule, onConflict, onClose, onDeleted }: { rule: Rule; onConflict: () => void; onClose: () => void; onDeleted: () => void }) {
  const L = useL();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [changed, setChanged] = useState(false);
  const remove = async () => {
    setBusy(true);
    try {
      await send(`rules/${rule.org!.id}?expected_revision=${rule.org!.revision}`, "DELETE");
      onDeleted();
    } catch (reason) {
      if (reason instanceof DashboardAPIError && reason.status === 409 && /RULE_CHANGED/.test(reason.message)) {
        setChanged(true);
        onConflict();
        setError(L("룰이 변경되었습니다. 창을 닫고 최신 룰을 확인한 후 다시 시도하세요.", "The rule changed. Close this dialog and review the latest version before deleting."));
      } else setError(reasonText(reason, L));
      setBusy(false);
    }
  };
  return <Modal onClose={onClose} labelledBy="rule-del-title" size="narrow" dismissable={!busy}>
    <h2 id="rule-del-title">{L("룰 삭제", "Delete rule")} <small>{rule.name}</small></h2>
    <p className="re-cap">{L("삭제하면 다음 검사부터 이 룰을 쓰지 않고, 이미 찾은 결과는 남습니다. 잠시 멈추려면 끄세요.", "Deleting stops this rule from the next scan; existing findings are kept. To pause it, turn it off.")}</p>
    {error ? <p className="ig-result bad" role="alert"><Ic name="alert" size={15} />{error}</p> : null}
    <div className="modal-foot">
      <button type="button" className="ghost-btn" onClick={onClose}>{L("취소", "Cancel")}</button>
      <button type="button" className="danger-btn" disabled={busy || changed} onClick={remove}><Ic name="trash" size={16} />{L("삭제", "Delete")}</button>
    </div>
  </Modal>;
}

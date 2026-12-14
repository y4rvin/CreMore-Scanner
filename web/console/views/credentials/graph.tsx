"use client";

/* 관계 그림: 값이 적힌 곳(노출 경로), 값으로 닿을 수 있는 곳(권한 범위).
 * 칸 노드와 둥근 직각선으로 그리고, 선의 색이 뜻(관계·노출·위험)이며 점선은 확인할 수 없는 관계만 뜻한다(관계 없음·위험 없음의
 * 표시로 쓰지 않는다). 선 하나의 설명은 확인한 사실로 쓴다.
 * 그리는 것은 화면이 이미 읽은 그 객체의 데이터뿐이다 — 크게 보기도 같은 데이터라 더 보이는 이웃 객체가 없다. */

import { Fragment, type KeyboardEvent, useEffect, useId, useLayoutEffect, useRef, useState, useSyncExternalStore } from "react";

import { useLocale } from "@/components/locale";
import { useApi } from "@/console/data";
import { GRAPH_MOTION_STORAGE_KEY } from "@/lib/client-config";
import { Ic, type IconName } from "@/console/icons";
import { typeLabel, visLabel } from "@/console/labels";
import { issuerName, markOf, placeName, serviceName } from "@/console/logos";
import { exposureCaption, exposureName, locationWords } from "@/console/slack-presentation";
import { awsPermissionEvidence, type CredentialRecord, locationCount, revoked } from "@/console/records";
import { fmtDay, groupNum } from "@/console/text";
import { cls, type Risk, riskLabel, verifyLabel } from "@/console/ui";
import { useL } from "@/console/use-language";
import { accessBasis, cleanupKind, inHistory, locKind } from "@/console/views/credentials/risk";
import { focusCenter, FOCUS_ZOOM } from "@/console/views/credentials/graph-focus";
import { reachedOrganizations } from "@/console/views/credentials/reach-orgs";
import { type Catalog, CATALOG_PATH } from "@/console/views/integrations/model";

/** 노출 대상이 공개(ext — 누구나 봄)인지 비공개(int — 조직 공유·그룹 내부·비공개). 꼬리표 글은 "공개"·"비공개"("외부"·"내부"보다 직관적) */
type Reach = "ext" | "int";
/** 관계 그림의 노드(크게 보기의 상세 칸·표도 같은 것을 쓴다) */
/** count는 노드 하나가 묶은 수(그림에 없는 위치 N곳, 접근 관련 주체 N) — 새 구성의 분류 카드 개수에 쓴다 */
type GraphNode = { id: string; label: string; shortLabel?: string; sub?: string; path?: string; line?: number | null; logo?: string; icon?: IconName; main?: boolean; unknown?: boolean; tone?: "bad" | "warn" | null; tip: string; reach?: Reach; count?: number };
type Edge = [string, string, boolean?];
/** 열로 놓을 노드와 선. 선의 셋째 값이 참이면 확인할 수 없는 연결(점선) */
type Graph = { cols: GraphNode[][]; edges: Edge[] };
type Say = (ko: string, en: string) => string;
/** 새 구성 그림의 보기: 자격증명의 노출 경로·권한 범위 */
type GraphView = "exposure" | "access";

const reachOf = (visibility: string): Reach | undefined => visibility === "public" ? "ext" : ["org", "internal", "private"].includes(visibility) ? "int" : undefined;
const reachWord = (reach: Reach, L: Say) => reach === "ext" ? L("공개", "Public") : L("비공개", "Private");

/**
 * 발급 목록 기능이 없는 서비스(찾은 키 확인으로만 생긴 X 등)인지 — "발급 목록을 연결하지 않아"는 연결할 목록이 있을 때만 맞는 말이다
 * 카탈로그를 읽기 전·읽지 못하면 false이며, 연결 여부를 단정하지 않는 안내를 쓴다.
 *
 * @param provider 자격증명의 발급 서비스 ID
 */
export function useNoInventory(provider: string): boolean {
  const catalog = useApi<Catalog>(CATALOG_PATH);
  return Boolean(catalog.data && !catalog.data.providers.some(d => d.provider === provider && d.purposes.inventory));
}

/**
 * 확인 불가 노드의 사유(풍선·설명 칸): 유효성 확인 결과 한 문장과 발급 목록 한 문장. short는 노드 보조 줄에 들어가는 짧은 말
 * — "미확인"만 있고 왜 모르는지 없었다
 *
 * @param what owner 소유 계정, perm 권한, target 접근 대상
 * @param noInventory 발급 목록 기능이 없는 서비스인지(useNoInventory)
 */
function whyUnknown(c: CredentialRecord, what: "owner" | "perm" | "target", L: Say, noInventory: boolean) {
  const state = c.verification.state;
  const subject = { owner: L("소유 계정", "the owning account"), perm: L("권한", "permissions"), target: L("접근 대상", "targets") }[what];
  const check = state === "unknown" ? L(`유효성 확인을 하지 않아 ${subject}을 알 수 없습니다.`, `Not verified with the issuer, so ${subject} cannot be known.`)
    : ["revoked", "inactive", "failed", "expired"].includes(state) ? L(`발급 서비스가 이 값을 거부해 ${subject}을 물을 수 없었습니다.`, `The issuer rejected this value, so ${subject} could not be checked.`)
      : { owner: L("유효성 확인 응답에 소유 계정이 없었습니다.", "The verification response named no owning account."),
        perm: L("유효성 확인 응답에 권한 정보가 없었습니다.", "The verification response carried no permissions."),
        target: L("유효성 확인으로는 닿는 조직·자원을 알 수 없습니다.", "Verification does not show reachable organizations or resources.") }[what];
  const list = noInventory ? L("발급 목록을 제공하지 않는 서비스입니다.", "This service offers no issuance inventory.")
    : !c.issued ? L("발급 목록과 이어진 항목이 없습니다.", "No issuance inventory entry is linked.")
      : { owner: L("발급 목록에도 소유 계정이 없습니다.", "The inventory names no owning account either."),
        perm: L("발급 목록에도 권한 정보가 없습니다.", "The inventory carries no permissions either."),
        target: L("발급 목록에도 접근 대상 정보가 없습니다.", "The inventory shows no targets either.") }[what];
  const short = state === "unknown" ? L("유효성 확인 안 함", "Not verified") : noInventory ? L("발급 목록 없는 서비스", "No inventory feature")
    : !c.issued ? L("발급 목록 연결 없음", "No inventory link") : L("발급 목록에 정보 없음", "Not in inventory");
  return { tip: `${check} ${list}`, short };
}

/**
 * 자격증명 하나의 관계: 노출 경로는 발급 서비스·소유 계정 → 자격증명 → 위치 → 파일·접근 주체,
 * 권한 범위는 자격증명 → 발급 서비스 → 권한 → 접근 대상
 *
 * @param view exposure는 노출 경로, access는 권한 범위
 * @param name 자격증명 이름(가운데 노드)
 * @param noInventory 발급 목록 기능이 없는 서비스인지(확인 불가 사유 — useNoInventory)
 */
export function graphData(c: CredentialRecord, view: "exposure" | "access", L: Say, name: string, noInventory = false): Graph {
  const cols: GraphNode[][] = [[], [], [], []], edges: Edge[] = [];
  const node = (col: number, n: GraphNode) => { cols[col].push(n); return n.id; };
  // 이름이 곧 유형이면 부제가 같은 글자로 겹치므로 그때는 가린 식별자
  const cred: GraphNode = { id: "cred", label: name, sub: name === typeLabel(c.credential_type, L) ? c.hint ?? "" : typeLabel(c.credential_type, L), logo: c.provider, main: true,
    tone: c.risk === "critical" || c.risk === "high" ? "bad" : null, tip: [name, c.hint].filter(Boolean).join(" · ") };
  if (view === "exposure") {
    node(0, c.issuer ? { id: "iss", label: c.issuer.name, sub: c.issuer.role === "IAM_USER" ? L("소유 계정 · IAM 사용자", "Owning account · IAM user") : L("소유 계정", "Owning account"), icon: "user",
      tip: `${L("소유 계정", "Owning account")} · ${L("근거: ", "basis: ")}${serviceName(c.issuer.basis, c.issuer.basis)}` }
      : (why => ({ id: "iss", label: L("소유 계정 확인 불가", "Owner unverifiable"), shortLabel: L("소유자 확인 불가", "Owner unverifiable"), sub: why.short, icon: "userQ", unknown: true, tip: why.tip }))(whyUnknown(c, "owner", L, noInventory)));
    node(0, { id: "svc", label: issuerName(c.provider, L), sub: L("발급 서비스", "Issuer"), logo: c.provider, tip: L("발급 서비스", "Issuer") });
    node(1, cred);
    edges.push(["iss", "cred"], ["svc", "cred"]);
    const seen = new Set<string>(), live = c.exposures.filter(e => e.current);
    live.forEach((e, index) => {
      const place = e.source_type, key = `loc:${place}:${e.resource_name}`;
      if (!seen.has(key)) {
        seen.add(key);
        // 한 위치의 노출 중 하나라도 공개면 공개, 모두 확인된 비공개 계열(조직 공유·그룹 내부·비공개)이면 비공개
        const here = live.filter(x => x.source_type === place && x.resource_name === e.resource_name).map(x => reachOf(x.visibility));
        const reach = here.includes("ext") ? "ext" as const : here.includes("int") ? "int" as const : undefined;
        // 앞부분이 같은 저장소가 많아 잘리면 구분이 안 되므로 저장소 이름을 앞에, 조직·서비스는 부제로
        const full = exposureName(e, L), cut = full.lastIndexOf("/");
        node(2, { id: key, label: cut > 0 ? full.slice(cut + 1) : full, sub: cut > 0 ? `${full.slice(0, cut)} · ${placeName(place, L)}` : placeName(place, L), logo: place, reach,
          tone: reach === "ext" ? "bad" : null, tip: `${placeName(place, L)} · ${full}${reach ? ` · ${reachWord(reach, L)}` : ""}` });
        edges.push(["cred", key]);
      }
      // 종류는 정리 안내와 같은 cleanupKind(올린 배포물 upload, Actions 로그·산출물 actions), 이름·경로·풍선은 상세 표와 같은
      // locationWords — Jenkins "41/console"이 "console"로, 올린 배포물이 버킷 아이콘으로 보였다
      const kind = cleanupKind(e), file = `file:${index}`, line = e.line ? `:${e.line}` : "", words = locationWords(e, L);
      const fileName = (words ?? e.location).split("/").pop()?.trim() || e.location;
      // 메시지 노드: 작성자를 모르면(Teams는 작성자를 저장하지 않는다) "메시지"만 — " · —"가 뜻 없이 자리를 차지했다
      node(3, { id: file, label: kind === "chat" ? (e.slack?.author_name || e.author ? L(`메시지 · ${e.slack?.author_name || e.author}`, `Message · ${e.slack?.author_name || e.author}`) : L("메시지", "Message"))
        : `${fileName}${line}`, sub: visLabel(e.visibility, L), reach: reachOf(e.visibility),
        // 위치 안의 경로(주소 원문인 Notion 페이지·메시지는 이름만): 새 구성 그림의 위치 노드 보조 줄
        path: kind === "chat" ? undefined : /^https?:\/\//i.test(e.location) ? fileName : words ?? e.location,
        line: kind === "chat" ? undefined : e.line,
        icon: kind === "chat" ? "comment" : kind === "doc" ? "page" : kind === "git" || kind === "svn" ? "git" : kind === "build" || kind === "actions" ? "server" : kind === "upload" ? "upload" : "bucket",
        // 색도 꼬리표처럼 공개·비공개 둘 — 조직 전체 공유만 주황이면 비공개 사이에 다른 등급처럼 보였다
        tone: e.visibility === "public" ? "bad" : null,
        tip: `${words ? `${e.resource_name} · ${words}` : exposureCaption(e, L)}${e.line ? L(` · ${e.line}번째 줄`, ` · line ${e.line}`) : ""} · ${visLabel(e.visibility, L)}${inHistory(e) ? L(" · 이력 잔존", " · kept in history") : ""}` });
      edges.push([key, file]);
    });
    const omitted = locationCount(c) - live.length;
    if (omitted > 0) {
      const label = L(`그림에 없는 위치 ${groupNum(omitted)}곳`, `${groupNum(omitted)} locations omitted`);
      const hint = L("개요에서 노출 위치 확인", "See exposure locations in Overview");
      node(3, { id: "loc-summary", label, sub: hint, icon: "list", tip: `${label}. ${hint}`, count: omitted });
      edges.push(["cred", "loc-summary"]);
    }
    // 코드 호스트가 나열한, 노출된 저장소를 읽을 수 있는 주체
    const read = c.access ? c.exposures.find(e => e.current && e.resource_name === c.access!.repository) : undefined;
    if (c.access && read) {
      const count = `${c.access.count}${c.access.truncated ? "+" : ""}`;
      node(3, { id: "ppl", label: L(`${count}개 접근 관련 주체`, `${count} access-related principals`), sub: L("접근 관련 관측", "Access observations"), icon: "users",
        tip: `${c.access.repository} · ${accessBasis(c.access.basis, L)}`, count: c.access.count });
      edges.push([`loc:${read.source_type}:${read.resource_name}`, "ppl"]);
    }
    if (!live.length && !omitted) {
      // 관계가 없다는 표시는 선 없는 노드다(점선은 확인할 수 없는 관계만 뜻한다). 검사하지 않은 곳의 노출이 없다는 뜻은 아니다
      node(2, { id: "none", label: L("노출 관측 없음", "Not observed"), sub: L("검사 범위 안", "Within scan coverage"), icon: "checkCircle", tip: L("연결해 검사한 위치에서는 발견되지 않았습니다.", "Not found in the connected locations that were scanned.") });
    }
  } else {
    const iam = awsPermissionEvidence(c);
    const known = !!(c.scopes?.length || iam.policyObserved || iam.simulationObserved);
    node(0, cred);
    node(1, { id: "svc", label: issuerName(c.provider, L), sub: L("발급 서비스", "Issuer"), logo: c.provider, tip: L("발급 서비스", "Issuer") });
    edges.push(["cred", "svc"]);
    if (!known && ["revoked", "inactive", "failed", "expired"].includes(c.verification.state)) {
      // 확인할 때 발급 서비스가 받지 않은 값: 권한·접근 대상을 미확인으로 두지 않는다(그때 닿는 곳이 없었다). 선 없는 안내 노드
      node(2, { id: "dead", label: verifyLabel(c.verification.state, L), sub: L("접근 대상 없음", "Nothing reachable"), icon: "lock",
        tip: L("유효성 확인 때 발급 서비스가 이 값을 거부했습니다.", "The issuer rejected this value when verified.") });
      return { cols, edges };
    }
    if (c.scopes?.length) {
      c.scopes.forEach((scope, index) => {
        node(2, { id: `sc${index}`, label: scope.name, sub: scope.write ? L("쓰기 가능", "Can write") : scope.write === false ? L("읽기", "Read") : L("권한", "Permission"),
          icon: scope.write ? "pencil" : "book", tone: scope.write && !revoked(c) ? (c.verification.state === "active" ? "bad" : "warn") : null, tip: scope.name });
        edges.push(["svc", `sc${index}`]);
      });
    } else if (iam.policyObserved || iam.simulationObserved) {
      const entries = [
        ...iam.policies.map(name => ({ name, sub: L("IAM 정책", "IAM policy") })),
        ...iam.actions.map(action => ({ name: action.action, sub: L("시뮬레이션 · 잠재 권한", "Simulated · potential") })),
      ];
      const note = L("수집한 정책·시뮬레이션 근거 · 실제 접근 권한 미평가", "Collected policies and simulations · effective access not evaluated");
      const shown = entries.length ? entries.slice(0, 5) : [{ name: L("권한 조회 완료", "Permissions checked"), sub: L("허용 근거 없음", "No grants observed") }];
      shown.forEach((entry, index) => {
        node(2, { id: `sc${index}`, label: entry.name, sub: iam.historical ? L("과거 관측", "Historical") : iam.partial ? L("부분 수집", "Partial collection") : entry.sub,
          icon: "book", tip: `${entry.name} · ${note}` });
        edges.push(["svc", `sc${index}`]);
      });
      if (entries.length > shown.length) node(2, { id: "more", label: L(`외 ${entries.length - shown.length}개`, `${entries.length - shown.length} more`),
        sub: L("아래 권한 카드에서 확인", "See permissions below"), icon: "info", tip: entries.slice(shown.length).map(e => e.name).join(", "), count: entries.length - shown.length });
    } else {
      const why = whyUnknown(c, "perm", L, noInventory);
      node(2, { id: "sc", label: L("권한 확인 불가", "Permissions unverifiable"), sub: why.short, icon: "lock", unknown: true, tip: why.tip });
      edges.push(["svc", "sc", true]);
    }
    const orgs = reachedOrganizations(c, L);
    orgs.forEach((org, index) => {
      node(3, { id: `org${index}`, label: org.name, sub: `${L("조직", "Organization")} · ${org.basis}`, icon: "building", tip: `${org.name} · ${org.basis}` });
      edges.push([known ? "sc0" : "sc", `org${index}`]);
    });
    if (!orgs.length) {
      const why = whyUnknown(c, "target", L, noInventory);
      node(3, { id: "rsx", label: L("접근 대상 확인 불가", "Targets unverifiable"), shortLabel: L("대상 확인 불가", "Targets unverifiable"), sub: why.short, icon: "userQ", unknown: true, tip: why.tip });
      edges.push([known ? "sc0" : "sc", "rsx", true]);
    }
  }
  return { cols, edges };
}

/* ---------- 선의 뜻 ---------- */

/** 선의 뜻: 관계(기본) · 노출(값이 적힌 곳으로) · 위험(공개 노출·쓸 수 있는 권한) */
type EdgeTone = "base" | "risk" | "crit";
const EDGE_TONES: EdgeTone[] = ["base", "risk", "crit"];

/**
 * 선의 뜻(도착 노드로 정한다)
 *
 * @returns 값이 적힌 곳·파일·접근 주체로 가면 노출(위험 표시면 위험), 위험한 권한이면 위험, 그 밖은 관계
 */
export function edgeTone(to: GraphNode | undefined): EdgeTone {
  if (!to) return "base";
  // 그림에 다 못 그린 위치 묶음(loc-summary)도 노출이다 — 혼자 관계(파랑) 선이었다
  const exposed = to.id.startsWith("loc:") || to.id === "loc-summary" || to.id.startsWith("file:") || to.id === "ppl";
  if (to.tone === "bad" && (exposed || to.id.startsWith("sc"))) return "crit";
  if (exposed || (to.id.startsWith("sc") && to.tone === "warn")) return "risk";
  return "base";
}

/**
 * 선의 뜻 이름(선 풍선·범례·표)
 *
 * @param tone 선의 뜻
 * @param dashed 확인할 수 없는 관계인지(점선)
 * @param L 언어 선택 함수
 * @returns 이름
 */
export function edgeWord(tone: EdgeTone, dashed: boolean | undefined, L: Say) {
  if (dashed) return L("확인 불가 관계", "Unverifiable link");
  return { base: L("관계", "Link"), risk: L("노출", "Exposure"), crit: L("위험", "Risk") }[tone];
}

/** 범례 풍선: 점선이 뜻하는 것과 뜻하지 않는 것 */
const legendTip = (tone: string, L: Say) => tone === "dash" ? L("확인할 수 없는 관계만 점선입니다. 사유는 점선 끝 노드에 마우스를 올리면 보입니다. 관계 없음·위험 없음·볼 권한 없음은 점선으로 그리지 않습니다.",
  "Only unverifiable links are dashed; hover the node at the end for the reason. No link, no risk or no access to see are not drawn as dashed lines.") : undefined;

/** 상세 창과 크게 보기에서 실제 SVG 폭을 한 번씩만 관찰한다. 높이는 그릴 항목 수로 결정한다. */
function useGraphWidth(big: boolean) {
  const ref = useRef<SVGSVGElement>(null);
  const [width, setWidth] = useState(big ? 1100 : 714);
  useLayoutEffect(() => {
    const svg = ref.current;
    if (!svg) return;
    const measure = () => { if (svg.clientWidth > 0) setWidth(svg.clientWidth); };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(svg);
    return () => observer.disconnect();
  }, []);
  return [ref, width] as const;
}

/** 화살촉 길이와 반폭. 선은 화살촉 밑변에서 끝나 둘이 겹치지 않는다 */
const HEAD = 9, HEAD_HALF = 4;
const r2 = (value: number) => Math.round(value * 100) / 100;
/** 화살촉 삼각형의 꼭짓점(x·y는 끝, ux·uy는 선 방향 단위 벡터) */
function headPoints(x: number, y: number, ux: number, uy: number) {
  const bx = x - ux * HEAD, by = y - uy * HEAD, px = -uy * HEAD_HALF, py = ux * HEAD_HALF;
  return `${r2(x)},${r2(y)} ${r2(bx + px)},${r2(by + py)} ${r2(bx - px)},${r2(by - py)}`;
}

/** 선의 뜻 범례 */
export function EdgeLegend({ compact }: { compact?: boolean }) {
  const L = useL();
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const rows: [string, string][] = [...EDGE_TONES.map(tone => [tone, edgeWord(tone, false, L)] as [string, string]), ["dash", edgeWord("base", true, L)]];
  return <div className={cls("rg-legend", compact && "compact")} aria-label={L("선의 뜻", "Line meanings")}>
    {rows.map(([tone, word]) => {
      const gid = `lg${uid}${tone}`, start = 1, end = 31 - HEAD;
      return <span key={tone} data-tip={legendTip(tone, L)}><svg width="32" height="10" aria-hidden="true" className={cls("g-link", tone === "dash" && "dash")} data-tone={tone === "dash" ? "base" : tone}>
        <defs><linearGradient id={gid} gradientUnits="userSpaceOnUse" x1={start} y1="5" x2={end} y2="5"><stop offset="0" className="g-stop-from" /><stop offset="1" className="g-stop-to" /></linearGradient></defs>
        <path className="g-edge" d={`M${start} 5H${end}`} style={{ stroke: `url(#${gid})` }} />
        <polygon className="g-head" points={headPoints(31, 5, 1, 0)} /></svg>{word}</span>;
    })}
  </div>;
}

/* ---------- 흐르는 빛 켜기·끄기(기기별, 모든 관계 그림 공통). 저장한 값이 없으면 기기의 움직임 줄이기 설정을 따른다 ---------- */

const motionListeners = new Set<() => void>();
function readMotion(): boolean {
  try {
    const saved = window.localStorage.getItem(GRAPH_MOTION_STORAGE_KEY);
    if (saved) return saved === "on";
  } catch { /* 저장소를 못 읽으면 기본값 */ }
  return !window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
}
function subscribeMotion(listener: () => void) {
  motionListeners.add(listener);
  window.addEventListener("storage", listener);
  return () => { motionListeners.delete(listener); window.removeEventListener("storage", listener); };
}

/** 흐르는 빛 설정을 읽고 화면에 적용한다(꺼지면 <html data-graph-still>) @returns [켜짐, 바꾸기] */
function useGraphMotion(): [boolean, (on: boolean) => void] {
  const on = useSyncExternalStore(subscribeMotion, readMotion, () => true);
  useEffect(() => { document.documentElement.toggleAttribute("data-graph-still", !on); }, [on]);
  const set = (next: boolean) => {
    try { window.localStorage.setItem(GRAPH_MOTION_STORAGE_KEY, next ? "on" : "off"); } catch { /* 저장하지 못해도 이번 화면에는 적용된다 */ }
    motionListeners.forEach(listener => listener());
  };
  return [on, set];
}

/** 흐르는 빛 켜기·끄기 단추 */
export function MotionToggle() {
  const L = useL();
  const [motion, setMotion] = useGraphMotion();
  return <button type="button" className="ghost-btn rg-opt rg-motion" aria-pressed={motion} onClick={() => setMotion(!motion)}
    data-tip={motion ? L("애니메이션 끄기", "Turn off animation") : L("애니메이션 켜기", "Turn on animation")}>
    <Ic name="activity" size={15} />{L("애니메이션", "Animation")}</button>;
}

/* ---------- 전기 물결(흐르는 빛 대신): 빛 조각이 관계 방향을 따라 단계마다 한꺼번에 흐르고, 닿은 노드 테두리가 잠깐 빛난다 ---------- */

/** 단계 하나의 길이와 한 바퀴 끝의 쉼(초) */
const WAVE_STEP = 0.78, WAVE_REST = 0.75;
const k3 = (value: number) => Math.round(value * 1000) / 1000;

/**
 * 물결 단계의 때(한 바퀴에 대한 비율)
 *
 * @param phase 단계(0부터) — 선의 단계는 출발 노드의 단계
 * @param phases 단계 수
 * @returns cycle 한 바퀴(초), t0 빛 조각이 출발하는 때, t1 도착하는 때
 */
function waveTiming(phase: number, phases: number) {
  const cycle = Math.max(1, phases) * WAVE_STEP + WAVE_REST;
  return { cycle, t0: k3(phase * WAVE_STEP / cycle), t1: Math.min(0.999, k3(((phase + 1) * WAVE_STEP + 0.06) / cycle)) };
}

/**
 * 노드의 물결 단계: 들어오는 선을 거슬러 가장 먼 출발 노드에서 몇 번째인지(출발 노드는 0)
 *
 * @param ids 노드 id
 * @param edges [출발, 도착] 선
 */
function waveLevels(ids: string[], edges: [string, string, boolean?][]) {
  const level: Record<string, number> = Object.fromEntries(ids.map(id => [id, 0]));
  for (let round = 0; round < ids.length; round++) for (const [a, b] of edges) if (a in level && b in level && level[b] < level[a] + 1) level[b] = level[a] + 1;
  return level;
}

/** 빛 조각 겹: [길이 비율, 굵기, 불투명도, 이름] — 가운데(core)가 짧고 밝아 양끝이 옅어진다 */
const PULSE: [number, number, number, string][] = [[1.15, 5, .16, "halo"], [.85, 1.6, .55, "mid"], [.42, 2.3, 1, "core"]];

/**
 * 선 위 빛 조각 하나(SMIL). 길이는 pathLength 100 기준이라 선 길이로 조각 길이를 맞춘다
 *
 * @param d 선 경로, length 선의 대략 길이(px), stop 멈출 자리(1이면 선 끝)
 */
function Wave({ d, length, phase, phases, stop = 1 }: { d: string; length: number; phase: number; phases: number; stop?: number }) {
  const { cycle, t0, t1 } = waveTiming(phase, phases), dur = `${r2(cycle)}s`;
  const main = Math.max(26, Math.min(96, length * 0.24)) / Math.max(1, length) * 100, max = main * PULSE[0][0];
  const end = stop >= 1 ? 100 + max / 2 + 2 : 100 * stop;
  return <g className="g-wave"><g opacity="0">
    {PULSE.map(([k, width, opacity, name]) => {
      const len = r2(main * k), o0 = r2(len / 2 + max / 2 + 2), o1 = r2(len / 2 - end);
      return <path key={name} className={`g-pulse ${name}`} d={d} pathLength={100} strokeWidth={width} strokeOpacity={opacity} strokeDasharray={`${len} 400`} strokeDashoffset={o0}>
        <animate attributeName="stroke-dashoffset" values={`${o0};${o0};${o1};${o1}`} keyTimes={`0;${t0};${t1};1`} calcMode="spline"
          keySplines="0 0 1 1;0.42 0 0.58 1;0 0 1 1" dur={dur} begin="0s" repeatCount="indefinite" />
      </path>;
    })}
    <animate attributeName="opacity" values="0;0;1;1;0;0" keyTimes={`0;${t0};${k3(t0 + 0.01)};${k3(t1 - 0.02)};${t1};1`} dur={dur} begin="0s" repeatCount="indefinite" />
  </g></g>;
}

/**
 * 노드에 빛 조각이 닿는 때 잠깐 빛나는 테두리(노드 모양과 같은 rect·circle)
 *
 * @param at 닿는 때(한 바퀴 비율), cycle 한 바퀴(초), tone 닿은 선의 뜻, strong 들어오는 선이면 진하게(출발 노드는 옅게)
 */
function Flash({ shape, at, cycle, tone, strong }: { shape: { r: number } | { x: number; y: number; w: number; h: number; rx: number }; at: number; cycle: number; tone: string; strong: boolean }) {
  const k1 = k3(Math.max(0.001, at - 0.012)), k2 = k3(Math.min(0.98, Math.max(k1 + 0.005, at + 0.02))), kEnd = k3(Math.min(0.995, k2 + 0.2));
  const blink = <animate attributeName="opacity" values={`0;0;${strong ? 1 : 0.6};0;0`} keyTimes={`0;${k1};${k2};${kEnd};1`} dur={`${r2(cycle)}s`} begin="0s" repeatCount="indefinite" />;
  return "r" in shape ? <circle className="g-flash" data-tone={tone} r={shape.r} opacity="0">{blink}</circle>
    : <rect className="g-flash" data-tone={tone} x={shape.x} y={shape.y} width={shape.w} height={shape.h} rx={shape.rx} opacity="0">{blink}</rect>;
}

/** 선 뜻의 무게: 반짝임 색은 들어오는 선 가운데 가장 무거운 뜻 */
const TONE_WEIGHT: Record<string, number> = { crit: 4, risk: 3, base: 1 };
const worstTone = (tones: string[]) => tones.reduce((worst, tone) => (TONE_WEIGHT[tone] ?? 0) > (TONE_WEIGHT[worst] ?? 0) ? tone : worst, tones[0] ?? "base");

/**
 * 노드마다 반짝일 때와 색: 들어오는 선이 있으면 그 선이 닿는 때, 나가는 선만 있으면(출발 노드) 바퀴 처음에 옅게
 *
 * @param links [출발, 도착, 선 뜻]
 */
function flashPlan(ids: string[], links: [string, string, string][]) {
  const level = waveLevels(ids, links.map(([a, b]) => [a, b])), phases = Math.max(1, ...links.map(([a]) => level[a] + 1));
  const { cycle } = waveTiming(0, phases), plan: Record<string, { at: number; tone: string; strong: boolean }> = {};
  for (const id of ids) {
    const incoming = links.filter(([, b]) => b === id), outgoing = links.filter(([a]) => a === id);
    if (incoming.length) plan[id] = { at: waveTiming(level[id] - 1, phases).t1, tone: worstTone(incoming.map(([, , tone]) => tone)), strong: true };
    else if (outgoing.length) plan[id] = { at: 0.01, tone: worstTone(outgoing.map(([, , tone]) => tone)), strong: false };
  }
  return { level, phases, cycle, plan };
}

/**
 * 선 하나: 출발은 옅고 도착으로 갈수록 밝은 선과 같은 색 화살촉, 그 위를 관계 방향으로 빛 조각이 흐른다(움직임 줄이기·애니메이션 끄기면 멈춘다)
 *
 * @param d 선 경로(화살촉 밑변에서 끝난다)
 * @param from 선 시작점, to 선 끝점 — 선 그라데이션의 방향
 * @param on 고른 노드와 이어진 선(굵고 밝게)
 * @param length 선의 대략 길이(px), phase·phases 물결 단계
 */
function GraphLink({ d, from, to, head, tone, dashed, on, tip, length, phase, phases, stop = 1 }: {
  d: string; from: [number, number]; to: [number, number]; head: string; tone: EdgeTone; dashed?: boolean; on?: boolean; tip: string; length: number; phase: number; phases: number; stop?: number;
}) {
  const gid = `gl${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`;
  return <g className={cls("g-link", dashed && "dash", on && "on")} data-tone={tone} data-tip={tip}>
    <defs><linearGradient id={gid} gradientUnits="userSpaceOnUse" x1={r2(from[0])} y1={r2(from[1])} x2={r2(to[0])} y2={r2(to[1])}>
      <stop offset="0" className="g-stop-from" /><stop offset="1" className="g-stop-to" /></linearGradient></defs>
    <path className="g-hit" d={d} />
    <path className="g-edge" d={d} style={{ stroke: `url(#${gid})` }} />
    <polygon className="g-head" points={head} />
    <Wave d={d} length={length} phase={phase} phases={phases} stop={stop} />
  </g>;
}

/* ---------- 칸 노드 ---------- */

/** 글자 한 자의 대략 폭(em): 한글은 넓고 영문 소문자·숫자·기호는 좁다 */
const glyphEm = (ch: string) => /[ᄀ-ᇿ㄰-㆏가-힣぀-ヿ一-鿿]/.test(ch) ? 0.95
  : /[MW@%&]/.test(ch) ? 0.84 : /[A-Z]/.test(ch) ? 0.66 : /[0-9]/.test(ch) ? 0.58 : /[ijlI.,:;'|!·()[\]\s-]/.test(ch) ? 0.3 : 0.55;

/**
 * px 폭에 들어가는 만큼만 보이고 넘치면 …(글자 종류별 폭으로 어림한다)
 *
 * @param middle 띄어쓰기 없는 식별자(저장소·경로·DNS 이름)면 가운데를 줄여 끝을 남긴다 — 끝 말줄임은
 *   "org/very-long-repository-name-for-pa…"만 남아 같은 조직의 저장소·같은 서비스의 Pod 여러 개를 구별할 수 없었다.
 *   띄어쓰기가 있는 사람용 이름은 끝 말줄임 그대로(가운데를 자르면 "실제 키 (…, 2026 하반기)"처럼 읽기 어렵다)
 * @example fitText("acme-financial/payments-platform-03", 150, 12, true) // "acme-financ…platform-03"
 */
function fitText(value: string, px: number, size: number, middle = false) {
  const chars = [...value], widths = chars.map(ch => glyphEm(ch) * size);
  if (widths.reduce((a, b) => a + b, 0) <= px) return value;
  const room = px - size * 0.9;
  if (middle && !/\s/.test(value)) {
    // 끝은 40%까지(구별하는 꼬리 — 번호·Pod 해시), 남은 자리는 앞에
    let tail = 0, back = 0;
    while (back < widths.length && tail + widths[widths.length - 1 - back] <= room * 0.4) tail += widths[widths.length - 1 - back++];
    let head = 0, front = 0;
    while (front < widths.length - back && head + widths[front] <= room - tail) head += widths[front++];
    if (front && back) return `${chars.slice(0, front).join("").trimEnd()}…${chars.slice(chars.length - back).join("").trimStart()}`;
  }
  let used = 0, n = 0;
  while (n < widths.length && used + widths[n] <= room) used += widths[n++];
  return `${chars.slice(0, Math.max(1, n)).join("").trimEnd()}…`;
}

/* ---------- 자격증명 · 분류 카드 · 선택한 분류의 대상 ---------- */

/** 분류 카드의 대상 하나: 그림 노드, 그 노드와 자격증명 쪽을 잇는 선의 뜻·점선·선이 있는지, 노드 아래 묶인 노드(노출 위치의 파일·메시지·접근 주체) */
type OrbMember = { n: GraphNode; tone: EdgeTone; dashed: boolean; linked: boolean; tip: string; children: GraphNode[] };
/** 분류 카드 하나. dir in은 대상 → 자격증명(발급·소유), count는 묶은 수, ext는 공개 대상 수 */
type OrbGroup = { id: string; label: string; icon: IconName; dir: "in" | "out"; tone: EdgeTone; dashed: boolean; linked: boolean; count: number; unknown: boolean; none: boolean; why: string; ext: number; members: OrbMember[] };
/** 대상 하나가 카드 개수에 더하는 수: 묶은 수(그림에 없는 위치 N곳 등)가 있으면 그 수, 미확인은 0, 선 없는 안내 노드는 0 */
const memberCount = (m: OrbMember) => m.n.unknown ? 0 : m.n.count ?? (m.linked ? 1 : 0);
type OrbDef = { id: string; label: string; icon: IconName; dir?: "in"; has: (id: string) => boolean };

/**
 * 노출 위치 카드의 노드를 파일·메시지 하나하나로 편다. 저장소·채널마다 노드 하나로 묶어, 한 저장소에 여러 곳이 있으면
 * "노출 위치 1"로 보이고 나머지는 노드를 눌러야 보였다.
 * 이름은 그 저장소·채널, 보조 줄은 그 파일·메시지(경로)다. 누르면 저장소의 설명 칸(파일 목록·접근 주체)이 열린다(GraphNodePanel)
 *
 * @param m 저장소·채널 노드 하나
 * @returns 파일·메시지가 둘 이상이면 하나씩, 아니면 그대로
 */
function eachLocation(m: OrbMember): OrbMember[] {
  const files = m.children.filter(ch => ch.id.startsWith("file:")), rest = m.children.filter(ch => !ch.id.startsWith("file:"));
  if (files.length < 2) return [m];
  return files.map((file, index) => {
    const n: GraphNode = { ...m.n, id: file.id, reach: file.reach ?? m.n.reach, tone: file.tone ?? null, tip: `${m.n.label} · ${file.tip}` };
    // 접근 주체 같은 저장소 아래 노드는 첫 줄에만 붙인다(고른 노드를 찾을 때 한 줄로)
    return { ...m, n, tone: edgeTone(n), tip: n.tip, children: index ? [file] : [file, ...rest] };
  });
}

/**
 * 그림 데이터(graphData)를 분류 카드로 묶는다. 노출 경로: 발급·소유 · 노출 위치 · 보관(파일·메시지·접근 주체는 그 노출 위치 아래).
 * 권한 범위: 발급 서비스 · 권한 · 접근 대상. 선의 뜻·점선 규칙은 열 그림(edgeTone·edgeWord)과 같다
 */
function orbData(g: Graph, view: GraphView, L: Say) {
  const all = g.cols.flat(), center = all.find(n => n.main) ?? all[0], byId = new Map(all.map(n => [n.id, n]));
  const defs: OrbDef[] = view === "exposure" ? [
    { id: "own", label: L("발급·소유", "Issuer · owner"), icon: "user", dir: "in", has: id => id === "iss" || id === "svc" },
    { id: "place", label: L("노출 위치", "Exposure locations"), icon: "scan", has: id => id.startsWith("loc:") || id === "loc-summary" || id === "none" },
  ] : [
    { id: "svc", label: L("발급 서비스", "Issuer"), icon: "cloud", has: id => id === "svc" },
    { id: "perm", label: L("권한", "Permissions"), icon: "shield", has: id => id.startsWith("sc") || id === "more" || id === "dead" },
    { id: "target", label: L("접근 대상", "Targets"), icon: "building", has: id => id.startsWith("org") || id === "rsx" },
  ];
  // 노출 위치 아래 노드(파일·메시지·접근 주체)는 카드에 따로 두지 않고 그 위치의 설명 칸·보조 글에 보인다(위치·파일 두 카드의 기준이 헷갈렸다)
  const child = (id: string) => id.startsWith("file:") || id === "ppl";
  const groups: OrbGroup[] = defs.map(def => {
    const members = all.filter(n => n !== center && !child(n.id) && def.has(n.id)).map(n => {
      const edge = def.dir === "in" ? g.edges.find(([a, b]) => a === n.id && b === center.id) : g.edges.find(([, b]) => b === n.id);
      const from = edge ? byId.get(edge[0]) : undefined, target = def.dir === "in" ? center : n;
      const tone = edgeTone(target), dashed = Boolean(edge?.[2] || n.unknown || from?.unknown);
      const tip = edge ? `${edgeWord(tone, dashed, L)} · ${def.dir === "in" ? `${n.label} → ${center.label}` : `${(from ?? center).label} → ${n.label}`}` : n.tip;
      const children = g.edges.filter(([a, b]) => a === n.id && child(b)).flatMap(([, b]) => byId.get(b) ?? []);
      return { n, tone, dashed, linked: Boolean(edge), tip, children };
    }).flatMap(m => def.id === "place" ? eachLocation(m) : [m]);
    const linked = members.filter(m => m.linked);
    // 개수는 확인한 것만 센다 — 미확인 노드(점선)는 1로 세지 않고, 모두 미확인이면 카드에 숫자 대신 "미확인"
    return { id: def.id, label: def.label, icon: def.icon, dir: def.dir ?? "out" as const, members, linked: linked.length > 0,
      tone: worstTone(linked.map(m => m.tone)) as EdgeTone, dashed: linked.length > 0 && linked.every(m => m.dashed),
      count: members.reduce((sum, m) => sum + memberCount(m), 0), unknown: members.every(m => m.n.unknown),
      // 인증 실패·폐기 등으로 발급 서비스가 받지 않은 값: 권한 카드에 "0" 대신 "없음"("0 권한"이 셀 수 있는 수처럼 읽혔다)
      none: members.length > 0 && members.every(m => m.n.id === "dead"),
      why: members.find(m => m.n.unknown || m.n.id === "dead")?.n.tip ?? "", ext: members.filter(m => m.n.reach === "ext").length };
  }).filter(group => group.members.length);
  return { center, groups };
}

/** 대상이 많으면 "외 N개"로 접는 카드인지: 노출 위치는 몇 곳이든 다 펼친다 */
const folds = (group: { id: string }) => group.id !== "place";

/** 가로로 세 열을 읽기 어려워지면 대상만 아래로 옮긴다. viewBox와 상자의 폭을 맞춰 글자가 줄어들지 않게 한다. */
function graphLayout(width: number, big: boolean, groupCount: number, count: number, danger: boolean, hasSub: boolean) {
  const stack = width < 580, small = width < 293;
  const size = {
    cardW: stack ? Math.max(110, Math.min(width * 0.463, 168)) : Math.min(big ? 200 : 180, Math.round(width * 0.234)),
    cardH: small ? 54 : big ? 68 : 60, gap: stack ? 10 : 14,
    orb: stack ? 22 : big ? 30 : 26, leaf: small ? 10 : stack ? 13 : 15,
  };
  const step = big ? 82 : 74, itemH = step - 12;
  const groupH = Math.max(groupCount * (size.cardH + size.gap) - size.gap, 136);
  const listH = Math.max(0, count * step - 12);
  const stackedY = 15 + groupH / 2;
  const keyY = stackedY + (groupCount === 3 ? 22 : 5);
  const dangerY = size.orb - 2 + (hasSub ? (big ? 66 : 60) : (big ? 46 : 40));
  const listTop = Math.max(groupH + 36, danger ? keyY + dangerY + 10 + 18 : 0);
  const H = stack ? listTop + listH + 18 : Math.max(big ? 390 : 250, groupH + 54, listH + 40);
  const cy = stack ? stackedY : H / 2;
  const ox = stack ? Math.max(46, Math.min(86, width * 0.199)) : Math.min(182, Math.round(width * 0.123));
  const oy = stack ? keyY : cy - (big ? 20 : 14);
  // 세로 배치에서는 분류와 대상 오른쪽에 연결선이 지나갈 공간을 둔다.
  const rail = small ? 32 : 38;
  const cardL = stack ? width - rail - size.cardW : Math.round(width * 0.25);
  const cardR = cardL + size.cardW;
  const leafL = stack ? 12 : Math.round(Math.max(cardR + 54, width - Math.min(width * 0.42, big ? 456 : 374)));
  const leafWidth = width - leafL - (stack ? rail : 16);
  const firstY = stack ? listTop + itemH / 2 : cy - (count - 1) * step / 2;
  return { stack, small, size, H, cy, ox, oy, cardL, cardR, leafL, leafWidth, firstY, step, itemH, dangerY };
}

/** 이름, 줄 번호, 공개 범위에 필요한 폭(px) */
const textWidth = (value: string, size: number) => [...value].reduce((sum, ch) => sum + glyphEm(ch) * size, 0);
/** 경로가 길면 상위 폴더부터 생략한다. 이름만 긴 경우 양 끝을 남긴다. */
function fitPath(path: string, room: number, size: number) {
  if (textWidth(path, size) <= room) return path;
  const parts = path.split("/");
  let tail = parts.pop() ?? "";
  if (parts.length === 0 || textWidth("…/" + tail, size) > room) return fitText(tail, room, size, true);
  while (parts.length > 1) {
    const next = parts.pop() + "/" + tail;
    if (textWidth("…/" + next, size) > room) break;
    tail = next;
  }
  return "…/" + tail;
}

type Pt = [number, number];
const pt = ([x, y]: Pt) => `${r2(x)} ${r2(y)}`;
/** 3차 곡선의 대략 길이(12점으로 나눠 잰다) */
function curveLength(p0: Pt, p1: Pt, p2: Pt, p3: Pt) {
  let length = 0, prev = p0;
  for (let i = 1; i <= 12; i++) {
    const t = i / 12, u = 1 - t;
    const q: Pt = [u * u * u * p0[0] + 3 * u * u * t * p1[0] + 3 * u * t * t * p2[0] + t * t * t * p3[0], u * u * u * p0[1] + 3 * u * u * t * p1[1] + 3 * u * t * t * p2[1] + t * t * t * p3[1]];
    length += Math.hypot(q[0] - prev[0], q[1] - prev[1]);
    prev = q;
  }
  return length;
}
/** 가로로 나가 가로로 들어오는 곡선(c2를 주면 그 점을 둘째 조절점으로) */
function curve(from: Pt, to: Pt, c2?: Pt) {
  const dx = (to[0] - from[0]) / 2, c1: Pt = [from[0] + dx, from[1]], second: Pt = c2 ?? [to[0] - dx, to[1]];
  return { d: `M${pt(from)} C${pt(c1)} ${pt(second)} ${pt(to)}`, length: curveLength(from, c1, second, to) };
}

/** 대상 노드 안의 로고(없으면 아이콘) */
function LeafGlyph({ n, size }: { n: GraphNode; size: number }) {
  const mark = n.logo ? markOf(n.logo) : null;
  return mark?.src ? <><circle className="og-logo-bg" r={size / 2 + 2} /><image href={mark.src} x={-size / 2} y={-size / 2} width={size} height={size} preserveAspectRatio="xMidYMid meet" /></>
    : <g transform={`translate(${-size / 2} ${-size / 2})`}><Ic name={mark?.glyph ?? n.icon ?? (n.logo ? "key" : "info")} size={size} /></g>;
}

/**
 * 새 구성 그림(SVG). 카드를 누르면 그 대상이 펼쳐지고, 가운데 칸·대상을 누르면 그 노드로 줌인(열 그림과 같은 focusCenter·흐리게·설명 칸).
 * 고른 노드가 다른 카드의 대상이거나 그 아래 묶인 노드(파일 등)면 그 카드를 펼치고 그 대상으로 줌인한다. 빈 곳을 누르면 onClear
 *
 * @param big 크게 보기 크기, zoom 확대 배율, selected 고른 노드, risk 자격증명 위험도(심각·높음이면 가운데 칸 아래 위험도 칩)
 */
function OrbGraph({ g, view, big, zoom, name, selected, onSelect, onClear, risk }: {
  g: Graph; view: GraphView; big: boolean; zoom: number; name: string; selected?: string | null; onSelect?: (id: string) => void; onClear?: () => void; risk?: Risk;
}) {
  const L = useL();
  useGraphMotion();
  const gid = `og${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`;
  const [ref, W] = useGraphWidth(big);
  const { center, groups } = orbData(g, view, L);
  const [picked, setPicked] = useState<string | null>(null);
  const shown = big ? 12 : 9;
  const owner = selected ? groups.find(group => group.members.some(m => m.n.id === selected || m.children.some(ch => ch.id === selected))) : undefined;
  const group = owner ?? groups.find(item => item.id === picked) ?? groups.find(item => item.id === "place" || item.id === "perm") ?? groups[0];
  const focusId = owner ? owner.members.find(m => m.n.id === selected || m.children.some(ch => ch.id === selected))?.n.id ?? null : selected ?? null;
  // "외 N개"는 숨긴 대상의 수를 카드 개수와 같은 규칙으로 센다(그림에 없는 위치 N곳은 N — 카드 22인데 펼친 11 + 외 6으로 보였다)
  const rest = group ? group.members.slice(shown - 1).reduce((sum, m) => sum + memberCount(m), 0) : 0;
  const list: OrbMember[] = !group ? [] : folds(group) && group.members.length > shown ? [...group.members.slice(0, shown - 1), {
    n: { id: `more:${group.id}`, label: L(`외 ${rest}개`, `${rest} more`), sub: L("개요의 표에서 확인", "See the table in Overview"), icon: "list", tip: group.members.slice(shown - 1).map(m => m.n.label).join(", ") },
    tone: group.tone, dashed: false, linked: false, tip: "", children: [] }] : group.members;
  // 위험도는 콘솔의 위험도 칩처럼 색 글자 칩(아이콘·점선 고리 없음). 전처럼 심각·높음일 때만
  const danger = center.tone === "bad" && (risk === "critical" || risk === "high") ? risk : null;
  const { stack, small, size, H, cy, ox, oy, cardL, cardR, leafL, leafWidth, firstY, step, itemH, dangerY } =
    graphLayout(W, big, groups.length, list.length, Boolean(danger), Boolean(center.sub));
  const cardX = (cardL + cardR) / 2;
  const tile = small ? 22 : stack ? 26 : 32, icon = small ? 14 : 17, groupPad = small ? 7 : stack ? 9 : 12;
  const indent = tile + (small ? 7 : 10), room = size.cardW - groupPad * 2;
  // 긴 번역이 있으면 분류 전체의 아이콘을 비워 레이블 시작선을 맞춘다.
  const withIcons = groups.every(item => textWidth(item.label, small ? 12 : 13) + indent <= room);
  const groupRoom = room - (withIcons ? indent : 0);
  const half = size.orb - 2, keyIcon = big ? 26 : 23, nameRoom = 2 * Math.max(44, Math.min(ox - 6, cardL - ox - 6));
  /** 가운데 칸 가운데에서 각도(cos·sin) 쪽 칸 테두리까지 거리 — 선이 칸 테두리에서 나가고 들어오게 */
  const edge = (ca: number, sa: number) => half / Math.max(Math.abs(ca), Math.abs(sa), 0.01);
  const top = cy - (groups.length * size.cardH + (groups.length - 1) * size.gap) / 2 + size.cardH / 2;
  const cardY = new Map(groups.map((item, i) => [item.id, top + i * (size.cardH + size.gap)]));
  const py0 = group ? cardY.get(group.id) ?? cy : cy;
  const leaves = list.map((m, i) => ({ m, x: leafL, y: firstY + i * step }));
  // 선: 가운데 칸 ↔ 카드, 카드 ↔ 대상(dir in이면 대상 → 카드 → 가운데 칸). 관계 없음 안내 노드(선 없는 노드)에는 선을 긋지 않는다
  type OrbLink = { from: string; to: string; d: string; a: Pt; b: Pt; head: string; length: number; tone: EdgeTone; dashed: boolean; tip: string };
  const links: OrbLink[] = [];
  const cardId = (id: string) => `grp:${id}`;
  for (const item of groups) {
    if (!item.linked) continue;
    const py = cardY.get(item.id) ?? cy, ang = Math.atan2(py - oy, cardL - ox), ca = Math.cos(ang), sa = Math.sin(ang);
    const tip = `${edgeWord(item.tone, item.dashed, L)} · ${item.dir === "in" ? `${item.label} → ${center.label}` : `${center.label} → ${item.label}`}`;
    if (item.dir === "in") {
      const from: Pt = [cardL, py], tipAt: Pt = [ox + (edge(ca, sa) + 3) * ca, oy + (edge(ca, sa) + 3) * sa], end: Pt = [tipAt[0] + HEAD * ca, tipAt[1] + HEAD * sa], dx = from[0] - end[0];
      const c = curve(from, end, [end[0] + ca * dx * 0.35, end[1] + sa * dx * 0.35]);
      links.push({ from: cardId(item.id), to: center.id, ...c, a: from, b: end, head: headPoints(tipAt[0], tipAt[1], -ca, -sa), tone: item.tone, dashed: item.dashed, tip });
    } else {
      const from: Pt = [ox + (edge(ca, sa) + 2) * ca, oy + (edge(ca, sa) + 2) * sa], end: Pt = [cardL - 3 - HEAD, py];
      links.push({ from: center.id, to: cardId(item.id), ...curve(from, end), a: from, b: end, head: headPoints(cardL - 3, py, 1, 0), tone: item.tone, dashed: item.dashed, tip });
    }
  }
  const leafLinks: OrbLink[] = [];
  if (group) for (const { m, x, y } of leaves) {
    if (!m.linked) continue;
    if (stack) {
      // 발급·소유 선은 아래에서 위로, 노출·권한 선은 위에서 아래로 향한다.
      const incoming = group.dir === "in", y1 = incoming ? y : py0, y2 = incoming ? py0 : y;
      const seam = W - 11, bend = Math.min(9, seam - cardR - HEAD - 2), dy = incoming ? -bend : bend;
      const a: Pt = [cardR, y1], b: Pt = [cardR + HEAD + 2, y2];
      const d = `M${pt(a)} H${seam - bend} Q${seam} ${y1} ${seam} ${y1 + dy} V${y2 - dy} Q${seam} ${y2} ${seam - bend} ${y2} H${b[0]}`;
      leafLinks.push({ from: incoming ? m.n.id : cardId(group.id), to: incoming ? cardId(group.id) : m.n.id,
        a, b, d, length: Math.abs(y2 - y1) + 2 * (seam - cardR) - HEAD - 2, head: headPoints(cardR + 2, y2, -1, 0),
        tone: m.tone, dashed: m.dashed, tip: m.tip });
    } else if (group.dir === "in") {
      const from: Pt = [x, y], end: Pt = [cardR + 3 + HEAD, py0];
      leafLinks.push({ from: m.n.id, to: cardId(group.id), ...curve(from, end), a: from, b: end, head: headPoints(cardR + 3, py0, -1, 0), tone: m.tone, dashed: m.dashed, tip: m.tip });
    } else {
      const from: Pt = [cardR, py0], end: Pt = [x - 3 - HEAD, y];
      leafLinks.push({ from: cardId(group.id), to: m.n.id, ...curve(from, end), a: from, b: end, head: headPoints(x - 3, y, 1, 0), tone: m.tone, dashed: m.dashed, tip: m.tip });
    }
  }
  const every = [...links, ...leafLinks];
  const wave = flashPlan([center.id, ...groups.map(item => cardId(item.id)), ...leaves.map(leaf => leaf.m.n.id)], every.map(link => [link.from, link.to, link.tone]));
  const flash = (id: string, shape: Parameters<typeof Flash>[0]["shape"]) => {
    const plan = wave.plan[id];
    return plan ? <Flash shape={shape} at={plan.at} cycle={wave.cycle} tone={plan.tone} strong={plan.strong} /> : null;
  };
  const selectedLeaf = leaves.find(leaf => leaf.m.n.id === focusId);
  // 자동 확대 때 세로 카드 양쪽에 14px씩 남겨 줄 번호까지 보인다. 사용자가 더 확대할 때는 그 배율을 따른다.
  const fitLeaf = stack && selectedLeaf && zoom > 1 ? Math.min(1, (W - 28) / (Math.min(zoom, FOCUS_ZOOM) * leafWidth)) : 1;
  const at = focusId === center.id ? { x: ox, y: oy }
    : selectedLeaf ? { x: selectedLeaf.x + leafWidth * (1 - fitLeaf / 2), y: selectedLeaf.y } : undefined;
  const near = new Set(every.flatMap(link => link.from === focusId ? [link.to] : link.to === focusId ? [link.from] : []));
  const far = (id: string) => Boolean(at) && id !== focusId && !near.has(id);
  const f = at ? focusCenter(W, H, at.x, at.y, zoom) : { x: W / 2, y: H / 2 };
  const press = (id: string) => ({ role: "button", tabIndex: 0, onClick: () => onSelect?.(id),
    onKeyDown: (event: KeyboardEvent) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); onSelect?.(id); } } });
  const drawLink = (link: OrbLink) => <GraphLink key={`${link.from}>${link.to}`} d={link.d} from={link.a} to={link.b} head={link.head} tone={link.tone} dashed={link.dashed}
    length={link.length} phase={wave.level[link.from] ?? 0} phases={wave.phases} on={Boolean(at) && (link.from === focusId || link.to === focusId)} tip={link.tip} />;
  const labelSize = big ? 15 : 14, subSize = big ? 14 : 13;
  const dangerText = danger ? L(`위험도 ${riskLabel(danger, L)}`, `${riskLabel(danger, L)} risk`) : "", dangerW = textWidth(dangerText, 11) + 16;
  return <svg ref={ref} style={big ? { minHeight: H } : { height: H }} viewBox={`0 0 ${r2(W)} ${r2(H)}`} preserveAspectRatio="xMidYMid meet" role={onSelect ? "group" : "img"} aria-label={L(`${name} 관계 그림`, `${name} relationship map`)}
    className={cls("rg-svg", "og-svg", small && "og-xs", at && "has-sel")} onClick={onClear ? event => { if (!(event.target as Element).closest?.(".g-node")) onClear(); } : undefined}>
    <defs>
      {/* 가운데 유리 칸: 판(왼쪽 위 흰빛 → 오른쪽 아래 주 색), 빛 테두리(왼쪽 위 밝게 → 오른쪽 아래 주 색), 위쪽 안쪽 빛, 아래 번진 빛. 색·세기는 CSS 토큰 */}
      <linearGradient id={`${gid}-body`} x1="0" y1="0" x2="1" y2="1"><stop offset="0" className="og-gb-0" /><stop offset=".5" className="og-gb-1" /><stop offset="1" className="og-gb-2" /></linearGradient>
      <linearGradient id={`${gid}-rim`} x1="0" y1="0" x2="1" y2="1"><stop offset="0" className="og-gr-0" /><stop offset=".5" className="og-gr-1" /><stop offset="1" className="og-gr-2" /></linearGradient>
      <linearGradient id={`${gid}-spec`} x1="0" y1="0" x2="0" y2="1"><stop offset="0" className="og-gs-0" /><stop offset=".32" className="og-gs-1" /></linearGradient>
      <filter id={`${gid}-blur`} x="-80%" y="-80%" width="260%" height="260%"><feGaussianBlur stdDeviation={big ? 9 : 7.5} /></filter>
    </defs>
    <g className="rg-zoom-g" style={{ transform: `translate(${r2(W / 2)}px, ${r2(H / 2)}px) scale(${zoom}) translate(${r2(-f.x)}px, ${r2(-f.y)}px)` }}>
      {links.map(drawLink)}
      <g className="og-leaves" key={group?.id ?? "none"}>{leafLinks.map(drawLink)}</g>
      <g className={cls("g-node", "rg-node", "og-node", "og-orb", !big && "compact", center.id === focusId && "sel", far(center.id) && "far")} transform={`translate(${r2(ox)} ${r2(oy)})`}
        aria-label={[center.label, center.sub].filter(Boolean).join(" · ")} aria-pressed={center.id === focusId} data-tip={center.tip || center.label} {...(onSelect ? press(center.id) : {})}>
        <g className="og-dot">
          <rect className="og-key-glow" x={r2(-half * 0.8)} y={r2(-half * 0.8 + 6)} width={r2(half * 1.6)} height={r2(half * 1.6)} rx={r2(half * 0.6)} filter={`url(#${gid}-blur)`} />
          <rect className="og-key-tile" x={-half} y={-half} width={half * 2} height={half * 2} rx={big ? 13 : 11} fill={`url(#${gid}-body)`} stroke={`url(#${gid}-rim)`} />
          <rect className="og-key-spec" x={-half + 1.5} y={-half + 1.5} width={half * 2 - 3} height={half * 2 - 3} rx={(big ? 13 : 11) - 1.5} stroke={`url(#${gid}-spec)`} />
          <g className="og-key-ic" transform={`translate(${-keyIcon / 2} ${-keyIcon / 2})`}><Ic name="key" size={keyIcon} /></g>
          {flash(center.id, { x: -half - 1, y: -half - 1, w: half * 2 + 2, h: half * 2 + 2, rx: big ? 14 : 12 })}
        </g>
        <text className="og-name" y={half + (big ? 26 : 22)}>{fitText(center.label, nameRoom, (big ? 16 : 14) * 1.04)}</text>
        {center.sub ? <text className="og-sub" y={half + (big ? 46 : 41)}>{fitText(center.sub, nameRoom, subSize)}</text> : null}
        {danger ? <g className={`og-danger risk-${danger}`} transform={`translate(0 ${dangerY})`}>
          <rect x={r2(-dangerW / 2)} y={-10} width={r2(dangerW)} height={20} rx={5} /><text y={4}>{dangerText}</text></g> : null}
      </g>
      <g className="og-leaves" key={`n${group?.id ?? "none"}`}>{leaves.map(({ m, x, y }) => {
        const id = m.n.id, more = id.startsWith("more:"), info = !m.linked && !more;
        const pad = small ? 9 : 12, dotX = pad + size.leaf;
        const left = dotX + size.leaf + (small ? 8 : 11), pathX = small ? pad + 1 : left;
        const files = m.children.filter(ch => ch.id.startsWith("file:"));
        const paths = files.map(ch => ch.path ? ch.path + (ch.line ? `:${ch.line}` : "") : ch.label);
        const tip = [m.n.tip || m.n.label, ...paths.slice(0, 3), paths.length > 3 ? L(`외 ${paths.length - 3}건`, `${paths.length - 3} more`) : ""].filter(Boolean).join(" · ");
        const reach = m.n.reach ? reachWord(m.n.reach, L) : "", rw = textWidth(reach, 12) + 16;
        const labelRoom = leafWidth - left - pad - (reach ? rw + 9 : 0);
        const full = m.n.shortLabel && textWidth(m.n.label, labelSize * 1.04) > labelRoom ? m.n.shortLabel : m.n.label;
        const label = fitText(full, labelRoom, labelSize * 1.04, true);
        // 경로에 포함된 숫자와 실제 줄 번호를 구분한다. 풍선과 접근성 이름에는 전체 경로를 남긴다.
        const sub = files.length === 1 ? paths[0] : files.length ? L(`발견 ${files.length}건`, `${files.length} found`) : m.n.sub ?? "";
        const file = files.length === 1 ? files[0] : undefined;
        const line = file?.line;
        const lineText = line ? L(`${line}행`, `L${line}`) : "";
        const pathRoom = leafWidth - pad - pathX - (line ? textWidth(lineText, 12) + 9 : 0);
        const pathText = file?.path ? fitPath(file.path, pathRoom, subSize * 1.01) : fitText(sub, pathRoom, subSize * 1.03);
        const pathY = small ? 18 : 16;
        return <g key={id} className={cls("g-node", !more && "rg-node", "og-node", "og-leaf", !big && "compact", m.n.unknown && "unknown", info && "info", more && "more", id === focusId && "sel", far(id) && "far")}
          data-tone={m.tone} transform={`translate(${r2(x)} ${r2(y)})`} aria-label={[m.n.label, sub, reach].filter(Boolean).join(" · ")} aria-pressed={more ? undefined : id === focusId}
          data-tip={tip} {...(onSelect && !more ? press(id) : {})}>
          <g className="og-fit" style={{ transformOrigin: `${leafWidth}px 0`, transform: `scale(${fitLeaf})` }}>
            <rect className="og-end" x={0} y={-itemH / 2} width={leafWidth} height={itemH} rx={12} />
            <g transform={`translate(${dotX} ${small ? -10 : 0})`}>
              <g className="og-dot"><circle className="og-ring" r={size.leaf} />
                <LeafGlyph n={m.n} size={small ? 12 : stack ? 15 : 17} />{flash(id, { r: size.leaf + 2 })}</g>
            </g>
            <text className="og-t" x={left} y={pathText ? -4 : 5}>{label}</text>
            <text className="og-s" x={pathX} y={pathY}>{pathText}</text>
            {lineText ? <text className="og-line" x={leafWidth - pad} y={pathY} textAnchor="end">{lineText}</text> : null}
            {reach ? <g className={`g-reach ${m.n.reach}`} transform={`translate(${r2(leafWidth - pad - rw / 2)} -9)`} aria-hidden="true">
              <rect x={-rw / 2} y={-10} width={rw} height={20} rx={6} /><text y={4}>{reach}</text></g> : null}
          </g>
        </g>;
      })}</g>
      {groups.map(item => {
        const py = cardY.get(item.id) ?? cy, on = item.id === group?.id, id = cardId(item.id), left = -size.cardW / 2;
        const ext = item.ext ? L(`공개 ${item.ext}`, `${item.ext} public`) : "", ew = textWidth(ext, 11) + 12;
        const num = item.none ? L("없음", "None") : item.unknown ? L("확인 불가", "Unverifiable") : String(item.count);
        const numSize = item.unknown || item.none ? 14 : small ? 18 : 20;
        const amountWidth = textWidth(num, numSize) + (ext ? ew + 7 : 0);
        const textRoom = Math.max(textWidth(item.label, small ? 12 : 13), amountWidth);
        const withIcon = withIcons && amountWidth <= groupRoom;
        const numX = left + groupPad + (withIcon ? indent : 0);
        const showArrow = !stack && textRoom + 12 <= groupRoom;
        return <g key={id} className={cls("g-node", "rg-node", "og-node", "og-card", !big && "compact", on && "pick", far(id) && "far")} data-tone={item.tone}
          transform={`translate(${r2(cardX)} ${r2(py)})`} role="button" tabIndex={0} aria-pressed={on} aria-label={`${item.label} ${num}`}
          data-tip={item.none || item.unknown ? L(`${item.label} ${num} · ${item.why} 눌러서 대상 펼치기`, `${item.label} ${num} · ${item.why} Press to show.`)
            : L(`${item.label} ${num} · 눌러서 대상 펼치기`, `${item.label} ${num} · press to show`)}
          onClick={() => { setPicked(item.id); onClear?.(); }}
          onKeyDown={event => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); setPicked(item.id); onClear?.(); } }}>
          <rect className="og-bg" x={left} y={-size.cardH / 2} width={size.cardW} height={size.cardH} rx={12} />
          {withIcon ? <>
            <rect className="og-tile" x={left + groupPad} y={-tile / 2} width={tile} height={tile} rx={8} />
            <g className="og-tile-ic" transform={`translate(${left + groupPad + (tile - icon) / 2} ${-icon / 2})`}><Ic name={item.icon} size={icon} /></g>
          </> : null}
          <text className="og-lab" x={numX} y={-6}>{fitText(item.label, groupRoom, small ? 12 : 13)}</text>
          <text className={cls("og-num", (item.unknown || item.none) && "unknown")} x={numX} y={17}>{num}</text>
          {ext && !item.unknown ? <g className="g-reach ext" transform={`translate(${r2(numX + textWidth(num, numSize) + 6 + ew / 2)} 10)`} aria-hidden="true">
            <rect x={-ew / 2 - 1} y={-9} width={ew + 2} height={18} rx={5} /><text y={4}>{ext}</text></g> : null}
          {showArrow ? <g className="og-chev" transform={`translate(${size.cardW / 2 - 22} -7)`}><Ic name="right" size={14} /></g> : null}
          {flash(id, { x: left - 1, y: -size.cardH / 2 - 1, w: size.cardW + 2, h: size.cardH + 2, rx: 13 })}
        </g>;
      })}
    </g>
  </svg>;
}

/**
 * 자격증명의 관계 그림
 *
 * @param view exposure는 노출 경로, access는 권한 범위
 * @param big 크게 그릴지(크게 보기)
 * @param zoom 확대 배율(nextZoom)
 * @param name 자격증명 이름(가운데 노드와 그림의 이름)
 * @param selected 고른 노드, onSelect 노드를 누르면 부른다, onClear 빈 곳을 누르면 부른다
 */
export function AccessGraph({ c, view, big, zoom, name, selected, onSelect, onClear }: {
  c: CredentialRecord; view: "exposure" | "access"; big: boolean; zoom: number; name: string; selected?: string | null; onSelect?: (id: string) => void; onClear?: () => void;
}) {
  const L = useL();
  useLocale();
  const noInventory = useNoInventory(c.provider);
  // 새 구성: 보기마다 고른 카드를 따로 기억하지 않는다(보기를 바꾸면 처음 카드)
  return <OrbGraph key={view} g={graphData(c, view, L, name, noInventory)} view={view} big={big} zoom={zoom} name={name} selected={selected} onSelect={onSelect} onClear={onClear} risk={c.risk} />;
}

/** 노출 위치 설명 칸의 파일·메시지 한 줄(상세 창의 노출 위치 표와 같은 값). place는 그림의 위치 노드 id, url은 확인된 원본 링크만.
 * state는 지금 내용에 있는지: now(지금 있음) · now-past(지금도·예전 커밋에도) · removed(지금은 지움·예전에 남음) · past(예전에서만 발견) ·
 * branch(기본 브랜치가 아닌 브랜치의 지금 파일에서 발견 — branch는 그 이름, 가린 이름이면 빈 글).
 * message는 Slack 메시지, version은 이력이 커밋이 아니라 문서 버전인 곳 */
export type PlaceFinding = { place: string; text: string; line?: number | null; vis: string; first?: string | null; author?: string | null; url?: string | null; urlLabel?: string;
  state?: "now" | "now-past" | "removed" | "past" | "branch"; branch?: string; message?: boolean; version?: boolean };

/** 설명 칸에서 한 번에 펼쳐 보이는 파일·메시지 수(나머지는 "더 보기") */
const FINDINGS_SHOWN = 4;

/**
 * 고른 노드의 설명 칸(노드를 누르면 설명이 나온다): 이름·아래 줄, 근거, 연결 관계.
 * 노출 위치면 요약 문장 · 공개 범위(뜻까지) · 처음 발견 · 접근 주체와, 그 안의 파일·메시지 카드(이름 · 폴더 · 지금 있는지 · 처음 발견 · 마지막 수정자 · 원본 링크)를
 * 보인다(링크·상세 정보). 크게 보기 창(옆 칸)과 상세 창 그림(그림 아래)이 같이 쓴다
 *
 * @param g 그림 데이터
 * @param id 고른 노드
 * @param onClose 닫기(고른 것을 푼다)
 * @param basis 설명 칸 이름(기본 "근거")
 * @param findings 노출 위치의 파일·메시지(없으면 그림의 파일 노드로)
 */
export function GraphNodePanel({ g, id, onClose, basis, findings }: { g: Graph; id: string; onClose: () => void; basis?: string; findings?: PlaceFinding[] }) {
  // 노출 위치 카드는 파일·메시지마다 노드라(eachLocation), 파일 노드를 누르면 그 저장소·채널의 설명 칸을 연다
  const owner = id.startsWith("file:") ? g.edges.find(([from, to]) => to === id && from.startsWith("loc:"))?.[0] : undefined;
  return <NodePanel g={g} id={owner ?? id} onClose={onClose} basis={basis} findings={findings} />;
}

function NodePanel({ g, id, onClose, basis, findings }: { g: Graph; id: string; onClose: () => void; basis?: string; findings?: PlaceFinding[] }) {
  const L = useL(), locale = useLocale();
  const [more, setMore] = useState(false);
  const byId = new Map(g.cols.flat().map(n => [n.id, n]));
  const node = byId.get(id);
  if (!node) return null;
  const head = <div className="rg-panel-head"><span className="rg-panel-t"><b className="cell-wrap">{node.label}</b>{node.sub ? <span className="subtle small cell-wrap">{node.sub}</span> : null}</span>
    <button type="button" className="icon-btn rg-panel-x" aria-label={L("닫기", "Close")} data-tip={L("닫기", "Close")} onClick={onClose}><Ic name="close" size={17} /></button></div>;
  if (id.startsWith("loc:")) {
    const below = g.edges.filter(([from]) => from === id).flatMap(([, to]) => byId.get(to) ?? []);
    const rows: PlaceFinding[] = findings?.filter(item => item.place === id)
      ?? below.filter(n => n.id.startsWith("file:")).map(n => ({ place: id, text: n.label, vis: "" }));
    // 올린 배포물은 버킷이 아니라 "올린 파일"(정리 안내·위험 근거의 PLACE_WORDS upload와 같게), Jenkins 단위에 산출물
    const sourceType = id.split(":")[1] ?? "", lk = sourceType === "inline" ? "upload" : locKind(sourceType);
    // 위치 종류에 맞는 낱말: 저장소의 파일·커밋(SVN은 판), 문서의 페이지·버전, 채널의 메시지, Jenkins 작업의 빌드 로그·설정·산출물, 올린 파일의 내용
    const [place, placeObj] = lk === "chat" ? [L("채널", "channel"), L("채널을", "channel")] : lk === "doc" ? [L("문서", "document"), L("문서를", "document")]
      : lk === "bucket" ? [L("버킷", "bucket"), L("버킷을", "bucket")] : lk === "build" ? [L("작업", "job"), L("작업을", "job")]
        : lk === "upload" ? [L("올린 파일", "uploaded file"), L("올린 파일을", "uploaded file")] : [L("저장소", "repository"), L("저장소를", "repository")];
    const unit = lk === "chat" ? L("메시지", "message") : lk === "doc" ? L("페이지", "page") : lk === "build" ? L("빌드 로그·설정·산출물", "build log, setting or artifact")
      : lk === "upload" ? L("내용", "part") : L("파일", "file");
    const past = (version?: boolean) => version || lk === "doc" ? L("예전 버전", "earlier versions") : lk === "svn" ? L("예전 판", "earlier revisions") : L("예전 커밋", "earlier commits");
    const gone = rows.filter(item => item.state === "removed" || item.state === "past").length, still = rows.length - gone;
    const summary = rows.length ? [
      L(`이 ${place}의 ${unit} ${rows.length}곳에서 이 자격증명 값이 발견됐습니다.`, `This credential's value was found in ${rows.length} ${unit}(s) in this ${place}.`),
      gone ? L(`${gone}곳은 지금 ${unit}에서는 지웠지만 ${past()}에 남아 있어, ${node.reach === "ext" ? "누구나" : `이 ${placeObj} 볼 수 있는 사람은`} 여전히 볼 수 있습니다.`,
        `${gone} were removed from the current ${unit} but remain in ${past()}, so ${node.reach === "ext" ? "anyone" : `anyone who can see this ${place}`} can still see them.`) : "",
      still ? L(`${still}곳은 지금도 ${unit}에 있습니다.`, `${still} are still in the current ${unit}.`) : "",
    ].filter(Boolean).join(" ") : "";
    const firstSeen = rows.map(item => item.first).filter((at): at is string => Boolean(at)).sort()[0];
    const state = (item: PlaceFinding) => item.state === "branch"
      ? item.branch ? L(`다른 브랜치(${item.branch})의 지금 ${unit}에서 발견`, `Found in the current ${unit} of another branch (${item.branch})`)
        : L(`다른 브랜치의 지금 ${unit}에서 발견`, `Found in the current ${unit} of another branch`)
      : item.state === "removed" ? L(`지금 ${unit}에서는 지웠지만 ${past(item.version)}에 남음`, `Removed from the current ${unit}, still in ${past(item.version)}`)
      : item.state === "past" ? L(`${past(item.version)}에서만 발견`, `Found only in ${past(item.version)}`)
        : item.state === "now-past" ? L(`지금 ${unit}에 있음 · ${past(item.version)}에도 남음`, `In the current ${unit} · also in ${past(item.version)}`)
          : L(`지금 ${unit}에 있음`, `In the current ${unit}`);
    const shown = more ? rows : rows.slice(0, FINDINGS_SHOWN);
    return <aside className="rg-panel rg-place" aria-label={L(`${node.label} 설명`, `${node.label} details`)}>
      {head}
      {summary ? <p className="rg-sum">{summary}</p> : <p className="rg-sum subtle">{node.tip}</p>}
      <dl className="rg-kv">
        {node.reach ? <><dt>{L("공개 범위", "Visibility")}</dt><dd><span className={`g-reach-chip ${node.reach}`}>{reachWord(node.reach, L)}</span>
          <span className="subtle">{node.reach === "ext" ? L("누구나 볼 수 있는 위치", "Anyone can see this location") : L("조직·그룹 안에서만 볼 수 있는 곳", "Visible only inside the org or group")}</span></dd></> : null}
        {firstSeen ? <><dt>{L("처음 발견", "First found")}</dt><dd>{fmtDay(firstSeen, locale)}</dd></> : null}
        {below.filter(n => n.id === "ppl").map(person => <Fragment key={person.id}><dt>{L("접근 주체", "Access")}</dt>
          <dd>{person.label}<span className="subtle">· {person.tip.split(" · ").slice(1).join(" · ") || person.tip}</span></dd></Fragment>)}
      </dl>
      {rows.length ? <>
        <div className="rg-sec-h">{L(`발견한 ${unit} ${rows.length}`, `Found ${unit}s ${rows.length}`)}</div>
        <div className="rg-finds">{shown.map((item, index) => {
          const cut = item.text.lastIndexOf("/"), name = cut >= 0 ? item.text.slice(cut + 1) : item.text, dir = cut > 0 ? item.text.slice(0, cut) : "";
          const meta = [item.vis ? visLabel(item.vis, L) : "", item.first ? L(`처음 발견 ${fmtDay(item.first, locale)}`, `First found ${fmtDay(item.first, locale)}`) : "",
            item.author ? item.message ? L(`작성자 ${item.author}`, `Posted by ${item.author}`) : L(`마지막 수정자 ${item.author}`, `Last modified by ${item.author}`) : ""].filter(Boolean).join(" · ");
          return <div key={`${item.text}:${item.line ?? ""}:${index}`} className="rg-find">
            <div className="rg-find-name">{name}{item.line ? <span className="ln"> · {L(`${item.line}번째 줄`, `line ${item.line}`)}</span> : null}</div>
            {dir ? <div className="rg-find-dir">{dir}</div> : null}
            {item.state || findings ? <div className={cls("rg-find-state", (item.state === "removed" || item.state === "past") && "past")}>{state(item)}</div> : null}
            {meta ? <div className="rg-find-meta">{meta}</div> : null}
            {item.url ? <a href={item.url} target="_blank" rel="noopener noreferrer" referrerPolicy="no-referrer" className="link-btn small rg-find-open">
              {item.urlLabel ?? L("원본 열기", "Open source")} <Ic name="ext" size={13} /></a> : null}
          </div>;
        })}</div>
        {rows.length > FINDINGS_SHOWN ? <button type="button" className="ghost-btn small rg-more" aria-expanded={more} onClick={() => setMore(value => !value)}>
          {more ? L("접기", "Show less") : L(`나머지 ${rows.length - FINDINGS_SHOWN}개 보기`, `Show ${rows.length - FINDINGS_SHOWN} more`)}</button> : null}
      </> : null}
    </aside>;
  }
  const mine = g.edges.flatMap(([from, to, dashed]) => {
    const a = byId.get(from), b = byId.get(to);
    return a && b && (from === id || to === id) ? [{ key: `${from}>${to}`, a, b, word: edgeWord(edgeTone(b), Boolean(dashed || a.unknown || b.unknown), L) }] : [];
  });
  return <aside className="rg-panel" aria-label={L(`${node.label} 설명`, `${node.label} details`)}>
    {head}
    <dl className="rg-facts">
      <div><dt>{node.unknown ? L("확인 불가 사유", "Why unverifiable") : basis ?? L("근거", "Basis")}</dt><dd className="cell-wrap">{node.unknown ? <span className="subtle">{node.tip}</span> : node.tip}</dd></div>
      {mine.length ? <div><dt>{L("연결 관계", "Links")}</dt><dd className="rg-lines">{mine.map(link => <span key={link.key} className="cell-wrap">
        {link.a.label} → {link.b.label} <span className="subtle">· {link.word}</span></span>)}</dd></div> : null}
    </dl>
  </aside>;
}




/**
 * 그림의 확대·축소·원래 크기 버튼
 *
 * @param onZoom 버튼을 누르면 방향으로 부른다: in(확대), out(축소), fit(원래 크기)
 */
export function ZoomControl({ onZoom }: { onZoom: (direction: "in" | "out" | "fit") => void }) {
  const L = useL();
  return <div className="zoom">
    <button type="button" onClick={() => onZoom("in")} aria-label={L("확대", "Zoom in")}><Ic name="plus" size={16} /></button>
    <button type="button" onClick={() => onZoom("out")} aria-label={L("축소", "Zoom out")}><Ic name="minus" size={16} /></button>
    <button type="button" onClick={() => onZoom("fit")} aria-label={L("원래 크기", "Reset zoom")}><Ic name="fit" size={16} /></button>
  </div>;
}



/**
 * 다음 확대 배율
 *
 * @param current 지금 배율
 * @param direction in · out · fit
 * @returns 1.2배씩 키우거나 줄인 배율(0.6~2.2), fit이면 1
 */
export function nextZoom(current: number, direction: "in" | "out" | "fit") {
  if (direction === "fit") return 1;
  return Math.min(2.2, Math.max(0.6, current * (direction === "in" ? 1.2 : 1 / 1.2)));
}

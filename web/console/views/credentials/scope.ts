/* 자격증명 목록의 범위(노출 중·제거 확인·전체·보관·노출 이력)와 저장된 보기.
 * 노출 이력 = 노출 중 + 제거 확인(대시보드 대응 상세의 검증 결과가 이 범위로 연다). 기본 목록은 전체 자격증명 카드와 같은 범위로 연다. */
import type { HandlingState } from "@/console/records";
import { type CheckKey, isCheck } from "@/console/checks";

export type Tab = "exposed" | "removed" | "all" | "history";
export type FilterKey = "provider" | "type" | "verify" | "where" | "vis" | "scope" | "risk" | "status" | "reason" | "tag" | "value";
/** 저장된 보기. fp는 오탐을 보이게 둔 상태(없으면 옛 보기 — 오탐 제외) */
export type SavedView = { name: string; filters: Partial<Record<FilterKey, string[]>>; check: CheckKey | null; q: string; tab: Tab; cat: string; fp?: boolean; showFP?: boolean; sso?: boolean; past?: boolean; site?: "current" | "pending" };

export const FILTER_KEYS: FilterKey[] = ["provider", "type", "verify", "where", "vis", "scope", "risk", "status", "reason", "tag", "value"];
function filterValuesFromURL(value: string): string[] {
  const encoded = value.startsWith("j:[") ? value.slice(2) : value;
  if (encoded.startsWith("[")) {
    try {
      const values: unknown = JSON.parse(encoded);
      if (Array.isArray(values) && values.every(item => typeof item === "string")) return values;
    } catch { /* 예전 링크는 쉼표로 구분한다. */ }
  }
  return value.split(",").filter(Boolean);
}

function filterURL(values: string[] | undefined): string | null {
  if (!values?.length) return null;
  return values.some(value => value.includes(",") || value.startsWith("[")) ? JSON.stringify(values) : values.join(",");
}

const TABS: Tab[] = ["exposed", "removed", "all", "history"];

/**
 * 주소의 tab 값을 범위로 읽음
 *
 * @param raw 주소의 tab 값
 * @param fallback 값이 없거나 모르는 값일 때의 범위
 */
export const parseTab = (raw: string | null, fallback: Tab): Tab => TABS.find(value => value === raw) ?? fallback;

/**
 * 이 범위가 오탐을 빼고 보이는지
 *
 * @param tab 범위
 * @param showFP 사용자가 오탐 제외를 풀었는지(주소 fp=1)
 */
export const hidesFalsePositives = (tab: Tab, showFP: boolean) => tab !== "removed" && !showFP;

/**
 * 행이 범위에 드는지
 *
 * @param row 자격증명 행(노출 여부·보관 상태)
 * @param tab 범위
 * @param removed 제거 확인된 행인지(records.ts의 isRemoved)
 */
export const inScope = (row: { exposed: boolean }, tab: Tab, removed: boolean) =>
  tab === "exposed" ? row.exposed && !removed : tab === "removed" ? removed : tab === "history" ? row.exposed : true;

export function filterQuery(key: FilterKey, values: string[] = []): string | null {
  if (!values.length) return null;
  return key === "tag" ? `j:${JSON.stringify(values)}` : filterURL(values);
}

// 대시보드 링크와 이전 저장 보기의 단계 이름을 목록 체크박스 값으로 통일한다.
const statusAliases = new Map<string, HandlingState>([
  ["pending", "NEW"], ["review", "ACTION_REQUIRED"], ["REVIEWING", "ACTION_REQUIRED"], ["action", "ACTION_REQUIRED"],
  ["done", "RESOLVED"], ["fp", "FALSE_POSITIVE"], ["ignored", "IGNORED"],
]);

export function filterValuesFromQuery(key: FilterKey, value: string): string[] {
  const values = filterValuesFromURL(value);
  // 예전 메뉴에서 두 항목을 모두 선택한 보기는 필터를 해제한 것과 같다.
  if (key === "value" && values.includes("dummy") && values.includes("real")) return [];
  if (key !== "status") return values;
  return [...new Set(values.map(item => statusAliases.get(item) ?? item))];
}

/**
 * 저장된 보기를 여는 주소 값(기본 범위·전체 분류는 주소에서 뺀다)
 *
 * @param view 저장된 보기
 * @param defaultTab 이 화면의 기본 범위
 */
export const viewParams = (view: SavedView, defaultTab: Tab): Record<string, string | null> => ({
  ...Object.fromEntries(FILTER_KEYS.map(key => [`f.${key}`, filterQuery(key, view.filters?.[key])])),
  check: isCheck(view.check) ? view.check : null, q: view.q || null, tab: view.tab === defaultTab ? null : view.tab, cat: view.cat === "all" ? null : view.cat, fp: (view.fp ?? view.showFP) ? "1" : null, sso: view.sso ? "1" : null, past: view.past ? "1" : null, site: view.site ?? null,
});

/**
 * 노출 중이거나 제거 확인을 기다리는 위치가 있고 그 값이 모두 예시로 보일 때만 "dummy"로 분류한다.
 *
 * @param c 자격증명 행
 */
export function valueShape(c: { exposures: { current: boolean; removal_pending?: boolean; dummy_value?: string }[] }): string[] {
  const shown = c.exposures.filter(e => e.current || e.removal_pending);
  return [shown.length && shown.every(e => e.dummy_value) ? "dummy" : "real"];
}

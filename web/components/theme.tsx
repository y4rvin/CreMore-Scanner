"use client";

/* 화면 테마: 다크 · 라이트 · 운영체제를 따르는 system
 * 고른 값은 이 기기에 저장해 새로고침 · 다음 접속에도 이어지고, 저장한 값이 없으면 다크로 시작한다(lib/theme-script.ts).
 * 고른 값은 <html>의 `data-theme`으로 붙이고 나머지는 콘솔 stylesheet가 한다. */

import { useSyncExternalStore } from "react";
import { THEME_STORAGE_KEY } from "@/lib/theme-script";

/** 테마 설정: system은 운영체제 테마를 따른다 */
type ThemePreference = "system" | "light" | "dark";
const LISTENERS = new Set<() => void>();
let current: ThemePreference = "dark";

/**
 * 값이 테마 설정인지 확인
 *
 * @param value 화면에서 받은 값
 * @returns "system" · "light" · "dark"이면 true
 */
function isThemePreference(value: unknown): value is ThemePreference {
  return value === "system" || value === "light" || value === "dark";
}

/** <html>의 data-theme에 반영한다. system이면 속성을 지워 운영체제 테마를 따르게 한다 */
function apply(value: ThemePreference) {
  const root = document.documentElement;
  if (value === "system") root.removeAttribute("data-theme");
  else root.setAttribute("data-theme", value);
}

/** 바뀐 설정을 구독한 화면에 알린다 (같은 값이면 알리지 않는다) */
function publish(value: ThemePreference) {
  if (current === value) return;
  current = value;
  LISTENERS.forEach(listener => listener());
}

/** 이 기기에 저장된 설정을 읽어 적용한다(저장한 값이 없거나 읽을 수 없으면 다크) */
function readPreference() {
  let value: string | null = null;
  try { value = window.localStorage.getItem(THEME_STORAGE_KEY); } catch { /* 저장소가 막혀 있으면 다크로 시작한다 */ }
  const next: ThemePreference = isThemePreference(value) ? value : "dark";
  apply(next);
  publish(next);
}

/** 다른 탭이 저장한 설정이 바뀌면 그 값을 따른다 */
function storageChanged(event: StorageEvent) {
  if (event.key === THEME_STORAGE_KEY || event.key === null) readPreference();
}

/** useSyncExternalStore용 구독: 첫 구독자가 생길 때 저장소 이벤트를 듣고 마지막 구독자가 빠지면 멈춘다 */
function subscribe(listener: () => void) {
  LISTENERS.add(listener);
  if (LISTENERS.size === 1) {
    window.addEventListener("storage", storageChanged);
    readPreference();
  }
  return () => {
    LISTENERS.delete(listener);
    if (LISTENERS.size === 0) window.removeEventListener("storage", storageChanged);
  };
}

/**
 * 테마를 바꾸고 이 기기에 저장
 *
 * @param value 새 테마 설정, 테마 설정이 아니면 무시한다. 새로고침 · 다음 접속에도 이어진다
 */
export function setThemePreference(value: unknown) {
  if (!isThemePreference(value) || typeof window === "undefined") return;
  apply(value);
  publish(value);
  try { window.localStorage.setItem(THEME_STORAGE_KEY, value); } catch { /* 기기 설정은 저장하지 못해도 된다 */ }
}

/**
 * 테마 설정을 구독하는 hook
 *
 * @returns 현재 테마 설정, 서버 렌더링 중에는 dark
 */
export function useThemePreference() {
  return useSyncExternalStore(subscribe, () => current, () => "dark" as ThemePreference);
}

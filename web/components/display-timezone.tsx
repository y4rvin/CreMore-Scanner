"use client";
import { DISPLAY_TIMEZONE_STORAGE_KEY } from "@/lib/client-config";

/* 날짜를 보여 줄 시간대(UTC · KST · 기기 현지): 기기별 설정(localStorage)이고, 바뀌면 모든 날짜를 다시 그린다 */

import { useSyncExternalStore } from "react";

/** 표시 시간대: UTC, 한국 표준시(Asia/Seoul), 기기 현지 시간대(LOCAL) */
export type DisplayTimezone = "UTC" | "Asia/Seoul" | "LOCAL";
/** 표시 시간대를 저장하는 localStorage 키 */
const TIMEZONE_STORAGE_KEY = DISPLAY_TIMEZONE_STORAGE_KEY;
const DEFAULT_TIMEZONE: DisplayTimezone = "Asia/Seoul";
let currentTimezone: DisplayTimezone = DEFAULT_TIMEZONE;
const LISTENERS = new Set<() => void>();

/**
 * 값이 표시 시간대인지 확인
 *
 * @param value 저장소나 화면에서 받은 값
 * @returns "UTC" · "Asia/Seoul" · "LOCAL"이면 true
 */
function isDisplayTimezone(value: unknown): value is DisplayTimezone {
  return value === "UTC" || value === "Asia/Seoul" || value === "LOCAL";
}

/** 바뀐 시간대를 구독한 화면에 알린다 (같은 값이면 알리지 않는다) */
function publish(value: DisplayTimezone) {
  if (currentTimezone === value) return;
  currentTimezone = value;
  LISTENERS.forEach(listener => listener());
}

/** 이 기기에 저장된 시간대를 읽어 반영한다 */
function readPreference() {
  try {
    const value = window.localStorage.getItem(TIMEZONE_STORAGE_KEY);
    publish(isDisplayTimezone(value) ? value : DEFAULT_TIMEZONE);
  } catch { /* 저장소는 없어도 된다. 메모리의 설정을 유지한다 */ }
}

/** 다른 탭이 저장한 시간대가 바뀌면 다시 읽는다 */
function storageChanged(event: StorageEvent) {
  if (event.key === TIMEZONE_STORAGE_KEY || event.key === null) readPreference();
}

/** useSyncExternalStore용 구독: 첫 구독자가 생길 때 저장소 이벤트를 듣고 마지막 구독자가 빠지면 멈춘다 */
function subscribe(listener: () => void) {
  LISTENERS.add(listener);
  if (LISTENERS.size === 1) {
    window.addEventListener("storage", storageChanged);
    // hydration 뒤에 읽어야 서버 HTML과 클라이언트의 첫 렌더가 같다
    readPreference();
  }
  return () => {
    LISTENERS.delete(listener);
    if (LISTENERS.size === 0) window.removeEventListener("storage", storageChanged);
  };
}

/**
 * 현재 표시 시간대
 *
 * @returns 기기에 저장한 시간대, 서버 렌더링 중에는 기본값 Asia/Seoul
 */
export function getDisplayTimezone(): DisplayTimezone {
  return typeof window === "undefined" ? DEFAULT_TIMEZONE : currentTimezone;
}

/**
 * 표시 시간대를 바꾸고 이 기기에 저장
 *
 * @param value 새 시간대, 표시 시간대가 아니면 무시한다
 */
export function setDisplayTimezone(value: unknown) {
  if (!isDisplayTimezone(value) || typeof window === "undefined") return;
  publish(value);
  try { window.localStorage.setItem(TIMEZONE_STORAGE_KEY, value); } catch { /* 기기 설정은 저장하지 못해도 된다 */ }
}

/**
 * 표시 시간대를 구독하는 hook
 *
 * 대시보드는 기존 루트에서 한 번만 구독한다. 모든 날짜를 다시 그려도 자식 컴포넌트, 선택한 행, 열린 화면,
 * 저장하지 않은 입력이 그대로 남는다.
 *
 * @returns 현재 표시 시간대
 */
export function useDisplayTimezone() {
  return useSyncExternalStore(subscribe, getDisplayTimezone, () => DEFAULT_TIMEZONE);
}

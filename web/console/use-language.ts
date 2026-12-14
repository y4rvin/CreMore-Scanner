"use client";
/* 1. 화면 언어를 구독한다. 2. 한국어·영어 문구 선택 함수를 돌려준다. */
import { useCallback } from "react";
import { useLocale } from "@/components/locale";
import type { Say } from "@/console/text";


/**
 * 현재 언어의 문구 고르기 함수를 읽는 hook
 *
 * @returns 언어가 바뀔 때만 새로 만드는 문구 고르기 함수
 */
export function useL(): Say {
  const locale = useLocale();
  return useCallback((ko: string, en: string) => (locale === "en" ? en : ko), [locale]);
}

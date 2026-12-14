"use client";
import { RULE_PATTERN_MAX } from "@/lib/client-contract";
import { RULE_PREVIEW_DEBOUNCE_MS, RULE_PREVIEW_SAMPLE_MAX_BYTES, RULE_PREVIEW_TIMEOUT_MS } from "@/lib/client-config";

/* 룰 패턴 미리보기 hook: 운영자가 쓴 패턴을 Web Worker에서 돌려 맞는 곳을 알려 준다
 *
 * 1. 패턴·예시가 한도를 넘으면 돌리지 않고 too-large로 알린다
 * 2. 입력이 잠시 멈추면 Worker를 만들어 패턴·예시·제외 단어·키워드를 보낸다
 * 3. 제한 시간 안에 답이 없으면 Worker를 끝내고 timeout으로 알린다 (오래 걸리는 정규식이 화면을 멈추지 않게 한다)
 *
 * 예시는 이 브라우저 안에서만 쓰며 서버로 보내거나 남기지 않는다.
 */

import { useEffect, useState } from "react";

import { type Hit, splitList } from "./regex";

type Preview = { key: string; hits: Hit[] | null; state: "done" | "timeout" | "unavailable" | "too-large" };

/**
 * 운영자 패턴을 UI 스레드 밖에서 돌려 예시의 일치 구간을 얻는다
 *
 * @param expr 패턴
 * @param sample 예시 글
 * @param excluded 제외 단어 (쉼표로 나눈 글)
 * @param keywords 키워드 (같은 형식)
 * @returns { key, hits, state }: state가 done이면 hits에 맞은 구간, timeout·unavailable·too-large면 hits는 null, 예시가 비었거나 계산 중이면 pending
 */
export function usePreview(expr: string, sample: string, excluded: string, keywords: string) {
  const key = JSON.stringify([expr, sample, excluded, keywords]);
  const [result, setResult] = useState<Preview | null>(null);
  useEffect(() => {
    if (!sample) return;
    // 1. 패턴·예시가 한도를 넘으면 돌리지 않는다
    if (expr.length > RULE_PATTERN_MAX || new TextEncoder().encode(sample).length > RULE_PREVIEW_SAMPLE_MAX_BYTES) {
      setResult({ key, hits: null, state: "too-large" });
      return;
    }
    let worker: Worker | undefined;
    let deadline: ReturnType<typeof setTimeout> | undefined;
    const finish = (state: Preview["state"], hits: Hit[] | null = null) => {
      clearTimeout(deadline);
      worker?.terminate();
      setResult({ key, hits, state });
    };
    // 2. 입력이 멈춘 뒤 Worker로 계산한다
    const debounce = setTimeout(() => {
      try {
        worker = new Worker(new URL("./preview.worker.ts", import.meta.url));
        worker.onmessage = event => finish("done", event.data);
        worker.onerror = () => finish("unavailable");
        // 3. 제한 시간 안에 답이 없으면 끝낸다
        deadline = setTimeout(() => finish("timeout"), RULE_PREVIEW_TIMEOUT_MS);
        worker.postMessage({ expr, sample, excluded: splitList(excluded), keywords: splitList(keywords) });
      } catch { finish("unavailable"); }
    }, RULE_PREVIEW_DEBOUNCE_MS);
    return () => { clearTimeout(debounce); clearTimeout(deadline); worker?.terminate(); };
  }, [key, expr, sample, excluded, keywords]);
  return result?.key === key ? result : { key, hits: null, state: "pending" as const };
}

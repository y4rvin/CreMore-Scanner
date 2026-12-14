"use client";

/* 목록의 페이지 이동: 지나온 페이지 위치(cursor 또는 offset)와 처음·이전·다음 버튼 */

import { useState } from "react";

import { useL } from "@/console/use-language";

/**
 * 지나온 페이지 위치를 기억하는 hook
 *
 * 방문한 위치만 기억한다. 행을 쌓거나 요청하지 않은 페이지를 미리 읽지 않는다.
 *
 * @param key 목록을 구별하는 키(보통 목록 경로), 바뀌면 첫 페이지부터 다시 시작한다
 * @param initial 첫 페이지의 위치 (cursor면 null, offset이면 0)
 * @returns 현재 위치(position)와 페이지 번호(page), 이전·다음·처음으로 가는 함수
 */
export function usePageHistory<T extends string | number | null>(key: string | null, initial: T) {
  const [state, setState] = useState<{ key: string | null; positions: T[] }>({ key, positions: [initial] });
  const positions = state.key === key ? state.positions : [initial];
  const reset = () => setState({ key, positions: [initial] });
  return {
    position: positions[positions.length - 1], page: positions.length,
    previous: () => setState({ key, positions: positions.length > 1 ? positions.slice(0, -1) : positions }),
    next: (position: T) => setState({ key, positions: [...positions, position] }), reset,
  };
}

/**
 * 목록 아래의 페이지 이동 버튼 (처음·이전·다음). 쪽이 하나뿐이면 그리지 않는다
 *
 * @param label 목록 이름 (탐색 영역 이름과 표시 문구에 쓴다)
 * @param hasNext 다음 페이지가 있는지
 * @param loading 읽는 중이면 버튼을 막는다
 */
export function PageNavigation({ label, page, hasNext, loading, previous, next, reset }: {
  label: string; page: number; hasNext: boolean; loading: boolean; previous: () => void; next: () => void; reset: () => void;
}) {
  const L = useL();
  // 쪽이 하나뿐이면(앞도 뒤도 없음) 막힌 단추 세 개만 남으니 그리지 않는다
  if (page <= 1 && !hasNext) return null;
  return <nav className="list-foot" aria-label={label} style={{ flexWrap: "wrap", gap: 8 }}>
    <span>{label} · {L(`${page}페이지`, `Page ${page}`)}</span>
    <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
      <button type="button" className="ghost-btn" disabled={page <= 1 || loading} onClick={reset}>{L("처음", "First")}</button>
      <button type="button" className="ghost-btn" disabled={page <= 1 || loading} onClick={previous}>{L("이전", "Previous")}</button>
      <button type="button" className="ghost-btn" disabled={!hasNext || loading} onClick={next}>{L("다음", "Next")}</button>
    </div>
  </nav>;
}

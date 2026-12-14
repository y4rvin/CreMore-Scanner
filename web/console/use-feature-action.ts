"use client";

import { useEffect, useRef } from "react";

import type { Route } from "@/console/nav";
import type { ViewProps } from "@/console/shell";

/**
 * 통합 검색이 고른 기능의 창·메뉴를 화면의 데이터와 요소가 준비된 뒤 한 번 연다.
 *
 * 화면이 명시한 동작만 허용한다. 닫은 창이 새로고침·뒤로 가기로 다시 열리지 않도록
 * 기능을 열면 feature 매개변수를 현재 이력에서 지운다. Strict Mode의 effect 재실행도 한 번으로 묶는다.
 *
 * @param navigation 현재 화면 경로와 매개변수 변경 함수
 * @param ready 기능을 열 화면의 데이터와 요소가 준비됐는지
 * @param actions 이 화면에서 열 수 있는 창·메뉴·위치 이동
 */
export function useFeatureAction({ route, setParams }: Pick<ViewProps, "route" | "setParams">, ready: boolean, actions: Record<string, () => void>) {
  const current = useRef(actions);
  current.current = actions;
  const handled = useRef<Route | null>(null);

  useEffect(() => {
    const feature = route.params.get("feature");
    if (!ready || !feature || !Object.hasOwn(current.current, feature) || handled.current === route) return;
    handled.current = route;
    current.current[feature]();
    setParams({ feature: null }, { replace: true });
  }, [route, ready, setParams]);
}

"use client";
/* 1. 여러 설정 화면의 행과 변경 안내를 표시한다.
 * 2. 저장 결과를 반영하고 알림과 재조회 신호를 전달한다. */
import { type ReactNode, useState } from "react";
import { reasonText, send, useSaved } from "@/console/data";
import { useToast } from "@/console/layer";
import { actorLabel } from "@/console/labels";
import { fmtDT, type Say } from "@/console/text";
import { useL } from "@/console/use-language";


/** 마지막 변경자와 변경 시각 */
export type Changed = { updated_by: string | null; updated_at: string | null };


/**
 * 마지막 변경 안내
 *
 * @param view 변경자·변경 시각
 * @param L 언어 선택 함수
 * @param locale 표시 언어
 * @param fallback 변경 기록이 없을 때 보일 글
 * @returns "마지막 변경: <사람> · <시각>", 기록이 없으면 fallback
 */
export function whoChanged(view: Changed, L: Say, locale: "ko" | "en", fallback: string) {
  if (!view.updated_by) return fallback;
  const by = actorLabel(view.updated_by, L);
  return L(`마지막 변경: ${by}${view.updated_at ? ` · ${fmtDT(view.updated_at, locale)}` : ""}`, `Last changed by ${by}${view.updated_at ? ` · ${fmtDT(view.updated_at, locale)}` : ""}`);
}


/**
 * 설정 한 줄: 제목·설명·상태와 오른쪽 컨트롤, 그 아래 덧붙일 내용
 *
 * @param title 설정 이름
 * @param text 설정 설명
 * @param state 설명 아래에 보일 현재 상태
 * @param control 오른쪽에 둘 컨트롤(스위치·버튼)
 * @param children 설명 아래에 덧붙일 내용
 */
export function Row({ title, text, state, control, children }: { title: ReactNode; text: ReactNode; state?: ReactNode; control?: ReactNode; children?: ReactNode }) {
  return <div className="set-row">
    <div className="set-text"><b>{title}</b><p>{text}</p>{state ? <div className="set-state">{state}</div> : null}{children}</div>
    {control}
  </div>;
}


/**
 * 응답이 새 설정 값인 PUT: 바로 보이고, 콘솔의 다른 곳에 알리고, 거절은 말로 알린다
 *
 * @param replace 응답으로 화면 값을 바꾸는 함수
 * @returns { busy, save(path, body, done?) }, save는 성공하면 true
 */
export function useSave<T>(replace: (value: T) => void) {
  const L = useL();
  const toast = useToast();
  const saved = useSaved();
  const [busy, setBusy] = useState(false);
  const save = async (path: string, body: unknown, done?: string) => {
    setBusy(true);
    try {
      replace(await send<T>(path, "PUT", body));
      saved();
      toast(done ?? L("저장했습니다", "Saved"));
      return true;
    } catch (reason) {
      toast(reasonText(reason, L), "bad");
      return false;
    } finally { setBusy(false); }
  };
  return { busy, save };
}

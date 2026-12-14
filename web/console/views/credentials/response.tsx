"use client";

/* 목록·상세·배정 화면의 처리 상태 이름과 칩. */
import { type CredentialRecord, type HandlingState, isRemoved, recordState, recordStatus, revoked } from "@/console/records";
import { type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { StatusTag } from "@/console/ui";

const WORDS: Partial<Record<HandlingState, [string, string]>> = {
  // 조치 전 → 조치 중 → 조치 완료: 검토 중은 조치 중에 합친다
  NEW: ["조치 전", "Not started"], REVIEWING: ["조치 중", "Remediating"],
  ACTION_REQUIRED: ["조치 중", "Remediating"], RESOLVED: ["조치 완료", "Resolved"],
  FALSE_POSITIVE: ["오탐", "False positive"], IGNORED: ["예외 처리", "Accepted exception"],
};

/** 처리 상태의 표시 이름. */
export const responseLabel = (state: HandlingState, L: Say) => WORDS[state] ? L(...WORDS[state]) : state;

/** 목록·상세·배정 화면이 함께 쓰는 현재 처리 상태 칩. */
export function ResponseTag({ c }: { c: CredentialRecord }) {
  const L = useL();
  const state = recordState(c);
  if (!state) return <StatusTag status={null} />;
  const tip = state === "RESOLVED" && !isRemoved(c) && !revoked(c) ? L("해결로 표시했을 뿐, 평문 제거·키 폐기는 확인하지 않았습니다.",
    "Marked resolved; plaintext removal and key retirement are not verified.")
    : state === "IGNORED" && c.exception ? `${L("사유", "Reason")}: ${c.exception.reason}\n${c.exception.by}${c.exception.at ? ` · ${c.exception.at.slice(0, 10)}` : ""}` : undefined;
  return <span className={`st st-${recordStatus(c) ?? "pending"}`} data-tip={tip} tabIndex={tip ? 0 : undefined}>{responseLabel(state, L)}</span>;
}

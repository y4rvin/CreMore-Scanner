/* 1. 룰 화면이 쓰는 재수집 사유를 정의한다.
 * 2. 현재 언어에 맞는 표시 문구를 반환한다. */
import type { Say } from "@/console/text";


// 다시 수집해야 하는 이유, 읽는 사람의 말로
const REASONS: Record<string, [string, string]> = {
  CONTRACT_CHANGED: ["탐지 룰이 바뀐 뒤 다시 수집하지 않았습니다", "Detection rules changed and nothing has been collected since"],
};

/**
 * 판정을 막는 사유 코드를 말로
 *
 * @param code 사유 코드(예: "CONTRACT_CHANGED")
 * @param L 언어 선택 함수
 * @returns 문구, 모르는 코드면 단어로 푼 코드
 * @example reasonWords("FOO_BAR", L) // "Foo Bar"
 */
export function reasonWords(code: string, L: Say): string {
  const known = REASONS[code];
  if (known) return L(...known);
  return code.split("_").filter(Boolean).map(word => word[0] + word.slice(1).toLowerCase()).join(" ");
}

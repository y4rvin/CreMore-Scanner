/* 대시보드가 쓰는 언어와 API가 돌려주는 코드의 표시 이름
 *
 * 사용자에게 보이는 문구는 쓰는 자리에서 두 언어로 함께 쓴다(`localize(locale, english, korean)`). 그래야 읽는 사람이
 * 다른 곳의 키를 찾지 않고 화면이 실제로 하는 말을 본다. 여기 표로 두는 것은 API의 열거값뿐이다. 같은 코드가 여러 화면에
 * 나오고 어디서나 같은 말로 읽혀야 하기 때문이다.
 *
 * `enumLabel`은 번역이 없으면 코드 자체를 보여 준다. 번역하지 않은 상태가 빈칸이나 엉뚱한 말 대신 그대로 보인다.
 */

import { createContext, useContext } from "react";


/** 화면 언어 */
export type Locale = "ko" | "en";

/** 현재 화면 언어 (기본 ko) */
export const LocaleContext = createContext<Locale>("ko");

/**
 * 화면 언어에 맞는 문구를 고름
 *
 * @param locale 화면 언어
 * @param english 영어 문구
 * @param korean 한국어 문구
 * @returns locale이 ko면 korean, 아니면 english
 */
export const localize = (locale: Locale, english: string, korean: string) =>
  locale === "ko" ? korean : english;

/**
 * 현재 화면 언어를 읽는 hook
 *
 * @returns LocaleContext의 언어
 */
export function useLocale() {
  return useContext(LocaleContext);
}

/** API 열거값(대문자 코드)의 한국어 표시 이름 — 한 낱말 상태는 "~됨" 대신 명사(만료·해결·연결 완료) */
const LOCALIZED_ENUMS: Record<string, string> = {
  ACTIVE: "활성",
  ENABLED: "사용 중",
  ACTION_REQUIRED: "조치 필요",
  CANCELLED: "취소",
  CAPPED: "한도 도달",
  COMPLETE: "완료",
  COMPLETED: "완료",
  CONNECTED: "연결 완료",
  CRITICAL: "심각",
  DISABLED: "비활성",
  DETECTED: "탐지",
  FAILED: "실패",
  FALSE_POSITIVE: "오탐",
  HIGH: "높음",
  // 자격증명 목록 처리 상태·감사 기록 결과가 같은 이름을 쓴다
  IGNORED: "예외 처리",
  INACTIVE: "비활성",
  INVALID: "유효하지 않음",
  ISOLATED: "분리",
  LEARNING: "학습 중",
  LOW: "낮음",
  MEDIUM: "보통",
  NOT_CONFIGURED: "미설정",
  PARTIAL: "일부 완료",
  PENDING: "확인 중",
  LOADED: "불러옴",
  PROFILE_READY: "프로필 준비",
  REGISTERED: "등록 완료",
  DASHBOARD_UNSUPPORTED: "대시보드 실행 미지원",
  QUEUED: "대기 중",
  READY: "준비 완료",
  ACCOUNT_UNVERIFIED: "계정 미확인",
  LOGIN_REQUIRED: "로그인 필요",
  ERROR: "오류",
  NO_CREDENTIALS: "AWS 로그인 없음",
  REMOVED: "제거",
  RESOLVED: "해결",
  RUNNING: "실행 중",
  SUPERVISED: "관리 중",
  UNKNOWN: "미확인",
  VALID: "유효",
  VERIFIED: "검증 완료",
  NOT_VERIFIED: "미검증",
  RESTRICTED: "권한 제한",
  REJECTED: "인증 거부",
  INDETERMINATE: "확인 실패",
  UNSUPPORTED: "미지원",
  REVOKED: "연결 사용 중단",
  EXPIRED: "만료",
  EXPIRING_SOON: "곧 만료",
  SCANNING: "스캔 중",
  ENRICHING: "정보 보강 중",
  CANCELLING: "중지 요청 중",
  BATCH: "일괄 수집",
  STREAM: "연속 수집",
  INPUT: "입력 수집",
  COMPOSITE: "복합 수집",
  ANALYSIS: "분석",
  INVENTORY: "조직 인벤토리",
  OBSERVED: "실제 관측",
  INFERRED: "추론",
  POTENTIAL: "잠재 권한",
  READ: "읽기",
  WRITE: "쓰기",
  SUCCEEDED: "성공",
  DENIED: "거부",
  REMEDIATING: "조치 중",
  OPEN: "미해결",
  TRIAGED: "분류 완료",
  NOT_COLLECTED: "미수집",
  NOT_FOUND_OR_NOT_VISIBLE: "없음 또는 접근 불가 · 미확인",
  MANAGEMENT: "관리 이벤트",
  DATA: "데이터 이벤트",
  EVENT_HISTORY: "이벤트 기록",
  CLOUDTRAIL_LAKE: "CloudTrail Lake",
  OPTIONAL: "선택 기능",
  EXPOSURE: "노출 지점",
  CREDENTIAL: "자격증명",
  SESSION: "세션",
  IDENTITY: "인증 주체",
  WORKLOAD: "워크로드",
  ACTION: "작업",
  RESOURCE: "리소스",
  ACCESS_PERMISSION: "연동 권한 부족",
  ACCESS_AUTH: "연동 인증·설정 불일치",
  ACCESS_RESTRICTED: "연동 접근 제한",
  ACCESS_UNKNOWN: "원인 미확인",
};

/**
 * API 열거값을 화면 언어로 씀
 *
 * @param value API 코드 (예: 'NOT_CONFIGURED')
 * @param locale 화면 언어
 * @returns 한국어는 표의 이름(없으면 '_'를 공백으로 바꾼 코드), 영어는 첫 글자만 대문자인 문장형
 * @example enumLabel('NOT_CONFIGURED', 'ko') // '미설정'
 * @example enumLabel('NOT_CONFIGURED', 'en') // 'Not configured'
 */
export function enumLabel(value: string, locale: Locale) {
  const normalized = value.toUpperCase();
  return locale === "ko"
    ? LOCALIZED_ENUMS[normalized] || value.replaceAll("_", " ")
    : value.toLowerCase().replaceAll("_", " ").replace(/^./, (letter) => letter.toUpperCase());
}

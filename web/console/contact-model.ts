/* 1. 연락 채널의 공개 응답 계약을 정의한다.
 * 2. 목록 입력을 정규화한다. 설정 화면과 응답 창이 함께 쓴다. */

/** 연락 창이 읽는 값: CreMore가 보내는 채널과 보낼 수 있는 곳 */
export type ContactChannels = { mail: boolean; slack: boolean; allowed_domains: string[]; allowed_channels: string[]; console_url?: string | null };


/**
 * 관리자가 입력한 목록을 항목으로 나눔 (쉼표·세미콜론·공백·줄바꿈으로 나누고 중복을 뺀다)
 *
 * @param text 입력한 목록
 * @returns 항목 배열
 * @example listOf('a.com, b.com;a.com') // ['a.com', 'b.com']
 */
export function listOf(text: string): string[] {
  return Array.from(new Set(text.split(/[\s,;]+/).map(item => item.trim()).filter(Boolean)));
}

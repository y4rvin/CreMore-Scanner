/* 서버 진단: 요청 본문·헤더·URL·예외 문구에는 인증 값이 있을 수 있어 고정 코드만 기록한다. */

/** 실패 코드를 남긴다. 예외 객체나 요청 데이터는 로거에 전달하지 않는다. */
export function serverWarning(code: string) {
  console.warn(`[WARN] ${code}`);
}

/** 인증·출처·서명 형식 거절을 별도 태그로 남긴다. */
export function serverRefusal(code: string) {
  console.warn(`[!] ${code}`);
}

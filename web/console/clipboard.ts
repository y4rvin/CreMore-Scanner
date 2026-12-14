/** 글을 클립보드에 넣는다. 클립보드 API가 없거나 거절하면(보안 연결이 아닌 주소, 브라우저 권한 등) 브라우저의
 * 복사 명령으로 한 번 더 시도한다. 둘 다 안 되면 거절된 약속을 돌려준다 */
export async function copyText(text: string): Promise<void> {
  try {
    if (navigator.clipboard) { await navigator.clipboard.writeText(text); return; }
  } catch { /* 아래 방식으로 다시 시도 */ }
  const previous = document.activeElement as HTMLElement | null;
  const area = document.createElement("textarea");
  area.value = text;
  area.setAttribute("readonly", "");
  area.style.position = "fixed";
  area.style.top = "0";
  area.style.opacity = "0";
  document.body.appendChild(area);
  area.select();
  try {
    // 한계: execCommand는 표준에서 빠질 예정이지만 클립보드 API가 막힌 곳에서 쓸 수 있는 유일한 길이다
    if (!document.execCommand("copy")) throw new Error("copy command refused");
  } finally {
    area.remove();
    previous?.focus?.({ preventScroll: true });
  }
}

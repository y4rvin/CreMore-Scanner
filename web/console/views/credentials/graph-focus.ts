/* 관계 그림의 확대(노드를 누르면 그 노드로 줌인). 순수 함수라 시험이 바로 읽는다 */

/** 노드를 골랐을 때 적어도 이만큼 확대한다 */
export const FOCUS_ZOOM = 1.4;

/**
 * 확대한 그림의 가운데에 올 점: 고른 노드를 가운데로 옮기되, 그림 밖(빈 곳)이 보이지 않게 가장자리에서 멈춘다. 확대하지 않았으면 그림 가운데
 *
 * @param w 그림 너비(viewBox)
 * @param h 그림 높이(viewBox)
 * @param x 노드 가운데 x
 * @param y 노드 가운데 y
 * @param zoom 확대 배율
 * @returns 가운데에 올 점(viewBox 단위) — translate(w/2, h/2) scale(zoom) translate(-x, -y)로 쓴다
 * @example focusCenter(600, 200, 0, 0, 2) // { x: 150, y: 50 } — 왼쪽 위 끝 노드는 그림 끝이 화면 끝에 닿는 데서 멈춘다
 */
export function focusCenter(w: number, h: number, x: number, y: number, zoom: number) {
  if (zoom <= 1) return { x: w / 2, y: h / 2 };
  const clamp = (v: number, size: number) => Math.min(size - size / 2 / zoom, Math.max(size / 2 / zoom, v));
  return { x: clamp(x, w), y: clamp(y, h) };
}

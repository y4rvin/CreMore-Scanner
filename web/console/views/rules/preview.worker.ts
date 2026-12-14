/* 패턴 미리보기 Worker: 받은 패턴·예시로 일치 구간(hits)을 계산해 돌려준다 */

import { hits } from "./regex";

// 예시는 이 브라우저 안에서만 쓴다. 계산이 오래 걸리면 호출한 쪽이 Worker를 끝낸다.
self.onmessage = (event: MessageEvent<{ expr: string; sample: string; excluded: string[]; keywords: string[] }>) => {
  const { expr, sample, excluded, keywords } = event.data;
  self.postMessage(hits(expr, sample, excluded, keywords));
};

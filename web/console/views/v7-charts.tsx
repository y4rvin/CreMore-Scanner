"use client";

/* 카드의 그림: 비율 원형과 8주 추이 곡선(자격증명 노출 현황이 쓴다) */
import { useId, type CSSProperties } from "react";
import { useLocale } from "@/components/locale";
import { num } from "@/console/text";
import { cls } from "@/console/ui";

/** 비율 원형(대응 현황·비활성화 현황): 가운데 비율과 아래 글. tone은 채운 고리 색(기본 초록). --C(둘레)는 화면이 뜰 때 고리를 감는 효과의 시작 값 */
export function Ring({ percent, caption, tone = "var(--ok)" }: { percent: number; caption: string; tone?: string }) {
  const round = 2 * Math.PI * 46, arc = round * percent / 100;
  return <div className="v6-ring-wrap">
    <svg className="v6-ring" viewBox="0 0 120 120" aria-hidden="true">
      <circle cx="60" cy="60" r="46" fill="none" stroke="var(--surface-3)" strokeWidth="11" />
      {percent ? <circle className="v6-ring-p" cx="60" cy="60" r="46" fill="none" stroke={tone} strokeWidth="11" strokeLinecap="round"
        strokeDasharray={`${arc.toFixed(1)} ${round.toFixed(1)}`} transform="rotate(-90 60 60)" style={{ "--C": round.toFixed(1) } as CSSProperties} /> : null}
    </svg>
    <div className="v6-ring-c"><b className="num">{percent}%</b><span>{caption}</span></div>
  </div>;
}

/**
 * 점들을 지나는 부드러운 곡선(단조 3차: 값 사이에서 위아래로 튀지 않는다)
 *
 * @param pts 그림 좌표의 점(x 오름차순)
 * @returns SVG path d
 */
function smoothPath(pts: [number, number][]) {
  const n = pts.length;
  if (n < 2) return "";
  const dx: number[] = [], m: number[] = [], t: number[] = [];
  for (let i = 0; i < n - 1; i++) { dx[i] = pts[i + 1][0] - pts[i][0]; m[i] = (pts[i + 1][1] - pts[i][1]) / dx[i]; }
  t[0] = m[0]; t[n - 1] = m[n - 2];
  for (let i = 1; i < n - 1; i++) t[i] = m[i - 1] * m[i] <= 0 ? 0 : (m[i - 1] + m[i]) / 2;
  for (let i = 0; i < n - 1; i++) {
    if (m[i] === 0) { t[i] = 0; t[i + 1] = 0; continue; }
    const a = t[i] / m[i], c = t[i + 1] / m[i], h = a * a + c * c;
    if (h > 9) { const k = 3 / Math.sqrt(h); t[i] = k * a * m[i]; t[i + 1] = k * c * m[i]; }
  }
  const f = (v: number) => v.toFixed(2);
  let d = `M${f(pts[0][0])},${f(pts[0][1])}`;
  for (let i = 0; i < n - 1; i++) {
    const h = dx[i] / 3;
    d += ` C${f(pts[i][0] + h)},${f(pts[i][1] + t[i] * h)} ${f(pts[i + 1][0] - h)},${f(pts[i + 1][1] - t[i + 1] * h)} ${f(pts[i + 1][0])},${f(pts[i + 1][1])}`;
  }
  return d;
}

/**
 * 추이 눈금 최댓값: 0·절반·최댓값 세 눈금이 둥근 수가 되게. 1,000 아래는 4의 배수(최소 4 — 절반도 정수),
 * 그 위는 1·1.2·1.5·2·2.5·3·4·5·6·8×10ⁿ 가운데 가장 큰 값 이상인 첫 수(27,492 → 30,000·절반 15,000 — 4의 배수만으로는 27,492·13,746이 눈금이 됐다)
 *
 * @param top 가장 큰 값
 * @returns 눈금 최댓값
 */
function axisMax(top: number): number {
  const small = Math.max(4, Math.ceil(top / 4) * 4);
  if (small < 1000) return small;
  const unit = 10 ** Math.floor(Math.log10(top));
  return [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].map(k => k * unit).find(step => step >= top) ?? 10 * unit;
}

/** 추이 곡선(직선으로 꺾지 않고 부드러운 곡선 · 흰 선 · 점): 눈금 3줄, 선 아래 옅은 빛, 점마다 풍선, 마지막 점은 채운다 */
export function LineChart({ values, labels, what }: { values: number[]; labels: string[]; what: string }) {
  const gid = `lc${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`, locale = useLocale();
  const max = axisMax(Math.max(...values)), pad = 6, n = values.length;
  // 눈금 글은 천 단위 쉼표로 한 줄, 왼쪽 몫은 가장 긴 눈금에 맞춘다 — 24px 칸에서 "27492"가 "274"/"92"로 쪼개졌다
  const ticks = [0, 0.5, 1].map(f => num(Math.round(max * (1 - f)), locale)), gutter = Math.max(34, Math.max(...ticks.map(t => t.length)) * 7 + 12);
  // 점이 둘 미만(빈 추이·한 주)이면 선을 그리지 않는다 — 빈 값에서 "M" 없는 path가 되어 브라우저가 거절했다(콘솔 오류)
  const x = (i: number) => n < 2 ? 50 : pad + i / (n - 1) * (100 - 2 * pad), y = (v: number) => 100 - v / max * 100;
  const line = n < 2 ? "" : smoothPath(values.map((v, i) => [x(i), y(v)]));
  const area = line && `${line} L${x(n - 1).toFixed(2)},100 L${x(0).toFixed(2)},100 Z`;
  // 모든 값이 0이면 선·점을 옅게(바닥에 붙은 진한 파랑 선이 "변화가 있다"처럼 보였다)
  return <div className={cls("lc", values.every(v => v === 0) && "lc-zero")} style={{ "--lc-gutter": `${gutter}px` } as CSSProperties} role="img" aria-label={`${what}: ${values.join(", ")}`}>
    <div className="lc-plot">
      {[0, 0.5, 1].map((f, i) => <span key={f} className="lc-grid" style={{ top: `${f * 100}%` }}><em className="num">{ticks[i]}</em></span>)}
      <svg className="lc-line" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
        <defs><linearGradient id={gid} x1="0" y1="0" x2="0" y2="1"><stop offset="0" className="lc-fill-top" /><stop offset="1" className="lc-fill-bottom" /></linearGradient></defs>
        {line ? <><path className="lc-area" d={area} fill={`url(#${gid})`} />
          <path className="lc-stroke" d={line} fill="none" strokeWidth="2" vectorEffect="non-scaling-stroke" strokeLinecap="round" /></> : null}</svg>
      {values.map((v, i) => <span key={i} className={cls("lc-dot", i === n - 1 && "last")} tabIndex={0} style={{ left: `${x(i)}%`, top: `${y(v)}%`, "--i": i } as CSSProperties}
        data-tip={`${labels[i]} · ${what} ${num(v, locale)}`} />)}
    </div>
    <div className="lc-x">{labels.map((label, i) => <span key={i} className="num" style={{ left: `${x(i)}%` }}>{label}</span>)}</div>
  </div>;
}

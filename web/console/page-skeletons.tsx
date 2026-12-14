"use client";

/* 화면마다 처음 불러오는 동안의 빈 틀: 그 화면의 실제 구성(요약 카드·탭·카드·표 열 수)을 같은 클래스로 그린다
 *
 * 화면 코드를 받는 동안(app.tsx), 설치 준비를 확인하는 동안(shell.tsx), 화면이 첫 데이터를 기다리는 동안(각 화면)이 모두 이 모양을 써서
 * 단계가 바뀌어도 틀이 흔들리지 않는다. 화면의 틀(요약 카드 수·탭 수·카드 순서·표 열)을 바꾸면 여기도 함께 고친다. */

import { type ReactNode } from "react";
import { navItem, navOwn, readRoute, type ViewId } from "@/console/nav";
import { PageHead, PageLoading, SkBar, SkCard, SkTabs, SkTiles } from "@/console/ui";
import { useL } from "@/console/use-language";

const upTo = (n: number) => Array.from({ length: n }, (_, i) => i);
const search = <SkBar className="sk-search" />;
const btn = <SkBar className="sk-btn" />;
/** 결과 수 줄(필터를 건 목록) */
const applied = <div className="applied"><SkBar w="120px" /></div>;

/** 열린 노출 카드(대시보드): 큰 수 → 위험 막대와 범례 → 추이 그래프 */
const openCard = (legend: number) => <section className="card v6-card v7-card">
  <div className="v7-ch"><SkBar className="sk-head" /></div>
  <div className="v7-open-top"><SkBar w="80px" h="40px" /><SkBar w="30%" h="20px" /></div>
  <div className="v7-open-risk sk-stack"><SkBar w="100%" h="14px" />{upTo(legend).map(i => <SkBar key={i} w={`${60 - i * 8}%`} />)}</div>
  <div className="v7-open-chart"><SkBar w="100%" h="205px" /></div>
</section>;

/** 대시보드: 요약 셋 → 연동 필요 띠 → 조치율 고리·열린 노출 → 순위 카드 셋 → 최근 노출 */
function DashboardSkeleton() {
  const head = <div className="v6-h"><SkBar className="sk-head" /></div>;
  const rank = (n: number) => <div className="v6-rank">{upTo(n).map(i => <div key={i} className="v6-rr"><SkBar w="70%" /><SkBar w={`${40 + i * 12}%`} /></div>)}</div>;
  return <div className="v7">
    <div className="v7-kpis">{upTo(3).map(i => <div key={i} className="v7-kpi">
      <span className="v7-kpi-h"><span className="v7-kpi-ic"><SkBar className="sk-fill" /></span><SkBar w={`${50 + i * 8}%`} /></span>
      <span className="v7-kpi-v"><SkBar className="sk-num" /></span>
      <span className="v7-kpi-s"><SkBar w="45%" /></span>
    </div>)}</div>
    <section className="v7-gaps"><SkBar w="90px" /><div className="v7-gaps-list">{[220, 220, 160, 140, 220].map((w, i) => <SkBar key={i} className="sk-cell" w={`${w}px`} />)}</div></section>
    <div className="v7-row">
      <section className="card v6-card v6-score">{head}<div className="v6-score-body"><SkBar className="sk-ring" /><SkBar w="60%" /></div></section>
      {openCard(2)}
    </div>
    <div className="v6-row v6-row3">{[3, 5, 5].map((n, i) => <section key={i} className="card v6-card">{head}{rank(n)}</section>)}</div>
    <section className="card v6-card v6-recent">{head}<div className="recent v6-recent-list">{upTo(6).map(i => <span key={i} className="sk-recent">
      <SkBar className="sk-logo" w="26px" h="26px" /><span className="r-text"><SkBar w="60%" /><SkBar w="80%" /></span><SkBar w="48px" />
    </span>)}</div></section>
  </div>;
}

/** 자격증명 목록(노출·발급): 요약 일곱 → 검색·정렬·보기 도구, 필터 칩, 결과 수, 표 */
function CredentialsSkeleton() {
  return <>
    <SkTiles n={5} className="cred-tiles" />
    <SkCard tools={<>{search}<div className="tool-btns">{btn}{btn}<SkBar className="sk-icon" /><SkBar className="sk-icon" /></div></>} chips={10} cols={8} rows={8}>{applied}</SkCard>
  </>;
}

/**
 * 연동 서비스: 요약 넷·탭 둘, 두 구역 카드 안에 연동 줄과 같은 칸 배치(.ig-row)의 빈 줄.
 * 칸 배치를 같은 클래스로 쓰므로 넓은 화면은 머리 줄과 한 줄, 좁은 화면은 서비스·대상·상태·기능·방식 순으로 접힌다
 */
function IntegrationsSkeleton() {
  const row = (n: number) => <div className="ig-row" key={n}>
    <div className="ig-svc"><SkBar className="sk-logo" /><SkBar w={`${[64, 48, 72, 56, 40][n % 5]}%`} /></div>
    <div className="ig-tgt"><span className="ig-lbl"><SkBar w="32px" /></span><SkBar w={`${[56, 72, 40, 64, 48][n % 5]}%`} /></div>
    <div className="ig-feat"><span className="ig-lbl"><SkBar w="32px" /></span>
      <div className="ig-caps"><SkBar className="sk-chip" />{n % 2 ? null : <SkBar className="sk-chip" />}</div></div>
    <div className="ig-auth"><span className="ig-lbl"><SkBar w="48px" /></span><SkBar className="sk-chip" w="88px" /></div>
    <div className="ig-st"><SkBar w="40px" /></div>
    <div className="ig-last"><span className="ig-lbl"><SkBar w="48px" /></span><SkBar w="40px" /></div>
    <div className="ig-res"><span className="ig-lbl"><SkBar w="48px" /></span><SkBar w="70%" /></div>
    <div className="ig-more" />
  </div>;
  return <>
    <SkTiles n={4} className="ig-tiles" />
    <SkTabs n={2} className="ig-view-tabs" />
    {[3, 2].map((rows, i) => <section key={i} className="card ig-conn"><div className="card-head wrap"><SkBar className="sk-head" /></div>
      <div className="ig-list"><div className="ig-row head">{upTo(7).map(col => <SkBar key={col} w="48px" />)}<span /></div>
        {upTo(rows).map(n => row(n + i * 3))}</div></section>)}
  </>;
}

/** 설정: 탭 여섯 → 설정 줄과 값 목록 카드 */
function SettingsSkeleton() {
  const setRow = (i: number, lines: number) => <div key={i} className="set-row"><div className="set-text">
    <SkBar className="sk-cell" w="30%" />{upTo(lines).map(n => <SkBar key={n} className="sk-cell" w={`${80 - n * 15}%`} />)}</div></div>;
  return <>
    <SkTabs n={5} className="sk-settings-tabs" />
    <SkCard head><div className="card-body">{setRow(0, 1)}</div></SkCard>
  </>;
}

/** 화면별 빈 틀. 없는 화면은 검색 줄과 표 카드 하나 */
const SHAPES: Partial<Record<ViewId, () => ReactNode>> = {
  dashboard: () => <DashboardSkeleton />,
  exposed: () => <CredentialsSkeleton />,
  inventory: () => <CredentialsSkeleton />,
  audit: () => <>
    <SkTiles n={2} className="sk-summary" />
    <SkTabs n={2} />
    <SkCard head="right"><div className="card-body"><dl className="facts">{upTo(4).map(i => <div key={i} className="fact"><dt><SkBar w="72px" /></dt><dd><SkBar w={`${40 + i * 10}%`} /></dd></div>)}</dl></div></SkCard>
    <SkCard head cols={3} rows={2} />
    <SkCard tools={<><SkBar className="sk-btn" w="150px" /><SkBar className="sk-btn" w="150px" />{search}</>} chips={4} cols={5} rows={8} foot />
  </>,
  sources: () => <IntegrationsSkeleton />,
  metadata: () => <>
    <div className="md-pills-wrap"><div className="md-pills">{upTo(7).map(i => <SkBar key={i} className="sk-pill" />)}</div></div>
    <SkTiles n={4} className="md-tiles" />
    <SkCard className="md-card" tools={<>{search}<SkBar w="200px" /></>} chips={3} cols={8} rows={8} foot />
  </>,
  operations: () => <>
    <section className="card op-setup"><div className="op-setup-h"><SkBar className="sk-cell" w="120px" /><SkBar className="sk-cell" w="40%" /></div></section>
    <SkTiles n={4} className="sk-summary" />
    <SkCard head="right" cols={5} rows={6} />
    <SkCard head cols={7} rows={2} />
    <SkCard head cols={5} rows={2} foot />
  </>,
  rules: () => <><SkTiles n={4} className="rules-tiles" /><SkCard className="rules-card" tools={<>{search}<div className="tool-btns">{btn}</div></>} chips={4} cols={7} rows={10} foot /></>,
  scans: () => <><SkTiles n={4} /><div className="artifact-drop"><SkBar className="sk-cell" w="40%" /></div><SkTabs n={4} /><SkCard tools chips={2} cols={6} rows={8} foot /></>,
  settings: () => <SettingsSkeleton />,
};

/**
 * 그 화면의 빈 틀(제목 줄은 부르는 쪽이 그린다)
 *
 * @param view 화면
 */
export function ViewSkeleton({ view }: { view: ViewId }) {
  return <PageLoading>{SHAPES[view]?.()}</PageLoading>;
}

/** 화면 코드를 받는 동안: 지금 주소의 화면 제목과 빈 틀(next/dynamic의 loading은 화면 이름을 받지 않아 주소에서 읽는다) */
export function RouteSkeleton() {
  const L = useL();
  const view = typeof window === "undefined" ? null : readRoute(window.location.search).view;
  if (!view) return <PageLoading />;
  return <><PageHead title={L(...navItem(navOwn(view)).label)} /><ViewSkeleton view={view} /></>;
}

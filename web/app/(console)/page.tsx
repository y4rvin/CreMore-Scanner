/* 콘솔 루트 페이지: 어느 화면을 그릴지는 ConsoleApp(console/app.tsx)이 정한다.
 * 주소의 쿼리(?view=…)를 서버에서 읽어 넘겨, 스크립트가 뜨기 전 첫 HTML부터 그 화면의 제목과 빈 틀이 보이게 한다
 * (쿼리를 읽으므로 요청마다 그린다 — 미리 만들어 둔 HTML은 화면을 몰라 어느 화면이든 같은 모양이었다). */
import { ConsoleApp } from "@/console/app";

type Query = Record<string, string | string[] | undefined>;

/** 콘솔 앱을 그리는 페이지 */
export default async function Page({ searchParams }: { searchParams: Promise<Query> }) {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(await searchParams)) {
    for (const item of Array.isArray(value) ? value : value === undefined ? [] : [value]) query.append(key, item);
  }
  return <ConsoleApp search={`?${query.toString()}`} />;
}

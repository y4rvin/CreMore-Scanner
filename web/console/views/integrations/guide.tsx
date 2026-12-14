"use client";

/* 연동 창이 함께 쓰는 "준비할 것" 목록 */

import { useL } from "@/console/use-language";
import type { PrepareItem } from "@/console/views/integrations/copy";

/**
 * 준비할 것 목록: 연동을 시작하기 전에 갖춰 둘 것을 누가 만드는지와 함께 보인다. 선택 항목에는 언제 필요한지를, 한 기능에만
 * 필요한 항목(needed)에는 어느 기능에 필요한지를 적는다. 항목이 없으면 그리지 않는다
 */
export function PrepareList({ items }: { items: PrepareItem[] }) {
  const L = useL();
  if (!items.length) return null;
  return <div className="ig-section ig-prepare">
    <div className="ig-section-head"><h3>{L("준비할 것", "What to prepare")}</h3></div>
    <ul>{items.map(item => <li key={item.what}>
      <span className={item.optional ? "tag" : item.needed ? "tag perm-need" : "tag perm-ok"}>{item.optional ? L("선택", "Optional") : item.needed ? L("기능에 필요", "Needed by a feature") : L("필수", "Required")}</span>
      <div><b>{item.what}</b>
        {item.who ? <span className="ig-sub">{L("준비하는 사람: ", "Prepared by: ")}{item.who}</span> : null}
        {item.needed ?? item.optional ? <span className="ig-sub">{item.needed ?? item.optional}</span> : null}</div>
    </li>)}</ul>
  </div>;
}

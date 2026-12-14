/* 권한 범위 그림의 접근 대상: 자격증명 행 하나에 이미 있는 근거로 그 토큰이 닿는다고 확인된 조직 */

type Say = (ko: string, en: string) => string;
type Row = {
  issued?: { inventory_scope?: { kind: string; id: string } | null; current?: boolean } | null;
  organization_access_signals?: { organization: string; authorization_state: string; occurred_at: string }[] | null;
};

/**
 * 그 토큰이 닿는다고 확인된 조직. 조직 범위 발급 목록(그 조직의 개인 토큰 목록·SSO 승인 목록)에 있으면 그 조직, 조직 승인 신호는 조직마다
 * 마지막 신호가 승인일 때만. 엔터프라이즈 목록은 조직 접근을 뜻하지 않으므로 넣지 않는다
 *
 * @param c 자격증명 행
 * @param L 말 고르기
 * @returns 조직 이름과 근거(발급 목록이 지난 관측이면 그렇다고 적는다)
 */
export function reachedOrganizations(c: Row, L: Say): { name: string; basis: string }[] {
  const out = new Map<string, string>();
  const scope = c.issued?.inventory_scope;
  if (scope?.kind === "organization" && scope.id) {
    out.set(scope.id, c.issued?.current === false ? L("발급 목록 · 지난 관측", "Inventory · earlier observation") : L("발급 목록", "Inventory"));
  }
  const last = new Map<string, { state: string; at: string }>();
  for (const signal of c.organization_access_signals ?? []) {
    const seen = last.get(signal.organization);
    if (signal.organization && (!seen || signal.occurred_at >= seen.at)) last.set(signal.organization, { state: signal.authorization_state, at: signal.occurred_at });
  }
  for (const [name, { state }] of last) {
    if (state === "granted" && !out.has(name)) out.set(name, L("조직 승인", "Organization approval"));
    if (state === "removed") out.delete(name);
  }
  return [...out].map(([name, basis]) => ({ name, basis }));
}

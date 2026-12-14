"use client";

/* 서비스가 보고한 발급 항목 하나(GET /api/v2/coverage/inventory/{entity})
 *
 * 발급 목록이 토큰·키·인증서·앱 설치 같은 객체 하나에 대해 가진 것을 상세 창의 말로 보인다:
 * 수집한 곳, 서비스가 알려 준 상태, 그 항목을 본 수집, 권한, 최신 관측의 필드.
 * 자격증명의 발급 링크·작업 메뉴·검색에서 연다. */

import { failureCodeLabel } from "@/components/labels";
import { type Locale, useLocale } from "@/components/locale";
import { reasonText, useApi } from "@/console/data";
import { Modal } from "@/console/layer";
import { Logo, serviceName } from "@/console/logos";
import { fmtDT, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { purposeWords } from "@/console/views/integrations/model";
import { ErrorLine, Fact, Facts, Loading, StateChip } from "@/console/ui";

type Value = string | number | boolean | null;
/** 관측 필드 하나: 값, 하위 필드, 또는 값이 없는 이유(state·reason) */
type IssuedFact = { name: string; state: "PRESENT" | "NULL" | "MISSING" | "INVALID"; value?: Value | Value[]; container?: "object" | "array" | null; children: IssuedFact[]; reason?: string | null };
type Permission = { kind: string; name: string; resource_kind: string; resource_id: string; effect: string; actions: string[] };
/** 관측 기록 본문: 필드, 저장하지 않은 필드와 이유, 권한, 상태와 그 근거 */
type IssuedBody = {
  facts: IssuedFact[]; omissions: { path: string; reason: string }[]; permissions?: Permission[];
  provider_state?: string; normalized_state?: string; state_basis?: string;
};
type Collection = { connection_id: string; name: string; status: string; started_at?: string | null; finished_at?: string | null; reasons: string[] };
/** 발급 항목 상세 응답: 항목, 그 항목을 본 수집, 현재·마지막 성공 관측 기록 */
type IssuedDetail = {
  entity: { id: string; provider: string; origin: string; tenant: string; tenant_confirmed: boolean; object_kind: string; object_id: string; purpose: string;
    observed_at: string | null; first_observed_at: string; summary: IssuedBody | null };
  collections: Collection[]; current_record?: { id: string; body: IssuedBody } | null; last_success_record?: { id: string; body: IssuedBody } | null;
};

const KINDS: Record<string, [string, string]> = {
  credential: ["자격증명", "Credential"], principal: ["주체", "Principal"], installation: ["앱 설치", "App installation"], policy: ["정책", "Policy"],
  request: ["요청", "Request"], context: ["맥락", "Context"], public_key: ["공개 키", "Public key"], trust: ["신뢰 관계", "Trust"],
  runner: ["러너", "Runner"], resource: ["리소스", "Resource"],
  unknown: ["알 수 없는 항목", "Unknown object"],
};
const PURPOSES: Record<string, [string, string]> = {
  issuer_inventory: ["발급 목록 수집", "Inventory collection"], usage: ["사용 기록", "Usage"],
};
const STATES: Record<string, [string, string]> = {
  ACTIVE: ["활성", "Active"], INACTIVE: ["비활성", "Inactive"], EXPIRED: ["만료", "Expired"], REVOKED: ["폐기됨", "Revoked"],
  DELETED: ["삭제됨", "Deleted"], DISABLED: ["사용 중지", "Disabled"], PENDING: ["대기", "Pending"],
};
const BASES: Record<string, [string, string]> = { PROVIDER_REPORTED: ["서비스가 보고", "Reported by the service"], OBSERVED: ["관측으로 판단", "Judged from observation"] };
const PERMISSION_KINDS: Record<string, [string, string]> = {
  scope: ["범위", "Scope"], permission: ["권한", "Permission"], role: ["역할", "Role"], repository_grant: ["저장소 권한", "Repository grant"], restriction: ["제한", "Restriction"],
};
const EFFECTS: Record<string, [string, string]> = { ALLOW: ["허용", "Allow"], DENY: ["거부", "Deny"], UNKNOWN: ["알 수 없음", "Unknown"] };
const RUNS: Record<string, [string, string, "ok" | "partial" | "bad" | "running"]> = {
  COMPLETE: ["완료", "Complete", "ok"], PARTIAL: ["일부", "Partial", "partial"], FAILED: ["실패", "Failed", "bad"],
  RUNNING: ["수집 중", "Collecting", "running"], WAITING: ["대기", "Waiting", "running"], NOT_COLLECTED: ["수집 전", "Not collected", "partial"],
  UNKNOWN: ["알 수 없음", "Unknown", "partial"],
};
// 수집이 본 항목 정보가 오래됐을 수 있는 이유(cremore/engine/coverage/metadata_store.py의 _collections_for_entities).
// 실행 자체의 사유는 수집 화면과 같은 말로 읽는다(components/labels.tsx).
const COLLECTION_REASONS: Record<string, [string, string]> = {
  CONNECTION_DISABLED: ["수집이 꺼져 있음", "Collection is off"], CONNECTION_SCOPE_CHANGED: ["설정을 바꾼 뒤 아직 수집하지 않음", "Not collected since its settings changed"],
  STALE_COLLECTION: ["마지막 수집이 오래됨", "The last collection is stale"],
};
const label = (table: Record<string, [string, string]>, key: string, L: Say) => table[key] ? L(...table[key]) : key;
/** 수집한 항목 종류 이름(발급 항목 상세 머리·통합 검색 결과가 같은 말) */
export const objectKindName = (kind: string, L: Say) => label(KINDS, kind, L);

/**
 * 수집의 마지막 실행을 말과 칩 색으로
 *
 * @param status 실행 상태(예: "COMPLETE")
 * @param L 언어 선택 함수
 * @returns [문구, 칩 색], 모르는 상태면 [상태 그대로, undefined]
 */
export function runText(status: string, L: Say): [string, "ok" | "partial" | "bad" | "running" | undefined] {
  const known = RUNS[status];
  return known ? [L(known[0], known[1]), known[2]] : [status, undefined];
}

/**
 * 객체의 상태: 정규화한 상태와, 서비스 자신의 말이 더 많은 것을 알려 주면 그 말도
 *
 * @param body 관측 기록 본문
 * @param L 언어 선택 함수
 * @returns "활성 · <서비스 상태>" 같은 문구, 알 수 없으면 null
 */
function stateText(body: IssuedBody | null | undefined, L: Say): string | null {
  if (!body) return null;
  const normal = STATES[body.normalized_state ?? ""];
  const own = body.provider_state && body.provider_state !== "UNKNOWN" && body.provider_state.toUpperCase() !== body.normalized_state ? body.provider_state : "";
  return [normal ? L(...normal) : "", own].filter(Boolean).join(" · ") || null;
}

/**
 * 서비스가 돌려준 관측 필드 하나를 글로
 *
 * @param fact 관측 필드
 * @param L 언어 선택 함수
 * @param locale 표시 언어(실패 사유 이름에 쓴다)
 * @returns 값·값이 없는 이유 문구, 하위 필드가 있으면 null(그 필드는 나무로 그린다)
 */
function factValue(fact: IssuedFact, L: Say, locale: Locale): string | null {
  if (fact.state === "NULL") return L("값 없음", "No value");
  if (fact.state === "MISSING") return L("응답에 없음", "Not returned");
  if (fact.state !== "PRESENT") return L("형식 오류", "Malformed") + (fact.reason ? ` · ${failureCodeLabel(fact.reason, locale)}` : "");
  if (fact.children.length) return null;
  if (fact.container) return fact.container === "array" ? L("빈 목록", "Empty list") : L("빈 항목", "Empty object");
  if (fact.value === null || fact.value === undefined) return "—";
  return Array.isArray(fact.value) ? fact.value.map(String).join(", ") : String(fact.value);
}

/** 관측 필드 나무: 하위 필드가 있으면 안쪽으로 펼친다 */
function FactTree({ facts }: { facts: IssuedFact[] }) {
  const L = useL();
  const locale = useLocale();
  return <ul className="issued-facts">
    {facts.map((fact, index) => { const value = factValue(fact, L, locale); return <li key={`${fact.name}:${index}`}>
      <span className="issued-fact-name">{fact.name}</span>
      {value === null ? <FactTree facts={fact.children} />
        : <span className={fact.state === "PRESENT" ? "mono issued-fact-value" : "subtle issued-fact-value"}>{value}</span>}
    </li>; })}
  </ul>;
}

/**
 * 발급 항목 상세: API 상세 응답만으로 그린다
 *
 * @param d 발급 항목 상세 응답
 */
function IssuedDetailView({ d }: { d: IssuedDetail }) {
  const L = useL();
  const locale = useLocale();
  const current = d.current_record, success = d.last_success_record;
  const body = current?.body ?? d.entity.summary;
  const state = stateText(body, L);
  const permissions = body?.permissions ?? [];
  // GitHub의 정해지지 않은 권한 이름은 허용 목록 필드 사전이 아니라 형식을 갖춘 권한 목록(body.permissions)에 있다.
  // 그래서 GitHub 관측의 permissions 필드는 아래 필드 나무에서 뺀다
  return <>
    <Facts>
      {/* 서비스가 확인하지 않은 테넌트는 테넌트로 보이지 않고, 수집한 곳(origin)을 보인다 */}
      <Fact label={L("서비스·수집 위치", "Service and origin")}>{serviceName(d.entity.provider)} · <span className="cell-wrap">{d.entity.tenant_confirmed && d.entity.tenant ? d.entity.tenant : d.entity.origin}</span></Fact>
      <Fact label={L("상태", "State")}>{state ?? <span className="subtle">{L("알 수 없음", "Unknown")}</span>}
        {body?.state_basis && BASES[body.state_basis] ? <span className="subtle"> · {L(...BASES[body.state_basis])}</span> : null}</Fact>
      <Fact label={L("처음 관측", "First observed")}>{fmtDT(d.entity.first_observed_at, locale)}</Fact>
      <Fact label={L("마지막 관측", "Last observed")}>{d.entity.observed_at ? fmtDT(d.entity.observed_at, locale) : <span className="subtle">{L("현재 관측 없음", "No current observation")}</span>}</Fact>
    </Facts>
    {d.collections.length ? <div className="ig-section">
      <div className="ig-section-head"><h3>{L("관측 수집", "Observing collections")}</h3></div>
      <ul className="issued-runs">{d.collections.map(item => { const [text, tone] = runText(item.status, L); return <li key={item.connection_id}>
        <b>{purposeWords(item.name, L)}</b> <StateChip tone={tone}>{text}</StateChip>
        <span className="subtle num"> {fmtDT(item.finished_at ?? item.started_at ?? null, locale)}</span>
        {item.reasons.length ? <div className="ig-sub">{item.reasons.map(code => COLLECTION_REASONS[code] ? L(...COLLECTION_REASONS[code]) : failureCodeLabel(code, locale)).join(" · ")}</div> : null}</li>; })}</ul>
    </div> : null}
    {permissions.length ? <div className="ig-section">
      <div className="ig-section-head"><h3>{L("권한과 범위", "Permissions and scopes")}</h3></div>
      <div className="sub-scroll"><table className="sub-tbl">
        <thead><tr><th>{L("이름", "Name")}</th><th>{L("효과", "Effect")}</th><th>{L("동작·리소스", "Actions and resource")}</th></tr></thead>
        <tbody>{permissions.map((item, index) => <tr key={`${item.name}:${index}`}>
          <td data-label={L("이름", "Name")}><code className="mono cell-wrap">{item.name}</code> <span className="subtle small">{label(PERMISSION_KINDS, item.kind, L)}</span></td>
          <td className="nowrap" data-label={L("효과", "Effect")}>{label(EFFECTS, item.effect, L)}</td>
          <td className="cell-wrap" data-label={L("동작·리소스", "Actions and resource")}>{[item.actions.join(", "), item.resource_id ? `${item.resource_kind || L("리소스", "Resource")}: ${item.resource_id}` : ""]
            .filter(Boolean).join(" · ") || "—"}</td>
        </tr>)}</tbody>
      </table></div>
    </div> : null}
    {current ? <div className="ig-section">
      <div className="ig-section-head"><h3>{L("현재 관측", "Current observation")}</h3></div>
      <FactTree facts={d.entity.provider === "github" ? current.body.facts.filter(fact => fact.name !== "permissions") : current.body.facts} />
      {current.body.omissions.length ? <p className="ig-sub">{L("저장하지 않은 필드: ", "Fields not stored: ")}{current.body.omissions.map(item => `${item.path} (${failureCodeLabel(item.reason, locale)})`).join(", ")}</p> : null}
    </div> : null}
    {success && success.id !== current?.id ? <div className="ig-section">
      <div className="ig-section-head"><h3>{L("마지막 성공 관측", "Last successful observation")}</h3></div>
      <FactTree facts={d.entity.provider === "github" ? success.body.facts.filter(fact => fact.name !== "permissions") : success.body.facts} />
    </div> : null}
  </>;
}

/**
 * 발급 항목 창
 *
 * @param entityId 발급 목록 항목 ID
 */
export function IssuedItemModal({ entityId, onClose }: { entityId: string; onClose: () => void }) {
  const L = useL();
  const view = useApi<IssuedDetail>(`v2/coverage/inventory/${encodeURIComponent(entityId)}?limit=1`);
  const d = view.data;
  return <Modal onClose={onClose} labelledBy="issued-title" className="integ">
    <h2 id="issued-title">{d ? <Logo id={d.entity.provider} size={26} /> : null}<span className="mono cell-wrap">{d?.entity.object_id ?? L("발급 항목", "Issued item")}</span>
      {d ? <small>{objectKindName(d.entity.object_kind, L)} · {label(PURPOSES, d.entity.purpose, L)}</small> : null}</h2>
    {view.error ? <ErrorLine onRetry={view.reload}>{reasonText(view.error, L)}</ErrorLine> : !d ? <Loading shape="facts" /> : <IssuedDetailView d={d} />}
    <div className="modal-foot"><button type="button" className="ghost-btn" onClick={onClose}>{L("닫기", "Close")}</button></div>
  </Modal>;
}

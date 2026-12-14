"use client";

/* 자격증명 목록과 상세 창이 함께 쓰는 표 칸 */

import { useLocale } from "@/components/locale";
import { DetailPopover } from "@/console/layer";
import { CREDENTIAL_REASONS, type CredentialRecord, creatorLabel, ended, expiryPassed, expSoon, githubApprovalOnly, issuedIAMKey, type OrganizationAccessSignal, revoked, sourceLabel, SSO_RECORD_TIP, timeLeft } from "@/console/records";
import { DAY, displayDateAfter, fmtDay, fmtDT, fmtNumericDay, num, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { Fact, ISSUER_STATE, verifyLabel, VerifyTag } from "@/console/ui";
import { recordStageBasis, validityTip, verifyBasis } from "@/console/views/credentials/risk";

/** 칩에 단독으로 보일 때만 첫 글자를 대문자로(영어 "active" → "Active"). 한국어는 그대로 */
const capitalize = (word: string) => word.charAt(0).toUpperCase() + word.slice(1);

/**
 * 만든 사람: IAM 액세스 키는 CloudTrail에서 본 생성자 ARN과 리전을 펼쳐 보인다
 *
 * @param c 자격증명 행
 */
export function CreatorSummary({ c }: { c: CredentialRecord }) {
  const L = useL();
  const creator = issuedIAMKey(c) ? c.issued?.creator : null;
  if (!creator) return <span>{creatorLabel(c, L)}</span>;
  return <DetailPopover label={creatorLabel(c, L) ?? ""}>
    <ul><li>{creator.arn}</li><li className="subtle">CloudTrail · {creator.region}</li></ul>
  </DetailPopover>;
}

// 유효성 화면 표시(서버 display)의 이름
export const VALIDITY_DISPLAY: Record<NonNullable<CredentialRecord["verification"]["display"]>, [string, string]> = {
  ACTIVE: ["활성", "Active"], AUTH_FAILED: ["거절됨", "Rejected"], INACTIVE: ["비활성", "Inactive"], EXPIRED: ["만료", "Expired"],
  FORMAT_ERROR: ["형식 오류", "Bad format"], IDENTIFIER_ONLY: ["ID만 노출", "ID only"], PAIR_MISSING: ["비밀 값만 노출", "Secret only"],
  CHECK_FAILED: ["확인 실패", "Check failed"], UNSUPPORTED: ["미지원", "Not supported"], CHECK_OFF: ["확인 안 함", "Not checked"],
  CHECK_PENDING: ["확인 전", "Not checked yet"],
};
/**
 * 검증 상태 이름: 서버 표시(VALIDITY_DISPLAY)가 있으면 그것
 *
 * @param v 자격증명의 검증 결과
 * @param L 언어 선택 함수
 * @returns 이름, 발급 서비스가 삭제됐다고 알린 경우는 "발급 서비스 기준 삭제"
 */
export function verificationLabel(v: CredentialRecord["verification"], L: Say): string {
  return v.basis === "ISSUER_REPORTED" && v.issuer_state === "DELETED"
    ? L("발급 서비스 기준 삭제", "Per issuer: deleted") : v.display ? L(...VALIDITY_DISPLAY[v.display]) : verifyLabel(v.state, L, v.basis);
}

/**
 * 검증 근거: 발급처 관측 시각, 목록에서 빠진 사유, 확인 시점의 결과
 *
 * 저장된 인증 결과는 자격증명이 지금도 동작한다는 뜻이 아니다.
 * /
 *
 * @param c 자격증명 행
 */
export function VerificationEvidence({ c }: { c: CredentialRecord }) {
  const L = useL();
  const locale = useLocale();
  const v = c.verification;
  const checked = v.previous_verification ?? (v.basis === "ACTIVE_VERIFICATION" || v.basis === "LINKED_PAIR_ACTIVE_VERIFICATION"
    || (v.state === "active" && !["ISSUER_REPORTED", "ISSUER_LIST", "MAX_LIFETIME"].includes(v.basis ?? "")) ? v : null);
  // 저장된 기록으로 본 판정의 까닭 한 줄(연동 목록·처음 본 시각 + 최대 수명, 이어진 목록이 없으면 무엇을 연결하면 되는지)
  const recorded = recordStageBasis(v, L);
  // 서버 표시의 풍선 한 줄(목록 칩과 같은 문장)
  const why = recorded ? null : validityTip(c, L);
  return <>
    {recorded ? <div className="subtle small cell-wrap" data-record-stage>{recorded}</div> : null}
    {why ? <div className="subtle small cell-wrap" data-validity-why>{why}</div> : null}
    {v.basis === "ISSUER_REPORTED" ? <div className="subtle small">{L("발급 서비스 관측 시점", "Issuer observed at")} · <time dateTime={v.at ?? undefined}>{fmtDT(v.at, locale)}</time></div> : null}
    {!recorded && v.reason && (v.reason === "NOT_IN_LATEST_COMPLETE_LISTING" || v.reason === "ISSUER_REPORTED_ENDED_AFTER_VERIFICATION")
      ? <div className="subtle small cell-wrap">{L(...CREDENTIAL_REASONS[v.reason])}</div> : null}
    {checked ? <div className="subtle small cell-wrap">{L("확인 시점 결과", "Result at check time")} · <time dateTime={checked.at ?? undefined}>{fmtDT(checked.at, locale)}</time>
      {v.previous_verification ? <> · {verificationLabel(checked, L)}</> : null}</div> : null}
  </>;
}

/**
 * 조직 이벤트가 CreMore에 반영되기까지 걸린 시간 문구
 *
 * @param seconds 걸린 시간(초), 모르거나 음수면 미확인
 * @param L 언어 선택 함수
 * @returns 초·분·시간·일 단위 문구(내림)
 * @example reflectionLatency(150, L) // "반영 지연 2분"
 */
function reflectionLatency(seconds: number | null, L: Say): string {
  if (seconds === null || !Number.isFinite(seconds) || seconds < 0) return L("반영 지연 미확인", "Reflection delay unknown");
  if (seconds < 60) return L(`반영 지연 ${Math.floor(seconds)}초`, `Reflection delay ${Math.floor(seconds)}s`);
  if (seconds < 3600) return L(`반영 지연 ${Math.floor(seconds / 60)}분`, `Reflection delay ${Math.floor(seconds / 60)}m`);
  if (seconds < 86400) return L(`반영 지연 ${Math.floor(seconds / 3600)}시간`, `Reflection delay ${Math.floor(seconds / 3600)}h`);
  return L(`반영 지연 ${Math.floor(seconds / 86400)}일`, `Reflection delay ${Math.floor(seconds / 86400)}d`);
}

/**
 * 조직 접근 신호(SSO 승인·해제)의 이름
 *
 * @param signal 조직 접근 신호, confidence가 CANDIDATE면 토큰 ID만 일치한 후보
 * @param L 언어 선택 함수
 * @returns 이름, 괄호를 연 채로 돌려주면 OrganizationAccessSignals가 조직·시각을 붙여 닫는다
 */
function organizationAccessLabel(signal: OrganizationAccessSignal, L: Say): string {
  if (signal.authorization_state === "granted") return signal.confidence === "CANDIDATE"
    ? L("SSO 승인 후보(토큰 ID 일치, 종류 미확정", "SSO authorization candidate (token ID match, kind unconfirmed")
    : L("SSO 승인 관측", "SSO authorization observed");
  return signal.confidence === "CANDIDATE"
    ? L("조직 리소스 접근 제거 후보(토큰 ID 일치, 종류 미확정", "Organization resource access removal candidate (token ID match, kind unconfirmed")
    : L("조직 리소스 접근 제거됨(SSO 승인 해제", "Organization resource access removed (SSO authorization removed");
}

/**
 * 조직 접근 신호 목록: 이름·조직·발생 시각·반영 지연과 CreMore 관측 시각
 *
 * @param signals 조직 접근 신호들, 없거나 비어 있으면 아무것도 그리지 않는다
 */
export function OrganizationAccessSignals({ signals }: { signals?: OrganizationAccessSignal[] }) {
  const L = useL();
  const locale = useLocale();
  if (!signals?.length) return null;
  return <div className="organization-access-signals">{signals.map(signal => <div className="subtle small cell-wrap" key={`${signal.connection_id}:${signal.event_id}`}>
    {organizationAccessLabel(signal, L)}{signal.authorization_state === "granted" && signal.confidence === "CONFIRMED" ? " (" : ", "}
    {signal.organization}, <time dateTime={signal.occurred_at}>{fmtDT(signal.occurred_at, locale)}</time>)
    {" · "}{reflectionLatency(signal.reflection_latency_seconds, L)}
    <div>{L("CreMore 관측", "Observed by CreMore")} · <time dateTime={signal.observed_at}>{fmtDT(signal.observed_at, locale)}</time></div>
  </div>)}</div>;
}

/**
 * 검증 칸: 검증 칩과 근거, 조직 접근 신호
 *
 * @param signals 보일 조직 접근 신호, 기본은 자격증명에 붙은 것
 */
export function VerificationSummary({ c, signals = c.organization_access_signals, compact = false }: { c: CredentialRecord; signals?: OrganizationAccessSignal[]; compact?: boolean }) {
  const L = useL();
  const locale = useLocale();
  const v = c.verification;
  // 승인 목록이 알린 만료가 지났으면 "SSO 승인 기록" 대신 만료로 보인다
  const approvalOnly = githubApprovalOnly(c) && v.state !== "expired";
  // 서버 표시(VALIDITY_DISPLAY)가 있으면 칩 이름은 그것
  const label = v.display ? L(...VALIDITY_DISPLAY[v.display]) : undefined;
  // 목록 칸은 짧은 칩 하나만 두고 근거(발급처 관측 시각 · 사유)는 풍선으로 보인다. 자세한 근거는 상세 창에 있다.
  if (compact) {
    const tip: (string | null)[] = [verifyBasis(c, L),
      v.basis === "ISSUER_REPORTED" ? `${L("관측 시점", "Observed at")} · ${fmtDT(v.at, locale)}` : null,
      v.reason && CREDENTIAL_REASONS[v.reason] && v.basis !== "ISSUER_LIST" ? L(...CREDENTIAL_REASONS[v.reason]) : null,
      v.previous_verification ? `${L("확인 시점 결과", "Result at check time")} · ${fmtDT(v.previous_verification.at, locale)} · ${verificationLabel(v.previous_verification, L)}` : null];
    // 서버 표시가 있으면 풍선은 그 한 줄만(여러 조각을 잇지 않는다)
    const tipText = validityTip(c, L) ?? [...new Set(tip.filter(Boolean))].join(" · ");
    if (approvalOnly) return <span className="vchip v-unknown" data-tip={SSO_RECORD_TIP(L)}>{L("SSO 승인 기록", "SSO authorization record")}</span>;
    if (v.basis === "ISSUER_REPORTED") return <span tabIndex={0} data-tip={tipText} aria-description={tipText}
      className={`vchip ${v.issuer_state === "DELETED" ? "v-revoked" : v.state === "expired" ? "v-inactive" : `v-${v.state}`}`}>
      {v.issuer_state === "DELETED" ? L("삭제", "Deleted") : capitalize(ISSUER_STATE[v.state](L))}</span>;
    // 저장된 기록으로 본 판정은 상태 한 낱말 아래 까닭 한 줄
    const recorded = recordStageBasis(v, L);
    if (recorded) return <div className="cell-wrap"><VerifyTag state={v.state} basis={v.basis} tip={tipText} label={label} />
      <div className="subtle small" data-record-stage>{recorded}</div></div>;
    return <VerifyTag state={v.state} basis={v.basis} tip={tipText} label={label} />;
  }
  if (approvalOnly) return <div className="cell-wrap"><span className="vchip v-unknown">{L("SSO 승인 기록", "SSO authorization record")}</span>
    <div className="subtle small" style={{ whiteSpace: "pre-line" }}>{SSO_RECORD_TIP(L)}</div>
    <OrganizationAccessSignals signals={signals} /></div>;
  return <div className="cell-wrap">
    {!c.exposed && v.state === "unknown" && v.reason === "NOT_IN_LATEST_COMPLETE_LISTING"
      ? <span className="vchip v-unknown" data-tip={verifyBasis(c, L)}>{L("최신 목록에 없음", "Not in latest list")}</span>
      : v.basis === "ISSUER_REPORTED" && v.issuer_state === "DELETED"
        ? <span className="vchip v-revoked" data-tip={verifyBasis(c, L)}>{verificationLabel(v, L)}</span>
        : <VerifyTag state={v.state} basis={v.basis} tip={validityTip(c, L) ?? verifyBasis(c, L)} label={label} />}
    <VerificationEvidence c={c} />
    <OrganizationAccessSignals signals={signals} />
  </div>;
}

/**
 * 키를 최근 쓴 출발 주소(저장된 CloudTrail 조회), 조회 기록이 없으면 그리지 않는다
 *
 * @param c 자격증명 행
 */
export function RecentSources({ c }: { c: CredentialRecord }) {
  const L = useL();
  const locale = useLocale();
  if (!c.recent_sources?.length) return null;
  // total은 조회가 읽은 서로 다른 주소 수이고, more는 셀 수 있는 범위 밖의 주소도 봤다는 뜻이다.
  // 나열한 것 밖에 알려진 주소가 없는 하한이면 숫자 없이 "부분 목록"으로 적는다.
  const rest = Math.max((c.recent_sources_total ?? 0) - c.recent_sources.length, 0), more = c.recent_sources_more === true;
  return <Fact label={L("최근 사용 출처", "Recently used from")} tip={L("저장된 CloudTrail 이벤트 기록의 출발 주소", "Source addresses in the saved CloudTrail event history")}>
    <ul className="pill-wrap">{c.recent_sources.map(source => <li className="tag" key={source.address}>
      <span className="mono">{sourceLabel(source.address, source.kind, L)}</span>
      <span className="subtle num"> · {source.last_seen_at ? fmtDT(source.last_seen_at, locale) : "—"} · {L(`${source.count}건`, `${source.count} ${source.count === 1 ? "call" : "calls"}`)}</span></li>)}
      {rest ? <li className="tag num">{more ? L(`+${num(rest, locale)}곳 이상`, `+${num(rest, locale)} or more`) : L(`+${num(rest, locale)}곳`, `+${num(rest, locale)} more`)}</li>
        : more ? <li className="tag">{L("부분 목록", "Partial list")}</li> : null}</ul>
  </Fact>;
}

/**
 * 만료 칸: 폐기·종료면 —, 모름·없음·지남, 30일 안이면 D-일(하루 안이면 시간), 그 밖은 날짜
 *
 * @param c 자격증명 행
 * @param compact 목록에서 먼 만료일을 숫자로 줄이고 남은 일수는 도움말에 표시한다.
 */
export function Expiry({ c, compact = false, now = Date.now() }: { c: CredentialRecord; compact?: boolean; now?: number }) {
  const L = useL();
  const locale = useLocale();
  if (githubApprovalOnly(c) && c.expiry !== "date") return <span className="subtle" data-tip={L("SSO 승인 목록에만 있어 토큰의 만료 시각을 모릅니다.", "Only in the SSO authorization list, so the token's expiry is unknown.")}>{L("미확인", "Unknown")}</span>;
  if (revoked(c) || (ended(c) && c.expiry !== "date")) return <span className="subtle">—</span>;
  if (c.expiry === "unknown") return <span className="subtle" data-tip={L("발급 정보가 없어 만료일을 알 수 없습니다.", "No issuance info, so the expiry is unknown.")}>{L("미확인", "Unknown")}</span>;
  if (c.expiry === "none") return <span className="exp-none" data-tip={L("만료일 없이 발급됐습니다.", "Issued without an expiry date.")}>{L("없음", "None")}</span>;
  const at = c.expires_at;
  const dateOnly = compact && at && /^\d{4}-\d{2}-\d{2}$/.test(at);
  const date = dateOnly ? fmtDay(at, locale) : fmtDT(at, locale);
  if (expiryPassed(c, now)) return <span className="subtle num" data-tip={date}>{L("만료", "Expired")}</span>;
  const left = timeLeft(at, now);
  const tip = date + L(" 만료", " expiry");
  if (left && "hours" in left) return <span className="exp-soon exp-hour num" data-tip={tip}>{L(`${left.hours}시간`, `${left.hours}h`)}</span>;
  if (left && expSoon(c, now)) {
    const tone = left.days <= 7 ? "exp-soon exp-week num" : "exp-soon num";
    return <span className={tone} data-tip={tip}>D-{left.days}</span>;
  }
  if (compact && at && left) {
    // 날짜만 받았으면 자정까지의 시간이 아니라 표시 시간대의 달력 날짜 차이를 보여 준다.
    const days = dateOnly ? (Date.parse(at) - Date.parse(displayDateAfter(0, now))) / DAY : left.days;
    const remaining = L(`${days}일 남음`, `${days} days left`);
    return <span className="exp-date num nowrap" data-tip={`${tip} · ${remaining}`}>{fmtNumericDay(at)}</span>;
  }
  return <span className="num nowrap">{fmtDay(at, locale)}</span>;
}

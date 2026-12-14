/* 개요 화면의 위험 점검과 집계: 자격증명 목록의 점검 필터도 같은 정의를 쓴다 */

import type { IconName } from "@/console/icons";
import { type CredentialRecord, awaitingConfirmation, countable, ended, expiryPassed, githubApprovalOnly, hasWrite, inResponseHistory, isOpen, knownNow, locationValues, needReasons, publicNow, recordStatus, targetReasons } from "@/console/records";
import type { Say } from "@/console/text";
import { time } from "@/console/text";

/** 대시보드 긴급 점검 필요 카드에서 쓰는 조건 */
type RiskCheckKey = "public" | "active" | "org" | "write" | "noexp" | "soon" | "stale";

/** 자격증명 목록 주소와 저장한 보기에서 쓰는 조건 */
export type CheckKey = RiskCheckKey | "response-history" | "awaiting-confirmation";

/** 위험 점검 하나: 아이콘, 강조 여부(hot), 제목·설명 문구, 행이 해당하는지 판정하는 test */
type Check = { key: RiskCheckKey; icon: IconName; hot: boolean; title: (L: Say) => string; tip: (L: Say) => string; test: (c: CredentialRecord, now: number) => boolean };

/** 위험 점검 목록 (화면에 나오는 순서). 이름은 짧은 명사형, 조건(일수 등)은 설명에 둔다 */
/** 아직 처리하지 않은 것: 오탐·조치 완료·예외로 닫지 않았다 — 긴급 점검은 모두 이 기준(공개 노출(미조치)와 같은 원칙) */
const unresolved = (c: CredentialRecord) => !["fp", "done", "ignored"].includes(recordStatus(c) ?? "");

export const CHECKS: Check[] = [
  { key: "public", icon: "globe", hot: true, title: L => L("공개 노출(미조치)", "Public exposure (unresolved)"),
    tip: L => L("로그인 없이 볼 수 있는 저장소·페이지에서 발견된 자격증명입니다.", "Found in repositories or pages anyone can see without signing in."),
    // 제거 확인을 기다리는 공개 위치도 센다 — 요약 카드 공개 노출(publicNow)과 같은 위치 근거
    test: c => isOpen(c) && publicNow(c) },
  { key: "active", icon: "alert", hot: true, title: L => L("활성 노출", "Active exposure"),
    tip: L => L("노출된 뒤 발급 서비스에 조회해 지금도 인증되는 것을 확인했습니다.", "The issuer confirmed these still authenticate after exposure."),
    test: c => {
      const verified = time(c.verification.at), exposed = time(c.first_seen_at);
      return isOpen(c) && c.verification.state === "active" && c.verification.basis === "ACTIVE_VERIFICATION"
        && verified !== null && exposed !== null && verified >= exposed;
    } },
  { key: "org", icon: "users", hot: false, title: L => L("사내 공유 노출", "Org-wide exposure"),
    tip: L => L("사내 구성원 누구나 접근할 수 있는 위치에서 발견된 자격증명입니다.", "Credentials found in locations accessible to everyone in your organization."),
    test: c => isOpen(c) && locationValues(c, "visibility", "current").includes("org") },
  { key: "write", icon: "key", hot: false, title: L => L("쓰기·관리 권한", "Write/admin access"),
    tip: L => L("코드 push, 결제, 배포처럼 변경할 수 있는 권한이 있는 자격증명입니다.", "Credentials that can change code, payments or deployments."),
    test: c => hasWrite(c) && unresolved(c) },
  { key: "noexp", icon: "hourglass", hot: false, title: L => L("만료 미설정", "No expiry"),
    tip: L => L("발급 서비스가 만료일을 두지 않았거나 만료일 없이 발급했습니다.", "The issuer set no expiry, or it was issued without one."),
    test: c => c.expiry === "none" && unresolved(c) },
  { key: "soon", icon: "clock", hot: false, title: L => L("만료 임박", "Expiring soon"),
    tip: L => L("30일 안에 만료됩니다.", "Expires within 30 days."),
    // 조치 대상 카드의 만료 임박과 같은 판정, 닫은 것은 뺀다
    test: (c, now) => unresolved(c) && targetReasons(c, now).hit.includes("expiry") },
  { key: "stale", icon: "sleep", hot: false, title: L => L("휴면·미사용", "Dormant or unused"),
    tip: L => L("90일 넘게 쓰이지 않았거나, 사용 기록 없이 만든 지 90일이 지났습니다.", "Unused for over 90 days, or never used and created over 90 days ago."),
    // 조치 대상 카드의 휴면·미사용과 같은 판정, 닫은 것은 뺀다
    test: (c, now) => unresolved(c) && targetReasons(c, now).hit.includes("dormant") },
];

/** 목록에서 적용할 수 있는 점검·대응 이력 조건 */
export const CHECK_BY = {
  ...Object.fromEntries(CHECKS.map(check => [check.key, check])) as Record<RiskCheckKey, Check>,
  "awaiting-confirmation": { title: (L: Say) => L("최종 확인 대기", "Awaiting confirmation"), test: awaitingConfirmation },
  "response-history": { title: (L: Say) => L("노출 이력 있음 · 오탐 제외", "Exposure history · false positives excluded"), test: inResponseHistory },
};

/**
 * 값이 위험 점검 키인지 확인
 *
 * @param value URL 쿼리 등에서 읽은 값
 * @returns CHECK_BY에 있는 키면 true
 */
export function isCheck(value: string | null): value is CheckKey {
  return value !== null && Object.hasOwn(CHECK_BY, value);
}

/** 개요 화면의 집계: 전체·노출·미해결 수, 종류별 수, 노출된 행의 처리 단계별 수, 오탐 수 */
type Stats = {
  total: number; exposed: number; public: number; issued: number; pendingPublic: number; open: number; token: number; apikey: number; cloud: number; other: number;
  /** 자격증명 목록 카드(지금 상태): 지금 파악된 전체, 조치 필요와 그 확인 불가. 위 token·apikey·cloud·other도 지금 파악된 것만 센다 */
  known: number; need: number; needUnknown: number;
  done: number; review: number; action: number; pending: number; fp: number;
};

/**
 * 자격증명 목록을 개요 화면의 수로 집계
 *
 * 처리 단계(done·review·action·pending)는 집계 대상인 노출 행(countable)만 센다.
 *
 * @param items 자격증명 목록의 행
 * @param now 목록 행과 카드에 함께 적용하는 만료 기준 시각(ms)
 * @returns 집계
 */
export function stats(items: CredentialRecord[], now = Date.now()): Stats {
  const credentials = items.filter(c => !githubApprovalOnly(c));
  const exposed = credentials.filter(countable);
  const known = credentials.filter(c => knownNow(c, now));
  const need = known.map(c => needReasons(c, now));
  return {
    known: known.length, need: need.filter(r => r.hit.length).length, needUnknown: need.filter(r => !r.hit.length && r.unknown.length).length,
    // 요약 카드: 탐지된 = exposed, 공개 노출 = 그중 공개 위치, 발급된 = 발급 목록에 오른 것 가운데 유효한 것(폐기·만료 제외)
    total: credentials.length, exposed: exposed.length, public: exposed.filter(publicNow).length,
    pendingPublic: exposed.filter(c => locationValues(c, "visibility", "pending").includes("public")).length,
    issued: known.filter(c => c.issued && !ended(c) && !expiryPassed(c, now) && c.verification.issuer_state !== "DELETED").length,
    open: credentials.filter(isOpen).length,
    token: known.filter(c => c.kind === "token").length, apikey: known.filter(c => c.kind === "apikey").length,
    cloud: known.filter(c => c.kind === "cloud").length, other: known.filter(c => c.kind === "other").length,
    done: exposed.filter(c => recordStatus(c) === "done").length,
    review: exposed.filter(c => recordStatus(c) === "review").length,
    action: exposed.filter(c => recordStatus(c) === "action").length,
    pending: exposed.filter(c => recordStatus(c) === "pending").length,
    fp: credentials.filter(c => recordStatus(c) === "fp").length,
  };
}

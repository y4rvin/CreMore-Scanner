/* 감사 기록 한 행을 담당자가 바로 읽는 말로: 누가 · 언제 · 어디서 · 무엇을 · 어떻게 됐는지.
 * HTTP 메서드·경로·상태 코드는 상세의 원문에만 둔다. 감사 화면과 실제 키 상세의 기록 탭이 같이 쓴다. */

import { auditActionText, auditActorLabel, auditTargetLabel } from "@/components/labels";
import { enumLabel } from "@/components/locale";
import { getDisplayTimezone } from "@/components/display-timezone";
import { requestAction } from "@/console/audit-requests";
import { actorLabel } from "@/console/labels";
import type { Say } from "@/console/text";

type Locale = "ko" | "en";

/** 감사 기록 한 행 (activity는 사람 요청 기록의 요청 정보, target_names는 경로 변수의 지금 이름) */
export type AuditRow = {
  actor_group?: "operator" | "system" | null;
  id: string; actor_id: string; action: string; target_type: string; target_id: string; target_name: string | null;
  from_status: string | null; to_status: string | null; note: string | null; created_at: string; recovered_from_connection?: boolean;
  actor_name?: string | null; actor_email?: string | null;
  actor_profile_basis?: "EVENT_SNAPSHOT";
  target_names?: Record<string, string>;
  activity?: { method: string; route: string; targets: Record<string, string>; status: number | null; role: string | null; session_basis?: string | null;
    /** 사람 요청의 접속 IP, 개인정보 목록 조회가 실은 사람 수, 역할이 바뀌기 전 역할 */
    ip?: string | null; rows?: number | null; previous_role?: string | null };
};

/** 결과의 색과 말 */
type Outcome = { tone: "ok" | "warn" | "bad" | undefined; text: string };

/** 기계 신원 행위자 machine:<종류>:<ID>(수집기 토큰으로 온 요청)의 종류 이름 */
const MACHINES: Record<string, [string, string]> = { "collector-connection": ["수집기", "Collector"] };
const MACHINE = /^machine:([a-z-]+):(.+)$/;

/** 누가: 기계 신원은 종류와 그 이름(없으면 짧은 ID), 사람은 이름, 없으면 이메일, 없으면 CreMore 작업 이름이나 수행자 ID의 표시 이름 */
export function whoText(row: Pick<AuditRow, "actor_id" | "actor_name" | "actor_email">, locale: Locale, L: Say) {
  const machine = MACHINE.exec(row.actor_id);
  if (machine) return `${L(...(MACHINES[machine[1]] ?? [machine[1], machine[1]]))} ${row.actor_name || machine[2].slice(0, 8)}`;
  if (row.actor_id === "operator") return L("보안 담당자", "Security operator");
  if (row.actor_name || row.actor_email) return (row.actor_name || row.actor_email) as string;
  const known = auditActorLabel(row.actor_id, locale);
  if (known !== row.actor_id) return known;
  return row.actor_id === "UNKNOWN" ? L("확인 안 된 호출", "Unverified caller") : actorLabel(row.actor_id, L);
}

/** 어디서: 사람 요청의 접속 IP, CreMore 자신의 작업과 수집기는 "CreMore", 그 밖은 기록 없음 */
export function whereText(row: AuditRow, L: Say) {
  if (row.activity?.ip) return row.activity.ip;
  if (row.actor_group === "system") return "CreMore";
  return "—";
}

/** 무엇을: 한 일과 그 대상의 지금 이름(없으면 짧은 ID) */
export function whatText(row: AuditRow, locale: Locale, L: Say) {
  const a = row.activity;
  if (a && row.target_type === "api_request") {
    const names = Object.entries(a.targets ?? {}).map(([key, value]) => row.target_names?.[key] ?? value.slice(0, 8));
    const count = a.rows != null ? L(` · ${a.rows}명`, ` · ${a.rows} people`) : "";
    return [L(...requestAction(a.method, a.route)), ...names].join(" · ") + count;
  }
  const label = auditActionText(row.action, locale).label;
  // 대상 종류 이름이 작업 이름에 이미 들어 있으면 되풀이하지 않는다("예약 수집 실행 · 수집")
  const kind = row.target_type === "finding" ? null : auditTargetLabel(row.target_type, locale);
  const target = row.target_name || (kind && !label.includes(kind) ? kind : null);
  return target ? `${label} · ${target}` : label;
}

/** 어떻게 됐는지: 요청 행은 결과(성공·거절 사유·실패), 그 밖은 바뀐 상태 */
export function outcome(row: AuditRow, locale: Locale, L: Say): Outcome {
  const a = row.activity;
  if (a && row.target_type === "api_request") {
    if (row.action === "API_REQUEST_STARTED") return { tone: "warn", text: L("결과 기록 없음", "No result recorded") };
    const s = a.status ?? 0;
    if (s === 202) return { tone: "ok", text: L("접수 완료", "Accepted") };
    if (s && s < 400) return { tone: "ok", text: L("성공", "Succeeded") };
    if (s === 401) return { tone: "bad", text: L("거절 · 인증 실패", "Denied · authentication failed") };
    if (s === 403) return { tone: "bad", text: L("거절 · 권한 없음", "Denied · no permission") };
    if (s === 429) return { tone: "bad", text: L("거절 · 요청이 너무 많음", "Denied · too many requests") };
    if (s === 404) return { tone: "warn", text: L("실패 · 대상 없음", "Failed · not found") };
    if (s === 409) return { tone: "warn", text: L("실패 · 다른 변경과 겹침", "Failed · conflict") };
    if (s >= 500) return { tone: "bad", text: L("실패 · 처리 오류", "Failed · server error") };
    return { tone: "warn", text: L("실패 · 잘못된 요청", "Failed · invalid request") };
  }
  if (row.from_status || row.to_status) {
    const name = (value: string | null) => value ? enumLabel(value, locale) : "—";
    return { tone: undefined, text: `${name(row.from_status)} → ${name(row.to_status)}` };
  }
  return { tone: undefined, text: L("기록 완료", "Recorded") };
}

/** 화면 시간대(설정의 표시 시간대)의 IANA 이름 */
export function displayZone() {
  const zone = getDisplayTimezone();
  return zone === "LOCAL" ? Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC" : zone;
}

/** 업무시간(평일 hours[0]~hours[1]시) 밖의 사람 행위인지 — 화면 시간대 기준 */
export function offHours(row: AuditRow, hours: [number, number] = [8, 20]) {
  if (row.actor_id !== "operator" || !Number.isFinite(Date.parse(row.created_at))) return false;
  const parts = new Intl.DateTimeFormat("en-US", { timeZone: displayZone(), hour: "numeric", hourCycle: "h23", weekday: "short" }).formatToParts(new Date(row.created_at));
  const hour = Number(parts.find(part => part.type === "hour")?.value);
  const day = parts.find(part => part.type === "weekday")?.value;
  return day === "Sat" || day === "Sun" || hour < hours[0] || hour >= hours[1];
}

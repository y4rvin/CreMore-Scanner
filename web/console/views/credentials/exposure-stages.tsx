import { useLocale } from "@/components/locale";
import { Ic, type IconName } from "@/console/icons";
import { awsPermissionEvidence, type CredentialRecord, locationValues } from "@/console/records";
import { fmtDT, groupNum, type Say } from "@/console/text";
import { Card } from "@/console/ui";
import { useL } from "@/console/use-language";
import { VALIDITY_DISPLAY } from "@/console/views/credentials/cells";

export type ExposureStage = {
  stage: string; state: string; outcome?: string; reason?: string; source?: string; collection_status?: string;
  locations?: number; first_seen_at?: string | null; last_seen_at?: string | null; level?: string;
  public_locations?: number; inherited_public_locations?: number; historical_public_locations?: number;
  pending_locations?: number; undetermined_locations?: number; removed_locations?: number;
  checked_at?: string | null; scopes?: number; allows_every_action?: boolean; denies_every_action?: boolean;
  quarantine_policies?: string[]; allowed_actions?: number; events?: number; denied_events?: number;
};

const LABELS: Record<string, [IconName, string, string]> = {
  EXPOSED: ["scan", "노출 위치", "Exposure locations"],
  REACHABLE: ["globe", "공개 범위", "Visibility"],
  USABLE: ["key", "유효성", "Validity"],
  PRIVILEGED: ["shield", "권한 범위", "Permissions"],
  USED: ["activity", "사용 기록", "Usage"],
  REMOVED: ["checkCircle", "노출 제거", "Exposure removal"],
};

type Result = { value: string; detail: string; tone?: "alert" | "warn" | "ok" | "info" };
type Display = keyof typeof VALIDITY_DISPLAY;

// 단계의 판정은 노출을 확인한 시점의 결과다. 다른 시점의 목록 상태로 덮어쓰지 않는다.
const VERIFICATION: Record<string, [Display, string, string]> = {
  VALID: ["ACTIVE", "발급 서비스에서 인증 성공", "Accepted by the issuer"],
  RESTRICTED: ["ACTIVE", "정책에 따라 사용 제한", "Use restricted by policy"],
  REJECTED: ["AUTH_FAILED", "발급 서비스에서 인증 거절", "Rejected by the issuer"],
  EXPIRED: ["EXPIRED", "발급 서비스 기준 만료", "Expired according to the issuer"],
  INDETERMINATE: ["CHECK_FAILED", "응답만으로 판단 불가", "Inconclusive response"],
  NOT_SUPPORTED: ["UNSUPPORTED", "유효성 확인 미지원 유형", "Validity checks unsupported for this type"],
  VERIFICATION_EXCLUDED: ["CHECK_OFF", "유효성 확인 대상에서 제외", "Excluded from validity checks"],
  VERIFICATION_OFF: ["CHECK_OFF", "유효성 확인 비활성화", "Validity checks disabled"],
  NOT_ATTEMPTED: ["CHECK_PENDING", "유효성 확인 기록 없음", "No check recorded"],
};

function visibility(s: ExposureStage, c: CredentialRecord, L: Say): Result {
  const visible = s.public_locations ?? 0, inherited = s.inherited_public_locations ?? 0;
  const unknown = s.undetermined_locations ?? 0, past = s.historical_public_locations ?? 0;
  const shared = locationValues(c, "visibility", "current").includes("org");
  const notes: string[] = [];
  let value = L("미확인", "Unknown");
  const isPublic = visible > 0 || s.level === "PUBLIC" || s.level === "PUBLIC_INHERITED";
  if (isPublic) {
    value = L("공개", "Public");
    if (visible) notes.push(L(`공개 위치 ${groupNum(visible)}곳`, `Public locations: ${groupNum(visible)}`));
    if (inherited) notes.push(L(`상위 설정에서 공개 범위를 상속한 위치 ${groupNum(inherited)}곳`, `Public by inheritance: ${groupNum(inherited)}`));
    else if (s.level === "PUBLIC_INHERITED") notes.push(L("상위 설정에서 공개 범위 상속", "Public by inheritance"));
  } else if (s.state === "NOT_OBSERVED") {
    value = L("현재 노출 없음", "No current exposure");
    notes.push(L("모든 위치에서 제거 확인", "Removed from all recorded locations"));
  } else if (s.level === "INTERNAL") {
    value = shared ? L("사내 공유", "Organization-wide") : unknown ? L("일부 미확인", "Partly unknown") : L("비공개", "Private");
    notes.push(shared ? L("사내 구성원 전체에 공개", "Visible to all members") :
      unknown ? L("확인된 위치는 비공개", "Known locations are private") : L("외부에 공개된 위치 없음", "No publicly accessible locations"));
  }
  if (unknown) notes.push(L(`공개 범위 미확인 ${groupNum(unknown)}곳`, `Unknown visibility: ${groupNum(unknown)}`));
  if (past) notes.push(L(`이전에 공개된 위치 ${groupNum(past)}곳 제거`, `Previously public locations removed: ${groupNum(past)}`));
  return { value, detail: notes.join(" · ") || L("현재 공개 범위 정보 없음", "No current visibility data"),
    tone: isPublic ? "alert" : unknown || (shared && s.level === "INTERNAL") ? "warn" : undefined };
}

function permissions(s: ExposureStage, c: CredentialRecord, L: Say): Result {
  const iam = awsPermissionEvidence(c);
  const partial = iam.partial || s.collection_status === "PARTIAL";
  const notes: string[] = [];
  if (iam.policyObserved) notes.push(L(`IAM 정책 ${groupNum(iam.policies.length)}개`, `IAM policies: ${groupNum(iam.policies.length)}`));
  else if (iam.simulationObserved || s.source === "IAM_SIMULATE_PRINCIPAL_POLICY") {
    const n = groupNum(iam.simulationObserved ? iam.actions.length : s.allowed_actions ?? 0);
    notes.push(L(`정책 시뮬레이션에서 허용 가능 작업 ${n}개`, `Potentially allowed actions in simulation: ${n}`));
  } else if (c.scopes?.length || s.source === "PROVIDER_SCOPES") {
    const n = groupNum(s.scopes ?? c.scopes?.length ?? 0);
    notes.push(L(`발급 서비스에서 확인한 권한 ${n}개`, `Scopes reported by the issuer: ${n}`));
  } else if (s.source === "IAM_IDENTITY_POLICIES") notes.push(L("IAM 정책 수집", "IAM policies collected"));
  if (s.quarantine_policies?.length) notes.push(L("AWS 격리 정책 연결 확인 · 노출 여부는 별도 확인", "Quarantine policy attached, exposure unconfirmed by this evidence alone"));
  if (s.denies_every_action) notes.push(L("모든 작업 명시적 거부", "All actions explicitly denied"));
  else if (s.allows_every_action) notes.push(L("모든 작업을 허용하는 정책 확인", "Allow-all policy observed"));
  if (!notes.length) {
    if (s.reason === "FAILED" || s.reason === "DENIED") return { value: L("조회 실패", "Lookup failed"),
      detail: s.reason === "DENIED" ? L("권한 조회 요청 거절", "Permission lookup denied") : L("권한 정보 확인 불가", "Permissions unavailable"), tone: "warn" };
    return { value: L("미수집", "Not collected"), detail: L("허용된 작업 확인 불가", "Allowed actions unknown") };
  }
  return { value: iam.historical ? L("과거 기록", "Historical") : partial ? L("일부 수집", "Partial") : L("수집 완료", "Collected"),
    detail: notes.join(" · "), tone: partial || iam.historical || s.allows_every_action ? "warn" : "info" };
}

function usage(s: ExposureStage, L: Say): Result {
  const status = s.collection_status ?? s.reason;
  const failed = status === "FAILED", partial = status === "PARTIAL";
  if (s.state === "OBSERVED") {
    const n = groupNum(s.events ?? 0);
    const notes = [s.source === "GITHUB_ORG_AUDIT_LOG" ? L("GitHub 감사 로그", "GitHub audit log") :
      s.source === "CLOUDTRAIL_OBSERVED_USE" ? "AWS CloudTrail" : L("사용 기록 확인", "Recorded use")];
    if (s.denied_events) notes.push(L(`거절된 요청 ${groupNum(s.denied_events)}건 포함`, `Denied requests included: ${groupNum(s.denied_events)}`));
    if (partial) notes.push(L("일부 범위만 조회", "Partial coverage"));
    if (failed) notes.push(L("최근 조회 실패", "Last lookup failed"));
    return { value: L(`${n}건 확인`, `${n} recorded`), detail: notes.join(" · "), tone: "warn" };
  }
  if (failed) return { value: L("조회 실패", "Lookup failed"), detail: L("사용 여부 확인 불가", "Usage cannot be determined"), tone: "warn" };
  if (partial) return { value: L("일부 조회", "Partial"), detail: L("조회한 범위에서 호출 없음", "No calls in the checked subset"), tone: "warn" };
  if (s.state === "NOT_OBSERVED") return { value: L("기록 없음", "No activity"), detail: L("조회 기간 내 호출 0건", "No calls in the lookup period") };
  return { value: L("미수집", "Not collected"), detail: L("실제 사용 여부 미확인", "Actual usage unknown") };
}

function result(s: ExposureStage, c: CredentialRecord, L: Say, locale: ReturnType<typeof useLocale>): Result {
  const unknown = { value: L("미확인", "Unknown"), detail: L("확인할 근거 없음", "No evidence available") };
  switch (s.stage) {
    case "EXPOSED":
      if (s.state !== "OBSERVED" || !s.locations) return unknown;
      return { value: L(`누적 ${groupNum(s.locations)}곳`, `Total: ${groupNum(s.locations)}`), tone: "info",
        detail: s.first_seen_at ? L("처음 발견 ", "First found ") + fmtDT(s.first_seen_at, locale) : L("기록된 노출 위치", "Recorded locations") };
    case "REACHABLE": return visibility(s, c, L);
    case "USABLE": {
      const status = VERIFICATION[s.outcome ?? ""];
      if (!status) return unknown;
      const [key, ko, en] = status;
      return { value: s.outcome === "RESTRICTED" ? L("활성 · 사용 제한", "Active · restricted") : L(...VALIDITY_DISPLAY[key]),
        detail: s.checked_at && ["VALID", "REJECTED"].includes(s.outcome ?? "")
          ? L("발급 서비스 확인 ", "Issuer check ") + fmtDT(s.checked_at, locale) : L(ko, en), tone: key === "ACTIVE" || key === "CHECK_FAILED" ? "warn" : undefined };
    }
    case "PRIVILEGED": return permissions(s, c, L);
    case "USED": return usage(s, L);
    case "REMOVED": {
      const total = groupNum(s.locations ?? 0), removed = groupNum(s.removed_locations ?? 0);
      const count = L(`${total}곳 중 ${removed}곳 제거`, `${removed} of ${total} locations cleared`);
      switch (s.outcome) {
        case "REMOVAL_PENDING": return { value: L("확인 대기", "Pending"), tone: "warn",
          detail: L(`다른 연동에서 제거 확인 대기 ${groupNum(s.pending_locations ?? 0)}곳`, `Awaiting confirmation from another connection: ${groupNum(s.pending_locations ?? 0)}`) };
        case "ALL_LOCATIONS_REMOVED": return { value: L("제거 완료", "Removed"), tone: "ok",
          detail: s.locations ? count : L("모든 노출 위치에서 제거 확인", "Removal confirmed at all locations") };
        case "SOME_LOCATIONS_REMOVED": return { value: L("일부 제거", "Partially removed"), detail: count, tone: "warn" };
        case "STILL_PRESENT": return { value: L("미제거", "Not removed"), tone: "alert",
          detail: s.locations ? L(`현재 노출 위치 ${total}곳`, `Current locations: ${total}`) : L("발견 위치에 남아 있음", "Still present at the source") };
        default: return unknown;
      }
    }
    default: return unknown;
  }
}

export function ExposureStages({ stages, c }: { stages: ExposureStage[]; c: CredentialRecord }) {
  const L = useL(), locale = useLocale();
  const title = L("노출 단계", "Exposure stages");
  return <Card level={3} className="exposure-stages" title={title}>
    <table aria-label={title}>
      <thead><tr><th scope="col">{L("확인 항목", "Check")}</th><th scope="col">{L("확인 결과", "Result")}</th><th scope="col">{L("근거", "Evidence")}</th></tr></thead>
      <tbody>{stages.map(stage => {
        const [icon, ko, en] = LABELS[stage.stage] ?? ["info", stage.stage, stage.stage];
        const { value, detail, tone } = result(stage, c, L, locale);
        return <tr key={stage.stage}>
          <th scope="row"><span><Ic name={icon} size={16} />{L(ko, en)}</span></th>
          <td><span className="stage-result" data-tone={tone}>{value}</span></td>
          <td>{detail}</td>
        </tr>;
      })}</tbody>
    </table>
  </Card>;
}

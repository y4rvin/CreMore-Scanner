import { Ic } from "@/console/icons";
import { typeLabel } from "@/console/labels";
import { Card, cls, riskLabel, RiskTag, type Risk } from "@/console/ui";
import { useL } from "@/console/use-language";
import { conditionText, judgmentText, missingEvidence, RISK_CONDITIONS, RISK_MODE_TEXT, ruleChoices, type RiskCriteria, scopeLine } from "@/console/views/credentials/risk";

/** 기준과 판정은 같은 상세 응답에서 읽는다. 규칙으로 매겨도 서버에는 참고용 점수가 있다. */
export type RiskAssessment = {
  severity_basis?: string; effective_severity?: string; risk_hold?: string;
  risk_criteria?: RiskCriteria; risk_basis?: "RULE" | "SCORE" | "DEFAULT";
  risk_level?: string; risk_default_level?: string; risk_rule?: number; risk_rule_level?: string;
  risk_score?: number; risk_scores?: Record<string, number>; risk_score_level?: string;
  risk_evidence?: { condition: string; choice: string; reason: string; scopes?: string[]; scopes_basis?: string }[];
  risk_missing_evidence?: string[];
};

// 매긴 등급보다 높은 판독을 적용한 까닭 — 실제로 더 높았던 판독 쪽(서버 finding_evidence_service.stored_assessment의 risk_hold)
const RISK_HOLD: Record<string, [string, string]> = {
  MISSING_PUBLICNESS: ["공개 범위 관측이 엇갈리거나 한쪽만 있어 높은 쪽으로 매겼습니다",
    "the visibility observations disagree or only one exists, so the higher one was used"],
  PRIVILEGE_ACCOUNT_UNVERIFIED: ["권한 평가가 키 주인의 AWS 계정에서 돌았는지 확인하지 못했지만 그 권한까지 넣어 매겼습니다",
    "the permission evaluation was not confirmed to run in the key owner's AWS account, but its permissions were counted"],
};

function Level({ value }: { value: string }) {
  const L = useL(), level = value.toLowerCase() as Risk;
  return riskLabel(level, L) ? <RiskTag level={level} /> : <span>{value}</span>;
}

function ScoreBands({ thresholds, level }: { thresholds: RiskCriteria["thresholds"]; level: string }) {
  const L = useL();
  return <ol className="evidence-bands" aria-label={L("등급 기준 점수", "Level thresholds")}>
    {(["critical", "high", "medium", "low"] as const).map(key => {
      const current = key === level.toLowerCase();
      return <li key={key} aria-current={current ? "true" : undefined}>
        <span><i className={`band-dot band-${key}`} />{riskLabel(key, L)}</span>
        <strong className="num">{key === "low" ? L(`${thresholds.medium}점 미만`, `Below ${thresholds.medium}`)
          : L(`${thresholds[key]}점 이상`, `${thresholds[key]}+ pts`)}</strong>
      </li>;
    })}
  </ol>;
}

export function RiskEvidence({ details }: { details: RiskAssessment }) {
  const L = useL();
  const { risk_level: level, risk_criteria: criteria, risk_basis: basis, risk_evidence: evidence, risk_rule: number } = details;
  const title = L("위험도 근거", "Risk evidence");
  if (details.severity_basis === "custom_rule" && details.effective_severity) {
    return <Card level={3} className="risk-evidence" title={title} meta={L("탐지 룰 지정 등급", "Level set by detection rule")} right={<Level value={details.effective_severity} />} />;
  }
  if (!level || !evidence?.length) return null;
  const mode = basis === "SCORE" || (!basis && criteria?.mode === "score") ? "score"
    : basis === "RULE" || basis === "DEFAULT" || criteria?.mode === "rules" || !!number ? "rules" : undefined;
  const scored = mode === "score";
  const fallback = basis === "DEFAULT" || (mode === "rules" && !basis && number === 0);
  const ruleNumber = !scored && !fallback && number && number > 0 ? number : null;
  const rule = ruleNumber ? criteria?.rules?.[ruleNumber - 1] : undefined;
  const custom = Boolean(details.risk_default_level);
  const showScore = scored && typeof details.risk_score === "number";
  const showCalculation = scored && !!criteria?.weights && !!criteria.ratios;
  const ruleColumn = L("설정한 조건", "Configured conditions");
  const weightColumn = L("가중치 × 반영 비율", "Weight × ratio");
  const pointsColumn = L("반영 점수", "Points");
  const points = (n: number | undefined) => typeof n === "number" ? L(`${n}점`, `${n} pts`) : "—";

  return <Card level={3} className="risk-evidence" title={title} info={mode ? L(...RISK_MODE_TEXT[mode][1]) : undefined}
    meta={criteria && <span className={cls("risk-origin", custom && "changed")}>{custom ? L("사용자 설정", "Custom") : L("기본값", "Default")}</span>}
    right={<>{details.risk_hold && <span className="meta">{L("산정 등급", "Calculated level")}</span>}<Level value={level} /></>}>
    <div className="evidence-body">
      {mode && <div className="evidence-method">
        <span>{L("판정 방식", "Method")}</span>
        <strong>{L(...RISK_MODE_TEXT[mode][0])}</strong>
        {showScore && <span className="evidence-total">{L("총점", "Total")} <b className="num">{points(details.risk_score)}</b></span>}
        {ruleNumber && <strong className="evidence-rule">{L(`규칙 ${ruleNumber}번 일치`, `Rule ${ruleNumber} matched`)}</strong>}
        {fallback && <strong className="evidence-rule">{L("일치하는 규칙 없음 · 기본 등급", "No match · Default level")}</strong>}
      </div>}
      <table className="evidence-table" aria-label={title}>
        <thead><tr>
          <th scope="col">{L("평가 요소", "Factor")}</th>
          <th scope="col">{L("확인 결과", "Finding")}</th>
          {rule && <th scope="col">{ruleColumn}</th>}
          {showCalculation && <th scope="col">{weightColumn}</th>}
          {scored && <th scope="col">{pointsColumn}</th>}
        </tr></thead>
        <tbody>{RISK_CONDITIONS.map(({ id, label }) => {
          const item = evidence.find(entry => entry.condition === id);
          const ratio = item && criteria?.ratios?.[id]?.[item.choice];
          const weight = criteria?.weights?.[id];
          const selected = rule?.when[id]?.length;
          return <tr key={id}>
            <th scope="row">{L(...label)}</th>
            <td className="evidence-result">
              <strong>{item ? conditionText(id, item.choice, L)[1] : L("미확인", "Unknown")}</strong>
              {item?.reason && <span>{judgmentText(item.reason, L, type => typeLabel(type, L))}</span>}
              {/* 권한 이름으로 정한 권한 범위: 그 이름과 온 곳(서버가 싣는다) */}
              {!!item?.scopes?.length && <span>{scopeLine(item.scopes, item.scopes_basis, L)}</span>}
            </td>
            {rule && <td data-label={ruleColumn} className={cls("evidence-choice", !!selected && "picked")}>
              <span>{!!selected && item && rule.when[id].includes(item.choice) && <Ic name="checkCircle" size={14} />}{ruleChoices(rule, id, L)}</span>
            </td>}
            {showCalculation && <td data-label={weightColumn} className="num evidence-calc">
              {typeof weight === "number" && typeof ratio === "number"
                ? <span>{points(weight)} <span>×</span> {ratio}%</span> : "—"}
            </td>}
            {scored && <td data-label={pointsColumn} className="num evidence-points"><strong>{points(details.risk_scores?.[id])}</strong></td>}
          </tr>;
        })}</tbody>
      </table>
      {scored && criteria?.thresholds && <ScoreBands thresholds={criteria.thresholds} level={details.risk_score_level ?? level} />}
      {!!details.risk_missing_evidence?.length && <div className="evidence-note">
        <Ic name="info" size={15} /><span>{L("확인하지 못한 근거", "Evidence not observed")}</span>
        <strong>{details.risk_missing_evidence.map(code => missingEvidence(code, L)).join(" · ")}</strong>
      </div>}
      {details.risk_default_level && details.risk_default_level !== level && <div className="evidence-note">
        <span>{L("기본값 적용 시", "With default criteria")}</span><Level value={details.risk_default_level} />
      </div>}
      {details.risk_hold && details.effective_severity && <div className="evidence-note held">
        <Ic name="alert" size={15} /><strong>{L("다시 검사 전까지 적용할 등급", "Effective until rescan")}</strong>
        <Level value={details.effective_severity} />
        <span>{L(...(RISK_HOLD[details.risk_hold] ?? [details.risk_hold, details.risk_hold]))}</span>
      </div>}
    </div>
  </Card>;
}

"use client";

import { useId } from "react";
import { useL } from "@/console/use-language";

/** 각각 독립된 native radio group. 방향키 선택과 비활성 상태를 브라우저에 맡긴다. */
export function AlertOnOff({ label, checked, disabled, onDisabled, offDisabled, hint, onChange }: {
  label: string; checked: boolean; disabled?: boolean; onDisabled?: boolean; offDisabled?: boolean; hint?: string;
  onChange: (enabled: boolean) => void;
}) {
  const id = useId();
  const L = useL();
  return <fieldset className="alert-on-off" disabled={disabled} aria-describedby={hint ? `${id}-hint` : undefined}>
    <legend className="slack-sr-only">{label}</legend>
    {[true, false].map(enabled => <label key={String(enabled)} className={checked === enabled ? "selected" : undefined}>
      <input type="radio" name={id} value={enabled ? "on" : "off"} checked={checked === enabled}
        disabled={enabled ? onDisabled : offDisabled} onChange={() => onChange(enabled)} />
      <span>{enabled ? L("활성화", "Enabled") : L("비활성화", "Disabled")}</span>
    </label>)}
    {hint ? <span id={`${id}-hint`} className="slack-sr-only">{hint}</span> : null}
  </fieldset>;
}

type AlertSeverity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
const ALERT_MINIMUMS: { id: AlertSeverity; ko: string; en: string; detail: [string, string] }[] = [
  { id: "INFO", ko: "모든 탐지", en: "Every detection", detail: ["모든 심각도의 탐지를 알립니다.", "Notify for every severity."] },
  { id: "LOW", ko: "낮음 이상", en: "Low and above", detail: ["낮음 · 보통 · 높음 · 심각을 알립니다.", "Notify for Low, Medium, High and Critical."] },
  { id: "MEDIUM", ko: "보통 이상", en: "Medium and above", detail: ["보통 · 높음 · 심각을 알립니다.", "Notify for Medium, High and Critical."] },
  { id: "HIGH", ko: "높음 이상", en: "High and above", detail: ["높음 · 심각을 알립니다.", "Notify for High and Critical."] },
  { id: "CRITICAL", ko: "심각만", en: "Critical only", detail: ["심각 단계의 탐지만 알립니다.", "Notify for Critical only."] },
];

export const ALERT_EVENTS = [
  { id: "finding.created", ko: "새 자격증명 노출", en: "New credential exposure", detail: ["처음 발견한 자격증명 노출을 알립니다.", "Notify when a credential exposure is first found."] },
  { id: "finding.location_added", ko: "새 위치에서 발견", en: "New exposure location", detail: ["같은 자격증명이 새로운 위치에서 발견되면 알립니다.", "Notify when the same credential is found in a new location."] },
  { id: "finding.reappeared", ko: "제거 후 다시 노출", en: "Exposure reappeared", detail: ["제거됐던 자격증명이 다시 노출되면 알립니다.", "Notify when a removed credential is exposed again."] },
];

/** 기존 API는 이벤트를 최소 하나 요구한다. UI에서도 빈 배열을 저장하지 않는다. */
function changeAlertEvent(events: string[], id: string, enabled: boolean): string[] | null {
  if (!ALERT_EVENTS.some(item => item.id === id) || events.includes(id) === enabled) return null;
  const next = enabled ? [...events, id] : events.filter(item => item !== id);
  return next.length ? next : null;
}

export function AlertConditions({ events, minimum, disabled, onEvents, onMinimum }: {
  events: string[]; minimum: AlertSeverity; disabled: boolean;
  onEvents: (events: string[]) => void; onMinimum: (minimum: AlertSeverity) => void;
}) {
  const L = useL();
  const id = useId();
  return <div className="alert-conditions">
    <section className="alert-condition-section" aria-labelledby={`${id}-events-heading`}>
      <h3 id={`${id}-events-heading`}>{L("이벤트별 알림", "Alert events")}</h3>
      {ALERT_EVENTS.map(item => <div className="alert-condition-row" key={item.id}>
        <div><b>{L(item.ko, item.en)}</b><p>{L(item.detail[0], item.detail[1])}</p></div>
        <AlertOnOff label={L(item.ko, item.en)} checked={events.includes(item.id)} disabled={disabled}
          offDisabled={events.length === 1 && events.includes(item.id)}
          hint={events.length === 1 && events.includes(item.id) ? L("이벤트를 하나 이상 남기세요. 모든 알림을 멈추려면 Slack 알림을 끄세요.", "Keep at least one event. To stop all alerts, turn Slack alerts off.") : undefined}
          onChange={enabled => { const next = changeAlertEvent(events, item.id, enabled); if (next) onEvents(next); }} />
      </div>)}
    </section>
    <section className="alert-condition-section" aria-labelledby={`${id}-minimum-heading`}>
      <h3 id={`${id}-minimum-heading`}>{L("발견 심각도 기준", "Detection severity threshold")}</h3>
      <fieldset className="alert-threshold" disabled={disabled}>
        <legend className="slack-sr-only">{L("보낼 최소 심각도", "Minimum severity to send")}</legend>
        {ALERT_MINIMUMS.map(item => <label key={item.id} className={`alert-threshold-choice${minimum === item.id ? " selected" : ""}`}>
          <input type="radio" name={`${id}-minimum`} value={item.id} checked={minimum === item.id}
            onChange={() => onMinimum(item.id)} />
          <span><b>{L(item.ko, item.en)}</b><span>{L(item.detail[0], item.detail[1])}</span></span>
        </label>)}
      </fieldset>
      <p className="set-note">{L("점수가 1분 안에 나오지 않은 탐지는 기준과 관계없이 보냅니다.",
        "Detections still unscored after a minute are sent regardless of the minimum.")}</p>
    </section>
  </div>;
}

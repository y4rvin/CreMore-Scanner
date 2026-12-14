"use client";

/* 디자인의 기본 블록: 디자인이 쓴 마크업과 클래스 이름 그대로 둔다. 화면은 이것을 조합한다.
 * 디자인에 없던 몇 블록(불러오는 중·오류·빈 상태·입력 줄)은 디자인의 클래스나 console.css 끝에 더한
 * 작은 스타일을 쓴다. */

import { isValidElement, type ReactNode, useEffect, useId, useRef, useState } from "react";

import { Ic, type IconName, Tick } from "@/console/icons";
import { Menu, MenuItem, MenuSep, useMenu } from "@/console/layer";
import { useL } from "@/console/use-language";
import { useLocale } from "@/components/locale";
import { fmtDT } from "@/console/text";

/**
 * 참인 클래스 이름만 공백으로 이음
 *
 * @param names 클래스 이름들, false·null·undefined·빈 문자열은 뺀다
 * @returns class 속성 값
 * @example cls("tile", false, "on") // "tile on"
 */
export function cls(...names: (string | false | null | undefined)[]) {
  return names.filter(Boolean).join(" ");
}

/* ---------- 페이지 머리 ---------- */

/**
 * 페이지 제목 줄: 제목·보조 글·화면의 버튼 (전역 컨트롤은 상단 바(shell)에 있다)
 *
 * @param meta 제목 옆의 보조 글
 * @param children 제목 줄에 둘 화면의 버튼
 */
export function PageHead({ title, meta, children }: { title: ReactNode; meta?: ReactNode; children?: ReactNode }) {
  return <div className="topbar"><h1>{title}</h1>{meta ? <span className="meta">{meta}</span> : null}{children}</div>;
}

/* ---------- 타일과 카드 ---------- */

type Tone = "blue" | "red" | "violet" | "amber" | "green" | "pink" | "teal" | "gray";

/**
 * 상단 카드: 위 단(색 배지 아이콘·이름·숫자, 비율이 있으면 숫자 옆 비율 막대)과 아래 띠(짧은 사실, 누르는 카드는 ›).
 * 띠 글이 없으면 띠를 비워 두어 같은 줄의 카드 높이가 같다. 설명 문장은 풍선(tip)에만 둔다
 *
 * @param of 값 뒤에 "/전체"로 붙일 수
 * @param ratio 비율 막대(0~100). 없으면 value·of가 모두 수일 때 그 비율
 * @param sub 아래 띠의 짧은 사실(숫자·짧은 이름)
 * @param tip 마우스를 올리면 보일 설명, 있으면 정보 아이콘을 붙인다
 * @param onClick 있으면 타일을 버튼으로 그린다
 */
/**
 * 큰 수를 줄여 씀(감사 기록 "665104"처럼 큰 수를 그대로 보이지 않게): 1,000 이상은 K, 100만 이상은 M
 *
 * @param n 수
 * @returns 예: 980 → "980", 6640 → "6.6K", 665104 → "665K", 1234567 → "1.2M"
 */
function compactNum(n: number): string {
  const short = (value: number, unit: string) => `${value < 10 ? (Math.floor(value * 10) / 10).toString() : Math.floor(value).toString()}${unit}`;
  return n >= 1_000_000 ? short(n / 1_000_000, "M") : n >= 1_000 ? short(n / 1_000, "K") : String(n);
}

/** 줄인 수와, 줄였으면 마우스를 올렸을 때 보일 전체 수(요약 칸 `Tile`·대시보드 `Kpi`가 같이 쓴다) */
export function CompactNum({ n }: { n: number }) {
  return n >= 1_000 ? <span data-tip={n.toLocaleString("ko-KR")} tabIndex={0}>{compactNum(n)}</span> : <>{n}</>;
}

export function Tile({ icon, tone, label, value, sub, tip, subTip, onClick, onSubClick, subPressed, pressed, className, of, ratio }: {
  icon: IconName; tone: Tone; label: ReactNode; value: ReactNode; sub?: ReactNode; tip?: string; subTip?: string; onClick?: () => void;
  onSubClick?: () => void; subPressed?: boolean;
  className?: string; of?: ReactNode; ratio?: number; pressed?: boolean;
}) {
  const pct = ratio ?? (typeof value === "number" && typeof of === "number" && of > 0 ? value / of * 100 : undefined);
  const footer = <><span className="tile-sub-t" data-tip={subTip ?? (typeof sub === "string" ? sub : undefined)}>{sub ?? null}</span>{onClick ? <Ic name="right" size={14} className="v7-kpi-go" /> : null}</>;
  const body = <>
    <span className={`tile-ic t-${tone}`}><Ic name={icon} size={19} /></span>
    <span className="tile-text">
      <span className="tile-label" style={{ display: "block" }}>{label}{tip ? <Ic name="info" size={13} className="tile-i" /> : null}</span>
      <span className="tile-value num"><span className={cls("tile-n", typeof value === "string" && /[가-힣A-Za-z]{2,}/.test(value) && "tile-word")}>{typeof value === "number" ? <CompactNum n={value} /> : value}{of !== undefined ? <span className="tile-of">/{of}</span> : null}</span>
        {pct !== undefined ? <span className={`v7-kpi-bar t-${tone}`} aria-hidden="true"><i style={{ width: `${Math.max(0, Math.min(100, pct))}%` }} /></span> : null}</span>
      {(!onClick || !onSubClick) && <span className="tile-sub">{footer}</span>}
    </span>
  </>;
  if (onClick && onSubClick) return <div className={cls("tile", "tile-split", className)}>
    <button type="button" className="tile-main" data-tip={tip} aria-pressed={pressed} onClick={onClick}>{body}</button>
    <button type="button" className="tile-sub" data-tip={subTip} aria-pressed={subPressed} onClick={onSubClick}>{footer}</button>
  </div>;
  return onClick
    ? <button type="button" className={cls("tile", className)} data-tip={tip} aria-pressed={pressed} onClick={onClick}>{body}</button>
    : <div className={cls("tile", className)} data-tip={tip}>{body}</div>;
}

/**
 * 타일 묶음
 *
 * @param children 묶음에 넣을 타일들
 * @param className 추가 클래스 이름
 */
export function Tiles({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cls("tiles", className)}>{children}</div>;
}

/**
 * 카드: 제목 줄(제목·정보 아이콘·보조 글·오른쪽 내용)과 본문
 *
 * @param info 제목 옆 정보 아이콘의 설명
 * @param right 제목 줄 오른쪽에 둘 내용
 * @param level 제목 수준(h2·h3)
 */
export function Card({ title, info, meta, right, children, className, headClass, level = 2, id }: {
  title?: ReactNode; info?: string; meta?: ReactNode; right?: ReactNode; children?: ReactNode; className?: string;
  headClass?: string; level?: 2 | 3; id?: string;
}) {
  const heading = title === undefined ? null : level === 3 ? <h3>{title}</h3> : <h2>{title}</h2>;
  return <section className={cls("card", className)} id={id}>
    {heading || right || meta ? <div className={cls("card-head", headClass)}>
      {heading}{info ? <InfoTip text={info} /> : null}{meta ? <span className="meta">{meta}</span> : null}
      {right ? <div className="right">{right}</div> : null}
    </div> : null}
    {children}
  </section>;
}

/**
 * 카드 본문 영역
 *
 * @param children 본문 내용
 * @param className 추가 클래스 이름
 */
export function CardBody({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cls("card-body", className)}>{children}</div>;
}

/**
 * 정보 아이콘: 키보드 초점이나 마우스로 설명을 보인다
 *
 * @param text 보일 설명이자 아이콘의 접근성 이름
 */
export function InfoTip({ text }: { text: string }) {
  return <span className="info-dot" tabIndex={0} data-tip={text} role="img" aria-label={text}><Ic name="info" size={15} /></span>;
}

/**
 * 안내 띠
 *
 * @param tone bad면 경고(role=alert)로 알리고, warn·ok는 색만 바꾼다
 * @param onClose 있으면 닫기 버튼을 보인다
 */
export function Banner({ children, onClose, tone, icon = "info" }: { children: ReactNode; onClose?: () => void; tone?: "bad" | "warn" | "ok"; icon?: IconName }) {
  const L = useL();
  return <div className={cls("banner", tone)} role={tone === "bad" ? "alert" : undefined}>
    <Ic name={icon} size={18} /><span>{children}</span>
    {onClose ? <button type="button" onClick={onClose} aria-label={L("안내 닫기", "Dismiss")}><Ic name="close" size={16} /></button> : null}
  </div>;
}

/* ---------- 보기 전환 ---------- */

/**
 * 글자 버튼 묶음으로 된 단일 선택(aria-pressed)
 *
 * @param value 고른 항목의 id
 * @param options 항목: id, 표시 글, 앞에 둘 아이콘, 접근성 이름(aria-label)
 * @param onChange 항목을 누르면 그 id로 부른다
 * @param label 묶음의 접근성 이름
 * @param onboarding 연동 튜토리얼이 강조할 때 찾는 표지(감싸는 요소를 두면 부모의 `> .seg` 배치가 깨진다)
 */
export function Seg<T extends string>({ value, options, onChange, label, className, onboarding }: {
  value: T; options: { id: T; label: ReactNode; icon?: IconName; aria?: string }[]; onChange: (id: T) => void; label: string; className?: string;
  onboarding?: string;
}) {
  return <div className={cls("seg", className)} role="group" aria-label={label} data-onboarding={onboarding}>
    {options.map(option => <button type="button" key={option.id} aria-pressed={value === option.id} aria-label={option.aria}
      onClick={() => onChange(option.id)}>{option.icon ? <Ic name={option.icon} size={15} /> : null}{option.label}</button>)}
  </div>;
}

/**
 * 탭 목록, count가 있으면 개수를 붙인다
 *
 * @param items 탭: id, 표시 글, 개수(count, 0도 그대로 보인다. 셀 근거가 없으면 "—")
 * @param label 탭 목록의 접근성 이름
 * @param onboarding 연동 튜토리얼이 강조할 때 찾는 표지
 */
export function Tabs<T extends string>({ value, items, onChange, label, className, onboarding }: {
  value: T; items: { id: T; label: ReactNode; count?: number | string }[]; onChange: (id: T) => void; label: string; className?: string;
  onboarding?: string;
}) {
  return <div className={cls("tabs", className)} role="tablist" aria-label={label} data-onboarding={onboarding}>
    {items.map(item => <button type="button" role="tab" key={item.id} data-tab={item.id} aria-selected={value === item.id} onClick={() => onChange(item.id)}>
      {item.label}{item.count !== undefined ? <span className="count num">{typeof item.count === "number" ? <CompactNum n={item.count} /> : item.count}</span> : null}
    </button>)}
  </div>;
}

/**
 * 상세 창의 탭, 개수가 0이면 숫자를 숨긴다
 *
 * @param items 탭: id, 표시 글, 개수(count)
 * @param label 탭 목록의 접근성 이름
 */
export function DTabs<T extends string>({ value, items, onChange, label }: {
  value: T; items: { id: T; label: ReactNode; count?: number; countTip?: string }[]; onChange: (id: T) => void; label: string;
}) {
  return <div className="dtabs" role="tablist" aria-label={label}>
    {items.map(item => <button type="button" role="tab" key={item.id} aria-selected={value === item.id} onClick={() => onChange(item.id)}>
      {item.label}{item.count ? <span className="count num" data-tip={item.countTip}>{typeof item.count === "number" ? <CompactNum n={item.count} /> : item.count}</span> : null}
    </button>)}
  </div>;
}

/** 긴 목록 값은 한 줄에 두고 전체 값은 마우스·키보드 도움말로 제공한다.
 * @param children 목록에 표시할 값
 * @param detail 전체 값과 함께 확인할 보조 정보
 * @param className 이름·식별자 등 값의 기존 글꼴 스타일
 */
export function ListValue({ children, detail, className }: { children: string; detail?: string | null; className?: string }) {
  const tip = detail && detail !== children ? `${children} · ${detail}` : children;
  return <span className={cls("list-value", className)} data-tip={tip} aria-description={detail || undefined} tabIndex={0}>{children}</span>;
}

/* ---------- 배지 ---------- */

/** 위험도 단계, 위험한 순서대로 critical > high > medium > low > info */
export type Risk = "critical" | "high" | "medium" | "low" | "info";
/** 위험도 정렬 순위, 클수록 위험하다 */
export const RISK_RANK: Record<Risk, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };

/**
 * 위험도 이름
 *
 * @param level 위험도
 * @param L 언어 선택 함수
 * @returns 이름(예: "심각")
 */
export function riskLabel(level: Risk, L: (ko: string, en: string) => string) {
  return { critical: L("심각", "Critical"), high: L("높음", "High"), medium: L("보통", "Medium"), low: L("낮음", "Low"), info: L("정보", "Info") }[level];
}

/** 위험도 막대 아이콘: 위험할수록 채운 막대가 많다 */
/**
 * 위험도 표시: 테두리 칩과 색 글자(아이콘 없음)
 *
 * @param level 위험도
 */
export function RiskTag({ level }: { level: Risk }) {
  const L = useL();
  const label = riskLabel(level, L);
  return <span className={`risk risk-${level}`} data-tip={label}><span className="risk-text">{label}</span></span>;
}

/** 처리 단계와 수동 처리 입력 (done 입력은 수동 해결이며 대응 근거의 검증 완료와는 다르다) */
export type Status = "pending" | "review" | "action" | "done" | "fp" | "ignored";

/**
 * 처리 상태 이름
 *
 * @param status 처리 상태
 * @param L 언어 선택 함수
 * @returns 이름(예: "조치 전"). 검토 중은 조치 중에 합친다: 조치 전 → 조치 중 → 조치 완료
 */
export function statusLabel(status: Status, L: (ko: string, en: string) => string) {
  return { pending: L("조치 전", "Not started"), review: L("조치 중", "Remediating"), action: L("조치 중", "Remediating"),
    done: L("조치 완료", "Resolved"), fp: L("오탐", "False positive"), ignored: L("예외 처리", "Accepted") }[status];
}

/**
 * 처리 상태 표시, 상태가 없으면 "노출 없음"
 *
 * @param status 처리 상태, 노출이 없으면 null
 */
export function StatusTag({ status }: { status: Status | null }) {
  const L = useL();
  if (!status) return <span className="st st-none">{L("노출 없음", "Not exposed")}</span>;
  return <span className={`st st-${status === "ignored" ? "fp" : status}`}>{statusLabel(status, L)}</span>;
}

/** 자격증명 검증 상태 */
export type Verify = "active" | "revoked" | "inactive" | "failed" | "expired" | "unknown";

/** 발급 서비스가 발급 목록에서 알려 준 상태의 짧은 이름(칩 글자, 근거 ‘발급 서비스 기준’은 칩 아래에 따로 쓴다) */
export const ISSUER_STATE: Record<Verify, (L: (ko: string, en: string) => string) => string> = {
  active: L => L("활성", "active"), inactive: L => L("비활성", "inactive"), revoked: L => L("폐기", "revoked"),
  expired: L => L("만료", "expired"), failed: L => L("조회 실패", "lookup failed"), unknown: L => L("미확인", "unknown"),
};

/**
 * 검증 상태 이름
 *
 * @param state 검증 상태
 * @param L 언어 선택 함수
 * @param basis 상태의 근거, ISSUER_REPORTED면 발급 서비스가 발급 목록에서 알려 준 상태로 읽는다
 * @returns 이름(예: CreMore가 인증해 보면 "활성 확인", 발급 서비스 근거면 "발급 서비스 기준 활성")
 */
export function verifyLabel(state: Verify, L: (ko: string, en: string) => string, basis?: string | null) {
  // ‘발급처 상태: 활성’보다 바로 읽히게 근거(발급 서비스 기준)와 상태를 나눠 쓴다. 칩에서는 ISSUER_STATE + 아래 작은 글씨
  if (basis === "ISSUER_REPORTED") return `${L("발급 서비스 기준", "Per issuer:")} ${ISSUER_STATE[state](L)}`;
  // 저장된 기록으로 본 판정(연동 목록·최대 수명)은 서비스에 물어 확인한 것이 아니라 상태 낱말만 — 까닭은 칩 옆·풍선의 한 줄
  if (basis === "ISSUER_LIST" || basis === "MAX_LIFETIME") {
    const word = ISSUER_STATE[state](L);
    return word.charAt(0).toUpperCase() + word.slice(1);
  }
  return { active: L("활성 확인", "Active"), revoked: L("폐기 확인", "Revoked"), inactive: L("비활성", "Inactive"),
    failed: L("거절됨", "Rejected"), expired: L("만료", "Expired"), unknown: L("미확인", "Unknown") }[state];
}

/**
 * 검증 상태 칩
 *
 * @param basis 상태의 근거, verifyLabel과 같다
 */
export function VerifyTag({ state, tip, basis, label }: { state: Verify; tip?: string; basis?: string | null; label?: string }) {
  const L = useL();
  const tone = state === "expired" ? "v-inactive" : `v-${state}`;
  return <span className={`vchip ${tone}`} data-tip={tip}>{label ?? verifyLabel(state, L, basis)}</span>;
}

/**
 * 연동 목록 모양(.igs)의 상태 칩: ok·warn·partial·running 또는 중립, bad는 partial 색으로 그린다
 *
 * @param tone 칩 색, 없으면 중립
 * @param tip 마우스를 올리면 보일 설명
 */
/** 상태 점 칩. 빨간 점(crit)은 노출처럼 사고에 가까운 것만 — 다른 문제는 bad(주황 점)다 */
export function StateChip({ tone, children, tip }: { tone?: "ok" | "warn" | "partial" | "running" | "bad" | "crit"; children: ReactNode; tip?: string }) {
  return <span className={cls("igs", tone === "bad" ? "partial" : tone)} data-tip={tip}><span className="dot" />{children}</span>;
}

/* ---------- 입력 ---------- */

/**
 * 켜고 끄는 스위치(role=switch)
 *
 * @param checked 켜져 있는지
 * @param onChange 누르면 바뀔 값으로 부른다
 * @param label 스위치의 접근성 이름(보이는 글이 없다)
 * @param tip 마우스를 올리면 보일 설명
 */
export function Switch({ checked, onChange, label, disabled, tip }: {
  checked: boolean; onChange: (next: boolean) => void; label: string; disabled?: boolean; tip?: string;
}) {
  return <button type="button" role="switch" className="switch" aria-checked={checked} aria-label={label} disabled={disabled}
    data-tip={tip} onClick={() => onChange(!checked)} style={disabled ? { opacity: 0.45, cursor: "not-allowed" } : undefined} />;
}

/**
 * 장식용 체크 표시: on이면 체크, mixed면 가로줄
 *
 * @param on 체크 여부
 * @param mixed 일부만 선택된 상태(on이 true면 체크가 우선한다)
 */
export function Check({ on, mixed }: { on: boolean; mixed?: boolean }) {
  return <span className={on || mixed ? "check on" : "check"} aria-hidden="true">{on ? <Tick /> : mixed ? <span className="check-dash" /> : null}</span>;
}

/**
 * 입력 줄: 이름표·입력·도움말
 *
 * @param htmlFor 있으면 이름표를 그 입력의 label로 묶는다
 * @param required 필수 칸이면 이름표 옆에 별표
 * @param tip 이름표 옆 정보 아이콘의 설명
 */
export function Field({ label, children, hint, hintId, htmlFor, tip, required }: { label: ReactNode; children: ReactNode; hint?: ReactNode; hintId?: string; htmlFor?: string; tip?: string; required?: boolean }) {
  // 필수 칸은 이름표 옆 별표(읽어 주는 이름에는 넣지 않는다 — 입력의 required·aria-required가 알린다)
  const mark = required ? <span className="req" aria-hidden="true">*</span> : null;
  const caption = htmlFor ? <label htmlFor={htmlFor}>{label}{mark}</label> : <span className="lbl">{label}{mark}</span>;
  return <div className="field">
    {tip ? <div className="field-label">{caption}<InfoTip text={tip} /></div> : caption}
    {children}
    {hint ? <span className="meta" id={hintId}>{hint}</span> : null}
  </div>;
}

/**
 * 한 줄 입력
 *
 * @param masked true면 비밀번호 입력으로 가리고 자동 완성·맞춤법 검사를 끈다
 * @param autoFocus true면 창이 열릴 때 초점을 받을 입력으로 표시한다(data-autofocus)
 * @param mono 고정폭 글꼴로 보이고 맞춤법 검사를 끈다
 * @param error 칸 오류: 도움말 자리에 빨간 글로 보이고, 입력에 aria-invalid와 그 글을 가리키는 aria-describedby를 단다
 */
export function TextField({ label, value, onChange, placeholder, hint, error, tip, type = "text", masked, token, mono, required, autoFocus, disabled, inputMode, maxLength, min, max }: {
  label: ReactNode; value: string; onChange: (value: string) => void; placeholder?: string; hint?: ReactNode; error?: ReactNode; type?: string;
  masked?: boolean; required?: boolean; autoFocus?: boolean; disabled?: boolean; inputMode?: "numeric" | "text" | "url" | "email"; maxLength?: number;
  min?: string; max?: string; tip?: string; mono?: boolean;
  /** 붙여 넣는 토큰: 가리되 비밀번호 칸으로 두지 않는다(브라우저의 비밀번호 제안·자동 채우기가 끼어들지 않게) */
  token?: boolean;
}) {
  const id = useId(), errorId = `${id}-error`;
  return <Field label={label} hint={error ? <span className="tone-bad">{error}</span> : hint} hintId={error ? errorId : undefined} htmlFor={id} tip={tip} required={required}>
    <input id={id} type={masked && !token ? "password" : type} value={value} placeholder={placeholder} onChange={event => onChange(event.target.value)}
      data-1p-ignore={token || undefined} data-lpignore={token ? "true" : undefined}
      className={cls(masked && "masked", mono && "mono")} autoComplete={token ? "off" : masked ? "new-password" : undefined} spellCheck={masked || mono ? false : undefined}
      required={required} data-autofocus={autoFocus || undefined} disabled={disabled} inputMode={inputMode} maxLength={maxLength}
      min={min} max={max} aria-invalid={error ? true : undefined} aria-describedby={error ? errorId : undefined} />
  </Field>;
}

/**
 * 여러 줄 입력
 *
 * @param mono true면 고정폭 글꼴로 보이고 맞춤법 검사를 끈다
 */
export function AreaField({ label, value, onChange, placeholder, hint, tip, rows, className, mono, maxLength, required }: {
  label: ReactNode; value: string; onChange: (value: string) => void; placeholder?: string; hint?: ReactNode; rows?: number;
  className?: string; mono?: boolean; maxLength?: number; tip?: string; required?: boolean;
}) {
  const id = useId();
  return <Field label={label} hint={hint} htmlFor={id} tip={tip} required={required}>
    <textarea id={id} value={value} placeholder={placeholder} rows={rows} onChange={event => onChange(event.target.value)}
      className={cls(className, mono && "mono")} maxLength={maxLength} required={required} spellCheck={mono ? false : undefined} />
  </Field>;
}

/**
 * 칩 칸의 값(쉼표·세미콜론·공백·줄바꿈으로 이은 글)을 항목으로 — 빈 것·겹친 것은 뺀다
 *
 * @example chipsOf("a.com, b.com;a.com\nc.com") // ["a.com", "b.com", "c.com"]
 */
function chipsOf(text: string): string[] {
  return [...new Set(text.split(/[\s,;]+/).map(item => item.trim()).filter(Boolean))];
}

/**
 * 여러 값을 하나씩 넣는 칸(칩): 쓰고 Enter·쉼표·공백을 누르거나 칸을 떠나면 칩 하나가 된다. 여러 개를 붙여 넣으면 나눠 칩으로 넣고,
 * 칩마다 ×로 빼며 빈 칸에서 Backspace는 마지막 칩을 뺀다. 값은 칩을 ", "로 이은 글이라 저장·나누기 규칙(쉼표·공백 구분)은 그대로다
 *
 * @param invalid 칩 하나가 틀렸으면 그 까닭(그 칩만 빨갛게, 칸 아래에 첫 까닭), 맞으면 null
 * @param mono 고정폭 글꼴(주소·ID)
 * @param suggestions 눌러서 더할 제안(칸에 미리 넣지 않는다 — 누르는 것이 승인), suggestLabel은 그 앞의 한 줄
 */
export function ChipField({ label, value, onChange, placeholder, hint, tip, invalid, mono, disabled, required, suggestions, suggestLabel }: {
  label: ReactNode; value: string; onChange: (value: string) => void; placeholder?: string; hint?: ReactNode; tip?: string;
  invalid?: (item: string) => string | null; mono?: boolean; disabled?: boolean; required?: boolean;
  suggestions?: string[]; suggestLabel?: string;
}) {
  const L = useL(), id = useId(), input = useRef<HTMLInputElement>(null);
  const items = chipsOf(value);
  const [draft, setDraft] = useState("");
  const commit = (text: string) => {
    const added = chipsOf(text);
    if (added.length) onChange([...new Set([...items, ...added])].join(", "));
    setDraft("");
  };
  const problems = items.map(item => invalid?.(item) ?? null);
  const first = problems.findIndex(Boolean);
  const errorId = `${id}-err`;
  return <Field label={label} htmlFor={id} tip={tip} required={required}
    hint={first >= 0 ? <span className="chip-err" id={errorId}>{`${items[first]}: ${problems[first]}`}</span> : hint}>
    <div className={cls("chip-input", disabled && "disabled")} onClick={() => input.current?.focus()}>
      {items.map((item, at) => <span key={item} className={cls("chip", problems[at] && "bad", mono && "mono")} title={problems[at] ?? undefined}>
        <span className="chip-text">{item}</span>
        <button type="button" className="chip-x" disabled={disabled} aria-label={L(`${item} 빼기`, `Remove ${item}`)}
          onClick={event => { event.stopPropagation(); onChange(items.filter((_, i) => i !== at).join(", ")); }}><Ic name="close" size={12} /></button>
      </span>)}
      <input id={id} ref={input} value={draft} disabled={disabled} spellCheck={false} className={cls(mono && "mono")}
        placeholder={items.length ? L("더 넣으려면 입력 후 Enter", "Type and press Enter to add more") : placeholder}
        aria-invalid={first >= 0 || undefined} aria-describedby={first >= 0 ? errorId : undefined}
        onChange={event => { const text = event.target.value; if (/[\s,;]/.test(text)) commit(text); else setDraft(text); }}
        onKeyDown={event => {
          if (event.key === "Enter" && draft.trim()) { event.preventDefault(); commit(draft); }
          else if (event.key === "Backspace" && !draft && items.length) onChange(items.slice(0, -1).join(", "));
        }}
        onBlur={() => commit(draft)} />
    </div>
    {suggestions?.some(item => !items.includes(item)) ? <div className="chip-suggest">
      {suggestLabel ? <span className="meta">{suggestLabel}</span> : null}
      {suggestions.filter(item => !items.includes(item)).map(item => <button type="button" key={item} className="chip-add" disabled={disabled}
        aria-label={L(`${item} 더하기`, `Add ${item}`)} onClick={() => commit(item)}>
        <Ic name="plus" size={12} /><span className={cls("chip-text", mono && "mono")}>{item}</span></button>)}
    </div> : null}
  </Field>;
}

/**
 * 목록에서 하나 고르기(select)
 *
 * @param options 선택지: id와 표시 글
 * @param onChange 고른 선택지의 id로 부른다
 * @param hint 아래에 보일 보조 글
 * @param tip 이름표 옆 정보 아이콘의 설명
 * @param required 필수 칸이면 이름표 옆에 별표
 */
export function SelectField<T extends string>({ label, value, options, onChange, hint, tip, disabled, required }: {
  label: ReactNode; value: T; options: { id: T; label: string; disabled?: boolean }[]; onChange: (value: T) => void; hint?: ReactNode; disabled?: boolean; tip?: string;
  required?: boolean;
}) {
  const id = useId();
  return <Field label={label} hint={hint} htmlFor={id} tip={tip} required={required}>
    <select id={id} value={value} onChange={event => onChange(event.target.value as T)} disabled={disabled} aria-required={required || undefined}>
      {options.map(option => <option key={option.id} value={option.id} disabled={option.disabled}>{option.label}</option>)}
    </select>
  </Field>;
}

/**
 * 여러 개 고르기: 검색·모두 선택·모두 해제, 선택지는 200개씩 더 보인다
 *
 * 알려진 선택지는 카탈로그를 따른다. 카탈로그에 없는 저장된 값도 직접 지울 때까지 선택지로 남는다.
 *
 * @param value 선택된 id들
 * @param options 카탈로그의 선택지: id와 표시 글
 * @param onChange 바뀐 선택 전체로 부른다
 * @param selectedLayout "rows"면 고른 항목을 한 줄씩 나열한다(기본은 요약 한 줄)
 * @param emptyText 아무것도 고르지 않았을 때의 요약(없으면 "선택하세요")
 */
export function MultiSelectField({ label, value, options, onChange, hint, tip, disabled, selectedLayout, emptyText }: {
  label: string; value: string[]; options: { id: string; label: string }[];
  onChange: (value: string[]) => void; hint?: ReactNode; disabled?: boolean; tip?: string; selectedLayout?: "rows"; emptyText?: string;
}) {
  const L = useL(), id = useId(), menu = useMenu();
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(200);
  const selected = [...new Set(value)];
  const choices = [...options, ...selected.filter(item => !options.some(option => option.id === item))
    .map(item => ({ id: item, label: `${item} · ${L("기존 선택", "Saved selection")}` }))];
  const shown = choices.filter(option => `${option.id} ${option.label}`.toLowerCase().includes(query.trim().toLowerCase()));
  const summary = selected.length ? selected.length <= 2 ? selected.map(item => choices.find(option => option.id === item)?.label ?? item).join(", ")
    : L(`${selected.length}개 선택`, `${selected.length} selected`) : emptyText ?? L("선택하세요", "Select options");
  return <Field label={label} htmlFor={id} hint={hint} tip={tip}>
    <button type="button" id={id} className={cls("multi-select", selectedLayout === "rows" && "multi-select-rows")} disabled={disabled} aria-haspopup="menu" aria-expanded={!!menu.anchor}
      aria-label={`${label}: ${summary}`}
      onClick={event => { setQuery(""); setLimit(200); if (menu.anchor) menu.close(); else menu.open(event.currentTarget); }}>
      {selectedLayout === "rows" && selected.length ? <span>{selected.map(item => <span className="multi-select-row" key={item}>
        {choices.find(option => option.id === item)?.label ?? item}</span>)}</span> : <span>{summary}</span>}<Ic name="down" size={16} />
    </button>
    {menu.anchor ? <Menu anchor={menu.anchor} onClose={menu.close} restore={menu.opener} label={label}>
      <div className="menu-search"><Ic name="search" size={16} /><input aria-label={L("선택 항목 검색", "Search options")} value={query} onChange={event => { setQuery(event.target.value); setLimit(200); }} /></div>
      <MenuItem disabled={selected.length === choices.length} onSelect={() => onChange(choices.map(option => option.id))}>{L("모두 선택", "Select all")}</MenuItem>
      <MenuItem disabled={!selected.length} onSelect={() => onChange([])}>{L("모두 해제", "Clear all")}</MenuItem>
      <MenuSep />
      {shown.slice(0, limit).map(option => <MenuItem key={option.id} checked={selected.includes(option.id)}
        onSelect={() => onChange(selected.includes(option.id) ? selected.filter(item => item !== option.id) : [...selected, option.id])}>{option.label}</MenuItem>)}
      {shown.length > limit ? <MenuItem onSelect={() => setLimit(n => n + 200)}>{L(`다음 200개 표시 (${shown.length}개 중 ${limit}개)`, `Show next 200 (${limit} of ${shown.length})`)}</MenuItem> : null}
      {!shown.length ? <MenuItem disabled>{L("검색 결과가 없습니다", "No matching options")}</MenuItem> : null}
    </Menu> : null}
  </Field>;
}

/* ---------- 목록 ---------- */

/**
 * 필터 칩: 누르면 선택지를 열고, 고른 것이 있으면 옆에 지우기 버튼을 둔다
 *
 * 지우면 초점을 칩으로 돌려 키보드 위치를 그대로 둔다.
 *
 * @param count 고른 개수, 0이면 지우기 버튼을 숨긴다
 * @param onOpen 칩 요소를 기준으로 선택지를 여는 함수
 */
export function FilterChip({ icon, label, count, onOpen, onClear }: {
  icon: IconName; label: string; count: number; onOpen: (anchor: HTMLElement) => void; onClear: () => void;
}) {
  const L = useL();
  const chip = useRef<HTMLButtonElement>(null);
  return <span className={cls("fchip fchip-set", count > 0 && "on")}>
    <button type="button" className="fchip-open" ref={chip} aria-haspopup="menu" onClick={event => onOpen(event.currentTarget)}>
      <Ic name={icon} size={15} /><span className="clip">{label}</span>
      {count ? <span className="filter-count">{count}</span> : <Ic name="down" size={14} />}
    </button>
    {count ? <button type="button" className="x" aria-label={L(`${label} 필터 지우기`, `Clear ${label} filter`)}
      onClick={() => { chip.current?.focus(); onClear(); }}><Ic name="close" size={10} /></button> : null}
  </span>;
}

/**
 * 검색 입력, 이름표는 화면 읽기 프로그램에만 보인다. 친 글자는 칸이 들고 있다가 Enter를 누를 때만 onChange로 넘긴다(빈 칸이면 검색 해제).
 * 입력기로 글자를 짓는 중의 Enter(확정)는 넘기지 않는다 — 글자마다 주소·목록이 바뀌어 입력이 끊겼다
 *
 * @param value 반영된 검색어. 바깥에서 바뀌면(칩 ×·타일) 칸도 따라간다
 * @param onChange 검색어를 반영하는 함수
 * @param label 화면 읽기 프로그램용 이름표
 * @param id 입력 요소의 id
 */
export function SearchBox({ value, onChange, placeholder, label, id }: { value: string; onChange: (value: string) => void; placeholder: string; label: string; id?: string }) {
  const [draft, setDraft] = useState(value);
  useEffect(() => { setDraft(value); }, [value]);
  return <label className="search"><Ic name="search" size={17} /><span className="sr">{label}</span>
    <input id={id} value={draft} placeholder={placeholder} onChange={event => setDraft(event.target.value)}
      onKeyDown={event => {
        if (event.key !== "Enter" || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
        if (event.currentTarget.value !== value) onChange(event.currentTarget.value);
      }} />
  </label>;
}

/**
 * 표가 비었을 때 보이는 한 줄 안내
 *
 * @param colSpan 표의 열 수(안내가 한 줄 전체를 차지한다)
 */
export function EmptyRow({ colSpan, children }: { colSpan: number; children: ReactNode }) {
  // 표를 처음 불러오는 중이면 안내 한 줄 대신 표 모양 그대로 빈 줄을 보인다
  if (isValidElement<{ label?: string; tight?: boolean }>(children) && children.type === Loading && !children.props.label && !children.props.tight) {
    return <SkeletonRows colSpan={colSpan} />;
  }
  return <tr><td colSpan={colSpan} className="empty-row">{children}</td></tr>;
}

/** 칸마다 다른 길이(같은 화면에서 늘 같은 모양 — 다시 그릴 때 흔들리지 않게) */
const BAR_WIDTHS = [72, 48, 86, 58, 40, 66, 80, 52];

/** 표의 처음 불러오기: 열 수만큼 칸을 채운 빈 줄 다섯과, 오래 걸릴 때만 보이는 한 줄 */
function SkeletonRows({ colSpan }: { colSpan: number }) {
  const L = useL();
  return <>
    {[0, 1, 2, 3, 4].map(row => <tr key={row} className="sk-row" aria-hidden="true">
      {Array.from({ length: colSpan }, (_, col) => <td key={col}><span className="sk-bar" style={{ width: `${BAR_WIDTHS[(row * 3 + col) % BAR_WIDTHS.length]}%` }} /></td>)}
    </tr>)}
    <tr className="sk-row"><td colSpan={colSpan} role="status" aria-busy="true">
      <span className="sk-sr">{L("불러오는 중", "Loading")}</span><span className="sk-slow" aria-hidden="true">{L("불러오는 중입니다. 조금 더 걸립니다", "Still loading")}</span>
    </td></tr>
  </>;
}

/**
 * 쪽 넘기기: 보이는 범위와 전체 수, 페이지당 개수(25·50·100), 이전·다음
 *
 * @param page 0부터 세는 현재 쪽
 * @param pages 전체 쪽 수
 */
export function Pager({ page, pages, size, onPage, onSize, total }: {
  page: number; pages: number; size: number; onPage: (page: number) => void; onSize: (size: number) => void; total: number;
}) {
  const L = useL();
  const first = total ? page * size + 1 : 0, last = Math.min(total, (page + 1) * size);
  return <div className="pager">
    <span className="num">{first}–{last} / {L(`${total}건`, String(total))}</span>
    <div className="pager-r">
      <label className="pager-size">{L("페이지당", "Per page")}
        <select value={size} onChange={event => onSize(Number(event.target.value))}>
          {[25, 50, 100].map(n => <option key={n} value={n}>{n}</option>)}
        </select>
      </label>
      <span className="pager-btns">
        <button type="button" className="icon-btn" onClick={() => onPage(page - 1)} disabled={page <= 0} aria-label={L("이전 페이지", "Previous page")}><Ic name="left" size={16} /></button>
        <button type="button" className="icon-btn" onClick={() => onPage(page + 1)} disabled={page >= pages - 1} aria-label={L("다음 페이지", "Next page")}><Ic name="right" size={16} /></button>
      </span>
    </div>
  </div>;
}

/**
 * 사실 한 줄(이름·값), tip이 있으면 이름 옆에 정보 아이콘
 *
 * @param tip 이름 옆 정보 아이콘의 설명
 */
export function Fact({ label, children, tip, className }: { label: ReactNode; children: ReactNode; tip?: string; className?: string }) {
  return <div className={className ? `fact ${className}` : "fact"}><dt>{label}{tip ? <> <InfoTip text={tip} /></> : null}</dt><dd>{children}</dd></div>;
}

/**
 * 사실 목록(dl)
 *
 * @param children 사실 줄들(Fact)
 */
export function Facts({ children }: { children: ReactNode }) {
  return <dl className="facts">{children}</dl>;
}

/* ---------- 디자인에 없던 상태 ---------- */

/**
 * 불러오는 중 표시
 *
 * 문구도 tight도 없으면 처음 불러오는 목록·카드·상세 자리이므로 목록 줄 모양의 빈 칸(스켈레톤)을 보인다. 빨리 끝나면(0.2초 안)
 * 보이지 않고, 10초가 넘으면 "조금 더 걸립니다" 한 줄이 붙는다(CSS 애니메이션 지연 — 타이머 없음). 하는 일을 말하는
 * 진행(문구가 있거나 tight)은 돌아가는 표시 그대로다.
 *
 * @param label 보일 문구, 없으면 "불러오는 중"
 * @param tight 다른 내용 사이에 끼는 진행 표시(위아래 여백을 줄인다)
 * @param shape 빈 칸 모양: 상세 창의 이름–값 목록(facts), 입력 창의 입력 칸(form), 설정 카드의 설정 줄(settings). 없으면 목록 줄
 */
export function Loading({ label, tight, shape }: { label?: string; tight?: boolean; shape?: "facts" | "form" | "settings" }) {
  const L = useL();
  if (!label && !tight) {
    // 상세 창의 내용은 카드 안 이름–값 목록이다
    const body = shape === "facts" ? <section className="card" aria-hidden="true"><div className="card-body"><dl className="facts">{upTo(6).map(i => <div key={i} className="fact">
      <dt><SkBar w="64px" /></dt><dd><SkBar className="sk-cell" w={barWidth(i * 2)} /></dd></div>)}</dl></div></section>
      : shape === "form" ? <div aria-hidden="true">{upTo(4).map(i => <div key={i} className="field">
        <SkBar className="sk-label" w={`${80 + i * 16}px`} /><SkBar className="sk-input" /></div>)}</div>
        : shape === "settings" ? <div aria-hidden="true">{upTo(3).map(i => <div key={i} className="set-row">
          <div className="set-text"><SkBar className="sk-cell" w={`${24 + i * 6}%`} /><SkBar w={barWidth(i)} /></div><SkBar className="sk-chip" w="72px" /></div>)}</div>
          : upTo(5).map(row => <div key={row} className="sk-line" aria-hidden="true">
            <span className="sk-bar sk-lead" /><span className="sk-bar" style={{ width: `${BAR_WIDTHS[row * 3 % BAR_WIDTHS.length]}%` }} />
          </div>);
    return <div className={cls("sk-block", shape && "sk-shaped")} role="status" aria-busy="true">
      <span className="sk-sr">{L("불러오는 중", "Loading")}</span>
      {body}
      <span className="sk-slow" aria-hidden="true">{L("불러오는 중입니다. 조금 더 걸립니다", "Still loading")}</span>
    </div>;
  }
  return <div className={tight ? "loading-line tight" : "loading-line"} role="status"><span className="spinner" aria-hidden="true" />{label ?? L("불러오는 중", "Loading")}</div>;
}

/**
 * 빈 칸 막대 하나
 *
 * @param w 너비(CSS 값), 없으면 클래스가 정한다
 * @param h 높이(CSS 값) — 그림·그래프처럼 큰 덩어리 자리
 */
export function SkBar({ w, h, className }: { w?: string; h?: string; className?: string }) {
  return <span className={cls("sk-bar", className)} style={w || h ? { width: w, height: h } : undefined} />;
}

/** 0부터 n-1까지 */
const upTo = (n: number) => Array.from({ length: n }, (_, i) => i);

/** 칸마다 다른 너비(%) — 같은 자리는 늘 같은 너비 */
const barWidth = (i: number) => `${BAR_WIDTHS[i % BAR_WIDTHS.length]}%`;

/**
 * 빈 요약 카드 묶음: 실제 Tile과 같은 칸(아이콘·이름·숫자·아래 띠)
 *
 * @param n 카드 수
 * @param className 그 화면의 묶음 클래스(cred-tiles·sk-summary 등, 칸 배치가 화면마다 다르다)
 */
export function SkTiles({ n, className }: { n: number; className?: string }) {
  return <div className={cls("tiles", className)}>{upTo(n).map(i => <div key={i} className="tile">
    <span className="tile-ic"><SkBar className="sk-fill" /></span>
    <span className="tile-text">
      <span className="tile-label" style={{ display: "block" }}><SkBar w={barWidth(i)} /></span>
      <span className="tile-value"><SkBar className="sk-num" /></span>
      <span className="tile-sub"><SkBar w="40%" /></span>
    </span>
  </div>)}</div>;
}

/**
 * 빈 탭 줄
 *
 * @param n 탭 수
 * @param className 그 화면 탭에 붙은 클래스(여백이 다른 화면)
 */
export function SkTabs({ n, className }: { n: number; className?: string }) {
  return <div className={cls("tabs", className)}>{upTo(n).map(i => <SkBar key={i} className="sk-tab" />)}</div>;
}

/**
 * 빈 목록 카드: 실제 카드의 순서(제목 줄 → 앞 내용 → 도구 줄 → 필터 칩 줄 → 뒤 내용 → 표 → 아래 줄)와 같은 클래스
 *
 * @param head 제목 줄을 그릴지, "right"면 오른쪽 단추까지(단추가 있는 제목 줄은 더 높다)
 * @param before 도구 줄 앞에 둘 내용(카드 안 탭·요약 카드 등)
 * @param tools 도구 줄: true면 검색 칸 하나, 아니면 그 내용
 * @param chips 필터 칩 수(0이면 줄 없음)
 * @param children 칩 줄 뒤·표 앞에 둘 내용(결과 수 줄 등)
 * @param cols 표 열 수(0이면 표 없음). 첫 열은 이름과 보조 줄 두 줄(목록 표의 흔한 꼴)
 * @param rows 표 줄 수
 * @param foot 아래 줄(쪽 넘기기·건수)을 그릴지
 */
export function SkCard({ head, before, tools, chips = 0, children, cols = 0, rows = 5, foot, className }: {
  head?: boolean | "right"; before?: ReactNode; tools?: ReactNode | true; chips?: number; children?: ReactNode; cols?: number; rows?: number; foot?: boolean; className?: string;
}) {
  return <section className={cls("card list-card", className)}>
    {head ? <div className="card-head"><SkBar className="sk-head" />{head === "right" ? <div className="right"><SkBar className="sk-btn" /></div> : null}</div> : null}
    {before}
    {tools ? <div className="list-tools">{tools === true ? <SkBar className="sk-search" /> : tools}</div> : null}
    {chips ? <div className="chips-row">{upTo(chips).map(i => <SkBar key={i} className="sk-fchip" />)}</div> : null}
    {children}
    {cols ? <div className="table-wrap"><table className="tbl">
      <thead><tr>{upTo(cols).map(col => <th key={col}><SkBar className="sk-cell" w="48px" /></th>)}</tr></thead>
      <tbody>{upTo(rows).map(row => <tr key={row}>{upTo(cols).map(col => <td key={col}>
        <SkBar className="sk-cell" w={barWidth(row * 3 + col)} />{col === 0 ? <SkBar className="sk-sub" w="45%" /> : null}
      </td>)}</tr>)}</tbody>
    </table></div> : null}
    {foot ? <div className="list-foot"><SkBar w="120px" h="32px" /></div> : null}
  </section>;
}

/**
 * 페이지 전체의 처음 불러오기: 그 화면의 틀을 같은 클래스로 그려 자리·크기는 실제 화면 그대로이고 글만 막대로 빈다(화면마다의 모양은
 * page-skeletons.tsx). 0.2초 뒤에 나타나고(빨리 끝나면 보이지 않음) 10초가 넘으면 "조금 더 걸립니다" 한 줄이 붙는다
 *
 * @param children 그 화면의 빈 틀, 없으면 검색 줄과 표 줄의 카드 하나
 */
export function PageLoading({ children }: { children?: ReactNode }) {
  const L = useL();
  return <div className="sk-page" role="status" aria-busy="true">
    <span className="sk-sr">{L("불러오는 중", "Loading")}</span>
    <div className="sk-body" aria-hidden="true">{children ?? <SkCard tools cols={4} />}</div>
    <span className="sk-slow" aria-hidden="true">{L("불러오는 중입니다. 조금 더 걸립니다", "Still loading")}</span>
  </div>;
}

/**
 * 오류 줄, onRetry가 있으면 다시 시도 버튼을 붙인다
 *
 * @param onRetry 다시 시도 버튼을 눌렀을 때 부르는 함수
 */
export function ErrorLine({ children, onRetry }: { children: ReactNode; onRetry?: () => void }) {
  const L = useL();
  return <div className="err-line" role="alert"><Ic name="alert" size={16} /><span>{children}</span>
    {onRetry ? <button type="button" className="link-btn" onClick={onRetry}>{L("다시 시도", "Retry")}</button> : null}
  </div>;
}

/** 첫 조회 이후 갱신이 실패해 이전 결과를 유지할 때 표시한다. */
export function RefreshWarning({ lastReadAt, reload, error }: { lastReadAt: string | null; reload: () => void; error: unknown }) {
  const L = useL();
  const locale = useLocale();
  if (!error || !lastReadAt) return null;
  const at = fmtDT(lastReadAt, locale);
  return <ErrorLine onRetry={reload}>{L(
    `갱신에 실패해 이전 결과를 표시합니다. 마지막 조회 성공 시각은 ${at}입니다.`,
    `Refresh failed. Showing the last successful result from ${at}.`,
  )}</ErrorLine>;
}

/**
 * 빈 상태 안내 블록
 *
 * @param title 안내 제목
 * @param action 안내 아래에 둘 버튼 같은 행동
 */
export function Empty({ title, children, action }: { title: ReactNode; children?: ReactNode; action?: ReactNode }) {
  return <div className="empty-block"><h3>{title}</h3>{children ? <p>{children}</p> : null}{action}</div>;
}

"use client";
import { DOWNLOAD_URL_REVOKE_MS } from "@/lib/client-config";

/* 콘솔의 문구와 날짜
 *
 * 보이는 문구는 쓰는 자리에서 한국어를 먼저 쓴다: L("한국어", "English").
 * 날짜는 표시 시간대 설정(기본 KST)과 고른 언어를 따른다.
 */


import { getDisplayTimezone, type DisplayTimezone } from "@/components/display-timezone";
import type { Locale } from "@/components/locale";

/** 문구 고르기 함수: (한국어, 영어)에서 현재 언어의 문구를 돌려준다 */
export type Say = (ko: string, en: string) => string;

// 대문자 약어·숫자를 읽을 때 받침이 있는 글자: 엘·엠·엔·알, 영·일·삼·육·칠·팔
const FINAL_LETTERS = "LMNR";
const FINAL_DIGITS = "013678";

/**
 * 낱말에 맞는 조사를 붙임
 *
 * 읽는 소리의 마지막 받침 유무로 은/는, 이/가, 을/를, 과/와를 고른다. 끝의 괄호 덧말("주소(https://…)")은 건너뛰고 그 앞 글자로 고르며,
 * 대문자 약어("ID", "URL")와 숫자는 읽는 소리로 고른다. 그 밖의 영어 낱말처럼 읽는 소리를 알 수 없으면 "은(는)"처럼 두 형태를 함께 쓴다.
 *
 * @param word 낱말
 * @param pair 조사 쌍 (받침이 있을 때/없을 때)
 * @returns 조사를 붙인 낱말
 * @example josa('키', '을/를') // '키를'
 * @example josa('Jenkins 주소(https://jenkins.example.com)', '을/를') // 'Jenkins 주소(https://jenkins.example.com)를'
 * @example josa('디렉터리(테넌트) ID', '을/를') // '디렉터리(테넌트) ID를'
 * @example josa('GitHub', '은/는') // 'GitHub은(는)'
 */
export function josa(word: string, pair: "은/는" | "이/가" | "을/를" | "과/와"): string {
  const [withFinal, without] = pair.split("/");
  let spoken = word.trimEnd();
  while (/\s*\([^()]*\)$/.test(spoken) && spoken.replace(/\s*\([^()]*\)$/, "")) spoken = spoken.replace(/\s*\([^()]*\)$/, "");
  const last = spoken.charAt(spoken.length - 1);
  const code = spoken.charCodeAt(spoken.length - 1);
  let final: boolean | undefined;
  if (code >= 0xac00 && code <= 0xd7a3) final = (code - 0xac00) % 28 > 0;
  else if (/\d/.test(last)) final = FINAL_DIGITS.includes(last);
  else if (/(^|[^A-Za-z])[A-Z]{2,}$/.test(spoken)) final = FINAL_LETTERS.includes(last);
  if (final === undefined) return `${word}${withFinal}(${without})`;
  return word + (final ? withFinal : without);
}

/**
 * 행들을 CSV 문자열로 씀
 *
 * = + - @(또는 탭·CR)로 시작하는 칸은 스프레드시트에서 수식으로 실행되므로 앞에 '를 붙여 글자로 남긴다.
 *
 * @param rows 칸 값의 표
 * @returns 줄을 CRLF로 나눈 CSV
 * @example csvText([['a', '=1+1']]) // "a,'=1+1"
 */
function csvText(rows: (string | number | null | undefined)[][]): string {
  const cell = (value: string | number | null | undefined) => {
    const text = String(value ?? "");
    const safe = /^[=+\-@\t\r]/.test(text) ? `'${text}` : text;
    return /[",\r\n]/.test(safe) ? `"${safe.replaceAll("\"", "\"\"")}"` : safe;
  };
  return rows.map(row => row.map(cell).join(",")).join("\r\n");
}

/** Blob을 파일로 내려받는다 (임시 URL을 만들어 링크를 눌러 저장한다) */
function save(filename: string, blob: Blob) {
  const link = document.createElement("a");
  const href = URL.createObjectURL(blob);
  link.href = href;
  link.download = filename;
  link.click();
  // click()이 돌아온 뒤에 내려받기를 시작하는 브라우저가 있어 URL은 한참 뒤에 해제한다
  window.setTimeout(() => URL.revokeObjectURL(href), DOWNLOAD_URL_REVOKE_MS);
}

/**
 * 바이트나 글 그대로를 파일로 내려받음 (예: CreMore가 만든 공개 인증서, Teams 앱 패키지)
 *
 * @param filename 파일 이름
 * @param body 내용
 * @param type 미디어 종류
 */
export function downloadFile(filename: string, body: BlobPart, type: string) {
  save(filename, new Blob([body], { type }));
}

/**
 * 행들을 CSV 파일로 내려받음 (스프레드시트가 한국어를 UTF-8로 읽도록 BOM을 붙인다)
 *
 * @param filename 파일 이름
 * @param rows 칸 값의 표
 */
export function downloadCsv(filename: string, rows: (string | number | null | undefined)[][]) {
  save(filename, new Blob(["\uFEFF" + csvText(rows)], { type: "text/csv;charset=utf-8" }));
}

/**
 * API가 준 값을 들여쓴 JSON 파일로 내려받음
 *
 * @param filename 파일 이름
 * @param value 저장할 값
 */
export function downloadJson(filename: string, value: unknown) {
  save(filename, new Blob([JSON.stringify(value, null, 2)], { type: "application/json" }));
}

/**
 * 글 그대로를 파일로 내려받음 (예: CreMore가 만든 공개 인증서 PEM)
 *
 * @param filename 파일 이름
 * @param body 내용
 */
export function downloadText(filename: string, body: string) {
  save(filename, new Blob([body], { type: "application/x-pem-file" }));
}

/**
 * 언어에 맞는 문구 고르기 함수
 *
 * @param locale 화면 언어
 * @returns en이면 영어, 아니면 한국어를 고르는 함수
 */
export function sayIn(locale: Locale): Say {
  return (ko, en) => (locale === "en" ? en : ko);
}

/** 하루 (ms) */
export const DAY = 86_400_000;
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/**
 * 시각 문자열을 ms로 읽음
 *
 * @param value ISO 8601 시각
 * @returns epoch ms, 비었거나 0001-로 시작하는 빈 날짜이거나 읽을 수 없으면 null
 */
export function time(value: string | null | undefined): number | null {
  if (!value || value.startsWith("0001-")) return null;
  const at = Date.parse(value);
  return Number.isFinite(at) ? at : null;
}

/** 시각을 표시 시간대 기준의 연·월·일·시·분으로 나눈다 */
function parts(at: number, zone: DisplayTimezone) {
  const timeZone = zone === "LOCAL" ? undefined : zone;
  const values = Object.fromEntries(new Intl.DateTimeFormat("en-US", {
    timeZone, year: "numeric", month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23",
  }).formatToParts(new Date(at)).map(part => [part.type, part.value]));
  return { y: Number(values.year), m: Number(values.month), d: Number(values.day), hh: values.hour, mm: values.minute };
}

/** 표시 시간대의 달력값을 datetime-local 입력과 날짜 계산에 쓴다. */
function dateTimeInput(at: number, zone: DisplayTimezone = getDisplayTimezone()): string {
  const { y, m, d, hh, mm } = parts(at, zone);
  return `${y}-${String(m).padStart(2, "0")}-${String(d).padStart(2, "0")}T${hh}:${mm}`;
}

function dateTimeInstant(value: string, zone: DisplayTimezone): string {
  return new Date(value + (zone === "UTC" ? "Z" : zone === "Asia/Seoul" ? "+09:00" : "")).toISOString();
}

/** 표시 시간대에서 오늘을 기준으로 날짜를 계산한다. */
export function displayDateAfter(days: number, now = Date.now(), zone = getDisplayTimezone()): string {
  const { y, m, d } = parts(now, zone);
  return new Date(Date.UTC(y, m - 1, d + days)).toISOString().slice(0, 10);
}

export function displayDateTimeInput(value: string | null, zone: DisplayTimezone): string {
  const at = time(value);
  return at === null ? "" : dateTimeInput(at, zone);
}

/** 잘못된 날짜나 표시 시간대에 존재하지 않는 시각은 거절한다. */
export function parseDisplayDateTimeInput(value: string, zone: DisplayTimezone): string | null {
  if (!value) return null;
  try {
    const instant = dateTimeInstant(value, zone);
    return displayDateTimeInput(instant, zone) === value ? instant : null;
  } catch {
    return null;
  }
}

/** 좁은 표 칸의 연월일. 시각 없이 받은 날짜는 시간대 변환을 하지 않는다. */
export function fmtNumericDay(value: string, zone: DisplayTimezone = getDisplayTimezone()): string {
  const day = /^\d{4}-\d{2}-\d{2}$/.test(value) ? value : displayDateTimeInput(value, zone).slice(0, 10);
  return day.replaceAll("-", ".") || "—";
}

/**
 * 날짜를 짧게 씀 (올해가 아니면 연도를 붙인다)
 *
 * @param value ISO 8601 시각 또는 날짜만 있는 값
 * @param locale 화면 언어
 * @param zone 표시 시간대 (기본은 현재 설정)
 * @param now 올해를 정할 기준 시각 (ms)
 * @returns "9월 27일" / "Sep 27", 읽을 수 없으면 "—"
 */
export function fmtDay(value: string | null | undefined, locale: Locale, zone: DisplayTimezone = getDisplayTimezone(), now = Date.now()): string {
  const at = time(value);
  if (at === null) return "—";
  // SaaS·클라우드가 날짜만 알려 준 값에는 시각이 없다. 그 값이 가리키는 달력 날짜 그대로 둔다
  const dateOnly = typeof value === "string" && /^\d{4}-\d{2}-\d{2}$/.test(value);
  const p = dateOnly ? { y: Number(value!.slice(0, 4)), m: Number(value!.slice(5, 7)), d: Number(value!.slice(8, 10)) } : parts(at, zone);
  const thisYear = parts(now, zone).y;
  if (locale === "en") return `${MON[p.m - 1]} ${p.d}${p.y !== thisYear ? `, ${p.y}` : ""}`;
  return `${p.y !== thisYear ? `${p.y}년 ` : ""}${p.m}월 ${p.d}일`;
}

/**
 * 날짜와 시각을 씀 (24시간제)
 *
 * @param value ISO 8601 시각
 * @param locale 화면 언어
 * @param zone 표시 시간대 (기본은 현재 설정)
 * @param now 올해를 정할 기준 시각 (ms)
 * @returns "9월 27일 10:00" / "Sep 27 10:00", 읽을 수 없으면 "—"
 */
export function fmtDT(value: string | null | undefined, locale: Locale, zone: DisplayTimezone = getDisplayTimezone(), now = Date.now()): string {
  const at = time(value);
  if (at === null) return "—";
  const p = parts(at, zone);
  return `${fmtDay(value, locale, zone, now)} ${p.hh}:${p.mm}`;
}

/**
 * 지금부터 얼마나 지났는지(또는 남았는지) 씀
 *
 * @param value ISO 8601 시각
 * @param locale 화면 언어
 * @param now 기준 시각 (ms)
 * @returns "3시간 전" / "3h ago", 앞으로의 시각은 "3일 후" / "in 3d", 읽을 수 없으면 "—"
 */
export function rel(value: string | null | undefined, locale: Locale, now = Date.now()): string {
  const at = time(value);
  if (at === null) return "—";
  const diff = now - at, ahead = diff < 0, span = Math.abs(diff);
  const L = sayIn(locale);
  if (span < 3_600_000) {
    const m = Math.max(1, Math.round(span / 60_000));
    return ahead ? L(`${m}분 후`, `in ${m}m`) : L(`${m}분 전`, `${m}m ago`);
  }
  if (span < DAY) {
    const h = Math.round(span / 3_600_000);
    return ahead ? L(`${h}시간 후`, `in ${h}h`) : L(`${h}시간 전`, `${h}h ago`);
  }
  const d = Math.round(span / DAY);
  return ahead ? L(`${d}일 후`, `in ${d}d`) : L(`${d}일 전`, `${d}d ago`);
}

/**
 * 수를 언어에 맞게 자릿수 구분해 씀
 *
 * @param n 수
 * @param locale 화면 언어
 * @returns 예: '1,234'
 */
export function num(n: number, locale: Locale): string {
  return new Intl.NumberFormat(locale === "en" ? "en-US" : "ko-KR").format(n);
}

/**
 * 화면 언어를 받지 않는 글 조각의 수 자릿수 구분(한국어·영어 모두 "1,234"라 언어와 상관없다)
 *
 * @param n 수
 * @returns 예: '27,496'
 */
export function groupNum(n: number): string {
  return new Intl.NumberFormat("en-US").format(n);
}

import { RULE_PATTERN_MAX } from "@/lib/client-contract";
/* 사람이 읽을 수 있게 RE2 패턴을 풀이
 * 패턴을 조각(글자, 문자 집합, 반복, 묶음)으로 나눠 각각의 뜻을 말하고, 보고할 값을 한 줄의 쉬운 말로 쓴다. 같은 트리로
 * 패턴 모양의 합성 값을 만들고, 브라우저 RegExp로 패턴을 흉내 내 브라우저를 떠나지 않고 예시를 시험한다. 패턴 컴파일과
 * 룰이 유효한지는 서버가 RE2로 정한다. */

import type { Say } from "@/console/text";

/** 반복: 원문, 최소·최대 횟수, 게으른 반복인지 */
type Quant = { raw: string; min: number; max: number; lazy?: boolean };
/** 문자 집합 안의 항목: 범위, 이스케이프, 글자, POSIX 이름 */
type ClassItem = { t: "range"; a: string; b: string } | { t: "esc" | "char" | "posix"; c: string };
/** 묶음 종류: 번호, 이름, 번호 없음, 대소문자 무시, 옵션, 앞뒤 살피기 */
type GroupKind = "cap" | "named" | "nc" | "ci" | "flags" | "look";
/** 패턴 트리의 노드 하나 (원문 raw와 반복 q) */
export type RxNode = { raw: string; q?: Quant } & (
  | { t: "lit"; s: string }
  | { t: "class"; neg: boolean; items: ClassItem[] }
  | { t: "esc"; c: string }
  | { t: "any" }
  | { t: "anchor"; c: string }
  | { t: "flag" }
  | { t: "group"; kind: GroupKind; name: string; alts: RxNode[][]; open: string; closed: boolean });
/** 또는(|)으로 나뉜 갈래마다의 노드 목록 */
export type Alts = RxNode[][];

/**
 * 값 둘레의 경계 묶음인지: 줄의 시작·끝, 또는 집합 밖의 글자 하나 — (?:^|[^A-Za-z0-9_])
 *
 * @param node 정규식 구문 노드
 * @returns 앵커 하나와 부정 글자 집합 하나로 된 비포획 묶음이면 true
 */
export function isBound(node: RxNode): boolean {
  return node.t === "group" && node.kind === "nc" && node.alts.length === 2
    && node.alts.some(alt => alt.length === 1 && alt[0].t === "anchor")
    && node.alts.some(alt => alt.length === 1 && alt[0].t === "class" && alt[0].neg);
}

// 이스케이프의 뜻
const ESC: Record<string, [string, string]> = {
  d: ["숫자", "digit"], D: ["숫자가 아닌 글자", "non-digit"], w: ["영문·숫자·'_'", "letter, digit or '_'"],
  W: ["영문·숫자·'_'가 아닌 글자", "non-word character"], s: ["공백", "whitespace"], S: ["공백이 아닌 글자", "non-whitespace"],
  b: ["단어 경계", "word boundary"], B: ["단어 경계가 아닌 곳", "not a word boundary"], A: ["전체의 시작", "start of text"],
  z: ["전체의 끝", "end of text"], p: ["유니코드 글자 묶음", "Unicode class"], n: ["줄바꿈", "newline"], t: ["탭", "tab"],
  r: ["줄 되돌림", "carriage return"],
};
// POSIX 이름을 브라우저 RegExp의 문자 집합으로
const POSIX: Record<string, string> = {
  alpha: "A-Za-z", digit: "0-9", alnum: "A-Za-z0-9", upper: "A-Z", lower: "a-z", space: "\\s", xdigit: "0-9A-Fa-f",
  word: "\\w", blank: " \\t", punct: "!-\\/:-@\\[-`{-~", print: " -~", graph: "!-~", cntrl: "\\x00-\\x1f",
};

/**
 * RE2 패턴을 노드 트리로 나눔 (풀이와 합성 값을 위한 것이고, 검증은 서버가 한다)
 *
 * 이어진 글자는 한 노드로 합치고, 닫히지 않은 묶음도 closed: false로 남긴다.
 *
 * @param src 패턴
 * @returns 맨 위의 또는(|) 갈래들
 */
export function parse(src: string): Alts {
  let i = 0;
  const n = src.length;
  const lit = (s: string, raw = s): RxNode => ({ t: "lit", s, raw });
  const push = (list: RxNode[], node: RxNode) => {
    const last = list[list.length - 1];
    if (node.t === "lit" && !node.q && last?.t === "lit" && !last.q) { last.s += node.s; last.raw += node.raw; return; }
    list.push(node);
  };
  const quant = (node: RxNode) => {
    if (node.t === "flag" || node.t === "anchor") return;
    const c = src[i];
    let m: RegExpExecArray | null;
    if (c === "*" || c === "+" || c === "?") { node.q = { raw: c, min: c === "+" ? 1 : 0, max: c === "?" ? 1 : Infinity }; i++; }
    else if (c === "{" && (m = /^\{(\d+)(,(\d*))?\}/.exec(src.slice(i)))) {
      const min = Number(m[1]);
      node.q = { raw: m[0], min, max: m[2] ? (m[3] === "" ? Infinity : Number(m[3])) : min };
      i += m[0].length;
    } else return;
    if (src[i] === "?") { node.q.raw += "?"; node.q.lazy = true; i++; }
  };
  const seq = (inGroup: boolean): Alts => {
    const alts: Alts = [[]];
    while (i < n) {
      const ch = src[i];
      if (ch === ")" && inGroup) break;
      if (ch === "|") { alts.push([]); i++; continue; }
      const node = atom();
      quant(node);
      push(alts[alts.length - 1], node);
    }
    return alts;
  };
  const atom = (): RxNode => {
    const ch = src[i], start = i;
    let m: RegExpExecArray | null;
    if (ch === "(") {
      const rest = src.slice(i);
      if ((m = /^\(\?[a-zA-Z-]+\)/.exec(rest))) { i += m[0].length; return { t: "flag", raw: m[0] }; }
      let kind: GroupKind = "cap", name = "";
      if (/^\(\?[=!]/.test(rest)) { kind = "look"; i += 3; }
      else if (/^\(\?<[=!]/.test(rest)) { kind = "look"; i += 4; }
      else if ((m = /^\(\?P?<([A-Za-z_]\w*)>/.exec(rest))) { kind = "named"; name = m[1]; i += m[0].length; }
      else if ((m = /^\(\?([a-zA-Z-]+):/.exec(rest))) { kind = m[1].split("-")[0].includes("i") ? "ci" : "flags"; i += m[0].length; }
      else if (rest.startsWith("(?:")) { kind = "nc"; i += 3; }
      else i += 1;
      const open = src.slice(start, i), alts = seq(true), closed = src[i] === ")";
      if (closed) i++;
      return { t: "group", kind, name, alts, open, closed, raw: src.slice(start, i) };
    }
    if (ch === "[") {
      i++;
      let neg = false, first = true;
      const items: ClassItem[] = [];
      if (src[i] === "^") { neg = true; i++; }
      while (i < n && (src[i] !== "]" || first)) {
        first = false;
        const c = src[i];
        if (c === "[" && src.startsWith("[:", i)) {
          const end = src.indexOf(":]", i);
          if (end > 0) { items.push({ t: "posix", c: src.slice(i + 2, end) }); i = end + 2; continue; }
        }
        let item: ClassItem;
        if (c === "\\") { item = { t: "esc", c: src[i + 1] ?? "" }; i += 2; } else { item = { t: "char", c }; i++; }
        if (item.t === "char" && src[i] === "-" && src[i + 1] && src[i + 1] !== "]") {
          const escaped = src[i + 1] === "\\", b = escaped ? src[i + 2] ?? "" : src[i + 1];
          i += escaped ? 3 : 2;
          items.push({ t: "range", a: item.c, b });
        } else items.push(item);
      }
      if (i < n) i++;
      return { t: "class", neg, items, raw: src.slice(start, i) };
    }
    if (ch === "\\") {
      const c = src[i + 1] ?? "";
      if (c && "dDwWsSbBAzntr".includes(c)) { i += 2; return { t: "esc", c, raw: "\\" + c }; }
      if (c === "x") {
        const braced = /^\\x\{([0-9A-Fa-f]+)\}/.exec(src.slice(i)), hex = braced ? braced[1] : src.substr(i + 2, 2);
        const raw = braced ? braced[0] : "\\x" + hex;
        i += raw.length;
        const point = /^[0-9A-Fa-f]+$/.test(hex) ? Number.parseInt(hex, 16) : NaN;
        return lit(Number.isInteger(point) && point >= 0 && point <= 0x10ffff
          ? String.fromCodePoint(point) : raw, raw);
      }
      if (c === "p" || c === "P") {
        let end = src[i + 2] === "{" ? src.indexOf("}", i) + 1 : i + 3;
        if (end <= i) end = n;
        const raw = src.slice(i, end);
        i = end;
        return { t: "esc", c: "p", raw };
      }
      i += 2;
      return lit(c, "\\" + c);
    }
    i++;
    if (ch === ".") return { t: "any", raw: "." };
    if (ch === "^" || ch === "$") return { t: "anchor", c: ch, raw: ch };
    return lit(ch);
  };
  return seq(false);
}

/* ---------- 쉬운 말 ---------- */

/** 문자 집합 항목을 이름들로 (영문·숫자·16진수 같은 흔한 범위는 묶어 부른다) */
function classParts(items: ClassItem[], L: Say): string[] {
  const has: Record<string, boolean> = {}, extra: string[] = [];
  for (const item of items) {
    if (item.t === "range") {
      const key = `${item.a}-${item.b}`;
      has[key] = true;
      if (!["A-Z", "a-z", "0-9", "a-f", "A-F"].includes(key)) extra.push(`'${item.a}'~'${item.b}'`);
    } else if (item.t === "esc") {
      if (item.c === "d") has["0-9"] = true;
      else if (item.c === "w") { has["A-Z"] = has["a-z"] = has["0-9"] = true; extra.push("'_'"); }
      else if (ESC[item.c] && "sntr".includes(item.c)) extra.push(L(...ESC[item.c]));
      else extra.push(`'${item.c}'`);
    } else if (item.t === "posix") extra.push(`[:${item.c}:]`);
    else extra.push(item.c === " " ? L("공백", "space") : `'${item.c}'`);
  }
  const parts: string[] = [];
  const hexLower = has["a-f"] && has["0-9"] && !has["a-z"], hexUpper = has["A-F"] && has["0-9"] && !has["A-Z"];
  if (hexLower || hexUpper) parts.push(hexLower && hexUpper ? L("16진수", "hex digit") : hexLower ? L("16진수(0~9·a~f)", "hex (0–9, a–f)") : L("16진수(0~9·A~F)", "hex (0–9, A–F)"));
  else {
    if (has["A-Z"] && has["a-z"]) parts.push(L("영문", "letter"));
    else { if (has["A-Z"]) parts.push(L("영문 대문자", "uppercase letter")); if (has["a-z"]) parts.push(L("영문 소문자", "lowercase letter")); }
    if (has["a-f"] && !has["a-z"]) parts.push("a~f");
    if (has["A-F"] && !has["A-Z"]) parts.push("A~F");
    if (has["0-9"]) parts.push(L("숫자", "digit"));
  }
  return [...parts, ...extra];
}

/** 문자 집합의 짧은 이름 (요약 줄) */
function classShort(node: Extract<RxNode, { t: "class" }>, L: Say) {
  const p = classParts(node.items, L).join(L("·", "/"));
  return node.neg ? L(`${p} 외 글자`, `not ${p}`) : p;
}

/** 문자 집합의 설명 (툴팁) */
function classTip(node: Extract<RxNode, { t: "class" }>, L: Say) {
  const p = classParts(node.items, L).join(L("·", ", "));
  return node.neg ? L(`${p} 이외의 글자 한 개`, `any one character except ${p}`) : L(`${p} 중 한 글자`, `one character: ${p}`);
}

/**
 * 반복의 설명 (툴팁)
 *
 * @param q 반복
 * @param L 문구 고르기 함수
 * @returns 예: '바로 앞이 2~5번', 게으른 반복이면 '(가능한 짧게)'를 붙인다
 */
export function quantTip(q: Quant, L: Say) {
  const lazy = q.lazy ? L(" (가능한 짧게)", " (as few as possible)") : "";
  if (q.min === q.max) return L(`바로 앞이 정확히 ${q.min}번`, `exactly ${q.min} of the previous`) + lazy;
  if (q.min === 0 && q.max === 1) return L("바로 앞은 생략 가능", "the previous part is optional") + lazy;
  if (q.max === Infinity) return (q.min === 0 ? L("바로 앞이 없거나 여러 번", "zero or more of the previous") : L(`바로 앞이 ${q.min}번 이상`, `${q.min} or more of the previous`)) + lazy;
  return L(`바로 앞이 ${q.min}~${q.max}번`, `${q.min} to ${q.max} of the previous`) + lazy;
}

/** 반복의 짧은 표기 (요약 줄, chars면 한국어로 글자 수) */
function quantShort(q: Quant, chars: boolean, L: Say) {
  if (q.min === 0 && q.max === 1) return L("(생략 가능)", "(optional)");
  const unit = chars ? L("자", "") : L("번", "");
  if (q.min === q.max) return L(`${q.min}${unit}`, `×${q.min}`);
  if (q.max === Infinity) return L(`${q.min}${unit} 이상`, `×${q.min}+`);
  return L(`${q.min}~${q.max}${unit}`, `×${q.min}–${q.max}`);
}

/**
 * 옵션 노드의 설명 (예: (?i))
 *
 * @param raw 옵션 원문
 * @param L 문구 고르기 함수
 * @returns '이 뒤로는 …' 설명
 */
function flagTip(raw: string, L: Say) {
  const on = (/^\(\?([a-zA-Z]*)/.exec(raw)?.[1] ?? "").split("");
  const words = on.map(flag => flag === "i" ? L("대소문자를 가리지 않습니다", "case-insensitive") : flag === "s" ? L("'.'이 줄바꿈에도 맞습니다", "'.' also matches newlines")
    : flag === "m" ? L("^·$가 줄마다 맞습니다", "^ and $ match at each line") : flag === "U" ? L("반복을 가능한 짧게 잡습니다", "repeats are lazy") : flag);
  return L(`이 뒤로는 ${words.join(", ")}`, `from here on: ${words.join(", ")}`);
}

/**
 * 묶음의 설명: 경계, 이름이 secret인 묶음(보고할 값), 그 밖의 묶음과 그 안의 요약
 *
 * @param node 묶음 노드
 * @param L 문구 고르기 함수
 * @returns 설명
 */
export function groupTip(node: Extract<RxNode, { t: "group" }>, L: Say): string {
  if (isBound(node)) {
    const set = node.alts.flat().find((item): item is Extract<RxNode, { t: "class" }> => item.t === "class")!;
    const chars = classParts(set.items, L).join(L("·", ", "));
    return L(`경계: 바로 앞뒤에 ${chars} 글자가 붙어 있으면 안 됩니다. 줄의 처음과 끝도 됩니다.`, `Boundary: no ${chars} right before or after. Line start and end also count.`);
  }
  let base = { nc: L("묶음", "Group"), cap: L("번호 붙은 묶음", "Numbered group"), ci: L("대소문자를 가리지 않는 묶음", "Case-insensitive group"),
    flags: L("옵션이 붙은 묶음", "Group with flags"), look: L("앞뒤 살피기 — RE2에서는 쓸 수 없습니다", "Lookaround — not allowed in RE2"), named: "" }[node.kind];
  if (node.kind === "named") base = node.name === "secret" ? L("찾아서 보고할 값(비밀값). 이 부분만 지문으로 남깁니다", "The value to report (the secret). Only this part is fingerprinted")
    : L(`'${node.name}' 이름 붙은 부분`, `Named part '${node.name}'`);
  const sum = node.alts.map(list => summary(list, L)).filter(Boolean).join(L(" 또는 ", " or "));
  return base + (sum ? ` · ${sum}` : "");
}

/**
 * 노드 하나의 설명 (조각의 툴팁)
 *
 * @param node 노드
 * @param L 문구 고르기 함수
 * @returns 설명
 */
export function nodeTip(node: RxNode, L: Say): string {
  switch (node.t) {
    case "lit": return L(`'${node.s}' 글자 그대로`, `the literal text '${node.s}'`);
    case "class": return classTip(node, L);
    case "esc": return ESC[node.c] ? L(...ESC[node.c]) : node.raw;
    case "any": return L("아무 글자 한 개(줄바꿈 제외)", "any one character except newline");
    case "anchor": return node.c === "^" ? L("줄의 시작", "start of line") : L("줄의 끝", "end of line");
    case "flag": return flagTip(node.raw, L);
    case "group": return groupTip(node, L);
  }
}

/** 요약 줄에 들어갈 노드의 말 (경계·앞뒤 살피기·위치만 뜻하는 이스케이프는 null) */
function phrase(node: RxNode, L: Say): string | null {
  let base: string, chars = true;
  if (node.t === "lit") { base = `'${node.s}'`; if (node.s.length > 1) chars = false; }
  else if (node.t === "class") base = classShort(node, L);
  else if (node.t === "esc") { if ("bBAz".includes(node.c)) return null; base = ESC[node.c] ? L(...ESC[node.c]) : node.raw; }
  else if (node.t === "any") base = L("아무 글자", "any character");
  else if (node.t === "group") {
    if (isBound(node) || node.kind === "look") return null;
    chars = false;
    const alts = node.alts.map(list => summary(list, L)).filter(Boolean);
    if (!alts.length) return null;
    base = alts.length > 1 ? `(${alts.join(L(" 또는 ", " or "))})` : node.q && node.alts[0].length > 1 ? `(${alts[0]})` : alts[0];
  } else return null;
  return node.q ? `${base} ${quantShort(node.q, chars, L)}` : base;
}

/** 노드 목록의 요약 줄 ('→'로 잇는다) */
function summary(list: RxNode[], L: Say) {
  return list.map(node => phrase(node, L)).filter(Boolean).join(" → ");
}

/** 이름이 secret인 묶음을 깊이 우선으로 찾음 */
function findSecret(list: RxNode[]): Extract<RxNode, { t: "group" }> | null {
  for (const node of list) {
    if (node.t !== "group") continue;
    if (node.kind === "named" && node.name === "secret") return node;
    for (const alt of node.alts) { const found = findSecret(alt); if (found) return found; }
  }
  return null;
}

/**
 * 패턴이 보고하는 값을 쉬운 말로, 그리고 그 앞에 와야 하는 이름
 *
 * secret 묶음이 있으면 그 묶음을 값으로 보고, 갈래가 하나면 그 앞부분을 이름(label)으로 쓴다.
 *
 * @param alts parse 결과
 * @param L 문구 고르기 함수
 * @returns 값의 요약과 앞 이름
 */
export function parts(alts: Alts, L: Say): { value: string; label: string } {
  let secret: Extract<RxNode, { t: "group" }> | null = null;
  for (const alt of alts) secret = secret ?? findSecret(alt);
  const value = (secret ? secret.alts : alts).map(list => summary(list, L)).filter(Boolean).join(L(" 또는 ", " or "));
  let label = "";
  if (secret && alts.length === 1) {
    const at = alts[0].indexOf(secret);
    if (at > 0) label = summary(alts[0].slice(0, at), L);
  }
  return { value, label };
}

/* ---------- 브라우저에서 예시 시험 ---------- */

/**
 * 패턴을 브라우저 RegExp로 바꿈
 *
 * RE2의 (?P<name>), 앞머리 옵션, \A, \z, POSIX 문자 집합, \pL를 JavaScript 형태로 바꾼다.
 *
 * @param expr RE2 패턴
 * @returns 전역(g) RegExp, 브라우저가 컴파일하지 못하면 null
 */
export function toJsRe(expr: string): RegExp | null {
  let src = String(expr || ""), flags = "g";
  const lead = /^\(\?([imsU]+)\)/.exec(src);
  if (lead) {
    for (const flag of lead[1]) if ("ims".includes(flag) && !flags.includes(flag)) flags += flag;
    src = src.slice(lead[0].length);
  }
  src = src.replace(/\(\?P<(\w+)>/g, "(?<$1>")
    .replace(/\\(.)/g, (match, c: string) => c === "z" ? "$" : c === "A" ? "^" : match)
    .replace(/\[:(\w+):\]/g, (match, name: string) => POSIX[name] ?? match);
  if (/\\[pP][A-Z{]/.test(src)) { src = src.replace(/\\([pP])([A-Z])/g, "\\$1{$2}"); flags += "u"; }
  try { return new RegExp(src, flags); } catch { /* 범위를 정한 대소문자 옵션 없이 아래에서 다시 시도 */ }
  try { return new RegExp(src.replace(/\(\?i:/g, "(?:"), flags.includes("i") ? flags : flags + "i"); } catch { return null; }
}

/** 예시에서 맞은 구간 (skip이면 제외 단어 때문에 검사가 무시한다) */
export type Hit = { start: number; end: number; skip: boolean };

/**
 * 예시에서 패턴이 맞는 곳 (secret 묶음이 있으면 그 부분)
 *
 * 제외 단어가 있는 줄의 일치는 검사가 무시하듯 skip으로 표시한다. 최대 50개까지 찾는다.
 *
 * @param expr 패턴
 * @param sample 예시 글
 * @param excluded 제외 단어 (대소문자 무시)
 * @param keywords 키워드, 비어 있지 않으면 하나라도 예시에 있을 때만 찾는다
 * @returns 맞은 구간, 키워드가 예시에 없으면 빈 목록, 패턴을 브라우저에서 쓸 수 없거나 예시가 비었으면 null
 */
export function hits(expr: string, sample: string, excluded: string[], keywords: string[] = []): Hit[] | null {
  const re = toJsRe(expr);
  if (!re || !sample) return null;
  const required = keywords.map(word => word.toLowerCase()).filter(Boolean);
  if (required.length && !required.some(word => sample.toLowerCase().includes(word))) return [];
  const out: [number, number][] = [];
  let m: RegExpExecArray | null, guard = 0;
  re.lastIndex = 0;
  while ((m = re.exec(sample)) && guard++ < 50) {
    if (!m[0].length) { re.lastIndex++; continue; }
    const secret = m.groups?.secret, value = secret ?? m[0];
    const start = m.index + (secret != null ? Math.max(0, m[0].indexOf(secret)) : 0);
    out.push([start, start + value.length]);
  }
  const words = excluded.map(word => word.toLowerCase()).filter(Boolean);
  return out.map(([start, end]) => {
    const from = sample.lastIndexOf("\n", start - 1) + 1;
    let to = sample.indexOf("\n", end);
    if (to < 0) to = sample.length;
    const line = sample.slice(from, to).toLowerCase();
    return { start, end, skip: words.some(word => line.includes(word)) };
  });
}

/* ---------- 합성 값 ---------- */

// 합성 값에서 문자 집합에 먼저 넣어 보는 글자
const POOL = ["=", "_", "a", "A", "0", " ", "#", "x"];

/** 문자 집합에 맞는 글자 하나 (POOL에서 먼저 고르고, 없으면 첫 항목) */
function classChar(node: Extract<RxNode, { t: "class" }>) {
  const inClass = (ch: string) => node.items.some(item => {
    if (item.t === "range") return ch >= item.a && ch <= item.b;
    if (item.t === "esc") return item.c === "d" ? /\d/.test(ch) : item.c === "w" ? /\w/.test(ch) : item.c === "s" ? /\s/.test(ch) : ch === item.c;
    if (item.t === "posix") return POSIX[item.c] ? new RegExp(`[${POSIX[item.c]}]`).test(ch) : false;
    return item.c === ch;
  });
  const found = POOL.find(ch => inClass(ch) !== node.neg);
  if (found) return found;
  const first = node.items[0];
  return first ? (first.t === "range" ? first.a : first.c) : "x";
}

/** 노드 하나의 합성 값: 최소 반복(생략 가능한 묶음은 빼고 다른 노드는 한 번), 최대 400번 */
function synthNode(node: RxNode): string {
  let one: string;
  if (node.t === "lit") one = node.s;
  else if (node.t === "class") one = classChar(node);
  else if (node.t === "esc") one = ({ d: "0", w: "a", s: " ", D: "x", W: "-", S: "x", n: "\n", t: "\t" } as Record<string, string>)[node.c] ?? "";
  else if (node.t === "any") one = "x";
  else if (node.t === "group") { if (node.kind === "look") return ""; one = synthList(node.alts[0] ?? []); }
  else return "";
  const times = node.q ? (node.q.min === 0 ? (node.t === "group" ? 0 : 1) : node.q.min) : 1;
  return one.slice(0, 4096).repeat(Math.min(times, 400, Math.ceil(4096 / Math.max(1, one.length)))).slice(0, 4096);
}

/** 노드 목록의 합성 값 */
function synthList(list: RxNode[]) {
  return list.map(synthNode).join("").slice(0, 4096);
}

/**
 * 패턴 모양의 가짜 값 (가장 적은 반복, 문자 집합에서는 '='·'_'·'a'·'A'·'0'을 먼저)
 *
 * @param expr 패턴
 * @returns 합성 값 (첫 갈래만 쓴다)
 * @example synth('ab[0-9]{3}') // 'ab000'
 */
export function synth(expr: string): string {
  return synthList(parse(expr)[0] ?? []);
}

/* ---------- 룰 입력 창의 점검 ---------- */

/** RE2에서 쓸 수 없는 문법: 앞뒤 살피기, 이름 역참조, 번호 역참조 */
export const UNSAFE = /\(\?[=!<]|\(\?P=|\\[1-9]/;

/**
 * 쉼표로 나눈 목록 (앞뒤 공백을 지우고 빈 항목은 뺀다)
 *
 * @param value 입력
 * @returns 항목
 * @example splitList('a, b,,c') // ['a', 'b', 'c']
 */
export function splitList(value: string): string[] {
  return value.split(",").map(item => item.trim()).filter(Boolean);
}

/** 패턴만 놓고 서버가 한 말: 아직 묻는 중, 또는 서버가 준 거절 문구 */
type PatternVerdict = { state: "idle" | "pending" | "done"; error?: string | null };

/** 룰 입력 점검 한 줄 (ok가 null이면 아직 판단 전) */
type RuleCheck = { ok: boolean | null; label: string; why?: string };

/**
 * 룰 입력 창에 보일 점검 목록
 *
 * 문법과 범위 판단은 서버의 답(verdict)을 따른다.
 *
 * @param form 이름, 패턴, 키워드
 * @param taken 같은 이름의 룰이 이미 있는지
 * @param verdict 패턴에 대한 서버의 답
 * @param L 문구 고르기 함수
 * @returns 점검 줄 (이름, 길이, RE2 문법, 문법 오류, 너무 넓음, 키워드)
 */
export function ruleChecks(form: { name: string; expr: string; kw: string; includePaths?: string; exWords?: string; exPaths?: string }, taken: boolean, verdict: PatternVerdict, L: Say): RuleCheck[] {
  const name = form.name.trim(), expr = form.expr.trim(), has = Boolean(expr);
  const keywords = splitList(form.kw);
  const scopedLists = [form.includePaths, form.exWords, form.exPaths].map(value => splitList(value ?? ""));
  const safe = has ? !UNSAFE.test(expr) : null;
  const judged = has && safe && expr.length <= RULE_PATTERN_MAX && verdict.state === "done";
  const error = verdict.error ?? "";
  const compiles = judged ? !/does not compile|regex engine/.test(error) : null;
  const broad = compiles ? /trivial input|empty string/.test(error) : null;
  return [
    { ok: Boolean(name) && name.length <= 128 && !taken, label: L("룰 이름 1~128자, 중복 없음", "Name has 1–128 characters and is unique"),
      why: taken ? L("같은 이름의 룰이 이미 있습니다.", "A rule with this name already exists.") : "" },
    { ok: has ? expr.length <= RULE_PATTERN_MAX : null, label: L("정규식 1000자 이하", "Pattern is at most 1000 characters") },
    { ok: safe, label: L("RE2에서 쓸 수 있는 문법(앞뒤 살피기·역참조 없음)", "RE2-safe (no lookaround or backreferences)"),
      why: /\(\?<[A-Za-z_]/.test(expr) ? L("이름 붙은 묶음은 (?P<이름>…) 형식으로 쓰세요.", "Write named groups as (?P<name>…).") : "" },
    { ok: compiles, label: L("문법 오류 없음", "No syntax errors"),
      why: /regex engine/.test(error) ? L("서버에서 정규식 엔진을 쓸 수 없어 룰을 받지 않습니다.", "The server's regex engine is unavailable, so rules are refused.") : "" },
    { ok: broad === null ? null : !broad, label: L("빈 값·흔한 문장 일치 없음", "No match on empty or everyday text") },
    { ok: keywords.length <= 32 && keywords.every(word => word.length <= 64), label: L("키워드 32개 이하, 각 64자 이하", "Up to 32 keywords of 64 characters") },
    { ok: scopedLists.every(list => list.length <= 32 && list.every(value => [...value].length <= 256)),
      label: L("검사 경로와 제외 조건은 각 32개 이하, 항목마다 256자 이하", "Up to 32 entries per path or exclusion list, 256 characters per entry") },
  ];
}

"use client";
/* 사내 룰의 유효성 확인 요청(선택): 찾은 키를 회사 서버의 어느 주소로 어떻게 보내 판정하는지 적고, 시험 값으로 한 번 보내 본다
 * (서버 custom_rule_verifier_engine — 회사 서버 주소 안·HTTPS·5초·리디렉트 따르지 않음, '로그인해서 확인'이 켜져야 검사 때 보낸다) */

import { useState } from "react";

import { reasonText, send } from "@/console/data";
import { Ic } from "@/console/icons";
import { useL } from "@/console/use-language";

type Place = "header" | "basic" | "query" | "body";
/** 서버 저장 모양(빈 칸은 없다) */
export type VerifySpec = { url: string; method: "GET" | "HEAD" | "POST"; place: Place; header_name?: string; header_value?: string;
  basic_user?: string; basic_password?: string; query_name?: string; body?: string; headers?: { name: string; value: string }[];
  active: number[]; auth_failed: number[]; inactive?: number[]; inactive_text?: string };
/** 창의 입력(글 그대로) */
export type VerifyForm = { on: boolean; url: string; method: VerifySpec["method"]; place: Place; headerName: string; headerValue: string;
  basicUser: string; basicPassword: string; queryName: string; body: string; headers: string; active: string; authFailed: string;
  inactive: string; inactiveText: string };

const PLACES: [Place, string, string][] = [["header", "헤더", "Header"], ["basic", "Basic 인증", "Basic auth"],
  ["query", "쿼리 매개변수", "Query parameter"], ["body", "본문(JSON)", "Body (JSON)"]];
const RESULT: Record<string, [string, string]> = { ACTIVE: ["활성", "Active"], AUTH_FAILED: ["거절됨", "Rejected"],
  INACTIVE: ["비활성", "Inactive"], CHECK_FAILED: ["확인 실패", "Check failed"] };

const codes = (text: string) => text.split(/[\s,]+/).filter(Boolean).map(Number);
const codeText = (list?: number[]) => (list ?? []).join(", ");

/**
 * 저장된 확인 요청을 창의 입력으로(없으면 꺼진 빈 입력 — 헤더 Authorization: Bearer {key}, 200·204 활성, 401·403 거절됨)
 *
 * @param spec 서버 저장 모양
 */
export function verifyOf(spec?: VerifySpec | null): VerifyForm {
  return { on: Boolean(spec), url: spec?.url ?? "", method: spec?.method ?? "GET", place: spec?.place ?? "header",
    headerName: spec?.header_name ?? "Authorization", headerValue: spec?.header_value ?? "Bearer {key}", basicUser: spec?.basic_user ?? "{key}",
    basicPassword: spec?.basic_password ?? "", queryName: spec?.query_name ?? "api_key", body: spec?.body ?? '{"token": "{key}"}',
    headers: (spec?.headers ?? []).map(item => `${item.name}: ${item.value}`).join("\n"), active: spec ? codeText(spec.active) : "200, 204",
    authFailed: spec ? codeText(spec.auth_failed) : "401, 403", inactive: codeText(spec?.inactive), inactiveText: spec?.inactive_text ?? "" };
}

/**
 * 창의 입력을 저장 요청의 verification으로(꺼져 있으면 null — 서버가 칸마다 다시 검사한다)
 *
 * @param form 입력
 */
export function specOf(form: VerifyForm): VerifySpec | null {
  if (!form.on) return null;
  const held = form.place === "header" ? { header_name: form.headerName.trim(), header_value: form.headerValue }
    : form.place === "basic" ? { basic_user: form.basicUser, basic_password: form.basicPassword }
    : form.place === "query" ? { query_name: form.queryName.trim() } : { body: form.body };
  const headers = form.headers.split("\n").map(line => line.trim()).filter(Boolean).map(line => {
    const at = line.indexOf(":");
    return { name: (at < 0 ? line : line.slice(0, at)).trim(), value: at < 0 ? "" : line.slice(at + 1).trim() };
  });
  return { url: form.url.trim(), method: form.method, place: form.place, ...held, ...(headers.length ? { headers } : {}),
    active: codes(form.active), auth_failed: codes(form.authFailed), ...(form.inactive.trim() ? { inactive: codes(form.inactive) } : {}),
    ...(form.inactiveText.trim() ? { inactive_text: form.inactiveText.trim() } : {}) };
}

/**
 * 룰 창의 "유효성 확인(선택)" 칸: 확인 주소·요청 방법·키를 넣는 곳과 그 틀·고정 헤더·판정 상태 코드, 시험 보내기
 *
 * @param value 입력
 * @param onChange 입력을 바꾸는 함수
 */
export function VerifyRequestFields({ value, onChange }: { value: VerifyForm; onChange: (change: Partial<VerifyForm>) => void }) {
  const L = useL();
  const [sample, setSample] = useState("");
  const [busy, setBusy] = useState(false);
  const [answer, setAnswer] = useState<{ ok: boolean; text: string } | null>(null);
  const field = (id: string, label: string, input: keyof VerifyForm, placeholder = "", mono = true) => <div className="field">
    <label htmlFor={id}>{label}</label>
    <input id={id} className={mono ? "mono" : undefined} value={value[input] as string} placeholder={placeholder} spellCheck={false} autoComplete="off"
      onChange={event => onChange({ [input]: event.target.value })} />
  </div>;
  const test = async () => {
    setBusy(true);
    setAnswer(null);
    try {
      const found = await send<{ result: string; code: string }>("rules/verification-test", "POST", { verification: specOf(value), value: sample });
      setAnswer({ ok: true, text: `${L(...(RESULT[found.result] ?? [found.result, found.result]))}${found.code ? ` · ${found.code}` : ""}` });
    } catch (error) { setAnswer({ ok: false, text: reasonText(error, L) }); }
    finally { setBusy(false); }
  };
  return <div className="re-verify">
    <label className="re-verify-on"><input type="checkbox" checked={value.on} onChange={event => onChange({ on: event.target.checked })} />
      {L("찾은 키를 회사 서버로 보내 유효성을 확인", "Check found keys against a company server")}</label>
    <p className="ig-sub">{L("확인 주소의 호스트는 환경 설정 › 회사 서버 주소에 있어야 저장됩니다. 검사 때는 ‘로그인해서 확인’이 켜져 있을 때만 보냅니다(HTTPS, 5초, 같은 키는 하루 한 번).",
      "The check address host must be listed under Settings › Company server addresses. Scans send it only while ‘Check by signing in’ is on (HTTPS, 5 seconds, once a day per key).")}</p>
    {value.on ? <>
      <div className="row2">
        {field("rv-url", L("확인 주소", "Check address"), "url", "https://api.corp.example/v1/me")}
        <div className="field"><label htmlFor="rv-method">{L("요청 방법", "Method")}</label>
          <select id="rv-method" value={value.method} onChange={event => onChange({ method: event.target.value as VerifyForm["method"] })}>
            {["GET", "HEAD", "POST"].map(method => <option key={method} value={method}>{method}</option>)}</select></div>
      </div>
      <div className="field"><label htmlFor="rv-place">{L("키를 넣는 곳", "Where the key goes")}</label>
        <select id="rv-place" value={value.place} onChange={event => onChange({ place: event.target.value as Place })}>
          {PLACES.map(([id, ko, en]) => <option key={id} value={id}>{L(ko, en)}</option>)}</select>
        <span className="meta">{L("{key} 자리에 찾은 키가 들어갑니다.", "The found key replaces {key}.")}</span></div>
      {value.place === "header" ? <div className="row2">{field("rv-hname", L("헤더 이름", "Header name"), "headerName", "Authorization")}
        {field("rv-hvalue", L("값 틀", "Value template"), "headerValue", "Bearer {key}")}</div> : null}
      {value.place === "basic" ? <div className="row2">{field("rv-user", L("사용자 이름 틀", "User template"), "basicUser", "{key}")}
        {field("rv-pass", L("비밀번호 틀", "Password template"), "basicPassword", "")}</div> : null}
      {value.place === "query" ? <>{field("rv-query", L("쿼리 이름", "Parameter name"), "queryName", "api_key")}
        <p className="ig-result warn"><Ic name="alert" size={15} />{L("키가 주소에 실려 회사 서버 접속 기록에 남을 수 있습니다.", "The key travels in the address and may stay in the server's access logs.")}</p></> : null}
      {value.place === "body" ? <div className="field"><label htmlFor="rv-body">{L("본문 틀(JSON, POST만)", "Body template (JSON, POST only)")}</label>
        <textarea id="rv-body" className="mono short" rows={2} spellCheck={false} value={value.body} onChange={event => onChange({ body: event.target.value })} /></div> : null}
      <div className="field"><label htmlFor="rv-headers">{L("고정 헤더(선택, 한 줄에 이름: 값, 5개까지)", "Fixed headers (optional, name: value per line, up to 5)")}</label>
        <textarea id="rv-headers" className="mono short" rows={2} spellCheck={false} value={value.headers} placeholder="Accept: application/json"
          onChange={event => onChange({ headers: event.target.value })} /></div>
      <div className="row2">
        {field("rv-active", L("활성 — 상태 코드", "Active — status codes"), "active", "200, 204")}
        {field("rv-failed", L("거절됨 — 상태 코드", "Rejected — status codes"), "authFailed", "401, 403")}
      </div>
      <div className="row2">
        {field("rv-inactive", L("비활성 — 상태 코드(선택)", "Inactive — status codes (optional)"), "inactive", "410")}
        {field("rv-text", L("비활성 — 응답에 든 글자(선택)", "Inactive — text in the answer (optional)"), "inactiveText", "revoked", false)}
      </div>
      <p className="ig-sub">{L("그 밖의 응답·시간 초과·연결 실패는 ‘확인 실패’입니다.", "Any other answer, a timeout or a failed connection is ‘Check failed’.")}</p>
      <div className="re-test-bar">
        <input aria-label={L("시험 값", "Test value")} className="mono" type="password" autoComplete="off" value={sample} placeholder={L("시험용 키(저장하지 않음)", "Test key (never saved)")}
          onChange={event => setSample(event.target.value)} />
        <button type="button" className="ghost-btn" disabled={busy || !sample || !value.url.trim()} onClick={() => void test()}><Ic name="right" size={15} />{L("시험 보내기", "Send a test")}</button>
        {answer ? <span className={answer.ok ? "ig-result ok" : "ig-result bad"} role="status">{answer.text}</span> : null}
      </div>
    </> : null}
  </div>;
}

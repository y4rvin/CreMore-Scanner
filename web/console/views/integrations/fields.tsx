"use client";

/* 연동 입력 칸: SaaS·클라우드 설명(descriptor)의 항목으로 그리는 입력, 자격증명 칸, 소유자 토큰 재사용 */

import { useEffect, useId, useRef, useState } from "react";
import { Ic } from "@/console/icons";
import { useL } from "@/console/use-language";
import type { Say } from "@/console/text";
import { AreaField, Check, ChipField, cls, Field, MultiSelectField, SelectField, TextField } from "@/console/ui";
import { type FieldSpec, type Values, label } from "@/console/views/integrations/model";
import { hostProblem } from "@/console/views/integrations/setup-rules";

/** 호스트 칩이 틀린 까닭의 문구(맞으면 null) */
function hostText(problem: ReturnType<typeof hostProblem>, L: Say): string | null {
  if (problem === "scheme") return L("http:// 또는 https://만 씁니다", "Use http:// or https:// only");
  if (problem === "path") return L("경로 없이 호스트(와 포트)만 적습니다", "Enter only the host (and port), without a path");
  if (problem === "form") return L("주소 꼴이 아닙니다", "This is not an address");
  return null;
}

/* ---------- 입력 칸 ---------- */

/** 항목의 도움말: 설명이 있으면 그것, 없으면 종류에 맞는 기본 안내 */
function fieldHelp(field: FieldSpec, L: Say): string | undefined {
  if (field.description) return L(field.description_ko ?? field.description, field.description);
  if (field.secret) return L("저장된 값은 다시 표시하지 않습니다. 바꿀 때만 입력하세요.", "Saved values are not shown again; enter a value only to replace one.");
  if (field.hint) return L(`입력 예: ${field.hint}`, `Example: ${field.hint}`);
  if (field.kind === "number") return L(`숫자로 입력합니다.${field.min !== undefined ? ` 최소 ${field.min}.` : ""}${field.max !== undefined ? ` 최대 ${field.max}.` : ""}`, `Enter a number.${field.min !== undefined ? ` Minimum ${field.min}.` : ""}${field.max !== undefined ? ` Maximum ${field.max}.` : ""}`);
  return undefined;
}

/** 선택 항목에 기본값과 다른 값이 들어 있는지 */
function changed(field: FieldSpec, value: Values[string] | undefined): boolean {
  if (Array.isArray(value)) return value.length > 0;
  return value !== undefined && value !== "" && String(value) !== String(field.default ?? "");
}

/**
 * 항목 묶음: 켜고 끄는 항목은 선택 단추로 따로 모은다
 *
 * @param valueReading true면 값 대조(value_match) 단추에 기본 활성화 여부를 표시한다
 * @param fold true면 필수 항목과 수집 주기만 보이고 나머지 선택 항목은 "추가 설정"으로 접는다(기본값으로도 연결된다).
 *   이미 값을 바꾼 선택 항목이 있으면 펼친 채로 연다
 * @param unfold 켠 옵션을 설정하는 데 필요한 항목은 추가 설정 밖, 선택 단추 바로 아래에 보인다
 */
export function FieldGrid({ fields, values, onChange, valueReading, fold, unfold = [] }: {
  fields: FieldSpec[]; values: Values; onChange: (name: string, value: string | boolean | string[]) => void; valueReading?: boolean; fold?: boolean; unfold?: string[];
}) {
  const L = useL();
  const toggles = fields.filter(field => field.kind === "bool");
  const revealed = fields.filter(field => field.kind !== "bool" && unfold.includes(field.name));
  const others = fields.filter(field => field.kind !== "bool" && !unfold.includes(field.name));
  const shown = fold ? others.filter(field => field.required || field.schedule) : others;
  const more = others.filter(field => !shown.includes(field));
  const [open, setOpen] = useState(() => more.some(field => changed(field, values[field.name])));
  const input = (field: FieldSpec) =>
    <FieldInput key={field.name} field={field} value={values[field.name]} onChange={value => onChange(field.name, value)} />;
  return <>
    {shown.length ? <div className="row2 ig-fields">{shown.map(input)}</div> : null}
    {toggles.length ? <div className="ig-opts ig-toggles">{toggles.map(field => {
      const on = values[field.name] === true;
      const sensitive = valueReading && field.name === "value_match";
      return <button type="button" key={field.name} data-plan-field={field.name} className="ig-opt" role="checkbox" aria-checked={on}
        data-tip={fieldHelp(field, L)} aria-description={fieldHelp(field, L)} onClick={() => onChange(field.name, !on)}>
        <Check on={on} /><span className="nm">{label(field, L)}{sensitive ? <span className="ig-opt-sub">{field.default === true ? L("기본 활성화", "Enabled by default") : L("기본 비활성화", "Disabled by default")}</span> : null}</span></button>;
    })}</div> : null}
    {revealed.length ? <div className="row2 ig-fields">{revealed.map(input)}</div> : null}
    {more.length ? <details className="ig-fold" open={open} onToggle={event => setOpen(event.currentTarget.open)}>
      <summary>{L(`고급 설정 (선택 ${more.length}개)`, `Advanced settings (${more.length} optional)`)}</summary>
      <div className="row2 ig-fields">{more.map(input)}</div></details> : null}
  </>;
}

/** 항목 종류(choice·choices·multiline·number·list·그 밖의 글)에 맞는 입력 */
function FieldInput({ field, value, onChange }: { field: FieldSpec; value: Values[string] | undefined; onChange: (value: string | boolean | string[]) => void }) {
  const L = useL();
  const name = label(field, L) + (field.required ? "" : L(" (선택)", " (optional)"));
  const text = typeof value === "string" ? value : "";
  const placeholder = field.hint ? L(`예: ${field.hint}`, `e.g. ${field.hint}`) : undefined;
  const tip = fieldHelp(field, L);
  switch (field.kind) {
    case "choice": {
      // 기본값 없는 선택 칸은 "정하지 않음"부터 보인다: 첫 선택지를 고른 것처럼 보이는데 값이 비어 저장되지 않는 일을 막는다(선택지가
      // 하나뿐인 칸 — 예: 부서 → 소유 팀 대응 — 은 바꿀 것이 없어 onChange가 나지 않는다)
      const unset = !field.required && field.default === undefined;
      const options = (field.options ?? []).map(option => ({ id: option.id, label: label(option, L) }));
      return <SelectField tip={tip} label={label(field, L)} value={unset ? text : text || String(field.options?.[0]?.id ?? "")}
        options={unset ? [{ id: "", label: L("미지정", "Not set") }, ...options] : options} onChange={onChange} />;
    }
    case "choices": {
      const list = Array.isArray(value) ? value : [];
      return <MultiSelectField tip={tip} label={label(field, L)} value={list} options={(field.options ?? []).map(option => ({ id: option.id, label: label(option, L) }))} onChange={onChange} />;
    }
    case "multiline":
      return <div className="ig-wide"><AreaField tip={tip} label={name} value={text} onChange={onChange} placeholder={placeholder} rows={4} className="short" mono /></div>;
    case "number":
      if (field.schedule) return <SelectField tip={tip} label={label(field, L)} value={text}
        options={[...new Set([0, 5, 15, 30, 60, 360, 1440, 10080, Number(text || field.default || 0)])].map(minutes => ({
          id: String(minutes), label: minutes === 0 ? L("수동 수집", "Manual collection") : L(`${minutes}분마다`, `Every ${minutes} minutes`) }))}
        onChange={onChange} />;
      return <TextField tip={tip} label={name} value={text} onChange={onChange} type="number" inputMode="numeric" placeholder={placeholder}
        hint={field.name === "schedule_minutes" ? L("분 단위입니다. 0이면 직접 실행할 때만 수집합니다.", "In minutes. Use 0 to collect only when run manually.") : undefined} />;
    case "list":
      if (field.options !== undefined) return <MultiSelectField tip={tip} label={name} value={text.split(/[\s,]+/).filter(Boolean)}
        options={field.options.map(option => ({ id: option.id, label: label(option, L) }))} onChange={items => onChange(items.join(", "))}
        hint={field.description ? L(field.description_ko ?? field.description, field.description) : undefined} />;
      return <ChipField tip={tip} label={name} value={text} onChange={onChange} placeholder={placeholder} mono={field.item_kind !== "text"}
        hint={L("하나씩 쓰고 Enter를 누릅니다. 여러 개를 한 번에 붙여 넣어도 됩니다.", "Type one and press Enter. You can also paste several at once.")}
        invalid={field.item_kind === "host" ? item => hostText(hostProblem(item), L) : undefined}
        suggestions={field.suggestions} suggestLabel={L("권한 확인에서 찾았습니다. 눌러서 더합니다.", "Found by the access check. Click to add.")} />;
    default:
      return <TextField tip={tip} label={name} value={text} onChange={onChange} placeholder={placeholder} inputMode={field.kind === "url" ? "url" : undefined} />;
  }
}

/** 파일 바이트를 base64로 */
function base64Of(bytes: Uint8Array): string {
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text);
}

/**
 * PEM 글인지: 머리(-----BEGIN …-----)로 시작하고 꼬리(-----END …-----)로 끝나는지(사이 내용은 서버가 본다)
 *
 * @example isPem("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n") // true
 */
function isPem(text: string): boolean {
  return /^-----BEGIN [A-Z0-9 ]+-----[\s\S]+-----END [A-Z0-9 ]+-----$/.test(text.trim());
}

/**
 * 파일로만 받는 칸(칸의 file — base64면 바이너리, 아니면 글자, pem이면 PEM 머리·꼬리를 본다). 파일 선택 단추나 끌어다 놓기로
 * 받고, 브라우저 안에서 읽어 값으로 넘긴다(파일을 따로 올리지 않는다). 고른 뒤에는 파일 이름과 "불러옴"만 보이고 내용은 보이지 않는다
 *
 * @param name 칸 이름
 * @param spec 받는 확장자·인코딩·바이트 상한·PEM 여부
 * @param tip 이름 옆 ⓘ 풍선
 */
export function FileValueField({ name, spec, value, disabled, tip, onChange }: {
  name: string; spec: NonNullable<FieldSpec["file"]>; value: string; disabled?: boolean; tip?: string; onChange: (value: string) => void;
}) {
  const L = useL();
  const id = useId();
  const picker = useRef<HTMLInputElement>(null);
  const [fileName, setFileName] = useState("");
  const [error, setError] = useState("");
  const [over, setOver] = useState(false);

  useEffect(() => {
    if (!value) setFileName("");
  }, [value]);

  function fail(message: string) {
    setError(message);
    setFileName("");
    onChange("");
  }

  async function readFile(file: File) {
    if (file.size > spec.max) {
      fail(L(`파일이 너무 큽니다. ${Math.floor(spec.max / 1024)} KiB 이하 파일을 고르세요.`, `The file is too large. Choose a file of ${Math.floor(spec.max / 1024)} KiB or less.`));
      return;
    }
    try {
      const text = spec.encoding === "base64" ? base64Of(new Uint8Array(await file.arrayBuffer())) : await file.text();
      if (spec.pem && !isPem(text)) {
        fail(L("PEM 파일이 아닙니다. -----BEGIN으로 시작해 -----END로 끝나는 파일을 고르세요.", "This is not a PEM file. Choose a file that starts with -----BEGIN and ends with -----END."));
        return;
      }
      onChange(text);
      setFileName(file.name);
      setError("");
    } catch {
      fail(L("파일을 읽지 못했습니다. 다시 고르세요.", "Could not read the file. Choose it again."));
    }
  }

  return <Field label={name} htmlFor={id} tip={tip} hint={error ? <span className="tone-bad" role="alert">{error}</span> : undefined}>
    <div className={cls("ig-file", over && "over")} data-file={fileName ? "loaded" : "empty"}
      onDragOver={event => { if (!disabled) { event.preventDefault(); setOver(true); } }}
      onDragLeave={() => setOver(false)}
      onDrop={event => {
        event.preventDefault();
        setOver(false);
        const file = event.dataTransfer.files?.[0];
        if (file && !disabled) void readFile(file);
      }}>
      <input ref={picker} id={id} className="ig-file-input" type="file" accept={spec.accept || undefined} disabled={disabled} tabIndex={-1}
        aria-invalid={Boolean(error)} onChange={event => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          if (file) void readFile(file);
        }} />
      <Ic name={fileName ? "checkCircle" : "upload"} size={16} />
      <span className="ig-file-text">{fileName ? L(`${fileName} · 불러옴`, `${fileName} · Loaded`) : L("파일을 여기로 끌어다 놓거나 고르세요", "Drop a file here or choose one")}</span>
      <button type="button" className="ghost-btn" disabled={disabled} onClick={() => picker.current?.click()}>
        {fileName ? L("다시 고르기", "Choose again") : L("파일 선택", "Choose file")}</button>
      {fileName ? <button type="button" className="ghost-btn" disabled={disabled} aria-label={L(`${name} 고른 파일 지우기`, `Remove the chosen file for ${name}`)}
        onClick={() => { setFileName(""); onChange(""); }}>{L("지우기", "Remove")}</button> : null}
    </div>
  </Field>;
}

/**
 * 연결 자격증명 입력 한 칸 (한 줄·여러 줄·파일). 저장된 값은 다시 보이지 않고 입력도 잠긴다: "저장됨"과 "키 변경"(비밀이 아닌
 * 칸은 "변경", 선택 칸은 "지우기"도)이 보이고, 그것을 눌러야 입력이 열린다. 연 칸은 "변경 취소"로 다시 잠근다("바꾸기"·"그대로 두기"는
 * 무엇을 바꾸고 무엇을 되돌리는지 드러나지 않았다). 파일 칸(PEM 개인 키·인증서 등)은 파일로만 받는다
 *
 * @param field 입력 칸 명세 (이름·종류·비밀 여부·선택 여부·파일)
 * @param value 입력 중인 값
 * @param stored 이미 저장된 값이 있는지
 * @param open 저장된 칸을 바꾸려고 연 상태인지
 * @param clearing 저장할 때 지우기로 한 상태인지
 * @param shownValue 저장된 값을 보여도 되는 공개 항목(계정 이메일, 로그인 역할)일 때 보일 값
 * @param disabled true면 입력을 막는다
 * @param requirement 선택한 권한에 따른 필수 조건을 칸 이름에 표시한다
 * @param need 한 기능을 준비하는 데 필요한 칸이면 그 말(예: "사람 신원 수집에 필요"). "(선택)" 대신 이름 옆에 적는다
 * @param onOpen 키 변경·변경(없으면 저장된 칸도 바로 열린 채로 그린다)
 * @param onKeep 변경 취소(연 칸을 다시 잠근다)
 * @param onClear 지우기(선택 칸만), onUndoClear 되돌리기
 * @param onChange 값이 바뀌면 새 값으로 부른다
 */
export function CredentialField({ field, value, stored, open, clearing, shownValue, disabled, need, requirement, warning,
  onOpen, onKeep, onClear, onUndoClear, onChange }: {
  field: FieldSpec; value: string; stored: boolean; open?: boolean; clearing?: boolean; shownValue?: string; disabled?: boolean;
  need?: string; requirement?: string;
  /** 붙여 넣은 값이 기대 모양이 아닐 때의 안내 */
  warning?: string;
  onOpen?: () => void; onKeep?: () => void; onClear?: () => void; onUndoClear?: () => void;
  onChange: (value: string) => void;
}) {
  const L = useL();
  const condition = requirement || need;
  const title = label(field, L);
  const name = title + (condition ? ` · ${condition}` : field.optional && !field.quiet ? L(" (선택)", " (optional)") : "");
  // 긴 설명은 이름 옆 ⓘ 풍선으로
  const tip = field.description ? L(field.description_ko ?? field.description, field.description) : undefined;
  const wide = field.wide;
  // 비밀 칸(토큰·키·비밀번호)은 "키 변경", 값이 보이는 칸(계정 이메일·로그인 역할·App ID)은 "변경"
  const change = field.secret ? L("키 변경", "Change key") : L("변경", "Change");
  if (stored && onOpen && !open) {
    return <div className={cls("ig-cred", wide && "ig-wide")} data-field={field.name} data-cred={clearing ? "clearing" : "stored"}>
      <Field label={name} tip={tip}>
        <div className={cls("ig-cred-box", clearing && "clearing")}>
          <Ic name={clearing ? "trash" : "checkCircle"} size={16} />
          <span>{clearing ? L("저장할 때 지웁니다", "Removed when you save")
            : shownValue ? `${L("저장됨", "Saved")} · ${shownValue}` : L("저장됨", "Saved")}</span>
        </div>
      </Field>
      <div className="ig-cred-acts">
        {clearing ? <button type="button" className="ghost-btn" disabled={disabled} aria-label={L(`${title} 되돌리기`, `Undo removing ${title}`)}
          onClick={onUndoClear}>{L("되돌리기", "Undo")}</button>
          : <>
            <button type="button" className="ghost-btn" disabled={disabled} aria-label={L(`${title} 변경`, `Change ${title}`)} onClick={onOpen}>{change}</button>
            {onClear ? <button type="button" className="ghost-btn" disabled={disabled} aria-label={L(`${title} 지우기`, `Remove ${title}`)}
              onClick={onClear}>{L("지우기", "Remove")}</button> : null}
          </>}
      </div>
    </div>;
  }
  const placeholder = field.secret && !field.file ? L("여기에 붙여 넣기", "Paste here") : undefined;
  const hint = warning || (need && !value ? L("비워 두어도 연동은 저장됩니다. 이 기능만 보류됩니다.", "The integration saves without it. Only this feature is held.") : undefined);
  const control = field.file ? <FileValueField name={name} tip={tip} spec={field.file} value={value} disabled={disabled} onChange={onChange} />
    : field.kind === "multiline" ? <AreaField tip={tip} label={name} value={value} onChange={onChange} placeholder={placeholder} hint={hint} rows={5}
      className={cls("short", field.secret && "masked")} mono />
    : <TextField tip={tip} label={name} value={value} onChange={onChange} placeholder={placeholder} hint={hint} disabled={disabled}
      masked={Boolean(field.secret)} token={Boolean(field.secret)} />;
  return <div className={cls("ig-cred", wide && "ig-wide")} data-field={field.name} data-cred={stored ? "open" : "empty"}>
    {control}
    {stored && onKeep ? <div className="ig-cred-acts">
      <button type="button" className="ghost-btn" disabled={disabled} aria-label={L(`${title} 변경 취소`, `Cancel changing ${title}`)}
        onClick={onKeep}>{L("변경 취소", "Cancel change")}</button></div> : null}
  </div>;
}

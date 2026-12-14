"use client";

import { useEffect, useState } from "react";
import { copyText } from "@/console/clipboard";
import { downloadText } from "@/console/text";
import { CONNECTIONS_PATH, type ProviderConnection } from "@/console/connection-model";
import { reasonText, send, useSaved } from "@/console/data";
import { Modal } from "@/console/layer";
import { Banner } from "@/console/ui";
import { useL } from "@/console/use-language";
import { CredentialField } from "@/console/views/integrations/fields";
import { candidateProblem, madePublic, renewLabel, renewOutcome, type Descriptor, type FieldSpec } from "@/console/views/integrations/model";
import { CATALOG_REFRESH_TIMEOUT_MS, ONBOARDING_POLL_MS } from "@/lib/client-config";
import { api } from "@/lib/dashboard-api";

/** 칸 값이 봉인되는 연결 자격 역할(서술자 칸의 role, 없으면 주 자격 credential) */
const roleOf = (field: FieldSpec): string => field.role ?? "credential";

export function renewalFields(descriptor: Descriptor, connection: ProviderConnection) {
  const method = descriptor.auth_methods.find(item => item.id === connection.auth_method);
  // 승인 창으로 받은 토큰(OAuth 앱)은 갱신 창이 아니라 연결 창에서 다시 연결한다(서버도 OAUTH_RECONNECT_REQUIRED로 거절)
  if (method?.oauth) return [];
  return (method?.fields ?? []).filter(field => !field.hidden && (!field.editions || field.editions.includes(connection.edition)));
}

/**
 * 저장된 자격 바꾸기·인증 갱신 창: 칸마다 한 줄(이름·잠긴 "저장됨"·키 변경·지우기). 저장된 칸은 키 변경을 눌러야 입력이 열리고, 주 자격
 * (앱 ID·개인 키 등)은 함께 바뀌므로 한 칸을 열면 그 칸들이 함께 열린다. 선택 칸의 지우기는 저장할 때 그 비밀을 지운다(clear).
 * 보낸 뒤에는 결과까지 따라간다: 쓰이는 연결은 새 자격을 확인한 뒤에만 바꾸므로(후보) 확인 중 → 거절(까닭, 지금 자격 그대로) 또는
 * 바뀜(검사 대상이 있으면 다시 승인으로 이끈다).
 */
export function RenewIntegration({ descriptor, connection, onClose, onScope }: {
  descriptor: Descriptor; connection: ProviderConnection; onClose: () => void;
  /** 바뀐 뒤 저장한 검사 대상을 다시 승인하러 가기(노출 탐지가 켜진 연결만) */
  onScope?: () => void;
}) {
  const L = useL();
  const saved = useSaved();
  const method = descriptor.auth_methods.find(item => item.id === connection.auth_method);
  const fields = renewalFields(descriptor, connection);
  const roles = connection.credential?.roles ?? [];
  const [values, setValues] = useState<Record<string, string>>({});
  const [open, setOpen] = useState<string[]>([]);
  const [clearing, setClearing] = useState<string[]>([]);
  const [check, setCheck] = useState<ProviderConnection>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [slow, setSlow] = useState(false);
  // 만든 공개 키(Okta)·인증서(Entra·Teams)는 generated 그대로
  const { publicKey, certificate: madeCertificate } = madePublic(check?.target?.generated);
  const stored = (field: FieldSpec) => roles.includes(roleOf(field));
  const editable = (field: FieldSpec) => !stored(field) || open.includes(roleOf(field));
  const main = fields.filter(field => roleOf(field) === "credential");
  // 주 자격이 선택 칸뿐인 방식(SVN 계정 — 로그인 방법마다 쓰는 칸이 다르다): 어느 칸이 들어 있는지 모르므로 잠긴 동안 한 줄로 보인다
  const summary = main.length > 1 && main.every(field => field.optional) && stored(main[0]) && !open.includes("credential");
  const rows: FieldSpec[] = summary
    ? [{ name: "credential", label: method?.label ?? "Credentials", label_ko: method?.label_ko ?? "자격", kind: "secret", secret: true },
      ...fields.filter(field => roleOf(field) !== "credential")]
    : fields;
  const basicRows = rows.filter(field => !field.advanced);
  const advancedRows = rows.filter(field => field.advanced);
  const sent = Object.fromEntries(fields.filter(field => editable(field) && values[field.name]).map(field => [field.name, values[field.name]]));
  const clear = fields.filter(field => clearing.includes(roleOf(field))).map(field => field.name);
  // 주 자격을 열었으면 그 필수 칸을 모두 채워야 한다(서버가 주 자격을 통째로 바꾼다)
  const missing = open.includes("credential") && main.some(field => !field.optional && !values[field.name]);
  const toggle = (list: string[], role: string, on: boolean) => on ? [...new Set([...list, role])] : list.filter(item => item !== role);
  // CreMore가 만든 공개 키·인증서(Okta·Entra·Teams)는 서비스에 등록한 뒤에야 확인이 통과한다: 그 흐름은 결과를 따라가지 않고
  // "권한 다시 확인"(공개 키)·연동 현황 줄로 본다
  const generated = Boolean(publicKey || madeCertificate);
  const outcome = check && !generated ? renewOutcome(check) : undefined;
  // 창을 열 때 이미 있는 후보(지난번에 넣은 새 자격)의 결과
  const earlier = !check ? renewOutcome(connection) : undefined;

  // 확인 중인 후보는 결과가 날 때까지 연결을 다시 읽는다(최대 3분 — 더 걸리면 연동 현황 줄이 결과를 보인다)
  useEffect(() => {
    if (outcome !== "checking") return;
    const began = Date.now();
    let live = true;
    let timer = 0;
    const poll = async () => {
      if (!live) return;
      if (Date.now() - began > CATALOG_REFRESH_TIMEOUT_MS) { setSlow(true); return; }
      try {
        const next = await api<ProviderConnection>(`${CONNECTIONS_PATH}/${connection.id}`);
        if (!live) return;
        if (renewOutcome(next) !== "checking") { setCheck(next); saved(); return; }
      } catch {
        // 한 번 읽지 못해도 다음에 다시 읽는다
      }
      timer = window.setTimeout(() => void poll(), ONBOARDING_POLL_MS);
    };
    timer = window.setTimeout(() => void poll(), ONBOARDING_POLL_MS);
    return () => { live = false; window.clearTimeout(timer); };
  }, [outcome, connection.id]); // eslint-disable-line react-hooks/exhaustive-deps -- saved는 화면 새로 고침 신호(바뀌어도 다시 시작하지 않는다)

  async function submit(recheck = false) {
    setBusy(true);
    setError("");
    try {
      if (recheck) {
        await send('provider-connections/' + connection.id + '/check', "POST");
        saved();
        onClose();
        return;
      }
      const next = await send<ProviderConnection>("integration-setup/credentials/renew", "POST", {
        // 거절된 뒤 다시 보내면 다시 읽은 연결의 판(거절을 남기며 판이 올랐다)
        connection_id: connection.id, expected_revision: (check ?? connection).revision, credential: sent, ...(clear.length ? { clear } : {}),
      });
      setValues({});
      setOpen([]);
      setClearing([]);
      setSlow(false);
      setCheck(next);
      saved();
    } catch (reason) {
      setError(reasonText(reason, L));
    } finally {
      setBusy(false);
    }
  }
  // 거절이면 칸을 다시 보여 새 값을 넣게 한다(지금 자격은 그대로다)
  const showFields = !check || outcome === "rejected";
  const rejected = outcome === "rejected" ? check : earlier === "rejected" ? connection : undefined;
  const credentialRow = (field: FieldSpec) => {
    const role = roleOf(field);
    const shown = field.public ? (connection.target?.auth as Record<string, unknown> | undefined)?.[field.name] : undefined;
    return <CredentialField key={field.name} field={field} value={values[field.name] ?? ""} stored={stored(field)} disabled={busy}
      open={open.includes(role)} clearing={clearing.includes(role)} shownValue={typeof shown === "string" ? shown : undefined}
      onOpen={() => setOpen(old => toggle(old, role, true))}
      onKeep={() => {
        setOpen(old => toggle(old, role, false));
        setValues(old => Object.fromEntries(Object.entries(old).filter(([name]) => !fields.some(item => item.name === name && roleOf(item) === role))));
      }}
      onClear={field.optional && field.role ? () => setClearing(old => toggle(old, role, true)) : undefined}
      onUndoClear={() => setClearing(old => toggle(old, role, false))}
      onChange={value => setValues(old => ({ ...old, [field.name]: value }))} />;
  };
  return <Modal labelledBy="integration-renew" onClose={onClose} className="ig-renew">
    <div className="modal-head"><h2 id="integration-renew">{renewLabel(method, L)}</h2></div>
    <div className="modal-body">
      {rejected ? <Banner tone="bad" icon="alert">
        {L("새 자격이 거절되어 바꾸지 않았습니다. ", "The new credentials were rejected and nothing was changed. ")}
        {candidateProblem(rejected.credential_candidate?.problem, L)}{" "}
        {L("지금 저장된 자격으로 계속 수집하니, 서비스에서 지금 자격을 지우지 마세요. 권한을 고친 새 값을 다시 넣으세요.",
          "Collection keeps using the saved credentials, so do not remove them at the service. Enter a new value with the right access.")}
      </Banner> : null}
      {!check && earlier === "checking" ? <Banner icon="info">
        {L("지난번에 넣은 새 자격을 확인하고 있습니다. 확인이 끝날 때까지 지금 저장된 자격으로 계속 수집합니다.",
          "The new credentials entered earlier are being checked. Collection keeps using the saved credentials until then.")}</Banner> : null}
      {showFields ? <div className="ig-cred-list">
        {basicRows.map(credentialRow)}
        {advancedRows.length ? <details className="ig-fold">
          <summary>{L("선택: 자사 앱이 발급한 토큰 확인", "Optional: verify tokens issued by your apps")}</summary>
          <p className="subtle small">{L("발견된 토큰이 지정한 OAuth App 또는 GitHub App에서 발급됐는지 확인할 때 사용합니다.",
            "Use this only to check whether a found token was issued by the specified OAuth App or GitHub App.")}</p>
          <div className="ig-cred-list">{advancedRows.map(credentialRow)}</div>
        </details> : null}
      </div> : null}
      {check && generated ? <p role="status">{L("새 자격의 확인을 요청했습니다.", "The new credentials are being checked.")}</p> : null}
      {outcome === "checking" ? <p role="status">{L("새 자격의 확인을 요청했습니다.", "The new credentials are being checked.")}{" "}
        {slow ? L("확인이 오래 걸립니다. 결과는 연동 현황 줄에 보입니다.", "The check is taking long. The result appears on the integration row.")
          : L("확인이 끝날 때까지 지금 저장된 자격으로 계속 수집합니다.", "Collection keeps using the saved credentials until the check ends.")}</p> : null}
      {outcome === "changed" ? <Banner tone="ok" icon="checkCircle">
        {L("새 자격으로 바꿨습니다. 이제 이 자격으로 수집합니다.", "Switched to the new credentials. Collection now uses them.")}
        {onScope ? <>{" "}{L("저장한 검사 대상은 새 자격으로 다시 승인해야 정기 검사와 변경 검사가 돕니다.",
          "Approve the saved scan targets again with the new credentials so scheduled and change scans run.")}</> : null}
      </Banner> : null}
      {publicKey ? <button type="button" className="ghost-btn" onClick={() => void copyText(JSON.stringify(publicKey, null, 2))}>
        {L("공개 키 복사", "Copy public key")}</button> : null}
      {madeCertificate ? <button type="button" className="ghost-btn" onClick={() => downloadText("cremore-certificate.cer", madeCertificate)}>
        {L("인증서 내려받기", "Download certificate")}</button> : null}
      {error ? <Banner tone="bad" icon="alert">{error}</Banner> : null}
    </div>
    <div className="modal-foot">
      <button type="button" className="ghost-btn" onClick={onClose}>{L("닫기", "Close")}</button>
      {publicKey ? <button type="button" className="primary-btn" disabled={busy} onClick={() => void submit(true)}>
        {L("권한 다시 확인", "Check access again")}</button>
      : outcome === "changed" && onScope ? <button type="button" className="primary-btn" onClick={onScope}>{L("검사 대상 다시 승인", "Approve scan targets")}</button>
      : showFields ? <button type="button" className="primary-btn" disabled={busy || missing || !(Object.keys(sent).length || clear.length)}
        onClick={() => void submit()}>{L("인증 확인", "Check sign-in")}</button> : null}
    </div>
  </Modal>;
}

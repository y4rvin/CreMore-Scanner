"use client";
import { ContactChannels, listOf } from "@/console/contact-model";

/* CreMore가 직접 보내는 담당자 연락 설정 (cremore/engine/governance/contact_setting_store.py), 디자인의 연동 창 모양
 * 회사 SMTP 릴레이, Slack 봇, 메시지를 보낼 수 있는 도메인을 정한다.
 * 릴레이 비밀번호와 봇 토큰은 한 번만 보내고 다시 보여 주지 않는다. 시험 메시지로 설정이 동작하는지 확인한다. */

import { type ReactNode, useEffect, useState } from "react";

import { DashboardAPIError } from "@/lib/dashboard-api";
import { reasonText, send, useApi, useSaved } from "@/console/data";
import { Ic } from "@/console/icons";
import { Modal, useToast } from "@/console/layer";
import { type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { Banner, Check, ChipField, cls, Loading, SelectField, TextField } from "@/console/ui";

/** 연락 발송 설정 경로 */
const CONTACT_PATH = "settings/contact-delivery";

type MailView = { host: string; port: number; security: string; username: string; from_address: string; from_name: string; password_saved: boolean };
/** 연락 발송 설정 (비밀번호·토큰은 저장 여부만) */
type ContactView = {
  mail: MailView | null; slack: { token_saved: boolean; allowed_channels: string[] } | null; allowed_domains: string[]; slack_scopes: string[];
  hourly_recipients: number;
};

/** 연동 화면 기타 설정 카드의 설명 */
export const contactText = (L: Say) => L("CreMore가 담당자에게 메일·Slack으로 직접 연락합니다.", "CreMore contacts owners itself by mail and Slack.");

/**
 * CreMore가 보내는 채널의 요약 문구 (연동 화면의 카드)
 *
 * @param view 연락 채널
 * @param L 문구 고르기 함수
 * @returns '메일 · Slack'처럼 켠 채널, 없으면 '미설정'
 */
export function contactState(view: ContactChannels | undefined, L: Say): string {
  const on = [view?.mail ? L("메일", "Mail") : "", view?.slack ? "Slack" : ""].filter(Boolean);
  return on.length ? on.join(" · ") : L("미설정", "Not set up");
}

type Form = {
  mail: boolean; host: string; port: string; security: string; username: string; password: string; from_address: string; from_name: string;
  slack: boolean; token: string; channels: string; domains: string;
};

/** 저장된 설정으로 채운 입력 (비밀번호·토큰 칸은 비워 둔다) */
function formOf(view: ContactView | undefined): Form {
  const mail = view?.mail;
  return {
    mail: Boolean(mail), host: mail?.host ?? "", port: String(mail?.port ?? 587), security: mail?.security ?? "starttls", username: mail?.username ?? "",
    password: "", from_address: mail?.from_address ?? "", from_name: mail?.from_name ?? "",
    slack: Boolean(view?.slack), token: "", channels: (view?.slack?.allowed_channels ?? []).join(", "), domains: (view?.allowed_domains ?? []).join(", "),
  };
}

/**
 * 저장할 때 보내는 본문
 *
 * 비밀번호나 토큰 칸이 비어 있으면 저장된 값을 그대로 둔다.
 *
 * @param form 입력
 * @returns PUT settings/contact-delivery 본문 (끈 채널은 null, 도메인은 소문자)
 */
function contactBody(form: Form) {
  return {
    mail: form.mail ? { host: form.host.trim(), port: Number(form.port), security: form.security, username: form.username.trim(),
      password: form.password, from_address: form.from_address.trim(), from_name: form.from_name.trim() } : null,
    slack: form.slack ? { token: form.token.trim(), allowed_channels: listOf(form.channels) } : null,
    allowed_domains: listOf(form.domains.toLowerCase()),
  };
}

/**
 * 연락 발송 설정 창: 메일·Slack 채널, 받을 수 있는 도메인, 시험 발송
 *
 * @param onClose 창을 닫는 함수
 */
export function ContactDeliveryModal({ onClose }: { onClose: () => void }) {
  const L = useL();
  const toast = useToast();
  const saved = useSaved();
  const view = useApi<ContactView>(CONTACT_PATH);
  const [form, setForm] = useState<Form | null>(null);
  const [busy, setBusy] = useState<"" | "save" | "test">("");
  const [error, setError] = useState<string | null>(null);
  const [trial, setTrial] = useState<{ channel: "mail" | "slack"; to: string }>({ channel: "mail", to: "" });
  useEffect(() => { if (view.data && !form) setForm(formOf(view.data)); }, [view.data, form]);

  const head = <h2 id="cd-title"><span className="ig-cm"><Ic name="send" size={18} /></span>{L("연락 발송", "Contact delivery")} <small>{L("메일 · Slack", "Mail · Slack")}</small></h2>;
  if (!view.data || !form) {
    return <Modal onClose={onClose} labelledBy="cd-title" className="integ mi">
      {head}{view.error ? <Banner tone="bad" icon="alert">{reasonText(view.error, L)}</Banner> : <Loading shape="form" />}
      <div className="modal-foot"><button type="button" className="ghost-btn" onClick={onClose}>{L("닫기", "Close")}</button></div>
    </Modal>;
  }
  const data = view.data;
  const body = contactBody(form);
  const savedBody = contactBody(formOf(data));
  const changedChannel = JSON.stringify(body[trial.channel]) !== JSON.stringify(savedBody[trial.channel]);
  const canTest = !changedChannel && Boolean(trial.channel === "mail" ? data.mail : data.slack);
  const set = (change: Partial<Form>) => setForm(current => current ? { ...current, ...change } : current);

  async function save() {
    setBusy("save"); setError(null);
    try {
      const next = await send<ContactView>(CONTACT_PATH, "PUT", contactBody(form!));
      view.replace(next); setForm(formOf(next)); saved();
      toast(L("연락 발송 설정을 저장했습니다.", "Contact delivery saved."));
    } catch (reason) { setError(reasonText(reason, L)); }
    finally { setBusy(""); }
  }

  async function test() {
    if (busy || !canTest || !trial.to.trim()) return;
    setBusy("test"); setError(null);
    try {
      const sent = await send<{ delivered: string[]; failed: { to: string; code: string }[] }>(`${CONTACT_PATH}/test`, "POST", { channel: trial.channel, to: trial.to.trim() });
      if (sent.delivered.length) toast(L("시험 메시지를 보냈습니다.", "Test message sent."));
      else setError(reasonText(new DashboardAPIError(sent.failed[0]?.code ?? "CONTACT_NOT_DELIVERED", 502), L));
    } catch (reason) { setError(reasonText(reason, L)); }
    finally { setBusy(""); }
  }

  const channelCard = (key: "mail" | "slack", title: string, text: string, fields: ReactNode) =>
    <div className={cls("mi-cloud", form[key] && "on")} key={key}>
      <button type="button" className="ig-feat-card" role="checkbox" aria-checked={form[key]} onClick={() => set({ [key]: !form[key] } as Partial<Form>)}>
        <Check on={form[key]} /><span className="ig-feat-text"><span className="t">{title}</span><span className="d">{text}</span></span>
      </button>
      {form[key] ? <div className="mi-fields">{fields}</div> : null}
    </div>;

  return <Modal onClose={onClose} labelledBy="cd-title" className="integ mi" dismissable={!busy}>
    {head}
    <p className="ig-sub mi-intro">{L(`한 사람이 한 시간에 ${data.hourly_recipients}곳까지 보낼 수 있습니다.`,
      `Each person can send to at most ${data.hourly_recipients} recipients an hour.`)}</p>
    {error ? <Banner tone="bad" icon="alert" onClose={() => setError(null)}>{error}</Banner> : null}

    <div className="ig-section">
      <div className="ig-section-head"><h3>{L("발송 방법", "Delivery method")}</h3></div>
      <div className="mi-clouds">
        {channelCard("mail", L("메일 (SMTP)", "Mail (SMTP)"), L("회사 메일 서버를 거쳐 보냅니다.", "Sent through the company's mail server."), <>
          <div className="row2">
            <TextField label={L("SMTP 서버", "SMTP server")} value={form.host} onChange={value => set({ host: value })} placeholder="smtp.example.com" />
            <TextField label={L("포트", "Port")} value={form.port} onChange={value => set({ port: value.replace(/\D/g, "").slice(0, 5) })} inputMode="numeric" />
          </div>
          <SelectField label={L("보안 연결", "Security")} value={form.security} onChange={value => set({ security: value, port: value === "tls" ? "465" : form.port === "465" ? "587" : form.port })}
            options={[{ id: "starttls", label: "STARTTLS" }, { id: "tls", label: L("TLS (암시적)", "TLS (implicit)") }, { id: "none", label: L("암호화 안 함 (사내 릴레이)", "None (internal relay)") }]} />
          <div className="row2">
            <TextField label={L("계정 (선택)", "Account (optional)")} value={form.username} onChange={value => set({ username: value })} />
            <TextField label={L("비밀번호", "Password")} value={form.password} masked onChange={value => set({ password: value })}
              placeholder={data.mail?.password_saved ? L("저장된 값 유지 · 바꿀 때만 입력", "Keep the saved value · enter only to replace") : L("계정이 있을 때 입력", "Enter when there is an account")} />
          </div>
          <div className="row2">
            <TextField label={L("보내는 주소", "From address")} value={form.from_address} onChange={value => set({ from_address: value })} placeholder="security@example.com" inputMode="email" />
            <TextField label={L("보내는 사람 이름 (선택)", "From name (optional)")} value={form.from_name} onChange={value => set({ from_name: value })} placeholder={L("보안팀", "Security team")} />
          </div>
        </>)}
        {channelCard("slack", "Slack", L("Slack 봇이 사람에게는 DM으로, 채널에는 메시지로 보냅니다.", "A Slack bot messages people directly and posts to channels."), <>
          <p className="meta">{L("봇 설치·인증은 연동 서비스 → Slack의 ‘연동 관리’, 알림 채널 선택은 ‘탐지 알림’에서 합니다.",
            "Install or verify the bot under Slack → Connection; choose an alert destination under Detection alerts.")}</p>
          <div className="slack-install-actions"><a className="ghost-btn" href={"/?view=sources&service=slack&slack_tab=connection"}>{L("Slack 연동 관리", "Slack connection")}</a>
            <a className="ghost-btn" href={"/?view=sources&service=slack&slack_tab=alerts"}>{L("탐지 알림·채널 선택", "Detection alerts and destination")}</a></div>
          <p className="ig-hint"><Ic name="info" size={15} /><span>{L(`봇에 필요한 권한: ${data.slack_scopes.join(", ")}. 채널로 보내려면 봇을 그 채널에 초대하세요.`,
            `The bot needs: ${data.slack_scopes.join(", ")}. Invite the bot to a channel to post there.`)}</span></p>
          {data.slack_scopes.includes("channels:read") || data.slack_scopes.includes("groups:read") ? <p className="ig-hint"><Ic name="info" size={15} /><span>{L("channels:read · groups:read가 없으면 개인 DM은 그대로 보내고 채널 알림만 막습니다(SLACK_SCOPE_MISSING).",
            "Without channels:read · groups:read, DMs still go out; only channel posts are refused.")}</span></p> : null}
        </>)}
      </div>
    </div>

    <div className="ig-section">
      <div className="ig-section-head"><h3>{L("허용 도메인", "Allowed domains")}</h3></div>
      <ChipField label={L("메일 주소의 도메인", "Mail address domains")} value={form.domains} onChange={value => set({ domains: value })} mono
        placeholder="example.com" hint={L("여기에 있는 도메인의 주소로만 메일과 Slack DM을 보냅니다. 하위 도메인은 따로 적으세요.",
          "Mail and Slack direct messages go only to addresses in these domains. List subdomains separately.")} />
    </div>


    <div className="ig-section">
      <div className="ig-section-head"><h3>{L("시험 발송", "Send a test")}</h3></div>
      <div className="row2 ig-fields">
        <SelectField label={L("채널", "Channel")} value={trial.channel} onChange={channel => setTrial(current => ({ ...current, channel }))}
          options={[{ id: "mail" as const, label: L("메일", "Mail") }, { id: "slack" as const, label: "Slack" }]} />
        <TextField label={L("받는 곳", "Send to")} value={trial.to} onChange={to => setTrial(current => ({ ...current, to }))}
          placeholder={trial.channel === "mail" ? "name@example.com" : L("이메일, Slack 사용자 ID 또는 #채널", "Email, Slack user ID or #channel")} />
      </div>
      {canTest ? null
        : <p className="meta">{L("이 채널을 저장한 뒤에 시험할 수 있습니다.", "Save this channel first to test it.")}</p>}
      <button type="button" className="ghost-btn" disabled={Boolean(busy) || !trial.to.trim() || !canTest}
        onClick={() => void test()}>
        <Ic name="send" size={15} />{busy === "test" ? L("보내는 중", "Sending") : L("시험 메시지 보내기", "Send a test message")}</button>
    </div>

    <div className="modal-foot">
      <button type="button" className="ghost-btn ig-push" onClick={onClose} disabled={Boolean(busy)}>{L("닫기", "Close")}</button>
      <button type="button" className="primary-btn" disabled={Boolean(busy)} onClick={() => void save()}>{busy === "save" ? L("저장 중", "Saving") : L("저장", "Save")}</button>
    </div>
  </Modal>;
}

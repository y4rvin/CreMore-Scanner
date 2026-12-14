"use client";

/* 서비스 설정 탭과 분리한 설치 여정: 연동 정의 → Slack 승인 → 채널 선택 → 완료. */
import { useState } from "react";
import { useApi, useSaved } from "@/console/data";
import { Ic } from "@/console/icons";
import { Logo } from "@/console/logos";
import { useL } from "@/console/use-language";
import { api } from "@/lib/dashboard-api";
import { Banner, Card, CardBody } from "@/console/ui";
import { slackPreparation } from "@/console/views/integrations/copy";
import { PrepareList } from "@/console/views/integrations/guide";
import type { SlackConnectionView } from "@/console/views/integrations/slack-connection";
import { SlackInstallationSetup } from "@/console/views/integrations/slack-oauth";
import { POLL_FAST_MS } from "@/lib/client-config";

export function SlackOnboarding({ connection, destination = false, onManage, onBack, onManualConnection }: {
  connection: SlackConnectionView; destination?: boolean; onManage: (tab: "connection" | "alerts" | "monitor") => void; onBack: () => void;
  onManualConnection?: () => void;
}) {
  const L = useL();
  const saved = useSaved();
  const view = useApi<SlackConnectionView>("settings/slack/connection", { every: POLL_FAST_MS });
  const [stage, setStage] = useState<"install" | "channels">(destination && connection.token_saved ? "channels" : "install");
  const [approving, setApproving] = useState(false);
  const [checking, setChecking] = useState(false);
  const [checkError, setCheckError] = useState(false);
  const current = view.data ?? connection;
  const identity = current.installation ?? current.connection;
  const step = stage === "install" ? 0 : 1;
  function installed() { saved(); view.reload(); setStage("channels"); setApproving(false); onManage("monitor"); }
  async function checkInstalled() {
    setChecking(true); setCheckError(false);
    // 새로고침·팝업 통신 단절 시에도 실제 서버 상태를 직접 확인한 뒤에만 다음으로 간다.
    try {
      const result = await api<SlackConnectionView>("settings/slack/connection");
      view.replace(result);
      if (result.token_saved) setStage("channels"); else setCheckError(true);
    } catch { setCheckError(true); }
    finally { setChecking(false); }
  }
  return <div className="slack-onboarding">
    <div className="slack-onboarding-heading"><Logo id="slack" size={42} /><div><span className="meta">{L("새 서비스 연동", "New integration")}</span><h2>{L("Slack 워크스페이스 연결", "Connect a Slack workspace")}</h2>
      <p>{L("봇 추가를 승인하면 공개 채널 자동 참여 → DLP 자동 켜기로 이어집니다.", "Approve the bot to automatically join public channels and enable DLP.")}</p></div></div>
    <ol className="slack-onboarding-steps" aria-label={L("Slack 연동 단계", "Slack installation steps")}>
      {[L("Slack 봇 추가", "Add Slack bot"), L("공개 채널 자동 참여", "Auto-join public channels"), L("DLP 자동 켜기", "Enable DLP automatically")].map((title, index) =>
        <li key={index} data-state={index < step ? "done" : index === step ? "current" : "pending"} aria-current={index === step ? "step" : undefined}>
          <span>{index < step ? <Ic name="checkCircle" size={15} /> : `0${index + 1}`}</span><b>{title}</b></li>)}
    </ol>
    {stage === "install" ? <Card title={L("Slack 연동 만들기", "Create a Slack integration")}>
      <CardBody>{current.token_saved ? null : <PrepareList items={slackPreparation(L)} />}<SlackInstallationSetup installed={current.token_saved} disabled={false} initial={identity ? { label: current.installation?.label || identity.team_name || "Slack", description: current.installation?.description || "" } : undefined}
          workspaceName={identity?.team_name} onInstalled={installed} onWaiting={setApproving} />
          {!approving ? <div className="slack-install-fallback"><span>{L("이미 설치한 봇이 있나요?", "Already installed a bot?")}</span>
            <button type="button" className="link-btn" onClick={() => onManualConnection ? onManualConnection() : onManage("alerts")}>{L("기존 봇 토큰으로 수동 연결", "Connect with an existing bot token")}</button></div> : null}
        {!approving ? <div className="slack-install-fallback"><span>{L("승인 뒤 이 화면으로 이어지지 않았나요?", "Did approval not bring you back here?")}</span>
          <button type="button" className="link-btn" disabled={checking} onClick={() => void checkInstalled()}>{checking ? L("확인 중…", "Checking…") : L("설치 상태 확인·계속", "Check installation and continue")}</button></div> : null}
        {checkError ? <Banner tone="warn" icon="alert">{L("저장된 봇 설치를 확인하지 못했습니다. Slack 승인을 마친 뒤 다시 확인하세요.", "No saved bot installation could be confirmed. Complete Slack approval, then check again.")}</Banner> : null}
      </CardBody></Card> : <Card title={L("감시할 채널 선택", "Choose channels to monitor")}>
        <CardBody><div className="slack-onboarding-workspace"><Ic name="checkCircle" size={22} /><div><b>{identity?.team_name || L("설치한 워크스페이스 확인 중", "Checking the installed workspace")}</b>
          <span>{identity?.bot_name || "CreMore"}{current.installation?.label ? ` · ${current.installation.label}` : ""}</span></div><span className="tag">{current.token_saved ? L("봇 설치 완료", "Bot installed") : L("설치 상태 확인 중", "Checking installation")}</span></div>
          <p className="meta">{L("봇 추가가 완료됐습니다. 실시간 DLP에서 진행 상태와 감시 범위를 확인하세요.", "The bot is installed. Open Live DLP to see progress and scope.")}</p>
          <div className="slack-install-actions"><button type="button" className="primary-btn" disabled={!current.token_saved || !identity} onClick={() => onManage("monitor")}>{L("감시 채널 선택하기", "Choose channels to monitor")} <Ic name="right" size={14} /></button>
            <button type="button" className="ghost-btn" disabled={!current.token_saved || !identity} onClick={() => onManage("alerts")}>{L("알림 받을 채널도 설정", "Also choose an alert destination")}</button></div>
        </CardBody></Card>}
    {!approving ? <button type="button" className="link-btn slack-onboarding-back" onClick={onBack}><Ic name="left" size={14} />{L("연동 목록으로 돌아가기", "Back to integrations")}</button> : null}
  </div>;
}

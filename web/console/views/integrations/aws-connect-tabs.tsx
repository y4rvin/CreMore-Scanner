"use client";

import { useId, useState, type ReactNode } from "react";
import { copyText } from "@/console/clipboard";
import { Ic } from "@/console/icons";
import { ErrorLine, SelectField } from "@/console/ui";
import { useL } from "@/console/use-language";

export type AwsRoleDeployment = {
  account_id: string;
  parameters: Record<string, string>;
  cloudformation_url?: string | null;
  manual?: { role_name: string; trust_policy: Record<string, unknown>; permission_policy: Record<string, unknown> };
  server_scan?: { parameters: Record<string, string>; commands?: string[] };
};

/** 같은 계정 역할의 빠른 생성·수동 정책·IaC 안내. 상태는 연결 창 안에서만 유지한다. */
export function AwsConnectTabs({ deployments, children }: { deployments: AwsRoleDeployment[]; children: ReactNode }) {
  const L = useL();
  const id = useId();
  const [tab, setTab] = useState("quick_create");
  const [account, setAccount] = useState("");
  const [copied, setCopied] = useState("");
  const [copyFailed, setCopyFailed] = useState(false);
  const selected = deployments.find(item => item.account_id === account) ?? deployments[0];
  const tabs = [["quick_create", L("빠른 생성", "Quick create")], ["manual", L("수동 JSON", "Manual JSON")], ["iac", "IaC"]];
  const copy = (key: string, value: string) => {
    setCopied(""); setCopyFailed(false);
    void copyText(value).then(() => {
      setCopied(key); window.setTimeout(() => setCopied(""), 1600);
    }, () => { setCopied(""); setCopyFailed(true); });
  };
  const copyButton = (key: string, value: string) => <button type="button" className="ghost-btn" onClick={() => copy(key, value)}>
    <Ic name={copied === key ? "checkCircle" : "copy"} size={15} />{copied === key ? L("복사 완료", "Copied") : L("복사", "Copy")}</button>;
  return <>
    <div className="tabs section-tabs" role="tablist" aria-label={L("AWS 연결 방법", "AWS connection method")}>
      {tabs.map(([key, title], index) => <button key={key} type="button" role="tab" id={`${id}-${key}`}
        aria-controls={`${id}-${key}-panel`} aria-selected={tab === key} tabIndex={tab === key ? 0 : -1}
        className={tab === key ? "tab active" : "tab"} onClick={() => setTab(key)} onKeyDown={event => {
          const next = event.key === "ArrowRight" ? (index + 1) % tabs.length : event.key === "ArrowLeft" ? (index + tabs.length - 1) % tabs.length
            : event.key === "Home" ? 0 : event.key === "End" ? tabs.length - 1 : -1;
          if (next < 0) return;
          event.preventDefault(); setTab(tabs[next][0]); document.getElementById(`${id}-${tabs[next][0]}`)?.focus();
        }}>{title}</button>)}
    </div>
    {/* 탭 안의 단추·글·칩 줄은 ig-section의 세로 쌓기 간격 하나로 띄운다 */}
    <div id={`${id}-${tab}-panel`} role="tabpanel" aria-labelledby={`${id}-${tab}`} className="ig-section">
      {copyFailed ? <ErrorLine>{L("복사하지 못했습니다. 직접 복사하세요.", "Could not copy. Copy it by hand.")}</ErrorLine> : null}
      {tab === "quick_create" ? deployments.some(item => item.cloudformation_url) ? deployments.map(item => <div className="ig-section ig-perms" key={item.account_id}>
        <b>{item.account_id}</b> <span className="cell-wrap">ExternalId <code>{item.parameters.ExternalId}</code></span>
        {copyButton(item.account_id, item.parameters.ExternalId)}
        {item.cloudformation_url ? <a className="ghost-btn" href={item.cloudformation_url} target="_blank" rel="noopener noreferrer">
          <Ic name="ext" size={15} />{L("CloudFormation에서 만들기", "Create in CloudFormation")}</a> : null}
      </div>) : deployments.length ? <div className="ig-section">
        <a className="ghost-btn" href="/api/backend/aws/onboarding/template" download="member-account-role.yaml">{L("템플릿 받기", "Download template")}</a>
        <ol><li>{L("받은 템플릿을 회사 S3 버킷에 올립니다.", "Upload the template to your S3 bucket.")}</li>
          <li>{L("그 주소를 설치 설정 AWS_ONBOARDING_TEMPLATE_URL에 넣고 다시 시작합니다.", "Put its URL in AWS_ONBOARDING_TEMPLATE_URL and restart.")}</li></ol>
      </div> : null : null}
      {tab === "manual" ? <>
        {deployments.length > 1 ? <SelectField label={L("계정", "Account")} value={selected?.account_id ?? ""}
          options={deployments.map(item => ({ id: item.account_id, label: item.account_id }))} onChange={setAccount} /> : null}
        {selected?.manual ? <>
          {([["trust_policy", L("신뢰 정책", "Trust policy")], ["permission_policy", L("권한 정책", "Permission policy")]] as const).map(([key, title]) =>
            <section className="ig-section" key={key}><h4>{title}</h4>{copyButton(key, JSON.stringify(selected.manual![key], null, 2))}
              <pre className="aws-set-code mono">{JSON.stringify(selected.manual![key], null, 2)}</pre></section>)}
          <div className="ig-perms">{L("역할 이름", "Role name")} <code>{selected.manual.role_name}</code>{copyButton("role", selected.manual.role_name)}</div>
        </> : null}
      </> : null}
      {tab === "iac" ? children : null}
    </div>
  </>;
}

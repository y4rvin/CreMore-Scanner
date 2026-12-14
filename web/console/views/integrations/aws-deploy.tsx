"use client";

/* AWS 수집 역할 배포: CreMore는 스택을 만들지 않고, 고객이 자기 로그인으로 만든다
 *
 * 바로 연결은 템플릿 본문과 매개변수를 담은 명령 하나(bash: AWS CloudShell·Linux·WSL, PowerShell: Windows)와
 * CloudShell 열기 링크다. 파일을 내려받지 않아도 된다. IaC를 쓰는 회사는 같은 권한의 Terraform 묶음을 받는다. 어느 길이든 마법사의 권한 확인으로 끝난다. */

import { useEffect, useState } from "react";

import { copyText } from "@/console/clipboard";
import { Ic } from "@/console/icons";
import { useL } from "@/console/use-language";

/** 역할 템플릿 경로 (cremore/controller/aws_onboarding_controller.py, member-account-role.yaml 그대로) */
const TEMPLATE_PATH = "/api/backend/aws/onboarding/template";
// 셸 명령이 템플릿을 임시 파일에 쓸 때의 끝 표시. 템플릿에 이 줄이 있으면 명령을 만들지 않는다
const BASH_END = "CREMORE_TEMPLATE";
const TEMPLATE_ARG = "--template-file member-account-role.yaml";

let template: Promise<string | null> | null = null;

/**
 * 역할 템플릿 본문 (한 번 읽어 화면이 함께 쓴다)
 *
 * @returns 템플릿 본문, 아직 읽는 중이거나 읽지 못했으면 null
 */
function useRoleTemplate(): string | null {
  const [body, setBody] = useState<string | null>(null);
  useEffect(() => {
    template ??= fetch(TEMPLATE_PATH, { cache: "no-store" }).then(response => response.ok ? response.text() : null, () => null)
      .then(text => { if (text === null) template = null; return text; });
    let live = true;
    void template.then(text => { if (live) setBody(text); });
    return () => { live = false; };
  }, []);
  return body;
}

/**
 * 템플릿 본문을 담은 한 번에 붙여 넣는 배포 명령: 임시 파일에 템플릿을 쓰고 그 파일로 배포 명령을 실행한 뒤 지운다
 *
 * @param shell bash(AWS CloudShell·Linux·WSL) 또는 powershell(Windows)
 * @param body 템플릿 본문
 * @param command cli_command가 만든 명령 (cremore/engine/aws/scanner_identity_engine.py, --template-file member-account-role.yaml)
 * @returns 명령, 템플릿이 끝 표시와 겹치면 null
 * @example inlineCommand("bash", "A: 1\n", "aws cloudformation deploy --template-file member-account-role.yaml")
 *   // 'f="$(mktemp)" && cat > "$f" <<\'CREMORE_TEMPLATE\'\nA: 1\nCREMORE_TEMPLATE\naws cloudformation deploy --template-file "$f"; rm -f "$f"'
 */
function inlineCommand(shell: "bash" | "powershell", body: string, command: string): string | null {
  const text = body.replace(/\r\n/g, "\n").replace(/\n+$/, "");
  const lines = text.split("\n");
  if (!command.includes(TEMPLATE_ARG) || lines.some(line => line === BASH_END || line.startsWith("'@"))) return null;
  if (shell === "bash") {
    return `f="$(mktemp)" && cat > "$f" <<'${BASH_END}'\n${text}\n${BASH_END}\n${command.replace(TEMPLATE_ARG, '--template-file "$f"')}; rm -f "$f"`;
  }
  // 작은따옴표 here-string은 $·`를 글자 그대로 둔다. WriteAllText는 BOM 없는 UTF-8로 쓴다
  return `$f = Join-Path ([IO.Path]::GetTempPath()) 'cremore-scanner.yaml'\n[IO.File]::WriteAllText($f, @'\n${text}\n'@)\n`
    + `${command.replace(TEMPLATE_ARG, "--template-file $f")}\nRemove-Item $f`;
}

/**
 * AWS CloudShell 주소 (상용 파티션만, 그 밖의 파티션은 null)
 *
 * @param partition AWS 파티션 (예: 'aws')
 * @param region 리전 (예: 'ap-northeast-2')
 * @returns CloudShell 주소, 상용 파티션이 아니거나 리전 형식이 틀리면 null
 * @example cloudShellUrl("aws", "ap-northeast-2") // "https://ap-northeast-2.console.aws.amazon.com/cloudshell/home?region=ap-northeast-2"
 */
function cloudShellUrl(partition: string, region: string): string | null {
  return partition === "aws" && /^[a-z]{2}(-[a-z]+)+-[0-9]$/.test(region)
    ? `https://${region}.console.aws.amazon.com/cloudshell/home?region=${region}` : null;
}

/**
 * 계정 하나의 역할 배포 버튼: bash·PowerShell 명령 복사, CloudShell 열기, Terraform 받기
 *
 * @param command cli_command가 만든 명령 (값 읽기 역할 매개변수까지 붙인 것)
 * @param params 스택 매개변수 (Terraform 묶음)
 * @param partition AWS 파티션 (CloudShell 링크)
 */
export function DeployCommands({ command, params, partition }: { command: string; params: Record<string, string>; partition: string }) {
  const L = useL();
  const body = useRoleTemplate();
  const [copied, setCopied] = useState("");
  const region = /--region (\S+)/.exec(command)?.[1] ?? "us-east-1";
  const shell = cloudShellUrl(partition, region);
  const copy = (key: string, text: string | null) => {
    if (text === null) return;
    void copyText(text).then(() => { setCopied(key); window.setTimeout(() => setCopied(""), 1600); }, () => undefined);
  };
  const button = (key: string, label: string, text: () => string | null, ready = true) =>
    <button key={key} type="button" className="ghost-btn" disabled={!ready} onClick={() => copy(key, text())}>
      <Ic name={copied === key ? "checkCircle" : "copy"} size={15} />{copied === key ? L("복사 완료", "Copied") : label}</button>;
  return <span className="ig-guide-acts">
    {button("bash", L("bash 명령 복사", "Copy bash command"), () => body && inlineCommand("bash", body, command), Boolean(body))}
    {button("powershell", L("PowerShell 명령 복사", "Copy PowerShell command"), () => body && inlineCommand("powershell", body, command), Boolean(body))}
    {shell ? <a className="ghost-btn" href={shell} target="_blank" rel="noopener noreferrer"><Ic name="ext" size={15} />{L("CloudShell 열기", "Open CloudShell")}</a> : null}
    <a className="ghost-btn" href={`/api/backend/aws/onboarding/terraform?${new URLSearchParams(params)}`} download="cremore-aws-terraform.zip">
      <Ic name="download" size={15} />{L("Terraform 받기", "Download Terraform")}</a>
  </span>;
}

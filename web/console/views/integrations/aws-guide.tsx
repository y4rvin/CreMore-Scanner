"use client";

/* 계정 역할 설정에 쓰는 CloudFormation 명령과 매개변수. */

import { reasonText, useApi } from "@/console/data";
import { Ic } from "@/console/icons";
import { useL } from "@/console/use-language";
import { DeployCommands } from "@/console/views/integrations/aws-deploy";

/* ---------- 계정마다 읽기 역할 하나 ---------- */

type Deployment = {
  account_id: string; cloudformation_url: string | null;
  deployment: { stack_name: string; region: string; parameters: Record<string, string>; cli_command: string };
};

/**
 * 계정 하나의 멤버 역할 배포: CloudFormation 빠른 생성 링크(AWS_ONBOARDING_TEMPLATE_URL이 있을 때), 템플릿을 담은
 * bash·PowerShell 명령, CloudShell 열기, Terraform 받기
 *
 * CloudFormation 링크는 스택을 만들기만 하므로 이미 배포한 스택을 갱신하려면 명령을 쓴다(cloudformation deploy는 만들기·갱신 모두).
 *
 * @param id AWS 계정 레코드 ID
 * @param update true면 갱신용이라 CloudFormation 링크를 보이지 않는다
 */
export function AccountRole({ id, update = false }: { id: string; update?: boolean }) {
  const L = useL();
  const view = useApi<Deployment>(`aws/accounts/${id}/onboarding`);
  if (view.error) return <div className="ig-guide-row"><span className="ig-sub">{reasonText(view.error, L)}</span></div>;
  if (!view.data) return <div className="ig-guide-row"><span className="spinner" aria-hidden="true" /></div>;
  const { account_id, deployment } = view.data;
  // 신뢰 주체 ARN이 계정이 속한 파티션을 알려 준다
  const trusted = deployment.parameters.CollectorBaseRoleArn || deployment.parameters.TrustedPrincipalArn || deployment.parameters.TrustedPrincipalPattern || "arn:aws";
  const partition = trusted.split(":")[1] || "aws";
  const cloudformation_url = view.data.cloudformation_url;
  return <div className="ig-guide-row">
    <span className="ig-guide-row-id"><b className="mono">{account_id}</b><span className="ig-sub">ExternalId <span className="mono">{deployment.parameters.ExternalId}</span></span>
      {cloudformation_url && !update ? <span className="ig-sub">{L("CloudFormation 링크는 스택을 처음 만들 때 씁니다. 이미 있는 스택은 명령으로 갱신합니다.", "The CloudFormation link creates the stack the first time; a stack already there is updated with a command.")}</span> : null}</span>
    {cloudformation_url && !update ? <span className="ig-guide-acts"><a className="ghost-btn" href={cloudformation_url} target="_blank" rel="noopener noreferrer"><Ic name="ext" size={15} />{L("CloudFormation에서 만들기", "Create in CloudFormation")}</a></span> : null}
    <DeployCommands command={deployment.cli_command} params={deployment.parameters} partition={partition} />
  </div>;
}

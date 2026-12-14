"use client";

/* CreMore가 쓰는 서버 AWS 신원
 *
 * CreMore가 직접 닿는 모든 AWS 연동은 이 신원을 거친다. AWS 연결을 확인하는 관리자가 이 신원을 승인하고,
 * 계정마다 둔 읽기 전용 역할은 이 신원만 믿는다. 수집 프로세스는 1분마다 자기 신원을 보고하고,
 * 격리 배포가 아닌 설치(identity_source=api)는 API 자신의 신원과도 비교한다.
 *
 * 마법사는 다른 SaaS·클라우드의 자격증명처럼 보인다: 인증 칸의 한 줄, "연결 확인" 아래의 결과, 설정 단계의 정책.
 * 따로 화면을 두지 않는다. */

import { useState } from "react";

import { copyText } from "@/console/clipboard";
import { send, useApi } from "@/console/data";
import { Ic } from "@/console/icons";
import { AWS_ROLES_ANYWHERE_FAILURES } from "@/console/labels";
import { useToast } from "@/console/layer";
import type { Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { Banner, Seg, SelectField, TextField } from "@/console/ui";
import { type Descriptor, label, onboardingText } from "@/console/views/integrations/model";

type Runtime = {
  state: string; kind?: string | null; account_id?: string | null; caller_arn?: string | null; principal_arn?: string | null;
  permission_set?: string | null; requires?: string | null; error_code?: string | null;
  credential_source?: string | null;
  renewal_health?: { state: string; certificate_expires_at?: string; error_code?: string } | null;
};
type Approved = {
  kind?: string | null; account_id?: string | null; principal_arn?: string | null; permission_set?: string | null;
  approved_by?: string | null; approved_at?: string | null;
};
type Diagnosis = { reason: string | null; workload?: string | null; requested_profile?: string | null; profiles?: string[] };
/** 서버 AWS 신원 응답(GET aws/scanner-identity): API·작업자 신원, 로그인이 없는 이유, 승인 정보와 보류 사유 */
type AwsIdentityView = {
  identity_source?: "api" | "collector";
  api: Runtime; worker: Runtime | null; sign_in: Diagnosis | null; worker_stale: boolean; same_identity: boolean;
  approvable: string | null; approved: Approved | null; hold: string | null; policy: unknown; permission_set_policy: unknown;
};

/** AWS 수집기 신원 API 경로 */
const IDENTITY_PATH = "aws/scanner-identity";

/**
 * AWS 신원 종류 이름
 *
 * @param kind 신원 종류(IAM_USER·IAM_ROLE·IDENTITY_CENTER·ROOT)
 * @param permissionSet IAM Identity Center 권한 세트 이름
 * @param L 언어 선택 함수
 * @returns 이름, 모르는 종류면 그대로
 */
function kindName(kind: string | null | undefined, permissionSet: string | null | undefined, L: Say) {
  if (kind === "IDENTITY_CENTER") return `IAM Identity Center · ${permissionSet ?? ""}`;
  return kind === "IAM_USER" ? L("IAM 사용자", "IAM user") : kind === "IAM_ROLE" ? L("IAM 역할", "IAM role")
    : kind === "ROOT" ? L("루트 사용자", "Root user") : kind ?? "";
}

/**
 * 승인에 더 필요한 입력
 *
 * @param view 서버 AWS 신원 응답
 * @returns 더 넣어야 할 값(예: "ROLE_ARN"), 없으면 null
 */
function approvalNeeds(view: AwsIdentityView) {
  return view.api.requires ?? null;
}

/**
 * 연결 확인 전에 신원을 먼저 승인해야 하는지
 *
 * 승인한 신원이 없거나 CreMore가 지금 승인한 것과 다른 신원으로 돌면 승인해야 한다.
 *
 * @param view 서버 AWS 신원 응답
 * @returns 승인이 필요하면 true
 */
function needsApproval(view: AwsIdentityView): boolean {
  return !view.approved || view.hold === "AWS_SCANNER_IDENTITY_CHANGED";
}

/**
 * 신원을 짧게: 종류와 계정, Roles Anywhere면 그 표시와 인증서 만료 예정
 *
 * @param view 서버 AWS 신원 응답
 * @param L 언어 선택 함수
 * @returns 신원 문구, 보일 신원이 없으면 null
 */
function identityText(view: AwsIdentityView, L: Say): string | null {
  const who = !needsApproval(view) ? view.approved : view.api.state === "READY" ? view.api : null;
  if (!who) return null;
  const renewal = view.api.renewal_health;
  const source = view.api.credential_source === "roles-anywhere" ? " · IAM Roles Anywhere" : "";
  const expiry = renewal?.state === "EXPIRING" ? L(` · 인증서 만료 예정: ${renewal.certificate_expires_at?.slice(0, 10) ?? ""}`,
    ` · Certificate expires: ${renewal.certificate_expires_at?.slice(0, 10) ?? ""}`) : "";
  return `${kindName(who.kind, who.permission_set, L)} · ${who.account_id ?? ""}${source}${expiry}`;
}

// 신원 승인·확인을 거절한 이유
const REFUSALS: Record<string, [string, string]> = {
  WORKER_IDENTITY_UNKNOWN: ["작업 서비스(worker)가 AWS 신원을 보고하지 않았습니다. 작업 서비스를 실행하면 1분 안에 보고합니다.", "The worker has not reported its AWS identity. A running worker reports it within a minute."],
  WORKER_IDENTITY_MISMATCH: ["API와 작업 서비스(worker)가 서로 다른 AWS 신원으로 실행 중입니다. 같은 로그인을 쓰도록 맞추세요.", "The API and the worker run as different AWS identities. Give them the same sign-in."],
  ROOT_CREDENTIALS_REFUSED: ["루트 사용자 자격증명은 쓸 수 없습니다. CreMore를 IAM 역할(EC2·ECS·EKS 역할, IAM Roles Anywhere)로 실행하세요.", "Root credentials are refused. Run CreMore as an IAM role (an EC2, ECS or EKS role, or IAM Roles Anywhere)."],
  UNSUPPORTED_IDENTITY: ["이 종류의 AWS 신원은 쓸 수 없습니다.", "This kind of AWS identity cannot be used."],
  ROLE_ARN_REQUIRED: ["이 신원이 쓰는 IAM 역할의 전체 ARN을 입력하세요.", "Enter the full ARN of the IAM role this identity uses."],
  IDENTITY_CENTER_REGION_REQUIRED: ["IAM Identity Center 리전을 입력하세요.", "Enter the IAM Identity Center Region."],
  NO_CREDENTIALS: ["CreMore에 AWS 로그인이 없습니다.", "CreMore has no AWS sign-in."],
  LOGIN_REQUIRED: ["CreMore의 AWS 로그인이 만료됐습니다.", "CreMore's AWS sign-in expired."],
  ERROR: ["CreMore의 AWS 신원을 확인하지 못했습니다.", "CreMore could not check its AWS identity."],
};

// 콘솔에서 시작한 AWS 로그인이 멈춘 이유


/**
 * 신원 승인·확인을 거절한 이유
 *
 * @param message 거절 메시지("CODE: 문장")
 * @param L 언어 선택 함수
 * @param source 신원을 보고하는 쪽, collector면 수집 프로세스 기준으로 안내한다
 * @returns 안내 문구, 표에도 온보딩 코드에도 없으면 onboardingText의 결과(null일 수 있다)
 */
function refusalText(message: string, L: Say, source?: AwsIdentityView["identity_source"]) {
  const code = message.split(/[\s:]/, 1)[0];
  if (source === "collector" && code === "WORKER_IDENTITY_UNKNOWN") return L(
    "수집 프로세스의 최신 AWS 신원 보고가 없습니다. 수집 프로세스가 실행 중인지 확인하세요.",
    "There is no recent AWS identity report from the collection process. Check that it is running.");
  if (source === "collector" && code === "WORKER_IDENTITY_MISMATCH") return L(
    "입력한 역할 또는 리전이 수집 프로세스의 신원 보고와 다릅니다. 수집 프로세스의 AWS 설정을 확인하세요.",
    "The supplied role or Region differs from the collection process's identity report. Check its AWS configuration.");
  const known = REFUSALS[code];
  if (known) return L(known[0], known[1]);
  if (code.startsWith("WORKER_")) return L("작업 서비스(worker)가 AWS에 로그인하지 못했습니다.", "The worker process cannot sign in to AWS.");
  return onboardingText(message, [], L);
}

/** 신원을 지금 쓸 수 없는 이유: 결과 줄, 할 일, 그 일을 하는 명령. signIn이면 명령 대신 여기서 IAM Identity Center에
 * 로그인할 수 있다. setup이면 실패가 아니라 아직 신원을 연결하지 않은 첫 상태라 안내로 보인다 */
type IdentityIssue = { text: string; fix?: string; code?: string; signIn?: boolean; setup?: boolean };

/** 콘솔 AWS 로그인(IAM Identity Center) API 경로 */

/** 로그인이 없는 이유(sign_in 진단)마다 고치는 법과 명령 */
function signInIssue(diagnosis: Diagnosis, L: Say, source?: AwsIdentityView["identity_source"]): IdentityIssue {
  const profile = diagnosis.requested_profile;
  switch (diagnosis.reason) {
    case "WORKLOAD_IDENTITY_UNAVAILABLE":
      return { text: L(`AWS 워크로드 신원을 쓸 수 없습니다 · ${diagnosis.workload ?? ""}`, `The AWS workload identity is unavailable · ${diagnosis.workload ?? ""}`),
        fix: source === "collector" ? L("수집 프로세스의 인스턴스 프로필·IMDSv2 접근 또는 ServiceAccount의 AWS 신뢰·토큰 마운트를 확인하세요.",
          "Check the collection process's instance profile and IMDSv2 access, or its ServiceAccount's AWS trust and token mounts.")
          : L("EC2는 인스턴스 프로필과 컨테이너의 IMDSv2 접근(컨테이너는 응답 홉 제한 2)을, EKS는 API·작업 서비스(worker) ServiceAccount의 IRSA 신뢰나 Pod Identity 연결과 토큰 마운트를 확인하세요.",
            "On EC2, check the instance profile and the container's IMDSv2 access (a container needs response hop limit 2). On EKS, check the ServiceAccounts' IRSA trust or Pod Identity association and token mounts.") };
    case "AWS_CONFIG_NOT_MOUNTED":
      // 새 연결은 서버 워크로드 신원만 받는다(require_server_workload). AWS CLI 로그인은 그 로그인으로 만든 연결을 이어 쓸 때만
      return { text: L("CreMore 서버에 AWS 신원이 없습니다", "The CreMore server has no AWS identity"),
        fix: L("새 연결은 서버 워크로드 IAM 역할만 받습니다: EC2 인스턴스 역할(EC2에서 처음 설치하면 설치 스크립트가 켬), ECS 작업 역할, EKS 서비스 계정 역할, 사내 서버·PC는 IAM Roles Anywhere. 서버 실행 위치에 맞는 신원을 연결하세요. 내 AWS CLI 로그인으로 이미 만든 연결을 이어 쓸 때만 AWS_CONFIG_DIR을 AWS CLI 디렉터리로 지정하고 스택을 다시 올립니다.",
          "New connections accept only a server workload IAM role: the EC2 instance role (the install script turns it on at first install on EC2), an ECS task role, an EKS service account role, or IAM Roles Anywhere on a company server or PC. Connect the identity for where the server runs. Point AWS_CONFIG_DIR at your AWS CLI directory and bring the stack up again only to keep using connections made with your own AWS CLI sign-in.") };
    case "AWS_CONFIG_UNREADABLE":
      return { text: L("AWS 디렉터리는 연결됐지만 읽지 못합니다", "The AWS directory is mounted but cannot be read"),
        fix: L("Linux에서는 컨테이너가 본인 계정으로 실행되도록 .env에 추가하고 스택을 다시 올리세요.", "On Linux, make the containers run as you in .env, then bring the stack up again."),
        code: `printf 'CREMORE_UID=%s\\nCREMORE_GID=%s\\n' "$(id -u)" "$(id -g)" >> .env\n\ndocker compose up -d` };
    case "PROFILE_NOT_IN_CONFIG":
      return { text: L(`AWS_PROFILE이 가리키는 프로필이 설정에 없습니다: ${profile ?? ""}`, `AWS_PROFILE names a profile that is not configured: ${profile ?? ""}`),
        fix: L(`CreMore가 볼 수 있는 프로필: ${diagnosis.profiles?.length ? diagnosis.profiles.join(", ") : "없음"}. .env의 AWS_PROFILE을 고친 뒤 스택을 다시 올리세요.`,
          `Profiles CreMore can see: ${diagnosis.profiles?.length ? diagnosis.profiles.join(", ") : "none"}. Correct AWS_PROFILE in .env, then bring the stack up again.`) };
    case "NO_CACHED_SIGN_IN":
    case "SIGN_IN_EXPIRED":
      return { text: L("AWS 로그인이 없습니다", "There is no AWS sign-in"),
        fix: L("여기서 IAM Identity Center에 로그인하거나, CreMore를 실행하는 컴퓨터에서 명령으로 로그인하세요. 재시작하지 않아도 반영됩니다.",
          "Sign in to IAM Identity Center here, or with the command on the computer running CreMore. It is picked up without a restart."),
        // 장치 코드는 그 컴퓨터에 브라우저가 없어도 된다(기본 로그인은 그 컴퓨터에서 브라우저를 연다)
        code: profile ? `aws sso login --use-device-code --profile ${profile}` : "aws sso login --use-device-code", signIn: true };
    default:
      return { text: L("CreMore가 쓸 수 있는 AWS 로그인이 없습니다", "CreMore has no usable AWS sign-in"),
        fix: source === "collector" ? L("수집 프로세스의 로그에서 원인을 확인하세요.", "Check the collection process's logs for the cause.")
          : L("API 컨테이너 로그에서 원인을 확인하세요.", "Check the API container's logs for the cause.") };
  }
}

/**
 * 신원을 지금 쓰거나 승인하지 못하게 막는 것
 *
 * 콘솔에서 AWS에 로그인하는 길은 없다. 한 사람이 아니라 서버로 AWS에 닿기 때문이다.
 *
 * @param view 서버 AWS 신원 응답
 * @param L 언어 선택 함수
 * @param approving true면 승인에 필요한 것(API·작업자 신원 준비, 같은 신원)도 따진다
 * @returns 막는 이유, 없으면 null
 */
function identityIssue(view: AwsIdentityView, L: Say, approving: boolean): IdentityIssue | null {
  const renewal = [view.api.renewal_health, view.worker_stale ? null : view.worker?.renewal_health].find(item => item?.state === "ERROR");
  if (renewal) {
    // 실패 코드를 알면 그 까닭·할 일(설치 진단과 같은 공용 표)
    const known = AWS_ROLES_ANYWHERE_FAILURES[renewal.error_code ?? ""];
    return { text: L("Roles Anywhere 서버 인증 설정을 확인해야 합니다.", "The Roles Anywhere server identity needs attention."),
      fix: known ? L(...known) : L("서버 관리자에게 인증서·개인키·파일 권한·도우미 해시와 AWS 신뢰·네트워크를 확인하도록 요청하세요. 복구 후 다시 확인하면 반영됩니다.",
        "Ask the server administrator to check the certificate, key, file permissions, helper hash, AWS trust and network. Check again after recovery.") };
  }
  if ((view.api.state === "NO_CREDENTIALS"
    || ["AWS_CONFIG_NOT_MOUNTED", "NO_CACHED_SIGN_IN", "PROFILE_NOT_IN_CONFIG"].includes(view.sign_in?.reason ?? ""))) {
    // 새 설치의 평범한 첫 상태: 실패가 아니다. 글은 패널의 IdentitySetup 머리, 할 일은 그 단계
    return { text: L("CreMore 서버의 AWS 신원 설정", "Connect an AWS identity to the CreMore server"), setup: true };
  }
  const issue = issueOf(view, L, approving);
  if (!issue?.signIn) return issue;
  return { text: issue.text,
    fix: L("여기서 AWS에 로그인하지 않습니다. 사람의 로그인 대신 서버 역할(EC2·ECS·EKS)이나 IAM Roles Anywhere 서버 신원으로 연결하세요.",
      "CreMore does not sign in to AWS from here. Instead of a person's sign-in, connect it as the server: an EC2, ECS or EKS role, or an IAM Roles Anywhere server identity.") };
}

/** 로그인 진단, 로그인 만료 보류, 승인 중이면 API·작업자 신원 상태 순으로 막는 이유를 찾음 */
function issueOf(view: AwsIdentityView, L: Say, approving: boolean): IdentityIssue | null {
  if (view.sign_in) return signInIssue(view.sign_in, L, view.identity_source);
  if (view.hold === "AWS_LOGIN_REQUIRED") return { text: L("AWS 로그인이 만료됐습니다", "The AWS sign-in expired"),
    fix: L("여기서 다시 로그인하거나, CreMore를 실행하는 컴퓨터에서 명령으로 로그인하세요. 멈춘 AWS 수집은 1분 안에 이어집니다.",
      "Sign in again here, or with the command on the computer running CreMore. Paused AWS collection resumes within a minute."),
    code: "aws sso login --use-device-code", signIn: true };
  if (!approving) return null;
  if (view.api.state !== "READY") return { text: refusalText(view.api.error_code ?? view.api.state, L, view.identity_source) ?? view.api.state };
  if (view.approvable && !view.api.requires) return { text: refusalText(view.approvable, L, view.identity_source) ?? view.approvable };
  const worker = view.worker_stale ? null : view.worker;
  if (!worker) return { text: refusalText("WORKER_IDENTITY_UNKNOWN", L, view.identity_source) ?? "" };
  if (worker.state !== "READY") return { text: refusalText("WORKER_" + worker.state, L, view.identity_source) ?? worker.state };
  if (!view.same_identity) return { text: refusalText("WORKER_IDENTITY_MISMATCH", L, view.identity_source) ?? "" };
  return null;
}

/* ---------- 마법사의 신원 칸 ---------- */


/**
 * 서버 AWS 신원 읽기와 승인 입력(역할 ARN·IAM Identity Center 리전)
 *
 * @param fetch true면 신원을 읽는다
 * @returns 읽은 신원(identity), 승인 입력과 그 바꾸기, 지금 상태(gate), 승인하기(approve), 승인 거절 문구(refused)
 */
export function useServerIdentity(fetch: boolean) {
  const identity = useApi<AwsIdentityView>(fetch ? IDENTITY_PATH : null, { every: 0 });
  const [roleArn, setRoleArn] = useState("");
  const [ssoRegion, setSsoRegion] = useState("");
  /** on이면 신원 칸의 상태: 보일 신원, 승인할지, 더 넣을 값, 막는 이유, 인증을 막는지 */
  const gate = (on: boolean, L: Say) => {
    const view = on ? identity.data ?? null : null;
    const approving = Boolean(view && needsApproval(view));
    const needs = view && approving ? approvalNeeds(view) : null;
    const issue = view ? identityIssue(view, L, approving) : null;
    const inputMissing = (needs === "ROLE_ARN" && !roleArn.trim()) || (needs === "IDENTITY_CENTER_REGION" && !ssoRegion.trim());
    return { view, approving, needs, issue, blocked: on && (!view || Boolean(issue) || inputMissing) };
  };
  const approve = async () => identity.replace(await send<AwsIdentityView>(IDENTITY_PATH, "PUT", {
    confirm: true, ...(roleArn.trim() ? { role_arn: roleArn.trim() } : {}), ...(ssoRegion.trim() ? { sso_region: ssoRegion.trim() } : {}) }));
  const refused = (reason: unknown, L: Say) => refusalText(reason instanceof Error ? reason.message : "", L, identity.data?.identity_source);
  // 다시 확인: API 신원을 새로 보고 작업자도 곧바로 다시 보고하게 한다(서버가 그 보고를 잠시 기다린다). 실패하면 지금 값을 다시 읽는다
  const [refreshing, setRefreshing] = useState(false);
  const refresh = () => {
    setRefreshing(true);
    return send<AwsIdentityView>(`${IDENTITY_PATH}/refresh`, "POST").then(identity.replace, () => identity.reload()).finally(() => setRefreshing(false));
  };
  return { identity, roleArn, setRoleArn, ssoRegion, setSsoRegion, gate, approve, refused, refresh, refreshing };
}
type ServerIdentity = ReturnType<typeof useServerIdentity>;
type Gate = ReturnType<ServerIdentity["gate"]>;

/**
 * 승인에 더 필요한 값: 역할 ARN(고급) 또는 IAM Identity Center 리전
 *
 * @param d AWS 설명(리전 선택지)
 * @param server 서버 신원
 * @param needs 더 넣을 값
 */
function AwsIdentityInputs({ d, server, needs }: { d: Descriptor; server: ServerIdentity; needs: Gate["needs"] }) {
  const L = useL();
  const regions = (d.purposes.inventory?.plan?.find(field => field.name === "inventory_regions")?.options ?? []).map(option => ({ id: option.id, label: label(option, L) }));
  return <>
    {needs === "ROLE_ARN" ? <TextField label={L("이 신원이 쓰는 IAM 역할 ARN(경로 포함)", "IAM role ARN this identity uses (with its path)")}
        hint={L("역할 경로를 읽지 못해 승인하려면 이 값이 필요합니다. 역할에 iam:GetRole을 주면 직접 넣지 않아도 됩니다.",
          "The role path could not be read, so approval needs this value. Grant the role iam:GetRole to skip it.")}
        value={server.roleArn} onChange={server.setRoleArn} placeholder="arn:aws:iam::111111111111:role/path/RoleName" /> : null}
    {needs === "IDENTITY_CENTER_REGION" ? <SelectField label={L("IAM Identity Center 리전", "IAM Identity Center Region")}
      value={server.ssoRegion} onChange={server.setSsoRegion} options={[{ id: "", label: L("리전을 선택하세요", "Select a region") }, ...regions]} /> : null}
  </>;
}

/** 신원 연결 단계 하나: 제목, 콘솔 경로(공식 콘솔 주소면 열기), 복사할 명령(OS 이름표), 서버가 준 정책 복사, 신뢰 정책 복사, 덧붙임 */
type IdentityStep = { text: string; paths?: { label?: string; path: string; open?: string }[]; commands?: { label?: string; text: string }[];
  policy?: boolean; trust?: string; note?: string };
/** 갈래(또는 갈래 안의 작은 꼬리표) 하나: 단계와 덧붙임 */
type IdentityWay = { id: string; label: string; steps: IdentityStep[]; note?: string };
// AWS 공식 문서가 주는 콘솔 고정 주소(IAM·EC2·ECS 사용 설명서의 콘솔 절차 첫 줄)
const IAM_CONSOLE = "https://console.aws.amazon.com/iam/";
const EC2_CONSOLE = "https://console.aws.amazon.com/ec2/";
const ECS_CONSOLE = "https://console.aws.amazon.com/ecs/v2";
// 서버가 알아챈 실행 환경(sign_in.workload)마다 처음 고를 갈래와 그 안의 꼬리표. 모르면 첫 갈래. IRSA(웹 신원 토큰 파일)는 EKS
const WORKLOAD_WAY: Record<string, [string, string?]> = { EC2_INSTANCE_ROLE: ["ec2"], CONTAINER_ROLE: ["container"], IRSA: ["container", "eks"] };
// EKS: 차트 기본 이름(관리 네임스페이스 cremore, api·worker 서비스 계정 cremore-server)
const EKS_ACCOUNT = "system:serviceaccount:cremore:cremore-server";
const EKS_TRUST = JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Allow",
  Principal: { Federated: "arn:aws:iam::<account-id>:oidc-provider/<oidc-provider>" }, Action: "sts:AssumeRoleWithWebIdentity",
  Condition: { StringEquals: { "<oidc-provider>:aud": "sts.amazonaws.com", "<oidc-provider>:sub": EKS_ACCOUNT } } }] }, null, 2);
// 사내 서버의 서버 신원 설치 명령: 설치 폴더에서(docs/onboarding/server-identity.md의 1·4·5·7)
const SETUP = "docker compose -f deploy/compose/setup.yml run --rm setup cremore-setup /project --identity";
const HELPER_URL = "https://rolesanywhere.amazonaws.com/releases/1.8.6/X86_64/Linux/Amzn2023/aws_signing_helper";

/**
 * 갈래마다 담당자가 따라 하는 단계. 콘솔 경로·화면 이름은 AWS 공식 문서 그대로:
 * 역할 만들기 https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_create_for-service.html ,
 * 인라인 정책 https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_manage-attach-detach.html ,
 * 인스턴스에 붙이기 https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/attach-iam-role.html ,
 * hop 제한 https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-IMDS-existing-instances.html#modify-PUT-response-hop-limit ,
 * ECS 작업 역할 https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task-iam-roles.html ,
 * 작업 정의 새 revision https://docs.aws.amazon.com/AmazonECS/latest/developerguide/update-task-definition-console-v2.html ,
 * 서비스 갱신 https://docs.aws.amazon.com/AmazonECS/latest/developerguide/update-service-console-v2.html ,
 * EKS OIDC 공급자 https://docs.aws.amazon.com/eks/latest/userguide/enable-iam-roles-for-service-accounts.html ,
 * IRSA 역할 https://docs.aws.amazon.com/eks/latest/userguide/associate-service-account-role.html ,
 * Pod Identity 연결 https://docs.aws.amazon.com/eks/latest/userguide/pod-id-association.html
 * EKS 단계는 실제 EKS(IRSA·Pod Identity)에서 이 순서로 확인했다.
 */
function identityWays(L: Say): (IdentityWay & { parts?: IdentityWay[] })[] {
  const policy: IdentityStep = { text: L("역할에 권한 넣기", "Add the permission to the role"), policy: true,
    paths: [{ path: L("IAM 콘솔 › Roles › 만든 역할 › Permissions › Add permissions › Create inline policy › JSON",
      "IAM console › Roles › the role › Permissions › Add permissions › Create inline policy › JSON"), open: IAM_CONSOLE }] };
  return [
    { id: "ec2", label: "EC2", steps: [
      { text: L("IAM 역할 만들기", "Create an IAM role"),
        paths: [{ path: L("IAM 콘솔 › Roles › Create role › AWS service › EC2", "IAM console › Roles › Create role › AWS service › EC2"), open: IAM_CONSOLE }] },
      policy,
      { text: L("인스턴스에 역할 붙이기", "Attach the role to the instance"),
        paths: [{ path: L("EC2 콘솔 › Instances › CreMore 인스턴스 › Actions › Security › Modify IAM role › Update IAM role",
          "EC2 console › Instances › the CreMore instance › Actions › Security › Modify IAM role › Update IAM role"), open: EC2_CONSOLE }] },
      { text: L("컨테이너가 인스턴스 메타데이터를 읽게 하기", "Let containers read instance metadata"),
        commands: [{ text: "aws ec2 modify-instance-metadata-options --instance-id <ID> --http-put-response-hop-limit 2 --http-endpoint enabled" }],
        note: L(".env의 AWS_EC2_METADATA_DISABLED=false — EC2에서 처음 설치하면 설치 스크립트가 적습니다",
          ".env AWS_EC2_METADATA_DISABLED=false — the install script writes it on a first install on EC2") },
    ] },
    { id: "container", label: "ECS·EKS", steps: [], parts: [
      { id: "ecs", label: "ECS", steps: [
        { text: L("작업 역할 만들기", "Create a task role"), paths: [{ path: L("IAM 콘솔 › Roles › Create role › AWS service › Elastic Container Service › Elastic Container Service Task",
          "IAM console › Roles › Create role › AWS service › Elastic Container Service › Elastic Container Service Task"), open: IAM_CONSOLE }] },
        policy,
        { text: L("API·작업 서비스(worker) 작업 정의에 넣기", "Set it on the API and worker task definitions"),
          paths: [{ path: L("ECS 콘솔 › Task definitions › 작업 정의 › Create new revision › Task role",
            "ECS console › Task definitions › the task definition › Create new revision › Task role"), open: ECS_CONSOLE }],
          note: L("API와 작업 서비스(worker) 둘 다 같은 역할", "The same role on both the API and the worker") },
        { text: L("서비스에 새 revision 배포", "Deploy the new revision"),
          paths: [{ path: L("ECS 콘솔 › Clusters › 클러스터 › Services › 서비스 › Update › Task definition · Force new deployment",
            "ECS console › Clusters › the cluster › Services › the service › Update › Task definition · Force new deployment"), open: ECS_CONSOLE }],
          note: L("API와 작업 서비스(worker) 둘 다", "Both the API and worker services") },
      ] },
      { id: "eks", label: "EKS", steps: [
        { text: L("클러스터 OIDC 공급자 연결", "Connect the cluster's OIDC provider"),
          commands: [{ text: "eksctl utils associate-iam-oidc-provider --cluster <cluster> --approve" }],
          paths: [{ path: L("또는 IAM 콘솔 › Identity providers › Add provider › OpenID Connect · Audience sts.amazonaws.com",
            "Or IAM console › Identity providers › Add provider › OpenID Connect · Audience sts.amazonaws.com"), open: IAM_CONSOLE }],
          note: L("OIDC 공급자 URL은 EKS 콘솔 › Clusters › 클러스터의 OpenID Connect provider URL · 이미 있으면 건너뜁니다",
            "The provider URL is the cluster's OpenID Connect provider URL in the EKS console · Skip if it already exists") },
        { text: L("역할 만들기 (신뢰: CreMore 서비스 계정)", "Create a role (trust: the CreMore service account)"), trust: EKS_TRUST,
          paths: [{ path: L("IAM 콘솔 › Roles › Create role › Custom trust policy", "IAM console › Roles › Create role › Custom trust policy"), open: IAM_CONSOLE }],
          note: L(`<account-id>·<oidc-provider>(oidc.eks.<리전>.amazonaws.com/id/<ID>)를 바꿉니다 · ${EKS_ACCOUNT}`,
            `Replace <account-id> and <oidc-provider> (oidc.eks.<region>.amazonaws.com/id/<ID>) · ${EKS_ACCOUNT}`) },
        policy,
        { text: L("차트에 역할 넣기", "Put the role in the chart"),
          commands: [{ text: "helm upgrade cremore deploy/helm/cremore -n cremore --reuse-values --set-string 'management.serviceAccount.annotations.eks\\.amazonaws\\.com/role-arn=arn:aws:iam::<account-id>:role/<role>'" }] },
        { text: L("API·작업 서비스(worker) 다시 시작", "Restart the API and worker"),
          commands: [{ text: "kubectl -n cremore rollout restart deployment/api deployment/worker" }] },
      ], note: L("Pod Identity: 1·2·4 대신 신뢰 pods.eks.amazonaws.com 역할을 EKS 콘솔 › Clusters › 클러스터 › Access › Pod Identity › Create에서 cremore / cremore-server에 연결하고 Disable session tags를 고릅니다(세션 태그가 있으면 계정 역할 넘겨받기가 sts:TagSession으로 거절됩니다).",
        "Pod Identity: instead of 1, 2 and 4, link a role trusting pods.eks.amazonaws.com to cremore / cremore-server in EKS console › Clusters › the cluster › Access › Pod Identity › Create, with Disable session tags selected (with session tags, assuming the account roles is refused on sts:TagSession).") },
    ] },
    { id: "onprem", label: L("사내 서버·PC", "Company server or PC"), steps: [
      { text: L("키와 CSR 만들기", "Make the key and CSR"),
        commands: [{ text: `${SETUP} request --domain <domain> --region <region> --organization-id <organization-id>` }], note: "secrets/identity/collector.csr" },
      { text: L("CSR 서명 (회사 PKI 팀)", "Sign the CSR (company PKI team)"), note: "secrets/identity/collector.crt · secrets/identity/ca-bundle.pem" },
      { text: L("보안 계정 스택 배포 (AWS 관리자)", "Deploy the security account stack (AWS administrator)"),
        note: L("1이 보여 준 명령 두 개 → secrets/identity/stack-outputs.json", "The two commands step 1 shows → secrets/identity/stack-outputs.json") },
      { text: L("서명 도우미 받기", "Download the signing helper"), commands: [
        { label: "Linux·macOS", text: `curl -fsSLo secrets/identity/aws_signing_helper ${HELPER_URL}` },
        { label: "Windows", text: `curl.exe -fsSLo secrets/identity/aws_signing_helper ${HELPER_URL}` }],
        note: L("Aarch64 서버는 1이 보여 준 주소", "On Aarch64, use the address step 1 shows") },
      { text: L("설치", "Install"), commands: [{ text: `${SETUP} install` }], note: "secrets/identity/collector · .env" },
      { text: L("시작하고 점검", "Start and check"), commands: [{ text: "docker compose up -d" },
        { label: "Linux·macOS", text: "sh ./install.sh --check" },
        { label: "Windows", text: "powershell -ExecutionPolicy Bypass -File .\\install.ps1 -Check" }], note: "AWS_COLLECTOR_SESSION_READY" },
    ] },
  ];
}

/**
 * 아직 신원이 없을 때: CreMore가 도는 곳(갈래)마다 따라 하면 끝나는 번호 단계. 연결 창의 다른 할 일과 같은 모양(번호·제목·내용)
 *
 * @param view 서버 AWS 신원 응답(처음 고를 갈래, 복사할 정책)
 * @param title 머리 글
 */
function IdentitySetup({ view, title }: { view: AwsIdentityView; title: string }) {
  const L = useL();
  const toast = useToast();
  const ways = identityWays(L);
  const [first, firstPart] = WORKLOAD_WAY[view.sign_in?.workload ?? ""] ?? [ways[0].id];
  const [wayId, setWayId] = useState(first);
  const [partId, setPartId] = useState(firstPart ?? "");
  const outer = ways.find(item => item.id === wayId) ?? ways[0];
  // ECS·EKS처럼 한 갈래가 둘을 묶으면 그 안의 작은 꼬리표(처음은 첫 꼬리표)
  const way = outer.parts?.find(item => item.id === partId) ?? outer.parts?.[0] ?? outer;
  const copy = (text: string) => void copyText(text).then(() => toast(L("복사했습니다", "Copied")), () => toast(L("복사하지 못했습니다", "Could not copy"), "bad"));
  const copyButton = (text: string, name: string) => <button type="button" className="link-btn" onClick={() => copy(text)}><Ic name="copy" size={14} />{name}</button>;
  const policy = view.policy ? JSON.stringify(view.policy, null, 2) : "";
  return <div className="ig-todo aws-identity-guide">
    <div className="aws-guide-head">
      <b>{title}</b>
      <span className="num">{L(`${way.steps.length}단계`, `${way.steps.length} steps`)}</span>
    </div>
    <div className="aws-choice">
      <b>{L("CreMore 실행 위치", "Where CreMore runs")}</b>
      <Seg className="setting-options" label={L("CreMore 실행 위치", "Where CreMore runs")} value={outer.id}
        onChange={setWayId} options={ways.map(item => ({ id: item.id, label: item.label }))} />
    </div>
    {outer.parts ? <div className="aws-choice">
      <b>{L("컨테이너 서비스", "Container service")}</b>
      <Seg className="setting-options" label={L("컨테이너 서비스", "Container service")} value={way.id} onChange={setPartId}
        options={outer.parts.map(item => ({ id: item.id, label: item.label }))} />
    </div> : null}
    <ol key={way.id}>{way.steps.map((step, index) => <li key={step.text}>
      <span className="ig-todo-n" aria-hidden="true">{index + 1}</span>
      <b>{step.text}</b>
      <div className="ig-todo-body">
        {step.paths?.map(item => <div key={item.path} className="ig-todo-at">
          <span>{item.label ? <small className="ig-todo-tag">{item.label}</small> : null}{item.path}</span>
          {item.open ? <a className="link-btn" href={item.open} target="_blank" rel="noopener noreferrer"><Ic name="ext" size={14} />{L("열기", "Open")}</a> : null}
        </div>)}
        {step.commands?.length ? <details className="aws-guide-commands">
          <summary>{L("명령어 보기", "View commands")}</summary>
          {step.commands.map(item => <div key={item.text} className="aws-guide-command">
            {item.label ? <small className="ig-todo-tag">{item.label}</small> : null}
            <code className="mono cell-wrap">{item.text}</code>
            {copyButton(item.text, L("복사", "Copy"))}
          </div>)}
          {step.note ? <small className="ig-todo-note">{step.note}</small> : null}
        </details> : null}
        {step.policy && policy ? copyButton(policy, L("정책 복사", "Copy policy")) : null}
        {step.trust ? copyButton(step.trust, L("신뢰 정책 복사", "Copy trust policy")) : null}
        {!step.commands?.length && step.note ? <small className="ig-todo-note">{step.note}</small> : null}
      </div>
    </li>)}</ol>
    {way.note ? <small className="subtle">{way.note}</small> : null}
  </div>;
}

/**
 * 인증 먼저 마법사의 신원 칸: 지금 신원, 승인 입력, 막는 이유, 다시 확인
 *
 * @param errorText 신원을 읽지 못한 이유, 읽었으면 null
 * @param onRefresh 다시 확인을 누르면 부른다
 */
export function AwsIdentityPanel({ d, server, gate, errorText, onRefresh }: {
  d: Descriptor; server: ServerIdentity; gate: Gate; errorText: string | null; onRefresh: () => void;
}) {
  const L = useL();
  const { view, approving, issue } = gate;
  const shown = approving ? view?.api : view?.approved;
  return <div className="ig-section">
    {server.identity.loading || server.refreshing ? <p role="status" className="ig-hint">{L("서버의 AWS 신원을 확인하고 있습니다…", "Checking the server's AWS identity…")}</p> : null}
    {view && identityText(view, L) ? <>
      <p className="ig-hint">{identityText(view, L)}</p>
      <p className="ig-hint cell-wrap">{shown?.principal_arn ?? (approving ? view.api.caller_arn : null)}</p>
      {approving ? <p className="ig-hint">{L("아래 버튼을 누르면 이 설치가 AWS 수집에 사용할 신원을 승인합니다.", "The button below approves this identity for this installation's AWS collection.")}</p> : null}
    </> : null}
    <AwsIdentityInputs d={d} server={server} needs={gate.needs} />
    {errorText !== null ? <Banner tone="bad" icon="alert">{errorText}</Banner> : null}
    {issue?.setup && view ? <IdentitySetup view={view} title={issue.text} />
      : issue ? <Banner tone="bad" icon="alert">{issue.text}{issue.fix ? <p>{issue.fix}</p> : null}</Banner> : null}
    <button type="button" className="ghost-btn aws-identity-refresh" disabled={server.identity.loading || server.refreshing} onClick={onRefresh}>
      <Ic name="refresh" size={15} />{L("AWS 신원 다시 확인", "Refresh AWS identity")}
    </button>
  </div>;
}

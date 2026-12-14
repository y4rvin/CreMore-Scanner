import type { ScopeResource, ScopeSelection } from "@/lib/scan-scope";
/* 서비스별 설정 화면과 연동 현황 행을 연결한다. */

import type { ComponentType } from "react";

import type { IconName } from "@/console/icons";
import type { CredentialRecord } from "@/console/records";
import type { ViewProps } from "@/console/shell";
import type { Say } from "@/console/text";
import type { Health, ProviderConnection } from "@/console/connection-model";
import { ENTERPRISE_ENTRY, enterpriseReady, GitHubEnterpriseModal } from "@/console/views/integrations/github-enterprise";
import { githubAppSetup, githubAuditFeatures, githubCredentialSteps, githubInventoryResult, githubOrganizations } from "@/console/views/integrations/github-row";
import { approvalLink, contextForWay } from "@/console/views/integrations/github-sso";
import { GitLabOAuthConnect, gitlabOAuthResume } from "@/console/views/integrations/gitlab-oauth";
import type { CollectionEntry, Descriptor, FieldSpec, Values } from "@/console/views/integrations/model";
import { SLACK_SERVICE } from "@/console/views/integrations/slack-service";
import { SvnSetupHelp, SvnSignIn } from "@/console/views/integrations/svn-help";
import { SVN_HOOK_SETTING } from "@/console/views/integrations/svn-hook";
import { fillFromAddress, learn, shown, prepareSignIn, signInMessage } from "@/console/views/integrations/svn-rules";
import { TeamsPreparation } from "@/console/views/integrations/teams-setup";

import { AwsRolePreparation, AwsRoleSettings, GcpCertificatePreparation } from "@/console/views/integrations/cloud-role-settings";

/** 한 SaaS·클라우드의 연동 화면·마법사 칸·계산 */
type ProviderParts = {
  Preparation?: typeof AwsRolePreparation;
  preparationPlan?: (existing?: ProviderConnection) => Values;
  SettingsLink?: (L: Say) => string;
  /** 이 창이 아니라 그 서비스의 설정 화면(SettingsLink)에서 켜는 기능: 고르면 그 화면으로 보낸다 */
  serviceFeatures?: readonly string[];
  /** 저장할 때 고른 리소스의 기본 검사 범위(리소스 유형과 그 카탈로그 항목) */
  defaultScope?: (kind: string | undefined, resource?: ScopeResource) => Partial<ScopeSelection>;
  /** 자격 칸 아래에 접어 두는 준비 도움말(예: 읽기 전용 계정 만들기) */
  SetupHelp?: ComponentType;
  /** 다른 화면(SaaS 쪽 만들기·승인)을 다녀온 연결 설정 세션 이어 가기(resume·consume), 맥락 칸 바꾸기, App 만들기 시작 */
  appSetup?: Pick<typeof githubAppSetup, "resume" | "consume"> & Partial<Pick<typeof githubAppSetup, "context" | "start">>;
  /** 같은 자격 칸을 고르는 인증 방식(GitLab 토큰·OAuth 앱): 방식마다 보일 칸, 승인 창으로 연결하는 방식과 그 칸 */
  authChoice?: { methods: { id: string; label: (L: Say) => string; fields: string[] }[];
    connect: { method: string; Panel: typeof GitLabOAuthConnect } };
  /** 연결 확인 단계: 답 코드로 알아챈 것(learn), 그것과 맥락 값으로 보일 자격 칸(shown), 자격 칸 아래의 확인 칸(Panel — 숨은 맥락 칸을
   * 연결 확인이 물을 때만 보인다), 맥락 칸을 바꿀 때 채울 자격 칸(fill), 보낼 맥락·자격(prepare — 문자열이면 보내지 않고 그 한 줄을 보인다) */
  signIn?: {
    learn: (code: string, learned: Record<string, string>) => Record<string, string>;
    shown: (field: FieldSpec, context: Values, learned: Record<string, string>) => boolean;
    Panel: ComponentType<SignInProps>;
    fill?: (next: Values, before: Values, credential: Record<string, string>) => Record<string, string> | undefined;
    prepare?: (context: Values, credential: Record<string, string>, L: Say) => { context: Values; credential: Record<string, string> } | string;
    message?: (code: string, context: Values, L: Say) => string | null;
  };
  /** 연동 대상 옆에 붙이는 짧은 표시(예: 암호화되지 않은 연결) */
  targetNote?: (target: Record<string, unknown>, L: Say) => string | undefined;
  /** 저장된 연결이 용도 밖에서 켠 기능(계획의 선택 — 값이 없으면 서술자 계획 칸의 기본값) */
  existingFeatures?: (connection: ProviderConnection, descriptor?: Descriptor) => readonly string[];
  /** 용도는 있어도 저장된 계획이 끈 기능(GitLab 감사 로그만 켠 연결의 발급 목록) — 기능 창이 체크하지 않는다 */
  offFeatures?: (connection: ProviderConnection, descriptor?: Descriptor) => readonly string[];
  /** 연동 현황 줄의 기능 배지 이름을 그 연결의 계획에 맞게(base = 용도 이름 — GitLab 감사 로그를 켠 연결은 "… · 감사 로그", 감사만이면
   * "감사 로그"). 없으면 용도 이름 */
  capLabel?: (connection: ProviderConnection, purpose: string, L: Say, base: string, descriptor?: Descriptor) => string | undefined;
  showPlanField?: (name: string, features: readonly string[]) => boolean;
  ExistingSettings?: typeof AwsRoleSettings;
  credentialRequirement?: (slot: string, permissions: { id: string; conditional: boolean }[], L: Say, existing?: boolean) => string | undefined;
  /** 자격 칸의 제목, 그 서비스에서 할 일(차례대로 — "permissions"는 단계가 고르지 않은 권한 줄이 들어갈 자리, 없으면 끝), 다 한 뒤 한 줄.
   * ways는 할 일을 고르는 갈래(첫 갈래가 기본, 고른 갈래의 단계와 맨 아래 한 줄만 보인다) */
  credentialSteps?: Record<string, (L: Say, edition: string, context: Values, chosen: SetupChoice) => {
    title: string; steps?: (SetupStep | "permissions")[]; paste?: string; ways?: SetupWay[]; waysLabel?: string; fields?: string[];
    createApp?: { label: string; field: string; required: string[] };
  }>;
  /** 저장된 연결 창의 자격 칸 제목·한 줄(서버 계약의 칸 이름) 아래 줄: 경우(판·기능)마다 필요한 자격. editions가 지금 제품을 품은 첫 줄은
   * "현재 제품"으로 앞에, 나머지는 "다른 경우 보기"에 접힌다(흐리게만 하면 무엇이 지금 것인지 설명 없이는 몰랐다) */
  credentialRows?: Record<string, (L: Say) => CredentialRow[]>;
  /** 저장된 연결 창의 선택 권한 묶음 아래 한 줄: 권한 → 그 권한이 하는 일(없어도 되는 까닭) */
  optionalNote?: Record<string, (L: Say) => string>;
  /** 저장된 연결 창의 권한 칸에서 뺄 권한: 그 자격 칸의 현재 제품 줄이 이미 말하는 것(고르는 범위·권한이 아니라 계정) */
  compactHidden?: string[];
  /** 고른 갈래가 숨긴 자격 칸(hidden)에 맞춘 맥락 칸 */
  credentialContext?: (fields: FieldSpec[], hidden: Set<string>) => FieldSpec[];
  /** 권한 확인 답이 실은 승인 주소(sso_url)를 열어도 되면 그 주소(그 연결의 서버 주소의 https만) */
  approvalLink?: (url: unknown, host: unknown) => string | undefined;
  /** 단계가 고르지 않은 권한을 주는 곳(같은 곳의 권한은 한 줄), 칩에 보일 그 서비스 화면의 짧은 이름, 더 높은 권한에 들어 있어 따로 할 일이
   * 없는 권한(권한 → 그것을 품은 권한), 붙여 넣은 값의 기대 모양 */
  permissionStep?: (slot: string, permission: string, L: Say) => StepPlace | undefined;
  chipName?: Record<string, string>;
  /** 원문 권한 이름과 별도로, 이 권한을 사용하는 목적을 화면 언어로 표시한다. */
  permissionTips?: Record<string, [string, string]>;
  impliedBy?: Record<string, string>;
  tokenShape?: Record<string, { pattern: RegExp; text: (L: Say) => string }>;
  /** 연동 튜토리얼이 첫 연동으로 안내하는 서비스면 그 표지 앞머리(연결 창·카드·연동 현황 줄의 data-onboarding="{앞머리}-…") */
  tour?: string;
  checkedOrganizations?: (roots: { target: Record<string, unknown> }[], L: Say) => string;
  /** 저장 뒤 엔터프라이즈 설치로 이어 가는 칸, 수집 계획 없이 저장한 연결의 인증 안내, 연동 화면에서 그 창을 여는 링크·메뉴 */
  enterprise?: { ready: (c: ProviderConnection) => boolean; Modal: typeof GitHubEnterpriseModal; link: (L: Say) => string;
    menu: { view: "enterprise" | "organizations"; icon: IconName; label: (L: Say) => string }[] };
  /** 계정 카드에서 새 연결을 열 때, 이미 쓰는 제품이 하나면 그 제품을 먼저 고른다 */
  keepEdition?: boolean;
  /** 연동 현황 행: 연결이 묶은 아래 대상(조직) 수 */
  childRoots?: (c: ProviderConnection) => number;
  /** 연동 현황 행: 발급 목록의 수집 결과 문구(가져온 자격증명 수 n) */
  inventoryResult?: (records: CredentialRecord[] | undefined, n: number, L: Say, c: ProviderConnection) => string[];
  /** 기타 설정 카드의 줄(그 SaaS·클라우드의 연결이 있을 때만 — 설치에 하나인 설정): 이름·설명, 상태(스스로 읽는다), 창 */
  Setting?: { icon: IconName; title: (L: Say) => string; text: (L: Say) => string;
    State: ComponentType; Modal: ComponentType<{ onClose: () => void }> };
};

/** 할 일 한 줄: 무엇을 하는지, 어디서(메뉴 경로 ›), 덧붙임. 경로가 상황마다 다르면 paths(꼬리표·경로), 공식 문서가 고정 주소를 주는 페이지는 open */
/** compact: 저장된 연결 창에서 그 단계의 제목 하나("…에서 할 일"·단계 이름·at이 같은 말을 되풀이하지 않게 — 그 창은 at 대신 지금 제품의
 * paths 한 줄만). paths의 editions: 그 경로가 맞는 제품(없으면 모두) */
type StepPlace = { text: string; at?: string; note?: string; compact?: string; paths?: { label?: string; path: string; open?: string; editions?: string[] }[] };
/** 저장된 연결 창 자격 칸의 한 줄: 경우, 필요한 것, 그 줄이 맞는 제품(없으면 제품과 상관없는 경우 — 접힌 쪽) */
export type CredentialRow = { when: string; what: string; editions?: string[] };
export type StepChip = { id: string; text: string };
/** 서비스 쪽 할 일 한 단계: 이 단계에서 고르는 권한(pick — 서버가 요구한 것만 칩으로, 하나도 없으면 단계를 숨긴다) */
export type SetupStep = StepPlace & { pick?: string[]; chips?: StepChip[] };
/** 할 일 갈래 하나: 고르는 이름, 단계, 맨 아래 한 줄, 이 갈래가 쓰는 자격 칸(fields — 정하면 그 칸만 보이고 보내며, 단계가 고르지 않은 권한
 * 줄을 덧붙이지 않는다) */
export type SetupWay = { label: string; steps: (SetupStep | "permissions")[]; note?: string; fields?: string[] };
/** 연결 창이 할 일을 고를 때 넘기는 것: 체크한 기능, 기능 선택, 고른 갈래 번호, 이미 정해진 인증 방식(저장된 연결·이어 가는 세션) */
export type SetupChoice = { features: string[]; options: Record<string, Record<string, boolean>>; way: string; method?: string };
const pasteToken = (L: Say) => L("만든 토큰을 아래 칸에 붙여 넣기", "Paste the token into the field below");
/** 사용자가 넣은 서버 주소(스킴이 없으면 암호화 여부로 붙인다, 끝 / 뺌). 비었으면 "" — 열기 링크는 넣은 주소가 있을 때만 */
const serverAddress = (context: Values, name: string) => {
  const host = String(context[name] ?? "").trim().replace(/\/+$/, "");
  return !host ? "" : /^https?:\/\//.test(host) ? host : `${context.insecure_http === true || context.insecure_http === "true" ? "http" : "https"}://${host}`;
};
// 공식 문서가 주는 고정 주소(테넌트·사용자 값이 들어가지 않는다)
const ENTRA_ADMIN_CENTER = "https://entra.microsoft.com";
// 서비스 첫 화면에서 그 앱까지(같은 서비스의 단계마다 앞에 붙는다)
const OKTA_APP = { ko: "Admin Console › Applications and Resources › Applications › 이 앱", en: "Admin Console › Applications and Resources › Applications › this app" };
const SLACK_APP = { ko: "Slack 앱 설정 › 이 앱", en: "Slack app settings › this app" };

/** 확인 칸이 받는 것: 맥락 값·알아챈 것과 그 바꾸기, 연결 확인이 확인받으려고 보낸 값(found), 값을 넣고 바로 다시 확인(confirm) */
export type SignInProps = {
  context: Values; learned: Record<string, string>; found?: Record<string, string[]>; disabled: boolean;
  onContext: (name: string, value: string) => void; onLearned: (learned: Record<string, string>) => void;
  confirm: (changes: Values) => void;
};

/** 자체 운영 Git 서버(Gitea·Forgejo) 카드의 토큰 안내 — 서비스 이름과 문서가 주는 토큰 페이지 고정 경로(page)만 다르다 */
function selfHostedGit(name: string, page?: string): ProviderParts {
  return {
    permissionStep: (_slot, _permission, L) => ({ text: L("토큰 권한", "Token permissions"), at: `${name} › Settings › Applications` }),
    credentialSteps: {
      access_token: (L, _edition, context) => {
        const root = serverAddress(context, "url");
        return { title: L("접근 토큰 입력", "Enter an access token"), paste: pasteToken(L), steps: [
          { text: L("Access token 만들기", "Create an access token"), paths: [{ path: L(`${name}에 로그인 › 오른쪽 위 프로필 › Settings › Applications › Generate New Token`,
            `Sign in to ${name} › profile (top right) › Settings › Applications › Generate New Token`), open: page && root ? root + page : undefined }],
            pick: ["read_repository"], note: L("저장소를 읽기로", "Repository set to Read") },
        ] };
      },
    },
  };
}

/** 발급 목록 계획(보류되어 계획이 없으면 확인을 요청한 계획) — 켜져 있거나 보류됐을 때만 */
function inventoryPlan(connection: ProviderConnection) {
  const held = connection.checks.held_purposes?.includes("inventory");
  const plan = connection.plans.inventory ?? (held ? connection.checks.requested_plans?.inventory : undefined);
  return held || connection.feature_enabled?.inventory !== false ? plan : undefined;
}

/**
 * 저장된 발급 목록 계획의 bool 선택: 값이 있으면 그 값, 없으면 서술자 계획 칸의 기본값(서버가 권한 확인·하위 수집에 채우는 것과 같다 —
 * GitLab 감사 로그는 켬: 그 칸이 생기기 전에 저장된 연결의 하위 수집이 감사를 읽고 있다). 발급 목록이 꺼졌으면 거짓
 */
function inventoryFlag(connection: ProviderConnection, descriptor: Descriptor | undefined, name: string): boolean {
  const plan = inventoryPlan(connection);
  if (!plan) return false;
  const value = plan[name];
  return typeof value === "boolean" ? value : descriptor?.purposes.inventory?.plan?.find(field => field.name === name)?.default === true;
}

/** Okta·Entra·GitLab 감사 로그는 발급 목록(키 목록) 계획의 선택 audit이다(값이 없으면 서술자 기본값 — Okta·Entra 꺼짐, GitLab 켬) */
function auditPlanFeatures(connection: ProviderConnection, descriptor?: Descriptor): readonly string[] {
  return inventoryFlag(connection, descriptor, "audit") ? ["audit"] : [];
}

/** GitLab 감사 로그만 켠 연결(audit_only)은 발급 목록 용도로 돌지만 발급 목록은 꺼져 있다 */
const gitlabAuditOnly = (connection: ProviderConnection, descriptor?: Descriptor) => inventoryFlag(connection, descriptor, "audit_only");

// GitLab 토큰 범위와 그룹 역할(서버 계약의 권한 ID). 수집은 API로만 읽어 read_api면 된다(read_repository는 고르지 않는다)
const GITLAB_SCOPES = ["read_api", "admin_mode"];
const GITLAB_ROLES = ["reporter", "owner", "enterprise_credentials"];

const PARTS: Record<string, ProviderParts> = {
  gitlab: {
    // Reporter·Owner는 같은 그룹 역할의 낮은·높은 단계, 엔터프라이즈 사용자 토큰 목록은 Owner가 읽는다
    impliedBy: { reporter: "owner", enterprise_credentials: "owner" },
    tour: "gitlab",
    // 감사 로그 수집은 발급 목록 계획의 선택(audit — 감사만이면 audit_only, 값이 없는 저장된 계획은 켬). 조회 기간 칸은 감사를 골랐을 때만
    existingFeatures: auditPlanFeatures,
    offFeatures: (connection, descriptor) => gitlabAuditOnly(connection, descriptor) ? ["inventory"] : [],
    capLabel: (connection, purpose, L, base, descriptor) => purpose !== "inventory" || !inventoryFlag(connection, descriptor, "audit") ? undefined
      : gitlabAuditOnly(connection, descriptor) ? L("감사 로그", "Audit log") : `${base} · ${L("감사 로그", "Audit log")}`,
    // 감사 조회 기간은 감사를, 토큰 값 읽기는 발급 목록을 골랐을 때만
    showPlanField: (name, features) => name === "audit_days" ? features.includes("audit")
      : name === "value_read" ? features.includes("inventory") : true,
    permissionStep: (slot, permission, L) => slot !== "collect_token" ? undefined
      : GITLAB_SCOPES.includes(permission) ? { text: L("토큰 범위", "Token scopes"), at: L("PAT를 만들 때 고르는 범위", "Scopes chosen when creating the PAT") }
      : { text: L("그룹 역할", "Group role"), at: L("최상위 그룹 › Manage › Members › 역할", "Top-level group › Manage › Members › Role") },
    // GitLab 화면의 이름(번역되지 않는다)
    chipName: { read_api: "read_api", admin_mode: "admin_mode", reporter: "Reporter", owner: "Owner" },
    tokenShape: { token: { pattern: /^glpat-/, text: L => L("GitLab PAT는 glpat-로 시작합니다. 붙여 넣은 값을 확인하세요.", "GitLab PATs start with glpat-. Check the pasted value.") } },
    // 저장된 연결의 "연결 시 필요한 토큰" 아래 표: 한 줄로 이어 쓴 판·기능별 토큰이 읽히지 않았다.
    // GitLab.com은 내 계정 PAT로도 된다(아래 갈래 "내 계정"이 기본) — 서비스 계정만 적으면 서비스 계정이 꼭 있어야 하는 것으로 읽혔다
    credentialRows: {
      collect_token: L => [
        { when: "GitLab.com", editions: ["cloud"], what: L("최상위 그룹 멤버인 내 계정 또는 서비스 계정의 PAT",
          "PAT of your account or a service account that is a member of the top-level group") },
        { when: L("자체 운영", "Self-managed"), editions: ["self_managed"], what: L("최상위 그룹 멤버인 계정의 PAT (관리자 PAT도 됩니다)",
          "PAT of an account that is a member of the top-level group (an administrator PAT also works)") },
        { when: L("노출 탐지만 사용", "Exposure detection only"), what: L("최상위 그룹의 그룹 액세스 토큰", "Group access token of the top-level group") },
      ],
    },
    credentialSteps: {
    // https://docs.gitlab.com/user/profile/service_accounts/ — 만드는 곳(모든 요금제, GitLab.com은 최상위 그룹 Owner만)과 PAT 만료(기본 365일),
    // https://docs.gitlab.com/user/profile/personal_access_tokens/ — 내 계정·자체 운영 PAT를 만드는 곳(아바타 › Edit profile › Access › Personal access tokens ›
    // Generate token › Legacy token). CreMore는 토큰이 서비스 계정 것인지 보지 않아 GitLab.com은 내 계정 PAT로도 시작할 수 있다
    // 토큰 페이지 고정 주소 /-/user_settings/personal_access_tokens(같은 문서의 미리 채우기 예시). 자체 운영은 넣은 호스트가 있을 때만
    collect_token: (L, edition, context) => {
      const expiry = L("만료일을 비우면 365일 뒤 만료", "Expires after 365 days without an expiry date");
      const origin = edition === "cloud" ? "https://gitlab.com" : serverAddress(context, "host");
      const tokens = (path: string) => [{ path, open: origin ? `${origin}/-/user_settings/personal_access_tokens` : undefined }];
      return edition === "cloud" ? { title: L("GitLab 수집 PAT 입력", "Enter a GitLab collection PAT"),
        paste: pasteToken(L), ways: [
          { label: L("내 계정", "My account"), note: L("회사를 떠나거나 자리를 옮겨 계정이 막히면 수집이 멈춥니다.", "Collection stops if your account is blocked after you leave or move."), steps: [
            { text: L("Personal access token 만들기", "Create a personal access token"),
              paths: tokens(L("오른쪽 위 아바타 › Edit profile › Access › Personal access tokens › Generate token › Legacy token",
                "Avatar (upper right) › Edit profile › Access › Personal access tokens › Generate token › Legacy token")), pick: GITLAB_SCOPES, note: expiry },
            { text: L("내 역할 확인", "Check your role"), at: L("최상위 그룹 › Manage › Members", "Top-level group › Manage › Members"), pick: GITLAB_ROLES,
              note: L("이 역할 이상", "This role or higher") },
          ] },
          { label: L("서비스 계정", "Service account"), steps: [
            { text: L("서비스 계정 만들기", "Create a service account"), at: L("최상위 그룹 › Settings › Service accounts › Add service account",
              "Top-level group › Settings › Service accounts › Add service account"), note: L("최상위 그룹 Owner만", "Top-level group Owners only") },
            { text: L("Personal access token 만들기", "Create a personal access token"), at: L("그 서비스 계정의 ⋮ › Manage access tokens › Generate token › 범위",
              "The service account's ⋮ › Manage access tokens › Generate token › Scopes"), pick: GITLAB_SCOPES, note: expiry },
            { text: L("그룹 멤버로 추가", "Add to the group"), at: L("최상위 그룹 › Manage › Members › 역할", "Top-level group › Manage › Members › Role"), pick: GITLAB_ROLES },
          ] },
        ] } : { title: L("최상위 그룹을 읽는 PAT 입력", "Enter a PAT that reads each top-level group"), paste: pasteToken(L), steps: [
          // 관리자가 아니어도 된다: 그룹 역할(아래 "permissions")이면 인증·발급 목록이 된다. 관리자 PAT는 그룹 찾기·요금제 읽기만 다르다
          { text: L("Personal access token 만들기(관리자 계정이 아니어도 됩니다)", "Create a personal access token (an administrator account is not required)"),
            paths: tokens(L("오른쪽 위 아바타 › Edit profile › Access › Personal access tokens › Generate token › Legacy token",
              "Avatar (upper right) › Edit profile › Access › Personal access tokens › Generate token › Legacy token")), pick: GITLAB_SCOPES, note: expiry }, "permissions"] };
    },
  },
    // 토큰 대신 OAuth 앱(승인한 사람의 권한으로 읽는다): 같은 칸의 다른 두 필드, "GitLab로 연결"이 승인 창을 연다
    authChoice: { methods: [{ id: "collect_token", label: L => L("토큰", "Token"), fields: ["token"] },
      { id: "oauth_user", label: L => L("OAuth 앱", "OAuth app"), fields: ["application_id", "secret"] }],
    connect: { method: "oauth_user", Panel: GitLabOAuthConnect } },
    // 같은 탭으로 승인을 다녀왔으면 그 세션을 이어 간다
    appSetup: gitlabOAuthResume,
  },
  aws: {
    Preparation: AwsRolePreparation, ExistingSettings: AwsRoleSettings,
    credentialSteps: {
      collect_role: L => ({ title: L("계정 역할 배포 템플릿으로 수집 역할 설정", "Configure the collection role with the account role template") }),
    },
    permissionStep: (_slot, _permission, L) => ({ text: L("수집 역할 배포", "Deploy the collection role"), at: L("계정 역할 배포 › 템플릿", "Deploy account roles › Template") }),
    preparationPlan: existing => ({
      cloudtrail_source: String(existing?.plans.inventory?.cloudtrail_source ?? "event_history"),
      trail_bucket: String(existing?.plans.inventory?.trail_bucket ?? ""),
      trail_prefix: String(existing ? existing.plans.inventory?.trail_prefix ?? "AWSLogs" : "AWSLogs"),
      trail_kms_key_arn: String(existing?.plans.inventory?.trail_kms_key_arn ?? ""),
    }),
    showPlanField: name => !["cloudtrail_source", "trail_bucket", "trail_prefix", "trail_kms_key_arn", "cloudtrail_usage"].includes(name),
    defaultScope: kind => ({ all_current_objects: kind === "S3_BUCKET" }),
  },
  s3_compatible: { defaultScope: kind => ({ all_current_objects: kind === "S3_COMPATIBLE_BUCKET" }) },
  jenkins: {
    // https://www.jenkins.io/doc/book/security/managing-security/ — 권한(Overall/Read·Job/Read)을 주는 곳 Manage Jenkins › Security
    permissionStep: (_slot, _permission, L) => ({ text: L("검사용 사용자 권한", "Scanning user's permissions"), at: "Manage Jenkins › Security" }),
    // https://www.jenkins.io/doc/book/system-administration/authenticating-scripted-clients/ — 오른쪽 위 이름 › Security, 바로가기 $root/me/security
    // (Add new Token 단추 이름은 문서에 없어 이전 문구 그대로). 열기는 넣은 Jenkins 주소가 있을 때만
    credentialSteps: {
      api_token: (L, _edition, context) => {
        const root = serverAddress(context, "url");
        return { title: L("검사용 Jenkins 사용자의 API 토큰 입력", "Enter the API token of the Jenkins user that scans"), paste: pasteToken(L), steps: ["permissions",
          { text: L("API token 만들기", "Create an API token"), paths: [{ path: L("검사용 사용자로 로그인 › 오른쪽 위 이름 › Security › API Token › Add new Token",
            "Sign in as the scanning user › your name (top right) › Security › API Token › Add new Token"), open: root ? `${root}/me/security` : undefined }] }] };
      },
    },
  },
  // Gitea·Forgejo는 카드가 둘이고 토큰을 만드는 곳이 같다(이름만 다르다)
  // https://docs.gitea.com/development/api-usage(Settings | Applications | Generate New Token, 고정 경로 /user/settings/applications),
  // https://forgejo.org/docs/latest/user/api-usage/(같은 경로, 고정 주소는 문서에 없다), https://forgejo.org/docs/latest/user/token-scope/ — 범위
  gitea: selfHostedGit("Gitea", "/user/settings/applications"),
  forgejo: selfHostedGit("Forgejo"),
  bitbucket: {
    permissionStep: (_slot, _permission, L) => ({ text: L("토큰 권한", "Token permissions"), at: L("Bitbucket 접근 토큰 › 저장소 읽기", "Bitbucket access token › Repository read") }),
    // https://support.atlassian.com/bitbucket-cloud/docs/access-tokens/(워크스페이스·프로젝트 토큰은 Premium),
    // https://support.atlassian.com/bitbucket-cloud/docs/create-a-repository-access-token/, https://support.atlassian.com/bitbucket-cloud/docs/create-a-workspace-access-token/
    // — 저장소 이름 옆 ⋯ › Settings, 위쪽 Settings 톱니 › Workspace settings, 둘 다 Security › Access tokens › Create access token(고정 주소 없음),
    // https://confluence.atlassian.com/bitbucketserver/http-access-tokens-939515499.html — Project·Repository settings 앞 단계는 문서에 없다
    credentialSteps: {
      access_token: (L, edition) => ({ title: L("읽기 토큰 입력", "Enter a read token"), paste: pasteToken(L), steps: [edition === "data_center"
        ? { text: L("HTTP access token 만들기", "Create an HTTP access token"), paths: [
          { label: L("프로젝트", "Project"), path: "Project settings › HTTP access tokens › Create token" },
          { label: L("저장소", "Repository"), path: "Repository settings › HTTP access tokens › Create token" }],
          pick: ["read_repository"], note: L("Project read 또는 Repository read", "Project read or Repository read") }
        : { text: L("Access token 만들기", "Create an access token"), paths: [
          { label: L("워크스페이스(Premium)", "Workspace (Premium)"), path: L("워크스페이스 › 위쪽 Settings 톱니 › Workspace settings › Security › Access tokens › Create access token",
            "Workspace › Settings cog (top bar) › Workspace settings › Security › Access tokens › Create access token") },
          { label: L("저장소", "Repository"), path: L("저장소 › 왼쪽 저장소 이름 옆 ⋯ › Settings › Security › Access tokens › Create access token",
            "Repository › ⋯ next to the repository name (left sidebar) › Settings › Security › Access tokens › Create access token") }],
          pick: ["read_repository"] }] }),
    },
  },
  teams: {
    Preparation: TeamsPreparation,
    // https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app — 관리 센터 https://entra.microsoft.com › Entra ID › App registrations ›
    // New registration, 앱 Overview의 Application (client) ID. https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-configure-app-access-web-apis
    // — API permissions › Add a permission › Microsoft Graph › Application permissions · Grant admin consent.
    // https://learn.microsoft.com/en-us/microsoftteams/install-teams-apps — Teams 관리 센터 Teams apps › Manage apps(고정 주소) › 앱 › Add to team › Apply
    credentialSteps: {
      made_certificate: L => ({ title: L("Microsoft Entra 앱 등록의 클라이언트 ID 입력", "Enter the client ID of a Microsoft Entra app registration"), steps: [
        { text: L("앱 등록 만들기", "Register an app"), paths: [{ path: L("Microsoft Entra 관리 센터 › Entra ID › App registrations › New registration",
          "Microsoft Entra admin center › Entra ID › App registrations › New registration"), open: ENTRA_ADMIN_CENTER }], note: L("이름만 정하면 됩니다", "A name is enough") },
        { text: L("클라이언트 ID 넣고 '인증 확인'", "Enter the client ID, then Check sign-in"), at: L("Microsoft Entra 관리 센터 › Entra ID › App registrations › 이 앱 › Overview › Application (client) ID",
          "Microsoft Entra admin center › Entra ID › App registrations › this app › Overview › Application (client) ID"),
          note: L("CreMore가 그 앱에 올릴 인증서와 Teams 앱을 만듭니다", "CreMore makes the certificate and the Teams app for it") },
        "permissions"] }),
    },
    permissionStep: (_slot, permission, L) => permission === "read_messages"
      ? { text: L("CreMore 앱 추가", "Add the CreMore app"), paths: [
        { label: L("팀마다", "Each team"), path: L("Teams 관리 센터 › Teams apps › Manage apps › 올린 CreMore 앱 › Add to team › 팀 › Apply",
          "Teams admin center › Teams apps › Manage apps › the uploaded CreMore app › Add to team › the team › Apply"), open: "https://admin.teams.microsoft.com/policies/manage-apps" },
        { label: L("모든 팀", "Every team"), path: L("Microsoft Entra 관리 센터 › Entra ID › App registrations › 이 앱 › API permissions › Grant admin consent",
          "Microsoft Entra admin center › Entra ID › App registrations › this app › API permissions › Grant admin consent") }] }
      : { text: L("Graph 애플리케이션 권한 더하고 관리자 동의", "Add Graph application permissions and grant admin consent"),
        at: L("Microsoft Entra 관리 센터 › Entra ID › App registrations › 이 앱 › API permissions › Add a permission › Microsoft Graph › Application permissions · Grant admin consent",
          "Microsoft Entra admin center › Entra ID › App registrations › this app › API permissions › Add a permission › Microsoft Graph › Application permissions · Grant admin consent") },
  },
  github: {
    permissionTips: {
      metadata: ["저장소 목록과 기본 정보를 조회합니다.", "Lists repositories and reads their basic information."],
      enterprise_organization_installations: ["엔터프라이즈에서 GitHub App이 설치된 조직을 찾습니다.", "Finds organizations in the enterprise where the GitHub App is installed."],
      enterprise_credentials: ["엔터프라이즈의 자격증명 발급 목록을 가져옵니다.", "Retrieves the enterprise credential inventory."],
      organization_administration: ["조직의 SSO 승인 내역과 감사 로그를 조회합니다.", "Reads the organization's SSO authorizations and audit log."],
      organization_personal_access_tokens: ["조직에 접근할 수 있는 개인 액세스 토큰 목록을 조회합니다.", "Lists personal access tokens that can access the organization."],
      organization_personal_access_token_requests: ["개인 액세스 토큰으로 조직에 접근하기 위한 승인 요청을 조회합니다.", "Reads requests for personal access tokens to access the organization."],
      administration: ["저장소에 등록된 배포 키를 조회합니다.", "Lists deploy keys registered with the repository."],
      members: ["구성원의 SSH 공개 키와 서명 키를 조회합니다.", "Reads members' public SSH keys and signing keys."],
      contents: ["저장소의 파일과 변경 이력을 읽습니다.", "Reads repository files and their change history."],
      actions: ["워크플로 실행 로그와 산출물을 읽습니다.", "Reads workflow run logs and artifacts."],
      secret_scanning_alerts: ["GitHub에서 탐지한 비밀값 노출 경보를 조회합니다.", "Reads secret scanning alerts detected by GitHub."],
      "read:audit_log": ["엔터프라이즈 감사 로그에서 토큰과 키 관련 기록을 조회합니다.", "Reads token and key events in the enterprise audit log."],
      site_admin: ["서버에 등록된 토큰과 SSH 키 목록을 조회합니다.", "Lists tokens and SSH keys registered on the server."],
    },
    appSetup: githubAppSetup,
    existingFeatures: githubAuditFeatures,
    // compact: 저장된 연결 창의 단계 제목("GitHub에서 할 일 › App 권한"이 같은 말을 되풀이했다). Server App은
    // 조직 소유라(github-row.ts 조직 GitHub App 만들기) 조직 설정 경로
    permissionStep: (slot, _permission, L) => slot === "admin_pat" ? { text: L("Personal access token (classic) 범위", "Personal access token (classic) scopes"),
      at: L("토큰을 만들 때 고르는 범위", "Scopes chosen when creating the token"), compact: L("토큰을 만들 때 고를 범위", "Scopes to choose when creating the token") }
      : slot === "collect_app" ? { text: L("App 권한", "App permissions"), compact: L("App에 줄 권한", "Permissions to give the App"), paths: [
        { label: L("엔터프라이즈", "Enterprise"), editions: ["enterprise_cloud", "dedicated"],
          path: L("엔터프라이즈 설정 › GitHub Apps › 이 App › Permissions", "Enterprise settings › GitHub Apps › this App › Permissions") },
        { label: L("GitHub.com 조직", "GitHub.com organization"), editions: ["github_com", "enterprise_server"],
          path: L("조직 설정 › Developer settings › GitHub Apps › 이 App › Permissions",
            "Organization settings › Developer settings › GitHub Apps › this App › Permissions") }] }
      : slot.endsWith("_app") && slot !== "oauth_app" ? { text: L("App 권한", "App permissions"), at: L("엔터프라이즈 설정 › GitHub Apps › 이 App › Permissions", "Enterprise settings › GitHub Apps › this App › Permissions") } : undefined,
    tokenShape: { admin_token: { pattern: /^ghp_/, text: L => L("classic PAT는 ghp_로 시작합니다. 붙여 넣은 값을 확인하세요.", "Classic PATs start with ghp_. Check the pasted value.") } },
    credentialRequirement: (slot, permissions, L, existing) => {
      if (slot !== "admin_pat") return undefined;
      // 저장된 연결에 이미 있는 감사 로그 토큰은 칸이 "저장됨"으로 잠긴다(fields.tsx) — 이름에 따로 적지 않는다
      if (permissions.some(permission => permission.id === "read:audit_log")) return existing
        ? L("토큰·키 감사 기록 가져오기에 필요", "Needed for token and key audit records")
        : L("토큰·키 감사 기록 가져오기에 필수", "Required for token and key audit records");
      return L("Server의 전체 토큰·SSH 키 조회 시 필요", "Needed to list all Server tokens and SSH keys");
    },
    // 저장된 연결 창의 제품별 자격(연결 단계 github-row.ts githubCredentialSteps와 같은 사실 — Server는 조직 App, 노출 탐지만이면 내 계정
    // Fine-grained PAT 갈래)
    credentialRows: {
      collect_app: L => [
        { when: "Enterprise Cloud", editions: ["enterprise_cloud", "dedicated"],
          what: L("엔터프라이즈가 소유한 App을 엔터프라이즈와 수집할 조직에 설치", "An enterprise-owned App installed on the enterprise and the organizations to collect") },
        { when: "Enterprise Server", editions: ["enterprise_server"], what: L("수집할 조직이 소유한 App", "An App owned by the organization to collect") },
        { when: L("GitHub.com 조직", "GitHub.com organization"), editions: ["github_com"],
          what: L("그 조직이 소유한 App을 조직에 설치", "An App owned by that organization, installed on it") },
        { when: L("노출 탐지만 사용", "Exposure detection only"), what: L("App 대신 내 계정의 Fine-grained PAT도 됩니다 (계정이 막히면 수집이 멈춥니다)",
          "A fine-grained PAT from your account also works instead of the App (collection stops if your account is blocked)") },
      ],
      admin_pat: L => [
        { when: "Enterprise Cloud", editions: ["enterprise_cloud", "dedicated"],
          what: L("엔터프라이즈 관리자의 classic PAT (read:audit_log)", "Classic PAT of an enterprise administrator (read:audit_log)") },
        { when: "Enterprise Server", editions: ["enterprise_server"],
          // "목록에 씀"이 "목록에 적는다"로 읽혔다 — 실제는 GET /admin/tokens·/admin/keys와 감사 기록 읽기뿐
          what: L("사이트 관리자의 classic PAT (감사 기록과 모든 사용자의 토큰, SSH 키 목록을 읽습니다)",
            "Classic PAT of a site administrator (reads audit records and every user's token and SSH key list)") },
      ],
    },
    // 노출 탐지의 partial 권한(없어도 검사는 막지 않는다) — 경보를 읽는 것은 github_alert_service
    optionalNote: { secret_scanning_alerts: L => L("GitHub Secret scanning 경보를 함께 읽을 때만 필요합니다. 없어도 노출 탐지는 가능합니다.",
      "Needed only to read GitHub Secret scanning alerts as well. Exposure detection works without it.") },
    // Server 사이트 관리자 classic PAT는 토큰에 고르는 범위가 아니라 토큰을 만드는 계정 — "현재 제품" 줄(admin_pat)이 이미 말한다
    compactHidden: ["site_admin"],
    credentialSteps: githubCredentialSteps, credentialContext: contextForWay, approvalLink,
    checkedOrganizations: (roots, L) => {
      const names = roots.flatMap(root => typeof root.target.organization === "string" ? [root.target.organization] : []);
      return L("찾은 조직", "Discovered organizations") + " · " + (names.join(", ") || L("없음", "None"));
    },
    enterprise: { ready: enterpriseReady, Modal: GitHubEnterpriseModal, ...ENTERPRISE_ENTRY },
    keepEdition: true, childRoots: githubOrganizations, inventoryResult: githubInventoryResult,
  },
  notion: {
    defaultScope: kind => kind === "NOTION_PAGE" ? { page_mode: "PAGE_ONLY" } : {},
    // 부모 페이지에 연결을 넣으면 그 아래 페이지도 보인다(https://developers.notion.com/docs/authorization)
    permissionStep: (slot, permission, L) => slot === "internal_connection" && permission === "pages_shared"
      ? { text: L("맨 위 페이지에 연결 추가", "Add the connection to the top page"), at: L("맨 위 페이지의 ••• › Add connections", "Top page ••• › Add connections"),
        note: L("한 번 추가하면 그 아래 페이지는 따라옵니다", "Add it once; the pages below it follow") } : undefined,
    // 두 칸은 한 인증 방식의 선택 칸이지만, 칸이 보이면 고른 기능이 그 칸을 쓴다(쓰지 않는 칸은 아예 나오지 않는다)
    credentialRequirement: (slot, permissions, L) => ["internal_connection", "org_token"].includes(slot) && permissions.length
      ? L("고른 기능에 필수", "Required for the selected features") : undefined,
    // https://developers.notion.com/guides/connections-and-tokens/internal-connections — Developer portal(고정 주소) › Developer connections ›
    // New connection › Authentication method: API token › Create connection, 그 연결의 Configuration 탭에 API token
    credentialSteps: {
      internal_connection: L => ({ title: L("워크스페이스 내부 연결 토큰 입력", "Enter the workspace’s internal connection token"), steps: [
        { text: L("내부 연결 만들기", "Create an internal connection"), paths: [{ path: "Notion Developer portal › Developer connections › New connection › Authentication method: API token › Create connection",
          open: "https://app.notion.com/developers/connections" }],
          note: L("워크스페이스 소유자 · Configuration 탭의 API token을 아래 칸에", "Workspace owner · put the API token from the Configuration tab below") }, "permissions"] }),
      org_token: L => ({ title: L("조직 소유자가 Admin API에서 만든 토큰 입력", "Enter the Admin API token created by the organization owner") }),
    },
  },
  svn: {
    credentialSteps: { account: L => ({ title: L("읽기 전용 계정 입력", "Enter the read-only account") }) },
    SetupHelp: SvnSetupHelp,
    signIn: { learn, shown, Panel: SvnSignIn, fill: fillFromAddress, prepare: prepareSignIn, message: signInMessage },
    Setting: SVN_HOOK_SETTING,
    // 표준 구조(trunk·branches·tags)면 태그를 뺀다 — 태그는 보통 그대로 복사본이다
    defaultScope: (_kind, resource) => resource?.layout === "standard" ? { excluded_paths: ["tags"] } : {},
    targetNote: (target, L) => {
      const url = String(target.url ?? "");
      return /^(svn|http):\/\//.test(url) ? L("암호화되지 않은 연결", "Unencrypted connection")
        : url.startsWith("file://") && !target.file_user ? L("경로별 권한(authz)이 적용되지 않음", "Path-based access rules (authz) do not apply") : undefined;
    },
  },
  okta: {
    existingFeatures: auditPlanFeatures,
    // https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/main/ — Admin Console › Applications and Resources › Applications ›
    // Create App Integration › API Services, 그 앱의 General · Okta API Scopes · Admin Roles 탭. 관리 콘솔 주소는 조직마다 달라 문서가 고정 주소를 주지 않는다
    credentialSteps: { service_app: L => ({ title: L("Okta 서비스 앱 연결", "Connect the Okta service app"), steps: [
      { text: L("API Services 앱 만들기", "Create an API Services app"), at: "Admin Console › Applications and Resources › Applications › Create App Integration › API Services" },
      { text: L("Client ID 넣기", "Enter the Client ID") },
      { text: L("공개 키 등록", "Register the public key"), at: L(`${OKTA_APP.ko} › General › Client Credentials › Edit › Public key/Private key › Add key`,
        `${OKTA_APP.en} › General › Client Credentials › Edit › Public key/Private key › Add key`), note: L("CreMore가 생성한 공개 JWK", "The public JWK CreMore generated") },
      "permissions"] }) },
    permissionStep: (_slot, permission, L) => permission === "read_only_admin"
      ? { text: L("관리자 역할 주기", "Assign the admin role"), at: L(`${OKTA_APP.ko} › Admin Roles › Edit assignments`, `${OKTA_APP.en} › Admin Roles › Edit assignments`) }
      : { text: L("Okta API scope 허용", "Grant Okta API scopes"), at: L(`${OKTA_APP.ko} › Okta API Scopes › Grant`, `${OKTA_APP.en} › Okta API Scopes › Grant`) },
  },
  // https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-credentials — 인증서를 올리는 곳(App registrations › 앱 › Certificates & secrets),
  // https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app — 관리 센터 고정 주소와 Entra ID › App registrations
  entra: { existingFeatures: auditPlanFeatures, credentialSteps: { directory_app: L => ({ title: L("Microsoft Entra ID 앱 등록 연결", "Connect the Microsoft Entra ID app registration"), steps: [
    { text: L("클라이언트 ID 넣기", "Enter the client ID"), paths: [{ path: L("Microsoft Entra 관리 센터 › Entra ID › App registrations › 이 앱 › Overview › Application (client) ID",
      "Microsoft Entra admin center › Entra ID › App registrations › this app › Overview › Application (client) ID"), open: ENTRA_ADMIN_CENTER }] },
    { text: L("인증서 올리기", "Upload the certificate"), at: L("Microsoft Entra 관리 센터 › Entra ID › App registrations › 이 앱 › Certificates & secrets › Certificates › Upload certificate",
      "Microsoft Entra admin center › Entra ID › App registrations › this app › Certificates & secrets › Certificates › Upload certificate"), note: L("CreMore가 만든 인증서를 내려받아", "Download the certificate CreMore makes") },
    "permissions"] }) },
    permissionStep: (_slot, _permission, L) => ({ text: L("Graph 애플리케이션 권한 더하고 관리자 동의", "Add Graph application permissions and grant admin consent"),
      at: L("Microsoft Entra 관리 센터 › Entra ID › App registrations › 이 앱 › API permissions › Add a permission › Microsoft Graph › Application permissions · Grant admin consent",
        "Microsoft Entra admin center › Entra ID › App registrations › this app › API permissions › Add a permission › Microsoft Graph › Application permissions · Grant admin consent") }) },
  gcp: { Preparation: GcpCertificatePreparation, credentialSteps: { collect_account: L => ({
    title: L("수집 서비스 계정에 IAM 역할 부여", "Grant IAM roles to the collection service account"),
  }) },
  // https://docs.cloud.google.com/iam/docs/granting-changing-revoking-access — IAM 페이지("Go to IAM" 고정 주소) › 프로젝트 › Grant Access › 주체 › Select a role › Save,
  // https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-x509-certificates — New principals 칸
  permissionStep: (_slot, _permission, L) => ({ text: L("IAM 역할 부여", "Grant IAM roles"), paths: [{ path: L(
    "Google Cloud 콘솔 › IAM › 프로젝트 › Grant Access › New principals에 X.509 연합에 연결한 서비스 계정 › Select a role › Save",
    "Google Cloud console › IAM › the project › Grant Access › the service account used for X.509 federation in New principals › Select a role › Save"),
    open: "https://console.cloud.google.com/projectselector/iam-admin/iam?supportedpurview=project,folder,organizationId" }] }) },
  slack: { SettingsLink: L => L("알림·대응·공개 채널 감시", "Alerts, response and public channel monitoring"),
    // 채널 알림과 공개 채널 감시는 봇 설치(Slack 설정 화면)가 켠다 — 이 창에는 그 입력 칸이 없다
    // https://docs.slack.dev/app-management/quickstart-app-settings — 앱 설정(https://api.slack.com/apps) › Create New App, OAuth & Permissions › Scopes ›
    // Bot Token Scopes › Add an OAuth Scope, Install to Workspace › Allow. https://docs.slack.dev/authentication/tokens — bot token(xoxb-)
    serviceFeatures: ["alerts", "exposure"],
    credentialSteps: {
      app: (L, edition) => ({ title: edition === "enterprise"
        ? L("조직 소유자가 설치한 Slack 앱 연결", "Connect the Slack app installed by the Org Owner")
        : L("워크스페이스에 설치한 Slack 앱 연결", "Connect the app installed in the Slack workspace"),
        steps: ["permissions", { text: L("앱 설치", "Install the app"), at: L(`${SLACK_APP.ko} › OAuth & Permissions › Install to Workspace › Allow`,
          `${SLACK_APP.en} › OAuth & Permissions › Install to Workspace › Allow`), note: L("설치 뒤 OAuth Tokens의 Bot token(xoxb-)", "Then the bot token (xoxb-) under OAuth Tokens") }] }),
    },
    permissionStep: (_slot, _permission, L) => ({ text: L("Bot Token Scopes 더하기", "Add Bot Token Scopes"), paths: [{ path: L(
      `${SLACK_APP.ko}(없으면 Create New App) › OAuth & Permissions › Scopes › Bot Token Scopes › Add an OAuth Scope`,
      `${SLACK_APP.en} (Create New App if none) › OAuth & Permissions › Scopes › Bot Token Scopes › Add an OAuth Scope`), open: "https://api.slack.com/apps" }] }),
  },
};

/**
 * SaaS·클라우드의 연동 화면·마법사 칸·계산
 *
 * @param provider SaaS·클라우드 ID
 * @returns 그 SaaS·클라우드의 묶음, 전용 칸이 없는 SaaS·클라우드는 빈 묶음
 */
export const partsOf = (provider: string | undefined): ProviderParts => provider && Object.hasOwn(PARTS, provider) ? PARTS[provider] : {};


/** 카탈로그 밖의 연동 서비스: 발급 목록 없이 연동 화면에 카드·연동 현황 줄·자기 설정 화면(?service=<id>)이 있다 */
export type IntegrationService = {
  id: string; name: string; cardParams: Record<string, string>;
  /** 카드를 보일 분류, 연동 현황 줄을 둘 구역 */
  category: string; entry: CollectionEntry;
  /** 검사 카탈로그와 함께 설정 카드를 표시한다. */
  showWithCatalog?: boolean;
  /** 연결됐는지(연동된 서비스 수에 센다), 연동 현황에 줄이 있는지(연동 수에 센다) */
  connected: (health: Health | undefined) => boolean;
  listed: (health: Health | undefined) => boolean;
  Card: ComponentType<{ health: Health | undefined; open: () => void }>;
  Row: ComponentType<{ health: Health | undefined; open: () => void }>;
  Page: ComponentType<Pick<ViewProps, "route" | "setParams" | "go">>;
};

/** 카탈로그 밖의 연동 서비스(등록 순서) */
export const SERVICES: IntegrationService[] = [SLACK_SERVICE];

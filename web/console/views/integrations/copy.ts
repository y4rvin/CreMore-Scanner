/* 연동 화면이 SaaS·클라우드마다 하는 말: 카드 설명, 인증 방식의 짧은 이름, 입력 칸 아래 안내
 *
 * SaaS·클라우드가 무엇을 제공하는지는 카탈로그가 정한다. 여기 없는 SaaS·클라우드도 동작하고 기능 이름으로 만든 설명을 받는다. */

import type { Descriptor, Method } from "@/console/views/integrations/model";
import type { Purpose } from "@/console/connection-model";
import { josa, type Say } from "@/console/text";

const DESCRIPTIONS: Record<string, [string, string]> = {
  github: ["조직에 승인된 PAT·SSH 키·배포 키 목록을 가져오고 저장소 코드를 검사합니다.", "Pulls PATs, SSH keys and deploy keys approved for the org, and scans repository code."],
  aws: ["IAM 액세스 키 목록과 CloudTrail 사용 기록을 가져오고 S3 버킷을 검사합니다.", "Pulls IAM access keys and CloudTrail usage, and scans S3 buckets."],
  notion: ["공유 페이지를 검사합니다. Enterprise에서는 개인 액세스 토큰 목록도 읽습니다.",
    "Scans shared pages. Enterprise also supports personal access token inventory."],
  okta: ["API 토큰 목록을 가져옵니다. 감사를 고르면 System Log의 토큰 만들기·지우기 기록도 읽습니다.",
    "Pulls the API token list. With audit, also reads System Log records of tokens created or deleted."],
  entra: ["앱·서비스 주체의 비밀·인증서 목록을 가져옵니다. 감사를 고르면 감사 로그의 비밀·인증서 더하기·지우기 기록도 읽습니다.",
    "Pulls app and service principal secrets and certificates. With audit, also reads audit log records of them being added or removed."],
  gitlab: ["저장소·Snippet·Wiki의 노출을 검사하고 토큰·SSH 공개키 현황과 선택한 감사 기록을 수집합니다.",
    "Uses one collection token to scan projects or read the credential inventory. With audit log collection, also reads audit events of tokens created or revoked (Premium or higher)."],
  svn: ["읽기 전용 계정으로 저장소 파일을 검사합니다.", "Scans repository files with a read-only account."],
  bitbucket: ["읽기 토큰 하나로 고른 저장소의 파일과 예전 커밋을 검사합니다.", "Scans files and earlier commits of the repositories you choose with one read token."],
  gitea: ["접근 토큰 하나로 고른 저장소의 파일과 예전 커밋을 검사합니다.", "Scans files and earlier commits of the repositories you choose with one access token."],
  forgejo: ["접근 토큰 하나로 고른 저장소의 파일과 예전 커밋을 검사합니다.", "Scans files and earlier commits of the repositories you choose with one access token."],
  jenkins: ["사용자 API 토큰 하나로 고른 작업·폴더의 빌드 로그·매개변수·산출물·작업 설정을 검사합니다.", "Scans build logs, build parameters, build artifacts and job settings of the jobs and folders you choose with one user API token."],
  teams: ["앱 등록 하나로 고른 팀의 채널 메시지·답글을 검사합니다. 파일 첨부와 1:1·그룹 채팅은 읽지 않습니다.", "Scans channel messages and replies of the teams you choose with one app registration. Attached files and 1:1 or group chats are not read."],
  gcp: ["조직 또는 프로젝트의 서비스 계정 키 목록을 읽습니다. 노출된 키를 공개키 지문으로 잇습니다.",
    "Lists service account keys in an organization or project and matches exposed keys by public-key fingerprint."],
};

/**
 * SaaS·클라우드 카드 설명
 *
 * @param d SaaS·클라우드 설명
 * @param L 언어 선택 함수
 * @returns 설명, 표에 없는 SaaS·클라우드면 기능 이름으로 만든 문장
 */
export function description(d: Descriptor, L: Say): string {
  const known = DESCRIPTIONS[d.provider];
  if (known) return L(known[0], known[1]);
  const names = (Object.keys(d.purposes) as Purpose[]).map(p => featureName(p, L));
  return L(`${josa(names.join(" · "), "을/를")} 지원합니다.`, `Supports ${names.join(", ")}.`);
}

// 콘텐츠 검사 카드에서 검사 위치 이름 대신 쓰는 설명 [카드 한국어, 카드 영어, 풍선 한국어, 풍선 영어]: 카드에는 다른 카드처럼 짧은 명사,
// 무엇인지 풀어 쓴 글은 풍선
const SCAN_CARD: Record<string, [string, string, string, string]> = {
  s3_compatible: ["버킷 객체", "Bucket objects",
    "AWS가 아닌 S3 API 저장소 — MinIO·Ceph·NetApp StorageGRID·Wasabi·NCP Object Storage 등. 주소와 접근 키로 연결해 버킷 객체를 검사합니다.",
    "S3 API storage other than AWS — MinIO, Ceph, NetApp StorageGRID, Wasabi, NCP Object Storage and more. Connects with an address and access key and scans bucket objects."],
};

/**
 * 콘텐츠 검사 카드 설명
 *
 * @param d SaaS·클라우드 설명
 * @param L 언어 선택 함수
 * @returns 따로 적은 카드 글과 풍선 글, 없으면 undefined(카드는 검사 위치 이름을 보인다)
 */
export function scanCardText(d: Descriptor, L: Say): { text: string; tip: string } | undefined {
  const known = SCAN_CARD[d.provider];
  return known ? { text: L(known[0], known[1]), tip: L(known[2], known[3]) } : undefined;
}

/**
 * 기능 이름
 *
 * @param p 기능(inventory·exposure)
 * @param L 언어 선택 함수
 * @returns 이름(예: "발급 목록 수집")
 */
export function featureName(p: Purpose, L: Say) {
  return { inventory: L("발급 목록 수집", "Inventory collection"), exposure: L("평문 노출 탐지", "Plaintext exposure detection") }[p];
}

/**
 * 기능의 짧은 이름, 개수를 주면 함께 적는다
 *
 * @param p 기능
 * @param L 언어 선택 함수
 * @param count 발급 목록 유형 수나 노출 탐지 위치 수, 0이면 적지 않는다
 * @returns 짧은 이름(예: "노출 탐지 3곳")
 */
export function capName(p: Purpose, L: Say, count = 0) {
  if (p === "inventory" && count) return L(`발급 목록 ${count}종`, `Inventory · ${count} type${count === 1 ? "" : "s"}`);
  if (p === "exposure" && count) return L(`노출 탐지 ${count}곳`, `Detection · ${count} location${count === 1 ? "" : "s"}`);
  return { inventory: L("발급 목록", "Inventory"), exposure: L("노출 탐지", "Exposure detection") }[p];
}


/** 기능 활성화 여부는 연동 자체의 정상·오류 상태와 구분한다. */
export const featureState = (enabled: boolean, L: Say) => enabled ? L("활성화", "Enabled") : L("비활성화", "Disabled");

/** 연동 현황 표의 열 제목과 좁은 화면의 항목 이름을 같은 기준으로 표시한다. */
export function integrationColumns(L: Say) {
  return {
    target: L("연동 대상", "Integration target"),
    features: L("기능", "Features"),
    method: L("연동 방식", "Method"),
    status: L("연동 상태", "Status"),
    last: L("마지막 수집", "Last run"),
    result: { exposure: L("검사 대상", "Scan targets"), account: L("수집 결과", "Results") },
  };
}

const SHORT: Record<string, [string, string]> = {
  github_app: ["GitHub App", "GitHub App"], token: ["토큰", "Token"], integration: ["통합 토큰", "Integration token"],
  role: ["계정별 수집 역할", "Per-account collection roles"], sso: ["SSO", "SSO"], runtime: ["서버 AWS 신원", "Server AWS identity"], customer_cli: ["사내 CLI", "On-premises CLI"],
  private_key_jwt: ["서비스 앱(개인 키)", "Service app (key)"], made_key: ["서비스 앱", "Service app"],
  group_token: ["그룹 토큰", "Group token"], service_account_token: ["서비스 계정 토큰", "Service account token"],
  service_account: ["서비스 계정 키", "Service account key"], access_key: ["접근 키", "Access key"], api_token: ["API 토큰", "API token"],
};

/**
 * 인증 방식의 짧은 이름
 *
 * @param method 인증 방식
 * @param L 언어 선택 함수
 * @returns 짧은 이름, 표에 없으면 방식의 이름, 방식이 없으면 "—"
 */
export function methodShort(method: Pick<Method, "id" | "label" | "label_ko"> | undefined, L: Say) {
  if (!method) return "—";
  const known = SHORT[method.id];
  // 서버가 준 이름에 괄호 설명이 붙어 있으면 칩에는 앞부분만("수집 토큰(GitLab.com은 …)" → "수집 토큰"), 전체는 풍선(methodTip)
  const head = (label: string) => label.replace(/\s*\(.*\)\s*$/, "") || label;
  return known ? L(known[0], known[1]) : L(head(method.label_ko), head(method.label));
}

/** 짧은 이름만으로 뜻이 잘 안 드러나는 방식의 풍선 설명 */
const METHOD_TIP: Record<string, [string, string]> = {
  role: ["CreMore가 계정마다 만든 읽기 전용 수집 역할을 맡아 읽습니다.", "CreMore assumes a read-only collection role created in each account."],
  made_key: ["CreMore가 만든 키로 인증하는 Okta 서비스 앱입니다.", "An Okta service app that authenticates with a key CreMore made."],
  private_key_jwt: ["직접 만든 개인 키로 인증하는 Okta 서비스 앱입니다.", "An Okta service app that authenticates with a private key you made."],
  made_certificate: ["CreMore가 만든 인증서로 로그인하는 Entra 앱 등록입니다.", "An Entra app registration that signs in with a certificate CreMore made."],
  runtime: ["CreMore 서버가 이미 가진 AWS 신원(인스턴스 역할 · 작업 역할 · 환경 변수 키)으로 이 계정 하나를 바로 읽습니다.",
    "Reads this one account directly with the AWS identity the CreMore server already has (instance role, task role or environment keys)."],
};

/**
 * 인증 방식의 풍선 설명
 *
 * @param method 인증 방식
 * @param L 언어 선택 함수
 * @returns 따로 적은 설명, 없으면 방식의 긴 이름
 */
export function methodTip(method: Pick<Method, "id" | "label" | "label_ko"> | undefined, L: Say) {
  if (!method) return undefined;
  const known = METHOD_TIP[method.id];
  return known ? L(known[0], known[1]) : L(method.label_ko, method.label);
}

/** CreMore가 자격증명을 갖지 않는 방식: 고객 자신의 환경이 읽는다 */
export const CUSTOMER_SIDE = new Set(["customer_cli"]);


/** 준비할 것 한 줄: 무엇을, 누가 만들거나 승인하는지, 선택이면 언제 필요한지.
 *  needed: 어느 기능을 준비하는 데 필요한지(없어도 연동은 저장되고 그 기능만 보류된다) */
export type PrepareItem = { what: string; who?: string; optional?: string; needed?: string };

export const slackPreparation = (L: Say): PrepareItem[] => [
    { what: L("워크스페이스에 앱을 설치할 수 있는 Slack 계정. 앱 설치를 제한한 워크스페이스면 Slack 관리자의 승인", "A Slack account that can install apps in the workspace. Where app installs are restricted, a Slack admin's approval"),
      who: L("워크스페이스 관리자", "Workspace admin") },
    { what: L("탐지 알림을 받을 채널", "The channel that receives detection alerts"), who: L("보안 담당자", "Security team"),
      optional: L("탐지 알림을 켤 때만. 공개 채널 참여와 실시간 검사는 봇을 추가하면 바로 켜집니다", "Only when turning on detection alerts. Joining public channels and live scanning start as soon as the bot is added") }];

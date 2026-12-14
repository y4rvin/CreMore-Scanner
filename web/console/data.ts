"use client";
import { POLL_DEFAULT_MS, POLL_FAST_MS, POLL_STANDARD_MS } from "@/lib/client-config";

/* 콘솔의 데이터 읽기·변경과 거절 사유 문구
 *
 * 모든 요청은 lib/dashboard-api를 거쳐 Next.js 프록시(/api/backend)로 가고 자격증명은 프록시가 붙인다.
 * 권한은 API가 정하고 콘솔은 그 결과를 따른다.
 * 1. useApi는 경로 하나를 읽는다. 새로 읽는 동안 마지막 정상 응답을 유지하고, 요청하면 주기적으로 다시 읽으며,
 *    콘솔 어디서든 변경을 저장하면(useSaved) 다시 읽는다. 읽기가 401을 받으면 세션 관문으로 넘긴다.
 *    useRunsFinished는 수집·검사가 끝나는 것을 보고 같은 길로 다시 읽는다
 * 2. send·sendKeyed는 변경 요청을 보낸다. 본문이 없어도 Content-Type: application/json을 붙인다(lib/dashboard-api의 request —
 *    로그인 없는 API가 다른 사이트의 폼 전송을 막는 규칙). 바로 적용되고 200 본문이 온다(다시 로그인 단계가 없다)
 * 3. reasonText 등은 API가 앞에 붙인 고정 코드("CODE: 문장")를 읽는 사람의 언어로 바꾼다
 */

import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";

import { api, apiFile, DashboardAPIError, randomId } from "@/lib/dashboard-api";
import type { Say } from "@/console/text";

type PendingReads = Map<string, Promise<unknown>>;
type ReadOptions = { every?: number; refreshKey?: number };
type Changes = { revision: number; reads: PendingReads; saved: () => void };
export const ChangesContext = createContext<Changes>({ revision: 0, reads: new Map(), saved: () => {} });

/** 저장 횟수(revision)와 저장·인증 끊김 알림을 콘솔 전체에 나눠 주는 컨텍스트 */

/**
 * 변경을 저장했다고 알리는 함수를 돌려줌, 부르면 열린 화면의 읽기가 모두 다시 돈다
 *
 * @returns 저장 알림 함수
 */
export function useSaved() {
  return useContext(ChangesContext).saved;
}

/** 세션 안에서 같은 종류·revision·경로의 진행 중인 읽기가 있으면 그것을 나눠 쓰고, 없으면 새로 읽음 */
function shared<T>(reads: PendingReads, path: string, revision: number, read: (path: string, init?: RequestInit) => Promise<T>, kind: string): Promise<T> {
  // 저장 전에 시작한 읽기는 저장 뒤의 읽기를 대신할 수 없다(키에 revision을 넣는 이유).
  const key = `${kind}:${revision}:${path}`;
  const pending = reads.get(key);
  if (pending) return pending as Promise<T>;
  const request = read(path).finally(() => {
    if (reads.get(key) === request) reads.delete(key);
  });
  reads.set(key, request);
  return request;
}

/** 읽기 결과: 값·오류·첫 읽기 중 여부와, 다시 읽기(reload)·변경 결과로 바꿔 넣기(replace) */
type Loaded<T> = {
  data: T | undefined;
  lastReadAt: string | null;
  error: unknown;
  loading: boolean;
  reload: () => void;
  replace: (value: T | ((current: T | undefined) => T)) => void;
};

/**
 * API 경로 하나를 JSON으로 읽음
 *
 * @param path /api/backend 아래 경로, null이면 읽지 않는다
 * @param options every: 다시 읽는 간격(ms, 기본 10초), 0이면 주기·포커스·저장 때 다시 읽지 않는다
 * @returns 읽기 결과(Loaded)
 */
export function useApi<T>(path: string | null, options: ReadOptions = {}): Loaded<T> {
  return useRead<T>(path, api<T>, "json", options);
}

/**
 * 읽는 방법을 read로 받는 useApi: 콘솔 세션 밖의 페이지는 자기 방식으로 읽는다
 *
 * @param path 읽을 경로, null이면 읽지 않는다
 * @param read 읽기 함수, 바뀌지 않는(stable) 함수여야 한다
 * @param kind 같은 경로를 읽는 다른 읽기와 공유 요청을 나누는 이름(예: "json", "page")
 * @param options every: useApi와 같다
 * @returns 읽기 결과(Loaded), 경로가 바뀐 직후에는 이전 경로의 값을 보이지 않는다
 */
function useRead<T>(path: string | null, read: (path: string, init?: RequestInit) => Promise<T>, kind: string, options: ReadOptions): Loaded<T> {
  const { revision, reads } = useContext(ChangesContext);
  const [data, setData] = useState<T | undefined>(undefined);
  const [lastReadAt, setLastReadAt] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState<boolean>(path !== null);
  const [tick, setTick] = useState(0);
  const generation = useRef(0);
  const shown = useRef<string | null>(null);
  const hasValue = useRef(false);
  // every:0은 사용자가 직접 누른 조회다. 창 포커스나 다른 곳의 저장 때문에 SaaS·클라우드를 다시 부르면 안 된다
  const readRevision = options.every === 0 ? 0 : revision;
  const every = options.every ?? POLL_DEFAULT_MS;
  const { refreshKey } = options;

  useEffect(() => {
    if (shown.current !== path) setLastReadAt(null);
    if (path === null) { setData(undefined); setError(null); hasValue.current = false; shown.current = null; setLoading(false); return; }
    let cancelled = false;
    const current = ++generation.current;
    if (shown.current !== path) { setData(undefined); setError(null); hasValue.current = false; shown.current = path; }
    setLoading(!hasValue.current);
    shared<T>(reads, path, readRevision, read, kind).then(value => {
      if (cancelled || current !== generation.current) return;
      hasValue.current = true;
      setLastReadAt(new Date().toISOString());
      setData(value); setError(null); setLoading(false);
    }).catch(reason => {
      if (cancelled || current !== generation.current) return;
      setError(reason); setLoading(false);
    });
    return () => { cancelled = true; };
  }, [path, tick, readRevision, reads, read, kind, refreshKey]);

  useEffect(() => {
    if (!every || path === null) return;
    const refresh = () => {
      if (document.visibilityState === "visible") setTick(value => value + 1);
    };
    const timer = window.setInterval(refresh, every);
    window.addEventListener("focus", refresh);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", refresh);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [every, path]);

  const invalidate = useCallback(() => {
    generation.current++;
    if (path !== null) reads.delete(`${kind}:${readRevision}:${path}`);
  }, [path, readRevision, kind, reads]);
  const reload = useCallback(() => {
    // 변경 전에 요청한 스냅샷을 명시적 새로고침이 재사용하면 안 된다
    invalidate();
    setTick(value => value + 1);
  }, [invalidate]);
  const replace = useCallback((value: T | ((current: T | undefined) => T)) => {
    if (path === null || shown.current !== path) return;
    // 변경 요청이 돌려준 확정 결과를 아직 진행 중인 이전 읽기가 덮어쓰면 안 된다
    invalidate();
    hasValue.current = true;
    setData(value); setError(null); setLoading(false);
  }, [path, invalidate]);
  const currentPath = shown.current === path;
  return { data: currentPath ? data : undefined, error: currentPath ? error : null,
    lastReadAt: currentPath ? lastReadAt : null,
    loading: currentPath ? loading : path !== null, reload, replace };
}

/**
 * 수집·검사 실행을 따라가다 무엇이 끝나면 열린 화면의 읽기를 모두 곧바로 다시 돌림 — 마지막 수집 시각·상태·결과가
 * 새로 고침 없이 바뀐다
 *
 * 진행 중인 실행이 있으면 POLL_FAST_MS, 없으면 POLL_STANDARD_MS마다 진행 수와 마지막 완료 시각을 읽는다(탭이 보일 때만).
 * 마지막 완료 시각이 바뀌면(두 번 읽는 사이에 시작해 끝난 짧은 실행도) 저장 알림(useSaved)과 같은 길로 다시 읽는다.
 */
export function useRunsFinished(): void {
  const saved = useSaved();
  const [running, setRunning] = useState(false);
  const runs = useApi<{ active_count: number; last_completed_at: string | null }>("scan-runs/page?limit=1&active_only=true",
    { every: running ? POLL_FAST_MS : POLL_STANDARD_MS });
  const count = runs.data?.active_count, done = runs.data?.last_completed_at;
  const seen = useRef<string | null | undefined>(undefined);
  useEffect(() => { if (count !== undefined) setRunning(count > 0); }, [count]);
  useEffect(() => {
    if (done === undefined) return;
    if (seen.current !== undefined && seen.current !== done) saved();
    seen.current = done;
  }, [done, saved]);
}

/**
 * JSON 본문을 실은 변경 요청
 *
 * @param path /api/backend 아래 경로
 * @param method HTTP 메서드
 * @param body 보낼 값, 없으면 본문 없이 보낸다
 * @returns 응답 본문(JSON)
 * @throws DashboardAPIError 서버가 거절하면 그 사유와 상태 코드
 */
export function send<T>(path: string, method: "POST" | "PUT" | "PATCH" | "DELETE", body?: unknown): Promise<T> {
  return api<T>(path, { method, body: body === undefined ? undefined : JSON.stringify(body) });
}

/**
 * 첨부 파일 하나를 받는다(실패하면 다른 요청과 같은 DashboardAPIError)
 *
 * @param path /api/backend 아래 경로
 * @returns 받은 파일
 */
export function getFile(path: string): Promise<Blob> {
  return apiFile(path);
}

/**
 * Idempotency-Key를 붙인 변경 요청(제어면 API는 모든 변경에 이 키를 받는다)
 *
 * @param path /api/backend 아래 경로
 * @param method HTTP 메서드
 * @param body 보낼 값
 * @returns 응답 본문(JSON)
 */
export function sendKeyed<T>(path: string, method: "POST" | "PATCH" | "DELETE" | "PUT", body?: unknown): Promise<T> {
  return api<T>(path, { method, body: body === undefined ? undefined : JSON.stringify(body), headers: { "Idempotency-Key": randomId() } });
}


// 운영자가 만날 수 있는 거절 사유, API가 앞에 붙이는 고정 코드("CODE: 문장")별 [한국어, 영어]
const REASONS: Record<string, [string, string]> = {
  SVN_HOOK_ADDRESS_REQUIRED: ["이 설치에는 알림 받기 주소(HOOK_PUBLIC_HOST)가 없어 SVN 서버가 부를 주소가 없습니다.", "This installation has no notification address (HOOK_PUBLIC_HOST), so SVN servers have no address to call."],
  ARTIFACT_DISK_SPACE: ["서버 임시 폴더의 여유가 모자랍니다. 여유를 늘린 뒤 다시 올리세요.", "The server's temporary folder is short of space. Free some and upload again."],
  ARTIFACT_UPLOAD_LIMIT: ["배포물 크기가 이 설치의 업로드 한도를 넘었습니다. 관리자에게 업로드 한도를 확인해 달라고 요청하세요.", "The build exceeds this installation's upload limit. Ask an administrator to check the upload limit."],
  ARTIFACT_UPLOAD_CONCURRENCY_LIMIT: ["동시에 올릴 수 있는 배포물 수에 도달했습니다. 진행 중인 업로드가 끝난 뒤 다시 시도하세요.", "The concurrent build upload limit was reached. Try again after an upload finishes."],
  ARTIFACT_UPLOAD_TIMEOUT: ["배포물 수신 시간이 이 설치의 한도를 넘었습니다. 연결을 확인하고 다시 시도하거나 관리자에게 수신 시간 제한을 확인해 달라고 요청하세요.", "The build upload exceeded this installation's time limit. Check the connection and retry, or ask an administrator to check the upload timeout."],
  VALIDATION_FAILED: ["입력한 값과 요청 조건을 확인하세요.", "Check the input values and request conditions."],
  FORBIDDEN: ["이 작업을 할 권한이 없습니다.", "You do not have permission for this action."],
  GITHUB_UNAVAILABLE: ["GitHub에 닿지 못했습니다. 잠시 뒤 다시 시도하세요.", "Could not reach GitHub. Try again shortly."],
  GITHUB_REPOSITORY_UNAVAILABLE: ["선택한 저장소를 GitHub 조직의 PAT 선택기에서 확인할 수 없습니다. 저장소 이름과 접근 권한을 확인하세요.", "A selected repository could not be verified in GitHub's organization PAT picker. Check its name and access."],
  SCHEMA_UPGRADE_REQUIRED: ["데이터베이스 스키마를 업그레이드해야 합니다. 설치 진단의 명령을 실행하세요.", "The database schema needs an upgrade. Run the command in the installation checks."],
  SCHEMA_CURRENT: ["데이터베이스 스키마가 현재 버전입니다.", "The database schema is current."],
  HYPERV_PORT_RESERVED: ["선택한 포트가 Hyper-V 예약 대역에 있습니다. 설치 진단의 대체 포트를 사용하세요.", "A selected port is reserved by Hyper-V. Use the alternative port from installation checks."],
  HYPERV_PORTS_FREE: ["사용할 포트가 Hyper-V 예약 대역과 겹치지 않습니다.", "The selected ports do not overlap Hyper-V reserved ranges."],
  AWS_READ_PENDING: ["수집 프로세스가 아직 조회 중입니다. 작업 서비스(worker) 상태를 확인한 뒤 다시 확인하세요.", "The collection process is still reading. Check the worker status, then check again."],
  SLACK_SCOPE_MISSING: ["Slack 봇에 channels:read와 groups:read 권한이 없어 채널을 확인할 수 없습니다. DM은 그대로 보냅니다.", "The Slack bot lacks channels:read and groups:read, so channels cannot be checked. DMs still go out."],
  SLACK_IS_ARCHIVED: ["보관된 Slack 채널이라 올리지 못했습니다.", "The Slack channel is archived, so nothing was posted."],
  SLACK_MSG_TOO_LONG: ["Slack이 메시지가 너무 길다고 거절했습니다.", "Slack refused the message as too long."],
  SLACK_THREAD_NOT_FOUND: ["Slack에서 그 글의 스레드를 찾지 못했습니다.", "Slack could not find the post's thread."],
  SLACK_CANNOT_REPLY_TO_MESSAGE: ["Slack이 그 글에 답글을 달 수 없다고 거절했습니다.", "Slack does not allow replies to that post."],
  ANNOTATIONS_CHANGED: ["다른 사람이 먼저 바꿨습니다. 새로 불러온 내용에서 다시 적용하세요.", "Someone changed this first. Apply your change again on the reloaded version."],
  FINDING_NOT_ACKNOWLEDGED: ["검토를 시작한 뒤에 바꿀 수 있습니다.", "Start the review first."],
  TEXT_CONTAINS_CREDENTIAL: ["비밀값으로 보이는 문자열이 있어 저장하지 않았습니다. 지운 뒤 다시 저장하세요.", "It contains what looks like a secret value, so it was not saved. Remove it and save again."],
  TEXT_CONTROL_CHARACTERS: ["입력할 수 없는 문자가 있습니다.", "It contains characters that cannot be saved."],
  TAG_INVALID: ["태그는 40자 이내의 글자로 입력하세요.", "Use a tag of up to 40 characters."],
  DUE_DATE_OUT_OF_RANGE: ["회신 기한은 오늘부터 1년 안으로 정하세요.", "Choose a reply date within a year from today."],
  DETECTOR_UNKNOWN: ["없는 탐지 룰입니다.", "That detection rule does not exist."],
  RESCAN_OUT_OF_SCOPE: ["이 위치는 승인된 검사 범위 밖이라 다시 검사할 수 없습니다.", "This location is outside the approved scan scope, so it cannot be rescanned."],
  RULE_NAME_TAKEN: ["같은 이름의 룰이 이미 있습니다.", "A rule with that name already exists."],
  STAGE_GUARD_FAILED: ["다음 단계로 가기 위한 조건이 아직 맞지 않습니다.", "The conditions for the next step are not met yet."],
  RATE_LIMITED: ["요청이 너무 잦습니다. 잠시 뒤 다시 시도하세요.", "Too many requests. Try again shortly."],
  IDEMPOTENCY_KEY_REUSED: ["같은 요청 키로 다른 내용을 보냈습니다. 새로 불러온 뒤 다시 시도하세요.", "The same request key was reused with different content. Reload and try again."],
  VERSION_CONFLICT: ["다른 사람이 먼저 바꿨습니다. 새로 불러온 뒤 다시 시도하세요.", "Someone changed it first. Reload and try again."],
  PLAN_CHANGED: ["요청 뒤 내용이 바뀌었습니다. 최신 내용을 확인한 뒤 다시 결정하세요.", "The request changed after it was made. Review the latest and decide again."],
  REQUEST_HOST_REFUSED: ["이 주소로는 콘솔을 쓸 수 없습니다. 설치 때 정한 콘솔 주소로 여세요.", "This address is not allowed. Open the console at the address set during installation."],
  CROSS_ORIGIN_REFUSED: ["다른 사이트에서 보낸 요청이라 받지 않았습니다. 콘솔 주소에서 다시 하세요.", "Refused a request from another site. Try again from the console address."],
  JSON_BODY_REQUIRED: ["요청 형식이 맞지 않습니다. 화면을 새로 불러온 뒤 다시 하세요.", "The request format is wrong. Reload and try again."],
  GITLAB_OAUTH_STATE_INVALID: ["이 브라우저에서 시작한 연결이 아니거나 시간이 지났습니다. 연결 창에서 다시 시작하세요.", "This connection did not start in this browser or has expired. Start again from the connection window."],
  GITLAB_OAUTH_APP_INVALID: ["Application ID나 Secret이 맞지 않습니다. GitLab 앱 화면의 값을 다시 넣으세요.", "The Application ID or Secret does not match. Enter the values from the GitLab application page again."],
  GITLAB_OAUTH_CODE_REJECTED: ["GitLab이 승인 코드를 받지 않았습니다. Redirect URI와 Secret을 확인하고 다시 연결하세요.", "GitLab rejected the code. Check the Redirect URI and Secret, then connect again."],
  GITLAB_OAUTH_UNAVAILABLE: ["GitLab에 닿지 못했습니다. 잠시 뒤 다시 연결하세요.", "GitLab could not be reached. Try again shortly."],
  OAUTH_RECONNECT_REQUIRED: ["OAuth 앱 연결은 연결 창에서 다시 연결하세요. GitLab에서 Secret을 새로 만들었으면 그 창의 Secret 칸에 넣으세요.", "Reconnect OAuth application connections from the connection window. If you created a new Secret in GitLab, enter it there."],
  CONNECTION_DISABLED: ["사용 중지된 연동입니다. 먼저 다시 켜세요.", "This integration is turned off. Turn it on first."],
  JOB_NOT_STOPPABLE: ["이미 끝난 작업입니다.", "This job has already finished."],
  SCOPE_PLAN_STALE: ["실행 계획이 만료됐습니다. 다시 준비하세요.", "The plan expired. Prepare it again."],
  SCOPE_VERSION_CONFLICT: ["다른 사람이 먼저 저장했습니다. 새로 불러온 뒤 다시 적용하세요.", "Someone saved first. Reload and apply again."],
  SETTING_CHANGED_MEANWHILE: ["이 화면을 연 뒤 다른 관리자가 이 설정을 저장했습니다. 새로 불러온 뒤 다시 저장하세요.", "Another administrator saved this setting after you opened this screen. Reload it and save again."],
  AWS_LOGIN_REQUIRED: ["CreMore의 AWS 로그인이 필요합니다.", "CreMore needs to sign in to AWS."],
  VERIFICATION_LOCKED: ["이 설치는 검증을 설정에서 끈 상태로 고정했습니다.", "This installation keeps verification off in its configuration."],
  TRIGGER_QUEUE_URL_INVALID: ["SQS 큐 URL은 https://sqs.<리전>.amazonaws.com/<계정 12자리>/<큐 이름> 형식입니다.", "An SQS queue URL is https://sqs.<region>.amazonaws.com/<12-digit account>/<queue name>."],
  TRIGGER_CHANGE_FEED_MINUTES_INVALID: ["변경 내역 조회 주기는 1분부터 1,440분까지입니다.", "A change feed runs every 1 to 1,440 minutes."],
  TRIGGER_PROFILE_INVALID: ["검사 범위를 다시 고르세요.", "Choose the scan scope again."],
  TRIGGER_PROFILE_NOT_APPROVED: ["승인된 검사 범위만 묶을 수 있습니다.", "Only an approved scan scope can be bound."],
  AUTH_SETTINGS_FIXED_WHILE_IN_USE: ["연결된 수집이 있는 동안에는 인증 방식을 바꿀 수 없습니다.", "The sign-in method cannot change while collections use it."],
  CONTENT_SOURCE_ALREADY_EXISTS: ["같은 대상의 노출 탐지 연결이 이미 있습니다.", "An exposure detection connection for the same target already exists."],
  REVISION_CONFLICT: ["다른 사람이 먼저 바꿨습니다. 새로 불러온 뒤 다시 적용하세요.", "Someone changed this first. Reload and apply again."],
  NOT_FOUND: ["찾을 수 없습니다.", "Not found."],
  SIEM_NOT_CONFIGURED: ["이 설치에서 이벤트를 받아 가는 SIEM·웹훅 출력이 없습니다. 설정에서 SIEM 전송을 연결하세요.", "No SIEM or webhook destination takes events from this installation. Connect SIEM delivery in settings."],
  // CreMore가 직접 보내는 담당자 연락
  CONTACT_CHANNEL_NOT_SET_UP: ["이 채널은 CreMore 발송이 설정되지 않았습니다. 관리자가 연동 서비스의 기타 설정 > 연락 발송에서 설정합니다.",
    "This channel is not set up. An administrator sets it up under Integrations > Other settings > Contact delivery."],
  CONTACT_RECIPIENT_NOT_ALLOWED: ["허용한 도메인의 주소와 허용한 Slack 채널로만 보낼 수 있습니다.", "Only addresses in the allowed domains and the allowed Slack channels can receive it."],
  CONTACT_RATE_LIMITED: ["한 시간에 보낼 수 있는 수를 넘었습니다. 잠시 뒤 다시 보냅니다.", "You reached the hourly sending limit. Send again later."],
  CONTACT_TIMED_OUT: ["보내는 데 시간이 너무 걸려 멈췄습니다.", "Sending took too long and stopped."],
  CONTACT_SLACK_CHANNELS_INVALID: ["Slack 채널은 #이름(소문자) 또는 채널 ID로 적으세요.", "List Slack channels as #name (lower case) or channel ID."],
  SMTP_AUTH_UNSUPPORTED: ["메일 서버가 로그인을 지원하지 않습니다. 계정을 비우거나 보안 연결을 바꾸세요.", "The mail server does not offer sign-in. Leave the account empty or change the security setting."],
  CONTACT_ADDRESS_INVALID: ["받는 주소가 메일 주소 형식이 아닙니다.", "The recipient is not a valid mail address."],
  CONTACT_RECIPIENTS_INVALID: ["받는 곳은 1곳부터 20곳까지입니다.", "Send to 1 to 20 recipients."],
  CONTACT_SUBJECT_INVALID: ["제목은 200자 이내의 한 줄로 적으세요.", "The subject is one line of up to 200 characters."],
  CONTACT_MESSAGE_INVALID: ["내용은 4,000자 이내의 글로 적으세요.", "The message is text of up to 4,000 characters."],
  CONTACT_SECRET_UNAVAILABLE: ["저장한 비밀번호나 토큰을 열 수 없습니다. 관리자가 다시 저장해야 합니다.", "The saved password or token cannot be opened. An administrator saves it again."],
  CONTACT_NOT_DELIVERED: ["연락을 메일·Slack 어디로도 보내지 못했습니다. 연동 › 연락 발송 설정을 확인하세요.", "The contact could not be sent by mail or Slack. Check Integrations › Contact delivery."],
  CONTACT_DOMAINS_REQUIRED: ["메일을 쓰려면 받을 수 있는 도메인을 하나 이상 적으세요.", "List at least one domain that may receive mail."],
  CONTACT_DOMAINS_INVALID: ["도메인을 확인하세요(예: example.com).", "Check the domains (for example example.com)."],
  CREDENTIAL_NOT_FOUND: ["이 자격증명을 찾지 못했습니다. 목록을 새로 불러오세요.", "This credential was not found. Reload the list."],
  CONTACT_MAIL_INVALID: ["메일 서버 설정을 확인하세요. 계정과 비밀번호는 영문·숫자·기호로 적습니다.", "Check the mail server settings. The account and password are ASCII."],
  CONTACT_MAIL_PASSWORD_REQUIRED: ["계정이 있으면 비밀번호를 입력하세요.", "Enter the password for the account."],
  CONTACT_SLACK_TOKEN_INVALID: ["Slack 봇 토큰(xoxb-로 시작)을 확인하세요.", "Check the Slack bot token (starting with xoxb-)."],
  CONTACT_SLACK_TOKEN_REQUIRED: ["Slack 봇 토큰을 입력하세요.", "Enter the Slack bot token."],
  CONTACT_CHANNEL_INVALID: ["채널을 고르세요.", "Choose a channel."],
  SMTP_AUTH_FAILED: ["메일 서버가 로그인을 거절했습니다.", "The mail server refused the sign-in."],
  SMTP_UNAVAILABLE: ["메일 서버에 연결하지 못했습니다.", "Could not reach the mail server."],
  SMTP_RECIPIENTS_REFUSED: ["메일 서버가 받는 주소를 모두 거절했습니다.", "The mail server refused every recipient."],
  SMTP_RECIPIENT_REFUSED: ["메일 서버가 이 주소를 거절했습니다.", "The mail server refused this address."],
  SMTP_STARTTLS_UNSUPPORTED: ["메일 서버가 STARTTLS를 지원하지 않습니다. 보안 연결 방식을 바꾸세요.", "The mail server does not support STARTTLS. Change the security setting."],
  SLACK_INVALID_AUTH: ["Slack 봇 토큰이 맞지 않습니다.", "The Slack bot token is not valid."],
  SLACK_TOKEN_REVOKED: ["Slack 봇 토큰이 폐기됐습니다.", "The Slack bot token was revoked."],
  SLACK_MISSING_SCOPE: ["Slack 봇에 필요한 권한(chat:write, im:write, users:read.email)이 없습니다.", "The Slack bot lacks a needed scope (chat:write, im:write, users:read.email)."],
  SLACK_USER_NOT_FOUND: ["Slack에서 이 주소의 사용자를 찾지 못했습니다.", "No Slack user has this address."],
  SLACK_REQUEST_REFUSED: ["Slack이 요청을 거절했습니다.", "Slack refused the request."],
  SLACK_RESPONSE_LIMIT: ["Slack의 응답이 너무 커서 읽지 않았습니다.", "Slack's answer was too large to read."],
  SLACK_CHANNEL_NOT_FOUND: ["Slack 채널을 찾지 못했습니다.", "The Slack channel was not found."],
  SLACK_NOT_IN_CHANNEL: ["봇이 그 채널에 들어가 있지 않습니다.", "The bot is not in that channel."],
  SLACK_RATE_LIMITED: ["Slack 요청 한도에 걸렸습니다. 잠시 뒤 다시 보냅니다.", "Slack's rate limit was reached. Send again shortly."],
  SLACK_UNAVAILABLE: ["Slack에 연결하지 못했습니다.", "Could not reach Slack."],
  // 감사 기록(cremore/controller/activity_audit_middleware.py)
  AUDIT_RECORDING_UNAVAILABLE: ["감사 기록을 저장하지 못했습니다. 작업이 이미 처리됐을 수 있으니 상태를 확인한 뒤 다시 시도하세요.", "Could not save the audit receipt. The action may have completed; check its state before retrying."],
  INVALID_COVERAGE_REQUEST: ["이 조건으로는 찾을 수 없습니다. 필터를 지우고 다시 보세요.", "These filters cannot be used. Clear them and try again."],
  // AWS 설정(cremore/controller/aws_account_controller.py, cremore/controller/aws_scanner_identity_controller.py)
  EXTERNAL_ID_NOT_SET: ["StackSet의 공유 ExternalId를 먼저 저장하세요.", "Save the StackSet's shared ExternalId first."],
  EXTERNAL_ID_TEMPLATE_LENGTH: ["역할 템플릿은 16~128자의 ExternalId만 받습니다. 새 값을 저장하세요.", "The role template takes an ExternalId of 16 to 128 characters. Save a new one."],
  AWS_CONTROL_TOWER_INVALID_SETTINGS: ["Control Tower 홈 리전과 수명주기 큐 URL(https://sqs.<리전>.amazonaws.com/<계정>/<큐>)을 확인하세요.", "Check the Control Tower home Region and the lifecycle queue URL (https://sqs.<region>.amazonaws.com/<account>/<queue>)."],
  AWS_CONTROL_TOWER_SEPARATE_QUEUE_REQUIRED: ["수명주기 큐는 스캔 트리거의 SQS 큐와 다른 큐여야 합니다.", "The lifecycle queue must differ from the scan trigger's SQS queue."],
  PERMISSION_SET_NOT_CHOSEN: ["권한 세트를 먼저 저장하세요.", "Save a permission set first."],
  AWS_INVENTORY_INVALID_SETTINGS: ["수집 설정을 확인하세요. 간격·기간·리전·계정·버킷과 prefix가 맞아야 합니다.", "Check the collection settings: the interval, window, Regions, accounts, bucket and prefixes."],
  AWS_SCANNER_IDENTITY_NOT_APPROVED: ["CreMore가 쓰는 AWS 신원을 먼저 승인하세요(AWS 연동의 연결 확인).", "Approve the AWS identity CreMore runs as first (Test connection in the AWS integration)."],
  IDENTITY_NOT_APPROVED: ["CreMore가 쓰는 AWS 신원을 먼저 승인하세요(AWS 연동의 연결 확인).", "Approve the AWS identity CreMore runs as first (Test connection in the AWS integration)."],
  SLACK_MANIFEST_NAME_INVALID: ["앱 이름은 1~35자로 적습니다.", "The app name is 1 to 35 characters."],
  SLACK_MANIFEST_FEATURES_INVALID: ["쓸 기능을 하나 이상 고르세요.", "Choose at least one feature."],
  SLACK_MANIFEST_ADDRESS_REQUIRED: ["매니페스트에 넣을 주소가 없습니다. 설치를 마치고 돌아올 콘솔 주소(PUBLIC_HOST)가 있어야 하고, Socket Mode가 아니면 알림 받기 주소(HOOK_PUBLIC_HOST)도 있어야 합니다.", "The manifest has no address to use. It needs the console address (PUBLIC_HOST) to return to after installation and, without Socket Mode, the notification address (HOOK_PUBLIC_HOST) as well."],
  AWS_FEATURES_INVALID: ["배포 명령에 넣을 수 없는 기능입니다.", "A feature cannot be put in the deployment command."],
  AWS_ORGANIZATION_ID_INVALID: ["조직 ID는 o-로 시작하는 10~32자의 소문자·숫자입니다.", "An organization ID is o- followed by 10 to 32 lower-case letters or digits."],
  SSO_CACHE_NOT_WRITABLE: ["~/.aws/sso/cache에 쓸 수 없어 로그인을 이어 갈 수 없습니다.", "~/.aws/sso/cache cannot be written to keep the sign-in."],
  NOT_AN_IDENTITY_CENTER_IDENTITY: ["CreMore가 IAM Identity Center 권한 세트로 로그인해 있지 않습니다.", "CreMore is not signed in with an IAM Identity Center permission set."],
  IDENTITY_CENTER_START_URL_REQUIRED: ["AWS 프로필에 IAM Identity Center 시작 URL이 없습니다.", "The AWS profile has no IAM Identity Center start URL."],
  IDENTITY_CENTER_REGION_REQUIRED: ["AWS 프로필에 IAM Identity Center 리전이 없습니다.", "The AWS profile has no IAM Identity Center Region."],
  PERMISSION_SET_INVALID: ["저장된 권한 세트 이름이 올바르지 않습니다. 권한 세트를 다시 저장하세요.", "The saved permission set name is not valid. Save the permission set again."],
  AWS_REGION_INVALID: ["설치 설정 AWS_REGION이 AWS 리전 이름이 아닙니다.", "The installation's AWS_REGION is not an AWS Region name."],
  // CreMore가 키의 계정에서 세션을 열지 못하는 이유(cremore/engine/aws/account_session_engine.py, account_access_checker.py)
  ACCOUNT_OWNER_UNKNOWN: ["연결한 AWS 계정 가운데 이 키를 보고한 계정이 없습니다. 그 계정을 AWS 연동에 넣거나, 키 쌍 전체로 먼저 검증하세요.", "No connected AWS account reported this key. Add that account to an AWS integration, or verify the complete key pair first."],
  ACCOUNT_NOT_CONNECTED: ["이 키의 계정이 AWS 연동에 없습니다. 그 계정을 AWS 연동에 넣으세요.", "The key's account is not in an AWS integration. Add that account to one."],
  ACCOUNT_DISABLED: ["이 키의 계정은 AWS 연동에서 꺼져 있습니다.", "The key's account is turned off in its AWS integration."],
  ACCOUNT_NOT_VALIDATED: ["이 계정의 접근을 아직 확인하지 못했습니다. AWS 연동에서 권한을 다시 확인하세요.", "Access to this account is not confirmed yet. Check access again in the AWS integration."],
  REVALIDATION_REQUIRED: ["계정의 역할·ExternalId·권한 세트나 승인한 신원이 바뀌어 이 계정의 접근을 다시 확인해야 합니다.", "The account's role, ExternalId or permission set, or the approved identity, changed, so access to this account must be checked again."],
  ASSUME_ROLE_DENIED: ["이 계정의 역할을 맡지 못했습니다. 역할과 신뢰 정책을 확인하세요.", "The account's role could not be assumed. Check the role and its trust policy."],
  AWS_IDENTITY_CHANGED: ["CreMore의 AWS 신원이 승인한 신원과 다릅니다. 승인한 신원으로 다시 로그인하거나, AWS 연동의 연결 확인에서 지금 신원을 승인합니다.", "CreMore's AWS identity differs from the approved one. Sign in again as the approved identity, or approve the current one with Test connection in the AWS integration."],
  AWS_IDENTITY_UNAVAILABLE: ["CreMore의 AWS 신원을 확인하지 못했습니다. CreMore 실행 환경의 AWS 로그인과 프로필을 확인한 뒤 다시 시도하세요.", "CreMore's AWS identity could not be confirmed. Check the AWS sign-in and profile where CreMore runs, then try again."],
  ACCOUNT_MISMATCH: ["이 계정에서 얻은 신원이 다른 계정에 속해 있습니다. 등록한 계정 ID와 역할을 확인하세요.", "The identity obtained for this account belongs to a different account. Check the registered account ID and role."],
  ACCESS_NOT_CONFIGURED: ["이 계정에는 이 용도로 쓸 접근 방식(역할 또는 권한 세트)이 정해지지 않았습니다.", "This account has no access (a role or a permission set) set up for this purpose."],
  AWS_SSO_SESSION_UNKNOWN: ["승인할 때의 IAM Identity Center 디렉터리를 알 수 없습니다. 신원을 다시 승인하세요.", "The IAM Identity Center directory of the approval is unknown. Approve the identity again."],
  AWS_SSO_SESSION_CHANGED: ["IAM Identity Center 로그인이 승인한 디렉터리와 다릅니다.", "The IAM Identity Center sign-in is in a different directory from the approved one."],
  OUT_OF_DEPLOYMENT_SCOPE: ["이 계정은 Organizations 배포 범위 밖입니다.", "This account is outside the Organizations deployment scope."],
  ORG_ACCOUNT_REMOVED: ["이 계정은 AWS Organizations에서 빠졌습니다.", "This account has left the AWS Organization."],
  ORG_STATE_UNKNOWN: ["AWS Organizations가 이 계정의 상태를 알려 주지 않아 쓰지 않습니다.", "AWS Organizations did not report this account's state, so it is not used."],
  ORG_ACCOUNT_SUSPENDED: ["AWS Organizations에서 이 계정은 정지되어 있습니다.", "This account is suspended in AWS Organizations."],
  ORG_ACCOUNT_PENDING_CLOSURE: ["AWS Organizations에서 이 계정은 해지 대기 중입니다.", "This account is pending closure in AWS Organizations."],
  ORG_ACCOUNT_CLOSED: ["AWS Organizations에서 이 계정은 해지되었습니다.", "This account is closed in AWS Organizations."],
  ORG_ACCOUNT_PENDING_ACTIVATION: ["AWS Organizations에서 이 계정은 아직 활성화되지 않았습니다.", "This account is not activated yet in AWS Organizations."],
  SSO_ASSIGNMENT_REMOVED: ["IAM Identity Center 로그인에 이 계정이 더 이상 할당되어 있지 않습니다.", "The IAM Identity Center sign-in is no longer assigned to this account."],
  // 계정의 접근을 확인하지 않는 이유(cremore/engine/aws/account_access_checker.py의 validation_refusal)나
  // 멤버 역할로 옮기지 않는 이유(POST aws/accounts/{id}/promote)
  ORG_ACCOUNT_GONE: ["이 계정은 AWS Organizations에서 빠졌거나 해지되어 확인하지 않습니다.", "This account left or was closed in AWS Organizations, so it is not checked."],
  SSO_ASSIGNMENT_GONE: ["IAM Identity Center 로그인에 이 계정이 더 이상 할당되어 있지 않아 확인하지 않습니다.", "The IAM Identity Center sign-in is no longer assigned to this account, so it is not checked."],
  NOT_AN_IDENTITY_CENTER_ACCOUNT: ["IAM Identity Center 권한 세트로 닿는 계정만 멤버 역할로 바꿉니다.", "Only an account reached through an IAM Identity Center permission set is moved to a member role."],
  SSO_ROLE_NOT_ASSIGNED: ["이 계정에서 권한 세트로 자격증명을 받지 못했습니다. 권한 세트가 이 계정에 할당되어 있는지 확인하세요.", "No credentials could be obtained with the permission set in this account. Check that the permission set is assigned in it."],
  PERMISSION_SET_MISMATCH: ["받은 자격증명이 정해 둔 권한 세트와 다릅니다. AWS 연동에서 권한을 다시 확인하세요.", "The credentials received are a different permission set from the chosen one. Check access again in the AWS integration."],
  NO_PERMISSION_SET_RECORDED: ["이 계정에 쓸 권한 세트가 기록되어 있지 않습니다.", "No permission set is recorded for this account."],
  NO_ROLE_RECORDED: ["이 계정에 역할이 기록되어 있지 않습니다.", "No role is recorded for this account."],
  NO_EXTERNAL_ID: ["이 계정에 ExternalId가 기록되어 있지 않습니다.", "No ExternalId is recorded for this account."],
  CALLER_IDENTITY_FAILED: ["이 계정에서 얻은 신원을 읽지 못했습니다. AWS 연동에서 권한을 다시 확인하세요.", "The identity obtained for this account could not be read. Check access again in the AWS integration."],
  WORKER_AWS_NOT_CONFIGURED: ["작업 서비스(worker)에 AWS 접근이 설정되어 있지 않습니다.", "The worker has no AWS access configured."],
  AWS_ACCESS_NOT_CONFIGURED: ["이 API에는 AWS 세션을 여는 설정이 없습니다.", "This API has no AWS session set up."],
  // 메타데이터 수집의 실행(cremore/controller/metadata_coverage_controller.py)
  CONNECTION_DISABLED_OR_MISSING: ["이 수집이 꺼져 있거나 없어졌습니다.", "This collection is turned off or gone."],
  GITHUB_EXPORT_QUOTA_WAIT: ["Enterprise 전체 발급 목록 생성 한도로 대기 중입니다. 수집 현황의 새 결과 생성 가능 시각 이후 다시 요청하세요.", "The Enterprise export allowance is exhausted. Request again after the next eligibility time shown in collection status."],
  GITHUB_EXPORT_SUBMISSION_UNKNOWN: ["생성 요청의 결과가 아직 확인되지 않았습니다. 결과가 확인되거나 생성 가능 시각이 될 때까지 새로 요청하지 않습니다.", "The export submission's outcome is not confirmed yet. No new one is requested until the outcome is confirmed or the next eligibility time passes."],
  GITHUB_INVENTORY_API_CHANGED_RECOLLECT: ["GitHub 목록 API 변경으로 이전 수집을 종료했습니다. 다시 수집하면 새 Export API로 시작합니다.", "The previous collection was closed because GitHub changed its inventory API. Collect again to start with the Export API."],
  GITHUB_INSTALLATION_CHECK_NEEDS_A_FINISHED_COLLECTION: ["설치 확인은 지금 설정으로 끝난 수집이 있어야 합니다. 수집이 끝난 뒤 다시 확인하세요.", "An installation check needs a finished collection of the current settings. Check again once one has finished."],
  METADATA_COLLECTION_NOT_RUNNING: ["이 수집은 지금 진행 중이 아닙니다. 새로 불러와 상태를 확인하세요.", "This collection is not running now. Reload to see its state."],
  NATIVE_EXPORT_UNSUPPORTED: ["이 서비스의 수집은 원본 형식으로 내보내지 않습니다.", "This service's collection has no export in its own format."],
  NATIVE_EXPORT_LIMIT_USE_RECORD_PAGES: ["이 실행은 기록이 너무 많아(1만 건 또는 8MB 초과) 원본 형식으로 한 번에 내보내지 않습니다.", "This run holds too many records (over 10,000 or 8 MB) to export in the service's format at once."],
  USAGE_LOOKUP_UNAVAILABLE: ["이 설치의 이 프로세스에는 AWS 접근이 없어 실제 사용 내역을 읽을 수 없습니다.", "This installation process has no AWS access, so observed use cannot be read."],
  SECRETS_INVENTORY_UNAVAILABLE: ["이 설치의 이 프로세스에는 AWS 접근이 없어 Secrets Manager를 읽을 수 없습니다.", "This installation process has no AWS access, so Secrets Manager cannot be read."],
  SECRET_METADATA_UNAVAILABLE: ["AWS에서 이 Secret의 저장 정보를 읽지 못했습니다.", "AWS did not return this secret's storage details."],
  CONNECTION_REVISION_CONFLICT: ["이 화면을 연 뒤 수집 설정이 바뀌었습니다. 새로 불러온 뒤 다시 시도하세요.", "The collection changed after you opened this screen. Reload and try again."],
  PROVIDER_CONNECTION_CHANGED: ["이 창을 연 뒤 연결 설정이 바뀌었습니다. 창을 다시 열어 최신 설정을 확인한 뒤 저장하세요.", "The integration changed after you opened this window. Reopen it, review the latest settings, and save again."],
  PERMISSION_CHECK_REQUIRED: ["새로 선택한 자격증명 유형의 권한을 확인해야 합니다.", "Access must be checked for the newly selected credential types."],
  REQUIRED_PERMISSIONS_NOT_GRANTED: ["선택한 자격증명 유형에 필요한 권한이 확인되지 않았습니다. 아래 권한 결과를 확인하세요.", "Required access for the selected credential types was not verified. Review the access results below."],
};
// API 스키마가 거절한 요청(cremore/controller/response_helper.py의 422 오류 문구)
const INVALID_REQUEST = "request body or parameters are invalid";
// CreMore가 지금 쓸 수 없는 AWS 계정(cremore/service/aws_service.py의 open_account_session): "<code>: AWS <용도>
// access to account <id> is not available". 위 표에 문구가 없는 코드도 코드를 넣은 문장으로 읽힌다.
const ACCOUNT_REFUSAL = /^([A-Z0-9_]+): AWS [a-z]+ access to account \S+ is not available$/;

/**
 * 응답에 실린 코드(거절이 아닌 것)를 말로
 *
 * @param code 응답의 코드, 없으면 null·undefined
 * @param L 언어 선택 함수
 * @returns 문구, 등록된 문구가 없으면 null
 */
export function codeText(code: string | null | undefined, L: Say): string | null {
  const known = code ? REASONS[code] : undefined;
  return known ? L(known[0], known[1]) : null;
}

/** 서버가 돌려준 고정 오류 코드. @param error API가 던진 오류 */
export const errorCode = (error: unknown) => error instanceof DashboardAPIError ? error.message.split(":", 1)[0].trim() : "";

/**
 * 실패 코드가 뜻하는 바를 읽는 사람의 언어로
 *
 * @param code 거절 코드(예: "SCOPE_VERSION_CONFLICT")
 * @param L 언어 선택 함수
 * @returns 문구, 모르는 코드면 코드 그대로
 */
export function reasonCodeText(code: string, L: Say): string {
  const known = REASONS[code];
  return known ? L(...known) : code;
}

/**
 * 실패한 요청이 던진 값을 사람이 읽는 문장으로
 *
 * 앞의 고정 코드, AWS 계정 거절, 스키마 거절, 설치 잠금(*_MODE=disabled), 상태 코드 순으로 읽는다.
 *
 * @param error 요청이 던진 값(DashboardAPIError가 아니면 연결 실패로 본다)
 * @param L 언어 선택 함수
 * @returns 사용자에게 보일 문장
 */
export function reasonText(error: unknown, L: Say): string {
  if (error instanceof DashboardAPIError) {
    const text = error.message || "";
    const code = text.split(":", 1)[0].trim();
    const known = REASONS[code];
    if (known) return L(known[0], known[1]);
    const refused = ACCOUNT_REFUSAL.exec(text)?.[1];
    if (refused) return L(`CreMore가 지금 이 AWS 계정을 쓸 수 없습니다 (${refused}).`, `CreMore cannot use this AWS account now (${refused}).`);
    if (error.status === 422 && text === INVALID_REQUEST) return L("입력한 값을 확인하세요.", "Check the values you entered.");
    // "SCAN_SCHEDULES_MODE=disabled locks …"처럼 자기 코드 없이 설치 잠금으로 거절된 경우
    if (/^[A-Z_]+_MODE=disabled\b/.test(text)) return L(`이 설치는 설정(${text.split("=", 1)[0]})에서 이 기능을 꺼 두었습니다.`, `This installation keeps this off in its configuration (${text.split("=", 1)[0]}).`);
    if (error.status === 404) return L("찾을 수 없습니다.", "Not found.");
    if (error.status === 409) return text.includes(":") ? text.slice(text.indexOf(":") + 1).trim() : L("다른 작업과 충돌했습니다. 새로 불러온 뒤 다시 시도하세요.", "It conflicted with another change. Reload and try again.");
    if (error.status >= 500) return L("서버가 요청을 처리하지 못했습니다. 잠시 후 다시 시도하세요.", "The server could not complete the request. Try again shortly.");
    return text || L("요청을 처리하지 못했습니다.", "The request could not be completed.");
  }
  return L("서버에 연결하지 못했습니다.", "Could not reach the server.");
}

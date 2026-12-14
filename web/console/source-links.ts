/* 원본 위치로 가는 링크: 서버가 기록한 좌표로 만든다
 * 다층 방어로, SaaS·클라우드별로 승인한 모양과 맞는 링크만 연다. */

import type { SourceLocation } from "@/lib/dashboard-types";

/**
 * 노출 위치의 원본 링크를 승인한 모양일 때만 돌려줌
 *
 * 다층 방어일 뿐이다. 링크는 서버가 승인한 좌표로 만든다. finding의 임의 URL이나 저장된 original_link 덩어리를
 * 그대로 쓰지 않는다.
 *
 * @param location 노출 위치 (서버가 만든 original_link 포함)
 * @returns 열 수 있는 https 링크 (GitHub·GitLab·Gitea·Bitbucket 파일, GitLab 스니펫·위키, GitHub Actions 실행, Jenkins 빌드·작업 설정, Notion 페이지·S3 객체·Slack 메시지·Subversion 파일), 상태·모양이 맞지 않으면 null
 */
export function sourceOriginalURL(location?: SourceLocation): string | null {
  const link = location?.original_link;
  if (!link || !["AVAILABLE", "CURRENT_ONLY"].includes(link.status) || !link.requires_source_auth || !link.url) return null;
  try {
    const u = new URL(link.url);
    if (u.protocol !== "https:" || u.username || u.password) return null;
    const provider = location.source_provider.toLowerCase();
    if (provider === "svn") return svnSourceURL(location, u);
    if (provider === "gitea") return giteaSourceURL(location, u);
    if (provider === "bitbucket") return bitbucketSourceURL(location, u);
    if (provider === "gitlab") return gitlabSourceURL(location, u);
    if (provider === "jenkins") return jenkinsSourceURL(location, u);
    if (u.port) return null;
    if (provider === "github" && githubSourceHost(location, u.hostname) && !u.search && /^\/[\w.-]+\/[\w.-]+\/blob\/(?:[a-f\d]{40}|[a-f\d]{64})\/.+/i.test(u.pathname) && /^($|#L\d+(?:-L\d+)?)$/.test(u.hash)) return u.href;
    // GitHub Actions 실행 화면(그 실행의 로그)
    if (provider === "github" && githubSourceHost(location, u.hostname) && !u.search && !u.hash && /^\/[\w.-]+\/[\w.-]+\/actions\/runs\/\d+$/.test(u.pathname)) return u.href;
    if (provider === "notion" && u.hostname === "www.notion.so" && !u.search && /^\/[a-f\d]{32}$/i.test(u.pathname) && /^($|#[a-f\d]{32})$/i.test(u.hash)) return u.href;
    if (provider === "slack" && u.hostname === "app.slack.com" && !u.hash
      && /^\/client\/T[A-Z0-9]{8,20}\/[CG][A-Z0-9]{8,20}$/.test(u.pathname)
      && [...u.searchParams.keys()].every(key => ["message_ts", "thread_ts"].includes(key))
      && u.searchParams.getAll("message_ts").length === 1 && u.searchParams.getAll("thread_ts").length <= 1
      && /^\d{10,12}\.\d{6}$/.test(u.searchParams.get("message_ts") || "")
      && (!u.searchParams.has("thread_ts") || /^\d{10,12}\.\d{6}$/.test(u.searchParams.get("thread_ts") || ""))) return u.href;
    // Teams 채널 메시지(Graph chatMessage.webUrl과 같은 꼴): 질의는 tenantId·groupId·parentMessageId만
    if (provider === "teams" && u.hostname === "teams.microsoft.com" && !u.hash && /^\/l\/message\/[^/]{1,300}\/[^/]{1,200}$/.test(u.pathname)
      && [...u.searchParams.keys()].every(key => ["tenantId", "groupId", "parentMessageId"].includes(key))) return u.href;
    // 서버 검사(EC2): 그 인스턴스의 콘솔 화면
    if (provider === "ec2" && /^[a-z]{2}(?:-gov)?-[a-z]+-\d\.console\.aws\.amazon\.com$/.test(u.hostname) && u.pathname === "/ec2/home"
      && [...u.searchParams.keys()].every(key => key === "region") && /^#InstanceDetails:instanceId=i-[0-9a-f]{8,17}$/.test(u.hash)) return u.href;
    if (provider === "aws" && u.hostname === "s3.console.aws.amazon.com" && /^\/s3\/object\/[a-z\d][a-z\d.-]+$/.test(u.pathname) && !u.hash && [...u.searchParams.keys()].every((key) => ["prefix", "region", "versionId"].includes(key))) return u.href;
  } catch { /* 잘못되었거나 승인하지 않은 링크는 열지 않는다 */ }
  return null;
}

/** Subversion 링크: 서버(provider_instance_id)와 같은 https 호스트·포트, 질의는 판 하나(`?p=<판>`), 조각 없음 */
function svnSourceURL(location: SourceLocation, u: URL) {
  let server: URL;
  try { server = new URL(location.provider_instance_id || ""); } catch { return null; }
  if (server.protocol !== "https:" || server.hostname !== u.hostname || server.port !== u.port) return null;
  return !u.hash && /^\?p=\d+$/.test(u.search) && u.pathname.length > 1 ? u.href : null;
}

/** Gitea·Forgejo 링크: 서버 주소(provider_instance_id — 하위 경로 포함) 아래 `<소유자>/<저장소>/src/commit/<SHA>/<경로>`, 질의 없음, 조각은 줄 하나(`#L<n>`) */
function giteaSourceURL(location: SourceLocation, u: URL) {
  let server: URL;
  try { server = new URL(location.provider_instance_id || ""); } catch { return null; }
  const base = server.pathname.replace(/\/$/, "");
  if (server.protocol !== "https:" || server.host !== u.host || u.search || !/^($|#L\d+)$/.test(u.hash) || !u.pathname.startsWith(`${base}/`)) return null;
  return /^\/[\w.-]+\/[\w.-]+\/src\/commit\/[a-f\d]{40}\/.+/i.test(u.pathname.slice(base.length)) ? u.href : null;
}

/** GitLab 링크: 서버 주소(provider_instance_id — 포트·하위 경로 포함) 아래 `<네임스페이스>/<프로젝트>/-/blob/<SHA>/<경로>`(조각은 줄 하나
 * `#L<n>`), 또는 지금 내용인 `<프로젝트>/-/snippets/<ID>`·`<프로젝트>/-/wikis/<slug>`(조각 없음). 질의 없음 */
function gitlabSourceURL(location: SourceLocation, u: URL) {
  let server: URL;
  try { server = new URL(location.provider_instance_id || ""); } catch { return null; }
  const base = server.pathname.replace(/\/$/, "");
  if (server.protocol !== "https:" || server.host !== u.host || u.search || !u.pathname.startsWith(`${base}/`)) return null;
  const path = u.pathname.slice(base.length);
  if (/^(?:\/[\w.-]+){2,}\/-\/blob\/(?:[a-f\d]{40}|[a-f\d]{64})\/.+/i.test(path)) return /^($|#L\d+)$/.test(u.hash) ? u.href : null;
  return !u.hash && /^(?:\/[\w.-]+){2,}\/-\/(?:snippets\/\d+|wikis\/.+)$/.test(path) ? u.href : null;
}

/** Jenkins 링크: 서버 주소(provider_instance_id — 포트·하위 경로 포함) 아래 `job/<이름>/…`의 `config.xml`, 빌드의 `<번호>/console`·
 * `<번호>/parameters/`·`<번호>/artifact/<경로>`. 질의·조각 없음 */
function jenkinsSourceURL(location: SourceLocation, u: URL) {
  let server: URL;
  try { server = new URL(location.provider_instance_id || ""); } catch { return null; }
  const base = server.pathname.replace(/\/$/, "");
  if (server.protocol !== "https:" || server.host !== u.host || u.search || u.hash || !u.pathname.startsWith(`${base}/`)) return null;
  return /^(?:\/job\/[^/]+)+\/(?:config\.xml|\d+\/(?:console|parameters\/|artifact\/.+))$/.test(u.pathname.slice(base.length)) ? u.href : null;
}

/** Bitbucket 링크: Cloud는 bitbucket.org `<워크스페이스>/<저장소>/src/<SHA>/<경로>`(조각 `#lines-<n>`), Data Center는 서버 주소 아래
 * `projects/<키>/repos/<저장소>/browse/<경로>?at=<SHA>`(조각 `#<n>`) */
function bitbucketSourceURL(location: SourceLocation, u: URL) {
  let server: URL;
  try { server = new URL(location.provider_instance_id || ""); } catch { return null; }
  if (server.protocol !== "https:" || server.host !== u.host) return null;
  if (u.host === "bitbucket.org") return !u.search && /^($|#lines-\d+)$/.test(u.hash) && /^\/[\w.-]+\/[\w.-]+\/src\/[a-f\d]{40}\/.+/i.test(u.pathname) ? u.href : null;
  const base = server.pathname.replace(/\/$/, "");
  if (!u.pathname.startsWith(`${base}/`) || !/^\?at=[a-f\d]{40}$/i.test(u.search) || !/^($|#\d+)$/.test(u.hash)) return null;
  return /^\/projects\/[\w~.-]+\/repos\/[\w.-]+\/browse\/.+/i.test(u.pathname.slice(base.length)) ? u.href : null;
}

/** GitHub 링크의 host가 노출 위치의 배포(github.com · GHE.com 데이터 상주 · GHES 3.22)와 API 주소에 맞는지 */
function githubSourceHost(location: SourceLocation, host: string) {
  if (host === "github.com") return !location.provider_instance_id || location.provider_instance_id === "https://api.github.com";
  if (!["2022-11-28", "2026-03-10"].includes(location.source_api_version || "")) return false;
  const instance = location.provider_instance_id || "";
  if (location.source_deployment === "GHE_COM_DATA_RESIDENCY") return !location.source_server_version && /^api\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ghe\.com$/.test(`api.${host}`) && instance === `https://api.${host}`;
  return location.source_deployment === "GHES" && /^3\.22\.(0|[1-9][0-9]{0,3})$/.test(location.source_server_version || "") && host !== "api.github.com" && !host.endsWith(".ghe.com") && host.length <= 253 && !/^[\d.]+$/.test(host) && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(host) && instance === `https://${host}/api/v3`;
}

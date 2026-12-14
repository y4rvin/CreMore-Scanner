"use client";
import { POLL_STATUS_MS } from "@/lib/client-config";
import { useState } from "react";

/* 설치 진단 (GET operations/setup): 첫 설치에서 확인할 것을 할 일 순서대로 보인다
 * DB·작업자·암호화 키·접속 주소·첫 연결·첫 검사. 운영 상태 화면 맨 위에 늘 있고, 대시보드에는 끝나지 않은 것이 있을 때만
 * 남은 항목 이름과 운영 상태 바로 가기를 한 줄로 띄운다(화면을 가리지 않게).
 * 빠른 시작 문서는 docs/QUICKSTART.md다. */

import { reasonCodeText, reasonText, useApi } from "@/console/data";
import { Ic } from "@/console/icons";
import { AWS_ROLES_ANYWHERE_FAILURES, GCP_X509_FAILURES } from "@/console/labels";
import type { ViewProps } from "@/console/shell";
import { useLocale } from "@/components/locale";
import { downloadCsv, fmtDT, type Say } from "@/console/text";
import { useL } from "@/console/use-language";
import { Card, CardBody, ErrorLine, Loading, StateChip } from "@/console/ui";

/** 설치 진단 경로 */
const SETUP_PATH = "operations/setup";

type State = "OK" | "WARN" | "TODO" | "FAIL";
/** 설치 진단 응답 (cremore/service/operations_service.py의 setup_checks) */
type SetupChecks = { checks: { id: string; state: State; code: string; expires_at?: string; allowlist?: Allowed[]; last_error_code?: string | null; roles?: CloudRole[] }[]; ready: boolean };
/** AWS 서버 신원 항목의 역할 한 줄 (cremore/service/server_identity_service.py의 _aws — 수집 서버) */
type CloudRole = { role: string; last_error_code?: string | null };
/** 나가는 길 항목의 허용 주소 한 줄 (cremore/service/egress_service.py의 allowlist) */
type Allowed = { host: string; port: number; feature: string; side: string };

/** 허용 주소 목록을 방화벽·회사 프록시 담당에게 넘길 CSV로 받는다 */
function downloadAllowlist(rows: Allowed[]) {
  downloadCsv("cremore-allowlist.csv", [["host", "port", "side", "feature"], ...rows.map(row => [row.host, row.port, row.side, row.feature])]);
}

const TITLES: Record<string, [string, string]> = {
  database: ["데이터베이스", "Database"], worker: ["작업 서비스", "Worker"], keys: ["암호화 마스터 키", "Sealing master key"],
  address: ["접속 주소", "Address"], bind_address: ["콘솔 주소 범위", "Console bind address"], hook_address: ["변경 알림 수신 주소", "Update receiving address"], connection: ["연동 서비스 연결", "Connect a service"], scan: ["첫 검사 실행", "Run the first scan"],
  schema_revision: ["스키마 버전", "Schema revision"], hyperv_port_range: ["Hyper-V 포트 예약", "Hyper-V port range"],
  server_identity_collector: ["수집 서버 인증서", "Collection server certificate"],
  cloud_identity_aws: ["AWS 서버 신원", "AWS server identity"], cloud_identity_gcp: ["GCP 서버 신원", "GCP server identity"],
  egress_path: ["외부 통신 경로", "Outbound path"], internal_ca: ["회사 CA", "Company CA"], database_tls: ["DB 연결 암호화", "Database encryption"],
};
// 항목마다 하는 일 [한국어, 영어] — 대시보드 띠에서 이름에 마우스를 올리면 보인다(무슨 역할인지 알아야 고친다)
const ROLES: Record<string, [string, string]> = {
  database: ["탐지 결과·연결 설정·이력을 모두 저장하는 곳입니다. 끊기면 화면에 아무것도 나오지 않습니다.", "Stores findings, connection settings and history. If it is down, nothing shows."],
  worker: ["수집·검사를 뒤에서 실제로 돌리는 프로그램입니다. 멈추면 새 검사가 돌지 않습니다.", "Runs collection and scans in the background. If it stops, no new scans run."],
  keys: ["연동할 때 넣은 토큰·키를 DB에 암호화해 저장하는 열쇠입니다. 잃어버리면 저장한 연결을 다시 해야 합니다.", "Encrypts the tokens and keys saved for integrations. If lost, saved connections must be redone."],
  address: ["알림 메일·Slack에 넣는 콘솔 링크 주소입니다. 없으면 알림에서 콘솔로 바로 못 갑니다.", "The console link used in alert emails and Slack. Without it, alerts cannot link to the console."],
  bind_address: ["콘솔을 어느 주소에서 열 수 있는지 정합니다. 사내에 열 때는 HTTPS가 필요합니다.", "Where the console can be opened. Opening it on the network needs HTTPS."],
  hook_address: ["Notion·SVN이 바뀐 내용을 바로 알려 주는 주소입니다. 없어도 정해진 주기로는 수집합니다.", "Where Notion and SVN push changes. Without it, scheduled collection still runs."],
  schema_revision: ["DB 구조가 지금 프로그램과 맞는지 봅니다. 다르면 업그레이드 명령이 필요합니다.", "Checks the database structure matches this version. If not, run the upgrade command."],
  connection: ["GitHub·Slack 같은 검사할 곳을 연결합니다. 하나도 없으면 검사할 대상이 없습니다.", "Connects places to scan, such as GitHub or Slack. Without one, there is nothing to scan."],
  scan: ["연결한 곳을 처음 검사해 결과가 나왔는지 봅니다.", "Checks that a connected place has been scanned at least once."],
  egress_path: ["서버가 바깥 서비스로 나가는 길(직접 또는 회사 프록시)입니다. 막히면 연결·검증이 실패합니다.", "How the server reaches outside services (direct or company proxy). If blocked, connections and checks fail."],
  internal_ca: ["사내 인증서를 믿게 하는 파일입니다. 사내 서버에 HTTPS로 붙을 때 필요합니다.", "Lets the server trust internal certificates, needed for HTTPS to internal servers."],
  database_tls: ["서버와 DB 사이 통신을 암호화하는지 봅니다. 다른 서버의 DB라면 켜는 게 안전합니다.", "Whether server-to-database traffic is encrypted. Turn it on when the database is on another host."],
  server_identity_collector: ["클라우드(AWS·GCP)가 이 서버를 알아보는 신분증입니다. 만료되면 클라우드 수집이 멈춥니다.", "The ID clouds (AWS, GCP) use to recognise this server. If it expires, cloud collection stops."],
  cloud_identity_aws: ["인증서로 AWS 임시 권한을 받아 오는지 봅니다. 실패하면 AWS를 검사하지 못합니다.", "Whether the certificate gets temporary AWS access. If not, AWS cannot be scanned."],
  cloud_identity_gcp: ["인증서로 GCP 임시 권한을 받아 오는지 봅니다. 실패하면 GCP를 검사하지 못합니다.", "Whether the certificate gets temporary GCP access. If not, GCP cannot be scanned."],
  hyperv_port_range: ["Windows가 미리 잡아 둔 포트와 겹치는지 봅니다. 겹치면 서비스가 뜨지 않습니다.", "Whether ports overlap ranges Windows reserved. If so, services cannot start."],
};
// 이유 코드의 문장 [한국어, 영어]
const TEXTS: Record<string, [string, string]> = {
  SCHEMA_CURRENT: ["DB 스키마 버전이 코드와 같습니다.", "The database schema version matches the code."],
  SCHEMA_UPGRADE_REQUIRED: ["스키마 버전이 낮습니다. python -m cremore.main_admin db-upgrade를 실행하세요.", "The schema is outdated. Run python -m cremore.main_admin db-upgrade."],
  HYPERV_PORTS_FREE: ["사용할 포트가 Windows Hyper-V 예약 대역 밖입니다.", "The selected ports are outside Windows Hyper-V reserved ranges."],
  HYPERV_PORT_RESERVED: ["Windows Hyper-V 예약 대역과 겹칩니다. install.ps1 -Check가 제안한 대체 포트를 .env에 넣고 다시 띄우세요.", "Ports overlap Windows Hyper-V reserved ranges. Use the alternative ports suggested by install.ps1 -Check in .env and restart."],
  DATABASE_REACHABLE: ["API가 DB에 연결됩니다.", "The API reaches its database."],
  DATABASE_UNREACHABLE: ["API가 DB에 닿지 못합니다. docker compose ps에서 db가 healthy인지 보고 docker compose logs db를 확인하세요.",
    "The API cannot reach its database. Check that db is healthy in docker compose ps, then read docker compose logs db."],
  WORKER_ALIVE: ["작업 서비스(worker)가 동작 중입니다.", "A worker is running."],
  WORKER_NOT_SEEN: ["작업 서비스(worker)가 아직 보고하지 않았습니다. 막 시작했다면 1분 뒤 다시 보세요. 그래도 없으면 docker compose ps와 docker compose logs worker를 확인하세요.",
    "No worker has reported yet. If it just started, look again in a minute; otherwise check docker compose ps and docker compose logs worker."],
  WORKER_HEARTBEAT_MISSING: ["작업 서비스(worker) 신호가 3분 넘게 끊겼습니다. docker compose logs worker를 확인하고 docker compose restart worker로 다시 띄우세요.",
    "The worker has been silent for over three minutes. Read docker compose logs worker and restart it with docker compose restart worker."],
  SEALING_MASTER_CANNOT_ROTATE: ["저장한 SaaS·클라우드 토큰의 암호화 마스터 키가 자격증명 비교 키에서 만들어집니다. 자격증명 비교 키가 새면 토큰도 열립니다. README 3-1의 5단계대로 암호화 마스터 키를 따로 두세요.",
    "Stored provider tokens are sealed with a key derived from the credential comparison key, so leaking it opens them too. Keep a separate sealing key (README 3-1, step 5)."],
  SEALING_FILE: ["암호화 마스터 키가 자격증명 비교 키와 따로 키 파일(secrets/SEALING_KEY)에 있습니다. secrets/는 DB 백업과 다른 곳에 백업하세요.",
    "The sealing key is its own key file (secrets/SEALING_KEY), apart from the credential comparison key. Back up secrets/ apart from database backups."],
  SEALING_ENVIRONMENT: ["암호화 마스터 키가 자격증명 비교 키와 따로 환경 변수로 들어옵니다.", "The sealing key comes from the environment, apart from the credential comparison key."],
  SEALING_KMS: ["암호화 마스터 키가 AWS KMS에 있습니다.", "The sealing key is held in AWS KMS."],
  SEALING_PASSPHRASE: ["암호화 마스터 키를 입력한 암호문구에서 만듭니다.", "The sealing key is derived from a typed passphrase."],
  SEALING_SCOPED_PUBLIC_KEY: ["격리 설치는 공개 키로 암호화합니다.", "The isolated install's public-key sealing is in use."],
  PUBLIC_HOST_SET: ["알림의 링크가 설치 주소(PUBLIC_HOST)로 시작합니다.", "Alert links start with the installation address (PUBLIC_HOST)."],
  PUBLIC_HOST_LOCAL_ONLY: ["이 PC에서만 여는 설치라 알림 메일·Slack에 콘솔 링크가 빠집니다. 다른 PC에서도 쓰려면 설치 도구를 다시 실행해 첫 질문에 이 서버의 사내 IP를 적으세요.",
    "This install opens only on this PC, so alert emails and Slack messages carry no console link. To use it from other PCs, run the installer again and enter this server's internal IP at the first question."],
  PUBLIC_HOST_MISSING: ["설치 주소(PUBLIC_HOST)가 없거나 모양이 틀려 알림에 콘솔 링크를 넣지 못합니다. .env의 PUBLIC_HOST에 https:// 없이 사내 DNS 이름만 적거나 비워 두고(비우면 사내 IP) 설치 도구를 다시 실행하세요.",
    "The installation address (PUBLIC_HOST) is missing or malformed, so alerts carry no console link. In .env, put only the internal DNS name in PUBLIC_HOST (no https://) or leave it empty to use the internal IP, then run the installer again."],
  BIND_ADDRESS_OK: ["콘솔은 이 서버(127.0.0.1) 또는 사내 주소의 HTTPS로만 열립니다. 회사 인증서가 없으면 다른 PC의 브라우저가 처음 한 번 경고합니다.",
    "The console opens only on this server (127.0.0.1) or over HTTPS at the internal address. Without a company certificate, browsers on other PCs warn once."],
  BIND_ADDRESS_NEEDS_TLS: ["CREMORE_BIND_ADDRESS가 사내 주소인데 HTTPS 앞단이 꺼져 있습니다. cremore-setup을 다시 실행하세요.",
    "CREMORE_BIND_ADDRESS is a network address but the HTTPS front is off. Run cremore-setup again."],
  BIND_ADDRESS_WILDCARD: ["CREMORE_BIND_ADDRESS에는 0.0.0.0·::를 쓸 수 없습니다. 사내 IP 하나를 적으세요.", "CREMORE_BIND_ADDRESS cannot be 0.0.0.0 or ::. Use one internal IP."],
  HOOK_PUBLIC_HOST_SET: ["Notion·SVN 알림을 바깥 443 주소(HOOK_PUBLIC_HOST)로 받습니다.", "Notion and SVN notifications are received at the public 443 address (HOOK_PUBLIC_HOST)."],
  HOOK_PUBLIC_HOST_PORT_NOT_443: ["알림 받기 주소(HOOK_PUBLIC_HOST)에 443이 아닌 포트가 있어 받기를 준비하지 않았습니다. 앞단에서 공개 443을 안쪽 8443으로 넘기고, Notion·SVN에 등록한 주소를 443 주소로 바꿔 확인한 뒤, .env.public에서 포트를 지우세요. 그동안 수집은 주기대로 실행됩니다.",
    "The notification address (HOOK_PUBLIC_HOST) has a port other than 443, so receiving is not set up. Route public 443 to internal 8443 at the front, change the address registered in Notion and SVN to the 443 address and confirm it, then remove the port in .env.public. Scheduled collection keeps running meanwhile."],
  HOOK_PUBLIC_HOST_INVALID: ["알림 받기 주소(HOOK_PUBLIC_HOST)가 https://로 시작하는 주소 하나가 아니어서 받기를 준비하지 않았습니다(경로·쿼리 없이). 그동안 수집은 주기대로 실행됩니다.",
    "The notification address (HOOK_PUBLIC_HOST) is not a single address starting with https:// (no path or query), so receiving is not set up. Scheduled collection keeps running meanwhile."],
  CONNECTION_SAVED: ["SaaS·클라우드 연결이 있습니다.", "A provider connection is saved."],
  FIRST_CONNECTION: ["연동 서비스에서 첫 SaaS·클라우드를 연결합니다.", "Connect the first provider under Integrations."],
  SCAN_FINISHED: ["첫 검사가 끝났습니다. 결과는 노출된 자격증명 화면에서 봅니다.", "The first scan finished. What it found is under Exposed credentials."],
  FIRST_SCAN: ["연결의 마지막 단계에서 검사 대상을 저장하면 검사가 시작됩니다.", "Saving the scan targets in the connection's last step starts a scan."],
  SERVER_CERT_VALID: ["서버 인증서가 유효합니다.", "The server certificate is valid."],
  SERVER_CERT_RENEW_SOON: ["서버 인증서의 남은 기간이 유효 기간의 3분의 1보다 짧습니다. 갱신이 도는지 확인하세요.", "Less than a third of the server certificate's validity is left. Check that renewal runs."],
  SERVER_CERT_SUBJECT_UNEXPECTED: ["서버 인증서의 이름(CN)이 정한 규칙과 다릅니다. 클라우드 신뢰 정책의 CN과 맞추세요.", "The server certificate name (CN) does not follow the rule. Match the CN in the cloud trust policy."],
  SERVER_CERT_EXPIRED: ["서버 인증서가 만료됐습니다. 새 인증서를 넣으세요.", "The server certificate has expired. Put in a new certificate."],
  SERVER_CERT_UNSUITABLE: ["서버 인증서가 클라우드 조건(끝 개체, RSA 2048 이상·EC secp256r1·secp384r1, SHA-256 이상, clientAuth)에 맞지 않습니다.", "The server certificate does not meet the cloud requirements (end entity, RSA 2048+ or EC secp256r1/secp384r1, SHA-256+, clientAuth)."],
  SERVER_CERT_UNREADABLE: ["서버 인증서나 개인키 파일을 읽지 못했습니다.", "Could not read the server certificate or private key file."],
  SERVER_CERT_KEY_MISMATCH: ["개인키가 서버 인증서와 짝이 아닙니다.", "The private key does not match the server certificate."],
  SERVER_CERT_KEY_EXPOSED: ["개인키 파일을 다른 사용자가 읽을 수 있어 쓰지 않습니다. 권한을 0400으로 바꾸세요.", "Other users can read the private key file, so it is not used. Change it to 0400."],
  SERVER_CERT_KEY_UNSUPPORTED: ["수집 서버가 쓰지 못하는 키입니다. PKCS#8 형식의 EC secp256r1 또는 RSA 키로 내세요.", "The collection server cannot use this key. Issue an EC secp256r1 or RSA key in PKCS#8 form."],
  AWS_ROLES_ANYWHERE_READY: ["AWS 임시 자격을 받았습니다.", "AWS temporary credentials were received."],
  AWS_ROLES_ANYWHERE_UNSET: ["AWS IAM Roles Anywhere를 설정하지 않았습니다.", "AWS IAM Roles Anywhere is not set up."],
  AWS_ROLES_ANYWHERE_NOT_TRIED: ["AWS 임시 자격을 아직 받아 보지 않았습니다.", "AWS temporary credentials have not been tried yet."],
  AWS_ROLES_ANYWHERE_REFUSED: ["AWS 임시 자격을 받지 못한 서버가 있습니다. 아래 서버마다 적힌 할 일을 하세요.", "Some servers could not get AWS temporary credentials. Do what is listed below for each server."],
  GCP_X509_FEDERATION_READY: ["GCP 접근 토큰을 받았습니다.", "A GCP access token was received."],
  GCP_X509_FEDERATION_UNSET: ["GCP Workload Identity Federation(X.509)을 설정하지 않았습니다.", "GCP Workload Identity Federation (X.509) is not set up."],
  GCP_X509_FEDERATION_NOT_TRIED: ["GCP 접근 토큰을 아직 받아 보지 않았습니다.", "A GCP access token has not been tried yet."],
  GCP_X509_FEDERATION_REFUSED: ["GCP 접근 토큰을 받지 못했습니다. GCP 안내 문서대로 인증서 연합 설정을 다시 확인하세요.", "A GCP access token could not be received. Check the certificate federation settings against the GCP guide."],
  EGRESS_VIA_COMPANY_PROXY: ["관리 서버가 회사 송신 프록시로 나갑니다.", "The management server goes out through the company proxy."],
  EGRESS_DIRECT: ["회사 송신 프록시 없이 직접 나갑니다. 방화벽에서 허용 주소 목록을 열어 두세요.", "Calls go out directly. Open the allowed addresses in the firewall."],
  INTERNAL_CA_LOADED: ["회사 CA 파일을 읽었습니다.", "The company CA file was read."],
  INTERNAL_CA_UNREADABLE: ["회사 CA 파일을 읽지 못했습니다. PEM 인증서 파일인지 확인하세요.", "Could not read the company CA file. Check that it is a PEM certificate file."],
  DATABASE_TLS_VERIFIED: ["DB에 인증서를 확인한 암호화 연결로 붙었습니다.", "Connected to the database over an encrypted connection with a verified certificate."],
  DATABASE_TLS_UNVERIFIED: ["DB 연결은 암호화됐지만 서버 이름을 확인하지 않습니다. DB 주소에 sslmode=verify-full을 붙이세요.", "The database connection is encrypted but the server name is not checked. Add sslmode=verify-full to the database address."],
  DATABASE_TLS_OFF: ["DB 연결이 암호화되지 않았습니다. DB 주소에 sslmode=verify-full을 붙이고 회사 CA를 넣으세요.", "The database connection is not encrypted. Add sslmode=verify-full to the database address and put in the company CA."],
  DATABASE_TLS_SAME_HOST: ["같은 서버의 DB라 연결을 암호화하지 않습니다.", "The database runs on the same server, so the connection is not encrypted."],
};
const TONES: Record<State, "ok" | "warn" | "bad" | undefined> = { OK: "ok", WARN: "warn", TODO: undefined, FAIL: "bad" };
const STATE_ORDER: Record<State, number> = { FAIL: 0, WARN: 1, TODO: 2, OK: 3 };

/** 저장한 키를 쓰는 끝까지 남은 기간을 쉬운 말로 */
function expiryText(at: string, L: Say, locale: ReturnType<typeof useLocale>) {
  const left = Date.parse(at) - Date.now(), when = fmtDT(at, locale);
  if (!(left > 0)) return L(`${when}부터 마지막으로 받은 키를 쓰지 않습니다.`, `The last saved keys stopped being used at ${when}.`);
  const days = Math.floor(left / 86_400_000), hours = Math.floor(left % 86_400_000 / 3_600_000);
  const span = days ? L(`${days}일 ${hours}시간`, `${days}d ${hours}h`) : hours ? L(`${hours}시간`, `${hours}h`) : L("1시간 안", "under an hour");
  return L(`마지막으로 받은 키는 ${span} 더 씁니다(${when}까지).`, `The last saved keys are used for ${span} more (until ${when}).`);
}

/** 임시 자격을 받지 못한 AWS 역할 한 줄: 어느 서버인지와 그 마지막 실패의 까닭·할 일 */
function roleFailure(role: CloudRole, L: Say) {
  const where = L("수집 서버", "Collection server");
  const words = AWS_ROLES_ANYWHERE_FAILURES[role.last_error_code ?? ""];
  return `${where}: ${words ? L(...words) : L("그 서버의 로그에서 까닭을 확인하세요.", "Check that server's log for the reason.")}`;
}

/** 진단 항목의 상태 이름 */
function stateText(state: State, L: Say) {
  return { OK: L("정상", "Normal"), WARN: L("개선 필요", "Needs improvement"), TODO: L("할 일", "To do"), FAIL: L("동작 실패", "Not working") }[state];
}

/**
 * 설치 진단 카드
 *
 * @param go 화면 이동 (할 일의 바로 가기)
 * @param onlyUnfinished true면 끝나지 않은 것이 있을 때만 남은 항목을 한 줄로 보이고, 다 끝나면 그리지 않는다 (대시보드)
 */
export function SetupChecklist({ go, onlyUnfinished = false, open: initiallyOpen = false }: { go: ViewProps["go"]; onlyUnfinished?: boolean; open?: boolean }) {
  const L = useL(), locale = useLocale();
  const view = useApi<SetupChecks>(SETUP_PATH, { every: POLL_STATUS_MS });
  const title = L("설치 진단", "Installation check");
  const [open, setOpen] = useState(initiallyOpen);
  if (onlyUnfinished) {
    if (!view.data || view.data.ready) return null;
    // 설치 마무리 띠: 남은 일은 한 줄씩(실패 → 개선 필요 → 할 일) 까닭과 바로 가기 단추로, 끝난 일은 초록 체크로 아래 모은다.
    // 이름에 마우스를 올리면 그 항목이 하는 일이 보인다
    const checks = view.data.checks;
    const left = [...checks].filter(check => check.state !== "OK").sort((a, b) => STATE_ORDER[a.state] - STATE_ORDER[b.state]);
    const done = checks.filter(check => check.state === "OK");
    const count = (state: State) => left.filter(check => check.state === state).length;
    const fails = count("FAIL"), warns = count("WARN"), todos = count("TODO");
    const name = (id: string) => L(...(TITLES[id] ?? [id, id]));
    const tip = (id: string) => ROLES[id] ? L(...ROLES[id]) : undefined;
    const go2: Record<string, [() => void, string]> = {
      FIRST_CONNECTION: [() => go("sources"), L("연동 서비스로 가기", "Go to Integrations")],
      FIRST_SCAN: [() => go("scans"), L("수집·탐지 현황 보기", "Open collection status")],
    };
    const tone = { FAIL: "bad", WARN: "warn", TODO: "todo", OK: "ok" } as const;
    return <section className={`setup-band${fails ? " bad" : ""}`} aria-label={L("설치 마무리", "Finish setup")}>
      <div className="setup-band-h">
        <b>{L("설치 마무리", "Finish setup")}</b>
        <span className="subtle">{fails ? <span className="setup-band-err">{L(`${fails}개 오류`, `${fails} failing`)} · </span> : null}
          {warns ? L(`개선 ${warns} · `, `${warns} to improve · `) : null}{todos ? L(`할 일 ${todos} · `, `${todos} to do · `) : null}
          {L(`${checks.length}개 중 ${done.length}개 완료`, `${done.length} of ${checks.length} done`)}</span>
        <span className="setup-band-bar" aria-hidden><i style={{ width: `${checks.length ? done.length / checks.length * 100 : 0}%` }} /></span>
        <button type="button" className="link-btn setup-band-all" onClick={() => go("operations")}>{L("운영 상태 현황에서 전체 보기", "See all in Operations status")} <Ic name="right" size={15} /></button>
      </div>
      <ul className="setup-band-todo">{left.map(check => {
        // 할 일 줄은 지금 상태를 짧게(단추가 할 일을 말한다)
        const short: Record<string, [string, string]> = {
          FIRST_CONNECTION: ["연동된 서비스가 아직 없습니다.", "No service is connected yet."],
          FIRST_SCAN: ["성공한 검사가 아직 없습니다.", "No scan has succeeded yet."],
        };
        const words = short[check.code] ?? TEXTS[check.code];
        const jump = go2[check.code] ?? [() => go("operations"), L("확인 방법 보기", "How to fix")];
        return <li key={check.id} className={tone[check.state]}>
          <span className="setup-band-name" data-tip={tip(check.id)}><span className="dot" />{name(check.id)}</span>
          <span className="setup-band-why">{words ? L(...words) : reasonCodeText(check.code, L)}</span>
          <button type="button" className={`setup-band-btn${check.state === "FAIL" ? " bad" : ""}`} onClick={jump[0]}>{jump[1]} <Ic name="right" size={14} /></button>
        </li>;
      })}</ul>
      {done.length ? <ul className="setup-band-done">{done.map(check =>
        <li key={check.id} data-tip={tip(check.id)}><Ic name="checkCircle" size={14} />{name(check.id)}</li>)}</ul> : null}
    </section>;
  }
  if (view.error) return <Card title={title} className="list-card"><CardBody><ErrorLine onRetry={view.reload}>{reasonText(view.error, L)}</ErrorLine></CardBody></Card>;
  if (!view.data) return <Card title={title} className="list-card"><CardBody><Loading /></CardBody></Card>;
  const left = view.data.checks.filter(check => check.state !== "OK").length;
  // 할 일의 바로 가기
  const jump: Record<string, [() => void, string]> = {
    FIRST_CONNECTION: [() => go("sources"), L("연동 서비스", "Integrations")],
    FIRST_SCAN: [() => go("scans"), L("수집·탐지 현황", "Collection & detection status")],
    SCAN_FINISHED: [() => go("exposed"), L("노출된 자격증명", "Exposed credentials")],
    SEALING_MASTER_CANNOT_ROTATE: [() => go("settings", { section: "local" }), L("비밀값 보관 위치", "Where secrets are held")],
  };
  // 늘 한 줄(모두 정상 = 초록 정상, 아니면 노랑 개선 필요 + 남은 항목 이름), '상세 보기'로 항목을 펼친다. 사라졌다 나타나며 배치가 밀리지 않게
  const pending = view.data.checks.filter(check => check.state !== "OK");
  const failed = pending.some(check => check.state === "FAIL");
  const names = pending.map(check => L(...(TITLES[check.id] ?? [check.id, check.id]))).join(" · ");
  return <section className="card op-setup">
    <div className="op-setup-h">
      <span className="op-setup-t"><Ic name="checkList" size={16} /><b>{title}</b></span>
      {/* 진단 항목이 없으면 "정상 · 0개 항목 모두 정상"이 아니라 항목 없음 */}
      {view.data.checks.length ? <>
        <span className={`igs ${!left ? "ok" : failed ? "partial" : "warn"}`}><span className="dot" />{!left ? L("정상", "Normal") : failed ? L("동작 실패", "Not working") : L("개선 필요", "Needs improvement")}</span>
        <span className="op-setup-sum subtle">{left ? L(`${left}개 남음: ${names}`, `${left} left: ${names}`) : L(`${view.data.checks.length}개 항목 모두 정상`, `All ${view.data.checks.length} checks normal`)}</span>
      </> : <span className="igs"><span className="dot" />{L("진단 항목 없음", "No checks")}</span>}
      <button type="button" className="link-btn op-setup-tg" aria-expanded={open} onClick={() => setOpen(value => !value)}>
        {open ? L("접기", "Collapse") : L("상세 보기", "Details")} <Ic name={open ? "up" : "down"} size={14} /></button>
    </div>
    {/* 고칠 것부터(실패 → 개선 필요 → 미확인 → 정상) — 개선 필요 두 줄이 정상 17줄 사이에 묻혔다 */}
    {open ? <div className="op-setup-list">{[...view.data.checks].sort((a, b) => STATE_ORDER[a.state] - STATE_ORDER[b.state]).map(check => {
      // 실패한 항목은 "실패 코드를 보세요" 대신 그 마지막 실패의 까닭과 할 일을 보인다
      const words = (check.state === "FAIL" && check.last_error_code && GCP_X509_FAILURES[check.last_error_code]) || TEXTS[check.code];
      const link = jump[check.code];
      return <div key={check.id} className="op-setup-row">
        <div className="op-setup-txt"><b>{L(...(TITLES[check.id] ?? [check.id, check.id]))}</b>
          <p>{words ? L(...words) : reasonCodeText(check.code, L)}</p>
          {check.roles?.filter(role => role.last_error_code).map(role => <p key={role.role} className="subtle">{roleFailure(role, L)}</p>)}
          {check.expires_at ? <p className="subtle">{expiryText(check.expires_at, L, locale)}</p> : null}
          {link ? <button type="button" className="link-btn" onClick={link[0]}>{link[1]} <Ic name="right" size={15} /></button> : null}
          {check.allowlist?.length ? <button type="button" className="link-btn" onClick={() => downloadAllowlist(check.allowlist ?? [])}>
            {L("허용 주소 목록 받기(CSV)", "Download allowed addresses (CSV)")} <Ic name="download" size={15} /></button> : null}
        </div>
        <StateChip tone={TONES[check.state]}>{stateText(check.state, L)}</StateChip>
      </div>;
    })}</div> : null}
  </section>;
}

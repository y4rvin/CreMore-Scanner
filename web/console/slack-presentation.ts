import { POLL_FAST_MS } from "@/lib/client-config";
import type { Say } from "@/console/text";
/* Slack 표시 정보는 관측 시점의 메타데이터다. 작성자는 소유 계정이나 대응 담당자가 아니다. */

/** 화면 결과 조회 간격. 실제 탐지는 Slack HTTPS 이벤트를 받는 즉시 별도 수신기가 처리한다. */
export const LIVE_DLP_REFRESH_MS = POLL_FAST_MS;

/** 노출 위치에 붙는 Slack 메시지의 관측 메타데이터 (워크스페이스·채널·작성자·메시지 위치, 메시지 본문은 없다) */
export type SlackExposureView = {
  team_id: string; channel_id: string; channel_name: string; author_id: string | null; author_name: string | null;
  message_ts: string; thread_ts: string; message_url: string;
};

/** Slack 연결 상태 응답: 연결·토큰 저장 여부, 워크스페이스·봇, 알림 채널, 실시간 감시(monitoring) 상태 */
export type SlackConnectionStatus = {
  connected: boolean; token_saved: boolean; team_id: string | null; team_name: string | null;
  bot_name: string | null; verified_at: string | null; alerts_enabled: boolean;
  notification_channel: { id: string; name: string } | null;
  label?: string | null; installation_method?: "oauth" | "manual";
  monitoring: { enabled: boolean; state: string; channels: { id: string; name: string }[];
    last_event_at: string | null; last_processed_at: string | null };
};

type Location = { source_type: string; resource_name: string; location: string; author?: string | null; slack?: Pick<SlackExposureView, "channel_name" | "author_name"> };

/**
 * 저장된 정규 리소스 ID 대신 보여 줄 이름. 이전 응답·다른 SaaS·클라우드는 기존 좌표를 그대로 쓴다.
 *
 * @param exposure 노출 위치
 * @returns Slack이면 '#채널 이름', 채널 이름이 없거나 Slack이 아니면 리소스 이름 그대로
 */
export function exposureName(exposure: Location, L?: Say): string {
  if (exposure.source_type !== "slack" || !exposure.slack?.channel_name) return exposure.resource_name ?? "";
  return `#${exposure.slack.channel_name.replace(/^#+/, "")}`;
}

/**
 * Slack은 게시자, 그 밖에는 파일·페이지 경로. 식별자는 별도 정규 필드에 그대로 남는다.
 *
 * @param exposure 노출 위치
 * @returns Slack이면 '#채널 · 게시자'(게시자를 모르면 채널만), 그 밖에는 '리소스 이름 · 위치'
 */
export function exposureCaption(exposure: Location, L?: Say): string {
  if (exposure.source_type === "slack") return [exposureName(exposure), exposure.slack?.author_name || exposure.author].filter(Boolean).join(" · ");
  // 위치가 URL 원문(Notion 페이지 주소 등)이면 이름만 — 목록 아래 줄 끝에 긴 주소가 붙었다(원본은 상세의 "원본 열기")
  const name = exposure.resource_name ?? "", place = (exposure.source_type === "teams" && L ? locationWords(exposure, L) : null) ?? exposure.location ?? "";
  // 이름과 위치가 같으면 한 번만("inline · inline"·"app.apk · app.apk" 되풀이), 위치가 "이름 › …"(올린 배포물 안 파일)이면 위치만 — shortPlace와 같은 규칙
  if (/^https?:\/\//i.test(exposure.location ?? "") || place === name) return name;
  return name && place.startsWith(`${name} › `) ? place : `${name} · ${place}`;
}

/**
 * 수집기가 만든 위치 경로를 읽는 말로(자격증명 상세의 노출 위치 표): Jenkins "<번호>/console"·"<번호>/parameters"·"<번호>/artifact/<경로>"
 * (폴더 루트면 앞에 작업 경로, jenkins/build_collector_sync.py), GitHub Actions "/actions/runs/<실행 ID>/<로그>"·"/actions/artifacts/<ID>/<이름>"
 * (github/actions_collector_sync.py) — "41/artifact/out/release.zip"처럼 서버 경로가 그대로 보였다. 원래 경로는 풍선에 남긴다
 *
 * @param exposure 노출 위치
 * @param L 화면 언어 문구 고르기
 * @returns 읽는 말, 이 꼴이 아니면 null(파일 경로 그대로 쓴다)
 * @example locationWords({ source_type: "jenkins", location: "41/artifact/out/release.zip" }, L) // "빌드 #41 산출물 · out/release.zip"
 */
export function locationWords(exposure: Pick<Location, "source_type" | "location">, L: Say): string | null {
  const location = exposure.location ?? "";
  // Teams 채널은 "<채널 ID>/<스레드 ID>[/<답글 ID>][#attachment/<ID>]"(teams/channel_collector_sync.py) — "19:…@thread.tacv2/1732…"가
  // 그대로 보였다. 한계: 채널 이름은 서버가 주지 않아 종류만 말하고 원래 경로는 풍선에 남긴다
  if (exposure.source_type === "teams") {
    const message = /^[^/#]+\/[^/#]+(\/[^/#]+)?(#attachment\/.+)?$/.exec(location);
    if (!message) return null;
    const what = message[1] ? L("채널 답글", "Channel reply") : L("채널 메시지", "Channel message");
    return message[2] ? `${what} · ${L("첨부", "attachment")}` : what;
  }
  if (exposure.source_type === "github") {
    const run = /^\/?actions\/runs\/(\d+)\/(.+)$/.exec(location);
    if (run) return `${L(`Actions 실행 #${run[1]}`, `Actions run #${run[1]}`)} · ${run[2]}`;
    const artifact = /^\/?actions\/artifacts\/\d+\/(.+)$/.exec(location);
    return artifact ? `${L("Actions 산출물", "Actions artifact")} · ${artifact[1]}` : null;
  }
  // 앞의 작업 경로는 없는 쪽부터 — 산출물 경로 안의 숫자 폴더를 빌드 번호로 읽지 않게
  const build = exposure.source_type === "jenkins" ? /^(?:(.+?)\/)??(\d+)\/(console|parameters|artifact\/(.+))$/.exec(location) : null;
  if (!build) return null;
  const [, job, number, part, file] = build;
  const what = part === "console" ? L(`빌드 #${number} 콘솔 로그`, `Build #${number} console log`)
    : part === "parameters" ? L(`빌드 #${number} 매개변수`, `Build #${number} parameters`)
    : `${L(`빌드 #${number} 산출물`, `Build #${number} artifact`)} · ${file}`;
  return job ? `${job} · ${what}` : what;
}

/**
 * 노출 위치의 짧은 한 줄(대시보드 최근 발견): 저장소·작업 이름의 끝 · 파일 이름. 빌드 산출물 안의 파일은 "산출물 › 파일",
 * GitHub Actions 실행 로그는 "Actions 실행 #번호 · 파일", 산출물은 "Actions 산출물 · 이름"(위치 접두는 github/actions_collector_sync.py)
 * — 저장소 파일처럼 보이거나 산출물 이름이 빠졌다. Slack은 exposureCaption 그대로
 *
 * @param exposure 노출 위치
 * @param L 화면 언어 문구 고르기
 * @example shortPlace({ source_type: "jenkins", resource_name: "payments/release-build", location: "41/artifact/out/release.zip › config/app.properties" }, L) // "release-build · release.zip › app.properties"
 */
export function shortPlace(exposure: Location, L: Say): string {
  if (exposure.source_type === "slack") return exposureCaption(exposure);
  const last = (text: string) => text.split("/").filter(Boolean).pop() ?? text;
  const resource = last(exposure.resource_name ?? ""), location = exposure.location ?? "";
  const run = /^\/?actions\/runs\/(\d+)\/(.+)$/.exec(location);
  if (run) return [resource, L(`Actions 실행 #${run[1]}`, `Actions run #${run[1]}`), last(run[2])].join(" · ");
  const artifact = /^\/?actions\/artifacts\/\d+\/(.+)$/.exec(location);
  if (artifact) return [resource, L("Actions 산출물", "Actions artifact"), artifact[1].split(" › ").map(last).join(" › ")].join(" · ");
  // Jenkins 콘솔 로그·매개변수는 파일 이름이 "console"·"parameters"뿐이라 읽는 말로
  if (exposure.source_type === "jenkins" && /(^|\/)\d+\/(console|parameters)$/.test(location)) return [resource, locationWords(exposure, L)].join(" · ");
  const teams = exposure.source_type === "teams" ? locationWords(exposure, L) : null;
  if (teams) return [resource, teams].join(" · ");
  const [outer, ...inside] = location.split(" › ");
  const file = inside.length ? [last(outer), ...inside.map(last)].join(" › ") : last(location);
  // 올린 배포물은 리소스 이름이 곧 바깥 파일 이름이라 한 번만
  return file === resource || file.startsWith(`${resource} › `) ? file : [resource, file].filter(Boolean).join(" · ");
}

/**
 * ON은 설정일 뿐 실제 HTTPS 이벤트 수신을 보장하지 않는다.
 *
 * @param status Slack 연결 상태
 * @returns 감시가 꺼져 있으면 off, 연결되어 있고 수신기가 대기 중이면 listening, 그 밖에는 attention
 */
export function slackMonitorState(status: SlackConnectionStatus): "off" | "listening" | "attention" {
  return !status.monitoring.enabled ? "off" : status.connected && status.monitoring.state === "listening" ? "listening" : "attention";
}

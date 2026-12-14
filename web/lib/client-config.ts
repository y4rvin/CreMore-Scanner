/* 1. 브라우저 폴링·대기·입력 지연과 저장소 키를 한곳에서 관리한다.
 * 2. 단위 변환·배치·애니메이션 수치는 사용처에 남긴다. 비밀값과 서버 환경변수는 포함하지 않는다.
 */

export const POLL_ACTIVE_MS = 3_000;
export const POLL_FAST_MS = 5_000;
export const POLL_DEFAULT_MS = 10_000;
export const POLL_STATUS_MS = 15_000;
export const POLL_STANDARD_MS = 30_000;
export const POLL_SLOW_MS = 60_000;
export const DISPLAY_TIMEZONE_STORAGE_KEY = "cremore.display-timezone.v1";
export const SEARCH_DEBOUNCE_MS = 250;
export const LOCALE_STORAGE_KEY = "cremore.locale";
export const DOWNLOAD_URL_REVOKE_MS = 30_000;
export const VALIDATION_DEBOUNCE_MS = 350;
export const ONBOARDING_POLL_MS = 1500;
export const CONNECT_TOUR_SNOOZE_STORAGE_KEY = "cremore.connect-tour.snooze-until.v1";
export const CONNECT_TOUR_SNOOZE_MS = 24 * 60 * 60 * 1000;
export const SLACK_OAUTH_PENDING_STORAGE_KEY = "cremore.slack.oauth.pending";
/** GitHub에 App 만들기: 이 탭의 흐름(state·브라우저 키)과 돌아온 뒤의 연결 설정 세션(세션 ID·브라우저 키) */
export const GITHUB_APP_PENDING_STORAGE_KEY = "cremore.github.app.pending";
export const GITHUB_APP_SESSION_STORAGE_KEY = "cremore.github.app.session";
/** GitLab로 연결: 이 탭의 승인 흐름(세션 ID·브라우저 키·판·state — 코드·토큰은 넣지 않는다) */
export const GITLAB_OAUTH_PENDING_STORAGE_KEY = "cremore.gitlab.oauth.pending";
export const AWS_DEPLOY_WAIT_MS = 120_000;
export const CATALOG_REFRESH_TIMEOUT_MS = 180_000;
export const SIEM_TEST_MAX_POLLS = 20;
export const RULE_PREVIEW_SAMPLE_MAX_BYTES = 64 * 1024;
export const RULE_PREVIEW_TIMEOUT_MS = 1000;
export const RULE_PREVIEW_DEBOUNCE_MS = 150;
export const AWS_READ_MAX_POLLS = 120;
export const AWS_READ_POLL_MS = 1000;

/** 서버 렌더링의 초기 테마 스크립트와 브라우저 설정이 공유하는 키. */
export const THEME_STORAGE_KEY = "cremore.theme.v1";
export const DASHBOARD_STORAGE_KEY = "cremore.console.dashboard.v1";
export const CREDENTIALS_STORAGE_KEY = "cremore.console.credentials.v1";
/** 상세 창을 끌어 정한 너비(px). 이 기기에만 저장한다 */
export const DRAWER_WIDTH_STORAGE_KEY = "cremore.drawer.width.v1";
/** 관계 그림의 흐르는 빛 켜기("on")·끄기("off"). 값이 없으면 기기의 움직임 줄이기 설정을 따른다 */
export const GRAPH_MOTION_STORAGE_KEY = "cremore.graph.motion.v1";

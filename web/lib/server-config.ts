/* 서버 전용 설정: 환경변수 읽기를 이 모듈에 모아 브라우저 설정과 분리한다. 콘솔에는 로그인이 없다(출처 검사는 lib/local-access). */
// 받기 경로가 받는 비밀 머리글(X-CreMore-Hook-Secret 등)의 길이 상한
export const AUTHORIZATION_MAX_BYTES = 16 * 1024;
export const BACKEND_BODY_BYTES = 1024 * 1024;
export { BACKEND_SCOPE_BODY_BYTES } from "@/lib/client-contract";
export const NOTION_WEBHOOK_BODY_BYTES = 64 * 1024;
export const NOTION_WEBHOOK_TIMEOUT_MS = 15_000;
export const SLACK_WEBHOOK_BODY_BYTES = 256 * 1024;
// SVN 받기 알림: API의 본문 상한과 같다
export const CHANGE_HOOK_BODY_BYTES = 256 * 1024;
export const CHANGE_HOOK_TIMEOUT_MS = 2_500;
export const SLACK_WEBHOOK_TIMEOUT_MS = 2_500;

export const apiUrl = () => process.env.CREMORE_API_URL;
export const slackReceiverUrl = () => process.env.CREMORE_SLACK_RECEIVER_URL;

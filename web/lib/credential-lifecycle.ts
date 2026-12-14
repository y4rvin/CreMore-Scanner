/* 연결 인증 사유를 콘솔에 표시할 안내 문구로 바꾼다. */

/** 문구를 고를 표시 언어 */
type LifecycleLocale = "ko" | "en";

const copy = (locale: LifecycleLocale, en: string, ko: string) => locale === "ko" ? ko : en;

/**
 * 연결 인증 사유 코드를 운영자가 다음에 할 일을 알려 주는 문구로 바꾼다
 *
 * SOURCE_SECRET_UNAVAILABLE은 SECRET_UNAVAILABLE과 같은 문구로 보인다.
 * @param code 서버가 보낸 사유 코드 (예: "AUTH_EXPIRED")
 * @param locale 표시 언어
 * @returns 안내 문구, 코드가 없거나 모르는 코드면 빈 문자열(호출자가 다른 사유 문구로 넘어간다)
 */
export function connectionAuthReason(code: string | undefined, locale: LifecycleLocale) {
  if (code === "SOURCE_SECRET_UNAVAILABLE") code = "SECRET_UNAVAILABLE";
  const labels: Record<string, [string, string]> = {
    AUTH_WAITING: ["Publish the expected authentication metadata, then retry the connection check.", "예상 인증 메타데이터를 게시한 뒤 연결을 다시 점검하세요."],
    AUTH_EXPIRED: ["The recorded authentication expired. Refresh or reauthenticate before retrying.", "기록된 인증이 만료되었습니다. 갱신 또는 재인증 후 다시 시도하세요."],
    AUTH_LIFETIME_TOO_SHORT: ["The remaining authentication lifetime cannot cover this job.", "남은 인증 수명으로 이 작업을 완료할 수 없습니다."],
    IDENTITY_MISMATCH: ["The supplied identity does not match the configured connection.", "공급된 신원이 연결 설정과 일치하지 않습니다."],
    SECRET_UNAVAILABLE: ["The worker could not obtain the configured connection secret.", "Worker가 설정된 연결 비밀정보를 가져오지 못했습니다."],
    SOURCE_PROFILE_INVALID: ["The connection's configuration is unavailable or invalid. Ask an administrator to correct the connection, then rerun the connection check.", "연결 설정을 사용할 수 없거나 유효하지 않습니다. 관리자가 연결을 수정한 뒤 연결을 다시 점검하세요."],
    REAUTH_REQUIRED: ["Refresh the connection authentication through its configured provider.", "설정된 SaaS·클라우드를 통해 연결 인증을 갱신하세요."],
  };
  return code && labels[code] ? copy(locale, ...labels[code]) : "";
}

/* 감사 기록의 요청 행(api_request)을 사람 말로: "메서드 경로 템플릿" → [한국어, 영어] 한 일.
 * 서버가 남기는 바꾸는 요청·개인정보 조회가 모두 여기 있어야 한다.
 * 없는 경로는 화면이 메서드에 따라 "변경 요청" 같은 일반 이름을 쓰고, 원래 경로는 상세의 원문에만 보인다. */

const REQUEST_ACTIONS: Record<string, [string, string]> = {
  // 개인정보 조회·내보내기
  "GET v1/audit": ["감사 기록 조회", "Viewed the audit log"],
  "GET v1/audit/page": ["감사 기록 조회", "Viewed the audit log"],
  "GET v2/coverage/runs/{run_id}/export": ["수집 결과 내려받기", "Downloaded collection results"],
  "GET v2/coverage/connections/{connection_id}/github-export-rows": ["GitHub 수집 결과 내려받기", "Downloaded GitHub collection rows"],
  // 감사 체인·점검
  "POST v1/audit/integrity/acknowledge": ["해시 체인 문제 확인 처리", "Accepted hash chain problems"],
  "POST v1/audit/reviews": ["감사 기록 점검 기록", "Recorded an audit log review"],
  "POST v1/audit/export": ["감사 기록 내려받기", "Downloaded the audit log"],
  // AWS
  "POST v1/aws/accounts/discover": ["AWS 계정 찾기", "Discovered AWS accounts"],
  "POST v1/aws/accounts/discoverable": ["AWS 조직 접근 확인", "Checked AWS organization access"],
  "POST v1/aws/accounts/validate": ["AWS 계정 연결 확인", "Checked an AWS account link"],
  "PATCH v1/aws/accounts/{account_id}": ["AWS 계정 설정 변경", "Changed an AWS account"],
  "POST v1/aws/accounts/{account_id}/credential-inventory/refresh": ["AWS 자격증명 목록 새로 읽기", "Refreshed AWS credential inventory"],
  "POST v1/aws/accounts/{account_id}/onboarding/validate": ["AWS 계정 연동 확인", "Checked AWS account onboarding"],
  "POST v1/aws/accounts/{account_id}/promote": ["AWS 계정 사용 시작", "Promoted an AWS account"],
  "POST v1/aws/accounts/{account_id}/validate": ["AWS 계정 연결 확인", "Checked an AWS account link"],
  "POST v1/aws/scanner-identity/refresh": ["AWS 서버 신원 다시 확인", "Checked the AWS server identity again"],
  "PUT v1/aws/scanner-identity": ["AWS 검사 신원 변경", "Changed the AWS scanner identity"],
  "POST v1/aws/onboarding/server-scan-key/rotate": ["EC2 서버 검사 키 바꾸기", "Replaced the EC2 server scan key"],
  "POST v1/aws/onboarding/organization": ["AWS 조직 배포 명령 만들기", "Created AWS organization deployment commands"],
  // 연결·검사
  "PATCH v1/connections/{connection_id}": ["연결 변경", "Changed a connection"],
  "POST v1/connections/{connection_id}/scan": ["연결 검사 시작", "Started a connection scan"],
  "POST v1/connections/{kind}/{connection_id}/onboarding": ["연결 연동 진행", "Advanced connection onboarding"],
  "POST v1/connections/{kind}/{connection_id}/probe": ["연결 상태 확인", "Probed a connection"],
  "POST v1/connections/{kind}/{connection_id}/profile": ["연결 프로필 저장", "Saved a connection profile"],
  "POST v1/connections/{kind}/{connection_id}/resources/refresh": ["연결 대상 목록 새로 읽기", "Refreshed connection resources"],
  "POST v1/connections/{kind}/{connection_id}/scan-scope-profiles": ["검사 범위 만들기", "Created a scan scope"],
  "POST v1/connections/{kind}/{connection_id}/selection-drafts": ["검사 대상 선택 저장", "Saved a target selection"],
  "POST v1/selection-drafts/{draft_id}/cancel": ["검사 대상 선택 취소", "Cancelled a target selection"],
  "PATCH v1/scan-scope-profiles/{profile_id}": ["검사 범위 변경", "Changed a scan scope"],
  "POST v1/scans/artifact": ["배포물 올려 검사", "Uploaded a build to scan"],
  "POST v1/scan-runs": ["검사 실행", "Started a scan run"],
  "POST v1/scan-runs/{run_id}/cancel": ["검사 실행 취소", "Cancelled a scan run"],
  "POST v1/source-connections/{connection_id}/credential/check": ["소스 연결 자격 확인", "Checked a source connection credential"],
  "POST v1/source-connections/{connection_id}/credential/revoke": ["소스 연결 자격 폐기", "Revoked a source connection credential"],
  "POST v1/source-connections/{connection_id}/scans": ["소스 검사 시작", "Started a source scan"],
  "POST v1/source-connections/{connection_id}/secret-scanning": ["비밀값 검사 설정 변경", "Changed secret scanning"],
  "POST v1/source-scan-jobs/{job_id}/cancel": ["소스 검사 취소", "Cancelled a source scan"],
  // 고객 쪽 수집기
  "POST v1/coverage/collector/{connection_id}/runs": ["수집 실행 시작", "Collector run started"],
  "POST v1/coverage/collector/{connection_id}/runs/{run_id}/finish": ["수집 실행 끝남", "Collector run finished"],
  "POST v2/coverage/collector/{connection_id}/runs": ["수집 실행 시작", "Collector run started"],
  "POST v2/coverage/collector/{connection_id}/runs/{run_id}/finish": ["수집 실행 끝남", "Collector run finished"],
  "PATCH v1/coverage/connections/{connection_id}": ["수집 연결 변경", "Changed a collection connection"],
  "PATCH v2/coverage/connections/{connection_id}": ["수집 연결 변경", "Changed a collection connection"],
  "POST v1/coverage/connections/{connection_id}/collect": ["수집 시작", "Started collection"],
  "POST v2/coverage/connections/{connection_id}/collect": ["수집 시작", "Started collection"],
  "POST v2/coverage/connections/{connection_id}/collect/pause": ["수집 일시 중지", "Paused collection"],
  "POST v2/coverage/connections/{connection_id}/collect/resume": ["수집 다시 시작", "Resumed collection"],
  "POST v2/coverage/connections/{connection_id}/collect/stop": ["수집 멈춤", "Stopped collection"],
  "POST v2/coverage/connections/{connection_id}/github-installation-check": ["GitHub 설치 확인", "Checked a GitHub installation"],
  "POST v2/coverage/connections/{connection_id}/setup": ["수집 연결 설정", "Set up a collection connection"],
  // 자격증명·탐지
  "POST v1/credential-records/exceptions": ["발급 목록 자격증명 예외 처리", "Excepted an issued credential"],
  "POST v1/credential-records/exceptions/remove": ["발급 목록 자격증명 예외 해제", "Removed an issued credential exception"],
  "POST v1/credentials/{credential_id}/usage/refresh": ["자격증명 사용 기록 새로 읽기", "Refreshed credential usage"],
  "PUT v1/detection-engine/detectors/{detector_id}": ["탐지기 설정 변경", "Changed a detector"],
  "POST v1/findings/false-positive": ["탐지 오탐 처리", "Marked findings as false positives"],
  "POST v1/findings/{finding_id}/acknowledge": ["탐지 확인", "Acknowledged a finding"],
  "POST v1/findings/{finding_id}/comments": ["탐지 메모 남김", "Commented on a finding"],
  "POST v1/findings/{finding_id}/contacts": ["탐지 연락 대상 저장", "Saved finding contacts"],
  "POST v1/findings/{finding_id}/contacts/send": ["탐지 담당자에게 알림 보냄", "Notified finding contacts"],
  "POST v1/findings/{finding_id}/context": ["탐지 맥락 저장", "Saved finding context"],
  "POST v1/findings/{finding_id}/false-positive": ["탐지 오탐 처리", "Marked a finding as false positive"],
  "POST v1/findings/{finding_id}/forward": ["탐지 전달", "Forwarded a finding"],
  "POST v1/findings/{finding_id}/ignore": ["탐지 예외 처리", "Ignored a finding"],
  "PUT v1/findings/{finding_id}/remediation/{step}": ["탐지 조치 단계 기록", "Recorded a remediation step"],
  "POST v1/findings/{finding_id}/reopen": ["탐지 다시 열기", "Reopened a finding"],
  "POST v1/findings/{finding_id}/rescan": ["탐지 위치 다시 검사", "Rescanned a finding"],
  "POST v1/findings/{finding_id}/resolve": ["탐지 해결 처리", "Resolved a finding"],
  "PUT v1/findings/{finding_id}/stage": ["탐지 단계 변경", "Changed a finding stage"],
  "PUT v1/findings/{finding_id}/tags": ["탐지 태그 변경", "Changed finding tags"],
  // 검토·연동 설정
  "POST v1/github/app-manifest/start": ["GitHub에 수집 App 만들기 시작", "Started creating a GitHub collection App"],
  "POST v1/github/app-manifest/convert": ["GitHub에 수집 App 만들기", "Created a GitHub collection App"],
  "POST v1/hooks/notion/{binding_id}": ["Notion 변경 알림 받음", "Received a Notion change notice"],
  "POST v1/hooks/svn": ["SVN 커밋 알림 받음", "Received an SVN commit notice"],
  "POST v1/integration-setup/credentials/renew": ["연동 인증 갱신", "Renewed integration credentials"],
  "POST v1/integration-setup/requirements": ["연동 필요 권한 확인", "Checked integration requirements"],
  "POST v1/onboarding-sessions": ["연동 시작", "Started onboarding"],
  "POST v1/onboarding-sessions/{session_id}/{action}": ["연동 단계 진행", "Advanced onboarding"],
  "PUT v1/operations/connections/{key}/expiry": ["연결 만료일 변경", "Changed a connection expiry"],
  "PATCH v1/provider-connections/{connection_id}": ["연동 변경", "Changed an integration"],
  "DELETE v1/provider-connections/{connection_id}": ["연동 해제", "Disconnected an integration"],
  "POST v1/provider-connections/{connection_id}/check": ["연동 확인", "Checked an integration"],
  "POST v1/provider-connections/{connection_id}/disable": ["연동 수집 멈추기", "Stopped collecting for an integration"],
  "POST v1/provider-connections/{connection_id}/enable": ["연동 다시 켜기", "Turned an integration back on"],
  "POST v1/provider-connections/{connection_id}/github-enterprise/cancel": ["GitHub Enterprise 연결 취소", "Cancelled GitHub Enterprise linking"],
  "POST v1/provider-connections/{connection_id}/github-enterprise/connect": ["GitHub Enterprise 연결", "Linked GitHub Enterprise"],
  "POST v1/provider-connections/{connection_id}/github-enterprise/install": ["GitHub Enterprise 조직 연결 요청", "Queued GitHub Enterprise organizations to connect"],
  "PUT v1/provider-connections/{connection_id}/github-enterprise/organizations/{organization}/display-name": ["GitHub 조직 표시 이름 변경", "Changed a GitHub organization display name"],
  "POST v1/provider-connections/{connection_id}/github-enterprise/refresh": ["GitHub Enterprise 새로 읽기", "Refreshed GitHub Enterprise"],
  "PUT v1/provider-connections/{connection_id}/targets": ["연동 검사 대상 변경", "Changed integration targets"],
  // 탐지 룰
  "POST v1/rules": ["탐지 룰 추가", "Added a detection rule"],
  "PUT v1/rules/{rule_id}": ["탐지 룰 변경", "Changed a detection rule"],
  "DELETE v1/rules/{rule_id}": ["탐지 룰 삭제", "Removed a detection rule"],
  "POST v1/rules/{rule_id}/test": ["탐지 룰 시험", "Tested a detection rule"],
  "POST v1/rules/verification-test": ["사내 룰 유효성 확인 시험", "Tested a custom rule validity check"],
  // 설정
  "PUT v1/settings/risk-criteria": ["위험도 기준 변경", "Changed risk criteria"],
  "PUT v1/settings/aws-identity-center": ["AWS Identity Center 설정 변경", "Changed AWS Identity Center settings"],
  "PUT v1/settings/aws-organizations": ["AWS Organizations 설정 변경", "Changed AWS Organizations settings"],
  "PUT v1/settings/collector-limits": ["파일 크기 상한 변경", "Changed the file size limit"],
  "PUT v1/settings/contact-delivery": ["연락 발송 설정 변경", "Changed contact delivery"],
  "POST v1/settings/contact-delivery/test": ["연락 발송 시험", "Tested contact delivery"],
  "PUT v1/settings/credential-verification": ["자격증명 확인 설정 변경", "Changed credential verification"],
  "PUT v1/settings/cross-host-verification": ["다른 호스트 확인 설정 변경", "Changed cross-host verification"],
  "PUT v1/settings/detection-alerts": ["탐지 알림 설정 변경", "Changed detection alerts"],
  "POST v1/settings/detection-alerts/test": ["탐지 알림 시험", "Tested detection alerts"],
  "PUT v1/settings/inventory-manifests": ["발급 목록 파일 설정 변경", "Changed inventory manifests"],
  "POST v1/settings/notion-webhooks": ["Notion 변경 알림 연결", "Added a Notion webhook"],
  "DELETE v1/settings/notion-webhooks/{binding_id}": ["Notion 변경 알림 삭제", "Removed a Notion webhook"],
  "POST v1/settings/notion-webhooks/{binding_id}/confirm": ["Notion 변경 알림 확인", "Confirmed a Notion webhook"],
  "PUT v1/settings/scan-triggers": ["검사 시작 조건 변경", "Changed scan triggers"],
  "PUT v1/settings/slack/app": ["Slack 앱 자격 저장", "Saved Slack app credentials"],
  "POST v1/settings/slack/channels": ["Slack 채널 추가", "Added a Slack channel"],
  "POST v1/settings/slack/channels/join": ["Slack 채널 참여", "Joined a Slack channel"],
  "PUT v1/settings/slack/connection": ["Slack 연결 변경", "Changed the Slack connection"],
  "POST v1/settings/slack/health": ["Slack 연결 점검", "Checked Slack health"],
  "PUT v1/settings/slack/monitor": ["Slack 감시 설정 변경", "Changed Slack monitoring"],
  "POST v1/settings/slack/monitor/auto-connect": ["Slack 감시 자동 연결", "Auto-connected Slack monitoring"],
  "POST v1/settings/slack/oauth/complete": ["Slack 앱 설치 끝냄", "Completed Slack app install"],
  "POST v1/settings/slack/oauth/start": ["Slack 앱 설치 시작", "Started Slack app install"],
  "POST v1/settings/slack/uninstall": ["Slack 앱 제거", "Uninstalled the Slack app"],
  "POST v1/settings/slack/verify": ["Slack 연결 확인", "Verified Slack"],
  "POST v1/settings/svn-hook": ["SVN 커밋 직후 알림 토큰 만들기", "Created the SVN commit notice token"],
  "DELETE v1/settings/svn-hook": ["SVN 커밋 직후 알림 끄기", "Turned off SVN commit notices"],
  "POST v1/siem/destinations/{destination}/release-held": ["SIEM 보류 이벤트 보냄", "Released held SIEM events"],
  "POST v1/siem/test-event": ["SIEM 시험 이벤트 보냄", "Sent a SIEM test event"],
};

/**
 * 요청 행의 한 일을 사람 말로
 *
 * @param method HTTP 메서드
 * @param route 서버에 선언된 경로 템플릿(/api/v1/…)
 * @returns [한국어, 영어], 등록되지 않은 경로는 메서드에 따른 일반 이름
 */
export function requestAction(method: string, route: string): [string, string] {
  const known = REQUEST_ACTIONS[`${method} ${route.replace(/^\/api\//, "")}`];
  if (known) return known;
  if (method === "DELETE") return ["삭제 요청", "Delete request"];
  if (method === "GET") return ["조회", "View"];
  return ["변경 요청", "Change request"];
}

/* API가 돌려주는 코드를 사람이 읽는 말로 바꾸는 표
 *
 * 상태·사유·실패는 API 계약을 지키려고 바뀌지 않는 코드로 오고, 여기서 두 언어의 문장으로 바꾼다.
 * 같은 코드가 여러 화면에 나오고 어느 화면에서나 같은 말로 읽혀야 하므로 한곳에 모은다.
 * 화면 밖에 두어야 화면을 자기 모듈로 옮길 수 있다.
 *
 * 모든 함수는 순수하다: 코드와 언어를 받아 글자를 돌려줄 뿐, 가져오거나 판단하거나 저장하지 않는다.
 * 모르는 코드는 "Unknown"이 아니라 코드 그대로 보여 주어, 번역되지 않은 값이 무엇인지 드러나게 한다.
 */

import { type Locale, enumLabel, localize } from "@/components/locale";

// 사용자 규칙이 만드는 자격증명 유형: CUSTOM_RULE_ 뒤에 규칙 이름의 SHA-256(cremore/engine/detection/custom_rule_engine.py)

const AUDIT_ACTIONS: Record<string, [string, string, string, string]> = {
  METADATA_RECORDS_PURGED: ["Metadata records purged", "메타데이터 기록 정리", "Removed records past their retention period after removal from collection scope.", "수집 범위에서 빠진 뒤 보존 기간이 지난 메타데이터 기록을 정리했습니다."],
  AUDIT_REVIEW_RECORDED: ["Audit log reviewed", "감사 기록 점검", "An administrator recorded a review of the audit log: period, result, findings and actions.", "관리자가 감사 기록을 점검한 기간·결과·발견한 것·조치를 남겼습니다."],
  AUDIT_EXPORTED: ["Audit log downloaded", "감사 기록 내려받기", "Someone downloaded audit records. The reason and row count are in the note.", "감사 기록을 내려받았습니다. 사유와 건수는 메모에 있습니다."],
  API_REQUEST_STARTED: ["Request started", "요청 시작", "A verified user began this request.", "검증된 사용자의 요청을 실행 전에 기록했습니다."],
  API_REQUEST_SUCCEEDED: ["Request succeeded", "요청 성공", "The API returned a successful HTTP response.", "API가 성공 HTTP 응답을 반환했습니다."],
  API_REQUEST_ACCEPTED: ["Request accepted", "요청 접수", "The API accepted background work (HTTP 202).", "API가 백그라운드 작업을 접수했습니다(HTTP 202)."],
  API_REQUEST_DENIED: ["Access denied", "접근 거절", "Authentication or authorization refused the request.", "인증 또는 권한 검사에서 거절했습니다."],
  API_REQUEST_FAILED: ["Request failed", "요청 실패", "The API rejected an invalid request or returned an error.", "잘못된 요청이나 처리 오류로 실패했습니다."],
  ROLLUP_UPDATED: ["Finding summary updated", "탐지 결과 집계 갱신", "The scanner recalculated the representative exposure, severity and workflow status from the recorded exposure locations.", "스캐너가 기록된 노출 위치를 바탕으로 대표 노출 위치·심각도·처리 상태를 다시 계산한 기록입니다."],
  ACKNOWLEDGED: ["Finding acknowledged", "탐지 결과 확인", "The finding was marked as acknowledged.", "탐지 결과를 확인한 상태로 변경했습니다."],
  RESOLVED: ["Finding resolved", "탐지 결과 해결 처리", "The finding was marked as resolved with the recorded resolution.", "기록된 해결 근거에 따라 탐지 결과를 해결 처리했습니다."],
  REOPENED: ["Finding reopened", "탐지 결과 다시 열기", "The finding was reopened for review.", "탐지 결과를 다시 검토할 수 있도록 열린 상태로 변경했습니다."],
  FALSE_POSITIVE: ["Marked as false positive", "오탐 처리", "The finding was marked as a false positive.", "탐지 결과를 오탐으로 분류했습니다."],
  IGNORED: ["Finding excluded", "탐지 결과 제외", "The finding was excluded from active review with the recorded reason.", "기록된 사유로 탐지 결과를 검토 대상에서 제외했습니다."],
  INVENTORY_IGNORED: ["Issued credential excepted", "발급 목록 자격증명 예외 처리", "An issued credential with no exposure was excluded from action needed with the recorded reason. The note has its name and the reason.", "노출이 없는 발급 목록 자격증명을 기록된 사유로 조치 필요에서 뺐습니다. 메모에 이름과 사유가 있습니다."],
  INVENTORY_REOPENED: ["Issued credential exception cleared", "발급 목록 자격증명 예외 해제", "The exception was cleared, so the credential is judged for action needed again.", "예외를 풀어 다시 조치 필요 판정에 넣었습니다."],
  RISK_REEVALUATED: ["Risk reevaluated", "위험도 재평가", "Risk was reevaluated using stored detection evidence.", "저장된 탐지 근거를 사용해 위험도를 재평가했습니다."],
  CREDENTIAL_VERIFICATION_CALLED: ["Found key checked with issuer", "찾은 키를 발급 서비스에 확인", "The scanner sent the found key once to its issuing service to check validity and permissions. The key value is not recorded.", "스캐너가 찾은 키를 발급 서비스에 한 번 보내 유효한지와 권한을 확인했습니다. 키 값은 남기지 않습니다."],
  CONNECTION_STOPPED: ["Connection stopped", "연결 사용 중단", "CreMore stopped using this connection. This does not revoke the credential at its provider.", "CreMore에서 이 연결의 사용을 중단했습니다. SaaS·클라우드 측 자격증명 자체가 폐기되는 것은 아닙니다."],
  // 그 밖에 백엔드가 남기는 이벤트, 영역별. ACTION_PLAN_*·OWNER_APPROVAL_*·OWNER_NOTIFIED_AFTER·
  // OWNER_NOTICE_NOT_SENT·ROTATION_LEGACY_WRITE_REFUSED·PROVIDER_CONNECTION_PURPOSE_REMOVED·PROVIDER_CONNECTION_PLAN_MIGRATED·
  // GITHUB_ENTERPRISE_KEY_PROPAGATED는 지금 백엔드가 남기지 않는다
  COMMENT: ["Comment", "코멘트", "A comment was added to the finding.", "탐지 결과에 코멘트를 남겼습니다."],
  TAGS_CHANGED: ["Tags changed", "태그 변경", "Tags were added to or removed from the finding.", "탐지 결과의 태그를 더하거나 뺐습니다."],
  STAGE_CHANGED: ["Stage changed", "처리 단계 변경", "The review or remediation stage of the finding was set.", "탐지 결과의 검토·조치 단계를 정했습니다."],
  REMEDIATION_STEP: ["Remediation step changed", "조치 단계 변경", "A remediation step's status or comment changed.", "조치 단계의 상태나 코멘트를 바꿨습니다."],
  OWNER_CONTACTED: ["Owner contacted", "담당자에게 연락", "Someone recorded that the owner was asked.", "담당자에게 연락했다고 기록했습니다."],
  OWNER_CONTACT_SENT: ["Sent to the owner", "담당자에게 보냄", "CreMore sent the owner a message; the note has the channel and hashes of the recipients and text.", "CreMore가 담당자에게 메시지를 보냈습니다. 메모에 채널과 받는 곳·내용의 해시가 있습니다."],
  OWNER_CONTACT_FAILED: ["Owner contact not sent", "담당자 연락 발송 실패", "The message to the owner did not go out.", "담당자에게 보낼 메시지가 나가지 않았습니다."],
  CONTACT_DELIVERY_SAVED: ["Contact delivery saved", "연락 발송 설정 저장", "An administrator saved the mail relay and Slack delivery setup.", "관리자가 메일 서버·Slack 발송 설정을 저장했습니다."],
  CONTACT_DELIVERY_TESTED: ["Contact delivery tested", "연락 발송 시험", "An administrator sent a test message; the note has how many were delivered.", "관리자가 시험 메시지를 보냈습니다. 메모에 전달된 수가 있습니다."],
  DETECTION_ALERTS_TESTED: ["Slack detection alerts tested", "Slack 탐지 알림 시험", "An administrator sent a test message to the alert channel; the note says it was delivered or gives the failure code.", "관리자가 알림 채널로 시험 메시지를 보냈습니다. 메모에 전달 여부나 실패 코드가 있습니다."],
  SLACK_DLP_MESSAGE_NOT_SCANNED: ["Slack message not checked", "검사하지 못한 Slack 메시지", "A message in a watched channel was over the size limit or had no text, so it was not checked for secrets; the note has the channel and message time.", "감시 채널의 메시지가 크기 한도를 넘었거나 텍스트가 아니어서 비밀값을 검사하지 못했습니다. 메모에 채널과 메시지 시각이 있습니다."],
  ACTION_PLAN_REQUESTED: ["Action plan requested", "조치 계획 요청", "A key action plan was created and waits for approval.", "키 조치 계획을 만들었고 승인을 기다립니다."],
  ACTION_PLAN_APPROVED: ["Action plan approved", "조치 계획 승인", "The action plan was approved.", "조치 계획을 승인했습니다."],
  ACTION_PLAN_CANCELLED: ["Action plan cancelled", "조치 계획 취소", "The action plan was cancelled.", "조치 계획을 취소했습니다."],
  ACTION_PLAN_QUEUED: ["Action plan queued", "조치 계획 실행 대기", "The approved plan was handed to the worker.", "승인된 계획을 작업 서비스에 넘겼습니다."],
  ACTION_PLAN_EXECUTION_STARTED: ["Action plan started", "조치 계획 실행 시작", "The change at the provider started.", "SaaS·클라우드에서 변경을 시작했습니다."],
  ACTION_PLAN_VERIFIED: ["Action plan verified", "조치 결과 확인", "The provider showed the outcome.", "SaaS·클라우드에서 결과를 확인했습니다."],
  ACTION_PLAN_FAILED: ["Action plan failed", "조치 계획 실패", "The plan failed; the note has the code.", "계획이 실패했습니다. 메모에 코드가 있습니다."],
  ACTION_PLAN_OUTCOME_UNKNOWN: ["Action outcome unknown", "조치 결과 모름", "Whether the change happened at the provider was not confirmed.", "SaaS·클라우드에서 변경이 일어났는지 확인하지 못했습니다."],
  ACTION_PLAN_RECHECKED: ["Action plan rechecked", "조치 상태 다시 확인", "A recheck ran and the plan's state did not change.", "다시 확인했고 계획 상태는 그대로입니다."],
  ACTION_PLAN_RECHECK_REQUESTED: ["Action recheck requested", "조치 상태 확인 요청", "A recheck of the plan was queued to the worker.", "계획 상태 확인을 작업 서비스에 요청했습니다."],
  ACTION_PLAN_REFUSED: ["Action refused", "조치 거절", "An attempt on a plan was refused; the note has the step and the code.", "계획에 대한 시도가 거절됐습니다. 메모에 단계와 코드가 있습니다."],
  ACTION_PLAN_EMERGENCY: ["Emergency containment", "긴급 차단", "An administrator contained a publicly exposed key before its owner approved.", "관리자가 공개 노출된 키를 담당자 승인 전에 차단했습니다."],
  PROVIDER_CONNECTION_CREATED: ["Integration created", "연동 생성", "A provider integration was created.", "SaaS·클라우드 연동을 만들었습니다."],
  // 연동 설정(onboarding_session_service._audit·_end) — 감사 화면에 "ONBOARDING TARGET EDIT REQUESTED"처럼 원문 코드가 보였다
  ONBOARDING_AUTHENTICATION_REQUESTED: ["Integration setup started", "연동 설정 시작", "A new integration draft was made and its sign-in check was queued. If CreMore made the credential, the setup waits for it to be registered.", "새 연동 초안을 만들고 인증 확인을 요청했습니다. CreMore가 만든 자격증명이면 그 등록을 기다립니다."],
  ONBOARDING_TARGET_EDIT_REQUESTED: ["Integration setup started (edit)", "연동 설정 시작(고치기)", "Editing a saved integration's targets or features started, and its sign-in check was queued.", "저장한 연동의 대상·기능 고치기를 시작하고 인증 확인을 요청했습니다."],
  ONBOARDING_CREDENTIAL_SUPPLEMENTED: ["Integration setup: credential added", "연동 설정에 자격증명 더함", "A further credential was added to the integration setup. The note has its role names only.", "연동 설정에 자격증명을 더했습니다. 메모에는 역할 이름만 있습니다."],
  ONBOARDING_PURPOSES_NARROWED: ["Integration setup: features held back", "연동 설정 기능 일부 보류", "Features with no chosen target were held back. The note lists them.", "고른 대상이 없는 기능을 보류했습니다. 메모에 그 기능이 있습니다."],
  AWS_ACCOUNT_ACCESS_MOVED_TO_ROLE: ["AWS account moved to the integration role", "AWS 계정을 연동 역할로 옮김", "An AWS account registered another way is now read through the integration's role; the note has the earlier method and the integration.", "다른 방식으로 등록했던 AWS 계정을 이제 연동의 역할로 읽습니다. 메모에 이전 방식과 연동이 있습니다."],
  SOURCE_REMOVED_FROM_PROVIDER_TARGETS: ["Scan location stopped", "검사 위치 멈춤", "The location was taken out of the integration's targets, so its scanning was stopped, not deleted.", "연동 대상에서 빠진 위치라 검사를 지우지 않고 멈췄습니다."],
  GITHUB_ENTERPRISE_ORG_DISPLAY_NAME_CHANGED: ["Organization display name changed", "조직 표시 이름 바꿈", "An administrator changed the name shown for an organization of the enterprise; the note names the organization.", "관리자가 엔터프라이즈 조직의 표시 이름을 바꿨습니다. 메모에 조직이 있습니다."],
  GITHUB_APP_MANIFEST_CREATED: ["GitHub App created", "GitHub App 만듦", "GitHub created the App and an integration setup was opened with it. The note has the App name, App ID and the setup.", "GitHub가 App을 만들었고 그 App으로 연동 설정을 열었습니다. 메모에 App 이름·App ID·설정이 있습니다."],
  GITHUB_APP_MANIFEST_STARTED: ["GitHub App creation started", "GitHub App 만들기 시작", "An administrator started creating a GitHub App for an organization from CreMore; the note names the organization.", "관리자가 CreMore에서 조직의 GitHub App 만들기를 시작했습니다. 메모에 조직이 있습니다."],
  ONBOARDING_SCOPE_APPROVED: ["Integration setup: scan scope approved", "연동 설정 검사 범위 승인", "The scan scope chosen in the integration setup was approved and saved for the content connection.", "연동 설정에서 고른 검사 범위를 승인해 콘텐츠 연결에 저장했습니다."],
  ONBOARDING_COMPLETED: ["Integration setup finished", "연동 설정 끝남", "The integration setup finished and was saved.", "연동 설정을 마치고 저장했습니다."],
  ONBOARDING_CANCELLED: ["Integration setup cancelled", "연동 설정 취소", "The integration setup was cancelled before it finished.", "연동 설정을 마치기 전에 취소했습니다."],
  ONBOARDING_EXPIRED: ["Integration setup expired", "연동 설정 만료", "The integration setup expired before it finished.", "연동 설정이 끝나기 전에 만료됐습니다."],
  PROVIDER_CONNECTION_CHECK_REQUESTED: ["Access check requested", "권한 확인 요청", "The integration's access check was queued.", "연동의 권한 확인을 요청했습니다."],
  PROVIDER_CONNECTION_AUTHENTICATED: ["Integration saved after sign-in only", "인증만 확인한 연동 저장", "An integration was saved after only its sign-in check; its targets and permissions are not approved yet.", "인증만 확인한 연동을 저장했습니다. 대상·권한은 아직 승인되지 않았습니다."],
  PROVIDER_CONNECTION_CREDENTIAL_PROPOSED: ["New credential proposed", "새 자격증명 후보", "A new credential was put up as a candidate and its access check was queued. The note has role names and the method only.", "새 자격증명을 후보로 두고 권한 확인을 요청했습니다. 메모에는 역할 이름과 방식만 있습니다."],
  PROVIDER_CONNECTION_CREDENTIAL_REJECTED: ["Credential candidate refused", "자격증명 후보 거절", "The access check refused the candidate credential; the current credential stays. The note has the reason code.", "권한 확인이 후보 자격증명을 거절했습니다. 지금 자격증명은 그대로입니다. 메모에 사유 코드가 있습니다."],
  PROVIDER_CONNECTION_PURPOSES_CHANGED: ["Integration features changed", "연동 기능 바뀜", "The features the integration uses changed; the note lists them.", "연동이 쓰는 기능이 바뀌었습니다. 메모에 기능이 있습니다."],
  PROVIDER_CONNECTION_TARGETS_CHANGED: ["Integration targets changed", "연동 대상 바뀜", "The integration's targets or plans changed, or a feature was held back for some targets.", "연동의 대상·계획이 바뀌었거나 일부 대상의 기능을 보류했습니다."],
  PROVIDER_CONNECTION_FEATURE_ENABLED: ["Integration feature turned on", "연동 기능 켬", "A feature of the integration was turned on; the note names it.", "연동의 기능을 켰습니다. 메모에 기능이 있습니다."],
  PROVIDER_CONNECTION_FEATURE_DISABLED: ["Integration feature turned off", "연동 기능 끔", "A feature of the integration was turned off; the note names it.", "연동의 기능을 껐습니다. 메모에 기능이 있습니다."],
  PROVIDER_CONNECTION_ACTIVATED: ["Integration started", "연동 시작", "The integration's features started and their records were made.", "연동 기능을 시작하고 그 기록을 만들었습니다."],
  PROVIDER_CONNECTION_PLAN_CHANGED: ["Integration plan changed", "연동 수집 설정 변경", "What a running feature collects was changed.", "시작한 기능의 수집 설정을 바꿨습니다."],
  PROVIDER_CONNECTION_CREDENTIAL_CHANGED: ["Integration credential changed", "연동 자격증명 변경", "The integration's credential was replaced.", "연동의 자격증명을 바꿨습니다."],
  PROVIDER_CONNECTION_ENABLED: ["Integration resumed", "연동 다시 시작", "The integration and its records started again.", "연동과 그 기록을 다시 시작했습니다."],
  PROVIDER_CONNECTION_DISABLED: ["Integration stopped", "연동 중지", "The integration and its records stopped.", "연동과 그 기록을 멈췄습니다."],
  PROVIDER_CONNECTION_DELETED: ["Integration deleted", "연동 삭제", "The integration was deleted.", "연동을 삭제했습니다."],
  PROVIDER_CONNECTION_RECORD_TAKEN_OVER: ["Record taken over", "기록 인계", "The integration took over a record a stopped integration owned.", "멈춘 연동의 기록을 이 연동이 넘겨받았습니다."],
  PROVIDER_CONNECTION_RECORD_ADOPTED: ["Discovered record adopted", "발견한 기록 편입", "A discovered record, such as an AWS account, was taken into the integration.", "AWS 계정 같은 발견한 기록을 연동에 넣었습니다."],
  PROVIDER_CONNECTION_PURPOSE_REMOVED: ["Retired feature removed", "종료된 기능 제거", "An upgrade removed a feature CreMore no longer offers from the integration; a connection left with none was stopped.", "업그레이드가 더는 제공하지 않는 기능을 연동에서 뺐습니다. 남은 기능이 없는 연동은 멈췄습니다."],
  PROVIDER_CONNECTION_PLAN_MIGRATED: ["Feature choices simplified", "기능 선택 간소화", "An upgrade moved the integration's choices to the smaller option set and asked for a permission check; once it passes, the collections follow the new choices.", "업그레이드가 연동의 선택 항목을 줄어든 옵션으로 옮기고 권한 확인을 요청했습니다. 확인이 통과하면 수집이 새 선택을 따릅니다."],
  PROVIDER_CONNECTION_PLAN_REAPPLIED: ["Collections follow the current choices", "수집에 현재 선택 반영", "The permission check passed, so the integration's collections now match its current choices and stored credentials. Pauses were kept.", "권한 확인이 통과해 연동의 수집을 현재 선택과 저장된 자격증명에 맞췄습니다. 멈춰 둔 수집은 그대로입니다."],
  PROVIDER_CONNECTION_PLAN_REAPPLY_FAILED: ["Simplified choices not applied", "간소화한 선택 반영 실패", "The collections could not take the new choices and keep running as before; the next permission check tries again.", "수집에 새 선택을 넣지 못해 이전 설정으로 계속 수집합니다. 다음 권한 확인 때 다시 시도합니다."],
  GITHUB_ENTERPRISE_INSTALL_REQUESTED: ["Organizations queued to connect", "조직 연결 요청", "Organizations with the GitHub App installed were queued to connect.", "GitHub App이 설치된 조직을 연결 대기열에 넣었습니다."],
  GITHUB_ENTERPRISE_INSTALL_CANCELLED: ["Organization connections cancelled", "조직 연결 취소", "Organizations were taken off the connect queue and left out.", "조직을 연결 대기열에서 빼고 제외했습니다."],
  GITHUB_ENTERPRISE_AUTO_INSTALL_ON: ["Auto-install turned on", "자동 설치 켬", "New organizations of the enterprise are installed on automatically.", "엔터프라이즈의 새 조직에 자동으로 설치합니다."],
  GITHUB_ENTERPRISE_AUTO_INSTALL_OFF: ["Auto-install turned off", "자동 설치 끔", "New organizations are no longer installed on automatically.", "새 조직에 더는 자동으로 설치하지 않습니다."],
  GITHUB_ENTERPRISE_AUTO_QUEUED: ["New organizations queued", "새 조직 자동 대기", "Auto-install queued organizations seen for the first time.", "자동 설치가 처음 본 조직을 대기열에 넣었습니다."],
  GITHUB_ENTERPRISE_ORG_CONNECTED: ["Organization integration made", "조직 연동 생성", "The worker made the organization's integration.", "작업 서비스가 조직의 연동을 만들었습니다."],
  GITHUB_ENTERPRISE_ORG_ACTIVATED: ["Organization integration started", "조직 연동 시작", "The organization's integration started once every permission was granted.", "모든 권한이 확인된 뒤 조직 연동을 시작했습니다."],
  GITHUB_ENTERPRISE_ORG_INSTALL_FAILED: ["Organization connection failed", "조직 연결 실패", "Connecting an organization failed, for example because the App is not installed on it.", "조직 연결이 실패했습니다(예: 그 조직에 App이 설치되지 않음)."],
  GITHUB_ENTERPRISE_KEY_PROPAGATED: ["App key passed on", "앱 키 전달", "The App's new key was copied into the organization integrations it made.", "앱의 새 키를 만든 조직 연동들에 옮겼습니다."],
  GITHUB_ENTERPRISE_STOPPED_WITH_SOURCE: ["Stopped with its source", "원본과 함께 중지", "The source integration stopped, so its connect queue stopped.", "원본 연동이 멈춰 연결 대기열도 멈췄습니다."],
  METADATA_CONNECTION_CREATED: ["Metadata collection created", "메타데이터 수집 연결 생성", "The integration created a metadata collection connection.", "연동에 메타데이터 수집 연결을 만들었습니다."],
  COVERAGE_CONNECTION_CREATED: ["Collection created", "수집 연결 생성", "The integration created a collection connection.", "연동에 수집 연결을 만들었습니다."],
  COLLECTION_PLAN_CHANGED: ["Collection plan changed", "수집 설정 변경", "A plan change was applied to a collection.", "수집에 바뀐 설정을 적용했습니다."],
  ENTITY_TENANCY_CONFIRMED: ["Inventory item continued", "발급 목록 항목 이어짐", "The collection confirmed this item's tenant, so its earlier observations continue under one item.", "수집이 이 항목의 테넌트를 확인해 이전 관측을 한 항목으로 이었습니다."],
  ENTITY_TENANCY_CONTINUATION_ENDED: ["Inventory item split again", "발급 목록 항목 잇기 끝남", "The collection observed this item again without a confirmed tenant, so it is shown on its own again.", "수집이 이 항목을 테넌트 확인 없이 다시 관측해 따로 보입니다."],
  COLLECTION_TURNED_OFF_BY_PLAN: ["Collection turned off", "수집 끔", "A collection the new plan no longer describes was turned off, not deleted.", "새 설정에 없는 수집을 지우지 않고 껐습니다."],
  METADATA_CONNECTION_CHANGED: ["Collection changed", "수집 변경", "A collection's settings, switch or token changed.", "수집의 설정·켜기·토큰을 바꿨습니다."],
  METADATA_COLLECTION_REQUESTED: ["Collection run requested", "수집 실행 요청", "A collection run was queued by hand.", "수집 실행을 직접 요청했습니다."],
  METADATA_COLLECTION_PAUSED: ["Collection paused", "수집 일시 정지", "A running collection was paused.", "진행 중인 수집을 잠시 멈췄습니다."],
  METADATA_COLLECTION_RESUMED: ["Collection resumed", "수집 재개", "A paused collection went on.", "멈춘 수집을 이어서 합니다."],
  METADATA_COLLECTION_STOP_REQUESTED: ["Collection stop requested", "수집 중지 요청", "Stopping a collection run was requested.", "수집 실행 중지를 요청했습니다."],
  METADATA_COLLECTION_SCHEDULED: ["Scheduled collection queued", "예약 수집 실행", "The scheduler queued a collection run.", "예약에 따라 수집 실행을 넣었습니다."],
  FORWARDED_TO_SIEM: ["Sent to the SIEM", "SIEM으로 보냄", "The finding was sent to the SIEM and webhook destinations.", "탐지 결과를 SIEM·웹훅 목적지로 보냈습니다."],
  SIEM_TEST_EVENT_QUEUED: ["SIEM test event sent", "SIEM 테스트 이벤트", "An administrator queued a test event for every destination.", "관리자가 모든 목적지에 테스트 이벤트를 보냈습니다."],
  SIEM_HELD_RELEASED: ["Held SIEM deliveries released", "보류한 SIEM 전송 재시도", "An administrator gave a destination's held deliveries another round.", "관리자가 목적지의 보류한 전송을 다시 보내게 했습니다."],
  NOTION_WEBHOOK_CREATED: ["Notion receiving URL created", "Notion 알림 주소 생성", "An administrator created a receiving URL for an approved scan scope.", "관리자가 승인된 검사 범위의 알림 주소를 만들었습니다."],
  NOTION_WEBHOOK_CONFIRMED: ["Notion change notifications enabled", "Notion 변경 알림 활성화", "An administrator confirmed the verified subscription and its signed event.", "관리자가 검증된 구독과 서명된 확인 알림을 확인했습니다."],
  NOTION_WEBHOOK_DISABLED: ["Notion change notifications disabled", "Notion 변경 알림 해제", "An administrator removed the notification binding.", "관리자가 알림 연결을 해제했습니다."],
  AUDIT_CHAIN_STARTED: ["Audit chain started", "감사 체인 시작", "The hash chain started over the records that existed before it.", "그전까지의 기록 위에서 해시 체인을 시작했습니다."],
  AUDIT_CHAIN_ANCHORED: ["Audit chain anchored", "감사 체인 확인 지점", "The hourly anchor of the verified chain head.", "확인된 체인 끝을 매시간 남기는 확인 지점입니다."],
  AUDIT_CHAIN_REWOUND: ["Audit chain rewound", "감사 체인 되감김", "The head the worker sealed last lost its place.", "작업 서비스가 마지막으로 봉인한 체인 끝이 자리를 잃었습니다."],
  AUDIT_COLLECTOR_KEY: ["Collector audit key changed", "수집기 감사 키 바뀜", "From here on, only collector records signed with the new key count as authentic.", "이 뒤로는 새 키로 서명한 수집기 기록만 정상으로 봅니다."],
  AUDIT_CHAIN_ACKNOWLEDGED: ["Chain problems accepted", "체인 문제 확인 처리", "An administrator accepted the chain problems they examined, with a reason.", "관리자가 확인한 체인 문제를 사유와 함께 받아들였습니다."],
  CONNECTION_EXPIRY_DECLARED: ["Expiry entered", "만료일 입력", "An administrator entered an expiry the provider does not report.", "관리자가 SaaS·클라우드가 알려 주지 않는 만료일을 입력했습니다."],
  CONNECTION_EXPIRY_CLEARED: ["Expiry cleared", "만료일 지움", "An administrator cleared the expiry they had entered.", "관리자가 입력했던 만료일을 지웠습니다."],
  INSTALLATION_SETTING_CHANGED: ["Setting changed", "환경 설정 변경", "An administrator changed an installation setting; the note names the setting and what changed.", "관리자가 설치 설정을 바꿨습니다. 메모에 바꾼 설정과 항목이 있습니다."],
  SVN_HOOK_CREATED: ["SVN commit notice token made", "SVN 커밋 알림 토큰 만듦", "An administrator made a new token for SVN commit notices; the old token stopped working.", "관리자가 SVN 커밋 알림 토큰을 새로 만들었습니다. 이전 토큰은 끊겼습니다."],
  SVN_HOOK_DISABLED: ["SVN commit notices turned off", "SVN 커밋 알림 끔", "An administrator turned off SVN commit notices; regular checks continue.", "관리자가 SVN 커밋 알림을 껐습니다. 주기 확인은 그대로입니다."],
};

// 설정·키 관리 기록(제어면 감사)의 이름. 설명은 공통 문구 하나다
const CONTROL_EVENTS: Record<string, [string, string]> = {
  "risk_criteria.changed": ["Risk criteria changed", "위험도 기준 바뀜"],
  "keys.audit_chain.done": ["Audit key changed", "감사 키 교체"],
  "keys.backup_confirmed": ["Key backup confirmed", "키 백업 확인"],
  "keys.fingerprint.checked": ["Fingerprint key change checked", "지문 키 교체 점검"],
  "keys.fingerprint.done": ["Fingerprint key changed", "지문 키 교체 끝"],
  "keys.fingerprint.draining": ["Fingerprint key change: pausing work", "지문 키 교체 · 처리 멈춤"],
  "keys.fingerprint.reingesting": ["Fingerprint key change: recomputing", "지문 키 교체 · 다시 계산"],
  "keys.fingerprint.rejected": ["Fingerprint key change not ready", "지문 키 교체 준비 안 됨"],
  "keys.fingerprint.rolled_back": ["Fingerprint key change rolled back", "지문 키 교체 되돌림"],
  "keys.fingerprint.swapped": ["Fingerprint key change: swapped", "지문 키 교체 · 키 바꿈"],
  "keys.sealing.done": ["Sealing key changed", "봉인 키 교체"],
};

const auditTargets: Record<string, [string, string]> = {
  risk_criteria: ["Risk criteria", "위험도 기준"],
  // 제어면 기록의 대상
  collector: ["Collector", "수집기"],
  key_rotation: ["Key change", "키 교체"],
  notion_webhook: ["Notion change notification", "Notion 변경 알림"],
  api_request: ["API request", "사용자 요청"],
  audit_review: ["Audit log review", "감사 기록 점검"], audit_export: ["Audit log download", "감사 기록 내려받기"],
  finding: ["Finding", "탐지 결과"], connection: ["Content source", "노출 탐지 연결"], provider_connection: ["Integration", "연동"], onboarding_session: ["Integration setup", "연동 설정"],
  coverage_connection: ["Collection", "수집"], action_plan: ["Action plan", "조치 계획"], credential: ["Credential", "Credential"],
  coverage_entity: ["Inventory item", "발급 목록 항목"], issued_credential: ["Issued credential", "발급 목록 자격증명"],
  contact_delivery: ["Contact delivery", "연락 발송"], detection_alerts: ["Slack detection alerts", "Slack 탐지 알림"],
  slack_dlp: ["Slack live monitoring", "Slack 실시간 감시"],
  siem_event: ["SIEM event", "SIEM 이벤트"], siem_destination: ["SIEM destination", "SIEM 목적지"],
  installation_setting: ["Installation setting", "환경 설정"],
  aws_sso_login: ["AWS sign-in", "AWS 로그인"], audit_chain: ["Audit chain", "감사 체인"],
  connection_health: ["Connection health", "연결 상태"],
};

/**
 * 감사 작업 코드의 이름과 설명
 *
 * @param action 감사 작업 코드, 앞의 FINDING_은 떼고 찾는다(예: "FINDING_ACKNOWLEDGED")
 * @param locale 표시 언어
 * @returns { label, description }, 등록되지 않은 코드는 밑줄을 공백으로 바꾼 코드와 확인 안내 문구
 */
export function auditActionText(action: string, locale: Locale) {
  const control = CONTROL_EVENTS[action];
  if (control) return { label: control[locale === "ko" ? 1 : 0], description: localize(locale, "A settings or key management record. The target, note, and before and after states are below.", "설정·키 관리 기록입니다. 대상·메모·바뀌기 전후 상태는 아래에 있습니다.") };
  const copy = AUDIT_ACTIONS[action.replace(/^FINDING_/, "")];
  return { label: copy ? copy[locale === "ko" ? 1 : 0] : action.replaceAll("_", " "), description: copy ? copy[locale === "ko" ? 3 : 2] : localize(locale, "No explanation is registered for this action. Review its original code and saved evidence below.", "설명이 등록되지 않은 작업입니다. 아래 원본 작업 코드와 저장된 기록을 확인하세요.") };
}

/**
 * 감사 기록 행위자의 이름: 스캐너·시스템 작업·수집 예약은 정해진 이름으로 읽는다
 *
 * @param actor 행위자 값(예: "scanner", "system:rescore", 사용자 이름)
 * @param locale 표시 언어
 * @returns 행위자 이름, 모르는 값(사람 등)이면 actor 그대로
 */
export function auditActorLabel(actor: string, locale: Locale) {
  const labels: Record<string, [string, string]> = { operator: ["Security operator", "보안 담당자"], scanner: ["Automatic scanner", "자동 스캐너"], "system:rescore": ["System · risk reevaluation", "시스템 · 위험도 재평가"],
    "system:audit-chain": ["System · audit chain", "시스템 · 감사 체인"],
    "system:response": ["System · exposure response", "시스템 · 노출 대응"],
    "system:onboarding": ["System · integration check", "시스템 · 연동 점검"], "system:github-enterprise": ["System · GitHub Enterprise", "시스템 · GitHub Enterprise"],
    "system:contact": ["System · contact delivery", "시스템 · 연락 발송"],
    "metadata-schedule": ["Collection schedule", "수집 예약"], UNKNOWN: ["Unknown", "미확인"] };
  return labels[actor]?.[locale === "ko" ? 1 : 0] || actor;
}

/**
 * 감사 기록 대상 종류의 이름
 *
 * @param target 대상 종류 코드(예: "provider_connection")
 * @param locale 표시 언어
 * @returns 대상 이름, 모르는 코드면 그대로
 */
export function auditTargetLabel(target: string, locale: Locale) {
  const copy = auditTargets[target];
  return copy ? localize(locale, copy[0], copy[1]) : target;
}

/**
 * 검사에 걸린 시간을 짧은 글로
 *
 * @param seconds 걸린 시간(초), 모르면 null·undefined
 * @param locale 표시 언어
 * @returns 시간 글자, 값이 없으면 "—"
 * @example scanDurationText(125, "ko") // "2분 5초"
 * @example scanDurationText(3725, "ko") // "1시간 2분 5초"
 */
export function scanDurationText(seconds: number | null | undefined, locale: Locale) {
  if (seconds == null) return "—";
  if (seconds < 1) return localize(locale, "< 1s", "1초 미만");
  const totalSeconds = Math.round(seconds);
  if (totalSeconds < 60) return `${totalSeconds}${localize(locale, "s", "초")}`;

  const h = Math.floor(totalSeconds / 3600);
  const m = Math.floor((totalSeconds % 3600) / 60);
  const s = totalSeconds % 60;
  if (h > 0) {
    return `${h}${localize(locale, "h", "시간")} ${m}${localize(locale, "m", "분")} ${s}${localize(locale, "s", "초")}`;
  }
  return `${m}${localize(locale, "m", "분")} ${s}${localize(locale, "s", "초")}`;
}

/**
 * 검사 도중 멈춰 선 실행의 사유를 쉬운 말로: 운영자가 무엇을 하면 되는지 알려 준다
 *
 * @param code 보류 사유 코드(예: "AWS_LOGIN_REQUIRED", BUDGET으로 시작하면 공유 예산 대기)
 * @param locale 표시 언어
 * @returns { title, action }, 모르는 코드는 코드를 제목으로 하고 자동으로 다시 시도한다는 안내
 */
export function holdText(code: string, locale: Locale): { title: string; action: string } {
  const map: Record<string, [string, string, string, string]> = {
    AWS_LOGIN_REQUIRED: ["AWS sign-in expired", "AWS 로그인 만료", "Follow the guidance next to Test connection in the AWS integration; the scan resumes automatically.", "AWS 연동의 연결 확인 옆 안내를 따르세요. 스캔은 자동으로 이어집니다."],
    METADATA_COLLECTION_PAUSED: ["Paused by an operator", "운영자가 일시 정지함", "Resuming continues the same run from its last saved page.", "재개하면 마지막으로 저장한 페이지부터 같은 실행을 이어갑니다."],
    CLOUDTRAIL_PAGINATION_PENDING: ["Continuing CloudTrail collection", "CloudTrail 이어 수집", "Continues after other queued work runs.", "다른 대기 작업을 처리한 뒤 이어갑니다."],
    AWS_IDENTITY_CHANGED: ["AWS identity changed", "AWS 신원 변경됨", "The signed-in AWS identity differs from the approved one. Sign in as the approved identity or re-approve it.", "로그인된 AWS 신원이 승인된 것과 다릅니다. 승인된 신원으로 로그인하거나 다시 승인하세요."],
    REVALIDATION_REQUIRED: ["Account needs revalidation", "계정 재검증 필요", "Re-validate this account's access in Accounts & providers.", "'계정·SaaS·클라우드'에서 이 계정의 접근을 다시 검증하세요."],
    ACCOUNT_NOT_CONNECTED: ["Account not connected", "계정 미연결", "Connect this AWS account (deploy the member role) before scanning it.", "이 AWS 계정을 연결(멤버 역할 배포)한 뒤 스캔하세요."],
    ACCOUNT_OWNER_UNKNOWN: ["Owner account unknown", "소유 계정 미확인", "The key's owner account is not established; verification must run first.", "키의 소유 계정이 확인되지 않았습니다. 먼저 검증이 필요합니다."],
  };
  const e = map[code];
  if (e) return { title: localize(locale, e[0], e[1]), action: localize(locale, e[2], e[3]) };
  if (code.startsWith("BUDGET")) return { title: localize(locale, "Waiting for scan budget", "스캔 예산 대기"), action: localize(locale, "A sibling scope is using the shared request budget; this resumes when budget frees up.", "다른 범위가 공유 요청 예산을 쓰는 중입니다. 예산이 나면 이어집니다.") };
  return { title: code, action: localize(locale, "The scan is waiting on an external condition and will retry automatically.", "외부 조건을 기다리는 중이며 자동으로 다시 시도합니다.") };
}

const FAILURE_LABELS: Record<string, [string, string]> = {
    GITHUB_TREE_UNAVAILABLE: ["Repository tree could not be read · check the App's Contents read permission", "저장소 트리를 읽지 못함 · 앱의 콘텐츠 읽기 권한을 확인하세요"],
    GITHUB_REPOSITORY_UNAVAILABLE: ["Repository unavailable · check that the App is installed on this repository", "저장소 접근 불가 · 앱이 이 저장소에 설치됐는지 확인하세요"],
    // 저장소 이력 검사의 실패(cremore/engine/github/history_collector_sync.py·history_clone_sync.py)
    GITHUB_HISTORY_UNAVAILABLE: ["Repository history could not be read · check the App's Contents read permission", "저장소 이력을 읽지 못함 · 앱의 콘텐츠 읽기 권한을 확인하세요"],
    GITHUB_HISTORY_CLONE_DENIED: ["GitHub refused the history download; check the App's Contents permission and the IP allow list",
      "GitHub가 이력 받기를 거절함 · 앱의 콘텐츠 읽기 권한과 IP 허용 목록 확인"],
    GITHUB_ORG_LIST_FAILED: ["Organization listing failed · check the App's installation and Metadata read permission", "조직 목록 조회 실패 · 앱 설치와 메타데이터 읽기 권한을 확인하세요"],
    S3_LIST_FAILED: ["Bucket listing failed · check that the scanner role may list buckets", "버킷 목록 조회 실패 · 스캐너 역할에 버킷 목록 읽기 권한이 있는지 확인하세요"],
    S3_OBJECT_UNREADABLE: ["Object could not be read", "객체를 읽지 못함"],
    NOTION_SEARCH_FAILED: ["Notion search failed · run the connection check again in connection settings", "Notion 검색 실패 · 연결 설정에서 연결 확인을 다시 하세요"],
    BUDGET_REQUESTS: ["Reached its request budget; the next run resumes here", "요청 예산 도달 · 다음 실행이 여기서 이어감"],
    BUDGET_BYTES: ["Ran out of byte budget · the next run resumes here, nothing to do", "바이트 예산 소진 · 다음 실행이 이어 읽음 · 할 일 없음"],
    OBJECTS_INCOMPLETE: ["Some objects failed or were not fully scanned", "검사 실패·미완료 객체 있음"],
    ENCRYPTED_DOCUMENT: ["Encrypted or protected document", "암호화·보호된 문서"],
    MALFORMED_DOCUMENT: ["Damaged document", "손상된 문서"],
    NO_EXTRACTABLE_TEXT: ["No extractable text; image review needed", "추출 가능한 텍스트 없음 · 이미지 확인 필요"],
    PDF_GRAPHICS_CONTENT: ["PDF graphics were not read", "PDF 그래픽 내용은 읽지 못함"],
    EMBEDDED_CONTENT: ["Embedded objects were not fully read", "삽입 개체 일부를 읽지 못함"],
    MEDIA_FORMAT: ["Image, audio, video or font file; not read for text", "이미지·오디오·영상·글꼴 파일이라 글자를 읽지 않음"],
    UNSUPPORTED_FORMAT: ["Unsupported document format", "지원하지 않는 문서 형식"],
    UNSUPPORTED_ENCODING: ["Unsupported text encoding", "지원하지 않는 텍스트 인코딩"],
    BINARY_CONTENT: ["Unrecognized binary content", "해석할 수 없는 바이너리 내용"],
    UNSUPPORTED_HWP_VERSION: ["Unsupported HWP version", "지원하지 않는 HWP 버전"],
    UNSUPPORTED_DOC_VERSION: ["Unsupported Word version", "지원하지 않는 Word 버전"],
    UNSUPPORTED_OLE_FORMAT: ["Unsupported legacy Office format", "지원하지 않는 구형 Office 형식"],
    INPUT_LIMIT: ["File size limit", "파일 크기 상한"],
    TEXT_LIMIT: ["Extracted text size limit", "추출 텍스트 크기 한도"],
    EXPANSION_LIMIT: ["Archive expansion limit", "압축 해제 크기 한도"],
    MEMBER_SIZE_LIMIT: ["Archive member size limit", "압축 내부 파일 크기 상한"],
    MEMBER_LIMIT: ["Archive member count limit", "압축 내부 파일 수 한도"],
    PAGE_LIMIT: ["PDF page limit", "PDF 페이지 수 한도"],
    DEPTH_LIMIT: ["Nested archive depth limit", "중첩 압축 깊이 한도"],
    PARSE_TIMEOUT: ["Document reading timed out", "문서 읽기 시간 초과"],
    PARSER_RESOURCE_LIMIT: ["Document reader memory limit", "문서 읽기 메모리 한도"],
    PARSER_FAILURE: ["Document reader failed", "문서 읽기 실패"],
    PARSER_UNAVAILABLE: ["Document reader is unavailable", "문서 읽기 도구를 사용할 수 없음"],
    MISSING_DOCUMENT_BODY: ["Document body is missing", "문서 본문 누락"],
    MISSING_PACKAGE_MEMBER: ["Referenced document member is missing", "문서에서 참조하는 구성요소 누락"],
    ARCHIVE_SPECIAL_MEMBER: ["Special archive member skipped", "압축 내부 특수 항목 제외"],
    DUPLICATE_MEMBERS: ["Duplicate archive member names", "압축 내부 파일명 중복"],
    TRAILING_COMPRESSED_DATA: ["Additional compressed stream not read", "연결된 추가 압축 스트림 미검사"],
    RTF_EXTENSION_CONTENT: ["RTF extension content not fully read", "RTF 확장 내용 일부 미검사"],
    // 탐지가 덜 끝난 사유(cremore/engine/detection) — 실행의 문서 읽기 제한에 함께 센다
    LITERAL_SYNTAX_UNSUPPORTED: ["The file's structure could not be parsed · pattern rules still checked it", "파일 구조를 해석하지 못함 · 패턴 탐지는 그대로 함"],
    LITERAL_FORMAT_MISMATCH: ["Not a single JSON document · readable parts parsed, pattern rules checked the rest", "JSON 한 문서로 읽히지 않음 · 읽히는 부분은 구조로, 나머지는 패턴 탐지로 검사함"],
    LITERAL_INPUT_LIMIT: ["Too large to parse its structure · pattern rules still checked it", "구조를 해석하기에 너무 큼 · 패턴 탐지는 그대로 함"],
    LITERAL_CANDIDATE_LIMIT: ["Too many values in the file's structure; some were not checked", "파일 구조의 값이 너무 많아 일부만 확인함"],
    CANDIDATE_LIMIT: ["Too many credential candidates in one file; some were not checked", "한 파일의 자격증명 후보가 너무 많아 일부만 확인함"],
    REFERENCE_LIMIT: ["Too many secret references in one file; some were not recorded", "한 파일의 비밀 참조가 너무 많아 일부만 기록함"],
    PYTHON_LITERAL_INCOMPLETE: ["Some Python values were not checked", "Python 값 일부를 확인하지 못함"],
    CONFIG_LITERAL_INCOMPLETE: ["Some configuration values were not checked", "설정 값 일부를 확인하지 못함"],
    KUBECONFIG_CANDIDATE_LIMIT: ["Too many keys in a kubeconfig; some were not checked", "kubeconfig의 키가 너무 많아 일부만 확인함"],
    ARTIFACT_SIZE_LIMIT: ["Stopped at the size limit an administrator set; less is found", "관리자가 정한 크기 한도에서 멈춤 · 찾는 것이 줄어듭니다"],
    ARTIFACT_ZIP_INDEX_LIMIT: ["The ZIP file list exceeded the scan limit. · Ask your administrator to adjust the scan limit.", "ZIP 파일 목록이 검사 한도를 넘었습니다. · 관리자에게 검사 한도 조정을 요청하세요."],
    ARTIFACT_DEPTH_LIMIT: ["Archives nested more than 8 deep were not opened", "8단보다 깊이 겹친 압축은 열지 않음"],
    ARTIFACT_EXPANSION_RATIO: ["Stopped a member that expanded like an archive bomb", "압축 폭탄처럼 부풀어 그 항목에서 멈춤"],
    ARTIFACT_PACKED_CONTENT: ["Compressed or encrypted packages (pak, Unity assets, 7z) were read only as stored", "압축·암호화된 묶음(pak·Unity 에셋·7z)은 저장된 그대로만 읽음"],
    // "그 자리"가 무엇인지 안 보였다 — 멈춘 파일(배포물 안 항목)부터 이어 읽는다. " · " 앞뒤가 실행 상세의 무엇 / 할 일 두 줄
    ARTIFACT_TIME_LIMIT: ["Reached the scan time limit · the next run resumes from the file where it stopped", "검사 시간 한도 도달 · 다음 실행이 멈춘 파일부터 이어 읽음"],
    ARTIFACT_DISK_SPACE: ["Not enough temporary disk space; free some and the next run resumes", "디스크 여유 부족 · 임시 폴더를 비우면 다음 실행이 이어서 검사"],
    ARTIFACT_READ_FAILED: ["The build could not be read; the next run retries", "빌드를 읽지 못함 · 다음 실행에서 다시 시도"],
    ARTIFACT_DOWNLOAD_FAILED: ["The build could not be downloaded · the next run retries · nothing to do", "빌드를 받지 못함 · 다음 실행에서 다시 시도 · 할 일 없음"],
    ARTIFACT_RANGE_MISMATCH: ["The server sent a different part of the build · the next run retries · nothing to do", "서버가 다른 부분을 보냄 · 다음 실행에서 다시 시도 · 할 일 없음"],
    OBJECTS_NOT_SCANNED: ["Failed, incomplete or unsupported-format objects (counted together)", "검사 실패·미완료 또는 미지원 형식 (분리 전 집계)"],
    CHILD_TASK_FAILED: ["A scope task failed", "범위 태스크 실패"],
    INSUFFICIENT_PERMISSION: ["Insufficient permission", "권한 부족"],
    // SIEM 발신 대기열은 실패한 전송에 정해진 코드만 남긴다(cremore/engine/siem/outbox_store.py의 SAFE_CODES)
    DELIVERY_FAILED: ["Delivery failed", "전송 실패"], DELIVERY_TIMEOUT: ["Delivery timed out", "전송 시간 초과"],
    DELIVERY_REJECTED: ["The destination refused it", "목적지가 거절함"], DELIVERY_RATE_LIMITED: ["The destination's rate limit", "목적지 요청 한도"],
    AUTH_FAILED: ["The destination refused the sign-in", "목적지가 인증을 거절함"], INVALID_RESPONSE: ["The destination's answer could not be read", "목적지 응답을 읽지 못함"],
    SINK_UNAVAILABLE: ["The output is not available", "출력을 쓸 수 없음"], HTTP_STATUS_REJECTED: ["The destination answered with an error status", "목적지가 오류 상태로 응답함"],
    HEC_RESPONSE_REJECTED: ["Splunk HEC refused the event", "Splunk HEC가 이벤트를 거절함"], RESPONSE_TOO_LARGE: ["The destination's answer was too large", "목적지 응답이 너무 큼"],
    HTTP_DELIVERY_FAILED: ["The HTTP delivery failed", "HTTP 전송 실패"], STDOUT_DELIVERY_FAILED: ["Writing to standard output failed", "표준 출력에 쓰지 못함"],
    INVALID_EVENT: ["The event could not be formatted", "이벤트 형식을 만들지 못함"], INVALID_EVENT_TIME: ["The event time could not be formatted", "이벤트 시각 형식 오류"],
    OAUTH_TOKEN_FAILED: ["The destination's sign-in token was refused", "목적지 로그인 토큰을 받지 못함"], SYSLOG_CONNECT_FAILED: ["Could not reach the syslog server", "syslog 서버에 연결하지 못함"],
    SYSLOG_TLS_FAILED: ["The syslog TLS handshake failed", "syslog TLS 연결 실패"], SYSLOG_DELIVERY_FAILED: ["The syslog delivery failed", "syslog 전송 실패"],
  };

export function matchingFailureCodes(needle: string): string[] {
  const codes = new Set([...Object.keys(FAILURE_LABELS), ...Object.keys(COLLECTOR_FAILURE_LABELS), ...Object.keys(METADATA_REASON_LABELS)]);
  return [...codes].filter(code => failureCodeLabel(code, "ko").toLowerCase().includes(needle)
    || failureCodeLabel(code, "en").toLowerCase().includes(needle));
}

/**
 * 검사·수집·SIEM 전송 실패 코드의 이름
 *
 * @param code 실패 코드(예: "GITHUB_TREE_UNAVAILABLE", "DELIVERY_TIMEOUT")
 * @param locale 표시 언어
 * @returns 실패 이름, 이 표와 메타데이터 사유 표에 없으면 enumLabel로 읽은 코드
 */
export function failureCodeLabel(code: string, locale: Locale) {
  // 수집 사유는 메타데이터 화면에서와 같은 말로 읽힌다
  const e = FAILURE_LABELS[code] ?? COLLECTOR_FAILURE_LABELS[code] ?? METADATA_REASON_LABELS[code];
  return e ? localize(locale, e[0], e[1]) : enumLabel(code, locale);
}

/** 검사 결과와 실행 상세에서 사유와 후속 안내를 같은 기준으로 구분한다. */
export function failureMessageParts(code: string, locale: Locale) {
  const [reason, ...rest] = failureCodeLabel(code, locale).split(" · ");
  return { reason, action: rest.join(" · ") };
}

/**
 * 연결 설정이 바뀌어 새 수집으로 이어진 이전 수집인지 — 화면은 "대체됨"으로 부르고 실패로 세지 않는다
 * (서버 cremore/engine/scanning/scope_engine.py의 job_superseded와 같은 기준). 판이 같은데 실제 오류로 끝난 수집은 그 오류 코드라 실패 그대로다
 *
 * @param status 작업 상태 코드(예: "FAILED")
 * @param error 작업 오류(코드 또는 "코드: 설명"), 없으면 null
 * @returns FAILED이고 오류 코드가 CONNECTION_REVISION_CONFLICT면 true
 */
export function supersededRun(status: string, error: string | null | undefined): boolean {
  return status === "FAILED" && (error ?? "").split(":")[0].trim() === "CONNECTION_REVISION_CONFLICT";
}

/** 메타데이터 수집의 사유 코드(실행·출처 보고·작업자 작업)와 그 이름. 플랫폼·GitHub와 Slack 전송 오류 코드가
 * 있고, 그 밖의 SaaS·클라우드 코드는 코드 그대로 보인다 */
const METADATA_REASON_LABELS: Record<string, [string, string]> = {
  ENTRA_ACCESS_DENIED: ["Microsoft Entra ID refused the app · check the selected features' Graph application permissions and admin consent", "Microsoft Entra ID가 앱을 거부함 · 선택한 기능의 Graph 애플리케이션 권한과 관리자 동의 확인"],
  ENTRA_VALUE_IN_RESPONSE: ["An Entra credential contained a value field · partial results", "Entra 자격 응답에 값 칸이 있어 저장하지 않음 · 부분 결과"],
  ENTRA_CREDENTIAL_LISTING_INCOMPLETE: ["Entra credential lists were not read to the end · partial results", "Entra 자격 목록을 끝까지 읽지 못함 · 부분 결과"],
  ENTRA_AUDIT_LISTING_INCOMPLETE: ["Entra audit logs were not read to the end · partial results", "Entra 감사 로그를 끝까지 읽지 못함 · 부분 결과"],
  ENTRA_AUDIT_WINDOW_TOO_OLD: ["Entra audit period exceeds 30 days", "Entra 감사 조회 기간이 30일을 넘음"],
  ENTRA_AUDIT_PREMIUM_REQUIRED: ["Audit logs need Microsoft Entra ID P1 or P2 · key list keeps running", "감사 로그에 Microsoft Entra ID P1·P2 필요 · 키 목록은 계속 수집"],
  ENTRA_INVALID_RESPONSE: ["Microsoft Entra ID returned an unexpected response · partial results", "Microsoft Entra ID 응답 형식이 맞지 않음 · 부분 결과"],
  ENTRA_INVALID_CURSOR: ["Microsoft Entra ID returned an unusable next page address · partial results", "Microsoft Entra ID가 쓸 수 없는 다음 쪽 주소를 줌 · 부분 결과"],
  ENTRA_RESPONSE_LIMIT: ["A Microsoft Entra ID page was larger than allowed · partial results", "Microsoft Entra ID 응답 한 쪽이 크기 상한을 넘음 · 부분 결과"],
  ENTRA_RATE_LIMITED: ["Microsoft Entra ID kept limiting requests · partial results", "Microsoft Entra ID가 계속 요청을 제한함 · 부분 결과"],
  ENTRA_UNAVAILABLE: ["Microsoft Entra ID did not respond after retries · partial results", "Microsoft Entra ID가 다시 시도해도 응답하지 않음 · 부분 결과"],
  OKTA_ACCESS_DENIED: ["Okta refused the read · check the Okta read scopes and admin role for the selected features", "Okta 읽기 거절 · 선택한 기능의 Okta 읽기 scope와 관리자 역할 확인"],
  OKTA_LOG_LISTING_INCOMPLETE: ["The Okta System Log was not read to the end · partial results", "Okta 시스템 로그를 끝까지 읽지 못함 · 부분 결과"],
  OKTA_LOG_INVALID_EVENT: ["Some Okta events could not be interpreted · partial results", "일부 Okta 이벤트를 해석하지 못함 · 부분 결과"],
  OKTA_RETRY_LIMIT: ["Okta kept failing after retries · partial results", "Okta가 다시 시도해도 실패함 · 부분 결과"],
  OKTA_RATE_LIMITED: ["Okta kept limiting requests · partial results", "Okta가 계속 요청을 제한함 · 부분 결과"],
  OKTA_INVALID_CURSOR: ["Okta returned an unusable next page address · partial results", "Okta가 쓸 수 없는 다음 쪽 주소를 줌 · 부분 결과"],
  OKTA_RESPONSE_LIMIT: ["An Okta page was larger than allowed · partial results", "Okta 응답 한 쪽이 크기 상한을 넘음 · 부분 결과"],
  OKTA_INVALID_RESPONSE: ["Okta returned an unexpected response · partial results", "Okta 응답 형식이 맞지 않음 · 부분 결과"],
  RECENT_COLLECTION_PENDING: ["Recent CloudTrail records are being collected", "최근 CloudTrail 기록 수집 중"],
  BACKFILL_PENDING: ["Past CloudTrail records are still being collected", "과거 CloudTrail 이력 수집 중"],
  EVENT_HISTORY_COLLECTION_DENIED: ["AWS denied CloudTrail history access", "AWS가 CloudTrail 이력 조회를 거부함"],
  EVENT_HISTORY_COLLECTION_FAILED: ["Could not read a CloudTrail history page", "CloudTrail 이력 페이지 조회 실패"],
  EVENT_METADATA_MALFORMED: ["Some CloudTrail events could not be interpreted", "일부 CloudTrail 이벤트를 해석하지 못함"],
  CLOUDTRAIL_EVENT_CONFLICT: ["The same event arrived with different contents; the original evidence was preserved", "같은 이벤트의 내용이 달라 기존 근거를 보존함"],
  CLOUDTRAIL_SCOPE_REVOKED: ["The approved CloudTrail collection scope changed", "승인된 CloudTrail 수집 범위가 바뀜"],
  CLOUDTRAIL_STATE_CONFLICT: ["Another worker saved progress first", "다른 작업 서비스가 먼저 수집 진척을 저장함"],
  CLOUDTRAIL_STATE_INCOMPLETE: ["CloudTrail progress needs to be collected again", "CloudTrail 수집 상태를 다시 확인해야 함"],
  PAGINATION_LOOP: ["The provider returned a repeated page cursor", "SaaS·클라우드가 같은 페이지 위치를 반복해서 반환함"],
  PAGINATION_STATE_LIMIT: ["The saved page cursor exceeded the supported size", "페이지 위치 정보가 저장 한도를 넘음"],
  METADATA_COLLECTION_PAUSED: ["Paused by an operator; resuming continues the same run", "운영자가 일시중지함 · 재개하면 같은 실행을 이어감"],
  METADATA_COLLECTION_PAUSE_EXPIRED: ["The pause reached the run's 6-hour lifetime; closed with what it read", "일시중지가 실행 수명(6시간)에 닿아 읽은 결과까지로 닫음"],
  METADATA_COLLECTION_STOPPED: ["Stopped by an operator", "운영자가 중지함"],
  METADATA_COLLECTION_FAILED: ["The collection failed", "수집 실패"],
  METADATA_SECRET_UNAVAILABLE: ["A required secret reference could not be resolved", "필수 비밀 참조를 해석하지 못함"],
  METADATA_RETRY_LATER: ["Waiting to retry", "잠시 뒤 다시 시도함"],
  SOURCE_COVERAGE_NOT_REPORTED: ["The collection did not report what it read, so it counts as partial", "수집이 읽은 범위를 보고하지 않아 일부로 봄"],
  SOURCE_COLLECTION_INCOMPLETE: ["Some of what it reads was not read to the end", "읽을 곳 가운데 끝까지 읽지 못한 곳이 있음"],
  CREDENTIAL_REPORT_PENDING: ["AWS was still generating the IAM credential report; the next collection fills it in", "AWS가 IAM 자격증명 보고서를 아직 만드는 중이라 다음 수집에서 채움"],
  UNRESOLVED_ITEMS: ["Some items could not be fully checked for matching", "일부 항목의 값 대조를 완료하지 못함"],
  KV_VALUE_READ_DISABLED: ["Only secret metadata is collected; value matching is off", "값 대조를 끄고 비밀정보 목록만 수집"],
  UNRECOGNIZED_MATERIAL: ["The value was read, but its credential type could not be identified", "값은 읽었지만 자격증명 종류를 확인하지 못함"],
  EMPTY_VALUE: ["The stored value is empty", "저장된 값이 비어 있음"],
  UNSUPPORTED_BINARY: ["The value was read, but its binary format is not supported for matching", "값은 읽었지만 바이너리 형식은 대조를 지원하지 않음"],
  UNSUPPORTED_TEXT: ["The value contains text that cannot be fingerprinted", "값에 지문을 만들 수 없는 문자 형식이 있음"],
  VALUE_TOO_LARGE: ["The value exceeds the size limit for matching", "값이 대조 가능한 크기 한도를 넘음"],
  VALUE_SCALAR_LIMIT: ["The value contains more fields than can be checked in one pass", "값의 필드 수가 한 번에 대조할 수 있는 한도를 넘음"],
  DETECTION_LIMIT: ["Credential detection reached its processing limit", "자격증명 탐지가 처리 한도에 도달함"],
  AMBIGUOUS_AWS_PAIRS: ["Multiple AWS key candidates could not be paired reliably", "AWS 키 후보가 여러 개라 올바른 키 쌍을 확정하지 못함"],
  UNPAIRED_AWS_MATERIAL: ["The AWS key ID and secret key could not be paired", "AWS 키 ID와 비밀 키의 짝을 확인하지 못함"],
  METADATA_FACT_LIMIT: ["Too many fields; the rest were not kept", "필드가 너무 많아 나머지는 저장하지 않음"],
  INVALID_METADATA_VALUE: ["A value in a form that cannot be kept", "저장할 수 없는 형식의 값"],
  UNAPPROVED_METADATA_FIELD: ["Not on the list of fields that may be kept", "저장할 수 있는 필드 목록에 없음"],
  // 이 사유로 끝난 수집은 실패가 아니라 "대체됨"이다(supersededRun)
  CONNECTION_REVISION_CONFLICT: ["Settings changed; a new collection follows · nothing to do", "설정이 바뀌어 새 수집으로 이어짐 · 할 일 없음"],
  COLLECTOR_PRINCIPAL_MISMATCH: ["The collecting identity changed between pages", "페이지 사이에 수집 주체가 바뀜"],
  PROVIDER_AUTH_VALUE_IN_METADATA: ["A page carried an authentication value and was refused", "인증 값이 담긴 페이지를 거부함"],
  LEASE_RETRY_LIMIT: ["The task did not finish within its retries", "작업이 재시도 한도 안에 끝나지 않음"],
  RUN_EXPIRED: ["The run passed its 6-hour lifetime", "실행이 6시간 수명을 넘김"],
  RUN_CLOSED_OR_EXPIRED: ["The run was already closed or past its lifetime", "실행이 이미 닫혔거나 수명을 넘김"],
  REQUEST_BUDGET_EXCEEDED: ["Reached the run's request limit · partial results", "실행 요청 한도 도달 · 부분 결과"],
  PAGE_BUDGET_EXCEEDED: ["Reached the run's page limit · partial results", "실행 페이지 한도 도달 · 부분 결과"],
  RECORD_BUDGET_EXCEEDED: ["Reached the run's record limit · partial results", "실행 레코드 한도 도달 · 부분 결과"],
  TIME_BUDGET_EXCEEDED: ["Reached the run's time limit · partial results", "실행 시간 한도 도달 · 부분 결과"],
  TASK_BUDGET_EXCEEDED: ["Reached the run's task limit · partial results", "실행 작업 수 한도 도달 · 부분 결과"],
  COLLECTION_STOPPED: ["Stopped early after a failure the next reads would repeat", "다음 읽기도 같은 실패가 날 오류로 일찍 멈춤"],
  INVALID_PAGE_DATA: ["A page did not have the expected shape", "페이지 형식이 예상과 다름"],
  GITHUB_APP_IDENTITY_MISMATCH: ["The private key belongs to a different GitHub App", "개인 키가 설정과 다른 GitHub App의 것임"],
  GITHUB_APP_PRIVATE_KEY_INVALID: ["The GitHub App private key cannot sign", "GitHub App 개인 키로 서명할 수 없음"],
  GITHUB_APP_ID_INVALID: ["The GitHub App ID is not valid", "GitHub App ID가 올바르지 않음"],
  GITHUB_HTTP_401: ["GitHub rejected the credential (401)", "GitHub가 자격증명을 거부함(401)"],
  GITHUB_HTTP_403: ["GitHub refused access (403)", "GitHub가 접근을 거부함(403)"],
  GITHUB_HTTP_404: ["Not found, or not visible to the App (404)", "없거나 App에 보이지 않음(404)"],
  GITHUB_RATE_LIMITED: ["GitHub's rate limit; the run waits and resumes", "GitHub 요청 한도 · 기다렸다가 이어감"],
  GITLAB_INVENTORY_GROUP_UNAVAILABLE: ["The collection token could not read the GitLab group", "수집용 토큰으로 GitLab 그룹을 읽지 못함"],
  GITLAB_OAUTH_REFRESH_FAILED: ["GitLab no longer accepts the saved approval · connect again", "GitLab이 저장된 승인을 더 받지 않음 · 다시 연결"],
  GITLAB_INVENTORY_ACCESS_DENIED: ["GitLab refused one token list (group tokens need Owner, project tokens Maintainer or higher, and scope read_api) · partial results", "GitLab이 토큰 목록 하나를 거부함(그룹 토큰은 Owner, 프로젝트 토큰은 Maintainer 이상, 범위 read_api) · 부분 결과"],
  GITLAB_INVENTORY_NOT_AVAILABLE: ["One token list is not available on this GitLab plan or version · partial results", "이 GitLab 요금제·판에 없는 토큰 목록이 있음 · 부분 결과"],
  GITLAB_INVENTORY_REQUEST_FAILED: ["One GitLab token list returned an unexpected status · partial results", "GitLab 토큰 목록 하나가 예상 밖의 상태를 돌려줌 · 부분 결과"],
  GITLAB_INVENTORY_INVALID_RESPONSE: ["A GitLab list did not have the expected shape · partial results", "GitLab 목록 형식이 예상과 다름 · 부분 결과"],
  GITLAB_INVENTORY_TOO_MANY: ["The GitLab group has more tokens than one run saves (4,999) · partial results, unsaved tokens are not treated as gone", "GitLab 그룹의 토큰이 한 번에 저장하는 한도(4,999)보다 많음 · 부분 결과, 저장하지 못한 토큰을 없어진 것으로 보지 않음"],
  GITLAB_COLLECT_TOKEN_REQUIRED: ["No collection token is stored for this GitLab connection", "이 GitLab 연결에 수집용 토큰이 없음"],
  GITLAB_AUDIT_EVENTS_UNAVAILABLE: ["GitLab audit events are not available (Premium or higher) · audit part only", "GitLab 감사 이벤트를 쓸 수 없음(Premium 이상) · 감사 부분만"],
  GITLAB_AUDIT_EVENTS_AUTH_FAILED: ["GitLab refused the token on the audit events API (401) · audit part only, token lists are collected", "GitLab 감사 이벤트 API가 토큰 인증을 거절함(401) · 감사 부분만, 토큰 목록은 수집"],
  GITLAB_AUDIT_EVENTS_ACCESS_DENIED: ["GitLab refused audit events for a token that is not a group Owner · audit part only", "그룹 Owner가 아닌 토큰이라 GitLab이 감사 이벤트를 거절함 · 감사 부분만"],
  GITLAB_AUDIT_EVENTS_UNCONFIRMED: ["GitLab audit events could not be read; the reason is not confirmed (the plan may be below Premium) · audit part only", "GitLab 감사 이벤트를 읽지 못했고 까닭은 확인 전(Premium 미만일 수 있음) · 감사 부분만"],
  GITLAB_AUDIT_EVENT_INVALID: ["A GitLab audit event did not have the expected shape", "GitLab 감사 이벤트 형식이 예상과 다름"],
  GITHUB_UNAVAILABLE: ["GitHub did not answer; the run waits and resumes", "GitHub 응답 없음 · 기다렸다가 이어감"],
  GITHUB_ENTERPRISE_AUDIT_TOKEN_REQUIRED: ["No classic PAT is set for the Enterprise audit log", "Enterprise 감사 로그용 classic PAT가 없음"],
  GITHUB_ENTERPRISE_AUDIT_TOKEN_UNAVAILABLE: ["The Enterprise audit PAT could not be resolved", "Enterprise 감사 PAT를 해석하지 못함"],
  GITHUB_ENTERPRISE_AUDIT_TOKEN_REJECTED: ["GitHub rejected the Enterprise audit PAT", "GitHub가 Enterprise 감사 PAT를 거부함"],
  GITHUB_ENTERPRISE_AUDIT_TOKEN_INVALID: ["The Enterprise audit token is not a classic PAT", "Enterprise 감사 토큰이 classic PAT가 아님"],
  ORGANIZATION_INSTALLATION_SUSPENDED: ["The App's installation on this organization is suspended", "이 조직의 App 설치가 정지됨"],
  ORGANIZATION_INSTALLATION_GITHUB_HTTP_403: ["The installation lookup was refused (403)", "설치 조회가 거부됨(403)"],
  ORGANIZATION_INSTALLATION_GITHUB_HTTP_404: ["This App's installation was not found (404)", "이 App의 설치를 찾지 못함(404)"],
  // Slack 출력·알림의 전송 오류: SIEM 목적지 행이 failureCodeLabel을 거쳐 이 표로 읽는다(cremore/engine/siem/outbox_store.py)
  SLACK_MISSING_SCOPE: ["The Slack token lacks a scope this read needs", "Slack 토큰에 이 읽기에 필요한 범위가 없음"],
  SLACK_TEAM_ACCESS_NOT_GRANTED: ["The workspace is not visible to this token", "이 토큰으로 워크스페이스가 보이지 않음"],
  SLACK_INVALID_AUTH: ["Slack rejected the token", "Slack이 토큰을 거부함"],
  SLACK_TOKEN_REVOKED: ["The Slack token was revoked", "Slack 토큰이 폐기됨"],
  SLACK_ACCOUNT_INACTIVE: ["The token's user or workspace is deactivated", "토큰 사용자나 워크스페이스가 비활성화됨"],
  SLACK_RATE_LIMITED: ["Slack's rate limit; the run waits and resumes", "Slack 요청 한도 · 기다렸다가 이어감"],
  SLACK_UNAVAILABLE: ["Slack did not answer; the run waits and resumes", "Slack 응답 없음 · 기다렸다가 이어감"],
  SLACK_RESPONSE_LIMIT: ["A Slack answer was larger than allowed", "Slack 응답이 허용 크기를 넘음"],
  // Google Cloud 서비스 계정·키 목록 수집(cremore/engine/gcp/key_inventory_sync.py)
  GCP_AUTHENTICATION_FAILED: ["Google rejected the service account key", "Google이 서비스 계정 키를 거부함"],
  GCP_AUTH_TEMPORARILY_UNAVAILABLE: ["Google sign-in did not answer; the run waits and resumes", "Google 로그인 응답 없음 · 기다렸다가 이어감"],
  GCP_PERMISSION_DENIED_OR_API_DISABLED: ["Google refused the read, or the IAM API is off in this project", "Google이 읽기를 거부했거나 이 프로젝트에서 IAM API가 꺼져 있음"],
  GCP_RESOURCE_NOT_VISIBLE: ["Not found, or not visible to the service account", "없거나 서비스 계정에 보이지 않음"],
  GCP_RATE_LIMITED: ["Google's rate limit; the run waits and resumes", "Google 요청 한도 · 기다렸다가 이어감"],
  GCP_PROVIDER_UNAVAILABLE: ["Google did not answer; the run waits and resumes", "Google 응답 없음 · 기다렸다가 이어감"],
  GCP_REQUEST_BUDGET_EXCEEDED: ["Reached the run's request limit · partial results", "실행 요청 한도 도달 · 부분 결과"],
  GCP_PAGE_BUDGET_EXCEEDED: ["Reached the run's page limit · partial results", "실행 페이지 한도 도달 · 부분 결과"],
  GCP_RECORD_BUDGET_EXCEEDED: ["Reached the run's record limit · partial results", "실행 레코드 한도 도달 · 부분 결과"],
  GCP_TARGET_BUDGET_EXCEEDED: ["More service accounts than the run may read · partial results", "읽을 수 있는 서비스 계정 수를 넘음 · 부분 결과"],
  GCP_CHECKPOINT_SCOPE_CHANGED: ["The connection changed since the run started; the next run starts over", "수집 중 연결 설정이 바뀜 · 다음 실행이 처음부터 읽음"],
  GCP_COLLECTOR_PRINCIPAL_CHANGED: ["The service account key belongs to a different account than before", "서비스 계정 키가 전과 다른 계정의 것임"],
  GCP_PUBLIC_KEY_READ_DENIED: ["Google refused the public certificate read · keys are listed without public-key fingerprints", "Google이 공개 인증서 읽기를 거부함 · 키는 수집하고 공개키 지문만 빠짐"],
};

/** 수집기 실패 코드(CollectorError)의 이름과 할 일 — 검사 기록 화면이 failureCodeLabel로 읽는다. 할 것이 없으면 "할 일 없음" */
const COLLECTOR_FAILURE_LABELS: Record<string, [string, string]> = {
  // 검사 실행
  CONNECTION_PAUSED: ["The connection is paused · turn exposure detection back on in connection settings", "연결이 멈춰 있음 · 연결 설정에서 노출 탐지를 다시 켜세요"],
  CONNECTION_CREDENTIAL_CHANGED: ["The connection credential changed during the run · the next run uses the new one, nothing to do", "검사 사이 연결 자격증명이 바뀜 · 다음 검사가 새 자격증명으로 읽음 · 할 일 없음"],
  SCOPE_PLAN_STALE: ["The scan scope changed after the run started · the next run reads the new scope, nothing to do", "검사 범위가 시작 뒤 바뀜 · 다음 검사가 새 범위로 읽음 · 할 일 없음"],
  SCOPE_APPROVAL_REQUIRED: ["No approved scan scope · save a scan scope, then start again", "승인한 검사 범위가 없음 · 검사 범위를 저장한 뒤 다시 시작하세요"],
  NO_TARGETS_SELECTED: ["Nothing to scan · choose targets in the scan scope", "검사할 대상이 없음 · 검사 범위에서 대상을 고르세요"],
  BUDGET_SECONDS: ["Not everything was read because of the time budget (after taking the time other targets left over) · sources that resume continue in the next run, others read again from the start, nothing to do", "시간 예산 때문에 일부를 다 읽지 못함(다른 대상이 남긴 시간까지 쓴 뒤) · 이어 읽는 소스는 다음 실행이 이어 읽고, 아니면 처음부터 다시 읽음 · 할 일 없음"],
  STREAM_READ_FAILED: ["A large file could not be read to the end: the server answered with an error while it was being streamed · nothing to do", "큰 파일을 나눠 받는 중 서버가 오류로 답해 그 파일을 끝까지 검사하지 못함 · 할 일 없음"],
  RUN_CANCELLED: ["The run was cancelled · nothing to do", "취소한 실행 · 할 일 없음"],
  EVENT_EXACT_TARGET_REQUIRED: ["The change scan had no exact location · the next scheduled scan reads it, nothing to do", "변경 검사의 위치가 없음 · 다음 예약 검사가 읽음 · 할 일 없음"],
  EVENT_OUT_OF_SCOPE: ["A change notice outside the scan scope · nothing to do", "검사 범위 밖의 변경 알림 · 할 일 없음"],
  CHANGE_FEED_FAILED: ["Checking for changes failed · run the connection check again in connection settings", "변경 확인 실패 · 연결 설정에서 연결 확인을 다시 하세요"],
  SOURCE_COORDINATE_UNAVAILABLE: ["A protected location could not be opened · check the installation's location protection key", "보호한 위치 정보를 열지 못함 · 설치의 위치 보호 키 설정을 확인하세요"],
  SOURCE_CURSOR_INVALID: ["The service returned an unusable next-page position · scan again later", "서비스가 쓸 수 없는 다음 쪽 위치를 돌려줌 · 잠시 뒤 다시 검사하세요"],
  SOURCE_CURSOR_LIMIT: ["The next-page position was too large to keep · scan again later", "다음 쪽 위치가 저장 한도를 넘음 · 잠시 뒤 다시 검사하세요"],
  SOURCE_PAGINATION_LOOP: ["The service repeated a page position · scan again later", "서비스가 같은 쪽 위치를 되풀이함 · 잠시 뒤 다시 검사하세요"],
  UNSUPPORTED_PROVIDER: ["A list from a service CreMore does not read · nothing to do", "CreMore가 읽지 않는 서비스의 목록 · 할 일 없음"],
  // GitHub
  GITHUB_HEAD_UNAVAILABLE: ["The latest commit could not be read · check the App's Contents read permission", "최신 커밋을 읽지 못함 · 앱의 콘텐츠 읽기 권한을 확인하세요"],
  GITHUB_COMPARE_UNAVAILABLE: ["The commit comparison could not be read · scan again later", "커밋 비교를 읽지 못함 · 잠시 뒤 다시 검사하세요"],
  GITHUB_COMPARE_MALFORMED: ["The commit comparison did not have the expected shape · scan again later", "커밋 비교 응답 형식이 다름 · 잠시 뒤 다시 검사하세요"],
  OUT_OF_CONNECTION_SCOPE: ["An organization name outside this connection · check the organization name in connection settings", "연결 범위 밖의 조직 이름 · 연결 설정의 조직 이름을 확인하세요"],
  GITHUB_ALERT_SOURCE_REQUIRED: ["No GitHub connection · create the GitHub connection first", "GitHub 연결이 없음 · GitHub 연결을 먼저 만드세요"],
  GITHUB_ALERT_SCOPE_INVALID: ["The connection's organization or repository name is not valid · save the connection settings again", "연결의 조직·저장소 이름이 올바르지 않음 · 연결 설정을 다시 저장하세요"],
  GITHUB_ALERT_VALUE_APPROVAL_REQUIRED: ["Reading secret scanning alert values is not approved · approve it in connection settings", "Secret scanning 경보 값 읽기가 승인되지 않음 · 연결 설정에서 승인하세요"],
  GITHUB_ALERT_APPROVAL_CHANGED: ["The alert value approval changed during the read · the next collection uses it, nothing to do", "읽는 사이 경보 값 읽기 승인이 바뀜 · 다음 수집이 새 승인으로 읽음 · 할 일 없음"],
  // GitLab
  GITLAB_TREE_UNAVAILABLE: ["The project tree could not be read · check the collection token's read_api scope and Reporter access", "프로젝트 트리를 읽지 못함 · 수집 토큰의 read_api 범위와 Reporter 이상 권한을 확인하세요"],
  GITLAB_PROJECT_NOT_FOUND: ["The project is gone: GitLab did not find it (deleted, moved out of the group, or no longer visible to the collection token) · if it was deleted or moved, pick the scan targets again; otherwise check the collection token's access", "프로젝트가 사라짐: GitLab이 찾지 못함(지웠거나 그룹 밖으로 옮겼거나 수집 토큰이 더는 볼 수 없음) · 지웠거나 옮겼으면 검사 대상을 다시 고르고, 아니면 수집 토큰의 권한을 확인하세요"],
  GITLAB_SERVER_BUSY: ["The GitLab server was busy (timeouts or server errors even after retrying) · lower Files read at the same time and the Speed limit in the connection's advanced settings, then scan again", "GitLab 서버가 바쁨(다시 보내도 시간 초과·서버 오류) · 연결 고급 설정의 동시 읽기·속도 상한을 낮춘 뒤 다시 검사하세요"],
  GITLAB_GROUP_UNAVAILABLE: ["The GitLab group could not be read · check that the collection token can see the group", "GitLab 그룹을 읽지 못함 · 수집 토큰이 그 그룹을 볼 수 있는지 확인하세요"],
  GITLAB_PROJECT_LIST_FAILED: ["The group's project list could not be read · check the collection token's read_api scope", "그룹의 프로젝트 목록을 읽지 못함 · 수집 토큰의 read_api 범위를 확인하세요"],
  // Notion
  NOTION_REFERENCE_FAILED: ["A Notion page or database could not be read · scan again later", "Notion 페이지·데이터베이스를 읽지 못함 · 잠시 뒤 다시 검사하세요"],
  NOTION_SEARCH_INCOMPLETE: ["The Notion search answer did not have the expected shape · scan again later", "Notion 검색 응답 형식이 다름 · 잠시 뒤 다시 검사하세요"],
  NOTION_RATE_LIMITED: ["Notion's rate limit · the run waits and resumes, nothing to do", "Notion 요청 한도 · 기다렸다가 이어감 · 할 일 없음"],
  NOTION_FETCH_STOPPED: ["Reading Notion stopped · the next run resumes, nothing to do", "Notion 읽기가 멈춤 · 다음 검사가 이어 읽음 · 할 일 없음"],
  NOTION_ATTACHMENT_ADDRESS_BLOCKED: ["Collection stopped because the Notion attachment server address is not allowed. · Check your company’s DNS and proxy settings, then scan again.", "Notion 첨부 파일의 서버 주소가 허용되지 않아 수집을 중단했습니다. · 회사 DNS와 프록시 설정을 확인한 뒤 다시 검사하세요."],
  NOTION_ATTACHMENT_DNS_FAILED: ["The Notion attachment server address could not be resolved. · Check the address below in your company’s DNS, then scan again.", "Notion 첨부 파일의 서버 주소를 찾지 못했습니다. · 회사 DNS에서 아래 주소를 확인한 뒤 다시 검사하세요."],
  // AWS S3
  S3_LIST_INCOMPLETE: ["The bucket listing broke off · the next run resumes, nothing to do", "버킷 나열이 중간에 끊김 · 다음 검사가 이어 읽음 · 할 일 없음"],
  NEEDS_CONFIGURATION: ["The S3 reader could not be set up · run the connection check again in connection settings", "S3 읽기를 준비하지 못함 · 연결 설정에서 연결 확인을 다시 하세요"],
  AWS_PARTITION_UNAVAILABLE: ["An AWS partition CreMore does not read · connect an account in the standard, China or GovCloud partition", "CreMore가 읽지 않는 AWS 파티션 · 표준·중국·GovCloud 파티션의 계정을 연결하세요"],
  INVENTORY_NOT_CONFIGURED: ["No S3 Inventory report is linked to this bucket · link one, or scan by listing", "이 버킷에 S3 인벤토리 보고서가 연결되지 않음 · 보고서를 연결하거나 나열 방식으로 검사하세요"],
  INVENTORY_REQUIRES_S3_ROOT: ["The inventory method reads whole AWS S3 buckets only · scan by listing", "인벤토리 방식은 AWS S3 버킷 전체에만 씀 · 나열 방식으로 검사하세요"],
  INVENTORY_INVALID_REPORT: ["The S3 Inventory report could not be read · check the inventory configuration and the scanner role's read access to the report bucket", "S3 인벤토리 보고서를 읽지 못함 · 인벤토리 설정과 스캐너 역할의 보고서 버킷 읽기 권한을 확인하세요"],
  INVENTORY_INVALID_STREAM: ["An inventory report file could not be read · scan again", "인벤토리 보고서 파일을 읽지 못함 · 다시 검사하세요"],
  INVENTORY_TIME_LIMIT: ["Reading the inventory report reached its time limit · the next run resumes, nothing to do", "인벤토리 보고서 읽기 시간 한도 도달 · 다음 검사가 이어 읽음 · 할 일 없음"],
  INVENTORY_SQLITE_LIMIT: ["The worker ran out of temporary space for the inventory comparison · add disk space on the worker server", "발급 목록 비교용 임시 공간 부족 · 작업 서비스(worker) 서버의 디스크 공간을 늘리세요"],
  INVENTORY_COMPRESSED_LIMIT: ["An inventory file is larger than its manifest says · scan again after the next report", "인벤토리 파일이 manifest에 적힌 크기보다 큼 · 다음 보고서가 나온 뒤 다시 검사하세요"],
  INVENTORY_EXPANDED_LIMIT: ["The inventory report expands past the size limit · scan by listing", "인벤토리 보고서를 푼 크기가 한도를 넘음 · 나열 방식으로 검사하세요"],
  INVENTORY_MANIFEST_LIMIT: ["The inventory manifest is too large · scan by listing", "인벤토리 manifest가 너무 큼 · 나열 방식으로 검사하세요"],
  INVENTORY_FILE_LIMIT: ["The inventory report has too many files · scan by listing", "인벤토리 보고서 파일 수가 한도를 넘음 · 나열 방식으로 검사하세요"],
  INVENTORY_ROW_LIMIT: ["The inventory report has too many rows · scan by listing", "인벤토리 보고서 행 수가 한도를 넘음 · 나열 방식으로 검사하세요"],
  INVENTORY_UNSUPPORTED_MANIFEST_VERSION: ["An inventory manifest version CreMore does not read · scan by listing", "CreMore가 읽지 않는 인벤토리 manifest 판 · 나열 방식으로 검사하세요"],
  INVENTORY_UNSUPPORTED_FORMAT: ["The inventory report is not CSV · set the inventory format to CSV", "CSV가 아닌 인벤토리 보고서 · 인벤토리 형식을 CSV로 바꾸세요"],
  INVENTORY_UNSUPPORTED_SCHEMA: ["The inventory report lacks a needed field · include size, last modified date and ETag in the inventory configuration", "인벤토리 보고서에 필요한 칸이 없음 · 인벤토리 설정에 크기·마지막 수정 날짜·ETag를 넣으세요"],
  INVENTORY_INVALID_MANIFEST: ["The inventory manifest did not have the expected shape · check the bucket's inventory configuration", "인벤토리 manifest 형식이 다름 · 버킷의 인벤토리 설정을 확인하세요"],
  INVENTORY_BUCKET_MISMATCH: ["The inventory report belongs to another bucket · link this bucket's own inventory configuration", "다른 버킷의 인벤토리 보고서 · 이 버킷의 인벤토리 설정을 연결하세요"],
  INVENTORY_ROW_BUCKET_MISMATCH: ["The inventory report has rows of another bucket · link this bucket's own inventory configuration", "인벤토리 보고서에 다른 버킷의 행이 있음 · 이 버킷의 인벤토리 설정을 연결하세요"],
  INVENTORY_UNTRUSTED_DATA_KEY: ["The inventory manifest names an unexpected file · check the inventory destination bucket", "인벤토리 manifest에 예상 밖의 파일 이름 · 인벤토리 보고서 대상 버킷을 확인하세요"],
  INVENTORY_FUTURE_MANIFEST: ["The inventory manifest is dated in the future · check the server clock", "인벤토리 manifest의 만든 시각이 미래 · 서버 시계를 확인하세요"],
  INVENTORY_MANIFEST_ORDER: ["The new inventory manifest is older than the last one · scan again after the next report", "새 인벤토리 manifest가 지난 것보다 오래됨 · 다음 보고서가 나온 뒤 다시 검사하세요"],
  INVENTORY_INVALID_FILE_SIZE: ["An inventory file size in the manifest is not valid · scan again after the next report", "manifest의 인벤토리 파일 크기가 올바르지 않음 · 다음 보고서가 나온 뒤 다시 검사하세요"],
  INVENTORY_INVALID_CHECKSUM: ["An inventory file checksum in the manifest is not valid · scan again after the next report", "manifest의 인벤토리 파일 체크섬이 올바르지 않음 · 다음 보고서가 나온 뒤 다시 검사하세요"],
  INVENTORY_FILE_SIZE_MISMATCH: ["An inventory file does not match its manifest size · scan again after the next report", "인벤토리 파일 크기가 manifest와 다름 · 다음 보고서가 나온 뒤 다시 검사하세요"],
  INVENTORY_CHECKSUM_MISMATCH: ["An inventory file does not match its manifest checksum · scan again after the next report", "인벤토리 파일 체크섬이 manifest와 다름 · 다음 보고서가 나온 뒤 다시 검사하세요"],
  INVENTORY_ROW_SCHEMA_MISMATCH: ["An inventory row did not match the report's fields · scan again after the next report", "인벤토리 행이 보고서 칸과 맞지 않음 · 다음 보고서가 나온 뒤 다시 검사하세요"],
  INVENTORY_INVALID_KEY_ENCODING: ["An object key in the inventory is not encoded correctly · scan again after the next report", "인벤토리의 객체 키 인코딩이 올바르지 않음 · 다음 보고서가 나온 뒤 다시 검사하세요"],
  INVENTORY_INVALID_KEY: ["An object key in the inventory is not valid · scan again after the next report", "인벤토리의 객체 키가 올바르지 않음 · 다음 보고서가 나온 뒤 다시 검사하세요"],
  INVENTORY_INVALID_VERSION_FLAGS: ["Version fields in the inventory are not valid · scan again after the next report", "인벤토리의 버전 칸이 올바르지 않음 · 다음 보고서가 나온 뒤 다시 검사하세요"],
  INVENTORY_INVALID_OBJECT_SIZE: ["An object size in the inventory is not valid · scan again after the next report", "인벤토리의 객체 크기가 올바르지 않음 · 다음 보고서가 나온 뒤 다시 검사하세요"],
  INVENTORY_INVALID_REVISION: ["An object in the inventory has no usable version fields · scan again after the next report", "인벤토리 객체의 판을 정할 수 없음 · 다음 보고서가 나온 뒤 다시 검사하세요"],
  // AWS 요청(계정 찾기·읽기)과 사용 이력
  AWS_ACCOUNT_APPROVAL_REQUIRED: ["The AWS account is not approved · check the AWS account connection in connection settings", "AWS 계정 승인이 없음 · 연결 설정에서 AWS 계정 연결을 확인하세요"],
  AWS_REQUEST_OPERATION_INVALID: ["An AWS request CreMore does not run · reload the page and request again", "CreMore가 하지 않는 AWS 요청 · 화면을 새로 고친 뒤 다시 요청하세요"],
  AWS_REQUEST_TARGET_INVALID: ["The AWS request target is not valid · reload the page and request again", "AWS 요청 대상이 올바르지 않음 · 화면을 새로 고친 뒤 다시 요청하세요"],
  IDENTITY_NOT_APPROVED: ["CreMore's AWS identity is not approved · approve the AWS identity in connection settings", "CreMore의 AWS 신원이 승인되지 않음 · 연결 설정에서 AWS 신원을 승인하세요"],
  EXTERNAL_ID_NOT_SET: ["The AWS Organizations connection has no external ID · save the organization connection again", "AWS Organizations 연결에 외부 ID가 없음 · 조직 연결을 다시 저장하세요"],
  SECRET_METADATA_REFERENCE_UNAVAILABLE: ["No usable Secrets Manager ARN · save the secret's Secrets Manager ARN again", "쓸 수 있는 Secrets Manager ARN이 없음 · 그 비밀의 Secrets Manager ARN을 다시 저장하세요"],
  AWS_REQUEST_ACTOR_REQUIRED: ["The request has no requester · request again", "요청한 사람 정보가 없음 · 다시 요청하세요"],
  AWS_REQUEST_LIMIT: ["Too many AWS requests are running · request again after the earlier ones finish", "도는 AWS 요청이 너무 많음 · 앞 요청이 끝난 뒤 다시 요청하세요"],
  AWS_REQUEST_NOT_FOUND: ["The AWS request was not found · request again", "AWS 요청을 찾지 못함 · 다시 요청하세요"],
  WORKER_AUTHORITY_MISMATCH: ["This worker does not run AWS requests · start a worker that runs collection", "이 작업 서비스는 AWS 요청을 맡지 않음 · 수집을 맡는 작업 서비스(worker)를 띄우세요"],
  AWS_REQUEST_BUDGET_EXCEEDED: ["The AWS request reached its time or request limit · narrow it and request again", "AWS 요청이 시간·요청 한도에 닿음 · 범위를 좁혀 다시 요청하세요"],
  AWS_REQUEST_SCOPE_CHANGED: ["The AWS connection changed during the request · request again", "요청 사이 AWS 연결 설정이 바뀜 · 다시 요청하세요"],
  AWS_SCANNER_IDENTITY_CHANGED: ["CreMore's AWS identity changed after approval · approve the AWS identity again in connection settings", "승인 뒤 CreMore의 AWS 신원이 바뀜 · 연결 설정에서 AWS 신원을 다시 승인하세요"],
  AWS_ROLES_ANYWHERE_RENEWAL_FAILED: ["Renewing the IAM Roles Anywhere certificate failed · check the certificate under the AWS identity in connection settings", "IAM Roles Anywhere 인증서 갱신 실패 · 연결 설정의 AWS 신원에서 인증서를 확인하세요"],
  AWS_REQUEST_RESULT_LIMIT: ["The AWS request result is too large · narrow it and request again", "AWS 요청 결과가 너무 큼 · 범위를 좁혀 다시 요청하세요"],
  AWS_DISCOVERY_NOT_CONFIGURED: ["Finding accounts through Identity Center is not set up · find them through AWS Organizations", "Identity Center로 계정 찾기가 설정되지 않음 · AWS Organizations로 찾으세요"],
  AWS_SESSION_UNAVAILABLE: ["An AWS session could not be opened · check the AWS identity in connection settings", "AWS 세션을 열지 못함 · 연결 설정에서 AWS 신원을 확인하세요"],
  AWS_ACCESS_REVISION_CHANGED: ["AWS access settings changed during the read · the next collection uses them, nothing to do", "읽는 사이 AWS 접근 설정이 바뀜 · 다음 수집이 새 설정으로 읽음 · 할 일 없음"],
  USAGE_TARGET_CHANGED: ["The key changed while its usage was read · the next collection reads it again, nothing to do", "사용 이력을 읽는 사이 키가 바뀜 · 다음 수집이 다시 읽음 · 할 일 없음"],
  // 찾은 키의 주인 찾기 맥락
  CONTEXT_COLLECTION_CHANGED: ["The saved context changed during the read · the next collection reads it again, nothing to do", "읽는 사이 맥락 기록이 바뀜 · 다음 수집이 다시 읽음 · 할 일 없음"],
  CONTEXT_BUDGET_REACHED: ["The context read reached its limit · what was read is kept, nothing to do", "맥락 읽기 한도 도달 · 읽은 것까지 남김 · 할 일 없음"],
  CONTEXT_FINDING_GONE: ["The finding was removed · nothing to do", "탐지 결과가 지워짐 · 할 일 없음"],
  SOURCE_AUTHORIZATION_CHANGED: ["The connection's access changed during the read · the next collection uses it, nothing to do", "읽는 사이 연결 권한이 바뀜 · 다음 수집이 새 권한으로 읽음 · 할 일 없음"],
  // Subversion 수집의 실패(cremore/engine/svn/)
  SVN_NOT_REPOSITORY_ROOT: ["The address is not the repository root · enter the repository root address in connection settings", "주소가 저장소 맨 위가 아님 · 연결 설정에 저장소 맨 위 주소를 넣으세요"],
  SVN_URL_MISMATCH: ["The server answered for another address (redirect) · enter the address the server answers with in connection settings", "서버가 다른 주소로 답함(리다이렉트) · 연결 설정에 서버가 답한 주소를 넣으세요"],
  SVN_ADDRESS_REFUSED: ["This SVN address cannot be connected to (loopback, link-local or metadata address) · enter the server's company network address", "이 SVN 주소로는 연결할 수 없음(루프백·링크 로컬·메타데이터 주소) · 서버의 사내망 주소를 넣으세요"],
  SVN_FILE_ROOT_REFUSED: ["This folder cannot be read · mount the repository folder on the worker and list it in SVN_FILE_ROOTS", "이 폴더는 읽을 수 없음 · 저장소 폴더를 작업 서비스(worker)에 붙이고 SVN_FILE_ROOTS에 넣으세요"],
  SVN_AUTHZ_UNREADABLE: ["The repository's access rules could not be read · check the authz-db file in conf/svnserve.conf, or clear the account in connection settings to read every path", "저장소의 접근 규칙을 읽지 못함 · conf/svnserve.conf의 authz-db 파일을 확인하거나 연결 설정에서 계정을 비워 모든 경로를 읽으세요"],
  SVN_CONNECT_FAILED: ["Could not connect to the SVN server · check the address, port and firewall (svn:// 3690, https:// 443)", "SVN 서버에 연결하지 못함 · 주소·포트와 방화벽(svn:// 3690, https:// 443)을 확인하세요"],
  SVN_SSH_HOST_KEY_UNCONFIRMED: ["The SVN server's SSH key is not confirmed · choose Check connection in connection settings and confirm the fingerprint", "SVN 서버의 SSH 키를 확인하지 않음 · 연결 설정에서 '연결 확인'을 눌러 지문을 확인하세요"],
  SVN_SSH_HOST_KEY_CHANGED: ["The SVN server's SSH key changed · get the new fingerprint from the server administrator and confirm it in connection settings", "SVN 서버의 SSH 키가 바뀜 · 서버 관리자에게 바뀐 지문을 받아 연결 설정에서 확인하세요"],
  SVN_UNAVAILABLE: ["The worker has no svn program · update the worker image to the new release", "작업 서비스(worker)에 svn 프로그램이 없음 · 작업 서비스 이미지를 새 판으로 올리세요"],
  SVN_PLAIN_HTTP_UNCONFIRMED: ["The http address is not confirmed · check 'Read over an unencrypted connection' in connection settings or use an https address", "평문 http 주소를 확인하지 않음 · 연결 설정에서 '암호화되지 않은 연결로 읽기'를 체크하거나 https 주소를 넣으세요"],
  SVN_ACCOUNT_INVALID: ["The SVN account format is not valid · save the user name and password again in connection settings", "SVN 계정 모양이 맞지 않음 · 연결 설정에서 사용자 이름·암호를 다시 저장하세요"],
  // Gitea·Forgejo·Bitbucket(자체 운영·호스팅 Git 서버)
  GIT_HOST_UNREACHABLE: ["Could not reach the Git server · check the server address and that this server can reach it", "Git 서버에 닿지 않음 · 서버 주소와 이 서버에서 그 주소로 나갈 수 있는지 확인하세요"],
  GIT_HOST_TOKEN_REJECTED: ["The Git server refused the access token · create a new token that can read repositories and save it in connection settings", "Git 서버가 접근 토큰을 거절함 · 저장소를 읽을 수 있는 토큰을 새로 만들어 연결 설정에 저장하세요"],
  GIT_HOST_SCOPE_MISSING: ["The token cannot read repositories · create a repository read token", "토큰에 저장소 읽기 권한이 없음 · 저장소 읽기 토큰을 만드세요"],
  GIT_HOST_TREE_UNAVAILABLE: ["The repository or its files could not be read · check that the repository still exists and the token can read it", "저장소나 그 파일 목록을 읽지 못함 · 저장소가 그대로 있는지, 토큰이 읽을 수 있는지 확인하세요"],
  GIT_HOST_LIST_FAILED: ["The Git server did not return the repository list · check the server status, then run again", "Git 서버가 저장소 목록을 주지 않음 · 서버 상태를 확인한 뒤 다시 실행하세요"],
  GIT_HOST_REPOSITORY_NOT_FOUND: ["The repository is gone: the server did not find it (deleted, moved, or no longer visible to the token) · if it was deleted or moved, pick the scan targets again; otherwise check the token's access", "저장소가 사라짐: 서버가 찾지 못함(지웠거나 옮겼거나 토큰이 더는 볼 수 없음) · 지웠거나 옮겼으면 검사 대상을 다시 고르고, 아니면 토큰의 권한을 확인하세요"],
  GIT_HOST_CHANGES_UNAVAILABLE: ["The latest commit of the branch could not be read · the next check asks again", "브랜치의 최신 커밋을 읽지 못함 · 다음 확인에서 다시 묻습니다"],
  GIT_HISTORY_NO_VOLUME: ["Earlier commits were not read: the worker has no history volume · attach the history-clone volume to the worker", "예전 커밋을 읽지 않음: 작업 서비스에 이력 볼륨이 없음 · 작업 서비스(worker)에 history-clone 볼륨을 붙이세요"],
  GIT_HISTORY_TOO_LARGE: ["Earlier commits were not read: the repository is larger than the history size limit", "예전 커밋을 읽지 않음: 저장소가 이력 크기 상한보다 큼"],
  GIT_HISTORY_DISK_LOW: ["Earlier commits were not read: not enough free space on the history volume", "예전 커밋을 읽지 않음: 이력 볼륨의 빈 공간이 모자람"],
  GIT_HISTORY_FETCH_FAILED: ["Downloading earlier commits failed · the next history scan tries again (check git protocol v2 on the server)", "예전 커밋 받기 실패 · 다음 이력 검사가 다시 받습니다(서버의 git 프로토콜 v2 확인)"],
  GIT_HISTORY_PACK_INVALID: ["The downloaded history could not be read · the next history scan downloads it again", "받은 이력을 읽지 못함 · 다음 이력 검사가 다시 받습니다"],
  GIT_HISTORY_PACK_LIMIT: ["Earlier commits were not read: the history is over the read limits", "예전 커밋을 읽지 않음: 이력이 읽기 한도를 넘음"],
  GIT_HISTORY_DISK_FULL: ["Earlier commits were not read: the history volume filled up while downloading · the next history scan tries again", "예전 커밋을 읽지 않음: 받는 중 이력 볼륨이 참 · 다음 이력 검사가 다시 받습니다"],
  GIT_HISTORY_SLOT_BUSY: ["Earlier commits were not read this time: other history downloads are running · the next history scan tries again", "예전 커밋을 이번에 읽지 않음: 다른 이력 받기가 도는 중 · 다음 이력 검사가 다시 받습니다"],
  GIT_HISTORY_PROTOCOL_V2_MISSING: ["Earlier commits were not read: the server does not speak git protocol v2 · turn v2 on (git 2.18 or later)", "예전 커밋을 읽지 않음: 서버가 git 프로토콜 v2를 쓰지 않음 · v2를 켜세요(git 2.18 이상)"],
  GIT_HISTORY_DENIED: ["Earlier commits were not read: the server refused git downloads · check git over HTTP and the token's repository read", "예전 커밋을 읽지 않음: 서버가 git 받기를 거절함 · git HTTP 받기와 토큰의 저장소 읽기를 확인하세요"],
  GIT_HISTORY_OBJECT_FORMAT: ["Earlier commits were not read: the repository uses SHA-256 objects", "예전 커밋을 읽지 않음: 저장소가 SHA-256 객체를 씀"],
  GITLAB_LFS_NOT_INSPECTED: ["Git LFS files not scanned: the LFS object was over the file size limit or GitLab did not serve it (for example, it redirected to object storage) · check the file size limit in the advanced settings", "Git LFS 파일을 검사하지 못함: LFS 객체가 파일 크기 상한을 넘었거나 GitLab이 내주지 않음(객체 저장소로 넘김 등) · 고급 설정의 파일 크기 상한을 확인하세요"],
  GIT_HOST_COMPARE_UNSUPPORTED: ["The server has no commit comparison API (Gitea before 1.22), so the whole repository was read again", "서버에 커밋 비교 API가 없어(Gitea 1.22 이전) 저장소 전체를 다시 읽음"],
  GIT_HOST_HISTORY_REWRITTEN: ["The branch history was rewritten (force push), so the whole repository was read again", "브랜치 이력이 다시 쓰여(강제 push) 저장소 전체를 다시 읽음"],
  GIT_HOST_COMPARE_INCOMPLETE: ["The change list was too long to read, so the whole repository was read again", "바뀐 목록이 길어 저장소 전체를 다시 읽음"],
  GIT_HOST_ADDRESS_REFUSED: ["The server address resolves to a place CreMore does not reach (itself, link-local or cloud metadata) · enter the Git server's address", "서버 주소가 CreMore가 닿지 않는 곳(자기 자신·링크 로컬·클라우드 메타데이터)으로 풀림 · Git 서버 주소를 적으세요"],
  GIT_HISTORY_ENGINE_MISSING: ["Earlier commits were not read: this installation lacks the history reader", "예전 커밋을 읽지 않음: 이 설치에 이력 읽기 엔진이 없음"],
  // Jenkins
  JENKINS_ADDRESS_REFUSED: ["The Jenkins address resolves to a place CreMore does not reach (itself, link-local or cloud metadata) · enter the Jenkins server's address", "Jenkins 주소가 CreMore가 닿지 않는 곳(자기 자신·링크 로컬·클라우드 메타데이터)으로 풀림 · Jenkins 서버 주소를 적으세요"],
  JENKINS_UNREACHABLE: ["Could not reach the Jenkins server · check the server address and that this server can reach it", "Jenkins 서버에 닿지 않음 · 서버 주소와 이 서버에서 그 주소로 나갈 수 있는지 확인하세요"],
  JENKINS_TOKEN_REJECTED: ["Jenkins refused the user or API token · create a new API token for the scanning Jenkins user and save it in connection settings", "Jenkins가 사용자·API 토큰을 거절함 · 검사용 Jenkins 사용자의 API 토큰을 새로 만들어 연결 설정에 저장하세요"],
  JENKINS_NOT_FOUND: ["The Jenkins folder or job is gone · pick the folders and jobs again in the scan scope", "Jenkins 폴더·작업이 없어짐 · 검사 범위에서 폴더·작업을 다시 고르세요"],
  JENKINS_LIST_FAILED: ["Jenkins did not return the job or build list · check the Jenkins server status, then run again", "Jenkins가 작업·빌드 목록을 주지 않음 · Jenkins 서버 상태를 확인한 뒤 다시 실행하세요"],
  JENKINS_CONFIG_FORBIDDEN: ["Job settings the scanning Jenkins user cannot read · give this user Job/ExtendedRead in Jenkins to scan them", "검사용 Jenkins 사용자가 읽지 못하는 작업 설정 · 검사하려면 Jenkins에서 이 사용자에게 Job/ExtendedRead를 주세요"],
  JENKINS_ARTIFACT_FORBIDDEN: ["Build artifacts the scanning Jenkins user cannot download · give this user Run/Artifacts in Jenkins to scan them", "검사용 Jenkins 사용자가 받지 못하는 빌드 산출물 · 검사하려면 Jenkins에서 이 사용자에게 Run/Artifacts를 주세요"],
  JENKINS_ARTIFACT_EXTERNAL: ["Build artifacts kept in external storage (for example Artifact Manager on S3) · add that storage address to the connection's artifact storage addresses to scan them", "외부 저장소(Artifact Manager on S3 등)에 둔 빌드 산출물 · 검사하려면 연결의 산출물 저장소 주소에 그 저장소 주소를 더하세요"],
  // GitHub Actions
  GITHUB_ACTIONS_PERMISSION_MISSING: ["GitHub Actions run logs and artifacts not read · approve Actions: read for this App under Organization settings › GitHub Apps", "읽지 않은 GitHub Actions 실행 로그·산출물 · 조직 설정 › GitHub Apps › 이 App에서 Actions 읽기를 승인하세요"],
  GITHUB_ACTIONS_DOWNLOAD_HOST_NOT_ALLOWED: ["Run logs or artifacts stored on a host this version does not download from · nothing to do here, a later version adds the host", "이 판이 받지 않는 저장소 주소에 둔 실행 로그·산출물 · 여기서 할 일 없음, 다음 판에서 그 주소를 더합니다"],
  // Microsoft Teams
  TEAMS_CERTIFICATE_INVALID: ["The app registration certificate cannot be used · download the certificate again and upload it to the app registration", "앱 등록 인증서를 쓸 수 없음 · 인증서를 다시 내려받아 앱 등록에 올리세요"],
  TEAMS_TOKEN_REFUSED: ["Microsoft refused the app sign-in · check the tenant ID, client ID and the certificate on the app registration", "Microsoft가 앱 로그인을 거절함 · 테넌트 ID·클라이언트 ID와 앱 등록의 인증서를 확인하세요"],
  TEAMS_UNREACHABLE: ["Could not reach Microsoft Graph · check that this server can reach login.microsoftonline.com and graph.microsoft.com", "Microsoft Graph에 닿지 않음 · 이 서버에서 login.microsoftonline.com·graph.microsoft.com으로 나갈 수 있는지 확인하세요"],
  TEAMS_ACCESS_DENIED: ["The app cannot read this team · add the CreMore app to the team in Teams, or grant ChannelMessage.Read.All", "앱이 이 팀을 읽지 못함 · Teams에서 그 팀에 CreMore 앱을 추가하거나 ChannelMessage.Read.All을 주세요"],
  TEAMS_NOT_FOUND: ["The team is gone · pick the teams again in the scan scope", "팀이 없어짐 · 검사 범위에서 팀을 다시 고르세요"],
  TEAMS_LIST_FAILED: ["Microsoft Graph did not return the channel or message list · run again later", "Microsoft Graph가 채널·메시지 목록을 주지 않음 · 잠시 뒤 다시 실행하세요"],
  TEAMS_FILES_PENDING: ["Files attached to messages not read · Teams scans message text only, nothing to do", "메시지에 첨부한 파일은 읽지 않음 · Teams는 메시지 글만 검사함 · 할 일 없음"],
  TEAMS_CHANNEL_FORBIDDEN: ["Private or shared channels without the app · add the CreMore app to those channels to scan them", "앱이 없는 비공개·공유 채널 · 검사하려면 그 채널에 CreMore 앱을 추가하세요"],
  // EC2 서버 안 키 검사(cremore/engine/aws/server_scan_sync.py·server_source_engine.py)
  SERVER_NOT_MANAGED: ["EC2 servers Systems Manager does not manage · to scan them, run the SSM Agent and give the server an instance profile with AmazonSSMManagedInstanceCore", "Systems Manager가 관리하지 않는 EC2 서버 · 검사하려면 SSM 에이전트를 켜고 AmazonSSMManagedInstanceCore가 있는 인스턴스 프로필을 주세요"],
  SERVER_STOPPED: ["Stopped EC2 servers · they are scanned while running, nothing to do", "멈춘 EC2 서버 · 켜져 있을 때 검사함 · 할 일 없음"],
  SERVER_OFFLINE: ["EC2 servers whose SSM Agent is not connected · check the agent and the server's network path to Systems Manager", "SSM 에이전트가 연결되지 않은 EC2 서버 · 에이전트와 서버에서 Systems Manager로 가는 망을 확인하세요"],
  SERVER_PLATFORM_UNSUPPORTED: ["Servers on a platform the read-only document does not cover (macOS) · nothing to do", "읽기 전용 문서가 다루지 않는 플랫폼(macOS)의 서버 · 할 일 없음"],
  SERVER_COMMAND_FAILED: ["The read-only document failed on the server · open the command in Systems Manager › Run Command to see why, then run again", "서버에서 읽기 전용 문서가 실패함 · Systems Manager › Run Command에서 그 명령의 이유를 본 뒤 다시 실행하세요"],
  SERVER_COMMAND_TIMED_OUT: ["The server did not finish in time · check the server's load and its SSM Agent, then run again", "서버가 시간 안에 끝내지 못함 · 서버 부하와 SSM 에이전트를 확인한 뒤 다시 실행하세요"],
  SERVER_OUTPUT_MISSING: ["The server's output did not reach its Region's output bucket · let the server reach Amazon S3 in its Region and keep the cremore-server-scan bucket policy as the template made it", "서버 출력이 그 리전의 출력 버킷에 오지 않음 · 서버가 그 리전의 Amazon S3에 닿게 하고 cremore-server-scan 버킷 정책을 템플릿 그대로 두세요"],
  SERVER_OUTPUT_INVALID: ["The server's output was not in the expected form or was too large · update the server-scan.yaml stack to the latest template, then run again", "서버 출력이 정한 꼴이 아니거나 너무 큼 · server-scan.yaml 스택을 최신 템플릿으로 갱신한 뒤 다시 실행하세요"],
  SERVER_OUTPUT_TAMPERED: ["Something other than the server wrote into, overwrote or deleted its output place · not read; check which EC2 instances and roles can write to the cremore-server-scan bucket, then run again", "서버가 아닌 무언가가 출력 자리에 쓰거나 덮어쓰거나 지움 · 읽지 않음 · cremore-server-scan 버킷에 쓸 수 있는 EC2 인스턴스·역할을 확인한 뒤 다시 실행하세요"],
  SERVER_OUTPUT_INCOMPLETE: ["The server's output was cut short · run again; if it repeats, update the server-scan.yaml stack", "서버 출력이 중간에 끊김 · 다시 실행하고, 되풀이되면 server-scan.yaml 스택을 갱신하세요"],
  SERVER_SCAN_TOOLS_MISSING: ["The server cannot encrypt its result (Linux: openssl 1.0.2 or later, find, gzip, base64, sort, sed, head, tr, wc, fold; Windows: .NET 4.6 or later) · nothing was sent in plain text; install the tool, then run again", "서버가 결과를 암호화할 수 없음(리눅스: openssl 1.0.2 이상·find·gzip·base64·sort·sed·head·tr·wc·fold, 윈도우: .NET 4.6 이상) · 평문으로 보낸 것은 없음 · 도구를 설치한 뒤 다시 실행하세요"],
  SERVER_FILE_TOO_LARGE: ["Files over 1 MiB on the server · not read, nothing to do", "서버의 1 MiB 넘는 파일 · 읽지 않음 · 할 일 없음"],
  SERVER_FILE_UNREADABLE: ["Files the document could not read (locked or removed while reading) · nothing to do", "문서가 읽지 못한 파일(잠김·읽는 중 지워짐) · 할 일 없음"],
  SERVER_FILE_NAME_UNSUPPORTED: ["Files whose path has a line break · not read (such a path could slip another file into the list), nothing to do", "경로에 줄바꿈이 든 파일 · 읽지 않음(다른 파일을 목록에 끼워 넣을 수 있다) · 할 일 없음"],
  SERVER_FILE_LIMIT: ["Files past the per-server limit (2,000 files, 8 MiB) · narrow ServerScanExtraPaths so the files that matter fit", "서버당 상한(파일 2,000개·8 MiB)을 넘은 파일 · 중요한 파일이 들어가게 ServerScanExtraPaths를 좁히세요"],
  SERVER_SCAN_FULL_SCAN_ONLY: ["This incremental run did not send to the EC2 servers: they were scanned less than a day ago, and the full scan scans them again · nothing to do", "이번 증분 실행은 EC2 서버에 보내지 않음: 하루 안에 검사했고 전체 검사 때 다시 검사함 · 할 일 없음"],
  SERVER_LIST_INCOMPLETE: ["Folders the document could not list on the server (no access) · files there were not read, and no exposure on that server is closed until a full listing", "서버에서 문서가 나열하지 못한 폴더(접근 거부) · 그 안 파일은 읽지 않았고, 온전히 나열할 때까지 그 서버의 노출은 닫지 않음"],
  SERVER_SCAN_AGENT_OUTDATED: ["The server's SSM Agent does not tell the command its instance ID · update the SSM Agent, then run again", "서버의 SSM 에이전트가 명령에 인스턴스 ID를 주지 않음 · SSM 에이전트를 갱신한 뒤 다시 실행하세요"],
  SERVER_OUTPUT_NOT_REMOVED: ["Output CreMore could not delete · the bucket removes it within a day, nothing to do", "CreMore가 지우지 못한 출력 · 버킷이 하루 안에 지움 · 할 일 없음"],
  SERVER_LIST_FAILED: ["Could not list the EC2 servers · check the CreMoreServerScan role, then run again", "EC2 서버 목록을 읽지 못함 · CreMoreServerScan 역할을 확인한 뒤 다시 실행하세요"],
  SERVER_SCAN_ACCESS_DENIED: ["AWS refused the server-scan role · update the account role stack (EnableServerScan=true) and the server-scan.yaml stack", "AWS가 서버 검사 역할을 거절함 · 계정 역할 스택(EnableServerScan=true)과 server-scan.yaml 스택을 갱신하세요"],
  SERVER_SCAN_DOCUMENT_CHANGED: ["The CreMore-ServerScan document in this Region is not what the template makes · nothing was sent; update the server-scan.yaml stack to the latest template, and find out who changed the document", "이 리전의 CreMore-ServerScan 문서가 템플릿이 만드는 것과 다름 · 아무것도 보내지 않음 · server-scan.yaml 스택을 최신 템플릿으로 갱신하고 누가 문서를 바꿨는지 확인하세요"],
  SERVER_SCAN_BUCKET_MISMATCH: ["The cremore-server-scan bucket in this Region is not the one the server-scan stack made (tags, versioning or bucket policy differ) · nothing was sent; update the server-scan.yaml stack, and delete a same-named bucket made by hand", "이 리전의 cremore-server-scan 버킷이 서버 검사 스택이 만든 그대로가 아님(태그·판 관리·버킷 정책) · 아무것도 보내지 않음 · server-scan.yaml 스택을 갱신하고, 따로 만든 같은 이름 버킷이면 지우세요"],
  SERVER_OUTPUT_STALE: ["The output carries a server time far from this run · not read; an old output was put back, or the server clock is more than 10 minutes off (check its time sync)", "출력에 적힌 서버 시각이 이번 실행과 멂 · 읽지 않음 · 지난 출력을 다시 넣었거나 서버 시계가 10분 넘게 어긋남(서버 시간 동기화를 확인하세요)"],
  SERVER_SCAN_KEY_MISMATCH: ["The server-scan stack holds a public key CreMore does not have · update ServerScanPublicKey on the server-scan.yaml stack to the value in the AWS connection", "서버 검사 스택의 공개 키가 CreMore에 없는 키임 · server-scan.yaml 스택의 ServerScanPublicKey를 AWS 연동에 보이는 값으로 갱신하세요"],
  SERVER_SCAN_KEY_UNAVAILABLE: ["CreMore could not open its server-scan key · check the sealing key settings of the worker, then run again", "CreMore가 서버 검사 키를 열지 못함 · 작업 서비스의 봉인 키 설정을 확인한 뒤 다시 실행하세요"],
  SERVER_SCAN_DOCUMENT_MISSING: ["This Region has no CreMore-ServerScan document made by the server-scan stack, or the Region is not in ServerScanRegions · create the server-scan.yaml stack there with Scope=RegionOnly and list the Region in ServerScanRegions", "이 리전에 서버 검사 스택이 만든 CreMore-ServerScan 문서가 없거나 ServerScanRegions에 이 리전이 없음 · 그 리전에 server-scan.yaml 스택을 Scope=RegionOnly로 만들고 ServerScanRegions에 넣으세요"],
  SERVER_SCAN_DISABLED: ["Server scanning is off for this AWS account · turn it on in the AWS connection, or take the EC2 region out of the scan scope", "이 AWS 계정은 서버 검사가 꺼짐 · AWS 연동에서 켜거나 검사 범위에서 EC2 리전을 빼세요"],
  SERVER_OUTPUT_UNREADABLE: ["Could not read the output bucket · check the cremore-server-scan bucket and the CreMoreServerScan role", "출력 버킷을 읽지 못함 · cremore-server-scan 버킷과 CreMoreServerScan 역할을 확인하세요"],
};

/**
 * 사유 코드를 말로 풀되 코드도 함께 남김(지원 문의·검색용)
 *
 * @param code 메타데이터 수집 사유 코드
 * @param locale 표시 언어
 * @returns "이름 (코드)", 모르는 코드면 코드 그대로
 * @example metadataReasonText("RUN_EXPIRED", "ko") // "실행이 6시간 수명을 넘김 (RUN_EXPIRED)"
 */
function metadataReasonText(code: string, locale: Locale) {
  const e = METADATA_REASON_LABELS[code];
  return e ? `${localize(locale, e[0], e[1])} (${code})` : code;
}

/**
 * 같은 사유를 한 번만 표시하고, 형식 미인식만 보고한 실행의 포괄 요약은 반복하지 않는다.
 *
 * @param codes 서버가 보낸 사유 코드(원본 상태·판정은 바꾸지 않음)
 * @returns 표시할 사유 코드. 다른 오류가 섞이면 포괄 요약도 보존한다.
 */
export function metadataReasonCodes(codes: readonly string[]): string[] {
  const unique = [...new Set(codes)];
  return unique.includes("UNRECOGNIZED_MATERIAL")
    && unique.every(code => code === "UNRECOGNIZED_MATERIAL" || code === "UNRESOLVED_ITEMS")
    ? unique.filter(code => code !== "UNRESOLVED_ITEMS") : unique;
}

/**
 * 여러 사유 코드를 한 줄로
 *
 * @param codes 사유 코드 목록
 * @param locale 표시 언어
 * @returns 코드마다 metadataReasonText로 읽어 " · "로 이은 글
 */
export function metadataReasonsText(codes: readonly string[], locale: Locale) {
  return metadataReasonCodes(codes).map((code) => metadataReasonText(code, locale)).join(" · ");
}

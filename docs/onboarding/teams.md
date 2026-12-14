# Microsoft Teams 연결

앱 등록 → 인증서 → 읽기 권한·동의 → 팀 앱 설치 → 연결 확인의 5단계입니다.

CreMore가 Microsoft Entra 앱 등록 하나로, 고른 팀의 채널 메시지·답글·카드 첨부를 읽어 평문으로 적힌 자격증명을 찾습니다. 읽기만 하고 Teams에는 아무것도 쓰지 않습니다.

Teams는 팀 채널의 메시지 글만 검사합니다. 1:1·그룹 채팅과 메시지에 첨부한 파일의 내용은 읽지 않고, 그런 것을 읽는 권한(`Chat.Read.All`·`Files.Read.All`)도 묻지 않습니다. 첨부한 파일 수는 검사 기록의 "읽지 않음"에 보입니다.

## 준비할 것

| 할 일 | 어디서 |
| --- | --- |
| 앱 등록을 하나 만듭니다(이름만 정하면 됩니다). 개요의 **디렉터리(테넌트) ID**와 **애플리케이션(클라이언트) ID**를 복사해 둡니다. | [Microsoft Entra 관리 센터](https://entra.microsoft.com) › Entra ID › App registrations › New registration ([Microsoft 문서](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app)) |
| CreMore 서버에서 `login.microsoftonline.com`·`graph.microsoft.com`(443)으로 나갈 수 있게 합니다. | 회사 방화벽 |

## 연결하기

1. **연동 서비스 → Microsoft Teams**에서 테넌트 ID와 클라이언트 ID를 넣고 **인증 확인**을 누릅니다. CreMore가 그 앱 등록에 쓸 인증서와 팀에 넣을 Teams 앱을 만듭니다. 개인 키는 CreMore에만 봉인되어 남습니다.
2. **인증서 내려받기**로 받은 파일을 Microsoft Entra 관리 센터 › Entra ID › App registrations › 그 앱 › Certificates & secrets › Certificates › Upload certificate로 올립니다.
3. **Teams 앱 내려받기**로 받은 zip을 Teams 관리 센터 › Teams apps › Manage apps › Upload new app으로 올리고([Microsoft 문서](https://learn.microsoft.com/en-us/microsoftteams/teams-custom-app-policies-and-settings)), 검사할 팀에 추가합니다([Manage apps](https://admin.teams.microsoft.com/policies/manage-apps) › 그 앱 › Add to team › 팀 › Apply — [Microsoft 문서](https://learn.microsoft.com/en-us/microsoftteams/install-teams-apps)). 팀에 넣을 때 그 팀의 채널 메시지 읽기에 동의합니다(리소스별 동의 — [Microsoft 문서](https://learn.microsoft.com/en-us/microsoftteams/platform/graph-api/rsc/resource-specific-consent)). 비공개·공유 채널은 그 채널에도 앱을 넣어야 읽힙니다.
4. 다시 **인증 확인**을 누르고, 권한을 확인한 뒤 범위 화면에서 검사할 팀을 고릅니다. 실패하면 그 줄에 할 일이 한 줄로 나옵니다.

팀 목록을 화면에서 고르려면 앱 등록 › API 권한에 Microsoft Graph 애플리케이션 권한 **Team.ReadBasic.All**을 더하고 관리자 동의를 누릅니다. 없으면 권한 확인 단계의 고급 설정에 있는 "팀 링크 또는 팀 ID" 칸에, Teams에서 팀 옆 ••• › 팀 링크 받기로 나온 링크를 한 줄에 하나 붙여 넣습니다.

팀마다 앱을 넣는 대신 모든 팀을 읽게 하려면 앱 등록에 **ChannelMessage.Read.All**·**Channel.ReadBasic.All**(애플리케이션 권한)을 더하고 관리자 동의를 누릅니다. 그때는 Teams 앱을 올리지 않아도 됩니다.

## 무엇을 언제 읽나

- 처음에는 고른 팀의 채널에 남은 메시지를 모두, 그 뒤로는 새로 쓰거나 고친 스레드만 읽습니다. 팀에 새로 생긴 채널도 읽습니다.
- 지운 메시지의 노출은 그대로 남습니다. 키를 바꾼 뒤 노출을 정리하세요.
- 변경 알림은 받지 않고 검사 주기마다 읽습니다.
- 인증서는 365일 뒤 만료됩니다. 만료 전에 연결 설정에서 인증서를 새로 만들어 앱 등록에 올리세요.
- Teams API는 따로 과금하지 않습니다([Microsoft 문서](https://learn.microsoft.com/en-us/graph/metered-api-list)). 예전에 있던 보호된 API 신청은 지금 공식 문서에 없어 하지 않아도 되는 것으로 보고 있습니다(실제 테넌트에서 확인 전).

# Microsoft Entra ID 연결

CreMore는 테넌트의 앱 등록과 서비스 주체에 붙은 비밀·인증서의 키 ID, 표시 이름, 만료 시각을 읽습니다. 감사 수집을 켜면 비밀·인증서를 더하고 지운 사건과 수행자를 함께 남깁니다. 서비스 주체에는 관리 ID·갤러리 앱도 포함됩니다.

사람 목록용 `User.Read.All`이나 소유자 조회 권한은 요구하지 않습니다.
앱·서비스 주체의 비밀·인증서 목록은 값 없는 메타데이터입니다. 비밀 원문을 돌려주는 기능이 아닙니다.

- 디렉터리(테넌트) ID와 단일 테넌트 앱 등록의 애플리케이션(클라이언트) ID.
- Microsoft Graph 애플리케이션 권한에 [관리자 동의](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/grant-admin-consent)를 줄 수 있는 관리자.
- 작업 서비스가 `login.microsoftonline.com`과 `graph.microsoft.com`의 HTTPS에 연결할 수 있는 네트워크.

| 기능 | 애플리케이션 권한 | 읽는 범위 |
|---|---|---|
| 키 목록 | `Application.Read.All` | 모든 앱 등록·서비스 주체의 설정과 비밀·인증서 메타데이터 |
| 감사(선택) | `AuditLog.Read.All` | 감사 기록. 응답에는 수행자의 사용자 이름·IP가 포함될 수 있지만 CreMore는 IP를 저장하지 않음 |

감사를 켜도 키 목록은 별도 수집으로 유지됩니다. `User.Read.All`과 앱 소유자 조회 권한은 요청하지 않습니다.

## 연결하기

1. [Microsoft Entra 관리 센터](https://entra.microsoft.com)의 **Entra ID › App registrations › New registration**에서 수집용 단일 테넌트 앱을 만듭니다. 리디렉션 URI는 필요 없습니다.
2. CreMore **연동 서비스 → 연동 서비스 추가 → Microsoft Entra ID**에서 키 목록과 필요한 감사 기능을 고르고 테넌트 ID·클라이언트 ID를 넣습니다.
3. **인증서 내려받기**로 받은 공개 인증서를 **Entra ID › App registrations › 그 앱 › Certificates & secrets › Certificates › Upload certificate**에 올립니다. 개인 키는 CreMore 밖으로 나가지 않습니다. 사내 인증 기관 인증서를 쓸 때는 인증서와 개인 키 PEM 파일을 각 칸에 **파일 선택**이나 끌어다 놓기로 넣습니다(붙여 넣는 칸은 없습니다).
4. 그 앱의 **API permissions › Add a permission › Microsoft Graph › Application permissions**에서 위 권한을 더하고 **Grant admin consent**를 누릅니다.
5. CreMore에서 인증·권한을 다시 확인하고 저장합니다. 키 목록은 하루마다, 감사는 한 시간마다 수집합니다.

인증은 인증서로 서명한 PS256 client assertion과 `client_credentials`를 사용하며 scope는 `https://graph.microsoft.com/.default`입니다. CreMore가 만든 인증서는 1년짜리입니다. 만료 전에 연결 창 아래 **자격 바꾸기**에서 새 인증서를 받아 올리고 확인한 뒤 옛 인증서를 지웁니다.

## 수집 결과

키 목록은 비밀 값 대신 키 ID와 앞 세 글자의 힌트, 인증서 식별자·종류·용도, 생성·만료 시각을 남깁니다. 앱과 서비스 주체의 자격은 별개로 구분합니다. 만료된 자격도 목록에 남습니다.

`secretText` 또는 `key` 칸이 비어 있지 않은 자격은 저장하지 않고 `ENTRA_VALUE_IN_RESPONSE`와 부분 결과로 표시합니다. `key`는 공개 인증서 자료이며 비밀 값과는 다릅니다. Microsoft 목록 문서와 리소스 문서가 그 반환 조건을 다르게 설명하므로, 공개 인증서 본문도 저장하지 않는 현재 정책을 적용합니다.

감사는 기본 최근 7일을 매번 다시 읽습니다. 조회 기간의 상한은 30일이며 Microsoft의 테넌트별 보존 기간을 넘는 과거 기록을 복원하지 않습니다. 세 활동만 남깁니다.

- `Add service principal credentials`
- `Remove service principal credentials`
- `Update application - Certificates and secrets management`

감사에 키 ID가 명확히 있으면 목록의 같은 자격과 연결합니다. 성공한 사건에서 새로 추가된 키만 생성자로, 지워진 키만 폐기 수행자로 연결합니다. 표시 이름만 바뀌면 새 발급으로 보지 않습니다. 키 정보를 해석하지 못한 사건은 대상 앱의 식별 정보만 남기고 생성·폐기 관계를 만들지 않습니다. 수행자는 서비스가 보고한 사용자 이름 또는 앱 ID입니다.

## 읽지 못할 때

| 결과 | 확인할 것 |
|---|---|
| 인증 거절 | 앱 등록의 인증서·클라이언트 ID와 인증서 만료 |
| `ENTRA_ACCESS_DENIED` | 선택한 기능의 애플리케이션 권한과 관리자 동의 |
| 일부 목록만 수집 | 실행 상세의 거절·응답 형식·페이지/요청 예산 사유 |
| `ENTRA_AUDIT_PREMIUM_REQUIRED` | 테넌트가 감사 로그 API를 쓰려면 Microsoft Entra ID P1·P2가 필요하다고 답했습니다. 감사 수집만 이 사유의 부분 결과로 남고 키 목록은 계속 수집합니다 |

감사 거절의 오류 본문이 라이선스 오류일 때만 라이선스 사유로 보이고, 그 밖의 403은 권한 거절(`ENTRA_ACCESS_DENIED`)로 보입니다.

## 연결 해제

연동 행의 메뉴에서 **연동 해제**를 선택하면 수집이 멈춥니다. 남길 필요가 없으면 Entra에서 이 수집용 앱 등록도 지웁니다.

근거: [앱 목록](https://learn.microsoft.com/en-us/graph/api/application-list?view=graph-rest-1.0), [서비스 주체 목록](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list?view=graph-rest-1.0), [감사 로그](https://learn.microsoft.com/en-us/graph/api/directoryaudit-list?view=graph-rest-1.0), [비밀 메타데이터](https://learn.microsoft.com/en-us/graph/api/resources/passwordcredential?view=graph-rest-1.0), [인증서 메타데이터](https://learn.microsoft.com/en-us/graph/api/resources/keycredential?view=graph-rest-1.0), [감사 보존 기간](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention), [감사 로그 API와 라이선스](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-analyze-activity-logs-with-microsoft-graph).

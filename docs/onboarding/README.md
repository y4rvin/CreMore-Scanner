# 연동 안내

CreMore를 설치한 뒤 서비스의 읽기 자격·검사 범위를 연결하고 연락·SIEM을 설정하는 안내입니다. 기본 연결은 인증 → 대상 선택 → 권한 확인 → 저장의 4단계입니다.
설치는 [README](../../README.md)이나 [빠른 시작](../QUICKSTART.md)을 먼저 따르세요.

연동은 콘솔 왼쪽 메뉴의 **연동 서비스**에서 합니다. 콘솔에 닿는 사람이 관리자이므로 접근 범위를 먼저 제한합니다.

## 문서 목록

| 문서 | 다루는 것 |
| --- | --- |
| [사내 설치](onprem.md) | 회사 PostgreSQL, VM Compose·Kubernetes Helm, 설치 진단과 앱 연결 |
| [GitHub](github.md) | 엔터프라이즈 수집 App, 기능별 읽기 권한 |
| [AWS](aws.md) | 수집 역할 배포, 단일·다중 계정과 Organizations, S3 노출 검사, 키·세션 발급 목록 |
| [Notion](notion.md) | 내부 연결·조직 토큰, 페이지 노출 검사, 개인 액세스 토큰 목록 |
| [Jenkins](jenkins.md) | 사용자 API 토큰 하나로 고른 작업·폴더의 빌드 로그·매개변수·산출물·작업 설정 검사 |
| [Gitea](gitea.md) | 접근 토큰 하나로 회사 Gitea 저장소의 파일과 예전 커밋 검사 |
| [Forgejo](forgejo.md) | 접근 토큰 하나로 회사 Forgejo 저장소의 파일과 예전 커밋 검사(Gitea와 같은 방법, 카드는 따로) |
| [Bitbucket](bitbucket.md) | 읽기 토큰 하나로 Bitbucket Cloud 워크스페이스·Data Center 서버의 저장소 파일과 예전 커밋 검사 |
| [Microsoft Teams](teams.md) | 앱 등록 하나와 팀마다 넣는 Teams 앱으로 고른 팀의 채널 메시지 검사 |
| [Okta](okta.md) | 서비스 앱과 API 토큰 목록, System Log 감사 수집 |
| [Microsoft Entra ID](entra-id.md) | 앱 등록·인증서, 앱·서비스 주체의 비밀·인증서 목록과 감사 수집 |
| [Google Cloud](gcp.md) | 조직·프로젝트의 서비스 계정 키 수집과 인증서 연합 |
| [Subversion(SVN)](svn.md) | 읽기 전용 계정 하나로 회사 SVN 저장소(VisualSVN Server·Apache·svnserve·클라우드 SVN) 검사 — 입력 세 칸과 "연결 확인" 한 번, 계정 만들기, 오류와 할 일 |
| [GitLab](gitlab.md) | Free·CE 포함, 읽기 토큰이나 OAuth 앱으로 그룹 연결 |
| [Slack](slack.md) | Slack 알림·연락, 공개 채널 감시, Enterprise 앱 설치 목록 |
| [메일](mail.md) | SMTP로 담당자에게 연락 보내기 |
| [SIEM](siem.md) | CreMore 이벤트를 SIEM으로 보내기 |
| [서버 인증서와 클라우드 기본 신원](server-identity.md) | 사내 서버의 수집 쪽 서버 인증서로 AWS IAM Roles Anywhere·GCP X.509 연합 임시 자격 받기, 갱신과 만료 경고, 설치 진단 |

## 기능과 SaaS·클라우드

콘솔의 **연동 서비스**에서 서비스와 제품·요금제를 고르고 사용할 기능을 체크합니다.
같은 자격이 맡는 기능은 체크에 맞춰 필요한 권한을 함께 안내합니다.

| SaaS·클라우드 | 사용할 수 있는 주요 기능 |
| --- | --- |
| GitHub Enterprise Cloud·GHE.com·Server | 노출 탐지, 발급 목록 수집 |
| GitHub.com 조직(Free·Team) | 노출 탐지, 조직 단위 발급 목록 수집 |
| GitLab(자체 운영은 14.10 이상, Free·CE 포함 — 감사 이벤트 등 Premium 이상에만 있는 것은 그 요금제에서 빠짐) | 노출 탐지, 발급 목록 수집, 감사 로그 수집(Premium 이상) |
| AWS | S3 노출 탐지, 발급 목록 수집 |
| Google Cloud | 서비스 계정·키 발급 목록 수집. 만든 사람 확인은 선택 |
| Notion | 노출 탐지. 개인 액세스 토큰 목록은 Enterprise |
| Jenkins | 노출 탐지(빌드 로그·빌드 매개변수·빌드 산출물·작업 설정) |
| Microsoft Teams | 노출 탐지(팀 채널 메시지·답글 — 파일 첨부와 1:1·그룹 채팅은 읽지 않음) |
| Slack | 알림·연락 채널, 공개 채널 노출 탐지. 앱 설치 목록은 Enterprise |
| Okta | API 토큰 목록, System Log 감사 |
| Microsoft Entra ID | 앱·서비스 주체의 비밀·인증서 목록, 감사 |
| Subversion(SVN) | 노출 탐지 |
| Gitea·Forgejo·Bitbucket | 노출 탐지(저장소 파일과 예전 커밋) |
| S3 호환 저장소(MinIO·Ceph RGW 등) | 노출 탐지 |

## 연결하기

1. 서비스 페이지에서 기능을 체크합니다. 요금제가 지원하지 않는 기능은 **지원 안 함**으로 보입니다.
2. 안내에 따라 읽기 권한을 주고 필요한 자격을 입력합니다. AWS·Google Cloud는 서버 신원을 사용합니다.
3. **인증 확인**을 누른 뒤 대상을 불러옵니다. 연결할 조직·워크스페이스·계정을 고르고 **권한 확인**을 누릅니다. 검사 범위가 표시되면 필요한 위치를 고릅니다.
4. 연결을 저장하고 첫 수집 결과를 확인합니다. 지금 있는 연결을 새 구성으로 전환할 때는 필요한 기능을 골라 다시 연결합니다.


노출된 키의 폐기는 해당 서비스를 관리하는 운영자가 직접 합니다.

기타 설정에서 [SIEM](siem.md), [메일](mail.md), [Slack 알림·연락](slack.md)을 설정할 수 있습니다.

네트워크에서 열어 둘 주소는 [회사 네트워크에서 쓰기](../NETWORK.md), CreMore가 저장하는 정보는 [개인정보](../PRIVACY.md), 연동을 걷어내는 순서는 [철수](../TEARDOWN.md)를 보세요.

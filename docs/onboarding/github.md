# GitHub 연결

CreMore는 읽기 전용 수집 App으로 저장소에서 노출된 자격증명을 찾고, GitHub가 제공하는 토큰·키 목록과 감사 기록을 가져옵니다. 키의 주인은 GitHub의 계정 이름으로 표시합니다.

## 준비할 것

| 제품 | 입력 |
| --- | --- |
| GitHub.com 조직(Free·Team) | App을 만들 조직 이름. 조직 소유자 권한이 필요합니다. |
| GitHub Enterprise Server 조직 App | 조직 이름과 사내 GitHub HTTPS 주소. Server 3.17 이상이 필요합니다. |
| GitHub Enterprise Cloud | 엔터프라이즈 이름과 엔터프라이즈가 소유한 App의 ID·개인 키 |
| GitHub Enterprise Cloud 데이터 상주(GHE.com) | 엔터프라이즈 이름, `https://<서브도메인>.ghe.com`, 엔터프라이즈가 소유한 App의 ID·개인 키 |
| GitHub Enterprise Server의 기존 엔터프라이즈 App | 서버 주소, 엔터프라이즈 이름, 엔터프라이즈가 소유한 App의 ID·개인 키 |

Server 주소에는 경로·계정 정보를 넣지 않습니다. `https://github.corp.example`, `https://github.corp.example:8443`, `https://10.0.0.5`, `https://[fd00::5]`를 받습니다. HTTP·메타데이터 주소·링크 로컬 주소는 받지 않습니다.

관리 서버에서 GitHub API로 [나가는 HTTPS](../NETWORK.md)가 필요합니다. 브라우저도 App을 만들 GitHub 서버에 접속할 수 있어야 합니다. CreMore의 화면을 인터넷에 공개할 필요는 없습니다.

## 조직 App으로 연결하기

1. **연동 서비스 → GitHub**에서 **GitHub.com 조직(Free·Team)** 또는 **GitHub Enterprise Server**를 고르고 사용할 기능을 체크합니다.
2. **수집 App 연결**에 조직 이름을 입력합니다. Server는 서버 주소도 입력합니다. **GitHub에서 App 만들기**를 누릅니다. App을 직접 입력하는 기존 칸도 남아 있습니다.
3. GitHub의 App 만들기 화면에서 조직과 읽기 권한을 확인하고 생성합니다. CreMore로 돌아오면 **조직에 App 설치**를 눌러 같은 조직에 설치합니다.
4. **연동 화면에서 계속**을 누릅니다. 같은 브라우저 탭에 저장된 흐름으로 이어집니다. App ID·개인 키를 복사할 필요가 없으며 개인 키는 서버에서 봉인합니다.
5. **연동 대상**에서 조직을 확인하고 **권한 확인**을 누릅니다. 노출 탐지를 선택했다면 검사할 저장소를 고른 뒤 저장합니다.

복귀 세션을 읽지 못하면 **다시 시도**로 같은 세션을 다시 읽거나 **새 연결 시작**으로 이 브라우저의 복귀 정보를 버리고 시작합니다.

App 만들기는 10분 안에 마칩니다. 다른 브라우저에서 돌아오거나 흐름이 만료되면 다시 시작합니다. 이미 GitHub에 만든 App은 해당 조직 설정에서 확인하고 필요 없는 App을 직접 지웁니다.

조직 App은 그 App을 소유한 조직만 연결합니다. 다른 조직에도 설치된 App이더라도 이 흐름은 그 설치를 대상에 넣지 않습니다. Server에서 시작한 코드 교환과 설치는 시작할 때 입력한 서버에 묶입니다. App을 만든 뒤 반환한 주소로 서버가 바뀌지 않습니다.

**Enterprise Server에서 App 자동 만들기는 검증하지 않았습니다.** 코드 교환 API는 [GHES 3.17 REST 문서](https://docs.github.com/en/enterprise-server@3.17/rest/apps/apps?apiVersion=2022-11-28#create-a-github-app-from-a-manifest)에 있지만, Enterprise Server에서는 엔터프라이즈 소유 App 입력 경로를 사용하세요.

## 내 계정 토큰으로 노출 탐지만 연결하기

엔터프라이즈 관리자가 아니어도 됩니다. 검사할 저장소를 읽을 수 있는 사람이 자기 계정으로 세분 PAT를 만들어 넣으면 그 토큰이 볼 수 있는 조직 저장소의 파일·Actions 로그만 검사합니다. 모든 판(GitHub.com 조직, Enterprise Cloud, GHE.com, Enterprise Server)에서 됩니다.

1. GitHub 서비스에서 판을 고르고 **노출 탐지**만 켭니다(발급 목록·감사는 끕니다 — 관리자 권한이 필요해 수집 App으로만 합니다). 연결 창의 **내 계정**을 고릅니다.
2. 조직 이름을 넣습니다. GHE.com·Server는 서버 주소도 넣습니다. 엔터프라이즈 이름은 묻지 않습니다.
3. GitHub에서 **오른쪽 위 프로필 사진 › Settings › Developer settings › Personal access tokens › Fine-grained tokens › Generate new token**을 엽니다([GitHub 문서](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens)). **Resource owner**에 그 조직을, **Repository access**에 검사할 저장소를 고릅니다. Repository permissions의 **Contents: Read-only**를 고르고(**Metadata: Read-only**는 함께 붙습니다), Actions 로그·산출물도 검사하면 **Actions: Read-only**를 추가합니다.
4. 조직이 SAML SSO를 쓰면 먼저 회사 IdP로 그 조직에 한 번 로그인해 둡니다. 세분 PAT는 만들 때 그 조직의 SSO 승인을 받습니다([GitHub 문서](https://docs.github.com/en/enterprise-cloud@latest/authentication/authenticating-with-single-sign-on/authorizing-a-personal-access-token-for-use-with-single-sign-on)). GitHub.com 조직(Free·Team)에는 SAML SSO가 없습니다.
5. 만든 토큰을 연결 창 칸에 붙여 넣습니다. classic PAT는 이 방식으로 받지 않습니다. **인증 확인 → 권한 확인** 뒤 검사할 저장소를 고르고 저장합니다. 토큰은 서버에서 봉인됩니다.

**회사를 떠나거나 자리를 옮겨 계정이 막히면 수집이 멈춥니다.** 조직이 세분 PAT 승인을 요구하면 조직 소유자가 승인해야 비공개 저장소가 보입니다(승인 전에는 공개 자원만 읽힙니다). 권한 확인이 "보이는 저장소가 없다"고 하면 조직 소유자 승인과 토큰의 저장소 선택을 확인한 뒤 다시 확인합니다. 권한 확인이 SSO 승인이 필요하다고 하면 결과의 **SSO 승인하기** 링크로 GitHub에서 승인한 뒤 다시 확인합니다.

이 연결은 노출 탐지만 합니다. App이 필요한 발급 목록·감사·발급자 찾기는 켜지지 않습니다. GET 읽기가 통과했다는 결과는 토큰이 가진 전체 권한에 쓰기가 없다는 증명이 아닙니다. 위와 같이 읽기 전용 권한으로 직접 발급하세요. 읽을 저장소가 하나도 없으면 Contents 권한을 확인했다고 표시하지 않습니다.

## 엔터프라이즈 App 직접 연결하기

Enterprise Cloud·GHE.com과 기존 Server 엔터프라이즈 연결은 **엔터프라이즈 설정 › GitHub Apps**에서 수집 App을 직접 만듭니다. 엔터프라이즈 소유 App은 매니페스트로 만들 수 없습니다.

1. 사용할 기능에 표시된 읽기 권한을 App에 설정하고 엔터프라이즈와 수집할 조직에 설치합니다. 조직이 SAML SSO를 쓰면 설치 전에 `https://github.com/orgs/<조직>/sso`(엔터프라이즈가 SSO를 관리하면 `https://github.com/enterprises/<엔터프라이즈>/sso`)에서 IdP로 SSO 세션을 엽니다([GitHub 문서](https://docs.github.com/en/enterprise-cloud@latest/apps/using-github-apps/saml-and-github-apps)).
2. 엔터프라이즈 이름과 App ID 또는 Client ID를 입력하고, **개인 키(PEM)** 칸에서 **파일 선택**을 누르거나 칸에 끌어다 놓아 GitHub에서 내려받은 `.pem` 파일을 넣습니다(붙여 넣는 칸은 없습니다. 고른 뒤에는 파일 이름과 "불러옴"만 보입니다). GHE.com·Server는 서버 주소도 입력합니다.
3. **인증 확인** 후 대상을 불러오고, 조직·권한·검사 범위를 확인한 뒤 저장합니다. PEM이 봉인되면 내려받은 키 파일을 지웁니다.

엔터프라이즈 감사 로그에는 `read:audit_log`가 필요합니다. 그 classic PAT는 **엔터프라이즈 감사 로그 토큰** 한 칸에 넣습니다(감사 로그 말고는 쓰지 않습니다). 조직이 SAML SSO를 쓰면 그 classic PAT를 **오른쪽 위 프로필 사진 › Settings › Developer settings › Personal access tokens**에서 토큰 옆 **Configure SSO › Authorize**로 승인합니다(보이지 않으면 IdP로 한 번 로그인 — [GitHub 문서](https://docs.github.com/en/enterprise-cloud@latest/authentication/authenticating-with-single-sign-on/authorizing-a-personal-access-token-for-use-with-single-sign-on)). Server 전체 토큰·SSH 키 목록은 엔터프라이즈가 있는 연결에 사이트 관리자 classic PAT를 추가합니다. 사이트 관리자 범위는 쓰기도 가능하지만 CreMore는 목록만 읽습니다. 이 추가 PAT는 App 대신 사용하는 단독 인증 방식이 아닙니다.

### 저장된 자격 바꾸기

연결 창 아래 **자격 바꾸기**(GitHub App은 스스로 토큰을 받으므로 "인증 갱신"이 아니라 이 이름입니다)를 누르면 저장된 칸이 잠긴 채 **저장됨**으로 보입니다. 바꿀 칸만 **키 변경**(App ID처럼 비밀이 아닌 칸은 **변경**)을 눌러 엽니다 — App ID와 개인 키는 함께 바뀌므로 둘 다 넣습니다. 연 칸은 **변경 취소**로 다시 잠급니다. 감사 로그 토큰·사이트 관리자 토큰·토큰 확인용 앱은 **지우기**로 저장할 때 지울 수 있고, App 키만 바꿔도 그대로 남습니다. 연결 설정에서 감사 로그 기능을 빼고 저장하면 그 기능만 쓰던 감사 로그 토큰을 지운다고 저장 전에 알리고 지웁니다. 다시 감사 로그를 고르면 토큰을 다시 넣습니다.
### Enterprise Export

- CreMore는 설치(App 설치)마다 24시간에 한 번만 새 Export를 만듭니다. 기준은 실제로 생성을 요청한 시각입니다.
- 수집 주기를 24시간보다 짧게 정해도 새 Export는 24시간에 한 번입니다. 그 사이 **지금 수집**은 마지막 Export를 다시 읽을 수 있습니다.
- GitHub의 Enterprise 전체 생성 한도와 대기 응답은 모든 설치에 함께 적용됩니다. 한도에 걸리면 **생성 한도 대기**로 기다립니다.
- Export 행 가운데 **GitHub App Installation Records (Enterprise 목록)**, **GitHub-Reported Federated Credential Records (Enterprise 목록)** 은 고정 ID가 없어 스냅샷 관측으로만 보이고 고유
  자격증명 수에 더하지 않습니다.
- 생성 요청이 끊겨 결과를 모르면(**생성 요청 결과 미확인**) 중복 생성을 막으려고 결과가 확인되거나 생성 가능 시각이 될 때까지 새로 요청하지 않습니다.

### 감사 로그와 SSO 승인 목록

| 설정 | 어디서 | 기본값 | 범위 |
| --- | --- | --- | --- |
| 감사 로그 조회 기간(일) | 권한 확인 단계의 옵션(Enterprise Cloud는 **Enterprise 감사 로그 옵션**) | 30 | 1~180 |
| 감사 로그 수집 주기(분, 0이면 수동) | 권한 확인 전 수집 옵션 | 60 | 0~10080 |
| 조직 감사 로그 조회 기간(일) | GitHub Enterprise Cloud·GHE.com 조직 연결의 발급 목록 수집 옵션(**조직 감사 로그로 찾은 토큰 잇기**를 켰을 때) | 1 | 1~7 |
| SSO 승인 목록 별도 주기(분, 0이면 수동) | 권한 확인 전 수집 옵션 | 따로 예약하지 않음 | 0~10080 |

- 감사 로그는 감사 로그 토큰을 저장했을 때만 읽습니다. 조회 기간은 실행마다 과거 며칠의 이벤트를 읽을지이고, Export의 기간은 바꾸지 않습니다.
- 감사 로그의 토큰 지문(digest)은 Enterprise Cloud·GHE.com 감사 로그에서만 받습니다.
- **조직 감사 로그로 찾은 토큰 잇기**는 GitHub Enterprise Cloud 조직만 씁니다(조직 감사 로그 API가 Enterprise Cloud에만 있습니다). 제품을 **GitHub Enterprise Cloud**(또는 GHE.com)로 고른 조직 연결에만 보이고, **GitHub.com**·Enterprise Server 제품에는 보이지 않습니다. Enterprise Cloud 조직도 주소는 github.com이라 주소로 요금제를 가리지 않습니다 — 켜면 권한 확인이 그 조직의 감사 로그를 실제로 읽어 보고, 읽히지 않으면 까닭을 보이고 켜지 않습니다. 기본은 꺼짐입니다.
- SSO 승인 목록은 일반 API라 Export의 24시간 제한과 상관없습니다. 목록에서 승인이 빠진 것은 토큰이 폐기됐다는 뜻이 아닙니다.

### 노출된 토큰과 발급 목록 잇기

저장소에서 찾은 토큰을 발급 목록의 항목과 이으면, 그 항목의 소유 계정·만든 날짜·권한·마지막 사용이 Credential 행에 함께 보입니다.
Export와 Organization API는 토큰 값의 지문을 주지 않으므로 아래 근거로 잇습니다. 화면의 **연결 근거**에 어느 것으로 이었는지 나옵니다.

| 근거 | 조건 | 뜻 |
| --- | --- | --- |
| 감사 로그의 토큰 지문 | 엔터프라이즈 감사 로그 토큰을 넣었거나 Enterprise Cloud 조직 연결에서 **조직 감사 로그로 찾은 토큰 잇기**를 켰고, 그 토큰이 쓰인 감사 이벤트가 있음 | 같은 감사 이벤트가 토큰 지문과 발급 ID를 함께 알려 줌(조직 감사 로그는 세분화 PAT만). 이은 것은 그 이벤트가 보여 준 토큰 하나이며, 모든 PAT의 지금 주인·권한을 확인했다는 뜻이 아닙니다 |
| 검증 응답의 소유 계정·만료 시각 | 세분화 PAT·Classic PAT이고, 자동 검증이 성공했고, 만료가 있음 | 찾은 토큰으로 부른 GitHub API가 알려 준 소유 계정 ID와 초 단위 만료 시각이 발급 항목 하나와 같음 |

- 소유 계정·만료 일치는 값 일치가 아닙니다. 같은 사람이 같은 초에 만료되는 같은 종류의 토큰을 둘 만들면 구분하지 못합니다. 만료 없는 토큰은 이 근거로 잇지 않습니다.
- 발급 목록과 잇지 못해도, 자동 검증이 성공하면 GitHub가 알려 준 소유 계정이 Credential 행의 **소유 계정**에 나옵니다.

## 기능별 필요한 권한

**필수**가 없으면 그 기능은 보류되고 시작하지 않습니다. **선택**이 없으면 기능은 켜지고 그 부분만 빠진 부분 수집(PARTIAL)으로 남습니다.
권한 이름은 연동 화면에 보이는 그대로이고, 괄호 밖 영어는 GitHub App 설정의 이름입니다.

### 평문 노출 검사

| 권한 | 필수 | 조건 | 설명 |
| --- | --- | --- | --- |
| 조직에 설치됨 | 필수 | — | App이 그 조직에 설치돼 있어야 합니다. 설치 토큰을 새로 받을 때마다 조직·App·설치 ID를 확인하고 read 권한만 요청합니다. |
| 메타데이터: 읽기 | 필수 | — | Metadata |
| 콘텐츠: 읽기 | 필수 | — | Contents. 저장소 파일을 읽습니다. |
| Actions: 읽기 | 선택 | 노출 탐지의 **GitHub Actions 실행 로그와 산출물**을 켰을 때 | 매니페스트는 이 선택이 켜져 있으면 요청합니다. |
| Secret scanning 경보: 읽기(조직 보안 관리자 또는 저장소 관리자) | 필수 | Secret scanning 경보를 읽을 때 | Secret scanning alerts. 노출 검사에 필요하면 이 권한을 설정합니다. |

### 발급 목록 수집

| 권한 | 필수 | 조건 | 설명 |
| --- | --- | --- | --- |
| 조직에 설치됨 | 필수 | 조직 대상 | |
| 조직 관리: 읽기 | 필수 | 조직 대상 | Organization administration. SSO 승인 목록, GitHub App 설치, 조직 Actions 정책 |
| 조직 감사 로그 읽기(GitHub Enterprise Cloud 조직, 조직 관리: 읽기) | 필수 | 제품이 GitHub Enterprise Cloud·GHE.com인 조직 대상, **조직 감사 로그로 찾은 토큰 잇기**를 켰을 때(기본 끔) | 권한 확인이 설치한 App으로 `GET /orgs/{org}/audit-log`를 한 쪽 실제로 읽어 봅니다. 200이면 있음, 403·404면 "GitHub가 이 조직의 감사 로그를 주지 않았습니다"(Enterprise Cloud 조직이 아니거나 조직 관리 읽기가 없음)이고 옵션이 켜지지 않습니다. 그 밖의 답은 확인하지 못함으로 남고 역시 켜지지 않습니다. 이 확인은 감사 로그를 읽을 수 있다는 것뿐이고, 토큰마다 잇는 것은 그 토큰이 쓰인 감사 이벤트가 있을 때뿐입니다. 토큰 원문은 남기지 않습니다. |
| 개인 액세스 토큰: 읽기 | 필수 | 조직 대상, **Fine-grained PAT**을 고를 때 | Personal access tokens |
| 개인 액세스 토큰 요청: 읽기 | 필수 | 조직 대상, **Fine-grained PAT**을 고를 때 | Personal access token requests |
| 저장소 관리: 읽기(배포 키·Actions 정책) | 필수 | 조직 대상 | Repository administration |
| 구성원: 읽기(공개키로 노출 개인키 연결) | 선택 | 조직 대상, **User SSH key (구성원 공개키)**·**SSH signing key (구성원)**를 고를 때 | Members. 조직 소유자가 승인하기 전에는 PARTIAL이며 활성화를 막지 않습니다. |
| Enterprise credentials: 읽기 | 필수 | Enterprise 전용 연결(조직 없이 엔터프라이즈만) | 엔터프라이즈 설치에 줍니다. |
| Enterprise credentials: 읽기(발급·소유자·사용 근거 연결) | 선택 | 조직과 엔터프라이즈를 함께 넣었을 때 | Enterprise Cloud·GHE.com. 미설정은 PARTIAL입니다. |
| 엔터프라이즈 감사 로그 읽기(감사 토큰이 있으면 토큰 지문·사용 근거 연결) | 선택 | 엔터프라이즈를 넣었을 때 | 감사 로그 토큰(`read:audit_log`)으로 확인합니다. |
| 사이트 관리자의 클래식 PAT(GET /admin/tokens, GET /admin/keys) | 선택 | Enterprise Server, 엔터프라이즈를 넣었을 때 | Server 사이트 관리자 토큰 |
| 토큰 확인용 앱 Client ID·클라이언트 시크릿(찾은 토큰이 자사 OAuth 앱·GitHub App이 발급한 것인지 GitHub에 물어볼 때만) | 선택 | — | 값을 넣으면 실제로 쓸 때 확인합니다. |

#### 발급 목록 유형

**가져올 Credential 유형**에서 고릅니다. 기본으로 모두 골라져 있습니다. Enterprise Cloud의 **대상별 수집 옵션**에는 그 대상이
읽을 수 있는 유형만 보입니다(Enterprise는 Export, Organization은 조직 API가 읽는 유형).

| 유형 | 가져오는 것 | 에디션 | 읽는 곳 | 필요한 권한 |
| --- | --- | --- | --- | --- |
| Fine-grained PAT | 조직 저장소 접근이 승인된 세분화 토큰의 만료일·저장소·권한 | 모두 | 조직 API, Enterprise Export | 개인 액세스 토큰: 읽기 |
| PAT (classic, SSO 승인) | SAML SSO 조직에 승인된 Classic 토큰. 조직에 승인하지 않은 토큰은 목록에 없습니다 | Server 제외 | 조직 API, Enterprise Export | 조직 관리: 읽기 |
| OAuth app access token (SSO 승인) | 구성원이 OAuth 앱에 허용하고 조직에 승인한 토큰 | Server 제외 | 조직 API, Enterprise Export | 조직 관리: 읽기 |
| GitHub App user access token (SSO 승인) | GitHub App이 구성원 대신 쓰는 토큰 가운데 조직에 승인된 것 | Server 제외 | 조직 API, Enterprise Export | 조직 관리: 읽기 |
| User SSH key (SSO 승인) | 조직에 승인된 구성원 SSH 키의 지문과 날짜 | Server 제외 | 조직 API, Enterprise Export | 조직 관리: 읽기 |
| Deploy key | 저장소마다 등록된 배포 키와 쓰기 허용 여부 | 모두 | 조직 API | 저장소 관리: 읽기 |
| GitHub App installation | 조직에 설치된 앱과 앱이 가진 권한 | 모두 | 조직 API | 조직 관리: 읽기 |
| GitHub App Installation Records (Enterprise 목록) | Enterprise Export에 보고된 발급 주체. 개별 설치 토큰이 아닙니다 | Enterprise Cloud, GHE.com | Enterprise Export | Enterprise credentials: 읽기 |
| GitHub-Reported Federated Credential Records (Enterprise 목록) | 선택한 Enterprise 스냅샷이 보고한 연합 자격증명 | Enterprise Cloud, GHE.com | Enterprise Export | Enterprise credentials: 읽기 |
| User SSH key (구성원 공개키) | 조직 구성원의 공개키. 노출된 개인키를 사람에 연결합니다(SSO 승인 근거는 아님) | 모두 | 조직 API | 구성원: 읽기 |
| SSH signing key (구성원) | 구성원의 SSH 서명 키(SSH 인증 키와 별도) | 모두 | 조직 API | 구성원: 읽기 |

Enterprise Server는 사이트 관리자 토큰을 넣고 엔터프라이즈를 지정하면 다음 셋을 따로 수집합니다. 유형 선택에는 나오지 않습니다.

| 유형 | 가져오는 것 |
| --- | --- |
| GitHub Enterprise Server User PATs (사이트 관리자 목록) | `GET /admin/tokens`가 나열하는 모든 사용자의 PAT |
| GitHub Enterprise Server User SSH Keys (사이트 관리자 목록) | `GET /admin/keys`가 나열하는 모든 사용자의 SSH 인증 키 |
| GitHub Enterprise Server Deploy Keys (사이트 관리자 목록) | `GET /admin/keys`가 나열하는 모든 저장소의 배포 키 |

조직 관리·저장소 관리 읽기는 고른 유형과 상관없이 필요합니다. 발급 목록 수집이 조직·저장소의 Actions 토큰 정책을 늘 읽기 때문입니다.

## 연결 확인

연동 행의 상태·마지막 수집·수집 결과를 확인합니다. **지금 수집**으로 선택한 수집을 시작하고 **권한 다시 확인**으로 App 설치와 권한을 점검합니다. 모자란 필수 권한은 해당 기능을 보류하며 선택 권한이 모자라면 그 부분만 부분 수집으로 남습니다.

노출 결과는 노출 화면에서, 발급 목록은 자격증명 목록에서 봅니다. Enterprise Export는 **생성 요청 대기 → 생성 요청 중 → GitHub에서 준비 중 → 결과 수집 중 → 결과 수집 완료** 순으로 진행합니다.

## 자주 막히는 곳

| 증상 | 확인할 것 |
| --- | --- |
| App 만들기 단추가 비활성 | 조직 이름을 입력했는지, Server라면 서버 주소도 입력했는지 확인합니다. |
| 다른 조직에 만들어진 App이라는 안내 | App 소유 조직과 연결 창에 입력한 조직이 같아야 합니다. 다른 조직의 App을 대신 연결하지 않습니다. |
| 반환한 App 만들기 흐름이 없거나 만료됨 | 같은 브라우저 탭에서 다시 시작합니다. 이미 만든 App은 GitHub 조직 설정에 남아 있을 수 있습니다. |
| 연동 대상에 조직이 없음 | App을 해당 조직에 설치했는지, 설치가 중지되지 않았는지 확인하고 목록을 다시 불러옵니다. |
| 입력한 엔터프라이즈가 소유한 App이 아니라는 안내 | 엔터프라이즈 직접 입력 경로에는 그 엔터프라이즈가 소유한 App의 키를 넣습니다. |
| 설치 토큰의 읽기 권한이 거절됨 | App의 권한과 조직에서 승인한 설치 권한을 확인합니다. CreMore는 쓰기 토큰으로 다시 시도하지 않습니다. |
| Server 판이 지원되지 않음 | Server 3.17 이상인지 확인합니다. 판을 읽지 못한 경우에는 확인하지 못한 상태를 구분해 표시합니다. |

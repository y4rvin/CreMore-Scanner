# Bitbucket 연결

제품·읽기 토큰 준비 → 주소 입력 → 저장소 선택 → 연결 확인의 4단계입니다.

CreMore가 읽기 토큰 하나로 Bitbucket Cloud 워크스페이스나 회사 Bitbucket Data Center 서버의 저장소를 읽어 평문으로 적힌 자격증명을 찾습니다. 최신 커밋의 파일과 모든 브랜치·태그의 예전 커밋에 남은 파일을 읽습니다. 읽기만 하고 Bitbucket에는 아무것도 쓰지 않습니다.

## 준비할 것

| 판 | 할 일 | 어디서 |
| --- | --- | --- |
| Bitbucket Cloud | 워크스페이스 접근 토큰을 **Repository: Read**로 만듭니다(저장소 하나만이면 저장소 접근 토큰). 사용자 API 토큰을 쓰면 `read:repository:bitbucket` 범위를 고릅니다. 앱 비밀번호는 받지 않습니다(새로 만들 수 없고 없어집니다 — [Atlassian 안내](https://www.atlassian.com/blog/bitbucket/bitbucket-cloud-enters-phase-2-of-app-password-deprecation)). | 워크스페이스 › 위쪽 Settings 톱니 › Workspace settings › Security › Access tokens › Create access token, 저장소는 왼쪽 저장소 이름 옆 ⋯ › Settings › Security › Access tokens([문서](https://support.atlassian.com/bitbucket-cloud/docs/create-a-workspace-access-token/)), 개인 설정 › API 토큰([문서](https://support.atlassian.com/bitbucket-cloud/docs/using-api-tokens/)) |
| Bitbucket Data Center | 프로젝트(또는 저장소) HTTP 접근 토큰을 **읽기**로 만듭니다. | 프로젝트 설정 › HTTP 접근 토큰([문서](https://confluence.atlassian.com/bitbucketserver/http-access-tokens-939515499.html)) |
| 둘 다 | CreMore 서버에서 나갈 수 있게 합니다 — Cloud는 `api.bitbucket.org`·`bitbucket.org`(443), Data Center는 서버 주소(포트 포함). | 회사 방화벽 |

## 연결하기

1. **연동 서비스 → 연동 서비스 추가 → 콘텐츠 검사 위치 연동 → Bitbucket**에서 판을 고릅니다. Cloud는 워크스페이스 이름(`bitbucket.org/<워크스페이스>`의 이름), Data Center는 서버 주소를 브라우저 주소 그대로 적습니다(예: `bitbucket.example.com`, `git.example.com:7990/bitbucket`).
2. 토큰을 넣고 **인증 확인**, 연동 대상이 나오면 **권한 확인**을 누릅니다.
3. 검사할 저장소를 고르고 저장합니다.

## 무엇을 언제 읽나

- 처음에는 고른 저장소의 최신 커밋 파일을 모두 읽고, 그 뒤로는 push로 바뀐 파일만 읽습니다. 파일 목록과 함께 저장소 압축 파일 한 번으로 읽고, 압축 파일에 없는 파일만 하나씩 받습니다.
- 예전 커밋은 Gitea·GitHub와 같이 저장소를 git으로 한 번 받아 읽습니다(git 프로토콜 v2 — Cloud는 [2024-08부터](https://jira.atlassian.com/browse/BCLOUD-21649), Data Center는 [5.13부터](https://confluence.atlassian.com/bitbucketserver/bitbucket-server-5-13-release-notes-953131455.html)). 브랜치가 그대로면 다시 받지 않습니다.
- 노출 수준: Cloud는 공개 저장소(`is_private` 거짓)를 "공개"로, Data Center는 공개 접근을 켠 저장소·프로젝트이면서 인증 없이 열리는 것만 "공개"로 봅니다.
- Cloud의 요청 상한(저장소 API 시간당 1,000개 — [문서](https://support.atlassian.com/bitbucket-cloud/docs/api-request-limits/))을 넘지 않게 천천히 읽고, 상한에 닿으면 기다렸다 잇습니다.
- 토큰이 저장소에 쓰기(push)도 되면 권한 확인에 알립니다. 읽기만 되는 토큰으로 바꾸세요.
- 서버 주소(Data Center)는 자기 자신(loopback — hosts 파일로 자기 자신을 가리키는 이름 포함)·링크 로컬·클라우드 메타데이터로 풀리면 보내지 않습니다. 이름이 풀리지 않으면 보내지 않고 "닿지 않음"으로 보입니다. 사내(사설) 주소는 받습니다.
- 읽지 않는 것: LFS 파일의 실제 내용, 하위 모듈, 풀 리퀘스트 댓글·위키·Pipelines 변수.

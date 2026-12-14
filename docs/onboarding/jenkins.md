# Jenkins 연결

읽기 계정·토큰 준비 → 서버 주소 입력 → 작업·폴더 선택 → 연결 확인의 4단계입니다.

CreMore가 Jenkins 사용자 한 명의 API 토큰으로, 고른 작업·폴더의 빌드 로그·빌드 매개변수 값·빌드 산출물·작업 설정(`config.xml`)을 읽어 평문으로 적힌 자격증명을 찾습니다. 읽기만 하고 Jenkins에는 아무것도 쓰지 않습니다. Jenkins 자격증명 목록은 읽지 않습니다.

## 준비할 것

| 할 일 | 어디서 |
| --- | --- |
| 검사용 사용자에게 **Overall/Read**와 **Job/Read**를 줍니다. 작업 설정도 검사하려면 **Job/ExtendedRead**도 줍니다(없으면 작업 설정만 건너뜁니다 — [Jenkins 블로그](https://www.jenkins.io/blog/2020/05/25/read-only-jenkins-announcement/)). | Manage Jenkins › Security ([Jenkins 문서](https://www.jenkins.io/doc/book/security/managing-security/)) |
| 그 사용자로 로그인해 API 토큰을 만듭니다. | 오른쪽 위 이름 › Security › API Token › Add new Token, 바로가기 `<Jenkins 주소>/me/security` ([Jenkins 문서](https://www.jenkins.io/doc/book/system-administration/authenticating-scripted-clients/)) |
| CreMore 서버에서 Jenkins 주소(포트 포함)로 나갈 수 있게 합니다. | 회사 방화벽 |

## 연결하기

1. **연동 서비스 → 연동 서비스 추가 → 콘텐츠 검사 위치 연동 → Jenkins**에서 주소를 브라우저로 Jenkins를 여는 주소 그대로 적습니다(예: `ci.example.com`, `ci.example.com:8443/jenkins`). HTTPS가 없는 Jenkins만 "암호화되지 않은 연결(http://)로 읽기"를 체크합니다. 격리 설치에서는 이 칸이 없고 http 주소를 받지 않습니다 — Jenkins에 TLS를 켜고 https 주소를 넣습니다. 회사 CA로 서명한 인증서면 격리 설치의 `.env`에 `COMPANY_CA_PATH`(회사 CA 묶음 파일)를 적습니다(비우면 DB를 확인하는 `DATABASE_CA_PATH`를 씁니다).
2. Jenkins 사용자와 API 토큰을 넣고 **인증 확인**을 누릅니다. 연동 대상에 그 Jenkins가 나오면 **권한 확인**을 누릅니다. 실패하면 그 줄에 할 일이 한 줄로 나옵니다.
3. 검사할 작업이나 폴더를 고르고 저장합니다. 폴더를 고르면 그 안에 나중에 생긴 작업도 읽습니다.

## 무엇을 언제 읽나

- 서버 주소: IP로 적은 자기 자신(127.0.0.1)·링크 로컬·클라우드 메타데이터 주소는 받지 않고, 이름도 검사 때 그런 주소로 풀리면(hosts 파일로 자기 자신(loopback)을 가리키는 이름 포함) 보내지 않습니다. 이름이 풀리지 않으면 보내지 않고 "닿지 않음"으로 보입니다. 사내(사설) 주소는 받습니다.

- 처음에는 고른 작업에 남아 있는 빌드를 모두, 그 뒤로는 새 빌드만 읽습니다. 아직 도는 빌드는 끝난 뒤에 읽습니다.
- 끝난 빌드의 산출물(APK·zip·EXE·게임 빌드 등)은 크기와 상관없이 끝까지 읽습니다. Jenkins가 부분 응답(Range)을 주면 필요한 곳만 받고, 아니면 CreMore 서버의 임시 폴더에 받았다가 검사가 끝나면 바로 지웁니다(받기 전에 여유 공간을 봅니다). 작업이 지문을 남기면(`archiveArtifacts`의 `fingerprint: true` — [Jenkins 문서](https://www.jenkins.io/doc/book/using/fingerprints/)) 같은 산출물은 다시 받지 않습니다.
- 산출물 받기 권한(Run/Artifacts — [Jenkins 문서](https://www.jenkins.io/doc/book/managing/system-properties/#hudson-security-artifactspermission))이 없거나 산출물을 외부 저장소(Artifact Manager on S3 등)에 두는데 그 저장소 주소를 적지 않았으면 그 산출물은 검사 기록의 "읽지 않음"에 보입니다.
- 산출물을 Artifact Manager on S3로 S3(또는 MinIO 같은 S3 호환 저장소)에 두면, **권한 확인**이 Jenkins가 산출물을 넘기는 저장소 주소를 찾아 **산출물 저장소 주소** 칸 아래에 `+ 주소` 단추로 보입니다. 눌러서 더하면 됩니다. 찾지 못했으면(아직 산출물이 있는 빌드가 없는 등) 그 칸에 저장소 호스트를 하나 쓰고 Enter를 누릅니다(예: `my-bucket.s3.ap-northeast-2.amazonaws.com`, `minio.example.com:9000` — 경로 없이). Jenkins가 넘겨 주는 1시간짜리 임시 받기 주소로 읽고, Jenkins 토큰은 그쪽에 보내지 않습니다. 회사 방화벽에서 CreMore 서버가 그 주소로 나갈 수 있게 합니다. 이미 연결한 Jenkins는 연결 메뉴의 **수집 범위 및 인증 설정**에서 더할 수 있습니다. 주소를 나중에 더하면 다음 검사가 남아 있는 빌드를 한 번 다시 훑어, 그동안 "읽지 않음"으로 지나간 옛 빌드의 산출물도 읽습니다. 산출물 받기 권한(Run/Artifacts)을 나중에 준 경우도 같습니다 — 다음 검사가 권한이 생긴 것을 알아보고 남아 있는 빌드를 한 번 다시 훑습니다.
- Jenkins가 보존 규칙으로 지운 빌드의 노출은 그대로 남습니다. 키를 바꾼 뒤 노출을 정리하세요.
- 자격증명 상세의 노출 위치에서 **원본 열기**를 누르면 그 빌드의 로그·매개변수·산출물이나 작업 설정(`config.xml`)이 새 탭으로 열립니다. 보려면 그 작업을 읽을 수 있는 계정으로 Jenkins에 로그인해 있어야 하고, HTTPS가 없는 Jenkins는 링크를 만들지 않습니다.

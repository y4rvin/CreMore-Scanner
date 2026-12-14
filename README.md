<p align="center">
  <img src="docs/images/cremore-logo.webp" alt="CreMore" width="400">
</p>

<p align="center">
  <b>회사 서버에 설치해서 API 키와 토큰이 어디서 만들어졌고 어디로 새어 나갔는지 찾는 도구</b>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="Apache 2.0">
  <img src="https://img.shields.io/badge/Docker%20Compose-5.0%2B-2496ED?logo=docker&logoColor=white" alt="Docker Compose 5.0+">
  <img src="https://img.shields.io/badge/Helm-Kubernetes%201.29%2B-0F1689?logo=helm&logoColor=white" alt="Helm">
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/Rust-000000?logo=rust&logoColor=white" alt="Rust">
  <img src="https://img.shields.io/badge/Next.js-16-000000?logo=nextdotjs&logoColor=white" alt="Next.js 16">
  <img src="https://img.shields.io/badge/PostgreSQL-17-4169E1?logo=postgresql&logoColor=white" alt="PostgreSQL 17">
</p>

<p align="center">
  <a href="#설치">설치</a>
  &nbsp;|&nbsp;
  <a href="docs/onboarding/README.md">연동 안내</a>
  &nbsp;|&nbsp;
  <a href="https://github.com/y4rvin/CreMore-Scanner/issues">이슈</a>
</p>

## 왜 CreMore인가

키는 GitHub, AWS, Slack 같은 서비스마다 따로 만들어지고, 저장소나 문서, 메신저에 그대로 남기도 합니다.
CreMore는 세 가지를 한 화면에서 보여 줍니다.

- **어떤 키가 있나**: 연결한 서비스에서 키 목록과 만든 사람을 가져옵니다.
- **어디로 새었나**: 저장소, 문서, 메신저, 버킷에서 키를 찾고 아직 쓸 수 있는 키인지 확인합니다.
- **누가 언제 했나**: 키를 만들고 지운 기록과 CreMore에서 바꾼 기록을 남깁니다.

찾은 키의 원문은 저장하지 않습니다.

> [!WARNING]
> 콘솔과 API에는 로그인이 없습니다. 인터넷에 열지 말고 사내망에서만 쓰세요.

## 설치

Docker Compose 5.0 이상과 메모리 8GiB가 필요합니다.

### Linux

```sh
git clone https://github.com/y4rvin/CreMore-Scanner.git && cd CreMore-Scanner
sh ./install.sh
```

### macOS

Docker Desktop을 켜고 터미널에서 실행합니다. Docker Desktop의 메모리가 8GB보다 작으면 Settings > Resources에서 올립니다.

```sh
git clone https://github.com/y4rvin/CreMore-Scanner.git && cd CreMore-Scanner
sh ./install.sh
```

### Windows

Docker Desktop을 켜고 PowerShell에서 실행합니다.

```powershell
git clone https://github.com/y4rvin/CreMore-Scanner.git; cd CreMore-Scanner
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

macOS와 Windows는 평가와 개발용입니다. 운영에는 Linux 서버를 쓰세요.

설치가 끝나면 `http://127.0.0.1:3100`에서 콘솔이 열립니다.
**연동 서비스**에서 서비스를 하나 연결하고 검사를 시작하세요.

Kubernetes, 회사 DB, 폐쇄망, 백업은 [사내 설치 안내](docs/onboarding/onprem.md)에 있습니다.
설치하다 막히면 [문제 해결](docs/TROUBLESHOOTING.md)을 보세요.

## 지원하는 서비스

| 서비스 | 노출 탐지 | 키 목록 |
|---|:-:|:-:|
| GitHub | ✓ | ✓ |
| GitLab | ✓ | ✓ |
| Gitea, Forgejo, Bitbucket | ✓ | |
| Subversion | ✓ | |
| Jenkins | ✓ | |
| AWS | ✓ | ✓ |
| S3 호환 저장소 | ✓ | |
| Google Cloud | | ✓ |
| Notion, Slack, Microsoft Teams | ✓ | |
| Okta, Microsoft Entra ID | | ✓ |
| 파일 직접 올리기 | ✓ | |

서비스마다 필요한 권한은 [연동 안내](docs/onboarding/README.md)에 있습니다.

## 대시보드

<p align="center">
  <img src="docs/images/screenshots/dashboard.webp" width="880" alt="자격증명 노출 현황 화면">
  <img src="docs/images/screenshots/credentials.webp" width="880" alt="자격증명 목록 화면">
  <img src="docs/images/screenshots/detail.webp" width="880" alt="자격증명 상세 화면">
</p>

## 벤치마크

공개 데이터셋 CredData와 CredDetX test에서 다른 탐지 도구와 견준 결과입니다.

<p align="center">
  <img src="docs/images/benchmark.jpg" width="880" alt="CredData와 CredDetX test에서 잰 정밀도, 재현율, F1">
</p>

## 보안

취약점은 공개 이슈에 올리지 말고 [보안 정책](SECURITY.md)에 따라 비공개로 알려 주세요.

## 라이선스

[Apache License 2.0](LICENSE)

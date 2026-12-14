# 사내 설치

기본 흐름은 준비 확인 → 설치 → 연동 → 결과 확인의 4단계입니다. 서버 한 대에서는 Docker Compose를 사용하며,
회사 PostgreSQL이 없으면 동봉 DB를 선택할 수 있습니다.

> CreMore 콘솔과 API에는 로그인이 없습니다. 사내망 밖(인터넷)에 열지 마세요.

## 준비와 설치

전용 Linux 서버, Docker Engine과 Compose 5.0.0 이상, 서비스별 읽기 자격을 준비합니다.
Docker가 쓸 메모리는 8GiB 이상, 설치 폴더가 있는 디스크의 여유는 10GiB 이상이어야 합니다(설치 도구가 확인합니다).
Windows·맥 Docker Desktop은 평가·개발용이며 운영용 방화벽 통제를 대신하지 않습니다. 맥(Apple Silicon·Intel)에서도 터미널에서 `sh ./install.sh`를 그대로 씁니다. Docker Desktop에서는 Docker가 쓸 메모리가 Docker Desktop의 Memory limit(Settings > Resources, 기본은 PC 메모리의 절반)입니다.
`install.sh`는 Linux와 맥에서 돌고, 그 밖의 OS에서는 아무것도 바꾸지 않고 `FAIL HOST_PLATFORM_UNSUPPORTED`로 멈춥니다(Windows는 `powershell -ExecutionPolicy Bypass -File .\install.ps1`).
Windows에서는 Compose 5가 빌드에 쓰는 Buildx가 0.24.0 이상이어야 합니다. 낮으면 Dockerfile 경로를 잘못 이어 붙여 `failed to evaluate path`로 실패하므로, `install.ps1`이 빌드 전에 `FAIL BUILDX_TOO_OLD <판>`으로 멈춥니다(Linux·맥에는 이 문제가 없어 보지 않습니다).
Windows Docker Desktop은 최신으로 올리고(Settings > Software updates) Compose만 따로 받아 넣지 않습니다. `%USERPROFILE%\.docker\cli-plugins`에 따로 넣은 `docker-compose.exe`가 있으면 이름을 바꿔 Docker Desktop에 든 Compose를 쓰게 합니다.
[빠른 시작](../QUICKSTART.md)에서 설치 도구를 실행하고 **연동 서비스**에서 첫 연결을 확인합니다.

회사 DB는 전용 DB와 계정, `sslmode=verify-full`, 회사 CA를 사용합니다.
`CREMORE_DATABASE_URL`에 주소를, `secrets/POSTGRES_PASSWORD`에 비밀번호를, `secrets/PRIVATE_CA`에 회사 CA를 둡니다.
회사 DB를 고르면 설치 도구는 동봉 DB 없이 `compose.management.yml`을 사용합니다.
`COMPOSE_FILE`로 직접 구성했다면 동봉 DB가 포함되지 않았는지 확인합니다.

## DB 비밀번호

CreMore에는 기본 DB 아이디·비밀번호가 없습니다. 접속 주소에는 비밀번호를 넣지 않고, 비밀번호는 파일 하나로 둡니다.
컨테이너는 그 파일을 `/run/secrets/POSTGRES_PASSWORD`로 읽으므로 비밀번호가 환경변수·`docker inspect`에 남지 않습니다.
주소가 없거나 비밀번호가 비었거나 `CHANGE_ME` 같은 예시 값이면 서비스가 시작하지 않고 로그에 한 줄을 남깁니다.

| 로그 첫 낱말 | 뜻 | 할 일 |
| --- | --- | --- |
| `DATABASE_URL_REQUIRED` | DB 주소가 없습니다 | `CREMORE_DATABASE_URL`(격리 설치는 그 역할의 `*_DATABASE_URL`)을 적습니다 |
| `DATABASE_PASSWORD_REQUIRED` | 비밀번호 파일이 비었거나 컨테이너 사용자가 읽지 못합니다 | 파일 내용·소유자·권한을 맞춥니다. 클라이언트 인증서로 로그인하는 DB면 접속 주소에 `sslcert`·`sslkey`를 둘 다 적습니다(비밀번호 파일은 비워도 됩니다) |
| `DATABASE_PASSWORD_PLACEHOLDER` | 비밀번호가 `CHANGE_ME`·`<password>` 같은 예시 값이거나 알려진 기본값입니다 | DB 관리자가 정한 실제 비밀번호를 넣습니다 |

동봉 DB는 볼륨을 처음 만든 때의 비밀번호를 계속 씁니다. 같은 프로젝트 이름(`COMPOSE_PROJECT_NAME`, 없으면 `cremore`)으로
예전에 설치한 DB 볼륨이 남아 있으면 새 폴더에서 만든 비밀번호로는 접속하지 못하므로, 설치 도구가 볼륨을 건드리지 않고 멈춥니다.

| 설치 도구 줄 | 뜻 | 할 일 |
| --- | --- | --- |
| `FAIL DATABASE_VOLUME_EXISTS <볼륨>` | 이 폴더에 `secrets/POSTGRES_PASSWORD`가 아직 없는데 같은 이름의 DB 볼륨이 있습니다 | 예전 데이터를 쓰려면 예전 설치 폴더에서 실행하거나 그 `secrets/` 폴더를 이 폴더로 복사합니다. 새로 설치하려면 `.env`에 다른 `COMPOSE_PROJECT_NAME`(예: `cremore2`)을 적고 다시 실행합니다 |
| `FAIL DATABASE_PASSWORD_REJECTED` | 서비스를 띄웠지만 DB가 비밀번호를 거절해 api가 다시 시작을 되풀이합니다 | 동봉 DB면 `docker compose down`(볼륨은 남습니다)으로 멈춘 뒤 위와 같이 고칩니다. 회사 DB면 `secrets/POSTGRES_PASSWORD`를 그 계정의 비밀번호로 맞춥니다 |

`docker volume rm`으로 볼륨을 지우면 그 안의 데이터가 모두 사라지고 되돌릴 수 없습니다.

| 설치 | 비밀번호 파일 | 만드는 사람 |
| --- | --- | --- |
| 동봉 DB·회사 DB | `secrets/POSTGRES_PASSWORD` | 설치 도구가 무작위로 만듭니다(회사 DB면 그 계정의 비밀번호로 바꿉니다) |
| SIEM 내보내기 | `secrets/SIEM_POSTGRES_PASSWORD` | DB 관리자가 `cremore_siem`에 정한 값([SIEM](siem.md)) |
| 격리 설치 | `CREMORE_DATABASE_PASSWORD_DIR`의 `api`·`collector`·`control`·`siem`·`migration` | DB 관리자가 로그인마다 정한 값 |

격리 설치(`deploy/compose/isolated`)는 역할마다 다른 DB 로그인을 쓰고, 서비스마다 자기 역할의 파일 하나만 받습니다.
`db-privileges prepare`는 로그인을 만들 뿐 비밀번호를 정하지 않으므로 DB 관리자가 로그인마다 비밀번호를 정하고
그 값을 파일에 넣습니다. 파일은 컨테이너 사용자(65532)만 읽게 둡니다.

```bash
sudo install -d -m 0700 /etc/cremore-isolated/database
for role in api collector control siem migration; do
  read -rsp "$role database password: " pw; echo
  printf '%s\n' "$pw" | sudo tee "/etc/cremore-isolated/database/$role" >/dev/null
done; unset pw
sudo chown 65532:65532 /etc/cremore-isolated/database/*
sudo chmod 0400 /etc/cremore-isolated/database/*
```

격리 설치의 `.env`에는 `CREMORE_DATABASE_PASSWORD_DIR=/etc/cremore-isolated/database`를 적고, 다섯 `*_DATABASE_URL`은
`postgresql+psycopg://cremore_api@db.example.org:5432/cremore?sslmode=verify-full&...`처럼 비밀번호 없이 적습니다.

## 같은 서버에 두 번째 설치

평가용·운영용처럼 한 서버에 CreMore를 둘 두려면 두 번째 설치 폴더의 `.env`에 세 줄을 적고 설치 도구를 돌립니다.

```
COMPOSE_PROJECT_NAME=cremore2
CONSOLE_PORT=3200
API_PORT=18180
```

- `COMPOSE_PROJECT_NAME`: 컨테이너·볼륨·이미지 이름이 이 이름으로 시작합니다(`cremore2-python`·`cremore2-web`, `cremore2_postgres-data`). 같은 이름을 쓰면 두 번째 설치의 빌드가 첫 설치의 이미지를 덮고 DB 볼륨을 함께 씁니다.
- `CONSOLE_PORT`·`API_PORT`: 콘솔(기본 3100)과 API(기본 18080)의 루프백 포트입니다. 설치 도구는 이 설치의 API 포트로 응답을 기다립니다.
- 포트가 겹치면 설치 도구가 `FAIL PORT_IN_USE <포트>`와 그 아래에 바꿀 설정(`CONSOLE_PORT` 또는 `API_PORT`)을 알립니다.
- 두 번째 설치의 CLI는 `CREMORE_API_URL=http://127.0.0.1:18180`(또는 `API_PORT=18180`)을 정하고 씁니다.
- 설치 도구를 쓰지 않고 setup을 손으로 돌리면 `docker compose -p cremore2 -f deploy/compose/setup.yml run --rm setup`처럼 프로젝트 이름을 붙입니다(`deploy/compose/setup.yml`은 저장소 루트의 `.env`를 읽지 않습니다).

## 콘솔에 닿는 범위

로그인이 없어 콘솔·API에 닿는 사람이 곧 관리자입니다.

| 경우 | 설정 | 닿는 주소 |
| --- | --- | --- |
| 이 서버에서만 | 기본값(포트는 `CONSOLE_PORT`·`API_PORT`) | 콘솔 `http://127.0.0.1:3100`, API `http://127.0.0.1:18080` |
| 다른 PC에서도 | setup 질문에 서버 사내 IP 또는 `CREMORE_BIND_ADDRESS` | Caddy가 그 사내 주소의 HTTPS 443만 엽니다. 평문 3100·18080은 루프백에 남습니다 |
| 사내 이름·회사 인증서 | `PUBLIC_HOST`, `PUBLIC_TLS=files`, `PUBLIC_TLS_DIR` | 인증서와 같은 사내 DNS 이름. 폴더에 `fullchain.pem`·`privkey.pem`을 둡니다 |

- `0.0.0.0`·`::`는 사용할 수 없습니다.
- 443 출발지를 보안 담당자 PC·VPN·점프 호스트로 좁힙니다. 사내망 전체에 열지 않습니다.
- 설치 서버의 셸 계정·Docker 권한을 가진 사람도 루프백 관리 API에 닿습니다. 전용 서버와 제한된 운영 계정을 사용합니다.
- 회사 인증서가 없으면 기본 `PUBLIC_TLS=internal`의 Caddy 내부 CA를 사용합니다. 처음 접속 전 인증서 지문을 별도 경로로 확인하고 루트 인증서를 운영자 PC 신뢰 저장소에 설치합니다.

```bash
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./cremore-root.crt
```

루트 CA 파일을 운영체제의 신뢰할 수 있는 루트 저장소에 추가하는 절차는 회사의 인증서 관리 방식을 따릅니다.
서버의 CA 개인키는 PC로 복사하지 않습니다.

## 회사 인증 프록시

회사 기준이 사람별 인증을 요구하면 회사가 운영하는 인증 프록시를 앞에 둡니다.
그 프록시만 CreMore의 콘솔·API 포트에 닿게 제한하고 직접 접속 경로를 닫습니다.
프록시는 원래 `Host`를 전달하며 같은 이름을 `PUBLIC_HOST`에 적습니다.
직접 앞단 하나를 신뢰할 때 `CREMORE_TRUSTED_PROXY_HOPS=1`로 둡니다.
받기 경로는 알림 전용 리스너로 분리하며 관리 인증을 우회하는 전체 API 경로를 만들지 않습니다.

## 연동 권한과 호출 주소

| 용도 | 필요한 권한 | CreMore가 부르는 주소 |
| --- | --- | --- |
| 콘텐츠·목록 수집 | 연결한 서비스의 선택 범위 읽기 | [서비스별 연동 안내](README.md)의 주소 |
| 찾은 키 확인 | 그 키로 발급처가 허용하는 확인 요청 | 발급 서비스의 고정 HTTPS 주소 |
| 회사 DB | 설치 역할과 실행 역할을 분리한 DB 권한 | 회사 PostgreSQL 주소 |
| 알림·연락 | 승인한 Slack/SMTP 목적지로 발송 | 저장한 회사 SMTP·Slack API |
| SIEM | 대기열 읽기·전달 결과 쓰기 | 설정한 회사 SIEM 목적지 |

회사 TLS 검사 프록시를 쓰면 찾은 키 확인 주소와 연동 주소를 복호화 검사 예외에 둡니다.
검사 프록시는 요청의 연결 자격이나 찾은 키를 볼 수 있습니다. [네트워크 안내](../NETWORK.md)를 함께 봅니다.
Notion·Slack 외부 알림은 그 서비스가 믿는 TLS 인증서가 필요합니다. 관리 콘솔을 외부에 공개해서 해결하지 않습니다.

## Kubernetes

Helm 차트는 kind 클러스터에 동봉 DB로 설치해 검증했습니다. 회사 클러스터(CNI·인그레스·저장소·회사 DB)에서는 설치 전에 렌더 결과를 검토합니다.
기본 서비스는 ClusterIP이며 콘솔 인그레스는 꺼져 있습니다.

Helm의 `management.resources`는 초기 스케줄링 예약값입니다. api·slack-events·siem은 각각 CPU 100m/128Mi, web은 100m/256Mi, worker는 250m/1Gi를 요청합니다. 기본 관리 서비스 네 개 합계는 550m/1536Mi, SIEM을 포함하면 650m/1664Mi이며 DB·시험 훅은 포함하지 않습니다. replica를 늘리면 그만큼 더 예약합니다.
worker 실행기 하나가 수백 MiB를 쓰고 `WORKER_CONCURRENCY=0`은 CPU 수까지, 쓸 수 있는 메모리(메모리 limits가 없으면 노드의 남은 메모리)에서 1GiB를 빼고 실행기마다 768MiB로 나눈 수까지(min(4, CPU 수)보다 줄이지 않음) 실행기를 고르므로 1Gi 요청은 worker 전체 최대 사용량을 예약하거나 보장하지 않습니다. 동시 검사 수·노드 여유에 맞춰 요청값을 조정하세요. 기본 메모리 limits는 없습니다.

배포물 한 건의 원본은 기본 64 GiB, Range 없는 다운로드와 중첩 ZIP 임시 파일은 16 GiB, ZIP 항목은 25만 개·중앙 목록은 32 MiB까지 허용합니다. `ARTIFACT_MAX_INPUT_BYTES`·`ARTIFACT_MAX_SPOOL_BYTES`·`ARTIFACT_MAX_ZIP_ENTRIES`·`ARTIFACT_MAX_ZIP_DIRECTORY_BYTES`를 설치 자원에 맞춰 조정할 수 있습니다. 한도에 닿으면 검사 불완전 사유를 남깁니다.
Helm에서는 이 설정을 `management.env`에 적습니다. Compose에서는 `.env`에 적고 컨테이너를 다시 만듭니다.

먼저 NetworkPolicy를 집행하는 CNI와 PostgreSQL을 준비합니다. 차트는 외부 송신을 기본 허용하지 않습니다.
`my-values.yaml`에는 회사 DB 주소와 그 DB로 가는 `networkPolicy.databaseEgress`,
승인한 송신 프록시 또는 서비스로 가는 `networkPolicy.managementEgress`를 적습니다.
CIDR·포트·DNS 선택자는 회사 클러스터에 맞게 좁힙니다. `management.egressProxy.url`을 쓰면 그 프록시로만 나가게 합니다.

```yaml
namespaces:
  create: false
  management: cremore
management:
  databaseUrl: postgresql+psycopg://cremore@pg.corp.example:5432/cremore?sslmode=verify-full
  secretName: cremore-management
  egressProxy:
    url: http://egress.corp.example:3128
networkPolicy:
  databaseEgress:
    - to: [{ipBlock: {cidr: 192.0.2.10/32}}]
      ports: [{protocol: TCP, port: 5432}]
  managementEgress:
    - to: [{ipBlock: {cidr: 192.0.2.20/32}}]
      ports: [{protocol: TCP, port: 3128}]
```

위 주소들은 예시이며 그대로 설치하면 연결되지 않습니다. 동봉 DB를 선택하려면
`management.databaseUrl`을 비우고 `database.enabled: true`를 사용합니다. 둘을 함께 지정할 수 없습니다.
회사 CA는 `secrets/PRIVATE_CA`에 넣습니다. 설치 도구로 생성한 키를 재사용하고 이미 운영 중인 키를 덮어쓰지 않습니다.

콘솔 인그레스와 공개 수집기·알림 인그레스를 함께 열 때는 서로 다른 인그레스 컨트롤러와 네임스페이스를 사용합니다.
`management.ingress.className`은 사내 컨트롤러, `management.apiIngress.className`과
`management.hooksIngress.className`은 공개 컨트롤러로 지정합니다. `networkPolicy.ingressNamespaceSelector`와
`networkPolicy.publicIngressNamespaceSelector`도 각각 실제 컨트롤러 네임스페이스를 가리켜야 합니다.
콘솔과 공개 호스트 이름을 다르게 하고 공개 호스트마다 TLS Secret을 지정합니다. 공개 진입점에서 콘솔 호스트로
요청했을 때 관리 API가 열리지 않는지 실제 네트워크 경계에서 확인합니다.

```bash
docker compose -f deploy/compose/setup.yml run --rm --build setup
kubectl create namespace cremore
kubectl label namespace cremore pod-security.kubernetes.io/enforce=restricted
kubectl -n cremore create secret generic cremore-management \
  --from-file=FINGERPRINT_KEY=secrets/FINGERPRINT_KEY \
  --from-file=POSTGRES_PASSWORD=secrets/POSTGRES_PASSWORD \
  --from-file=SEALING_KEY=secrets/SEALING_KEY \
  --from-file=AUDIT_CHAIN_KEY=secrets/AUDIT_CHAIN_KEY \
  --from-file=PRIVATE_CA=secrets/PRIVATE_CA
sh deploy/verify-release.sh release-assets
helm lint release-assets/cremore-*.tgz -f release-assets/helm-values.release.yaml -f my-values.yaml
helm template cremore release-assets/cremore-*.tgz -n cremore -f release-assets/helm-values.release.yaml -f my-values.yaml > rendered.yaml
helm install cremore release-assets/cremore-*.tgz -n cremore -f release-assets/helm-values.release.yaml -f my-values.yaml
kubectl -n cremore port-forward svc/web 3100:3000
```

렌더 결과의 DB·Secret·송신 범위·이미지 주소를 설치 전에 검토합니다. 릴리스 파일은 `release-assets` 폴더에 둡니다. 회사에서 소스를 직접 빌드한 경우에는 위 릴리스 자산 명령 대신 로컬 `deploy/helm/cremore` 차트와 회사가 검증한 `@sha256` 이미지를 사용합니다.

**관리 네임스페이스에서 `pods/portforward`에 `create`를 가진 RBAC 주체가 곧 관리자입니다.**
이 권한은 보안 담당자에게만 줍니다. 기본 브라우저 주소는 `http://127.0.0.1:3100`입니다.
다른 PC에서 쓰려면 `management.ingress.enabled: true`, 사내 `className`,
`management.consoleHost`, `management.ingress.tlsSecretName`을 지정합니다.
인터넷에 붙은 인그레스에 배치하지 않습니다. 다른 PC의 CLI는 `CREMORE_API_URL=https://<consoleHost>`를 씁니다.
DB와 Secret은 회사의 백업·접근 정책을 적용합니다.

## 자원과 탐지 엔진

제품 Docker 이미지와 Compose는 Rust 탐지를 기본으로 선택합니다.
명시적으로 `DETECTION_SCAN_ENGINE=python`을 정한 설치는 그 설정을 사용합니다.
worker 실행기당 약 **0.9GiB**를 권장합니다. 이는 메모리 상한이나 보장치가 아닙니다.
배포물·검사 파일·동시 실행 수에 따라 추가 메모리가 필요하며 DB·API·콘솔 자원도 따로 잡습니다.
동시 worker 수를 늘리면 메모리·DB 연결·임시 파일 사용도 늘어납니다.
실제 검사 범위로 자원을 측정하세요.

## 폐쇄망과 사내 레지스트리

실제 서명된 릴리스 묶음이 게시되면 인터넷이 되는 검증용 PC에서 `SHA256SUMS`·`SHA256SUMS.bundle.json`과 모든 릴리스 파일을 함께 받고 `sh deploy/verify-release.sh <릴리스-자산-폴더>`를 실행합니다. 이 검사는 Compose·Helm 차트와 이미지 목록이 공식 main 릴리스 workflow에서 나온 그대로인지 설치 전에 확인합니다.
원래 GHCR 이미지도 main workflow identity와 GitHub OIDC issuer로 `cosign verify`를 수행합니다.
이미지 digest는 릴리스 자산 `release-images.json`에서 읽습니다. 태그 이름만 믿지 말고 digest로 확인합니다.

```bash
cosign verify 'ghcr.io/y4rvin/cremore-scanner-api@sha256:<digest>' \
  --certificate-identity-regexp '^https://github.com/y4rvin/CreMore-Scanner/\.github/workflows/release\.yml@refs/heads/main$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

worker 이미지와 web 이미지도 같은 방법으로 확인합니다.
현재 공개 서명·릴리스 설치 검증은 아직 끝나지 않았습니다.

검증한 이미지를 사내 레지스트리로 복사하고 복사 전후 digest를 확인합니다. 공식 서명 자산의 바이트를 바꾸면 설치 검증에서 거절됩니다. 사내 주소를 써야 한다면 검증한 이미지 digest로 회사용 `compose.release*.yml`·`release-images.json`·`helm-values.release.yaml`을 만들고, 바뀐 파일을 포함한 `SHA256SUMS`를 회사 OIDC 신원으로 다시 `cosign sign-blob --bundle SHA256SUMS.bundle.json SHA256SUMS` 하세요. 설치 호스트에는 그 신원의 정확한 URI를 `CREMORE_RELEASE_CERT_IDENTITY`로, 발급자를 `CREMORE_RELEASE_CERT_ISSUER`로 지정합니다. 회사용 파일도 `deploy/verify-release.sh`로 다시 검사합니다.
Caddy와 PostgreSQL도 함께 준비합니다. 이미지 전용 설치 경로는 구현되어 있고 아래 설정으로 소스 빌드 없이 실행합니다. 릴리스 모드의 빌드 금지와 필수 이미지 누락 시 중단은 자동 시험으로 확인했으며, 실제 공개 이미지로 새 서버에 설치하는 검증은 아직 완료되지 않았습니다.
릴리스 이미지는 `linux/amd64`만 있습니다. arm64(Apple Silicon 맥·arm64 Linux 서버)는 릴리스 오버레이 없이 소스 빌드(`sh ./install.sh`)로 설치합니다. arm64 Linux 서버(AWS Graviton, Ubuntu 24.04)에서 소스 빌드 새 설치와 점검을 확인했고, 맥 실기기 설치는 아직 확인하지 않았습니다.

서명한 릴리스 이미지가 준비되면 같은 설치 도구를 빌드 없이 사용할 수 있습니다.
검증한 `compose.release.yml`을 기본 Compose 파일 뒤에 두고 `SHA256SUMS`·bundle과 같은 폴더에 둡니다. 설치 호스트에 `cosign`을 준비하고 `.env`에 다음을 설정합니다.
Windows의 `COMPOSE_FILE` 구분자는 `:` 대신 `;`입니다.

```dotenv
COMPOSE_FILE=docker-compose.yml:compose.release.yml
CREMORE_SETUP_IMAGE=ghcr.io/y4rvin/cremore-scanner-worker@sha256:<release-images.json의 worker digest>
```

회사 DB를 쓰면 첫 파일은 `compose.management.yml`로 바꿉니다. 다른 오버레이를 쓴다면 릴리스 오버레이를 마지막에 둡니다.
`sh ./install.sh` 또는 `powershell -ExecutionPolicy Bypass -File .\install.ps1`(Windows)를 실행하면 setup은 지정한 worker 이미지를 받고, 서비스도 빌드 없이 시작합니다.
릴리스 모드에서 서명·체크섬·`CREMORE_SETUP_IMAGE`가 맞지 않거나 이미지를 받지 못하면 설치가 멈춥니다. 콘솔에서 올리는 배포물은 기본 64 GiB·동시 2건·수신 1시간 제한(`ARTIFACT_MAX_UPLOAD_BYTES`, `ARTIFACT_MAX_CONCURRENT_UPLOADS`, `ARTIFACT_UPLOAD_TIMEOUT_SECONDS`)이며 큰 온프레미스 빌드는 설치 자원에 맞춰 조정할 수 있습니다.
소스 설치는 릴리스 오버레이를 빼고 기존 빌드 절차를 사용합니다.
공개 이미지 게시와 실제 새 서버 설치 검증은 아직 완료되지 않았습니다.

## 백업과 복구

DB 덤프와 `secrets/`를 서로 다른 안전한 위치에 보관합니다.
봉인 키를 잃으면 연결 자격을 복호화할 수 없고, 지문 키를 잃으면 기존 지문 대조가 이어지지 않습니다.
`AUDIT_CHAIN_KEY`를 잃어도 DB에서 기존 감사 기록을 읽을 수는 있습니다.
하지만 그 키로 봉인한 옛 체인은 무결성 검사에서 `KEY_MISMATCH`로 남고, 새 키로 시작한 뒤의 기록만 검사를 통과합니다.
새 키를 만드는 것은 잃은 키의 복구가 아닙니다.

```bash
docker compose exec -T db pg_dump -U cremore -Fc -f /tmp/cremore.dump cremore
docker compose cp db:/tmp/cremore.dump ./backup.dump
docker compose -f deploy/compose/setup.yml run --rm setup cremore-setup --backup secrets-backup
```

릴리스 이미지로 설치했다면 같은 `CREMORE_SETUP_IMAGE`를 설정하고 다음 명령으로 백업합니다.

```bash
docker compose -f deploy/compose/setup.yml -f deploy/compose/setup.release.yml run --rm --pull always setup cremore-setup --backup secrets-backup
```

`--backup`은 `POSTGRES_PASSWORD`·`FINGERPRINT_KEY`·`SEALING_KEY`·`AUDIT_CHAIN_KEY`,
해당 이전 키와 `SEALING_PASSPHRASE_SALT`·`AUDIT_COLLECTOR_KEY_PREVIOUS`만 복사합니다.
회사 CA인 `PRIVATE_CA`는 이 목록 밖이므로 별도로 백업합니다.
회사 TLS 인증서·개인키(`PUBLIC_TLS_DIR`)와 Caddy 내부 CA 상태도 이 명령에 포함되지 않습니다.
필요한 인증서·키·볼륨은 회사의 별도 비밀 백업 절차로 보관합니다.

업그레이드는 쓰기 서비스를 멈춘 유지보수 시간에 진행합니다.
`python -m cremore.main_admin db-upgrade --dry-run`은 이전 계획을 확인하지만 추가형 스키마 준비는 실제로 적용될 수 있습니다.
돌아가려면 이전 DB 덤프·비밀 파일·맞는 애플리케이션 판을 함께 복원합니다.
새 서버에 복원할 때는 네트워크 노출 전에 파일 소유권·권한·CA·연결 주소·스키마와 감사 무결성을 확인합니다.

`--backup` 사본은 설치 폴더 주인의 파일(0600)입니다.
폴더 주인이 root인 설치(sudo로 만든 폴더, Docker Desktop)에서는 컨테이너가 그 파일을 읽지 못합니다.
사본을 `secrets/`로 되돌린 뒤에는 서비스를 올리기 전에 setup을 한 번 더 돌립니다.
`sh ./install.sh`도 setup부터 돌립니다.
setup은 값이 있는 키 파일을 바꾸지 않고, 주인과 권한(0600)만 컨테이너 사용자에게 맞춥니다.

```bash
docker compose -f deploy/compose/setup.yml run --rm setup
sh ./install.sh --check
```

읽지 못하는 키 파일이 남아 있으면 `install.sh --check`가 `FAIL KEY_FILE_UNREADABLE secrets/<이름>`과 `NOT_READY`를 냅니다.
api·worker는 `KEY_FILE_UNREADABLE` 한 줄을 남기고 시작하지 않습니다.

## 보존 기간

| 데이터 | 기본 보존 | 바꾸는 방법 |
| --- | --- | --- |
| SIEM 내보내기 대기열 | `0`: 나이로 지우지 않음. 전달이 끝난 이벤트는 정리 규칙 적용 | `SIEM_EVENT_RETENTION_DAYS`, 0~3650일 |
| AWS CloudTrail 사용 색인 | 90일, 사용하지 않는 색인 판은 7일 | 코드 상수 |
| 스캔 캐시 | 14일 | 코드 상수 |
| 노출 현황 8주 추이의 날짜별 조치 필요 수 | 70일 | 코드 상수 |
| Slack 실시간 검사 수신 기록 | 7일, 깨끗한 메시지 기록은 1일 | 코드 상수 |
| 발급 목록·서비스 감사 수집 기록 | 365일, 완료 시각 기준. 연결마다 마지막 완료 실행은 남김 | `CREMORE_METADATA_RETENTION_DAYS`, 30~3650일 |
| 자체 감사 기록 | 지우지 않음, 추가 전용 체인 | 자동 삭제 없음 |
| 탐지 결과 | 지우지 않음, 상태를 변경해 관리 | 연결을 삭제해도 남음 |

연결을 지우면 그 연결의 수집 기록(발급 목록·서비스 감사 이벤트)이 1시간 안에 지워집니다.
남겨야 하면 **지우기 전에** 메타데이터 수집 현황에서 실행 결과를 내보내고 DB를 백업하세요.
내보내기 API는 `GET /api/v2/coverage/runs/{run_id}/export`입니다.
탐지 결과·자체 감사 기록은 연결을 지워도 남습니다. 완전한 철수는 [철수 안내](../TEARDOWN.md)를 따릅니다.

# SIEM 설정

목적지 준비 → 전용 DB 역할 → 비밀 설정 → 실행 → 시험 이벤트 확인의 5단계입니다.
서비스 감사 기록(GitHub·AWS 등)은 SIEM으로 보내지 않고 콘솔에서만 조회합니다.

CreMore 자체 조작 기록·운영·탐지 이벤트를 회사 SIEM(보안 이벤트 통합 관리)으로 보냅니다. 따로 켜는 SIEM 내보내기 프로세스
(`cremore-siem`)가 SIEM 발신 대기열을 목적지마다 비웁니다. 목적지는 설치 전체에 한 번 정하며, 지금 있는 연동과 앞으로 더할
연동의 이벤트에 모두 적용됩니다. 목적지는 콘솔이 아니라 설치 설정의 목적지 파일(JSON)에서 정합니다.

## 할 수 있는 것

| 출력(provider) | 보내는 곳 | 인증 | 예시 파일 |
| --- | --- | --- | --- |
| `jsonl` | 프로세스 표준 출력(stdout)에 JSON 한 줄씩. 로그 수집기가 가져갑니다 | 없음 | `deploy/siem/jsonl.example.json` |
| `http_json` | 운영자가 정한 HTTPS 주소로 POST. 전용 출력이 없는 SIEM용입니다(Microsoft Sentinel 수집 API, Elasticsearch, Datadog 등) | Bearer·ApiKey 토큰, API 키 헤더, OAuth 2.0 client credentials | `http-json`, `sentinel`, `elasticsearch`, `datadog`, `ocsf`.example.json |
| `splunk_hec` | Splunk HTTP Event Collector(`/services/collector/event`) | HEC 토큰 | `splunk-hec.example.json` |
| `logscale` | Falcon LogScale 구조화 수집(`/api/v1/ingest/humio-structured`) | 수집 토큰 | `logscale.example.json` |
| `syslog_tls` | TLS 위의 syslog(기본 포트 6514). 본문은 JSON, CEF(ArcSight), LEEF 2.0(QRadar) 중 하나 | 서버 인증서 검증, 선택적 클라이언트 인증서(mTLS) | `syslog-arcsight-cef`, `syslog-qradar-leef`.example.json |
| `slack_alerts` | Slack Incoming Webhook | 웹훅 주소(환경변수) | `slack.example.json` |

- 한 파일에 목적지를 32개까지 둘 수 있습니다(`multi-destination.example.json`). 목적지마다 따로 보내고, 하나가 실패해도 나머지는
  계속 갑니다.
- 이벤트에는 알려진 코드, 내부 UUID와 허용된 사본 ID가 들어갑니다. 비밀 원문, 자격증명 재료, 위치 이름(페이지·경로), 임의 메타데이터는 넣지
  않습니다.
- 내장 출력이 없는 SIEM은 출력 패키지를 따로 만들어 더할 수 있습니다([출력 패키지 더하기](#출력-패키지-더하기)).

## 준비할 것

- CreMore 설치 설정을 바꿀 수 있는 운영자 권한(Compose 파일·환경변수, Kubernetes는 Helm 값과 Secret).
- SIEM 쪽에서 받는 주소와 토큰. 예: Splunk HEC 토큰, LogScale 수집 토큰, Sentinel용 Entra ID 앱의 클라이언트 비밀.
- SIEM 내보내기만 쓰는 DB 접속(`SIEM_DATABASE_URL`). 이 프로세스에 필요한 권한은 아래와 같습니다. 수집 자격증명·지문 키·관리자
  토큰은 받지 않습니다.

  | 테이블 | 권한 |
  | --- | --- |
  | `siem_events` | 읽기, `event_id` 열 갱신 |
  | `siem_deliveries` | 읽기·추가·갱신 |
  | `siem_destination_status` | 읽기·추가·갱신 |

  기본 설치는 제한된 역할(`cremore_siem`)을 이 명령 하나로 만들고 권한을 줍니다. 설치를 한 번 올린 뒤(표가 있어야 합니다)
  설치 폴더에서 돌리고, 마지막 줄이 `DATABASE_PRIVILEGES_READY`인지 봅니다.

  ```bash
  docker compose exec api python -m cremore.main_admin db-privileges siem
  ```

  동봉 DB는 설치 계정이 DB 관리자라 그대로 됩니다. 회사 DB는 DB 관리자 계정으로 같은 명령을 돌립니다(아래처럼 관리자 주소와
  비밀번호를 그 한 번에만 넘깁니다. 표가 `public`이 아닌 스키마에 있으면 `--schema <스키마>`를 더합니다). Kubernetes는
  `kubectl -n cremore exec deploy/api -- python -m cremore.main_admin db-privileges siem`입니다.

  ```bash
  read -rsp "DB admin password: " POSTGRES_PASSWORD; echo; export POSTGRES_PASSWORD
  docker compose -f compose.management.yml run --rm --no-deps -e POSTGRES_PASSWORD \
    -e DATABASE_URL='postgresql+psycopg://<관리자>@<DB 주소>:5432/cremore?sslmode=verify-full&sslrootcert=/run/secrets/PRIVATE_CA' \
    api python -m cremore.main_admin db-privileges siem
  unset POSTGRES_PASSWORD
  ```

  격리 설치는 `db-privileges prepare`·`grant`가 다른 역할과 함께 `cremore_siem`을 만들므로 이 명령을 쓰지 않습니다
  (거꾸로 기본 설치 DB에 `prepare`를 돌리면 `DATABASE_SHARED_INSTALLATION`으로 아무것도 바꾸지 않고 멈춥니다).
  이 명령은 비밀번호를 정하지 않으므로 로그인 방법은 DB 관리자가 정합니다.
  동봉 DB면 `docker compose exec db psql -U cremore -d cremore`(Kubernetes는 `kubectl -n cremore exec -it db-0 -- psql -U cremore -d cremore`)에서
  `\password cremore_siem`으로 정합니다(화면에 보이지 않게 두 번 묻습니다). 접속 주소에는 비밀번호를 넣지 않습니다:
  `postgresql+psycopg://cremore_siem@db:5432/cremore`. 비밀번호는 아래처럼 파일 하나로 둡니다. 비었거나 `CHANGE_ME` 같은
  예시 값이면 내보내기가 `DATABASE_PASSWORD_REQUIRED`·`DATABASE_PASSWORD_PLACEHOLDER` 한 줄을 남기고 시작하지 않습니다.
- 네트워크: HTTPS 출력과 그 OAuth 토큰 요청, `slack_alerts`는 회사 프록시(`HTTPS_PROXY`·`NO_PROXY`)를 따릅니다. `syslog_tls`는
  프록시를 거치지 않고 직접 TCP로 연결합니다. 사내 SIEM 주소는 `NO_PROXY`에 넣습니다([회사 네트워크](../NETWORK.md)).
- 회사 CA로 낸 목적지 인증서와 `sslmode=verify-full`인 회사 PostgreSQL은 회사 CA(Compose `secrets/PRIVATE_CA`, Kubernetes는 관리 Secret의
  `PRIVATE_CA`)로 믿습니다. 다른 CA면 그 목적지의 `ca_file`에 CA 파일을 줍니다.

## 설정하기

### Docker Compose

1. `deploy/siem/`에서 목적지에 맞는 예시 파일을 복사해 목적지 파일을 만듭니다. 값은 아래 [설정 값](#설정-값)을 보고 바꿉니다.
   토큰은 파일에 적지 않고 환경변수 이름(`token_env` 등)만 적습니다.
2. 토큰을 `.env`에 넣습니다. Compose의 SIEM 구성(`deploy/compose/siem/compose.yml`)은 다음 이름만
   컨테이너에 넘깁니다: `SIEM_HTTP_TOKEN`, `SPLUNK_HEC_TOKEN`, `LOGSCALE_INGEST_TOKEN`, `SENTINEL_CLIENT_SECRET`,
   `ELASTIC_API_KEY`, `DD_API_KEY`, `OCSF_GATEWAY_TOKEN`, `SLACK_ALERT_WEBHOOK_URL`. 다른 이름을 쓰면 그 서비스의 environment에
   더합니다.
3. 같은 파일에 `SIEM_DATABASE_URL`(SIEM 전용 DB 접속, 비밀번호 없이)과 `SIEM_CONFIG_PATH`(목적지 파일의 호스트 절대 경로)를 넣습니다.
   `syslog_tls`의 인증서 파일은 `SIEM_TLS_DIR`(기본 `deploy/compose/siem/tls`)에 두면 컨테이너의 `/etc/cremore-siem`에 붙습니다.
   `cremore_siem`의 비밀번호는 `secrets/SIEM_POSTGRES_PASSWORD`에 한 줄로 둡니다(화면·셸 기록에 남기지 않게 넣고, 다른 키 파일처럼
   컨테이너 사용자만 읽게 합니다). 컨테이너에는 이 파일만 `/run/secrets/POSTGRES_PASSWORD`로 붙습니다.

   ```bash
   read -rsp "cremore_siem password: " pw; echo; printf '%s\n' "$pw" > secrets/SIEM_POSTGRES_PASSWORD; unset pw
   chmod 0600 secrets/SIEM_POSTGRES_PASSWORD
   ```

   Linux에서 `CREMORE_UID`를 정했으면 그 사용자에게 줍니다(`sudo chown <CREMORE_UID>:<CREMORE_GID> secrets/SIEM_POSTGRES_PASSWORD`).
   setup을 다시 돌리면 이 파일이 비었거나 예시 값인지 점검합니다. setup의 키 백업(`--backup`)에는 들어가지 않습니다 —
   잃으면 DB 관리자가 `\password cremore_siem`으로 다시 정합니다.
4. SIEM 구성을 더해 올립니다.

   ```bash
   docker compose -f docker-compose.yml -f deploy/compose/siem/compose.yml up -d
   ```

   회사 DB 설치(동봉 DB 없음)는 첫 파일을 `compose.management.yml`로 바꿉니다. 팀 설치는 [README 3-2](../../README.md)의
   공개 구성 명령에서 `-f` 목록 끝(`up` 앞)에 `-f deploy/compose/siem/compose.yml`을 더합니다. 내보내기는 멈추면 스스로 다시
   시작합니다(DB가 늦게 뜨면 몇 번 다시 시작한 뒤 붙습니다).
5. 콘솔의 **운영 상태** → **SIEM 전송**에서 목적지가 보이면 **테스트 이벤트 보내기**를 누릅니다. 아래
   [설정 확인](#설정-확인)을 봅니다.

### Kubernetes(Helm)

1. 목적지 파일(위 1번과 같은 JSON)을 값 `siem.destinations`에 그대로 적습니다. 토큰은 이름만 적습니다.
2. 관리 네임스페이스에 Secret(이름 `siem.secretName`, 기본 `cremore-siem`)을 만듭니다. 키는 `SIEM_DATABASE_URL`(비밀번호 없이)과
   목적지 토큰 이름(예 `SPLUNK_HEC_TOKEN`)이고 키마다 같은 이름의 환경변수가 됩니다. `cremore_siem`의 비밀번호는 환경변수가 되지 않게
   다른 Secret(이름 `siem.databasePasswordSecretName`, 기본 `cremore-siem-database`)의 키 `POSTGRES_PASSWORD`에 넣습니다 — Pod에는
   `/run/secrets/POSTGRES_PASSWORD` 파일로만 붙습니다. 값은 파일로 넣어 셸 기록에 남기지 않고, 파일 끝에 줄바꿈을 넣지 않습니다.

   ```bash
   kubectl -n cremore create secret generic cremore-siem \
     --from-file=SIEM_DATABASE_URL=./siem-database-url --from-file=SPLUNK_HEC_TOKEN=./splunk-hec-token
   kubectl -n cremore create secret generic cremore-siem-database --from-file=POSTGRES_PASSWORD=./siem-database-password
   ```

3. `syslog_tls`의 인증서 파일은 Secret 하나에 넣고 그 이름을 `siem.tlsSecretName`에 적으면 `/etc/cremore-siem`에 붙습니다.
4. 목적지로 가는 길을 `networkPolicy.siemEgress`에 적습니다(목적지 대역, 회사 송신 프록시를 쓰면 그 프록시). 회사 PostgreSQL이면
   `networkPolicy.databaseEgress`를 함께 씁니다. 동봉 DB(`database.enabled`)는 SIEM 내보내기를 받아들입니다. 회사 송신 프록시
   (`management.egressProxy`)와 회사 CA는 관리 구역과 같게 받습니다.
5. `siem.enabled: true`로 `helm upgrade`합니다. Pod `siem`은 생존 신호가 3분 넘게 멈추면 다시 시작합니다.

### 콘솔에서 가는 길

연동 서비스 → 기타 설정 → **SIEM 전송**을 누르면 **운영 상태 현황**의 **SIEM 전송** 카드로 갑니다(관리자).
콘솔에서는 목적지를 바꾸지 않고, 전송 상태를 보고 시험하고 보류한 전송을 다시 보냅니다.

## 설정 값

### 목적지 파일

파일은 128 KiB까지입니다. 형식이 틀리거나 모르는 키가 있으면 내보내기가 시작하지 않습니다.

| 키 | 기본 | 범위 | 설명 |
| --- | --- | --- | --- |
| `schema_version` | 1 | 1만 | 파일 형식 판 |
| `destinations` | 없음 | 1~32개 | 목적지 목록 |
| `allow_plugins` | `[]` | 32개까지 | 켜 둘 외부 출력 패키지 ID. 목적지가 쓰는 provider만 적습니다 |
| `poll_seconds` | 5 | 0.2~3600 | 대기열을 다시 보는 간격(초) |
| `batch_size` | 100 | 1~1000 | 목적지마다 한 회차에 보내는 최대 이벤트 수 |
| `max_attempts` | 0 | 0~1000 | 0이면 계속 다시 보냅니다. 양수면 그만큼 실패한 이벤트를 보류합니다 |

목적지 하나:

| 키 | 설명 |
| --- | --- |
| `id` | 목적지 ID. 소문자로 시작하고 소문자·숫자·`-`·`_`, 64자까지. 상태 화면에 이 이름이 보입니다 |
| `provider` | 출력 이름(`jsonl`, `http_json`, `splunk_hec`, `logscale`, `syslog_tls`, `slack_alerts`, 또는 외부 패키지 ID) |
| `options` | 출력별 옵션(아래 표) |
| `format` | `native`(기본, CreMore 스키마 v1) 또는 `ocsf`(OCSF 1.3.0). `ocsf`는 CEF·LEEF와 함께 쓰지 못합니다 |

### 출력별 옵션

| 출력 | 옵션 |
| --- | --- |
| `jsonl` | 없음 |
| `http_json` | `endpoint`(https, 계정·쿼리·조각 없음), `token_env`, `authorization_scheme`(`Bearer` 기본 또는 `ApiKey`), `api_key_header`(`name`, `value_env`), `headers`(헤더 이름 → `value_env`, 8개까지), `oauth`(`token_url`, `client_id`, `client_secret_env`, `scope`, `audience`, `auth_method`), `body`(`object` 기본 또는 `array`), `query`(고정 매개변수 8개까지), `conflict_is_duplicate`, `timeout_seconds`(30초 이하, 기본 10), `ca_file` |
| `splunk_hec` | `endpoint`(경로는 `/services/collector/event`), `token_env`(필수), `timeout_seconds`, `ca_file` |
| `logscale` | `endpoint`(경로는 `/api/v1/ingest/humio-structured`), `token_env`(필수), `timeout_seconds`, `ca_file` |
| `syslog_tls` | `host`, `port`(기본 6514), `ca_file`, `cert_file`, `key_file`, `server_name`, `message_format`(`json` 기본, `cef`, `leef`), `framing`(`octet-counting` 기본 또는 `lf`), `facility`(기본 10), `app_name`(기본 `cremore`), `hostname`, `timeout_seconds` |
| `slack_alerts` | `webhook_url_env`, `dashboard_base_url`, `timeout_seconds` |

- 인증은 `token_env`, `api_key_header`, `oauth` 중 하나만 씁니다.
- `http_json`의 `endpoint` 경로에 `{event_id}`를 넣으면 다시 보낸 이벤트가 같은 문서에 닿습니다(Elasticsearch `_create/{event_id}`).
  이때 `conflict_is_duplicate: true`면 409를 이미 받은 것으로 봅니다.
- HTTPS 출력은 리디렉션을 따르지 않습니다. `syslog_tls`는 늘 TLS 1.2 이상으로 인증서를 검증합니다.

### 환경변수

| 이름 | 쓰는 곳 | 설명 |
| --- | --- | --- |
| `SIEM_DATABASE_URL` | `cremore-siem` | SIEM 전용 DB 접속(비밀번호 없이). 없으면 `DATABASE_URL_REQUIRED`로 시작하지 않습니다 |
| `/run/secrets/POSTGRES_PASSWORD`(파일) | `cremore-siem` | SIEM 역할 비밀번호. Compose는 `secrets/SIEM_POSTGRES_PASSWORD`, Helm은 `siem.databasePasswordSecretName` Secret에서 붙습니다 |
| `SIEM_HEARTBEAT_FILE` | `cremore-siem` | 회차마다 갱신하는 생존 신호 파일(기본 `/tmp/cremore-siem.heartbeat`) |
| `SIEM_CONFIG_PATH` | Compose | 목적지 파일의 호스트 절대 경로 |
| `SIEM_TLS_DIR` | Compose | syslog 인증서 폴더 |
| `SIEM_EVENT_RETENTION_DAYS` | API·worker | 전달을 마친 이벤트를 남기는 일수. 0(기본)이면 탐지·연결 이벤트는 지우지 않습니다. 생존 신호·시험 이벤트는 모든 목적지가 받은 뒤 일주일이면 지웁니다 |
| `token_env` 등이 가리키는 이름 | `cremore-siem` | 목적지 토큰 |

## 이벤트 형식

`native` 이벤트는 모두 같은 머리 필드를 가집니다.

| 필드 | 뜻 |
| --- | --- |
| `schema_version` | 이벤트 스키마 판. 지금은 1 |
| `event_id` | 이벤트 UUID. 다시 보내도 같은 값입니다. SIEM에서 중복을 거를 때 씁니다 |
| `event_type` | 아래 표의 이벤트 종류 |
| `occurred_at` | 발생 시각(UTC) |
| `product` | `CreMore` |
| `installation_id` | 보낸 설치의 무작위 UUID. SIEM 하나에 설치 여럿이 보낼 때 거릅니다 |

| 분류 | event_type | 언제 |
| --- | --- | --- |
| finding | `finding.created` | 새 탐지 결과 |
| finding | `finding.location_added` | 기존 자격증명을 새 위치에서 발견 |
| finding | `finding.reappeared` | 제거를 확인한 뒤 다시 나타남 |
| finding | `finding.updated` | 탐지 결과의 상태·심각도 변경. `change`가 까닭이다: `WORKFLOW` 처리 상태, `VERIFICATION` 확인 결과, `ROLLUP` 노출 관측·사용자 규칙의 심각도 변경, `RESCORE` 저장된 근거로 다시 매긴 등급(위험 정책 판·회사 위험도 기준 변경 — Slack·웹훅 알림은 보내지 않는다) |
| finding | `finding.forwarded` | Credential 상세의 **웹훅 이벤트 보내기**로 지금 상태를 보냄 |
| connection | `connection.auth_expiring`, `connection.auth_failed`, `connection.auth_recovered` | 연결 인증의 만료 임박·실패·회복 |
| collection | `collection.failed`, `collection.stale`, `collection.recovered` | 수집 실패·오래됨·회복 |
| audit | `audit.action` | CreMore 안의 관리 변경·고정 수행자 operator·통로·출발 주소 |
| audit | `audit.chain_anchor` | 감사 기록 해시 체인의 머리와 검증 결과(한 시간마다) |
| platform | `platform.heartbeat` | worker 생존 신호(5분마다). 끊기면 SIEM에서 경보를 겁니다 |
| siem | `siem.test` | 콘솔의 **테스트 이벤트 보내기** |
| siem | `siem.delivery_backlog`, `siem.delivery_recovered` | 다른 목적지가 밀리거나 따라잡음 |

- `audit.action` 이벤트의 `audit.action` 칸(행동 이름)은 CreMore가 정한 행동 이름 그대로입니다. 대문자 코드(예: `RISK_REEVALUATED`)와 소문자·점 이름(예: `risk_criteria.changed`, `keys.fingerprint.done`)이 있고, 모양이 맞지 않으면 `UNKNOWN`입니다.
- `format: "ocsf"`: 탐지 결과은 OCSF Detection Finding(2004), `audit.action`은 API Activity(6003)로
  바꿉니다. 맞는 클래스가 없는 이벤트(연결·수집·생존 신호·전달)는 `native` 그대로 보냅니다.
- Splunk HEC는 `source`를 `cremore`, `sourcetype`을 `cremore:<분류>`(예: `cremore:finding`)로 보냅니다. LogScale은 태그
  `source=cremore`, `family=<분류>`를 붙입니다.

## 전달 상태와 재시도

- 한 이벤트는 목적지마다 따로 전달합니다. 적어도 한 번 보내므로 같은 `event_id`가 두 번 갈 수 있습니다.
- 실패하면 그 목적지는 이번 회차를 멈추고 기다린 뒤 다시 보냅니다. 기다리는 시간은 5초에서 시작해 시도마다 두 배로 늘고
  2,560초(약 43분)에서 더 늘지 않습니다. 목적지가 알려 준 재시도 시간이 더 길면 그만큼(최대 하루) 기다립니다.
- `max_attempts`가 양수면 그만큼 실패한 이벤트를 **보류**합니다. 보류한 것은 **SIEM 전송** 카드의 **보류 N건 다시 보내기**를 눌러야
  다시 보냅니다. 0이면 보류하지 않고 계속 다시 보내므로 SIEM 장애가 끝나면 저절로 따라잡습니다.
- 실패 코드는 정해진 목록의 코드만 남기고, 목적지 응답·주소·토큰은 남기지 않습니다.
- 이벤트와 전달 상태는 DB 표 `siem_events`, `siem_deliveries`,
  `siem_destination_status`에 있습니다. CreMore 자체 Slack 탐지 알림도 같은 대기열을
  `cremore.slack-alerts` 목적지로 쓰지만 SIEM 상태에는 나오지 않습니다.

## 설정 확인

1. **운영 상태**의 **SIEM 전송** 타일과 카드를 엽니다. 목적지마다 한 줄이 보입니다.

   | 칸 | 뜻 |
   | --- | --- |
   | 상태 | 정상, 밀림(보류가 있거나, 5번 이상 잇달아 실패했거나, 15분 넘게 기다린 이벤트가 있음), 응답 없음(내보내기가 2분 넘게 보고하지 않음) |
   | 대기 | 아직 보내지 않은 수와 가장 오래된 것 |
   | 보류 | 재시도를 멈춘 수 |
   | 마지막 성공 | 마지막으로 보낸 시각 |
   | 연속 실패 | 연속 실패 횟수와 마지막 실패 이유 |

2. **테스트 이벤트 보내기**를 누릅니다. 위쪽에 목적지마다 전달됨·보류·대기가 표시됩니다. 내보내기가 1분 안에 가져가지 않으면
   "exporter가 가져가지 않았습니다"가 나옵니다.
3. SIEM에서 `event_type`이 `siem.test`인 이벤트를 찾습니다.
4. 컨테이너 로그에는 회차마다 `SIEM_BATCH delivered=… failed=… lease_lost=… held=…`가 남습니다.
5. 설치된 출력 이름은 `cremore-siem --list-sinks`로 봅니다. `--once`는 목적지마다 한 묶음만 보내고 끝냅니다.

## 출력 패키지 더하기

내장 출력이 없는 SIEM은 Python 패키지로 출력을 만들어 더합니다. 계약은
[`cremore/engine/siem/sink_contract_model.py`](../../cremore/engine/siem/sink_contract_model.py), 찾고 불러오는 규칙은
[`cremore/engine/siem/sink_registry_engine.py`](../../cremore/engine/siem/sink_registry_engine.py)에 있습니다.

1. 패키지가 `SinkProvider(id=..., build=...)`를 내놓습니다. `id`는 목적지 ID와 같은 규칙이고 내장 출력 이름과 겹치면 안 됩니다.
   `api_version`은 1, `event_schema_versions`에는 1이 있어야 합니다.
2. `build(options)`는 `send(event)`와 `close()`가 있는 객체를 돌려줍니다. `send`는 받아들여지면 그냥 돌아오고, 실패하면
   `DeliveryError(code, retry_after_seconds=...)`를 던집니다. 같은 이벤트를 다시 보내도 `event_id`는 같습니다.
3. entry point 그룹 `cremore.siem_sinks`에 이름을 `id`로 등록합니다.

   ```toml
   [project.entry-points."cremore.siem_sinks"]
   acme_sink = "acme_cremore_sink:PROVIDER"
   ```

4. `cremore-siem`이 도는 이미지에 패키지를 설치하고, 목적지 파일의 `allow_plugins`에 `id`를 적습니다
   (예: `deploy/siem/team-jsonl.example.json`). 적지 않은 외부 출력은 불러오지 않습니다.

- 패키지 코드는 내보내기 프로세스 안에서 그대로 실행되며 그 프로세스의 환경변수(토큰)를 볼 수 있습니다. 격리 장치가 아니므로
  믿을 수 있는 패키지만 설치합니다.
- 출력이 던진 코드가 정해진 목록에 없으면 전달 상태에는 `DELIVERY_FAILED`로 남습니다.

## 자주 막히는 곳

| 증상 | 원인 | 할 일 |
| --- | --- | --- |
| `db-privileges siem`이 `DATABASE_PRIVILEGES_FAILED DATABASE_GRANT_SCHEMA_MISMATCH` | 그 스키마에 SIEM 표가 없습니다(설치를 아직 올리지 않았거나 표가 다른 스키마에 있습니다) | 설치를 한 번 올린 뒤 다시 돌리거나 `--schema`로 표가 있는 스키마를 줍니다 |
| `db-privileges siem`이 `DATABASE_ROLE_PRIVILEGED`·`DATABASE_ROLE_MEMBERSHIP_FORBIDDEN`·`DATABASE_OBJECT_OWNERSHIP_FORBIDDEN` | 이미 있는 `cremore_siem`(또는 `--siem-role`로 준 로그인)이 특권·다른 역할 소속·표 소유를 가졌습니다. 설치 계정은 쓸 수 없습니다 | SIEM 전용의 특권 없는 로그인을 씁니다 |
| `db-privileges siem`이 코드 없이 `DATABASE_PRIVILEGES_FAILED` | DB에 붙지 못했거나 그 계정에 역할을 만들 권한이 없습니다 | DB 관리자 계정으로 돌립니다(회사 DB는 위 명령) |
| SIEM 전송 카드가 비어 있고 "설치 공통 SIEM 목적지 파일로 cremore-siem을 실행하면…" | 내보내기가 한 번도 돌지 않았습니다 | SIEM 구성을 더해 올렸는지, 컨테이너가 도는지 확인합니다 |
| 내보내기 컨테이너가 재시작을 반복하고 로그에 `SIEM_EXPORTER_FAILED` | 목적지 파일 형식, `SIEM_DATABASE_URL`, `token_env`가 가리키는 환경변수가 없거나 틀렸습니다 | 파일을 예시와 비교하고, 환경변수가 컨테이너에 넘어가는지 확인합니다 |
| Compose가 "set a restricted SIEM database connection" 등으로 멈춤 | `SIEM_DATABASE_URL`이나 `SIEM_CONFIG_PATH`가 비었습니다 | 두 값을 채웁니다 |
| Compose가 `secrets/SIEM_POSTGRES_PASSWORD`를 찾지 못한다며 멈추거나, 그 자리에 빈 폴더가 생기고 내보내기가 `DATABASE_PASSWORD_REQUIRED`로 멈춤 | SIEM 역할 비밀번호 파일이 없습니다(Docker 판에 따라 없는 파일 자리에 빈 폴더를 만들어 붙입니다) | 생긴 빈 폴더를 지우고 위 3번처럼 `secrets/SIEM_POSTGRES_PASSWORD`를 만듭니다 |
| 내보내기 로그 한 줄 `DATABASE_PASSWORD_REQUIRED` 또는 `DATABASE_PASSWORD_PLACEHOLDER` | 비밀번호 파일이 비었거나 컨테이너 사용자가 읽지 못하거나, `CHANGE_ME` 같은 예시 값입니다(주소에 넣은 비밀번호도 같게 봅니다) | DB 관리자가 정한 비밀번호를 파일에 넣고 소유자·권한(0600)을 맞춘 뒤 다시 올립니다. 클라이언트 인증서로 로그인하는 역할이면 `SIEM_DATABASE_URL`에 `sslcert`·`sslkey`를 둘 다 적고 파일은 비워 둡니다 |
| 상태가 "응답 없음" | 내보내기가 2분 넘게 상태를 쓰지 않았습니다 | 프로세스와 DB 연결을 확인합니다 |
| 연속 실패 "목적지가 인증을 거절함" | 토큰이 틀렸거나 만료됐습니다(401·403) | 토큰을 바꿉니다 |
| 연속 실패 "목적지가 오류 상태로 응답함" | 주소나 경로가 틀렸거나 목적지가 거절했습니다 | `endpoint`와 SIEM 쪽 수집 설정을 확인합니다 |
| 연속 실패 "Splunk HEC가 이벤트를 거절함" | HEC가 응답 코드 0을 주지 않았습니다 | HEC 토큰의 인덱스·설정을 확인합니다 |
| 연속 실패 "HTTP 전송 실패" | 연결·TLS·프록시 문제입니다 | `HTTPS_PROXY`·`NO_PROXY`, `ca_file`, 방화벽을 확인합니다 |
| 연속 실패 "목적지 로그인 토큰을 받지 못함" | OAuth 토큰 요청이 실패했습니다 | `token_url`·`client_id`·클라이언트 비밀·`scope`를 확인합니다 |
| 연속 실패 "syslog 서버에 연결하지 못함" / "syslog TLS 연결 실패" | 주소·포트가 틀렸거나 TLS 인증서가 맞지 않습니다 | `host`·`port`·`ca_file`·`server_name`을 확인합니다. syslog는 프록시를 쓰지 않습니다 |
| 상태가 "밀림" | 목적지가 느리거나 실패가 이어집니다 | 연속 실패 이유를 고칩니다. 원인이 풀리면 순서대로 따라잡습니다 |
| 보류 수가 늘어남 | `max_attempts`에 닿았습니다 | 원인을 고친 뒤 **보류 N건 다시 보내기**를 누릅니다 |

## 끄기와 해제

- Compose는 SIEM 구성(`-f deploy/compose/siem/compose.yml`)을 빼고 다시 올리고, 남은 `siem` 컨테이너를 내립니다.
  `siem.enabled`를 `false`로 둡니다.
- 목적지 하나만 빼려면 목적지 파일에서 지우고 내보내기를 다시 시작합니다. 오래 갱신되지 않은 목적지는 지운 것으로 보고, 보관
  정리가 그 목적지를 기다리지 않습니다.
- SIEM 쪽에서 CreMore에 준 토큰(HEC 토큰, API 키 등)을 폐기합니다. 설치 전체를 걷어낼 때는 [철수](../TEARDOWN.md) 순서를
  따릅니다. 감사 기록은 SIEM에도 남아 있습니다.

# 문제 해결

| 증상 | 할 일 |
| --- | --- |
| 서비스가 `DATABASE_`로 시작하는 한 줄을 남기고 다시 시작함 | [DB 비밀번호](onboarding/onprem.md#db-비밀번호) 안내대로 DB 주소와 비밀번호 파일을 맞춥니다. 클라이언트 인증서로 로그인하는 회사 DB는 주소에 `sslcert`와 `sslkey`를 둘 다 적으면 비밀번호 파일을 비워도 됩니다. |
| `install.sh --check`가 `FAIL` | 그 줄의 코드와 함께 나온 고칠 방법을 따릅니다. 메모리, 디스크, 포트, DB TLS, 허용 주소 같은 것을 봅니다. |
| 설치가 `FAIL DATABASE_VOLUME_EXISTS` 또는 `FAIL DATABASE_PASSWORD_REJECTED` | 같은 프로젝트 이름으로 예전에 설치한 DB 볼륨이 예전 비밀번호를 쓰고 있습니다. 예전 설치 폴더에서 실행하거나 그 `secrets/`를 복사합니다. 새로 설치하려면 `.env`에 다른 `COMPOSE_PROJECT_NAME`을 적습니다. 볼륨을 지우면 데이터가 사라집니다. |
| 설치가 `FAIL PORT_IN_USE <포트>` | 바로 아래 줄이 말하는 설정(`CONSOLE_PORT` 또는 `API_PORT`)을 `.env`에서 빈 포트로 바꿉니다. 같은 서버에 두 번째로 설치하는 것이면 `COMPOSE_PROJECT_NAME`도 다른 이름으로 적습니다([같은 서버에 두 번째 설치](onboarding/onprem.md#같은-서버에-두-번째-설치)). |
| Windows 설치가 `FAIL BUILDX_TOO_OLD` | Docker Desktop을 최신으로 올립니다(Settings > Software updates). `%USERPROFILE%\.docker\cli-plugins\docker-compose.exe`를 따로 받아 넣었다면 이름을 바꿔 Docker Desktop에 든 Compose를 쓰게 합니다. |
| 사내 주소로 열었을 때 인증서 경고 | 회사 인증서를 쓰거나, 내부 CA 루트를 운영자 PC에 신뢰시킵니다. 루트는 `docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./cremore-root.crt`로 꺼냅니다. 경고를 무시한 채 운영하지 않습니다. |
| 사내 이름으로 열었더니 빈 화면 | HTTPS 앞단은 `PUBLIC_HOST`(비우면 사내 IP) 이름으로 온 요청만 콘솔로 넘깁니다. 주소창의 이름, `PUBLIC_HOST`, 인증서 이름을 맞춥니다. |
| 연결 확인이 "닿지 않습니다" 또는 인증서 오류 | 그 서비스로 나가는 방화벽, 프록시, 회사 CA(`secrets/PRIVATE_CA`)를 확인합니다([네트워크](NETWORK.md)). |
| AWS 서버 신원이 "임시 자격을 새로 받지 못했습니다" | 송신 프록시에서 `rolesanywhere.<지역>`, `sts.<지역>`, `iam.amazonaws.com`을 열고 **AWS 신원 다시 확인**을 누릅니다. 지역은 트러스트 앵커 지역과 설치의 `AWS_REGION`입니다. |

#!/bin/sh
# Host checks and the existing Compose setup path.
set -u
cd "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)" || exit 1
mode=${1:-}
case "$mode" in ''|--check|--net-check) ;; *) echo 'FAIL CONFIG_ENV_INVALID'; echo NOT_READY; exit 1 ;; esac
[ "$#" -le 1 ] || { echo 'FAIL CONFIG_ENV_INVALID'; echo NOT_READY; exit 1; }
ready=1
report() { printf '%s %s%s\n' "$1" "$2" "${3:+ $3}"; [ "$1" != FAIL ] || ready=0; }
stop() { report FAIL "$1"; echo NOT_READY; exit 1; }
# Linux 서버와 맥(Docker Desktop for Mac). Windows는 install.ps1
platform=$(uname -s)
[ "$mode" = --net-check ] || case "$platform" in Linux|Darwin) ;; *) stop HOST_PLATFORM_UNSUPPORTED ;; esac
[ ! -L .env ] && { [ ! -e .env ] || [ -f .env ]; } || stop CONFIG_ENV_INVALID

# Parse only scalar settings. Never source/eval .env, which can contain shell syntax.
setting() {
    value=$(env | sed -n "s/^$1=//p")
    if [ -z "$value" ] && [ -f .env ]; then
        value=$(awk -v key="$1" '$0 ~ "^[[:space:]]*" key "=" {v=$0; sub(/^[^=]*=/,"",v); sub(/\r$/,"",v)} END {print v}' .env)
        value=$(printf '%s' "$value" | sed "s/^[[:space:]]*//;s/[[:space:]]*$//;s/^\"\(.*\)\"$/\1/;s/^'\(.*\)'$/\1/")
    fi
    printf '%s' "${value:-$2}"
}
# --net-check: 이 서버의 CreMore 컨테이너가 망 표(docs/NETWORK.md 방화벽 표)대로 닿고 안 닿는지 본다. 컨테이너 망 이름공간에
# 작은 이미지(NET_CHECK_IMAGE, 기본 alpine)를 붙여 TCP 연결만 해 본다(데이터를 보내지 않는다). 이 서버에 없는 서비스는 건너뛴다.
# DB 주소는 .env의 CREMORE_DATABASE_URL에서 읽는다. 인터넷은 공인 주소 하나(NET_CHECK_INTERNET).
if [ "$mode" = --net-check ]; then
    project=$(setting COMPOSE_PROJECT_NAME cremore)
    # 판과 digest로 고정한 이미지. 권한을 모두 떼고 읽기 전용으로 TCP 연결만 한다
    image=$(setting NET_CHECK_IMAGE alpine:3.21@sha256:ee16d92f96db08d9d2d07da48555a27f3a69d8f0759021dbc601195ed0d2b5bd)
    internet=$(setting NET_CHECK_INTERNET 1.1.1.1:443)
    # URL·DSN → host:port(포트가 없으면 https 443, http 80)
    target() {
        rest=${1#*://}; rest=${rest%%/*}; rest=${rest##*@}
        case "$rest" in *:*) printf '%s' "$rest" ;; *) case "$1" in https://*) printf '%s:443' "$rest" ;; *) printf '%s:80' "$rest" ;; esac ;; esac
    }
    db=$(target "$(setting CREMORE_DATABASE_URL postgresql://cremore@db:5432/cremore)")
    rows="api $db open
worker $db open
db $internet closed"
    ready=1
    printf '%s\n' "$rows" | while read -r source dest expect; do
        container="$project-$source-1"
        if [ "$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)" != true ]; then
            echo "SKIP NET_NO_CONTAINER $source"; continue
        fi
        docker run --rm --cap-drop ALL --read-only --security-opt no-new-privileges --network "container:$container" "$image" \
            nc -z -w 3 "${dest%:*}" "${dest##*:}" >/dev/null 2>&1
        # nc는 닿으면 0, 못 닿으면 1이다. 그 밖(docker run 125: 이미지가 없고 받지도 못함 등)은 확인하지 못한 것이다
        case $? in 0) seen=open ;; 1) seen=closed ;; *) echo "FAIL NET_CHECK_FAILED $source->$dest"; continue ;; esac
        if [ "$seen" = "$expect" ]; then echo "OK NET_$(echo "$expect" | tr a-z A-Z) $source->$dest"
        else echo "FAIL NET_SHOULD_BE_$(echo "$expect" | tr a-z A-Z) $source->$dest"; fi
    done > "${TMPDIR:-/tmp}/cremore-net-check.$$"
    cat "${TMPDIR:-/tmp}/cremore-net-check.$$"
    grep -q '^FAIL' "${TMPDIR:-/tmp}/cremore-net-check.$$" && ready=0
    rm -f "${TMPDIR:-/tmp}/cremore-net-check.$$"
    if [ "$ready" = 1 ]; then echo READY; exit 0; else echo NOT_READY; exit 1; fi
fi
port() {
    value=$(setting "$1" "$2")
    case "$value" in ''|*[!0-9]*|??????*) stop CONFIG_PORT_INVALID ;; esac
    [ "$value" -ge 1 ] && [ "$value" -le 65535 ] || stop CONFIG_PORT_INVALID
    printf '%s' "$value" | sed 's/^0*//'
}
console=$(port CONSOLE_PORT 3100) || { printf '%s\n' "$console"; exit 1; }
api_port=$(port API_PORT 18080) || { printf '%s\n' "$api_port"; exit 1; }
ports="$console $api_port"
# 이미지 이름은 Compose 프로젝트 이름을 따른다. deploy/compose/setup.yml은 .env 옆이 아니라 그 이름을 넘긴다
project=$(setting COMPOSE_PROJECT_NAME '')
[ -z "$project" ] || export COMPOSE_PROJECT_NAME="$project"
# 이 서버의 Compose 구성. COMPOSE_FILE을 정했으면 Compose가 그것을 읽는다(서버를 나눈 설치). 아니면 DB 주소의 호스트가
# 동봉 DB(db)가 아닐 때(회사 PostgreSQL) 동봉 DB 없는 관리 역할 파일, 그 밖은 루트 docker-compose.yml
files=''
if [ -z "$(setting COMPOSE_FILE '')" ]; then
    rest=$(setting CREMORE_DATABASE_URL ''); rest=${rest#*://}; rest=${rest%%/*}; rest=${rest%%\?*}; rest=${rest##*@}
    case "${rest%:*}" in ''|db) ;; *) files='-f compose.management.yml' ;; esac
fi

# Match a complete overlay filename, respecting Compose's path separator and spaces.
configure_build() {
    build='--build'
    setup_build='--build'
    setup_files='-f deploy/compose/setup.yml'
    remaining=$(setting COMPOSE_FILE '')
    separator=$(setting COMPOSE_PATH_SEPARATOR ':')
    while [ -n "$remaining" ]; do
        case "$remaining" in
            *"$separator"*) file=${remaining%%"$separator"*}; remaining=${remaining#*"$separator"} ;;
            *) file=$remaining; remaining='' ;;
        esac
        case "${file##*/}" in compose.release.yml) build='--no-build --pull always' ;; esac
    done
    if [ "$build" != --build ]; then
        setup_build='--pull always'
        setup_files="$setup_files -f deploy/compose/setup.release.yml"
        CREMORE_SETUP_IMAGE=$(setting CREMORE_SETUP_IMAGE '')
        [ -n "$CREMORE_SETUP_IMAGE" ] || {
            echo 'Release image installation requires CREMORE_SETUP_IMAGE'
            stop CONFIG_ENV_INVALID
        }
        export CREMORE_SETUP_IMAGE
    fi
}
configure_build

# 릴리스 Compose는 image digest를 담아도 YAML 자체가 바뀌면 host 권한이 달라진다. Docker를
# 시작하기 전에 같은 릴리스의 서명한 checksum 목록과 실제 overlay·setup 이미지를 확인한다.
release_hash() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
    else shasum -a 256 "$1" | awk '{print $1}'; fi
}
verify_release() {
    [ "$build" != --build ] || return 0
    command -v cosign >/dev/null 2>&1 || stop RELEASE_COSIGN_REQUIRED
    identity=$(setting CREMORE_RELEASE_CERT_IDENTITY '')
    issuer=$(setting CREMORE_RELEASE_CERT_ISSUER https://token.actions.githubusercontent.com)
    remaining=$(setting COMPOSE_FILE '')
    separator=$(setting COMPOSE_PATH_SEPARATOR ':')
    main_seen=0
    while [ -n "$remaining" ]; do
        case "$remaining" in
            *"$separator"*) file=${remaining%%"$separator"*}; remaining=${remaining#*"$separator"} ;;
            *) file=$remaining; remaining='' ;;
        esac
        base=${file##*/}
        case "$base" in
            compose.release*.yml)
                directory=${file%/*}
                [ "$directory" != "$file" ] || directory=.
                sums="$directory/SHA256SUMS"
                bundle="$directory/SHA256SUMS.bundle.json"
                [ -f "$file" ] && [ -f "$sums" ] && [ -f "$bundle" ] || stop RELEASE_ASSET_MISSING
                if [ -n "$identity" ]; then
                    cosign verify-blob "$sums" --bundle "$bundle" \
                        --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" >/dev/null 2>&1 \
                        || stop RELEASE_SIGNATURE_INVALID
                else
                    cosign verify-blob "$sums" --bundle "$bundle" \
                        --certificate-identity-regexp '^https://github.com/y4rvin/CreMore-Scanner/\.github/workflows/release\.yml@refs/heads/main$' \
                        --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null 2>&1 \
                        || stop RELEASE_SIGNATURE_INVALID
                fi
                expected=$(awk -v name="$base" '$2 == name {print $1}' "$sums")
                [ "${#expected}" -eq 64 ] || stop RELEASE_CHECKSUM_MISSING
                case "$expected" in *[!a-f0-9]*) stop RELEASE_CHECKSUM_INVALID ;; esac
                actual=$(release_hash "$file") || stop RELEASE_CHECKSUM_INVALID
                [ "$actual" = "$expected" ] || stop RELEASE_CHECKSUM_INVALID
                if [ "$base" = compose.release.yml ]; then
                    main_seen=1
                    worker=$(awk '$1 == "worker:" {found=1; next} found && $1 == "image:" {print $2; exit}' "$file")
                    [ -n "$worker" ] && [ "$CREMORE_SETUP_IMAGE" = "$worker" ] || stop RELEASE_SETUP_IMAGE_MISMATCH
                fi
                ;;
        esac
    done
    [ "$main_seen" = 1 ] || stop RELEASE_ASSET_MISSING
    report OK RELEASE_ASSETS_VERIFIED
}
verify_release

# 이 설치 구성에 동봉 DB가 있으면 그 볼륨 이름(Compose 규칙: COMPOSE_PROJECT_NAME, 없으면 구성 파일의 name: cremore)
database_volume() {
    docker compose $files config --volumes 2>/dev/null | grep -qx postgres-data || return 0
    printf '%s_postgres-data' "$(setting COMPOSE_PROJECT_NAME cremore)"
}
database_help() {
    echo "  -> The database volume $1 belongs to an earlier CreMore install and keeps that install's database password."
    echo '  -> To keep that data: run CreMore from the earlier install folder, or copy its secrets/ folder (with POSTGRES_PASSWORD) here.'
    echo '  -> To start a new install: add a different COMPOSE_PROJECT_NAME to .env (for example COMPOSE_PROJECT_NAME=cremore2) and run this again.'
    echo "  -> Removing the volume (docker volume rm $1) deletes all of its data for good."
}
# 이 폴더에 DB 비밀번호 파일이 아직 없는데(새 설치) 같은 이름의 DB 볼륨이 있으면, DB는 그 볼륨의 예전 비밀번호를 쓰므로 새 비밀번호를
# 거절한다. 볼륨은 건드리지 않고 원인과 고칠 방법만 알린다
volume_check() {
    [ ! -f secrets/POSTGRES_PASSWORD ] || return 0
    volume=$(database_volume)
    [ -n "$volume" ] && docker volume inspect "$volume" >/dev/null 2>&1 || return 0
    report FAIL DATABASE_VOLUME_EXISTS "$volume"
    database_help "$volume"
    return 1
}

# 점검 컨테이너의 줄(<상태> <코드> <대상>)과 그 아래 고칠 방법 줄(  -> …)만 옮긴다. 점검 줄이 하나도 없으면 그 점검을 하지 못한 것이다
relay() {
    found=$(printf '%s\n' "$2" | grep -E '^((OK|WARN|TODO|FAIL) [A-Z0-9_]+( |$)|  -> )')
    printf '%s\n' "$found" | grep -qE '^(OK|WARN|TODO|FAIL) ' || found=''
    if [ -z "$found" ]; then report FAIL PREFLIGHT_UNAVAILABLE "$1"; return; fi
    printf '%s\n' "$found"
    if printf '%s\n' "$found" | grep -q '^FAIL'; then ready=0; fi
}
# 회사 인프라 점검(--check): 이 서버 구성의 서비스 컨테이너를 점검 모드로 한 번씩 띄운다(서비스는 시작하지 않는다).
# 관리 서버의 DB·회사 CA·서버 인증서·허용 주소(송신 프록시)
preflight() {
    # 서버 기본 신원(AWS IAM Roles Anywhere): 키·인증서·사슬·도우미 SHA-256·마운트 파일의 주인과 권한·.env(망 없는 setup 컨테이너)
    if [ -f secrets/identity/identity.json ]; then
        relay identity "$(docker compose $setup_files run --rm -T setup cremore-setup /project --identity check 2>/dev/null)"
    fi
    services=$(docker compose $files config --services 2>/dev/null) || { report FAIL PREFLIGHT_UNAVAILABLE compose; return; }
    has() { printf '%s\n' "$services" | grep -qx "$1"; }
    if has api; then
        relay api "$(docker compose $files run --rm --no-deps -T api python -m cremore.main_preflight 2>/dev/null)"
    fi
}

checks() {
    ready=1
    if docker info >/dev/null 2>&1; then report OK DOCKER_RUNNING; else report FAIL DOCKER_NOT_RUNNING; fi
    if sh deploy/compose/check-version.sh; then report OK COMPOSE_SUPPORTED; else report FAIL COMPOSE_TOO_OLD; fi
    memory=$(docker info --format '{{.MemTotal}}' 2>/dev/null) || memory=0
    if printf '%s\n' "$memory" | awk '/^[0-9]+$/ && $1 >= 8589934592 {ok=1} END {exit !ok}'; then
        report OK DOCKER_MEMORY_OK
    else
        report FAIL DOCKER_MEMORY_LOW
        # 맥의 docker info 메모리는 Docker Desktop 가상 머신 몫이다(기본은 맥 메모리의 절반)
        [ "$platform" != Darwin ] || echo '  -> Docker Desktop > Settings > Resources > Advanced: set Memory limit above 8 GB (for example 10 GB), then Apply & restart.'
    fi
    disk=$(df -Pk . 2>/dev/null | awk 'NR>1 {v=$(NF-2)} END {print v}')
    if printf '%s\n' "$disk" | awk '/^[0-9]+$/ && $1 >= 10485760 {ok=1} END {exit !ok}'; then
        report OK DISK_OK
    else report FAIL DISK_LOW; fi

    port_failed=0
    # 이 설치가 이미 띄운 컨테이너가 연 포트(docker compose up -d 뒤의 --check)는 다른 프로그램이 쓰는 것이 아니다
    own=$(docker compose $files ps --status running --format '{{range .Publishers}}{{.PublishedPort}} {{end}}' 2>/dev/null | tr '\n' ' ') || own=''
    if [ "$platform" = Darwin ]; then
        # 맥에는 /proc가 없다. netstat은 lsof와 달리 root가 아니어도 다른 사용자 프로그램의 소켓까지 보인다.
        # 로컬 주소(4번째 칸)가 .<포트>로 끝나는 LISTEN 줄만 본다(.13100은 3100이 아니다)
        table=$(netstat -an -p tcp 2>/dev/null) || table=''
        listening() { printf '%s\n' "$table" | awk -v p="$1" '$NF=="LISTEN" && $4 ~ ("[.]" p "$") {found=1} END {exit !found}'; }
    else
        table=''; [ ! -r /proc/net/tcp ] || [ ! -r /proc/net/tcp6 ] || table=proc
        listening() {
            awk -v p="$(printf '%04X' "$1")" '$4=="0A" && substr($2,length($2)-3)==p {found=1} END {exit !found}' /proc/net/tcp /proc/net/tcp6
        }
    fi
    if [ -z "$table" ]; then
        report FAIL PORT_CHECK_UNAVAILABLE; port_failed=1
    else
        for number in $ports; do
            case " $own " in *" $number "*) continue ;; esac
            if listening "$number"; then
                report FAIL PORT_IN_USE "$number"; port_failed=1
                key=API_PORT; [ "$number" != "$console" ] || key=CONSOLE_PORT
                echo "  -> Another program (for example another CreMore install) uses port $number. Set a free port in .env, for example $key=<port>, and run this again."
            fi
        done
    fi
    [ "$port_failed" = 1 ] || report OK PORTS_FREE
    # #6 Hyper-V and #8 path length apply only to Windows.
    cr=$(printf '\r')
    bad=$(find deploy/compose -type f -name '*.yml' -exec grep -l "$cr" {} \; 2>/dev/null)
    # 서버 역할별 파일(compose.*.yml)도 본다
    for file in .env docker-compose.yml compose.*.yml; do
        if [ -f "$file" ] && grep -q "$cr" "$file"; then bad="$bad
$file"; fi
    done
    if [ -f .env ] && [ "$(od -An -tx1 -N3 .env | tr -d ' \n')" = efbbbf ]; then bad="$bad
.env"; fi
    if [ -n "$bad" ]; then
        ready=0
        printf '%s\n' "$bad" | while IFS= read -r file; do [ -z "$file" ] || printf 'FAIL CRLF_FOUND %s\n' "$file"; done
        echo 'Set git config core.autocrlf false and save files with LF.'
    else report OK LINE_ENDINGS_LF; fi
    secrets_ok=1
    names='FINGERPRINT_KEY POSTGRES_PASSWORD SEALING_KEY AUDIT_CHAIN_KEY PRIVATE_CA'
    for name in $names; do
        [ -f "secrets/$name" ] || secrets_ok=0
    done
    if [ "$secrets_ok" = 1 ]; then report OK SETUP_READY; else report FAIL SETUP_NOT_RUN; fi
    volume_check
    for host in ghcr.io registry-1.docker.io cgr.dev; do
        if curl --silent --output /dev/null --head --connect-timeout 5 --max-time 10 "https://$host/" 2>/dev/null; then
            report OK REGISTRY_REACHABLE "$host"
        else report FAIL REGISTRY_UNREACHABLE "$host"; fi
    done
    enforce=$(getenforce 2>/dev/null) || enforce=''
    if [ "$enforce" = Enforcing ] || { [ -r /sys/fs/selinux/enforce ] && [ "$(cat /sys/fs/selinux/enforce)" = 1 ]; }; then
        report WARN SELINUX_ENFORCING
        echo 'Review labels, then run: chcon -Rt container_file_t .'
    else report OK SELINUX_NOT_ENFORCING; fi
    [ -z "$files" ] || report OK COMPOSE_COMPANY_DATABASE
    if [ "$mode" = --check ] && [ "$secrets_ok" = 1 ] && docker info >/dev/null 2>&1; then preflight; fi
    if [ "$ready" = 1 ]; then echo READY; return 0; else echo NOT_READY; return 1; fi
}

if [ "$mode" = --check ]; then checks; exit $?; fi
docker info >/dev/null 2>&1 || stop DOCKER_NOT_RUNNING
sh deploy/compose/check-version.sh || stop COMPOSE_TOO_OLD
volume_check || { echo NOT_READY; exit 1; }
# 터미널에서 돌리면 setup이 설치 질문(콘솔·API를 열 주소)을 묻는다. 터미널이 아니면(CI·자동화)
# 묻지 않고(-T) 출력을 버린다. 그러면 질문 값은 .env에서 읽는다. 사내 주소면 setup이 HTTPS 앞단을 COMPOSE_FILE에 더한다
if [ -t 0 ] && [ -t 1 ]; then
    docker compose $setup_files run --rm $setup_build setup || stop SETUP_FAILED
else
    docker compose $setup_files run --rm $setup_build -T setup >/dev/null 2>&1 || stop SETUP_FAILED
fi
configure_build
checks || exit 1
# EC2 서버(IMDSv2 토큰이 1초 안에 온다)면 처음 설치 때 인스턴스 역할을 켠다 — overlay·다시 띄우기 없이. .env나 환경에 이미 적은
# 값은 그대로 둔다. 컨테이너가 닿는지(hop 제한)는 뜬 뒤에 본다
imds() { curl --silent --fail --noproxy '*' --max-time 1 -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' \
    http://169.254.169.254/latest/api/token >/dev/null 2>&1; }
if [ -z "$(setting AWS_EC2_METADATA_DISABLED '')" ] && imds; then
    printf '%s\n' 'AWS_EC2_METADATA_DISABLED=false' >> .env
    report OK AWS_EC2_INSTANCE_ROLE
fi
echo 'Starting services (the first build can take several minutes)...'
docker compose $files up $build -d >/dev/null 2>&1 || stop COMPOSE_UP_FAILED
echo 'Waiting for the API (up to 3 minutes)...'
deadline=$(($(date +%s)+180))
while [ "$(date +%s)" -lt "$deadline" ]; do
    limit=$((deadline-$(date +%s)))
    [ "$limit" -gt 0 ] || break
    [ "$limit" -le 2 ] || limit=2
    status=$(curl --silent --output /dev/null --write-out '%{http_code}' --noproxy 127.0.0.1 --max-time "$limit" "http://127.0.0.1:$api_port/healthz" 2>/dev/null) || status=0
    if [ "$status" = 200 ]; then
        # 서버는 메타데이터에 닿는데 컨테이너는 닿지 않으면 인스턴스의 응답 hop 제한이 1이다(컨테이너는 한 hop 더 — 스크립트가
        # 바꾸지 않는다)
        if [ "$(setting AWS_EC2_METADATA_DISABLED true)" = false ] && imds && ! docker compose $files exec -T api python -c \
            "import urllib.request as u; u.build_opener(u.ProxyHandler({})).open(u.Request('http://169.254.169.254/latest/api/token', method='PUT', headers={'X-aws-ec2-metadata-token-ttl-seconds': '60'}), timeout=2)" \
            >/dev/null 2>&1; then
            report WARN EC2_METADATA_HOP_LIMIT
            echo '  -> Set the instance metadata hop limit to 2: aws ec2 modify-instance-metadata-options --instance-id <ID> --http-put-response-hop-limit 2'
        fi
        # 콘솔 주소: 루프백이면 이 서버의 평문 주소, 사내 주소로 열었으면 HTTPS 앞단(PUBLIC_HOST, 비우면 CREMORE_BIND_ADDRESS)
        bind=$(setting CREMORE_BIND_ADDRESS 127.0.0.1)
        case "$bind" in
            127.*|::1|'[::1]') printf 'http://127.0.0.1:%s\n' "$console" ;;
            *)
                host=$(setting PUBLIC_HOST "$bind")
                case "$host" in *:*) host="[$host]" ;; esac
                echo 'The CreMore console and API have no sign-in. Do not open them outside the internal network (to the internet).'
                [ "$(setting PUBLIC_TLS internal)" = files ] || echo 'Browsers warn about the certificate once - to stop it, see docs/onboarding/onprem.md'
                printf 'https://%s\n' "$host" ;;
        esac
        exit 0
    fi
    remaining=$((deadline-$(date +%s)))
    [ "$remaining" -gt 0 ] || break
    if [ "$remaining" -gt 2 ]; then sleep 2; else sleep "$remaining"; fi
done
# DB가 비밀번호를 거절해 api가 다시 시작을 되풀이하는지 로그 끝만 본다(로그 내용은 찍지 않는다)
if docker compose $files logs --no-color --tail 100 api 2>&1 | grep -q 'password authentication failed'; then
    report FAIL DATABASE_PASSWORD_REJECTED
    volume=$(database_volume)
    if [ -n "$volume" ]; then
        echo '  -> First stop this attempt (volumes are kept): docker compose down'
        database_help "$volume"
    else echo '  -> secrets/POSTGRES_PASSWORD is not the password of the database user in CREMORE_DATABASE_URL.'; fi
    echo NOT_READY; exit 1
fi
stop API_HEALTH_TIMEOUT

# CreMore Python 이미지(Apache-2.0). 이미지 하나가 모든 진입점을 담고, compose 서비스의 command가 고른다
# (cremore-api, cremore-worker, cremore-siem, python -m cremore.main_admin db-schema).
# Python 이미지의 venv에는 Rust 모듈 cremore_scan(scan-build 단계)이 함께 들어간다.
#
# 빌드는 -dev 이미지(pip·컴파일러)에서, 실행은 최소 이미지에서 한다: 셸·패키지 관리자·OS 도구가 없어 실행 이미지에는
# Python과 이 플랫폼의 의존성만 있다. 두 이미지는 같은 Python 3.14 digest로 고정한다.
# 공개 latest는 3.15로 이동해 google-re2 wheel이 없다. Python을 올리는 대신 서명된 실행 패키지 패치를 적용한다.
FROM cgr.dev/chainguard/python:latest@sha256:1961420e5f93bd056d4b0b40eca12cdf01b3ed09177aa4d6ec71fab38cbf158f AS runtime-base

FROM cgr.dev/chainguard/wolfi-base:latest@sha256:81211e15a86ea1d5357f284482af45730c51de45eaf10ad9ce205d6bfc2df323 AS runtime-patch
USER 0
COPY --from=runtime-base / /runtime-root/
# 실제 파일과 APK 설치 기록을 함께 갱신한다. 서명 검증을 끄거나 취약점 메타데이터를 지우지 않는다.
RUN apk --root /runtime-root --no-cache --no-scripts add ca-certificates-bundle=20260909-r3 \
      libbrotlicommon1=1.2.0-r7 libbrotlidec1=1.2.0-r7 libbrotlienc1=1.2.0-r7 py3-pip-wheel=26.2.2-r2 \
      libexpat1=2.10.0-r0 python-3.14=3.14.10_git20261111-r0 python-3.14-base=3.14.10_git20261111-r0 \
      openssl-4.0-libcrypto=4.0.4-r0 openssl-4.0-libssl=4.0.4-r0 \
    # 이력 pack 볼륨 자리. named volume이 이 권한을 물려받아, CREMORE_UID가 65532가 아닌 Linux 설치도
    # 쓴다(이력 pack은 작업자가 그 안에 0700 폴더를 만들어 쓴다)
    && install -d -m 1777 /runtime-root/var/lib/cremore/history-clone

# serf(svn의 https 길)를 같은 판·같은 OpenSSL 4 패치(Wolfi와 같은 upstream 역이식 — deploy/docker/serf-openssl-4.0.patch)로
# GSSAPI(이미지에 이미 있는 Heimdal)를 켜서 다시 빌드한다: Wolfi serf는 GSSAPI 없이 빌드돼 https의 Windows 통합 인증(Negotiate)을
# 하지 못한다. 원본은 Apache 배포 묶음(sha512 고정). 빌드 단계에만 있고 실행 이미지에는 라이브러리 한 파일만 들어간다.
# 우리 패치 하나(deploy/docker/serf-client-tls.patch): TLS 1.3에서 서버가 저장소 경로 단위로 클라이언트 인증서를 요구하면
# (mod_ssl <Location> 안의 SSLVerifyClient — 재협상이 없어 연결 뒤에 묻는다) 답할 수 있게 연결 뒤 인증을 허락하고, 믿는 회사 CA가
# 발급(중간) CA여도 사슬을 끝낼 수 있게 한다(서버가 루트를 보내지 않는 흔한 회사 서버 — Python ssl 3.13부터의 기본과 같다)
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:81211e15a86ea1d5357f284482af45730c51de45eaf10ad9ce205d6bfc2df323 AS serf-build
USER 0
RUN apk add --no-cache build-base=1-r11 scons=4.11.1-r1 heimdal-dev=7.8.0-r56 openssl-4.0-dev=4.0.3-r8 apr-util-dev=1.6.6-r3 \
      libapr-dev=1.7.6-r7 zlib-dev=1.3.2.1_rc20260921-r0 curl=8.23.0-r4 patch=2.8.1-r2 bzip2=1.0.8-r31
COPY deploy/docker/serf-openssl-4.0.patch deploy/docker/serf-client-tls.patch /src/
RUN cd /src && curl -fsSL -o serf-1.3.10.tar.bz2 https://archive.apache.org/dist/serf/serf-1.3.10.tar.bz2 \
    && echo "19165274d35c694935cda33f99ef92a7663a5d9c540fb7fd6792aa0efe39941b2fa87ff8b61afd060c6676baec634fd33dc2e9d34ecbee45ed99dfaed077802c  serf-1.3.10.tar.bz2" | sha512sum -c - \
    && tar xjf serf-1.3.10.tar.bz2 && cd serf-1.3.10 && patch -p1 < ../serf-openssl-4.0.patch \
    && patch -p1 < ../serf-client-tls.patch \
    && scons PREFIX=/usr GSSAPI=/usr && scons install --install-sandbox=/out

# 실행 uid의 계정 대리(우리 C 코드 — deploy/docker/uid-account.c): ssh는 자기 uid의 계정이 이미지에 없으면 시작하지 않는다
# (65532가 아닌 CREMORE_UID, uid를 임의로 주는 Kubernetes). 빌드 도구가 이미 있는 serf-build 위에서 만들고 실행 이미지에는
# 라이브러리 한 파일만 들어간다. svn+ssh 세션의 svn·ssh에만 LD_PRELOAD로 붙는다
FROM serf-build AS account-build
COPY deploy/docker/uid-account.c /src/
RUN gcc -std=c11 -O2 -Wall -Wextra -Werror -shared -fPIC -o /out/usr/lib/cremore-uid-account.so /src/uid-account.c

# Subversion 클라이언트(svn — SVN 저장소 검사가 작업자에서 별도 실행 파일로 띄운다, 고치지 않는다). 하위 패키지는 이 판에서 apk가 고른 판을 모두 고정한다(라이선스는 THIRD_PARTY_NOTICES.md).
# glibc-2.44-iconv-common에서 svn이 쓰는 것은 문자 변환 모듈(/usr/lib/gconv)뿐이라 딸려 온 명령 도구 iconv·iconvconfig는 지운다.
# subversion은 SQLite 3.54.1로 빌드됐다: 기본 이미지의 옛 sqlite-libs로는 작업 사본 명령이 E200030으로 실패해 그 판으로 올린다.
# 작업자는 svn만 띄우므로 같은 패키지의 서버 쪽 프로그램(svnadmin·svnserve 등)은 지운다
FROM runtime-patch AS runtime-svn
RUN apk --root /runtime-root --no-cache --no-scripts add subversion=1.15.0-r1 subversion-libs=1.15.0-r1 \
      apr-util=1.6.6-r3 cyrus-sasl-heimdal-libs=2.1.28-r59 glibc-2.44-iconv-common=2.44-r28 heimdal-libs=7.8.0-r56 \
      libapr=1.7.6-r7 libcrypt1-2.44=2.44-r7 liblz4-1=1.11.1-r0 libmagic=5.48-r4 libxcrypt=4.5.2-r8 lmdb=0.9.35-r4 \
      serf=1.3.10-r11 sqlite-libs=3.54.1-r1 utf8proc=2.12.0-r1 \
    && rm /runtime-root/usr/bin/iconv /runtime-root/usr/bin/iconvconfig \
    && cd /runtime-root/usr/bin && rm svnadmin svnbench svndumpfilter svnfsfs svnlook svnmucc svnrdump svnserve svnsync svnversion \
    && apk --root /runtime-root --no-cache --no-scripts add heimdal=7.8.0-r56 openssh-client=10.6_p2-r0 openssh-keyscan=10.6_p2-r0 \
       libedit=3.1-r21 libpcre2-8-0=10.49-r4 libselinux=3.11-r3 libsepol=3.11-r4 \
    && for p in heimdal openssh-client libselinux; do apk --root /runtime-root info -L $p; done \
       | grep -E '^usr/(bin|sbin|libexec)/' | grep -vx -e 'usr/bin/kinit' -e 'usr/bin/ssh' | sed 's|^|/runtime-root/|' | xargs rm -f \
    && apk --root /runtime-root info -L libsepol | grep / | sed 's|^|/runtime-root/|' | xargs rm -f

# Windows 통합 인증(Kerberos)은 keytab으로 티켓을 한 번 받는다(kinit만 남긴다 — 필요한 라이브러리는 이미 있는 heimdal-libs).
# svn+ssh는 ssh(지문 고정은 ssh-keyscan으로 미리 받는다)만 남긴다. libsepol(LGPL)은 apk 의존성으로 딸려 오지만 ssh가 쓰는
# libselinux는 그것 없이 열리므로 파일을 모두 지운다(한계: apk 기록에는 남는다).
# apk 기록은 Wolfi serf 그대로 두고 라이브러리 파일만 GSSAPI를 켠 같은 판으로 바꾼다(한계: 이미지 검사기는 Wolfi serf로 본다)
COPY --from=serf-build /out/usr/lib/libserf-1.so.1.3.0 /runtime-root/usr/lib/libserf-1.so.1.3.0
COPY --from=account-build /out/usr/lib/cremore-uid-account.so /runtime-root/usr/lib/cremore-uid-account.so

# --- Rust 탐지·이력 pack 읽기 모듈(cremore_scan wheel, Python 실행 venv에 넣는다) ---
# --platform=$BUILDPLATFORM: 빌드 호스트에서 TARGETARCH의 glibc 목표로 교차 컴파일한다(QEMU 없음). wheel은 안정 ABI(abi3,
# Python 3.11 이상) 하나다. 아키텍처가 다르면 Debian 교차 gcc와 그 목표의 glibc 개발 파일로 링크한다.
FROM --platform=$BUILDPLATFORM rust:1.99.1-slim-trixie@sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7 AS scan-build
ARG TARGETARCH
ARG BUILDARCH
RUN case "$TARGETARCH" in amd64) arch=x86_64 ;; arm64) arch=aarch64 ;; *) exit 1 ;; esac \
    && cross="" && if [ "$TARGETARCH" != "$BUILDARCH" ]; then \
         cross="gcc-$(echo "$arch" | tr _ -)-linux-gnu libc6-dev-$TARGETARCH-cross"; fi \
    && apt-get update \
    && apt-get install -y --no-install-recommends python3-venv $cross \
    && rm -rf /var/lib/apt/lists/* \
    && rustup target add "$arch-unknown-linux-gnu" \
    && echo "$arch" > /scan-arch
# maturin은 검사 이미지와 같은 판을 해시로 고정해 이 단계의 venv에만 받는다(두 해시 = 빌드 호스트 x86_64·aarch64 wheel)
RUN printf '%s\n' 'maturin==1.16.0 --hash=sha256:837db2f4d93d4899c3ac393fb3cc9eebf35b6002336e5d574f4a4fb6c49fe283 --hash=sha256:e285ec9eb10243d45d10417178cb2eb76e0cbb184d0aa4378b503489fa12ee78' > /tmp/maturin.txt \
    && python3 -m venv /opt/maturin \
    && /opt/maturin/bin/pip install --no-cache-dir --require-hashes --only-binary :all: --no-deps -r /tmp/maturin.txt
WORKDIR /src
COPY rust/ rust/
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/cargo-target \
    arch="$(cat /scan-arch)" && target="$arch-unknown-linux-gnu" \
    && lower="$(echo "$target" | tr - _)" && upper="$(echo "$lower" | tr a-z A-Z)" \
    && env CARGO_TARGET_DIR=/cargo-target "CC_$lower=$arch-linux-gnu-gcc" "CARGO_TARGET_${upper}_LINKER=$arch-linux-gnu-gcc" \
      /opt/maturin/bin/maturin build --release --locked --manifest-path rust/cremore-scan/Cargo.toml --target "$target" --out /out \
    && ls /out/cremore_scan-*-abi3-*.whl

FROM cgr.dev/chainguard/python:latest-dev@sha256:96cb9c155159daf6b21e70555f244081909ff161c5589112ddf308624c1a1c77 AS build
# pip 다운로드도 수정된 CA 번들을 사용한다. 패치 도구는 최종 이미지에 복사하지 않는다.
COPY --from=runtime-patch /runtime-root/etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY pyproject.toml README.md requirements.txt requirements-build.txt ./
COPY cremore ./cremore
COPY --from=scan-build /out/ /tmp/scan/
# 빌드 백엔드까지 모든 패키지를 해시를 고정한 잠금 파일에서 받는다. 다시 빌드해도 검토한 파일 그대로 설치된다.
# wheel은 버리는 venv에서 만들고, 실행 venv에는 잠근 의존성과 cremore wheel, 위에서 만든 cremore_scan wheel만 넣는다.
# cremore_scan serves history pack reads and Docker-default detection; an explicit Python override remains available.
RUN python -m venv /tmp/build \
    && /tmp/build/bin/pip install --require-hashes -r requirements-build.txt \
    && /tmp/build/bin/pip wheel --no-deps --no-build-isolation -w /tmp/dist . \
    && python -m venv /app/venv \
    && /app/venv/bin/pip install --require-hashes --only-binary :all: -r requirements.txt \
    && /app/venv/bin/pip install --no-deps /tmp/dist/*.whl \
    && /app/venv/bin/pip install --no-deps --no-index /tmp/scan/cremore_scan-*-abi3-*.whl \
    # pyproject.toml에 잠금 파일에 없는 의존성이 생기면 여기서 실패한다
    && /app/venv/bin/pip check \
    # 설치 도구는 실행 때 필요 없다. 남기면 그 안에 묶인 라이브러리까지 실행 이미지에 실린다
    && /app/venv/bin/pip uninstall -y pip setuptools wheel

# 전체 패치 rootfs(와 svn 클라이언트)를 사용해 패키지 업그레이드에서 삭제된 파일도 되살리지 않는다. 기본 대상이므로 마지막에 둔다
FROM scratch
COPY --from=runtime-svn /runtime-root/ /

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DETECTION_SCAN_ENGINE=rust \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    PATH="/app/venv/bin:/usr/bin:/bin"

WORKDIR /app
COPY --from=build /app/venv /app/venv
# 대시보드가 이 템플릿을 내려 준다: 구성원 계정 스캐너 역할을 S3 호스팅 없이 CLI로 배포한다
COPY deploy/cloudformation/member-account-role.yaml /app/cloudformation/member-account-role.yaml
# 따로 켜는 EC2 서버 안 키 검사의 두 번째 스택(서버 검사 역할·고정 문서·출력 버킷)
COPY deploy/cloudformation/server-scan.yaml /app/cloudformation/server-scan.yaml
# AWS 연결 창의 Terraform 받기: 이 파일 셋의 변수 기본값만 받은 값으로 채워 내려 준다
COPY deploy/terraform/aws-account-role/ /app/terraform/aws-account-role/

# 기본 이미지가 이미 권한 없는 uid/gid 65532로 실행한다
USER 65532:65532
# CI에서 실행 이미지 자체의 ABI·확장 모듈·CA 로드·비루트·최소 구성도 검사한다.
RUN ["/app/venv/bin/python", "-c", "import os, sys, ssl, re2, slack_bolt, pypdf, cremore_scan; from pathlib import Path; from zoneinfo import ZoneInfo; from cremore.config import Settings; from cremore.engine.detection.detection_engine import DetectionEngine, EngineConfig; assert Settings().detection_scan_engine == 'rust'; assert DetectionEngine(EngineConfig(scan_engine=Settings().detection_scan_engine))._native is not None; assert all(ZoneInfo(z).key == z for z in ('Asia/Seoul', 'America/New_York')); assert sys.version_info[:2] == (3, 14); assert os.getuid() == 65532; assert not any(Path(p).exists() for p in ('/bin/sh', '/sbin/apk', '/usr/bin/apk', '/usr/bin/iconv', '/usr/bin/iconvconfig')); assert ssl.create_default_context().cert_store_stats()['x509_ca'] > 0; assert callable(cremore_scan.git_index_pack) and isinstance(cremore_scan.GitPack, type) and cremore_scan.engine_version(); import shutil; assert shutil.which('svn') == '/usr/bin/svn' and isinstance(cremore_scan.SvnSession, type); assert Path('/usr/bin/kinit').exists() and not Path('/usr/bin/kadmin').exists() and b'gss_init_sec_context' in Path('/usr/lib/libserf-1.so.1.3.0').read_bytes(); import subprocess, glob; assert Path('/usr/bin/ssh-keyscan').exists() and not any(Path('/usr/bin', name).exists() for name in ('scp', 'sftp', 'ssh-agent', 'getenforce')) and not glob.glob('/usr/lib/libsepol.so*'); subprocess.run(['/usr/bin/ssh', '-V'], capture_output=True, check=True); preload = {'LD_PRELOAD': '/usr/lib/cremore-uid-account.so'}; assert b'ld.so' not in subprocess.run(['/usr/bin/ssh', '-V'], env=preload, capture_output=True, check=True).stderr; assert subprocess.run(['/app/venv/bin/python', '-c', 'import os, pwd; print(pwd.getpwuid(os.getuid()).pw_name)'], env=preload, capture_output=True, text=True, check=True).stdout.strip() == __import__('pwd').getpwuid(65532).pw_name != 'cremore'; assert b'usage: ssh-keyscan' in subprocess.run(['/usr/bin/ssh-keyscan'], capture_output=True).stderr; sqlite = next(line for line in subprocess.run(['/usr/bin/svn', '--version', '--verbose', '--config-dir', '/tmp/svn-smoke'], capture_output=True, text=True, check=True).stdout.splitlines() if 'SQLite' in line).split('SQLite ', 1)[1].split(' (compiled with '); assert sqlite[0] == sqlite[1].rstrip(')'), sqlite; assert not any(Path('/usr/bin', name).exists() for name in ('svnadmin', 'svnlook', 'svnserve', 'svnsync', 'svnversion')); print('Runtime smoke passed: Python 3.14, RE2, Bolt, PDF, Rust scan module ' + cremore_scan.engine_version() + ' with git pack and svn reading, svn client (kinit, serf GSSAPI, ssh, uid account), TLS CA, non-root, no shell/apk, time zones')"]
EXPOSE 8080
ENTRYPOINT []
# 기본은 API다. 다른 서비스는 command로 진입점을 바꾼다
CMD ["cremore-api"]

FROM node:22.23-alpine@sha256:c610fcdfb1d5b4740dd70c284ed3cb16bb857e0f7166196e36a5501df7a3aa32 AS deps
WORKDIR /app/web
COPY web/package.json web/package-lock.json* ./
RUN npm ci --ignore-scripts

FROM node:22.23-alpine@sha256:c610fcdfb1d5b4740dd70c284ed3cb16bb857e0f7166196e36a5501df7a3aa32 AS build
WORKDIR /app/web
COPY --from=deps /app/web/node_modules ./node_modules
COPY web .
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

# 실행 기반은 api 이미지와 같은 Chainguard(wolfi) Node다. 패키지를 매일 다시 빌드해 수정판이 빨리 온다(전 distroless Debian은
# zlib 수정판이 늦었다). 그 이미지에는 셸(busybox)·npm·node-gyp가 들어 있어, api처럼 패치 단계에서 apk로 빼고 결과만 빈 이미지에 옮긴다.
# 빌드는 Node 22이고 standalone 출력은 JS뿐이라(네이티브 애드온 없음) 실행 판(26)이 달라도 된다
FROM cgr.dev/chainguard/node:latest@sha256:23b71e5423b7267348e64207c88223f4388fb483aa38b7dbf6356da0d02cd1f8 AS runtime-base

FROM cgr.dev/chainguard/wolfi-base:latest@sha256:81211e15a86ea1d5357f284482af45730c51de45eaf10ad9ce205d6bfc2df323 AS runtime-patch
USER 0
COPY --from=runtime-base / /runtime-root/
# 같은 Node26 계열의 서명된 보안 수정판을 설치하고 실제 패키지 기록도 함께 갱신한다.
RUN apk --root /runtime-root --no-cache --no-scripts add nodejs-26=26.15.0-r0 \
      openssl-4.0-libcrypto=4.0.4-r0 openssl-4.0-libssl=4.0.4-r0
# 실제 파일과 APK 설치 기록을 함께 지운다(이미지 검사가 남은 패키지를 그대로 본다)
# --no-scripts라 busybox가 만든 명령 링크(/bin/sh 등, 절대 경로 /bin/busybox)가 남으므로 그 링크도 지운다
RUN apk --root /runtime-root --no-cache --no-scripts del busybox npm-12 node-gyp
# 파일명을 셸 인자로 전달해 공백이나 줄바꿈이 있는 링크도 온전히 처리한다.
RUN find /runtime-root -type l -exec sh -c 'for link; do [ "$(readlink "$link")" != /bin/busybox ] || rm "$link"; done' sh {} +
# 셸과 빌드 도구가 남아 있으면 이 단계에서 빌드를 실패시킨다.
RUN if [ -L /runtime-root/bin/sh ] || [ -e /runtime-root/bin/busybox ] || [ -e /runtime-root/usr/bin/npm ]; then exit 1; fi

FROM scratch AS runtime
COPY --from=runtime-patch /runtime-root/ /
ENTRYPOINT ["/usr/bin/node"]
WORKDIR /app
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 HOSTNAME=0.0.0.0
LABEL org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/y4rvin/CreMore-Scanner" \
      org.opencontainers.image.vendor="CreMore contributors"
COPY --from=build /app/web/.next/standalone ./
COPY --from=build /app/web/public ./web/public
COPY --from=build /app/web/.next/static ./web/.next/static
# 기반 이미지는 이미 65532로 실행한다. 기반이 바뀌어도 non-root를 지키려고 따로 적는다.
USER 65532:65532
RUN ["/usr/bin/node", "-e", "const fs=require('node:fs'); if(process.versions.node!=='26.15.0'||process.getuid()!==65532||['/bin/sh','/sbin/apk','/usr/bin/apk','/usr/bin/npm'].some(p=>fs.existsSync(p))) process.exit(1); console.log('Web runtime smoke passed: Node 26.15.0, non-root, no shell/apk/npm')"]
EXPOSE 3000
CMD ["web/server.js"]

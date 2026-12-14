/* 콘솔 웹(Next.js)의 빌드·서버 설정: standalone 출력, 예전 주소 리디렉션, 이미지 최적화 제외, 보안 응답 헤더 */

import type { NextConfig } from "next";
import path from "node:path";

const repositoryRoot = path.resolve(__dirname, "..");

const config: NextConfig = {
  output: "standalone",
  outputFileTracingRoot: repositoryRoot,
  turbopack: { root: repositoryRoot },
  poweredByHeader: false,
  // next dev가 에이전트 지침 파일을 만들지 않게 끈다.
  agentRules: false,
  // 콘솔이 대시보드를 대체하는 동안 /console에 있었으므로 그때 저장한 주소(query 포함)도 같은 화면을 연다.
  async redirects() {
    return [{ source: "/console", destination: "/", permanent: false }];
  },
  // 콘솔은 로고를 일반 <img> 파일로 내보내고 next/image를 쓰지 않으므로
  // 이미지 최적화기와 그 sharp/libvips(LGPL) 바이너리를 배포 이미지에서 뺀다.
  // "*" 키는 sharp가 들어오는 Next 자체의 next-server trace에도 적용된다.
  images: { unoptimized: true },
  outputFileTracingExcludes: {
    "*": ["**/node_modules/sharp/**/*", "**/node_modules/@img/**/*"],
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains" },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
          { key: "Cross-Origin-Resource-Policy", value: "same-origin" },
          { key: "Referrer-Policy", value: "no-referrer" },
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
        ],
      },
    ];
  },
};

export default config;

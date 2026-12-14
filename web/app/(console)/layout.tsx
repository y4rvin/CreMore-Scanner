/* 콘솔 공통 레이아웃: 글꼴(Pretendard)·메타데이터·화면 설정, 첫 그리기 전 저장된 테마 적용 */
import type { Metadata, Viewport } from "next";
import localFont from "next/font/local";
import { headers } from "next/headers";

export const dynamic = "force-dynamic";

import "./console.css";
import "./console-v7.css";
import "./console-glass.css";
import "./console-rules.css";
import "./console-check-settings.css";
import "./console-run-detail.css";
import "@/console/onboarding/gitlab-tour.css";
import { THEME_INIT_SCRIPT } from "@/lib/theme-script";

// Pretendard(SIL Open Font License 1.1, fonts/Pretendard-LICENSE.txt), KS X 1001 글자만 담은 부분 글꼴
const pretendard = localFont({
  src: [
    { path: "./fonts/Pretendard-Regular.subset.woff2", weight: "400", style: "normal" },
    { path: "./fonts/Pretendard-Medium.subset.woff2", weight: "500", style: "normal" },
    { path: "./fonts/Pretendard-SemiBold.subset.woff2", weight: "600", style: "normal" },
  ],
  variable: "--font-pretendard",
  display: "swap",
  preload: false,
  fallback: ["-apple-system", "Apple SD Gothic Neo", "Noto Sans KR", "Malgun Gothic", "sans-serif"],
});

/** 문서 제목·설명(Next.js가 head에 넣는다) */
export const metadata: Metadata = {
  title: "CreMore",
  description: "Credential inventory, exposure and remediation across cloud, code and SaaS",
};

/** 화면 설정: 모바일 폭과 안전 영역(viewportFit), 라이트·다크별 브라우저 테마 색 */
export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  viewportFit: "cover",
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#f1f6ff" },
    { media: "(prefers-color-scheme: dark)", color: "#0a0a0c" },
  ],
};

/**
 * 콘솔 페이지 공통 HTML 뼈대
 *
 * @param children 콘솔 페이지 내용
 */
export default async function ConsoleLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  const nonce = (await headers()).get("x-nonce") ?? undefined;
  // 인라인 스크립트가 첫 그리기 전에 저장된 테마를 적용하고, React는 그 속성을 그대로 둔다(suppressHydrationWarning)
  return <html lang="ko" className={pretendard.variable} suppressHydrationWarning>
    <head><script nonce={nonce} dangerouslySetInnerHTML={{ __html: THEME_INIT_SCRIPT }} /></head>
    <body>{children}</body>
  </html>;
}

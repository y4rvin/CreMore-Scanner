/* GitHub에 App 만들기에서 GitHub가 관리자를 돌려보내는 페이지(주소에 code가 붙어 온다) */
import type { Metadata } from "next";

import { GitHubAppPage } from "@/console/views/integrations/github-app";

// 주소에 code가 실려 오므로 referrer를 보내지 않고 검색 색인도 막는다
export const metadata: Metadata = { title: "GitHub App · CreMore", referrer: "no-referrer", robots: { index: false, follow: false } };

export default function Page() {
  return <GitHubAppPage />;
}

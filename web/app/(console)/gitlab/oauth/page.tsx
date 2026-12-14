import type { Metadata } from "next";
import { GitLabOAuthPage } from "@/console/views/integrations/gitlab-oauth";

export const metadata: Metadata = { title: "GitLab 연결 · CreMore", referrer: "no-referrer", robots: { index: false, follow: false } };

export default function Page() {
  return <GitLabOAuthPage />;
}

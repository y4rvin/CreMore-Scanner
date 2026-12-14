import type { Metadata } from "next";
import { SlackOAuthPage } from "@/console/views/integrations/slack-oauth";

export const metadata: Metadata = { title: "Slack 설치 · CreMore", referrer: "no-referrer", robots: { index: false, follow: false } };

export default function Page() {
  return <SlackOAuthPage />;
}

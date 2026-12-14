"use client";

import { useL } from "@/console/use-language";
import { Ic } from "@/console/icons";

export function SlackPrivateChannelNotice({ automatic = false }: { automatic?: boolean }) {
  const L = useL();
  return <aside className="slack-private-notice"><Ic name="lock" size={17} /><div>
    <b>{L("비공개 채널 봇 초대", "Bot invitation for private channels")}</b>
    <p>{automatic ? L("초대 후 목록을 약 30초마다 자동 갱신합니다. 채널이 나타나면 감시를 켜세요.", "After an invitation, this list refreshes about every 30 seconds. Turn monitoring on when the channel appears.")
      : L("Slack에서 봇을 초대한 비공개 채널만 목록에 표시됩니다.", "Only private channels that have invited the bot can be listed.")}</p>
    <details className="slack-details"><summary>{L("비공개 채널 초대 방법", "How to invite the bot")}</summary>
      <p>{L("Slack의 해당 비공개 채널에서 채널 이름 → 에이전트 및 앱(또는 통합) → 앱 추가로 연결된 CreMore 봇을 초대하세요.",
        "In the private Slack channel, open the channel name → Agents & apps (or Integrations) → Add apps and invite the connected CreMore bot.")}</p>
      <p>{L("초대만으로 감시가 켜지지 않습니다. 감시 채널과 켜기·끄기는 ‘실시간 DLP’에서 고르세요.",
        "Invitation alone does not enable monitoring. Choose watched channels and turn them on under Live DLP.")}</p>
    </details>
  </div></aside>;
}

import { monitoringChannels, type SlackChannel } from "./slack-channel-model";

export type SlackChannelPage = { channels: SlackChannel[]; next_cursor: string; private_channels_available: boolean;
  connection: { team_id: string; bot_id: string } };
type SlackChannelInventory = { channels: SlackChannel[]; privateAvailable: boolean };

/** Metadata only. Follow every page so an invited private channel is not hidden behind page one. */
export async function readSlackChannelInventory(read: (cursor: string) => Promise<SlackChannelPage>, teamId: string,
  current: () => boolean): Promise<SlackChannelInventory | null> {
  const channels: SlackChannel[] = [];
  const cursors = new Set<string>();
  let cursor = ""; let botId: string | null = null; let privateAvailable = true;
  for (let pageNumber = 0; pageNumber < 100; pageNumber++) {
    if (!current()) return null;
    const page = await read(cursor);
    if (!current()) return null;
    if (page.connection.team_id !== teamId || (botId !== null && page.connection.bot_id !== botId)) {
      throw Error("SLACK_CHANNEL_INVENTORY_CHANGED");
    }
    botId = page.connection.bot_id;
    privateAvailable = privateAvailable && page.private_channels_available;
    channels.push(...page.channels);
    cursor = page.next_cursor;
    if (!cursor) return { channels: monitoringChannels(channels, []), privateAvailable };
    if (cursors.has(cursor)) break;
    cursors.add(cursor);
  }
  throw Error("SLACK_CHANNEL_INVENTORY_INCOMPLETE");
}

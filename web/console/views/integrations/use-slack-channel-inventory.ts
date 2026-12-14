"use client";

import { useEffect, useRef, useState } from "react";
import { send } from "@/console/data";
import { POLL_STANDARD_MS } from "@/lib/client-config";
import { monitoringChannels, type SlackChannel } from "./slack-channel-model";
import { readSlackChannelInventory, type SlackChannelPage } from "./slack-channel-inventory";

type Snapshot = { teamId: string | null; channels: SlackChannel[]; privateAvailable: boolean; loaded: boolean;
  busy: boolean; checkedAt: string | null; error: unknown };
const empty = (teamId: string | null): Snapshot => ({ teamId, channels: [], privateAvailable: true,
  loaded: false, busy: false, checkedAt: null, error: null });

/** Visible DLP inventory only; discovery never joins channels, enables monitoring, or reads messages. */
export function useSlackChannelInventory(teamId: string | null, active: boolean, disabled: boolean) {
  const [snapshot, setSnapshot] = useState<Snapshot>(() => empty(teamId));
  const refresh = useRef<() => void>(() => {});
  const paused = useRef(disabled);
  const revision = useRef(0);
  paused.current = disabled;

  useEffect(() => {
    refresh.current = () => {};
    if (!active || !teamId) return;
    let alive = true; let running = false; let failures = 0; let retryAt = 0;
    let timer: number | undefined;
    const schedule = () => {
      window.clearTimeout(timer);
      if (alive) timer = window.setTimeout(() => void load(), Math.max(POLL_STANDARD_MS, retryAt - Date.now()));
    };
    async function load() {
      if (!alive || running) return;
      if (document.visibilityState !== "visible" || paused.current || Date.now() < retryAt) { schedule(); return; }
      running = true;
      const started = revision.current;
      const current = () => alive && started === revision.current;
      setSnapshot(value => ({ ...(value.teamId === teamId ? value : empty(teamId)), busy: true }));
      try {
        const value = await readSlackChannelInventory(cursor => send<SlackChannelPage>("settings/slack/channels", "POST", { cursor }), teamId!, current);
        if (value && current()) {
          failures = 0; retryAt = 0;
          setSnapshot({ teamId, ...value, loaded: true, busy: false, checkedAt: new Date().toISOString(), error: null });
        }
      } catch (error) {
        if (current()) {
          failures++;
          retryAt = Date.now() + POLL_STANDARD_MS * Math.min(2 ** failures, 10);
          setSnapshot(value => ({ ...(value.teamId === teamId ? value : empty(teamId)), error }));
        }
      } finally {
        running = false;
        if (alive) { setSnapshot(value => ({ ...value, busy: false })); schedule(); }
      }
    }
    const onVisible = () => { if (document.visibilityState === "visible") void load(); };
    refresh.current = () => { retryAt = 0; void load(); };
    void load();
    window.addEventListener("focus", onVisible);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      alive = false;
      refresh.current = () => {};
      window.clearTimeout(timer);
      window.removeEventListener("focus", onVisible);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [teamId, active]);

  function merge(channels: SlackChannel[], privateAvailable?: boolean) {
    // A join result must not be overwritten by an older in-flight inventory snapshot.
    revision.current++;
    setSnapshot(value => {
      const current = value.teamId === teamId ? value : empty(teamId);
      return { ...current, privateAvailable: privateAvailable ?? current.privateAvailable,
        channels: monitoringChannels(channels, privateAvailable === undefined ? current.channels : []),
        loaded: true, error: null };
    });
  }
  return { ...(snapshot.teamId === teamId ? snapshot : empty(teamId)), refresh: () => refresh.current(), merge };
}

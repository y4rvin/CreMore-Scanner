"use client";

import { createContext, type ReactNode, useContext, useEffect, useRef, useState } from "react";
import { POLL_SLOW_MS } from "@/lib/client-config";
import { CONNECTIONS_PATH, type Health, type ProviderConnection } from "@/console/connection-model";
import { useApi } from "@/console/data";
import { LIVE_DLP_REFRESH_MS, type SlackConnectionStatus } from "@/console/slack-presentation";

const ConnectionStatus = createContext<ReturnType<typeof useConnectionReads> | null>(null);

function useConnectionReads(enabled: boolean, dashboard: boolean) {
  const mounted = useRef(false);
  const [refreshKey, setRefreshKey] = useState(0);
  useEffect(() => {
    if (dashboard && mounted.current) setRefreshKey(value => value + 1);
    mounted.current = true;
  }, [dashboard]);
  const health = useApi<Health & { slack?: SlackConnectionStatus }>(enabled ? "operations/connections" : null, {
    every: dashboard ? LIVE_DLP_REFRESH_MS : POLL_SLOW_MS, refreshKey,
  });
  const connections = useApi<ProviderConnection[]>(enabled ? CONNECTIONS_PATH : null, {
    every: POLL_SLOW_MS, refreshKey,
  });
  return { health, connections };
}

/** 세션 아래에서 두 조회를 한 번씩 시작하고 알림과 대시보드에 전달한다. */
export function ConnectionStatusProvider({ enabled, dashboard, children }: { enabled: boolean; dashboard: boolean; children: ReactNode }) {
  return <ConnectionStatus.Provider value={useConnectionReads(enabled, dashboard)}>{children}</ConnectionStatus.Provider>;
}

export function useConnectionStatus() {
  const status = useContext(ConnectionStatus);
  if (!status) throw new Error("ConnectionStatusProvider is required");
  return status;
}

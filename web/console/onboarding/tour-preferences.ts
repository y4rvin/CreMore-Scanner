import { CONNECT_TOUR_SNOOZE_MS, CONNECT_TOUR_SNOOZE_STORAGE_KEY } from "@/lib/client-config";

/** Only an expiry timestamp is stored; no account or credential data. */
export function readTourSnooze(storage: Pick<Storage, "getItem" | "removeItem">, now = Date.now()): number {
  try {
    const saved = storage.getItem(CONNECT_TOUR_SNOOZE_STORAGE_KEY);
    if (saved === null) return 0;
    const until = Number(saved);
    if (Number.isSafeInteger(until) && until > now && until - now <= CONNECT_TOUR_SNOOZE_MS) return until;
    storage.removeItem(CONNECT_TOUR_SNOOZE_STORAGE_KEY);
  } catch { /* Storage access may be disabled; the guide remains available. */ }
  return 0;
}

/** Let the caller report a failed write rather than promise a preference that was not saved. */
export function snoozeTour(storage: Pick<Storage, "setItem">, now = Date.now()): number {
  const until = now + CONNECT_TOUR_SNOOZE_MS;
  storage.setItem(CONNECT_TOUR_SNOOZE_STORAGE_KEY, String(until));
  return until;
}

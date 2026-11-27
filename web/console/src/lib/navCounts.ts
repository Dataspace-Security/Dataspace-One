/**
 * The sidebar's live counts (open incidents, pending requests) are fetched
 * once per page; this tells the sidebar when they may have changed, so a
 * decision or a triage shows in the badges at once rather than after a
 * reload. lib/api.ts announces after every successful change to an
 * incident or an exception request, whichever page made it.
 */
const countsChanged = new EventTarget();

/** Whether a successful request to `path` with `method` can move a count. */
export function changesNavCounts(path: string, method: string | undefined): boolean {
  const m = (method ?? "GET").toUpperCase();
  if (m === "GET" || m === "HEAD") return false;
  return /^\/api\/v1\/(incidents|approvals)(\/|\?|$)/.test(path);
}

/** Call after something that may change the sidebar's counts. */
export function announceNavCountsChanged(): void {
  countsChanged.dispatchEvent(new Event("changed"));
}

/** Runs `listener` on every announcement; returns the unsubscribe. */
export function onNavCountsChanged(listener: () => void): () => void {
  countsChanged.addEventListener("changed", listener);
  return () => countsChanged.removeEventListener("changed", listener);
}

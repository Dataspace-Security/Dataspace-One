/**
 * The sidebar's live counts (open incidents, pending requests) are fetched
 * once per page; this tells the sidebar when they may have changed, so a
 * decision or a triage shows in the badges at once rather than after a
 * reload. lib/api.ts announces after every successful change to an
 * incident or an exception request, whichever page made it.
 */
const countsChanged = new EventTarget();

/** Whether a successful request to `path` with `method` can move a count. */
export function changesNavCounts(
  path: string,
  method: string | undefined,
): boolean {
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

/**
 * The same pattern for the Settings tab counts (members, open invitations,
 * playbooks; components/SectionTabs.tsx): a successful change to an account,
 * an invitation or a playbook may move one, so the tabs re-read them.
 */
const settingsCountsChanged = new EventTarget();

/** Whether a successful request to `path` with `method` can move a
 *  Settings tab count. */
export function changesSettingsCounts(
  path: string,
  method: string | undefined,
): boolean {
  const m = (method ?? "GET").toUpperCase();
  if (m === "GET" || m === "HEAD") return false;
  // detectors, fingerprints and datasets: the Data types tab counts
  // (Your patterns, Your documents, Datasets) re-read the same way.
  return /^\/api\/v1\/(users|invitations|playbooks|detectors|fingerprints|datasets)(\/|\?|$)/.test(
    path,
  );
}

/** Call after something that may change the Settings tab counts. */
export function announceSettingsCountsChanged(): void {
  settingsCountsChanged.dispatchEvent(new Event("changed"));
}

/** Runs `listener` on every announcement; returns the unsubscribe. */
export function onSettingsCountsChanged(listener: () => void): () => void {
  settingsCountsChanged.addEventListener("changed", listener);
  return () => settingsCountsChanged.removeEventListener("changed", listener);
}

import { api, type ClassifierEntry } from "./api";

/**
 * The counts beside the Data types tabs (data-types.html: "Built-in
 * identifiers 9 · Fingerprints 3 · …"), read from the same library list the
 * All data types table shows, so a tab never counts something its page does
 * not list. Keyed by each tab's address in lib/nav.ts.
 */
export function dataTypeTabCounts(
  list: readonly ClassifierEntry[],
): Record<string, number> {
  const n = (k: ClassifierEntry["kind"]) =>
    list.filter((c) => c.kind === k).length;
  return {
    "/data-types": list.length,
    "/data-types/fingerprints": n("fingerprint"),
    "/data-types/detectors": n("custom_detector"),
    "/data-types/datasets": n("dataset"),
  };
}

/** The Data types pages, under their addresses old and new. */
export const DATA_TYPES_PATH =
  /^\/(data-types|classifiers|fingerprints|detectors|datasets)(\/|$)/;

/** The counts, or none when the list cannot be read (a tab shows no count
 *  rather than a guess). */
export function readDataTypeTabCounts(): Promise<Record<string, number>> {
  return api
    .classifiers()
    .then(dataTypeTabCounts)
    .catch(() => ({}));
}

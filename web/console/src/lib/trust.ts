import type { TrustCertStatus } from "./api";

/**
 * The tone a certification status takes. Only a completed one is "good":
 * an audit in progress is not yet assurance, and the page must not colour it
 * as if it were.
 */
export function certTone(status: TrustCertStatus): "good" | "info" | "neutral" {
  if (status === "complete") return "good";
  if (status === "in_progress") return "info";
  return "neutral";
}

/**
 * A link from the trust data is followed only when it is https:// or a
 * site-relative path. The server refuses anything else when it loads the
 * data; this is the second lock on the same door.
 */
export function safeLink(url: string): string | null {
  if (!url) return null;
  if (url.startsWith("/") && !url.startsWith("//")) return url;
  try {
    const u = new URL(url);
    return u.protocol === "https:" ? url : null;
  } catch {
    return null;
  }
}

/** The anchor an advisory has on the console's /trust page. */
export function advisoryAnchor(id: string): string {
  return `advisory-${id}`;
}

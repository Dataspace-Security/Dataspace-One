import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Link } from "react-router-dom";
import { X } from "lucide-react";
import type { ReleaseEntry } from "../lib/api";
import {
  RELEASE_FILTERS,
  filterReleases,
  isUnread,
  kindLabel,
  kindTone,
  type ReleaseFilter,
} from "../lib/status";
import { useModalFocus } from "../lib/useModalFocus";
import { Chip } from "./ui";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
// Maps the domain tone names (lib/*.ts) onto shadcn badge variants, so a
// status badge keeps its meaning on the new primitives.
function badgeVariant(
  tone: string,
): "success" | "warning" | "destructive" | "muted" | "secondary" | "info" {
  switch (tone) {
    case "good":
    case "success":
      return "success";
    case "warning":
    case "serious":
      return "warning";
    case "critical":
      return "destructive";
    case "info":
      return "info";
    default:
      return "muted";
  }
}

/**
 * The "What changed" panel: a slide-over opened from the version in the
 * sidebar footer.
 *
 * A dialog, with the three things that make one usable from the keyboard:
 * focus moves into it when it opens, Escape closes it, and the backdrop is a
 * click target that closes it too. The entries come from the release notes
 * embedded in the server; the unread dots come from the one thing the server
 * stores about this person's reading, which "Mark all read" moves forward.
 */
export function ReleaseNotes({
  releases,
  lastSeen,
  onMarkRead,
  onClose,
}: {
  releases: ReleaseEntry[];
  /** The version this person last marked read; "" for never. */
  lastSeen: string;
  /** Marks everything read up to the newest version. Resolves when stored. */
  onMarkRead: () => Promise<void>;
  onClose: () => void;
}) {
  const [filter, setFilter] = useState<ReleaseFilter>("all");
  const [marking, setMarking] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const closeRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLElement>(null);

  // Before the effect below, so it remembers the version button that opened
  // the panel and not the panel's own close button.
  useModalFocus(panelRef);

  useEffect(() => {
    closeRef.current?.focus();
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);

  const shown = filterReleases(releases, filter);
  const unread = releases.filter((r) =>
    isUnread(releases, r.version, lastSeen),
  ).length;

  const markRead = async () => {
    setMarking(true);
    setError(undefined);
    try {
      await onMarkRead();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not mark as read");
    } finally {
      setMarking(false);
    }
  };

  // Rendered into <body>, not where the sidebar mounts it. The sidebar is
  // position: sticky, which makes it a stacking context of its own, and the
  // top bar is a later one with a z-index: left inside the sidebar, this
  // panel's z-index only ranked it among the sidebar's children, so the top
  // bar was painted over its header -- a click on Close landed on Sign out,
  // and one on "Mark all read" changed the theme.
  return createPortal(
    <>
      <div className="release-backdrop" onClick={onClose} aria-hidden="true" />
      <aside
        ref={panelRef}
        className="release-panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby="release-panel-title"
      >
        <div className="release-head">
          <div className="release-head-text">
            <strong id="release-panel-title">What changed</strong>
            <span className="muted">
              Release notes for this build · opens from the version in the
              sidebar
            </span>
          </div>
          <Button
            variant="outline"
            size="sm"
            type="button"
            onClick={markRead}
            disabled={unread === 0 || marking}
            title={
              unread === 0
                ? "Everything here has been read"
                : "Mark every entry as read"
            }
          >
            {unread === 0 ? "All read" : marking ? "Marking…" : "Mark all read"}
          </Button>
          <Button
            variant="outline"
            size="sm"
            className="release-close"
            ref={closeRef}
            type="button"
            onClick={onClose}
            aria-label="Close release notes"
          >
            <X size={14} strokeWidth={2.25} aria-hidden="true" />
          </Button>
        </div>

        <div className="release-filters">
          {RELEASE_FILTERS.map((f) => (
            <Chip
              key={f.value}
              on={filter === f.value}
              onClick={() => setFilter(f.value)}
            >
              {f.label}
            </Chip>
          ))}
        </div>

        {error ? <div className="notice notice-error">{error}</div> : null}

        <div className="release-list">
          {shown.length === 0 ? (
            <div className="empty">
              {filter === "deprecation"
                ? "No deprecations announced."
                : "Nothing of this kind in the notes."}
            </div>
          ) : (
            shown.map((r, i) => (
              <ReleaseRow
                key={`${r.version}-${i}`}
                entry={r}
                unread={isUnread(releases, r.version, lastSeen)}
                onFollow={onClose}
              />
            ))
          )}
        </div>

        <span className="muted release-foot">
          Agent releases are listed separately on Software, since they roll out
          per ring and your fleet may be on several versions.
        </span>
      </aside>
    </>,
    document.body,
  );
}

function ReleaseRow({
  entry: r,
  unread,
  onFollow,
}: {
  entry: ReleaseEntry;
  unread: boolean;
  onFollow: () => void;
}) {
  return (
    <div className="release-row">
      <span className="release-when">
        {shortDate(r.date)}
        <br />
        <span className="mono">{r.version}</span>
      </span>
      <div className="release-body">
        <span className="release-title">
          {unread ? (
            <span className="release-unread" aria-label="Unread" role="img" />
          ) : null}
          {r.title}
          <Badge variant={badgeVariant(kindTone(r.kind))}>
            <span
              className="size-1.5 shrink-0 rounded-full bg-current"
              aria-hidden="true"
            />
            {kindLabel(r.kind)}
          </Badge>
        </span>
        <span className="muted release-text">{r.body}</span>
        {r.link ? (
          <Link className="release-link" to={r.link.path} onClick={onFollow}>
            {r.link.label} →
          </Link>
        ) : null}
      </div>
    </div>
  );
}

/** "2026-10-01" as "1 Oct": the panel is narrow, and the version beneath
 *  carries the year. */
function shortDate(date: string): string {
  const d = new Date(`${date}T00:00:00`);
  return Number.isNaN(d.getTime())
    ? date
    : d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
}

import { useEffect, useState } from "react";
import { Building2, Search } from "lucide-react";
import { api, type LicenseState, type SessionInfo } from "../lib/api";
import { shortcutHint } from "../lib/palette";
import { workspaceSummary } from "../lib/workspace";
import { ThemeToggle } from "./ui";

/**
 * The strip above every page: which workspace this is, the theme, sign out.
 *
 * The workspace chip is the one piece of fleet state that follows a person
 * everywhere. It carries the seat count so a licence near its cap is seen on
 * whatever page someone happens to be on, in amber, before the day the
 * fleet stops enrolling. Everything else about the workspace belongs on its
 * own page; the chip only says where you are.
 *
 * The search box is a doorway, not a field: clicking it or typing into it
 * opens the command palette with whatever was typed, and the palette takes
 * the focus from there. The box itself never holds text.
 */
export function Topbar({
  session,
  tenantName,
  onSignOut,
  onSearch,
}: {
  session: SessionInfo;
  tenantName?: string;
  onSignOut: () => void;
  /** Open the command palette, with this text already in it. */
  onSearch: (text: string) => void;
}) {
  const [license, setLicense] = useState<LicenseState | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .license()
      .then((s) => {
        if (!cancelled) setLicense(s);
      })
      // Silent on purpose: without it the chip still names the tenant.
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  const ws = workspaceSummary(session, license, tenantName);

  return (
    <div className="topbar">
      <span
        className="workspace-chip"
        data-tone={ws.tone}
        title={ws.title}
        aria-label={ws.title}
      >
        <span className="workspace-chip-mark" aria-hidden="true">
          <Building2 size={13} strokeWidth={2.25} />
        </span>
        <span className="workspace-chip-name">{ws.name}</span>
        {ws.meta ? (
          <span className="workspace-chip-meta">{ws.meta}</span>
        ) : null}
      </span>
      <span className="topbar-spacer" />
      <label className="topbar-search" title="Search, or press the shortcut">
        <Search size={14} strokeWidth={2} aria-hidden="true" />
        <input
          type="text"
          value=""
          placeholder="Search devices, users, incidents…"
          aria-label="Search devices, users, incidents"
          autoComplete="off"
          onChange={(e) => onSearch(e.target.value)}
          onClick={() => onSearch("")}
          onKeyDown={(e) => {
            if (e.key === "Enter") onSearch("");
          }}
        />
        <kbd className="kbd" aria-hidden="true">
          {shortcutHint(navigator.platform)}
        </kbd>
      </label>
      <ThemeToggle />
      <button className="button button-small" onClick={onSignOut}>
        Sign out
      </button>
    </div>
  );
}

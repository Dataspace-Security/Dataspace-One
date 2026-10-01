import { useEffect, useState } from "react";
import { Building2 } from "lucide-react";
import { api, type LicenseState, type SessionInfo } from "../lib/api";
import { workspaceSummary } from "../lib/workspace";
import { useLayout } from "../lib/useMediaQuery";
import { ThemeToggle } from "./ui";

/**
 * The strip above every page: which workspace this is, the theme, sign out.
 *
 * The workspace chip is the one piece of fleet state that follows a person
 * everywhere. It carries the seat count so a licence near its cap is seen on
 * whatever page someone happens to be on, in amber, before the day the
 * fleet stops enrolling. Everything else about the workspace belongs on its
 * own page; the chip only says where you are.
 */
export function Topbar({
  session,
  tenantName,
  onSignOut,
}: {
  session: SessionInfo;
  tenantName?: string;
  onSignOut: () => void;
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
  // On a phone the sign-out button moves into the More sheet (Sidebar.tsx):
  // the chip, the theme toggle and a third control do not fit in 390px at a
  // tappable size, and signing out is the rarest of the three.
  const layout = useLayout();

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
      <ThemeToggle />
      {layout !== "phone" ? (
        <button className="button button-small" onClick={onSignOut}>
          Sign out
        </button>
      ) : null}
    </div>
  );
}

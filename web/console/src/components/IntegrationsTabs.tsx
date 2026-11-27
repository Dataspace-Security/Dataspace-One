import { NavLink, useLocation } from "react-router-dom";
import { cn } from "@/lib/utils";

/**
 * The tab strip across the top of the three Integration pages: SIEM,
 * Ticketing and Playbooks live on their own routes (/siem, /ticketing,
 * /playbooks) but read as one place in Settings. Each page renders this in
 * its PageHeader's `tabs` slot, so the three stay two clicks apart and the
 * active one is always marked. The Playbooks count is left to the caller,
 * who knows it.
 */
const TABS: readonly { to: string; label: string }[] = [
  { to: "/siem", label: "SIEM" },
  { to: "/ticketing", label: "Ticketing" },
  { to: "/playbooks", label: "Playbooks" },
];

export function IntegrationsTabs({
  playbookCount,
}: {
  /** When known, the number of playbooks, shown as a pill on its tab. */
  playbookCount?: number;
}) {
  const { pathname } = useLocation();
  return (
    <nav className="flex gap-1 overflow-x-auto" aria-label="Integration pages">
      {TABS.map((t) => {
        const active = pathname === t.to;
        return (
          <NavLink
            key={t.to}
            to={t.to}
            aria-current={active ? "page" : undefined}
            className={cn(
              "relative inline-flex shrink-0 items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-semibold",
              active
                ? "bg-selection text-selection-foreground"
                : "text-foreground-secondary hover:bg-muted/40 hover:text-foreground",
            )}
          >
            {t.label}
            {t.to === "/playbooks" && playbookCount != null ? (
              <span
                className={cn(
                  "rounded-full px-1.5 py-0.5 text-[10.5px] tabular-nums",
                  active
                    ? "bg-primary text-primary-foreground"
                    : "bg-muted text-foreground-secondary",
                )}
              >
                {playbookCount}
              </span>
            ) : null}
            {active ? (
              <span
                aria-hidden="true"
                className="absolute inset-x-0 -bottom-[3px] h-[3px] rounded-full bg-primary"
              />
            ) : null}
          </NavLink>
        );
      })}
    </nav>
  );
}

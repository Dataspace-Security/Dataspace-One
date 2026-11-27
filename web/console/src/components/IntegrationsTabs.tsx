import { useContext } from "react";
import { Link, NavLink, useLocation } from "react-router-dom";
import { Lock } from "lucide-react";
import { cn } from "@/lib/utils";
import { allItems, itemState, type NavItem } from "../lib/nav";
import { PlanContext } from "./PlanNotice";

/**
 * The tab strip across the top of the three Integration pages: SIEM,
 * Ticketing and Playbooks live on their own routes (/siem, /ticketing,
 * /playbooks) but read as one place in Settings. Each page renders this in
 * its PageHeader's `tabs` slot, so the three stay two clicks apart and the
 * active one is always marked. The Playbooks count is left to the caller,
 * who knows it.
 *
 * This is the one strip on those pages: the shell's own settings strip
 * (SectionTabs) keeps its "All settings" link there but not its row of the
 * same three tabs (styles.css, `[data-slot="integrations-tabs"]`).
 *
 * A page the plan does not include is marked the way the sidebar and the
 * settings tabs mark it: a lock and the plan that includes it ("Available
 * on Team"), not a link, with "See plans" beside it for an owner. The gate
 * is read from the nav model (lib/nav.ts) and the account the shell
 * already holds, so the three never disagree.
 */
const PATHS = ["/siem", "/ticketing", "/playbooks"] as const;

const ITEMS: readonly NavItem[] = PATHS.map(
  (to) => allItems().find((it) => it.to === to)!,
);

export function IntegrationsTabs({
  playbookCount,
}: {
  /** When known, the number of playbooks, shown as a pill on its tab. */
  playbookCount?: number;
}) {
  const { pathname } = useLocation();
  const { account, isOwner } = useContext(PlanContext);
  const ctx = { products: account?.products };
  return (
    <nav
      className="flex flex-wrap gap-1"
      aria-label="Integration pages"
      data-slot="integrations-tabs"
    >
      {ITEMS.map((t) => {
        const active = pathname === t.to;
        // "hidden" here only means the account has not loaded yet: the tab
        // stays a plain link until the gate can be told.
        const locked = itemState(t, ctx) === "locked";
        const underline = active ? (
          <span
            aria-hidden="true"
            className="absolute inset-x-0 -bottom-[3px] h-[3px] rounded-full bg-primary"
          />
        ) : null;
        if (locked) {
          return (
            <span key={t.to} className="inline-flex shrink-0 items-center gap-1.5">
              <span
                aria-disabled="true"
                aria-current={active ? "page" : undefined}
                title={`${t.label}: ${t.locked}`}
                className={cn(
                  "relative inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-semibold text-foreground-secondary",
                  active ? "bg-selection" : "cursor-not-allowed",
                )}
              >
                <Lock size={12} strokeWidth={2.25} aria-hidden="true" />
                {t.label}
                <span className="section-tab-plan">{t.locked}</span>
                {underline}
              </span>
              {isOwner ? (
                <Link className="section-tab-upgrade" to="/billing">
                  See plans
                </Link>
              ) : null}
            </span>
          );
        }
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
            {underline}
          </NavLink>
        );
      })}
    </nav>
  );
}

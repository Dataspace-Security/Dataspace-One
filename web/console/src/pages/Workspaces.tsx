import { useState } from "react";
import { Link } from "react-router-dom";
import {
  Building2,
  CircleCheck,
  Gauge,
  Link2,
  Lock,
  MonitorSmartphone,
  Plus,
  Siren,
  X,
  Check,
} from "lucide-react";
import { motion } from "motion/react";
import { api, type WorkspaceRow } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { cn } from "@/lib/utils";
import { Button, buttonVariants } from "@/components/ui/button";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import {
  WORKSPACE_TABS,
  enforcementBadge,
  filterByTab,
  hueOf,
  incidentBadge,
  initials,
  nearCap,
  seatLabel,
  seatPercent,
  tabCounts,
  totals,
  type WorkspaceTab,
} from "../lib/workspaces";
import { Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { InfoTooltip } from "../components/InfoTooltip";
import { EmptyState } from "../components/EmptyState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { BandIcon, type BandTone } from "./bandIcon";

const CARD = "rounded-lg border border-border bg-card shadow-sm";

/**
 * Every tenant the signed-in person belongs to, one card each.
 *
 * No nav item: the switcher in the top bar is how this page is reached, and
 * a person with one workspace has no reason to come here. Switching is a
 * real switch -- a new session in that tenant, the current one ended -- so
 * the whole app reloads afterwards rather than trying to swap state under
 * every page at once.
 */
export function Workspaces({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [tab, setTab] = useState<WorkspaceTab>("all");
  const [switching, setSwitching] = useState<WorkspaceRow | null>(null);
  const [error, setError] = useState<string | undefined>();
  const stagger = useStaggerContainer();

  // Polled: the copy above the cards promises it.
  const list = useAsync(() => api.workspaces(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });

  const open = async (w: WorkspaceRow) => {
    setSwitching(w);
    setError(undefined);
    try {
      await api.switchWorkspace(w.slug);
      // The session this page was loaded under no longer exists. Start over
      // at the overview of the workspace just joined.
      window.location.assign(import.meta.env.BASE_URL);
    } catch (err) {
      setSwitching(null);
      setError(err instanceof Error ? err.message : "Could not switch");
    }
  };

  const rows = list.data?.workspaces ?? [];
  const t = totals(rows);
  const counts = tabCounts(rows);
  const visible = filterByTab(rows, tab);
  const firstLoad = list.loading && !list.data;

  const cells: StatCell[] = [
    {
      key: "workspaces",
      icon: <BandIcon icon={Building2} tone="teal" />,
      value: t.workspaces,
      label: `workspaces · ${t.owned} as owner`,
    },
    {
      key: "incidents",
      icon: <BandIcon icon={Siren} tone={t.overdueIncidents > 0 ? "danger" : "indigo"} />,
      value: t.openIncidents,
      label: `open incidents, all · ${t.overdueIncidents} overdue`,
    },
    {
      key: "devices",
      icon: <BandIcon icon={MonitorSmartphone} tone="ok" />,
      valueLabel: t.devices.toLocaleString("en-IN"),
      label: `devices, all · ${t.notReporting} not reporting`,
    },
    {
      key: "near-cap",
      icon: <BandIcon icon={Gauge} tone={t.nearCap > 0 ? "warn" : "indigo"} />,
      value: t.nearCap,
      label: "seats near cap · within 10 of the limit",
      hint: "Workspaces within 10 seats of the plan limit, or over it.",
    },
  ];

  const tabs = (
    <div
      role="tablist"
      aria-label="Filter"
      className="inline-flex flex-wrap items-center gap-0.5 rounded-md border border-border bg-muted p-[3px]"
    >
      {WORKSPACE_TABS.map((o) => {
        const on = o.value === tab;
        return (
          <button
            key={o.value}
            type="button"
            role="tab"
            aria-selected={on}
            onClick={() => setTab(o.value)}
            className={cn(
              "inline-flex h-7 items-center gap-1.5 rounded-[6px] px-3 text-[13px] whitespace-nowrap transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
              on
                ? "bg-gradient-to-b from-primary to-primary-hover font-semibold text-primary-foreground shadow-[0_1px_3px_color-mix(in_srgb,var(--primary)_40%,transparent)] dark:from-primary-hover dark:to-primary"
                : "font-medium text-foreground-secondary hover:bg-primary/10 hover:text-foreground",
            )}
          >
            {o.label}
            <span
              className={cn(
                "rounded-full px-1.5 text-[11px] tabular-nums",
                on
                  ? "bg-primary-foreground/20"
                  : "bg-tone-neutral-bg text-foreground-secondary",
              )}
            >
              {counts[o.value]}
            </span>
          </button>
        );
      })}
    </div>
  );

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Workspaces"
          description="Workspaces your account can reach. Each one is separate, with its own devices, policies, people and data."
          actions={
            // The filter is a product feature the mockup lacks; it sits at
            // the start of the actions, before the mockup's one button.
            <div className="flex flex-wrap items-center justify-end gap-2">
              {tabs}
              <InfoTooltip text="Opens sign-up for a new workspace; nothing is created until you confirm there.">
                <Link className={buttonVariants({ variant: "default", className: "px-3.5" })} to="/signup">
                  <Plus aria-hidden="true" /> Create workspace
                </Link>
              </InfoTooltip>
            </div>
          }
        />
      </motion.div>

      {error ? <Notice tone="error">{error}</Notice> : null}
      {list.error ? <Notice tone="error">{list.error}</Notice> : null}
      {switching ? (
        <Notice tone="success">
          Switching to {switching.name}. Every page will show that workspace.
        </Notice>
      ) : null}

      {firstLoad ? (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {Array.from({ length: 3 }).map((_, i) => (
            <BlockSkeleton key={i} rows={5} className="min-h-[240px]" />
          ))}
        </div>
      ) : visible.length === 0 ? (
        <motion.div variants={StaggerChildVariants} className={CARD}>
          <EmptyState
            title={
              rows.length === 0
                ? "You do not belong to any workspace."
                : tab === "owner"
                  ? "You own none of these workspaces."
                  : "Nothing needs attention."
            }
          />
        </motion.div>
      ) : (
        <motion.div
          variants={StaggerChildVariants}
          className="grid gap-4 md:grid-cols-2 xl:grid-cols-3"
        >
          {visible.map((w) => (
            <WorkspaceCard
              key={w.id}
              w={w}
              busy={switching !== null}
              onOpen={() => void open(w)}
            />
          ))}
        </motion.div>
      )}

      <motion.section
        variants={StaggerChildVariants}
        aria-label="Creating a workspace and what it shares"
        className={cn(CARD, "grid overflow-hidden xl:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]")}
      >
        <div className="flex flex-col gap-3 p-5">
          <h2 className="text-[15px] font-semibold tracking-tight text-foreground">
            Create a workspace
          </h2>
          <p className="text-[13px] text-foreground-secondary">
            Use a separate workspace for another country, a subsidiary or
            testing. Creating one signs this browser into it, with you as its
            owner.
          </p>
          <div>
            <Link className={buttonVariants({ variant: "default" })} to="/signup">
              <Plus aria-hidden="true" /> Create a workspace
            </Link>
          </div>
        </div>
        <div className="flex flex-col gap-3 border-t border-border bg-[color-mix(in_srgb,var(--muted)_30%,var(--card))] p-5 xl:border-t-0 xl:border-l">
          <h2 className="text-[15px] font-semibold tracking-tight text-foreground">
            What is shared between workspaces
          </h2>
          <p className="text-[13px] text-foreground-secondary">
            Very little: each workspace is its own tenant with its own data.
            This page shows only the headline counts of the ones you belong to.
          </p>
          <div className="mt-1 grid gap-4 sm:grid-cols-2">
            <div>
              <h3 className="mb-2 flex items-center gap-1.5 text-[12.5px] font-semibold text-foreground">
                <Link2 aria-hidden="true" className="size-3.5 text-link" /> Shared
              </h3>
              <ul className="m-0 flex list-none flex-col gap-[7px] p-0 text-[13px] leading-[1.45] text-foreground-secondary">
                <SharedItem ok>
                  Your email address: it is how this list finds you in each
                  workspace, once you have confirmed it here with an emailed code.
                </SharedItem>
              </ul>
            </div>
            <div>
              <h3 className="mb-2 flex items-center gap-1.5 text-[12.5px] font-semibold text-foreground">
                <Lock aria-hidden="true" className="size-3.5 text-muted-foreground" /> Not shared
              </h3>
              <ul className="m-0 flex list-none flex-col gap-[7px] p-0 text-[13px] leading-[1.45] text-foreground-secondary">
                <SharedItem>Your membership and role: you hold a separate one in each</SharedItem>
                <SharedItem>Your session: switching starts a new one there and ends this one</SharedItem>
                <SharedItem>Devices, policies, events and incidents</SharedItem>
                <SharedItem>API keys: each belongs to one workspace and cannot switch</SharedItem>
              </ul>
            </div>
          </div>
        </div>
      </motion.section>

      {/* The totals across every workspace: kept from the product, below
          the mockup's content, in the band's own style. */}
      <motion.section
        variants={StaggerChildVariants}
        aria-labelledby="ws-totals"
        className="flex min-w-0 flex-col gap-2.5"
      >
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h2 id="ws-totals" className="text-base font-semibold tracking-tight text-foreground">
            Across your workspaces
          </h2>
          <span className="text-xs text-muted-foreground sm:ml-auto">
            Counts refresh every 60 s · {t.devices.toLocaleString("en-IN")}{" "}
            devices across {t.workspaces} workspaces
          </span>
        </div>
        <StatBand cells={cells} loading={firstLoad} />
      </motion.section>
    </motion.div>
  );
}

function SharedItem({ ok, children }: { ok?: boolean; children: React.ReactNode }) {
  return (
    <li className="flex items-start gap-2">
      {ok ? (
        <Check aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-tone-success-dot" />
      ) : (
        <X aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
      )}
      <span>{children}</span>
    </li>
  );
}

/** The card's 40 px mark: solid teal for the workspace you are in, a tint
 *  chosen by slug for the others (the switcher's hue, the mockup's tile). */
const MARK_TONES: Record<1 | 2 | 3 | 4, BandTone> = { 1: "info", 2: "warn", 3: "ok", 4: "violet" };
const MARK_COLOR: Record<BandTone, string> = {
  ok: "var(--tone-success-dot)",
  danger: "var(--tone-danger-dot)",
  warn: "var(--tone-warning-dot)",
  info: "var(--chart-1)",
  violet: "var(--chart-5)",
  teal: "var(--chart-1)",
  indigo: "var(--chart-2)",
  neutral: "var(--muted-foreground)",
};

function CardMark({ w }: { w: WorkspaceRow }) {
  const color = MARK_COLOR[MARK_TONES[hueOf(w.slug)]];
  return (
    <span
      aria-hidden="true"
      className={cn(
        "grid size-10 shrink-0 place-items-center rounded-[11px] text-sm font-semibold",
        w.current &&
          "bg-gradient-to-b from-primary to-primary-hover text-primary-foreground dark:from-primary-hover dark:to-primary",
      )}
      style={
        w.current
          ? undefined
          : {
              color,
              background: `color-mix(in srgb, ${color} 12%, var(--card))`,
              boxShadow: `inset 0 0 0 1px color-mix(in srgb, ${color} 18%, transparent)`,
            }
      }
    >
      {initials(w.name)}
    </span>
  );
}

function WorkspaceCard({
  w,
  busy,
  onOpen,
}: {
  w: WorkspaceRow;
  busy: boolean;
  onOpen: () => void;
}) {
  const inc = incidentBadge(w);
  const enf = enforcementBadge(w);
  const pct = seatPercent(w);
  const plan = w.plan ? w.plan.charAt(0).toUpperCase() + w.plan.slice(1) : "";
  const role = w.role ? w.role.charAt(0).toUpperCase() + w.role.slice(1) : "";
  const devices =
    w.seats.max === null ? String(w.seats.used) : `${w.seats.used} of ${w.seats.max}`;
  return (
    <article
      aria-current={w.current ? "true" : undefined}
      aria-label={w.name}
      className={cn(
        CARD,
        "flex flex-col gap-3.5 p-5 transition",
        w.current
          ? "border-primary bg-[color-mix(in_srgb,var(--primary)_5%,var(--card))] shadow-[0_0_0_1px_var(--primary),0_0_0_5px_color-mix(in_srgb,var(--primary)_12%,transparent)]"
          : "hover:-translate-y-px hover:border-input",
      )}
    >
      <div className="flex items-center gap-3">
        <CardMark w={w} />
        <div className="min-w-0 flex-1">
          <h3 className="truncate text-[15px] font-semibold text-foreground">{w.name}</h3>
          <p className="truncate text-xs leading-[18px] text-muted-foreground">{w.slug}</p>
        </div>
        {w.current ? (
          <Link
            to="/"
            className="inline-flex items-center gap-[5px] rounded-sm text-[12.5px] font-semibold text-link hover:underline focus-visible:outline-2 focus-visible:outline-ring"
          >
            <CircleCheck aria-hidden="true" className="size-3.5 text-primary" />
            Current
          </Link>
        ) : null}
      </div>
      <dl className="m-0 grid grid-cols-[auto_minmax(0,1fr)] items-center gap-x-4 gap-y-2 text-[13.5px]">
        <dt className="text-muted-foreground">Region</dt>
        <dd className="m-0 truncate text-right text-foreground">{w.region}</dd>
        <dt className="text-muted-foreground">Plan</dt>
        <dd className="m-0 truncate text-right text-foreground">{plan}</dd>
        <dt className="text-muted-foreground">Devices</dt>
        <dd className="m-0 flex items-center justify-end gap-2 text-right tabular-nums text-foreground">
          {pct !== null ? (
            <span
              role="img"
              aria-label={`${seatLabel(w)} seats used`}
              className="block h-1.5 w-16 overflow-hidden rounded-full bg-muted"
            >
              <span
                className={cn(
                  "block h-full rounded-full",
                  nearCap(w) ? "bg-tone-warning-dot" : "bg-primary",
                )}
                style={{ width: `${pct}%` }}
              />
            </span>
          ) : null}
          {devices}
        </dd>
        <dt className="text-muted-foreground">Your role</dt>
        <dd className="m-0 truncate text-right text-foreground">{role}</dd>
      </dl>
      {/* The console's live extras, as the mockup's notes ask: fleet mode
          (with an emergency stop), open incidents and reporting devices. */}
      <div className="flex flex-wrap items-center gap-1.5 text-[12.5px] text-muted-foreground">
        <StatusChip tone={statusToneOf(enf.tone)} title={enf.title}>
          {enf.label}
        </StatusChip>
        <StatusChip tone={statusToneOf(inc.tone)}>{inc.label}</StatusChip>
        <span className="ml-auto tabular-nums">
          {w.reporting} / {w.seats.used} reporting
        </span>
      </div>
      <div
        className={cn(
          "mt-auto flex items-center gap-2 border-t pt-3.5",
          w.current ? "border-[color-mix(in_srgb,var(--primary)_30%,transparent)]" : "border-border",
        )}
      >
        <span className="min-w-0 flex-1 text-xs text-muted-foreground">
          {w.current ? "You're working here now" : `You are ${w.role} there`}
        </span>
        {w.current ? (
          <Link
            className={buttonVariants({
              variant: "outline",
              intent: "neutral",
              size: "sm",
              className: "h-[30px] px-2.5 text-[13px]",
            })}
            to="/settings"
          >
            Settings
          </Link>
        ) : (
          <InfoTooltip
            text={`Opens ${w.name} with your ${w.role} role there: this session ends and the console reloads in that workspace.`}
          >
            <Button size="sm" className="h-[30px] px-2.5 text-[13px]" disabled={busy} onClick={onOpen}>
              Switch
            </Button>
          </InfoTooltip>
        )}
      </div>
    </article>
  );
}

/** Two letters on a hue chosen by slug, shared with the switcher. */
export function WorkspaceMark({
  name,
  slug,
  size,
}: {
  name: string;
  slug: string;
  size?: "small" | "chip";
}) {
  return (
    <span
      className="ws-avatar"
      data-hue={hueOf(slug)}
      data-size={size}
      aria-hidden="true"
    >
      {initials(name)}
    </span>
  );
}

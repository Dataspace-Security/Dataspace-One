import { useState, type ReactNode } from "react";
import { ChevronRight } from "lucide-react";
import { api, type PatchPackage } from "../../lib/api";
import { useAsync } from "../../lib/useAsync";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { DateTimeField } from "../../components/date-time";
import { Notice } from "../../components/ui";

/**
 * v2: "Release a patch" (the mockup's screen). The same deployment form as
 * before, laid out as three choices -- what, a preset, a deadline -- with
 * every other field under Overrides, and a panel saying what will happen.
 * The request it sends is unchanged; the presets only set the fields the
 * old form set by hand.
 */

export type PatchPreset = "standard" | "cautious" | "emergency" | "servers";

export const PRESETS: {
  id: PatchPreset;
  label: string;
  sub: string;
}[] = [
  {
    id: "standard",
    label: "Standard",
    sub: "A day in each ring, widens at 90% installed",
  },
  {
    id: "cautious",
    label: "Cautious",
    sub: "Same checks, a person widens every ring. Drivers, firmware, major upgrades",
  },
  {
    id: "emergency",
    label: "Emergency",
    sub: "No ring waits, same checks, 24 h deadline. Needs a reason",
  },
  {
    id: "servers",
    label: "Servers",
    sub: "Servers only, one at a time, window required, never auto-reboot",
  },
];

/** Which preset the form's fields amount to; undefined for named
 *  device-group rings, which no preset sets. */
export function presetOf(
  ringMode: string,
  speed: string,
  emergency: boolean,
): PatchPreset | undefined {
  if (ringMode === "servers") return "servers";
  if (ringMode !== "fleet") return undefined;
  if (emergency || speed === "emergency") return "emergency";
  return speed === "cautious" ? "cautious" : "standard";
}

/** A local "YYYY-MM-DDTHH:mm" value `hours` from now, as the date-time
 *  field holds it. */
export function inHours(hours: number, now = new Date()): string {
  const d = new Date(now.getTime() + hours * 3600_000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** The Overrides summary: which of the named fields differ from the
 *  preset's defaults. */
export function overridesChanged(fields: Record<string, boolean>): string[] {
  return Object.entries(fields)
    .filter(([, on]) => on)
    .map(([k]) => k);
}

const OVERRIDE_NAMES =
  "name, operation, reboot, window, bandwidth, deferral, machines at once, pre-download, dependencies, health checks";

const REBOOT_TEXT: Record<string, string> = {
  never: "Devices are never restarted for it.",
  in_window: "Devices restart inside the maintenance window.",
  at_deadline: "Devices restart at the deadline if they have not already.",
};

const SECTION =
  "text-[11px] font-semibold uppercase tracking-[0.06em] text-primary";

export function ReleasePatchForm({
  error,
  packageField,
  detailFields,
  justificationField,
  pkg,
  preset,
  onPreset,
  deadline,
  onDeadline,
  rebootPolicy,
  changed,
  busy,
  ready,
  notReadyReason,
  onSubmit,
}: {
  error?: string;
  packageField: ReactNode;
  detailFields: ReactNode;
  justificationField: ReactNode;
  pkg?: PatchPackage;
  preset?: PatchPreset;
  onPreset: (p: PatchPreset) => void;
  deadline: string;
  onDeadline: (v: string) => void;
  rebootPolicy: string;
  changed: string[];
  busy: boolean;
  ready: boolean;
  /** Why Release is disabled, when the person can fix it. */
  notReadyReason?: string;
  onSubmit: () => void;
}) {
  const [picking, setPicking] = useState(false);
  const status = useAsync(() => api.rolloutStatus(), []);
  const rings = status.data?.rings ?? [];
  const servers = preset === "servers";
  const total = rings.reduce((n, r) => n + r.devices, 0);

  const near = (v: string, hours: number) =>
    v !== "" &&
    Math.abs(new Date(v).getTime() - Date.now() - hours * 3600_000) <
      30 * 60_000;
  const deadlineChoice = picking
    ? "pick"
    : near(deadline, 24 * 7)
      ? "7d"
      : near(deadline, 24)
        ? "24h"
        : deadline
          ? "pick"
          : undefined;

  const chip = (on: boolean) =>
    cn(
      "rounded-md border px-3 py-1.5 text-[13px] transition-colors",
      on
        ? "border-transparent bg-gradient-to-b from-primary to-primary-hover font-semibold text-primary-foreground dark:from-primary-hover dark:to-primary"
        : "border-border text-foreground-secondary hover:border-primary/60 hover:text-foreground",
    );

  return (
    <form
      aria-label="Release a patch"
      onSubmit={(e) => {
        e.preventDefault();
        if (ready) onSubmit();
      }}
      className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_360px] [&_.field]:mb-0"
    >
      <div className="flex min-w-0 flex-col gap-5 rounded-lg border border-border bg-card p-5 shadow-sm">
        <div>
          <h2 className="m-0 text-lg font-semibold tracking-tight">
            Release a patch
          </h2>
          <p className="m-0 mt-0.5 text-[13px] text-foreground-secondary">
            Pick what, a preset and a deadline. The preset fills every field;
            change any of them under Overrides.
          </p>
        </div>
        {error ? <Notice>{error}</Notice> : null}

        <section className="flex flex-col gap-2" aria-labelledby="rp-what">
          <div id="rp-what" className={SECTION}>
            1 · What
          </div>
          {packageField}
          {pkg ? (
            <p className="m-0 text-xs text-muted-foreground">
              {[
                pkg.severity ? `${pkg.severity} severity` : "",
                pkg.kb,
                pkg.cves?.length
                  ? `${pkg.cves.length} CVE${pkg.cves.length === 1 ? "" : "s"}`
                  : "",
              ]
                .filter(Boolean)
                .join(" · ")}
            </p>
          ) : null}
        </section>

        <section
          className="flex flex-col gap-2 border-t border-border pt-4"
          aria-labelledby="rp-preset"
        >
          <div id="rp-preset" className={SECTION}>
            2 · Preset
          </div>
          <div
            role="radiogroup"
            aria-labelledby="rp-preset"
            className="grid gap-2"
          >
            {PRESETS.map((p) => {
              const on = preset === p.id;
              return (
                <button
                  key={p.id}
                  type="button"
                  role="radio"
                  aria-checked={on}
                  onClick={() => onPreset(p.id)}
                  className={cn(
                    "rounded-lg border px-4 py-3 text-left transition-colors",
                    on
                      ? "border-primary bg-[color-mix(in_srgb,var(--primary)_8%,transparent)] shadow-[0_0_0_1px_var(--primary)]"
                      : "border-border hover:border-primary/60",
                  )}
                >
                  <div className="text-sm font-semibold text-foreground">
                    {p.label}
                  </div>
                  <div className="text-xs text-foreground-secondary">
                    {p.sub}
                  </div>
                </button>
              );
            })}
          </div>
          {preset === undefined ? (
            <p className="m-0 text-xs text-muted-foreground">
              Custom: named device-group rings, set under Overrides.
            </p>
          ) : null}
        </section>

        <section
          className="flex flex-col gap-2 border-t border-border pt-4"
          aria-labelledby="rp-deadline"
        >
          <div id="rp-deadline" className={SECTION}>
            3 · Deadline
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              className={chip(deadlineChoice === "7d")}
              aria-pressed={deadlineChoice === "7d"}
              onClick={() => {
                setPicking(false);
                onDeadline(inHours(24 * 7));
              }}
            >
              In 7 days
            </button>
            <button
              type="button"
              className={chip(deadlineChoice === "24h")}
              aria-pressed={deadlineChoice === "24h"}
              onClick={() => {
                setPicking(false);
                onDeadline(inHours(24));
              }}
            >
              In 24 hours
            </button>
            <button
              type="button"
              className={chip(deadlineChoice === "pick")}
              aria-pressed={deadlineChoice === "pick"}
              onClick={() => setPicking(true)}
            >
              Pick a date
            </button>
          </div>
          {deadlineChoice === "pick" ? (
            <div className="max-w-[320px]">
              <DateTimeField
                id="rp-deadline-at"
                label="Install by"
                value={deadline}
                onChange={onDeadline}
              />
            </div>
          ) : null}
          {deadline ? (
            <p className="m-0 text-xs text-muted-foreground">
              Installs by {new Date(deadline).toLocaleString()}.
            </p>
          ) : null}
        </section>

        {justificationField}

        <details className="group rounded-lg border border-border">
          <summary className="flex cursor-pointer list-none items-center gap-2 px-4 py-3 text-[13px] text-foreground-secondary [&::-webkit-details-marker]:hidden">
            <ChevronRight
              aria-hidden="true"
              className="size-4 transition-transform group-open:rotate-90"
            />
            <span className="font-medium text-foreground">Overrides</span>
            <span>
              · {changed.length} changed
              {changed.length
                ? ` (${changed.join(", ")})`
                : ` (${OVERRIDE_NAMES})`}
            </span>
          </summary>
          <div className="flex flex-col gap-3 border-t border-border p-4">
            {detailFields}
          </div>
        </details>
      </div>

      <aside
        aria-label="What will happen"
        className="flex flex-col gap-3 rounded-lg border border-border bg-card p-5 shadow-sm lg:sticky lg:top-4"
      >
        <div className={SECTION.replace("text-primary", "text-foreground")}>
          What will happen
        </div>
        {servers ? (
          <p className="m-0 text-sm">
            Machines tagged server, one at a time, inside the maintenance
            window.
          </p>
        ) : rings.length ? (
          <div className="grid grid-cols-5 gap-1.5">
            {rings.map((r, i) => (
              <div
                key={r.ring}
                data-ring={r.name}
                className={cn(
                  "min-w-0 rounded-md border px-1.5 py-1.5",
                  i === 0
                    ? "border-primary shadow-[0_0_0_1px_var(--primary)]"
                    : "border-border",
                )}
              >
                <div className="text-[10.5px] capitalize leading-tight text-muted-foreground">
                  {r.name}
                </div>
                <div className="text-sm font-semibold tabular-nums">
                  {r.devices}
                </div>
              </div>
            ))}
          </div>
        ) : null}
        <p className="m-0 text-sm text-foreground-secondary">
          {servers
            ? "Each server must pass its health checks before the next one starts."
            : `${total ? `${total} ${total === 1 ? "device" : "devices"}, ` : ""}${
                preset === "emergency"
                  ? "with no wait between rings"
                  : preset === "cautious"
                    ? "a person widens every ring"
                    : "about a day in each ring if each one passes"
              }. Same rings as policies and agent versions.`}
        </p>
        <p className="m-0 text-sm text-foreground-secondary">
          {REBOOT_TEXT[rebootPolicy] ?? ""}{" "}
          {deadline ? "Installs are forced at the deadline." : ""}
        </p>
        <p className="m-0 text-sm text-foreground-secondary">
          Pauses itself if more than 20% of a ring fails.
        </p>
        {!ready && notReadyReason ? (
          <p role="status" className="m-0 text-sm text-warning">
            {notReadyReason}
          </p>
        ) : null}
        <Button type="submit" disabled={busy || !ready} className="mt-1 w-full">
          {busy
            ? "Releasing…"
            : servers
              ? "Release to servers"
              : preset === undefined
                ? "Release to the first ring"
                : "Release to pilot"}
        </Button>
        <p className="m-0 text-xs text-muted-foreground">
          It shows on Releases beside policy and agent releases.
        </p>
      </aside>
    </form>
  );
}

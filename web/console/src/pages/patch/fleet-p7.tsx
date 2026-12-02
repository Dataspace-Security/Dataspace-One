import { useState } from "react";
import { Link } from "react-router-dom";
import { CalendarClock, RefreshCw, Settings } from "lucide-react";
import {
  api,
  type Device,
  type RingSummary,
  type RolloutWindow,
} from "../../lib/api";
import { fleetApi, type PatchScan } from "../../lib/api-p7";
import { useAsync } from "../../lib/useAsync";
import { relativeTime, absoluteTime } from "../../lib/format";
import { NOT_SEEN_DAYS } from "../../lib/home";
import { daysLabel, hhmm } from "../../lib/stages";
import { WindowForm } from "../Rollout";
import { Hint } from "@/components/ui/hint";
import { Button } from "@/components/ui/button";
import { StatusChip } from "@/components/ui/status-chip";
import { cn } from "@/lib/utils";

/*
 * Patches additions (gaps-p7): "Scan now" (GB10), the "Rings and windows"
 * card with Edit, and the OS facet's words.
 */

export const OS_WORDS: Record<string, string> = {
  windows: "Windows",
  macos: "macOS",
  linux: "Linux",
};

export function osWord(os: string): string {
  return OS_WORDS[os] ?? os;
}

/** "Scanned 18 min ago" for the header, from the latest Scan now. */
export function scannedWords(s?: PatchScan): string | undefined {
  const at = s?.latest.queued_at;
  if (!at) return undefined;
  const answered = s!.latest.answered;
  const of = s!.latest.devices;
  return `Scan asked ${relativeTime(at)} · ${answered} of ${of} answered`;
}

/** The header's Scan now: asks online devices to re-inventory. */
export function ScanNow({
  canScan,
  onScanned,
  onUnauthenticated,
}: {
  canScan: boolean;
  /** ok false is a failure; warning: nothing failed, but no device was
   *  asked, which is not a success either. */
  onScanned: (message: string, ok: boolean, warning?: boolean) => void;
  onUnauthenticated: () => void;
}) {
  const scan = useAsync(() => fleetApi.patchScan(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const [busy, setBusy] = useState(false);
  const words = scannedWords(scan.data ?? undefined);
  const start = async () => {
    setBusy(true);
    try {
      const r = await fleetApi.startPatchScan();
      onScanned(
        r.requested === 0
          ? "No device has checked in within a day, so none was asked. Devices send an inventory when they next start."
          : `${r.requested} online device${r.requested === 1 ? "" : "s"} asked for a fresh inventory. Results arrive within a few minutes${r.offline ? `; ${r.offline} offline device${r.offline === 1 ? "" : "s"} report on their own schedule` : ""}.`,
        true,
        r.requested === 0,
      );
      scan.reload();
    } catch (err) {
      onScanned(
        err instanceof Error ? err.message : "Could not ask for a scan",
        false,
      );
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      {words ? (
        <span
          className="text-xs text-muted-foreground"
          title={
            scan.data?.latest.queued_at
              ? absoluteTime(scan.data.latest.queued_at)
              : undefined
          }
        >
          {words}
        </span>
      ) : null}
      {canScan ? (
        <Hint text="Asks every online device to check for missing updates now. Results arrive within a few minutes.">
          <Button
            type="button"
            intent="refresh"
            disabled={busy}
            onClick={() => void start()}
          >
            <RefreshCw aria-hidden="true" />
            {busy ? "Asking…" : "Scan now"}
          </Button>
        </Hint>
      ) : null}
    </>
  );
}

/** What a ring's row says about when it gets an approved patch. */
export function ringRule(
  index: number,
  previous?: string,
): { text: string; mode: "auto" | "manual" } {
  if (index === 0 || !previous) {
    return { text: "Gets approved updates first", mode: "auto" };
  }
  return {
    text: `After ${previous} passes 24 h and 90 % of it installed (standard speed)`,
    mode: "auto",
  };
}

/** The window line: when rings widen on their own. */
export function windowLine(w?: RolloutWindow): string {
  if (!w) return "";
  if (!w.enabled) return "No window: rings widen as soon as their checks pass";
  return `${daysLabel(w.days)} ${hhmm(w.start_minute)}–${hhmm(w.end_minute)} ${w.timezone}`;
}

/**
 * "Rings and windows" (patches.html): the fleet rings with their sizes and
 * first members, how a patch moves from one to the next, and the window in
 * which rings widen on their own. Edit changes that window (the same one the
 * Rollout page sets); ring membership is the pilot pin on Devices.
 */
export function RingsAndWindowsCard({
  canEdit,
  onUnauthenticated,
  className,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
  className?: string;
}) {
  const status = useAsync(() => api.rolloutStatus(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });
  const win = useAsync(() => api.rolloutWindow(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });
  const devices = useAsync(() => api.devices(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });
  // The ring sizes leave out devices not seen for 60 days (quarantined), so
  // the names under each size do too, and the card says how many it left out.
  const quarantined = useAsync(() => api.quarantinedDevices(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });
  const [editing, setEditing] = useState(false);
  const quarantinedIds = new Set((quarantined.data ?? []).map((d) => d.ID));
  const inRing = (ring: number) =>
    (devices.data ?? []).filter((d) => d.RolloutRing === ring && !d.RetiredAt);
  const membersOf = (ring: number): Device[] =>
    inRing(ring).filter((d) => !quarantinedIds.has(d.ID));
  const notCountedIn = (ring: number): number =>
    inRing(ring).filter((d) => quarantinedIds.has(d.ID)).length;
  const rings: RingSummary[] = (status.data?.rings ?? []).filter(
    (r) => r.devices > 0 || notCountedIn(r.ring) > 0,
  );
  const w = win.data ?? undefined;
  const frozen = !!w?.freeze_until && new Date(w.freeze_until) > new Date();
  return (
    <section
      aria-label="Rings and windows"
      className={cn(
        "rounded-lg border border-border bg-card p-5 shadow-sm",
        className,
      )}
    >
      <div className="mb-2 flex items-center justify-between gap-3">
        <h3 className="m-0 text-[15px] font-semibold tracking-tight">
          Rings and windows
        </h3>
        {canEdit ? (
          <Hint text="Changes when rings widen on their own. Changes apply to the next promotion, not to installs already under way.">
            <button
              type="button"
              className="linklike text-[13px]"
              onClick={() => setEditing((v) => !v)}
            >
              {editing ? "Close" : "Edit"}
            </button>
          </Hint>
        ) : null}
      </div>
      {status.error && !status.data ? (
        <p className="m-0 text-[13px] text-muted-foreground">
          Couldn&apos;t load the rings.
        </p>
      ) : !status.data ? (
        <div className="h-24" aria-busy="true" />
      ) : rings.length === 0 ? (
        <p className="m-0 text-[13px] text-muted-foreground">
          No device is in a ring yet.
        </p>
      ) : (
        <ul className="m-0 list-none p-0">
          {rings.map((r, i) => {
            const members = membersOf(r.ring);
            const rule = ringRule(i, rings[i - 1]?.name);
            const names = members.slice(0, 3).map((d) => d.Hostname);
            return (
              <li
                key={r.ring}
                className="grid grid-cols-[76px_minmax(0,1fr)_auto] items-start gap-3 border-t border-border py-2.5 first:border-t-0"
              >
                <StatusChip tone="info" variant="tint">
                  {r.name}
                </StatusChip>
                <div className="min-w-0">
                  <div className="text-sm font-semibold">
                    {r.devices} device{r.devices === 1 ? "" : "s"}
                    {r.pinned > 0 ? (
                      <span className="font-normal text-muted-foreground">
                        {" "}
                        · {r.pinned} pinned
                      </span>
                    ) : null}
                    {notCountedIn(r.ring) > 0 ? (
                      <Hint
                        text={`Devices that have not checked in for ${NOT_SEEN_DAYS} days are quarantined and left out of the ring until they report again; Devices lists them as Not seen in ${NOT_SEEN_DAYS} d.`}
                      >
                        <span
                          tabIndex={0}
                          className="cursor-help font-normal text-muted-foreground"
                        >
                          {" · "}
                          {notCountedIn(r.ring)} not seen in {NOT_SEEN_DAYS}{" "}
                          days not counted
                        </span>
                      </Hint>
                    ) : null}
                  </div>
                  <div className="text-xs break-words text-muted-foreground">
                    {rule.text}
                    {names.length > 0
                      ? ` · ${names.join(", ")}${members.length > names.length ? "…" : ""}`
                      : ""}
                  </div>
                </div>
                <Hint text="Auto: at standard speed the next ring starts on its own once this one passes; cautious speed waits for a person at every ring.">
                  <span tabIndex={0} className="text-xs text-muted-foreground">
                    {rule.mode}
                  </span>
                </Hint>
              </li>
            );
          })}
          {w ? (
            <li className="grid grid-cols-[76px_minmax(0,1fr)] items-start gap-3 border-t border-border py-2.5">
              <StatusChip tone="neutral" variant="tint">
                <CalendarClock aria-hidden="true" />
                Window
              </StatusChip>
              <div className="min-w-0">
                <div className="text-sm font-semibold">{windowLine(w)}</div>
                <div className="text-xs text-muted-foreground">
                  {frozen
                    ? `Frozen until ${absoluteTime(w.freeze_until!)}${w.freeze_reason ? `: ${w.freeze_reason}` : ""}. `
                    : ""}
                  Install now on a device, and emergency speed, skip the window.
                </div>
              </div>
            </li>
          ) : null}
        </ul>
      )}
      {editing && w ? (
        <div className="mt-3 border-t border-border pt-3">
          <WindowForm
            initial={w}
            onCancel={() => setEditing(false)}
            onSaved={() => {
              setEditing(false);
              win.reload();
            }}
          />
        </div>
      ) : null}
      <p className="mt-2 mb-0 text-xs text-muted-foreground">
        Ring membership follows the device id; pin a machine to the pilot ring
        from{" "}
        <Link to="/devices" className="text-link">
          Devices
        </Link>
        .
      </p>
    </section>
  );
}

/** The header's "Rings & windows" button: scrolls to the card. */
export function RingsButton() {
  return (
    <Hint text="Shows ring membership and the window rings widen in. Changes apply to the next promotion, not to installs already under way.">
      <Button
        type="button"
        intent="configure"
        onClick={() =>
          document
            .querySelector('section[aria-label="Rings and windows"]')
            ?.scrollIntoView({ behavior: "smooth", block: "center" })
        }
      >
        <Settings aria-hidden="true" />
        Rings &amp; windows
      </Button>
    </Hint>
  );
}

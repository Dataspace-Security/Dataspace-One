/**
 * gaps-p5 on the Rollout page: the devices of a rollout one by one (GA27),
 * the history of every move (GA28) and the per-ring gate settings (GA29).
 * Kept beside Rollout.tsx so the page's own file changes only where these
 * pieces are placed.
 */
import { useState } from "react";
import { Link } from "react-router-dom";
import {
  Bot,
  ChevronLeft,
  ChevronRight,
  CircleAlert,
  CircleCheck,
  Settings,
} from "lucide-react";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  rolloutHistory,
  setRingGate,
  type RingGate,
  type RingGates,
  type RolloutDevice,
  type RolloutDevices,
  type RolloutMove,
} from "../lib/api-p5";
import type { RolloutRow } from "../lib/api";
import { OsMark } from "../components/OsMark";
import { InfoTooltip } from "../components/InfoTooltip";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { StatusChip, type StatusTone } from "@/components/ui/status-chip";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { cn } from "@/lib/utils";
import type { OsId } from "../lib/agentInstall";

const CARD = "rounded-lg border border-border bg-card shadow-sm";

function osId(os: string): OsId {
  const o = os.toLowerCase();
  if (o.startsWith("win")) return "windows";
  if (o.startsWith("darwin") || o.startsWith("mac")) return "macos";
  return "linux";
}

/** "18 h", "2 d", "35 min": how long a device has run its bundle. */
export function onFor(
  since: string | undefined,
  now = Date.now(),
): string | undefined {
  if (!since) return undefined;
  const s = Math.max(0, (now - new Date(since).getTime()) / 1000);
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min`;
  if (s < 48 * 3600) return `${Math.round(s / 3600)} h`;
  return `${Math.round(s / 86400)} d`;
}

/* --- GA27: the devices of a ring ------------------------------------------- */

/**
 * A ring's devices, each linked to its Device 360 page: the bundle it runs
 * (and for how long, when the device has reported a change of version since
 * that was recorded) and when it last checked in.
 */
export function RingDevices({
  devices,
  version,
  max = 4,
}: {
  devices: RolloutDevice[];
  version: number;
  max?: number;
}) {
  if (devices.length === 0) return null;
  const shown = devices.slice(0, max);
  return (
    <ul
      className="m-0 flex list-none flex-col gap-1.5 p-0"
      aria-label="Devices in this ring"
    >
      {shown.map((d) => {
        const on = onFor(d.since);
        return (
          <li
            key={d.id}
            className="flex min-w-0 items-center gap-2 text-[13px]"
          >
            <span className="inline-flex size-4 shrink-0 text-muted-foreground [&_svg]:size-4">
              <OsMark os={osId(d.os)} />
            </span>
            <Link
              to={`/devices/${d.id}`}
              className="min-w-0 truncate font-medium text-foreground hover:text-link hover:underline"
              title={`Open ${d.hostname} in Device 360`}
            >
              {d.hostname}
            </Link>
            <StatusChip
              variant="tint"
              tone={d.on_version ? "success" : "neutral"}
              className="shrink-0"
              title={
                d.on_version
                  ? on
                    ? `On v${d.bundle_version} for ${on}.`
                    : `On v${d.bundle_version}; when it changed to it was not recorded.`
                  : d.bundle_version > 0
                    ? `Still on v${d.bundle_version}: it has not taken v${version} yet.`
                    : "Has not reported a bundle yet."
              }
            >
              {d.bundle_version > 0 ? `v${d.bundle_version}` : "none"}
              {d.on_version && on ? ` · ${on}` : ""}
            </StatusChip>
            <span
              className="ml-auto shrink-0 text-[12px] text-muted-foreground"
              title={d.last_seen_at ? absoluteTime(d.last_seen_at) : undefined}
            >
              {d.last_seen_at ? relativeTime(d.last_seen_at) : "never seen"}
            </span>
          </li>
        );
      })}
      {devices.length > max ? (
        <li className="text-[12.5px] text-muted-foreground">
          and {devices.length - max} more
        </li>
      ) : null}
    </ul>
  );
}

/** The two checklist lines GA27 adds to the current ring's health. */
export function RingLoadLines({
  detail,
  ring,
}: {
  detail: RolloutDevices;
  ring: number;
}) {
  const r = detail.rings.find((x) => x.ring === ring);
  if (!r) return null;
  const loadedAll = r.on_bundle > 0 && r.loaded === r.on_bundle;
  const rows = [
    {
      ok: loadedAll,
      label: "Policies loaded without errors",
      value: `${r.loaded} of ${r.on_bundle}`,
      note: "devices on this bundle that refused none of its detectors",
    },
    {
      ok: r.events_since_publish > 0,
      label: "Events still arriving",
      value: `${r.events_since_publish}`,
      note: "reported on this bundle since it was published",
    },
  ];
  return (
    <ul className="m-0 mt-1 flex list-none flex-col gap-2 border-t border-border p-0 pt-3 text-[13px]">
      {rows.map((it) => {
        const Icon = it.ok ? CircleCheck : CircleAlert;
        return (
          <li key={it.label} className="flex items-start gap-2">
            <Icon
              size={16}
              aria-hidden="true"
              className={cn(
                "mt-px shrink-0",
                it.ok ? "text-tone-success-dot" : "text-tone-warning-dot",
              )}
            />
            <span className="min-w-0 flex-1">
              <span className="text-foreground">{it.label}</span>
              <span className="block text-[12px] text-muted-foreground">
                {it.note}
              </span>
            </span>
            <span className="font-medium tabular-nums text-foreground">
              {it.value}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

/* --- GA28: the history of every move ------------------------------------- */

function whatHappened(m: RolloutMove): string {
  switch (m.kind) {
    case "publish":
      return `Published v${m.bundle_version}`;
    case "rollback":
      return m.rolled_back_version
        ? `Rolled back v${m.rolled_back_version} · earlier content as v${m.bundle_version}`
        : `Rolled back · earlier content as v${m.bundle_version}`;
    case "restore":
      return `Restored earlier content as v${m.bundle_version}`;
    case "promote":
      return `Promoted v${m.bundle_version}`;
    case "complete":
      return `v${m.bundle_version} passed every ring`;
    case "hold":
      return `Held v${m.bundle_version} for review`;
    case "halt":
      return `Halted v${m.bundle_version}`;
    case "pause":
      return `Paused v${m.bundle_version}`;
    case "resume":
      return `Resumed v${m.bundle_version}`;
  }
}

function resultOf(m: RolloutMove): {
  label: string;
  tone: StatusTone;
  title?: string;
} {
  if (m.rollout_status === "rolled_back")
    return { label: "Rolled back", tone: "danger" };
  if (m.rollout_status === "superseded")
    return {
      label: "Replaced",
      tone: "neutral",
      title:
        "A newer bundle reached the rings this one had; it carries every rule this one did.",
    };
  if (m.rollout_status === "stopped")
    return {
      label: "Stopped",
      tone: "neutral",
      title:
        "A newer bundle was published before this one finished, so it stopped widening; the rings it reached keep it until a newer bundle reaches them.",
    };
  if (m.rollout_status === "halted") return { label: "Halted", tone: "danger" };
  if (m.rollout_status === "paused" && m.latest)
    return {
      label: "Paused",
      tone: "warning",
      title:
        "It does not widen, and its soak clock is stopped, until someone resumes it; Resume continues from this ring.",
    };
  if (m.rollout_status === "rolling" && m.latest)
    return m.kind === "hold"
      ? { label: "Held", tone: "warning" }
      : { label: "Checking", tone: "warning" };
  return { label: "Done", tone: "success" };
}

function By({ m }: { m: RolloutMove }) {
  if (m.automatic) {
    const who =
      m.kind === "halt"
        ? "Health check"
        : m.kind === "hold"
          ? "Impact gate"
          : `Gate ${(m.from_ring ?? 0) + 1}`;
    return (
      <span
        className="inline-flex items-center gap-1.5 text-foreground-secondary"
        title="Nobody did this by hand: the ring passed its gate, or a check stopped it."
      >
        <Bot size={14} aria-hidden="true" />
        {who}
      </span>
    );
  }
  return (
    <span title={m.actor_email}>
      {m.actor_email ? m.actor_email.split("@")[0] : "—"}
    </span>
  );
}

const PAGE = 6;

/**
 * Every bundle move, newest first (rollout.md §4.3): publish, promote (by a
 * person or by its gate), hold, pause, resume, halt, rollback, completion --
 * with the ring,
 * who, how many devices it reached and how it ended. Moves are recorded from
 * the 0181 migration on; `fallback` is the per-rollout list, shown alone
 * when no move is recorded and under the moves otherwise, so rollouts from
 * before the first recorded move stay listed.
 */
export function MoveHistory({
  refreshKey,
  narrow,
  fallback,
}: {
  refreshKey: unknown;
  narrow: boolean;
  fallback: React.ReactNode;
}) {
  const [page, setPage] = useState(0);
  const history = useAsync(
    () => rolloutHistory(PAGE, page * PAGE),
    [page, refreshKey],
  );
  if (history.error && !history.data) return <>{fallback}</>;
  const data = history.data;
  if (data && data.total === 0) return <>{fallback}</>;
  const pages = data ? Math.max(1, Math.ceil(data.total / PAGE)) : 1;
  const th =
    "h-[42px] px-3 py-0 text-left align-middle font-sans text-xs font-medium text-muted-foreground";
  const moves = data?.moves ?? [];
  return (
    <div className="flex flex-col gap-2.5">
      <div className="mt-2">
        <h2 className="m-0 text-base leading-normal font-semibold">
          Promote and rollback history
        </h2>
        <p className="m-0 mt-0.5 text-[12.5px] text-muted-foreground">
          Every bundle move, newest first. Rollbacks keep the newer bundle so it
          can be promoted again.
        </p>
      </div>
      <div className={cn(CARD, "overflow-hidden")}>
        {!data ? (
          <div
            className="h-[200px] animate-pulse bg-muted/40"
            aria-label="Loading the history"
            role="status"
          />
        ) : narrow ? (
          <ul
            className="m-0 list-none divide-y divide-border p-0"
            aria-label="Rollout moves"
          >
            {moves.map((m) => {
              const r = resultOf(m);
              return (
                <li
                  key={m.id}
                  className="flex flex-col gap-1 px-4 py-3 text-[13px]"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium">{whatHappened(m)}</span>
                    <StatusChip tone={r.tone} title={r.title}>
                      {r.label}
                    </StatusChip>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-foreground-secondary">
                    <span title={absoluteTime(m.at)}>{absoluteTime(m.at)}</span>
                    <StatusChip variant="tint" tone="info">
                      {m.to_ring_name}
                    </StatusChip>
                    <By m={m} />
                  </div>
                  <div className="text-foreground-secondary tabular-nums">
                    {m.devices} {m.devices === 1 ? "device" : "devices"}
                  </div>
                  {m.note ? (
                    <div className="text-[12.5px] text-muted-foreground [overflow-wrap:anywhere]">
                      {m.note}
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-sm">
              <thead>
                <tr className="bg-head">
                  <th scope="col" className={th}>
                    When
                  </th>
                  <th scope="col" className={th}>
                    What happened
                  </th>
                  <th scope="col" className={th}>
                    Ring
                  </th>
                  <th scope="col" className={th}>
                    By
                  </th>
                  <th scope="col" className={cn(th, "text-right")}>
                    Devices
                  </th>
                  <th scope="col" className={th}>
                    Result
                  </th>
                </tr>
              </thead>
              <tbody>
                {moves.map((m) => {
                  const r = resultOf(m);
                  return (
                    <tr
                      key={m.id}
                      className="h-[54px] border-b border-border last:border-0 hover:bg-muted"
                    >
                      <td
                        className="px-3 py-0 align-middle whitespace-nowrap text-foreground-secondary"
                        title={absoluteTime(m.at)}
                      >
                        {new Date(m.at).toLocaleString(undefined, {
                          day: "numeric",
                          month: "short",
                          hour: "2-digit",
                          minute: "2-digit",
                        })}
                      </td>
                      <td className="px-3 py-1.5 align-middle">
                        <div className="font-medium">{whatHappened(m)}</div>
                        {m.note ? (
                          <div className="text-[12.5px] text-muted-foreground [overflow-wrap:anywhere]">
                            {m.note}
                          </div>
                        ) : null}
                      </td>
                      <td className="px-3 py-0 align-middle">
                        <StatusChip variant="tint" tone="info">
                          {m.to_ring_name}
                        </StatusChip>
                      </td>
                      <td className="px-3 py-0 align-middle">
                        <By m={m} />
                      </td>
                      <td className="px-3 py-0 text-right align-middle tabular-nums">
                        {m.devices}
                      </td>
                      <td className="px-3 py-0 align-middle">
                        <StatusChip tone={r.tone} title={r.title}>
                          {r.label}
                        </StatusChip>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {data ? (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-2.5 text-[13px] text-foreground-secondary">
            <span className="tabular-nums">
              {moves.length} of {data.total}{" "}
              {data.total === 1 ? "move" : "moves"}
            </span>
            <span className="flex items-center gap-2">
              <span className="tabular-nums">
                Page {page + 1} of {pages}
              </span>
              <Button
                variant="outline"
                size="icon-sm"
                aria-label="Newer moves"
                disabled={page === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
              >
                <ChevronLeft aria-hidden="true" />
              </Button>
              <Button
                variant="outline"
                size="icon-sm"
                aria-label="Older moves"
                disabled={page + 1 >= pages}
                onClick={() => setPage((p) => p + 1)}
              >
                <ChevronRight aria-hidden="true" />
              </Button>
            </span>
          </div>
        ) : null}
      </div>
      {/* The per-rollout list stays under the moves: moves are recorded only
          from 0181 on, so rollouts from before (and how far each got) would
          otherwise disappear after the first recorded move. */}
      {data ? fallback : null}
    </div>
  );
}

/* --- GA29: per-ring gate settings ----------------------------------------- */

function soakText(seconds: number): string {
  const m = Math.round(seconds / 60);
  if (m < 60) return `${m} min`;
  const h = m / 60;
  if (h < 48 && Number.isInteger(h)) return `${h} h`;
  if (h < 48) return `${Math.floor(h)} h ${m % 60} min`;
  const d = h / 24;
  return Number.isInteger(d) ? `${d} d` : `${Math.round(h)} h`;
}

/** The gate after a rollout's current ring as it will actually behave: the
 *  ring's own setting applied to the rollout's speed. Only ever more careful
 *  (internal/server/rollout/gates.go). */
export function effectiveGate(
  row: RolloutRow,
  gate: RingGate | undefined,
  defaultSoak: number,
): { automatic: boolean; soak: number; fromGate: boolean } {
  const speed = row.speed ?? "standard";
  const base = row.soak_seconds ?? defaultSoak;
  if (speed === "emergency" || !gate?.set)
    return { automatic: row.auto_promote, soak: base, fromGate: false };
  return {
    automatic: row.auto_promote && gate.mode !== "manual",
    soak: Math.max(base, gate.soak_seconds ?? 0),
    fromGate: gate.mode === "manual" || (gate.soak_seconds ?? 0) > base,
  };
}

/**
 * The gate after each ring (rollout.md §4.2's "Gate 1 · Automatic",
 * "Gate 2 · By hand"), with an editor for whoever may promote. A gate can
 * make a ring wait for a person and soak longer; it can never skip the
 * health, impact or reporting checks, and an Emergency publish ignores it.
 */
export function RingGatesCard({
  gates,
  onChanged,
  ringDevices,
}: {
  gates: RingGates | undefined;
  onChanged: () => void;
  /** Devices per ring, so an empty ring's gate says it is passed through. */
  ringDevices: Map<number, number>;
}) {
  const [editing, setEditing] = useState<RingGate | undefined>();
  if (!gates) return null;
  return (
    <section className={cn(CARD, "p-5")} aria-labelledby="ring-gates-title">
      <div className="flex items-center gap-2">
        <h3
          id="ring-gates-title"
          className="m-0 flex-1 text-[15px] font-semibold"
        >
          Ring gates
        </h3>
        <InfoTooltip text="What a bundle must pass to leave each ring. A gate can make a ring wait for a person or soak longer; the health, impact and reporting checks always run, and an Emergency publish is not slowed.">
          <span
            tabIndex={0}
            className="cursor-help text-[12.5px] text-muted-foreground"
          >
            What is this?
          </span>
        </InfoTooltip>
      </div>
      <ol className="m-0 mt-3 flex list-none flex-col gap-2.5 p-0">
        {gates.gates.map((g, i) => {
          const soak = Math.max(
            g.soak_seconds ?? gates.default_soak_seconds,
            gates.default_soak_seconds,
          );
          const empty = (ringDevices.get(g.ring + 1) ?? 1) === 0;
          // A ring after the pilot with no devices has nothing to soak: the
          // promoter passes it through at once (or, set by hand, it waits
          // for a person), whatever the soak says.
          const ownEmpty = g.ring > 0 && (ringDevices.get(g.ring) ?? 1) === 0;
          return (
            <li
              key={g.ring}
              className="flex items-start gap-3 rounded-[10px] border border-dashed border-border bg-muted/35 px-3 py-2.5"
            >
              <div className="min-w-0 flex-1">
                <div className="text-[11.5px] font-semibold tracking-[0.06em] text-foreground-secondary uppercase">
                  Gate {i + 1} · {g.mode === "manual" ? "By hand" : "Automatic"}
                </div>
                <p className="m-0 mt-1 text-[13px] text-foreground-secondary">
                  <span className="capitalize">{g.name}</span> → {g.next_name}:{" "}
                  {g.ring === 0 && (ringDevices.get(0) ?? 2) < 2
                    ? `the pilot ring has ${(ringDevices.get(0) ?? 0) === 0 ? "no devices" : "only 1 device"} to report (2 must), so it cannot promote by itself: an owner or admin must promote it.`
                    : ownEmpty
                      ? g.mode === "manual"
                        ? `${g.name} has no devices to soak, so it waits for an owner or admin to promote it.`
                        : `${g.name} has no devices, so it is passed through without a soak.`
                      : g.mode === "manual"
                        ? `an owner or admin promotes, after ${soakText(soak)} in ${g.name} with no errors.`
                        : `moves on by itself after ${soakText(soak)} in ${g.name} with no errors, at a Standard speed.`}
                  {empty && !ownEmpty
                    ? ` ${g.next_name.charAt(0).toUpperCase() + g.next_name.slice(1)} has no devices, so it is passed through.`
                    : ""}
                </p>
              </div>
              {gates.can_edit ? (
                <Button
                  variant="ghost"
                  size="sm"
                  aria-label={`Edit gate ${i + 1}`}
                  onClick={() => setEditing(g)}
                >
                  <Settings aria-hidden="true" />
                  Edit
                </Button>
              ) : null}
            </li>
          );
        })}
      </ol>
      {!gates.can_edit ? (
        <p className="m-0 mt-3 text-[12.5px] text-muted-foreground">
          Changing a gate needs an owner or admin role.
        </p>
      ) : null}
      <GateDialog
        gate={editing}
        defaultSoak={gates.default_soak_seconds}
        onClose={() => setEditing(undefined)}
        onSaved={() => {
          setEditing(undefined);
          onChanged();
        }}
      />
    </section>
  );
}

function GateDialog({
  gate,
  defaultSoak,
  onClose,
  onSaved,
}: {
  gate: RingGate | undefined;
  defaultSoak: number;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [mode, setMode] = useState<"auto" | "manual">("auto");
  const [hours, setHours] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [forRing, setForRing] = useState<number | undefined>();
  if (gate && forRing !== gate.ring) {
    setForRing(gate.ring);
    setMode(gate.mode);
    setHours(
      gate.soak_seconds
        ? String(Math.round((gate.soak_seconds / 3600) * 10) / 10)
        : "",
    );
    setError(undefined);
  }
  if (!gate && forRing !== undefined) setForRing(undefined);
  const minHours = defaultSoak / 3600;
  const parsed = hours.trim() === "" ? undefined : Number(hours);
  const invalid =
    parsed !== undefined &&
    (!Number.isFinite(parsed) || parsed < minHours || parsed > 336);
  const save = async () => {
    if (!gate || invalid) return;
    setBusy(true);
    setError(undefined);
    try {
      await setRingGate(gate.ring, {
        mode,
        soak_seconds: parsed === undefined ? null : Math.round(parsed * 3600),
      });
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save the gate");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open={!!gate} onOpenChange={(o) => !o && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            Gate after {gate?.name} → {gate?.next_name}
          </DialogTitle>
          <DialogDescription>
            A gate can only add care: the health, impact and reporting checks
            always run, and an Emergency publish is not slowed by it.
          </DialogDescription>
        </DialogHeader>
        <fieldset className="m-0 flex flex-col gap-2 border-0 p-0">
          <legend className="mb-1 text-[13px] font-medium">
            How it moves on
          </legend>
          <label className="flex items-start gap-2 text-sm">
            <input
              type="radio"
              name="gate-mode"
              className="mt-1 accent-primary"
              checked={mode === "auto"}
              onChange={() => setMode("auto")}
            />
            <span>
              Automatic
              <span className="block text-[12.5px] text-foreground-secondary">
                On a Standard publish the ring widens by itself once it passes;
                a Cautious publish still waits for a person.
              </span>
            </span>
          </label>
          <label className="flex items-start gap-2 text-sm">
            <input
              type="radio"
              name="gate-mode"
              className="mt-1 accent-primary"
              checked={mode === "manual"}
              onChange={() => setMode("manual")}
            />
            <span>
              By hand
              <span className="block text-[12.5px] text-foreground-secondary">
                The ring waits for an owner or admin to promote it, whatever the
                publish speed.
              </span>
            </span>
          </label>
        </fieldset>
        <div className="flex flex-col gap-1.5">
          <label htmlFor="gate-soak" className="text-[13px] font-medium">
            Soak in {gate?.name} (hours)
          </label>
          <Input
            id="gate-soak"
            inputMode="decimal"
            value={hours}
            placeholder={`${minHours} (the built-in soak)`}
            onChange={(e) => setHours(e.target.value)}
            aria-invalid={invalid}
          />
          <p className="m-0 text-[12.5px] text-foreground-secondary">
            Leave empty for the built-in {soakText(defaultSoak)}. From{" "}
            {minHours} to 336 hours (14 days); it can lengthen a soak, never
            shorten it.
          </p>
        </div>
        {error ? <Notice>{error}</Notice> : null}
        <DialogFooter>
          <Button variant="ghost" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button onClick={() => void save()} disabled={busy || invalid}>
            {busy ? "Saving…" : "Save gate"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function ringDeviceMap(
  rings: { ring: number; devices: number }[],
): Map<number, number> {
  return new Map(rings.map((r) => [r.ring, r.devices]));
}

import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  Building2,
  FileSearch,
  Folder,
  FolderPlus,
  HardDrive,
  MoreHorizontal,
  Trash2,
} from "lucide-react";
import type { Device, DeviceGroup } from "../lib/api";
import {
  FIM_OPS,
  fleetApi,
  shortHash,
  type FimChange,
  type FimOp,
  type FimWatch,
  type FimWatches,
} from "../lib/api-p7";
import { detectorLabel } from "../lib/policyForm";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { StatusChip } from "@/components/ui/status-chip";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { InfoTooltip } from "../components/InfoTooltip";
import { Segmented } from "../components/ui";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { cn } from "@/lib/utils";

/*
 * File integrity additions (gaps-p7, GB7): watched paths per device group
 * with change kinds, scan mode and a switch, the "Add watched path" dialog,
 * and the change detail cells (owner, hashes or modes, sensitive data
 * found, review).
 */

const OP_WORDS: Record<FimOp, string> = {
  created: "Created",
  modified: "Modified",
  deleted: "Deleted",
  permissions: "Permissions",
};

/** The key a summary group and a detailed change share. */
export function changeKey(c: {
  device_id: string;
  day: string;
  path: string;
  kind: string;
}): string {
  return `${c.device_id}|${c.day}|${c.path}|${c.kind}`;
}

/** "PAN ×41" chips for a change's sensitive-data counts. */
export function foundWords(c?: FimChange): string[] {
  return (c?.matches ?? []).map(
    (m) => `${detectorLabel(m.detector)} ×${m.count}`,
  );
}

/** "3f9a…0c21 → 8b07…e14d", or "mode 0440 → mode 0644" for permissions. */
export function hashWords(c?: FimChange): string | undefined {
  if (!c) return undefined;
  if (c.kind === "permissions" && (c.mode_before || c.mode_after))
    return `mode ${c.mode_before || "—"} → mode ${c.mode_after || "—"}`;
  if (!c.sha256_before && !c.sha256_after) return undefined;
  return `${shortHash(c.sha256_before)} → ${shortHash(c.sha256_after)}`;
}

function groupIcon(name: string | undefined) {
  return name ? (
    <Building2 aria-hidden="true" className="size-4" />
  ) : (
    <HardDrive aria-hidden="true" className="size-4" />
  );
}

/**
 * fim.html's "Watched paths" card: per device group (or every device), each
 * path with the change kinds it reports, whether changed files are scanned
 * for sensitive data, its changes in the period and an on/off switch.
 */
export function WatchedPathsCard({
  data,
  error,
  devices,
  groups,
  onChanged,
  onNote,
  capabilityOff = false,
}: {
  data?: FimWatches;
  error?: string;
  devices: Device[];
  groups: DeviceGroup[];
  onChanged: () => void;
  onNote: (text: string, ok: boolean) => void;
  /** File integrity is off in Security controls: the paths are kept, but
   *  nothing (built-in files included) is watched until it is switched on,
   *  so the card's copy must not say devices are watching. */
  capabilityOff?: boolean;
}) {
  const [view, setView] = useState<"group" | "device">("group");
  const [removing, setRemoving] = useState<FimWatch | undefined>();
  const canEdit = !!data?.can_edit;
  const watches = data?.watches ?? [];
  const byGroup = useMemo(() => {
    const out = new Map<
      string,
      { name: string; groupId: string | null; rows: FimWatch[] }
    >();
    for (const w of watches) {
      const k = w.device_group_id ?? "";
      if (!out.has(k))
        out.set(k, {
          name: w.group_name || "All devices",
          groupId: w.device_group_id,
          rows: [],
        });
      out.get(k)!.rows.push(w);
    }
    return [...out.values()].sort(
      (a, b) =>
        (a.groupId ? 1 : 0) - (b.groupId ? 1 : 0) ||
        a.name.localeCompare(b.name),
    );
  }, [watches]);
  const membersOf = (groupId: string | null) =>
    devices.filter(
      (d) => !d.RetiredAt && (groupId === null || d.DeviceGroupID === groupId),
    );
  const update = async (
    w: FimWatch,
    u: { ops?: FimOp[]; scan_sensitive?: boolean; enabled?: boolean },
  ) => {
    try {
      await fleetApi.updateFimWatch(w.id, u);
      onNote(
        capabilityOff
          ? "Saved. It takes effect once File integrity is switched on in Security controls."
          : "Saved. Devices pick this up at their next check-in.",
        true,
      );
      onChanged();
    } catch (err) {
      onNote(err instanceof Error ? err.message : "Could not save", false);
    }
  };
  const remove = async (w: FimWatch) => {
    try {
      await fleetApi.removeFimWatch(w.id);
      onNote(
        capabilityOff
          ? `${w.path} removed. Devices will not watch it when File integrity is switched on. Past changes are kept.`
          : `Devices stop watching ${w.path} at their next check-in. Past changes are kept.`,
        true,
      );
      setRemoving(undefined);
      onChanged();
    } catch (err) {
      onNote(err instanceof Error ? err.message : "Could not remove it", false);
    }
  };

  const row = (w: FimWatch) => (
    <li
      key={w.id}
      className="grid grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-3.5 border-t border-border px-5 py-[11px] min-[768px]:grid-cols-[minmax(0,1fr)_290px_80px_48px_36px] min-[1440px]:grid-cols-[minmax(0,1fr)_290px_160px_80px_48px_36px]"
    >
      <span className="flex min-w-0 items-center gap-2">
        <Folder
          aria-hidden="true"
          className="size-3.5 shrink-0 text-muted-foreground"
        />
        <span
          className="truncate font-mono text-[12.5px] font-medium max-md:break-all max-md:whitespace-normal"
          title={w.path}
        >
          {w.path}
        </span>
      </span>
      <span
        className="flex flex-wrap gap-1 max-md:hidden"
        role="group"
        aria-label={`Change types for ${w.path}`}
      >
        {FIM_OPS.map((op) => {
          const on = w.ops.includes(op);
          return (
            <button
              key={op}
              type="button"
              aria-pressed={on}
              disabled={!canEdit || (on && w.ops.length === 1)}
              title={
                canEdit
                  ? `${on ? "Stop reporting" : "Report"} ${OP_WORDS[op].toLowerCase()} changes here`
                  : undefined
              }
              onClick={() =>
                void update(w, {
                  ops: on ? w.ops.filter((x) => x !== op) : [...w.ops, op],
                })
              }
              className={cn(
                "inline-flex h-5 items-center rounded-[5px] border px-1.5 text-[11.5px]",
                on
                  ? "border-primary/45 bg-primary/[0.09] text-link"
                  : "border-border text-foreground-secondary",
                canEdit ? "cursor-pointer" : "cursor-default",
              )}
            >
              {OP_WORDS[op]}
            </button>
          );
        })}
      </span>
      <span className="hidden text-[12.5px] text-muted-foreground min-[1440px]:block">
        <InfoTooltip
          text={
            w.scan_sensitive
              ? "Changed files are scanned on the device for Aadhaar, PAN, card numbers and the other identifiers; only counts are sent."
              : "Only hashes are compared; file contents are not scanned."
          }
        >
          <button
            type="button"
            disabled={!canEdit}
            className={cn(
              "text-left",
              canEdit && "cursor-pointer hover:underline",
            )}
            onClick={() =>
              void update(w, { scan_sensitive: !w.scan_sensitive })
            }
          >
            {w.scan_sensitive ? "Scans for sensitive data" : "Hash only"}
          </button>
        </InfoTooltip>
      </span>
      <span className="text-[12.5px] text-muted-foreground tabular-nums max-md:hidden">
        {w.changes} in {data?.days ?? 7} d
      </span>
      <InfoTooltip
        text={
          w.enabled
            ? "Turning this off stops new change events for this path; past events are kept."
            : capabilityOff
              ? "Turning this on watches this path once File integrity is switched on in Security controls."
              : "Turning this on starts watching this path after the device's next check-in."
        }
      >
        <span className="inline-flex">
          <Switch
            checked={w.enabled}
            disabled={!canEdit}
            aria-label={`Watch ${w.path}`}
            onCheckedChange={(v) => void update(w, { enabled: v })}
          />
        </span>
      </InfoTooltip>
      {canEdit ? (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon-sm" aria-label="Path actions">
              <MoreHorizontal aria-hidden="true" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" collisionPadding={8}>
            <DropdownMenuItem
              variant="destructive"
              onSelect={() => setRemoving(w)}
            >
              <Trash2 aria-hidden="true" />
              Remove
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      ) : (
        <span />
      )}
    </li>
  );

  const legacy = data?.from_security_controls ?? [];
  const groupBlock = (
    key: string,
    name: string,
    groupId: string | null,
    rows: FimWatch[],
  ) => {
    const members = membersOf(groupId);
    return (
      <div key={key}>
        <div className="flex items-center gap-2 border-t border-border bg-head px-5 py-2.5 text-[12.5px] text-foreground-secondary">
          <span className="inline-flex size-[26px] items-center justify-center rounded-[8px] bg-primary/10 text-link">
            {groupIcon(groupId ?? undefined)}
          </span>
          <span className="font-semibold text-foreground">{name}</span>
          <span className="truncate">
            {members.length <= 2
              ? members.map((d) => d.Hostname).join(", ") || "no devices yet"
              : `${members.length} devices`}
          </span>
        </div>
        <ul className="m-0 list-none p-0">{rows.map(row)}</ul>
      </div>
    );
  };

  return (
    <section
      className="overflow-hidden rounded-lg border border-border bg-card shadow-sm"
      aria-label="Watched paths"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 px-5 py-4">
        <div>
          <h2 className="m-0 text-[15px] font-semibold text-foreground">
            Watched paths
          </h2>
          <p className="mt-1 mb-0 text-[12.5px] text-foreground-secondary">
            {capabilityOff ? (
              <>
                By device group. File integrity is off, so nothing is watched
                now, not even the built-in system files (hosts, sudoers, cron,
                services). These paths are watched once it is switched on in
                Security controls.
              </>
            ) : (
              <>
                By device group. Turning a path off stops new change events;
                past events are kept. The built-in system files (hosts, sudoers,
                cron, services) are always watched.
              </>
            )}
          </p>
        </div>
        <Segmented
          value={view}
          onChange={setView}
          options={[
            { value: "group", label: "By group" },
            { value: "device", label: "By device" },
          ]}
          label="Watched paths view"
        />
      </div>
      {error && !data ? (
        <p className="m-0 border-t border-border px-5 py-3 text-[13px] text-foreground-secondary">
          Couldn&apos;t load the watched paths: {error}
        </p>
      ) : watches.length === 0 && legacy.length === 0 ? (
        <p className="m-0 border-t border-border px-5 py-3 text-[13px] text-foreground-secondary">
          Nothing is watched yet beyond the built-in files. Add a folder such as
          C:\Finance or /etc.
        </p>
      ) : view === "group" ? (
        <>
          {byGroup.map((g) =>
            groupBlock(g.groupId ?? "all", g.name, g.groupId, g.rows),
          )}
          {legacy.length > 0 ? (
            <div>
              <div className="flex items-center gap-2 border-t border-border bg-head px-5 py-2.5 text-[12.5px] text-foreground-secondary">
                <span className="inline-flex size-[26px] items-center justify-center rounded-[8px] bg-primary/10 text-link">
                  <HardDrive aria-hidden="true" className="size-4" />
                </span>
                <span className="font-semibold text-foreground">
                  All devices
                </span>
                <span>
                  from{" "}
                  <Link to="/settings/security" className="text-link">
                    Security controls
                  </Link>
                  : every change kind, hashes only
                </span>
              </div>
              <ul className="m-0 list-none p-0">
                {legacy.map((p) => (
                  <li
                    key={p}
                    className="flex items-center gap-2 border-t border-border px-5 py-[11px]"
                  >
                    <FileSearch
                      aria-hidden="true"
                      className="size-3.5 text-muted-foreground"
                    />
                    <span
                      className="truncate font-mono text-[12.5px]"
                      title={p}
                    >
                      {p}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </>
      ) : (
        <ul className="m-0 list-none p-0">
          {devices
            .filter((d) => !d.RetiredAt)
            .map((d) => {
              const paths = watches.filter(
                (w) =>
                  w.enabled &&
                  (w.device_group_id === null ||
                    w.device_group_id === d.DeviceGroupID),
              );
              const group = groups.find((g) => g.ID === d.DeviceGroupID)?.Name;
              return (
                <li key={d.ID} className="border-t border-border px-5 py-2.5">
                  <div className="flex flex-wrap items-baseline gap-2 text-[13px]">
                    <Link
                      to={`/devices/${encodeURIComponent(d.ID)}?tab=files`}
                      className="font-medium text-link hover:underline"
                    >
                      {d.Hostname}
                    </Link>
                    <span className="text-[12.5px] text-muted-foreground">
                      {group ?? "No group"}
                    </span>
                  </div>
                  <div className="mt-0.5 font-mono text-[12px] text-foreground-secondary">
                    {[...paths.map((w) => w.path), ...legacy].join(" · ") ||
                      (capabilityOff
                        ? "Built-in files, once switched on"
                        : "Built-in files only")}
                  </div>
                </li>
              );
            })}
        </ul>
      )}
      {removing ? (
        <AlertDialog open onOpenChange={(o) => !o && setRemoving(undefined)}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>
                {capabilityOff
                  ? `Remove ${removing.path}?`
                  : `Stop watching ${removing.path}?`}
              </AlertDialogTitle>
              <AlertDialogDescription>
                {capabilityOff ? (
                  <>
                    File integrity is off, so nothing is being watched now.
                    Devices in {removing.group_name || "every group"} will not
                    watch {removing.path} when it is switched on. Past changes
                    are kept.
                  </>
                ) : (
                  <>
                    Devices in {removing.group_name || "every group"} stop
                    watching {removing.path} at their next check-in. Past
                    changes are kept.
                  </>
                )}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <Button intent="danger" onClick={() => void remove(removing)}>
                <Trash2 aria-hidden="true" />
                Remove
              </Button>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      ) : null}
    </section>
  );
}

/** fim.html's "Add watched path" dialog. */
export function AddWatchDialog({
  groups,
  capabilityOff = false,
  onClose,
  onDone,
}: {
  groups: DeviceGroup[];
  /** File integrity is off in Security controls: the path is kept, but
   *  nothing is watched until it is switched on. */
  capabilityOff?: boolean;
  onClose: () => void;
  onDone: (text: string) => void;
}) {
  const [path, setPath] = useState("");
  const [group, setGroup] = useState("");
  const [ops, setOps] = useState<FimOp[]>(["created", "modified", "deleted"]);
  const [scan, setScan] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const save = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const w = await fleetApi.addFimWatch({
        path: path.trim(),
        device_group_id: group || null,
        ops,
        scan_sensitive: scan,
      });
      onDone(
        capabilityOff
          ? `${w.path} added for ${w.group_name || "every device"}. Nothing is watched until File integrity is switched on in Security controls.`
          : `${w.path} added for ${w.group_name || "every device"}. Devices start watching after their next check-in.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not add it");
    } finally {
      setBusy(false);
    }
  };
  return (
    <AlertDialog open onOpenChange={(o) => !o && !busy && onClose()}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Add watched path</AlertDialogTitle>
          <AlertDialogDescription>
            {capabilityOff
              ? "File integrity is off in Security controls, so the path is kept but nothing is watched until it is switched on; then devices in the group watch it after their next check-in."
              : "Devices in the group watch this folder or file after their next check-in."}{" "}
            Only the path, hashes and counts are sent; file contents stay on the
            device.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <label className="flex flex-col gap-1.5 text-[13px] font-medium">
          Path
          <Input
            value={path}
            onChange={(e) => setPath(e.target.value)}
            placeholder="C:\Finance\Payroll or /etc"
            aria-label="Path"
          />
        </label>
        <label className="flex flex-col gap-1.5 text-[13px] font-medium">
          Device group
          <Select
            value={group || "__all__"}
            onValueChange={(v) => setGroup(v === "__all__" ? "" : v)}
          >
            <SelectTrigger className="w-full" aria-label="Device group">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__all__">All devices</SelectItem>
              {groups.map((g) => (
                <SelectItem key={g.ID} value={g.ID}>
                  {g.Name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </label>
        <fieldset className="m-0 flex flex-wrap gap-3 border-0 p-0 text-[13px]">
          <legend className="mb-1.5 font-medium">Change types</legend>
          {FIM_OPS.map((op) => (
            <label key={op} className="inline-flex items-center gap-1.5">
              <input
                type="checkbox"
                className="size-4 accent-primary"
                checked={ops.includes(op)}
                onChange={() =>
                  setOps(
                    ops.includes(op)
                      ? ops.filter((x) => x !== op)
                      : [...ops, op],
                  )
                }
              />
              {OP_WORDS[op]}
            </label>
          ))}
        </fieldset>
        <label className="inline-flex items-center gap-2 text-[13px]">
          <Switch
            checked={scan}
            onCheckedChange={setScan}
            aria-label="Scan changed files for sensitive data"
          />
          Scan changed files for sensitive data (counts only)
        </label>
        {error ? (
          <p className="m-0 text-[13px] text-destructive">{error}</p>
        ) : null}
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
          <Button
            disabled={busy || !path.trim() || ops.length === 0}
            onClick={() => void save()}
          >
            <FolderPlus aria-hidden="true" />
            {busy ? "Adding…" : "Add path"}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

/** The Owner cell: the file's owner as the agent reported it. */
export function OwnerCell({ c }: { c?: FimChange }) {
  return c?.owner ? (
    <span className="font-mono text-[12px]">{c.owner}</span>
  ) : (
    <InfoTooltip text="A polling monitor sees the file, not the process that changed it. The file's owner shows when the device's agent reports it.">
      <span tabIndex={0} className="text-muted-foreground">
        —
      </span>
    </InfoTooltip>
  );
}

/** The Found cell: sensitive-data counts, for a path scanned on the device. */
export function FoundCell({ c }: { c?: FimChange }) {
  const words = foundWords(c);
  if (words.length === 0)
    return <span className="text-muted-foreground">—</span>;
  return (
    <span className="flex flex-wrap gap-1">
      {words.map((w) => (
        <StatusChip key={w} tone="neutral" variant="tint">
          {w}
        </StatusChip>
      ))}
    </span>
  );
}

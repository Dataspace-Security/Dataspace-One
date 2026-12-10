import { useState } from "react";
import { Link } from "react-router-dom";
import { Lock, Package, Rocket, Send, Users } from "lucide-react";
import type { DeviceGroup } from "../lib/api";
import {
  diskWords,
  encryptionWords,
  fleetApi,
  type DeviceFacts,
  type InstallOnDeviceResult,
} from "../lib/api-p7";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { StatusChip } from "@/components/ui/status-chip";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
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
 * Device 360 additions (gaps-p7): the Overview "Health" card and the
 * header facts from the agent's reported facts (GB4), "Change device
 * group…" (D3-5) and the Patches tab's "Install now" (D3-4).
 */

const CARD = "rounded-lg border border-border bg-card p-5 shadow-sm";

export const NOT_REPORTED = "Not reported by this agent version";

/** One Health row: label, value, an optional bar (0-100) and its tone. */
function HealthRow({
  label,
  hint,
  value,
  bar,
  tone = "ok",
}: {
  label: string;
  hint: string;
  value: React.ReactNode;
  bar?: number;
  tone?: "ok" | "warn" | "c2";
}) {
  return (
    <div className="border-t border-border py-2.5 first:border-t-0">
      <div className="flex min-h-[24px] items-center gap-3">
        <InfoTooltip text={hint}>
          <span
            tabIndex={0}
            className="min-w-0 flex-1 text-sm text-foreground-secondary"
          >
            {label}
          </span>
        </InfoTooltip>
        <span className="text-right text-sm text-foreground">{value}</span>
      </div>
      {bar !== undefined ? (
        <div
          className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-muted"
          aria-hidden="true"
        >
          <div
            className={cn(
              "h-full rounded-full",
              tone === "ok" && "bg-[#16a34a]",
              tone === "warn" && "bg-[#f59e0b]",
              tone === "c2" && "bg-primary",
            )}
            style={{ width: `${Math.max(1.5, Math.min(100, bar))}%` }}
          />
        </div>
      ) : null}
    </div>
  );
}

const muted = (text: string) => (
  <span className="text-[13px] text-muted-foreground">{text}</span>
);

/**
 * The Overview's "Health" card (device.html): disk encryption, patch level,
 * the agent's CPU and disk free -- every figure as the agent reported it, and
 * "Not reported by this agent version" from an agent older than the facts.
 */
export function HealthCard({
  facts,
  error,
  onRetry,
  patchLevel,
}: {
  facts?: DeviceFacts;
  error?: string;
  onRetry: () => void;
  /** The Patches figure: "2 missing", "Fully patched"…; undefined hides the row. */
  patchLevel?: { label: string; tone: "success" | "warning" | "neutral" };
}) {
  const enc = encryptionWords(facts);
  const disk = diskWords(facts);
  const cpu = facts?.reported ? facts.agent_cpu_percent : undefined;
  return (
    <div className={CARD}>
      <h3 className="text-[15px] font-semibold tracking-tight">Health</h3>
      <p className="mt-0.5 mb-2 text-[13px] text-foreground-secondary">
        {facts?.reported && facts.reported_at
          ? "As the agent reported it at its last check-in"
          : "What the agent reports about this machine"}
      </p>
      {error && !facts ? (
        <ErrorState
          what="this device's health"
          hint={error}
          onRetry={onRetry}
        />
      ) : !facts ? (
        <BlockSkeleton className="h-32" />
      ) : (
        <div>
          <HealthRow
            label={
              facts.disk_encryption === "on" && facts.disk_encryption_method
                ? `Disk encryption · ${facts.disk_encryption_method}`
                : "Disk encryption"
            }
            hint="Whether the system disk is encrypted (BitLocker on Windows, FileVault on macOS, LUKS on Linux), as the agent read it from the operating system."
            value={
              enc ? (
                <StatusChip tone={enc.tone} variant="tint">
                  {enc.label}
                </StatusChip>
              ) : (
                muted(NOT_REPORTED)
              )
            }
          />
          {patchLevel ? (
            <HealthRow
              label="Patch level"
              hint="Approved patches this device is missing, from its last software inventory (the Patches tab lists them)."
              value={
                <StatusChip tone={patchLevel.tone} variant="tint">
                  {patchLevel.label}
                </StatusChip>
              }
            />
          ) : null}
          <HealthRow
            label="Agent CPU · last check-in"
            hint="The share of one CPU core the DSS ONE agent itself used between its last two check-ins, as it measured it."
            value={
              cpu !== undefined ? `${cpu.toFixed(1)} %` : muted(NOT_REPORTED)
            }
            bar={cpu !== undefined ? cpu : undefined}
            tone={cpu !== undefined && cpu > 5 ? "warn" : "ok"}
          />
          <HealthRow
            label="Disk free"
            hint="Free space on the system volume, as the agent read it."
            value={disk ? disk.text : muted(NOT_REPORTED)}
            bar={disk ? disk.freePct : undefined}
            tone={disk && disk.freePct < 10 ? "warn" : "c2"}
          />
        </div>
      )}
    </div>
  );
}

/** The header's "Tamper protected" chip, when the device reports it. */
export function TamperChip({ facts }: { facts?: DeviceFacts }) {
  const t = facts?.tamper;
  if (!t?.reported) return null;
  if (t.detected)
    return (
      <InfoTooltip text="The agent reports that something on the machine changed its protected settings or service. See the Agent tab.">
        <StatusChip tone="danger" variant="tint" tabIndex={0}>
          <Lock aria-hidden="true" />
          Tamper detected
        </StatusChip>
      </InfoTooltip>
    );
  if (!t.protected) return null;
  return (
    <InfoTooltip text="The agent reports its service hardening is in effect: a local administrator cannot stop or remove it without an uninstall code.">
      <StatusChip tone="success" variant="tint" tabIndex={0}>
        <Lock aria-hidden="true" />
        Tamper protected
      </StatusChip>
    </InfoTooltip>
  );
}

/** The header meta line's facts: the person and the address, when reported. */
export function headerFacts(facts?: DeviceFacts): {
  person?: string;
  ip?: string;
} {
  if (!facts?.reported) return {};
  return {
    person: facts.primary_user || undefined,
    ip: facts.ip_address || undefined,
  };
}

/* --- Change device group ------------------------------------------------- */

export function ChangeGroupDialog({
  deviceId,
  hostname,
  currentGroupId,
  groups,
  onClose,
  onDone,
}: {
  deviceId: string;
  hostname: string;
  currentGroupId?: string | null;
  groups: DeviceGroup[];
  onClose: () => void;
  onDone: (message: string) => void;
}) {
  const [group, setGroup] = useState<string>(currentGroupId ?? "");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const unchanged = (group || null) === (currentGroupId ?? null);
  const submit = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const out = await fleetApi.setDeviceGroup(
        deviceId,
        group || null,
        reason.trim(),
      );
      onDone(
        out.unchanged
          ? `${hostname} is already in that group.`
          : out.to_name
            ? `${hostname} moved to ${out.to_name}. It picks up that group's bundle at its next policy check.`
            : `${hostname} is no longer in a device group. It runs the workspace bundle from its next policy check.`,
      );
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not change the group",
      );
    } finally {
      setBusy(false);
    }
  };
  return (
    <AlertDialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            Change device group for {hostname}
          </AlertDialogTitle>
          <AlertDialogDescription>
            A group decides which policy bundle the device runs when the group
            has its own, and which group-scoped settings apply. A move can relax
            how the device is protected, so you confirm it's you with your
            second factor first. The change is recorded in the audit log.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <label className="flex flex-col gap-1.5 text-[13px] font-medium">
          Device group
          <Select
            value={group || "__none__"}
            onValueChange={(v) => setGroup(v === "__none__" ? "" : v)}
          >
            <SelectTrigger className="w-full" aria-label="Device group">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__none__">No group</SelectItem>
              {groups.map((g) => (
                <SelectItem key={g.ID} value={g.ID}>
                  {g.Name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </label>
        <label className="flex flex-col gap-1.5 text-[13px] font-medium">
          Reason
          <Input
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder="Moved to the finance team"
            aria-label="Reason"
          />
        </label>
        {error ? (
          <p className="m-0 text-[13px] text-destructive">{error}</p>
        ) : null}
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
          <Button
            type="button"
            intent="configure"
            disabled={busy || unchanged || reason.trim().length < 4}
            onClick={() => void submit()}
          >
            <Users aria-hidden="true" />
            {busy ? "Saving…" : "Change group"}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

/* --- Install a patch on this device -------------------------------------- */

export function installResultWords(
  r: InstallOnDeviceResult,
  hostname: string,
): string {
  if (r.mode === "triggered") {
    return `${hostname} was asked to install it now; it already holds the package for an approved deployment.`;
  }
  const need = r.deployment?.approvals_required ?? 0;
  return need > 0
    ? `Deployment "${r.deployment?.name ?? ""}" created for ${hostname} only. It waits for ${need} approval${need === 1 ? "" : "s"} on the Patches page before it installs.`
    : `Deployment "${r.deployment?.name ?? ""}" created for ${hostname} only.`;
}

export function InstallPatchDialog({
  deviceId,
  hostname,
  patch,
  onClose,
  onDone,
}: {
  deviceId: string;
  hostname: string;
  patch: { package_id: string; title: string; kev: boolean };
  onClose: () => void;
  onDone: (message: string) => void;
}) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const submit = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const r = await fleetApi.installPatchOnDevice(
        deviceId,
        patch.package_id,
        reason.trim(),
      );
      onDone(installResultWords(r, hostname));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not install it");
    } finally {
      setBusy(false);
    }
  };
  return (
    <AlertDialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>
            Install {patch.title} on {hostname}?
          </AlertDialogTitle>
          <AlertDialogDescription>
            If {hostname} already holds it for an approved deployment, it
            installs now, outside the maintenance window. Otherwise a deployment
            for this one device is created and waits for the workspace&apos;s
            approvals, like any deployment. Some updates restart the device.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <label className="flex flex-col gap-1.5 text-[13px] font-medium">
          Reason
          <Input
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            placeholder={
              patch.kev
                ? "Known exploited, closing it on this laptop first"
                : "Needed before the audit"
            }
            aria-label="Reason"
          />
        </label>
        {error ? (
          <p className="m-0 text-[13px] text-destructive">{error}</p>
        ) : null}
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
          <Button
            type="button"
            disabled={busy || reason.trim().length < 4}
            onClick={() => void submit()}
          >
            <Rocket aria-hidden="true" />
            {busy ? "Sending…" : "Install"}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

/** Small link to the Patches page for approvals. */
export function ApprovalsLink() {
  return (
    <Link to="/requests?tab=patches" className="text-link">
      <Send aria-hidden="true" className="mr-1 inline size-3.5" />
      Open approvals
    </Link>
  );
}

export const PatchIcon = Package;

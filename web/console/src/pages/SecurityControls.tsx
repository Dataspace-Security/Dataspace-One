import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import {
  Copy,
  FileBadge,
  GitPullRequest,
  History,
  ChevronRight,
  KeyRound,
  Pause,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import {
  api,
  type AuditEntry,
  type Device,
  type SessionInfo,
} from "../lib/api";
import { actionParts, lowerFirst, type Part } from "../lib/auditWords";
import { PartsText } from "./remoteActivity";
import {
  agentSecurityApi,
  OS_PROTECTION,
  protectionConfirm,
  rotateConfirm,
  rotationComplete,
  rotationRows,
  tamperKindLabel,
  tamperKindTone,
  type AgentSecurity,
  type RevealedCode,
  type TamperSummary,
} from "../lib/agentSecurity";
import { agentUpdateApi, notSeenRingNote } from "../lib/agentUpdate";
import { gatedReasonProblem, isPendingChange } from "../lib/changeApprovals";
import { itOpsApi } from "../lib/itOps";
import { humanize, absoluteTime, relativeTime } from "../lib/format";
import { useAsync, type AsyncState } from "../lib/useAsync";
import { Loading, Notice, Switch } from "../components/ui";
import { EmptyState } from "../components/EmptyState";
import { SignInSecurityCard } from "../components/SignInSecurity";
import { CapabilitiesCard } from "../components/CapabilitiesCard";
import { RemoteConnectSettings } from "../components/RemoteConnectSettings";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { InfoTooltip } from "../components/InfoTooltip";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { cn } from "@/lib/utils";
import { ToneTile } from "../components/SettingsTile";
import {
  agentSecurityDetailApi,
  auditP8Api,
  certStatHint,
  daysUntil,
  type AgentSecurityDetail,
} from "../lib/api-p8";
import {
  CertificatesGroup,
  ScopedRotate,
  UpdateModeControl,
} from "./securityExtras";

/**
 * Security controls: whether agents resist being removed, the switch that
 * rotates every agent secret, what devices have reported about attempts on
 * them, and where new agent versions sit on the rings (docs/TAMPER_PROTECTION.md).
 *
 * Tamper protection is one workspace-wide switch; each change names what it
 * will do to every device and asks once. Rotation is the owner's alone and,
 * where the workspace says so, waits for a second person. Administrators and
 * auditors read the page; the server enforces every rule again.
 *
 * gaps-p8 (GC5): the "until certificates rotate" figure, the Certificates
 * section (device certificate expiry, the rotation schedule, the server
 * certificate), separate code and certificate rotation and the standing
 * "Hold at pilot" update mode come from GET /api/v1/security/agent/detail.
 */
export function SecurityControls({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const sec = useAsync(() => agentSecurityApi.get(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const summary = useAsync(() => agentSecurityApi.summary(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  // The two facts the stat band adds beyond the page itself: which command
  // capability is on, and where the newest agent version sits on the rings.
  const caps = useAsync(
    () => itOpsApi.capabilities().catch(() => undefined),
    [],
    {
      onUnauthenticated,
    },
  );
  // No catch: a failed read reaches the Agent updates card as an error
  // with Try again (the band shows a dash), not a skeleton forever.
  const updates = useAsync(() => agentUpdateApi.status(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const pending = useAsync(
    () => api.changeApprovals("pending").catch(() => undefined),
    [],
    { refreshMs: 30_000, onUnauthenticated },
  );
  // gaps-p8 (GC5): certificates, the rotation schedule and the update mode.
  const detail = useAsync(
    () => agentSecurityDetailApi.get().catch(() => undefined),
    [],
    {
      refreshMs: 30_000,
      onUnauthenticated,
    },
  );
  const [message, setMessage] = useState<
    { tone: "success" | "error" | "warning" | "info"; text: string } | undefined
  >();
  // Bumped when a capability is saved, so Remote connect re-reads it.
  const [capsVersion, setCapsVersion] = useState(0);
  // Every change made here bumps this, so Recent changes reads the Audit
  // log again at once rather than at its next minute (Govern live test:
  // a rotation did not show until the card's own refresh).
  const [changes, setChanges] = useState(0);

  // enforcement.kill_switch: owners and admins among the built-in roles.
  const canChange = session.role === "owner" || session.role === "admin";
  const isOwner = session.role === "owner";

  if (sec.loading && !sec.data) return <Loading />;
  if (sec.error && !sec.data)
    return (
      <>
        <PageHeader title="Security controls" />
        <ErrorState
          what="security controls"
          hint={sec.error}
          onRetry={sec.reload}
        />
      </>
    );
  const s = sec.data;
  if (!s) return null;

  const say = (
    tone: "success" | "error" | "warning" | "info",
    text: string,
  ) => {
    setMessage({ tone, text });
    if (tone !== "error") setChanges((n) => n + 1);
  };

  // The banner's count: pending requests for what this page proposes. The
  // workspace's approval_mode here covers one thing only: rotating every
  // agent secret (the server reads ChangeActionAgentSecretsRotate).
  const waiting = (pending.data ?? []).filter(
    (a) => a.action === "agent.secrets.rotate",
  ).length;
  const d: AgentSecurityDetail | undefined = detail.data;
  const renewDays = daysUntil(d?.certificates.next_renewal);

  const scriptCap = caps.data?.capabilities.find(
    (c) => c.name === "script.run",
  );
  const pilotVersion =
    updates.data?.active && updates.data.active.ring === 0
      ? updates.data.active.version
      : updates.data?.rings[0]?.target || "—";

  const cells: StatCell[] = [
    {
      key: "tamper",
      icon: <ShieldCheck aria-hidden="true" />,
      tileTone: s.tamper_protection ? "emerald" : "orange",
      valueLabel: s.tamper_protection ? "On" : "Off",
      label: "tamper protection",
      hint: s.tamper_protection
        ? "On: removing the agent the ordinary way needs that device's code, and every time a code is shown it is recorded in the Audit log. It is not a kernel lock."
        : "Off: any local admin can stop or uninstall the agent, and no code is asked for.",
      countUp: false,
    },
    {
      key: "scripts",
      icon: <Terminal aria-hidden="true" />,
      tileTone: scriptCap?.enabled ? "emerald" : "orange",
      valueLabel:
        caps.data === undefined
          ? "—"
          : scriptCap
            ? scriptCap.enabled
              ? "On"
              : "Off"
            : "—",
      label: "run scripts",
      hint: "The capability that lets an admin run commands on a device with system rights; every session is recorded in the Audit log.",
      countUp: false,
    },
    {
      key: "pilot",
      icon: <RefreshCw aria-hidden="true" />,
      tileTone: "sky",
      valueLabel: pilotVersion,
      label: "agent on pilot ring",
      hint: updates.data?.active
        ? `Agent update ${updates.data.active.version} is ${updates.data.active.status} at the ${updates.data.active.ring_name} ring.`
        : "The newest agent version the pilot ring is offered; updates roll through the rings on Publish & rollout.",
      countUp: false,
    },
    // gaps-p8 (GC5): the first device certificate due to renew. Each
    // device renews its own half-way through its validity.
    {
      key: "certs",
      icon: <FileBadge aria-hidden="true" />,
      tileTone: d && d.certificates.expired > 0 ? "orange" : "violet",
      valueLabel: renewDays !== undefined ? `${renewDays} d` : "—",
      label: "until certificates rotate",
      hint: d
        ? d.certificates.with_cert > 0
          ? certStatHint(d)
          : "No device holds a valid certificate yet, so nothing is due to renew."
        : "Certificate dates could not be read.",
      countUp: false,
    },
  ];

  return (
    <>
      <PageHeader
        title="Security controls"
        description="Keep the agent running on every device, and limit what admins can do to those devices."
        actions={
          <InfoTooltip text="Opens the Audit log, where every change on this page is recorded.">
            <Link
              to="/audit"
              className={buttonVariants({ intent: "export", size: "sm" })}
            >
              <History aria-hidden="true" />
              Audit log
            </Link>
          </InfoTooltip>
        }
      />

      <div className="mt-4">
        <StatBand cells={cells} />
      </div>

      {s.approval_mode === "two_person" ? (
        <div className="mt-5 flex flex-wrap items-center gap-3 rounded-lg border border-tone-warning-dot/40 bg-tone-warning-bg px-4 py-3">
          <GitPullRequest
            aria-hidden="true"
            className="size-5 shrink-0 text-tone-warning-fg"
          />
          <div className="min-w-0 flex-1 text-sm">
            <div className="font-medium">
              Rotating every agent secret needs a second approver.
            </div>
            <div className="text-foreground-secondary">
              The owner can propose a rotation here; it takes effect only after
              another person approves it in Change approvals. Other changes on
              this page apply directly.
            </div>
          </div>
          <Link
            to="/change-approvals"
            className={buttonVariants({ size: "sm" })}
          >
            Change approvals{waiting > 0 ? ` · ${waiting} waiting` : ""}
          </Link>
        </div>
      ) : null}

      {message ? (
        <div className="mt-4">
          <Notice tone={message.tone}>{message.text}</Notice>
        </div>
      ) : null}
      {!s.available ? (
        <div className="mt-4">
          <Notice tone="info">
            This deployment has no key encryption key configured, so tamper
            protection, uninstall codes and rotation are not available here.
          </Notice>
        </div>
      ) : null}

      <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="min-w-0 flex flex-col gap-5">
          <ProtectionCard
            sec={s}
            rotateCodes={
              isOwner && s.configured ? (
                <ScopedRotate
                  scope="codes"
                  gated={s.approval_mode === "two_person"}
                  available={s.available}
                  onDone={(text, tone) => {
                    sec.reload();
                    detail.reload();
                    say(tone, text);
                  }}
                  onError={(text) => say("error", text)}
                />
              ) : undefined
            }
            canChange={canChange}
            onChanged={(next) => {
              sec.reload();
              say(
                "success",
                next.tamper_protection
                  ? "Tamper protection is on. Each device asks for its own code from its next heartbeat."
                  : "Tamper protection is off. Each device stops asking for a code at its next heartbeat.",
              );
            }}
            onError={(text) => say("error", text)}
          >
            <RotateCard
              sec={s}
              isOwner={isOwner}
              onDone={(text, tone) => {
                sec.reload();
                say(tone, text);
              }}
              onError={(text) => say("error", text)}
            />
          </ProtectionCard>

          <CapabilitiesCard
            onUnauthenticated={onUnauthenticated}
            onChanged={() => setCapsVersion((v) => v + 1)}
          />

          {/* Directly under the capabilities: its switch stays disabled until
              the Remote connect capability above is on, so the two are read
              together. */}
          <RemoteConnectSettings session={session} capsVersion={capsVersion} />

          <AgentUpdates
            updates={updates}
            canHold={canChange}
            mode={
              <UpdateModeControl
                detail={d}
                canChange={canChange}
                onChanged={(text) => {
                  detail.reload();
                  updates.reload();
                  say("success", text);
                }}
                onError={(text) => say("error", text)}
              />
            }
          />

          <CertificatesGroup
            detail={d}
            isOwner={isOwner}
            gated={s.approval_mode === "two_person"}
            onDone={(text, tone) => {
              detail.reload();
              sec.reload();
              say(tone, text);
            }}
            onError={(text) => say("error", text)}
          />

          <TamperReports
            summary={summary}
            canAcknowledge={canChange}
            onError={(text) => say("error", text)}
          />

          {canChange ? (
            <SignInSecurityCard
              onUnauthenticated={onUnauthenticated}
              isOwner={isOwner}
            />
          ) : null}
        </div>

        <RecentChanges
          onUnauthenticated={onUnauthenticated}
          version={changes + capsVersion}
        />
      </div>
    </>
  );
}

/* --- Agent protection ------------------------------------------------------ */

function ProtectionCard({
  sec,
  canChange,
  onChanged,
  onError,
  children,
  rotateCodes,
}: {
  sec: AgentSecurity;
  canChange: boolean;
  onChanged: (next: AgentSecurity) => void;
  onError: (text: string) => void;
  /** The rotate-every-secret row, the card's last row. */
  children?: ReactNode;
  /** gaps-p8 (GC5): the owner's "Rotate codes…" control. */
  rotateCodes?: ReactNode;
}) {
  // The value the person asked for, waiting for their one confirmation.
  const [asking, setAsking] = useState<boolean>();
  const [busy, setBusy] = useState(false);
  const confirm = asking === undefined ? undefined : protectionConfirm(asking);

  const apply = async (on: boolean) => {
    setBusy(true);
    try {
      onChanged(await agentSecurityApi.setProtection(on));
      setAsking(undefined);
    } catch (err) {
      onError(
        err instanceof Error
          ? err.message
          : "Could not change tamper protection",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <Group label="Agent protection">
      {/* Tamper protection */}
      <div className="flex items-center gap-4 px-5 py-4">
        <ToneTile tone="ok">
          <ShieldCheck aria-hidden="true" />
        </ToneTile>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-sm leading-[21px] font-semibold">
              Tamper protection
            </h3>
            <StatusChip
              tone={sec.tamper_protection ? "success" : "neutral"}
              dot
            >
              {sec.tamper_protection ? "On for every device" : "Off"}
            </StatusChip>
          </div>
          <p className="mt-0.5 max-w-[640px] text-[13px] leading-[1.5] text-foreground-secondary">
            Makes removing the agent need that device's uninstall code, and
            reports attempts on it. What it does and does not stop differs by
            platform, below.
          </p>
          {confirm ? (
            <div
              className="mt-3 rounded-lg border border-tone-warning-dot/40 bg-tone-warning-bg p-3"
              role="group"
              aria-label="Confirm tamper protection"
            >
              <strong className="block text-sm">{confirm.title}</strong>
              <span className="block text-[13px] text-foreground-secondary">
                {confirm.body}
              </span>
              <div className="mt-2 flex gap-2">
                <Button
                  type="button"
                  variant={asking ? "default" : "destructive"}
                  size="sm"
                  disabled={busy}
                  onClick={() => void apply(asking!)}
                >
                  {busy ? "Working…" : confirm.confirm}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={busy}
                  onClick={() => setAsking(undefined)}
                >
                  Cancel
                </Button>
              </div>
            </div>
          ) : null}
          {/* The per-platform detail folds away so the row reads as the
              others do; it is one click from the description. */}
          <details className="group/os mt-1.5">
            <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-[12.5px] font-medium text-link [&::-webkit-details-marker]:hidden">
              <ChevronRight
                aria-hidden="true"
                className="size-3.5 transition-transform group-open/os:rotate-90"
              />
              What it does on Windows, macOS and Linux
            </summary>
            <p className="mt-2.5 text-[12.5px] text-muted-foreground">
              No kernel component: this makes removing the agent a deliberate,
              reported act, not an impossible one.
            </p>
            <dl
              className="mt-2 grid gap-x-5 gap-y-1.5 rounded-[10px] border border-border bg-background px-3.5 py-3 text-[12.5px] leading-[1.5] sm:grid-cols-[72px_1fr]"
              aria-label="What it does on each platform"
            >
              {OS_PROTECTION.map((p) => (
                <div key={p.os} className="sm:contents">
                  <dt className="font-medium text-foreground-secondary sm:mt-0.5">
                    {p.os}
                  </dt>
                  <dd className="text-foreground-secondary">
                    {p.does}{" "}
                    <span className="text-muted-foreground">{p.doesNot}</span>
                  </dd>
                </div>
              ))}
            </dl>
            <p className="mt-2.5 text-[12.5px] text-muted-foreground">
              Each device's code is on its page in{" "}
              <Link
                to="/devices"
                className="text-link underline-offset-2 hover:underline"
              >
                Devices
              </Link>
              , under Show uninstall code. The Windows service hardening has not
              yet been run on a real fleet; try it on the pilot ring first.
            </p>
          </details>
        </div>
        <div className="shrink-0">
          <Switch
            checked={sec.tamper_protection}
            onChange={(v) => setAsking(v)}
            label=""
            name="tamper-protection"
            disabled={
              !canChange || !sec.available || busy || asking !== undefined
            }
            title={
              !canChange
                ? "Changing it needs the kill-switch permission (owners and admins)."
                : undefined
            }
          />
        </div>
      </div>

      {/* Uninstall codes + rotation, one card: rotating is the single
          action that moves codes, certificates and signed settings together. */}
      <UninstallCodes sec={sec} canChange={canChange} rotate={rotateCodes} />
      {children}
    </Group>
  );
}

/**
 * One group of settings as on the mockup: the small heading outside, the
 * rows inside one card.
 */
function Group({
  label,
  action,
  children,
}: {
  label: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section aria-label={label}>
      <div className="mb-2.5 flex items-center justify-between gap-2">
        <h2 className="text-[13px] font-semibold text-foreground-secondary">
          {label}
        </h2>
        {action}
      </div>
      <div className="rounded-lg border border-border bg-card shadow-sm">
        {children}
      </div>
    </section>
  );
}

function UninstallCodes({
  sec,
  canChange,
  rotate,
}: {
  sec: AgentSecurity;
  canChange: boolean;
  rotate?: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="flex flex-wrap items-center gap-4 border-t border-border px-5 py-4 md:flex-nowrap">
      <ToneTile tone="indigo">
        <KeyRound aria-hidden="true" />
      </ToneTile>
      {/* A floor on the text's width, so on a phone the button wraps under
          it instead of squeezing it into a narrow column. */}
      <div className="min-w-[min(100%,220px)] flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-sm leading-[21px] font-semibold">
            Uninstall codes
          </h3>
          {(sec.codes_rotated_at ?? sec.secrets_rotated_at) ? (
            <span className="text-[12.5px] text-muted-foreground">
              Last rotated{" "}
              <span
                title={absoluteTime(
                  (sec.codes_rotated_at ?? sec.secrets_rotated_at)!,
                )}
              >
                {relativeTime(
                  (sec.codes_rotated_at ?? sec.secrets_rotated_at)!,
                )}
              </span>
              {rotationComplete(sec.progress)
                ? " · every active device has caught up"
                : ""}
            </span>
          ) : (
            <span className="text-[12.5px] text-muted-foreground">
              Never rotated
            </span>
          )}
        </div>
        <p className="mt-0.5 max-w-[640px] text-[13px] leading-[1.5] text-foreground-secondary">
          Needed to remove the agent while tamper protection is on. Each device
          has its own code; it stays the same, and can be shown again, until
          agent secrets are rotated. Every time a code is shown it is recorded
          in the Audit log with the reason.
        </p>
      </div>
      <div className="flex shrink-0 flex-wrap items-center gap-2">
        {canChange && sec.available && sec.configured ? (
          <Button
            type="button"
            size="sm"
            intent="configure"
            className="shrink-0"
            onClick={() => setOpen(true)}
          >
            <KeyRound aria-hidden="true" />
            Get a code…
          </Button>
        ) : canChange && sec.available ? (
          // The server refuses a code until tamper protection has been
          // switched on once; say so here instead of after picking a device.
          <InfoTooltip text="Turn on tamper protection first; until then no device needs an uninstall code.">
            <span className="inline-flex shrink-0" tabIndex={0}>
              <Button
                type="button"
                size="sm"
                intent="configure"
                disabled
                className="pointer-events-none"
              >
                <KeyRound aria-hidden="true" />
                Get a code…
              </Button>
            </span>
          </InfoTooltip>
        ) : null}
        {rotate}
      </div>
      <CodeDialog sec={sec} open={open} onOpenChange={setOpen} />
    </div>
  );
}

/**
 * A device that holds an uninstall code: an agent still in the fleet. A
 * retired device has given its code up, and the Outlook add-in's mailbox
 * entry (OS "m365", agent "outlook-addin", from the server's mail check) is not an
 * agent at all, so neither is offered.
 */
export function holdsUninstallCode(
  d: Pick<Device, "RetiredAt" | "OS" | "AgentVersion">,
): boolean {
  return !d.RetiredAt && d.OS !== "m365" && d.AgentVersion !== "outlook-addin";
}

/**
 * A device's uninstall code: pick a device, give the reason that is written
 * to the Audit log, and the code is shown. The code itself is never stored
 * client-side or logged. It is the same each time it is shown until agent
 * secrets are rotated, which replaces it (internal/server/tamper RevealCode).
 */
function CodeDialog({
  open,
  onOpenChange,
}: {
  sec: AgentSecurity;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const devices = useAsync(
    () =>
      open
        ? api.devices().catch(() => [] as Device[])
        : Promise.resolve([] as Device[]),
    [open],
  );
  const [deviceId, setDeviceId] = useState("");
  const [query, setQuery] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [code, setCode] = useState<RevealedCode>();
  const [copied, setCopied] = useState(false);
  const [failure, setFailure] = useState<string>();

  const list = (devices.data ?? []).filter(
    (d) =>
      holdsUninstallCode(d) &&
      (d.Hostname || d.ID).toLowerCase().includes(query.trim().toLowerCase()),
  );
  // The device the code is for is the one the select shows: a choice the
  // filter has hidden is no choice, so the select falls back to its
  // placeholder and Show code waits for a visible pick.
  const chosen = list.find((d) => d.ID === deviceId);
  const selectedId = chosen ? chosen.ID : "";

  const reveal = async () => {
    if (!chosen) return;
    setBusy(true);
    setCode(undefined);
    setFailure(undefined);
    try {
      setCode(await agentSecurityApi.revealCode(chosen.ID, reason.trim()));
    } catch (err) {
      // Said here, in the dialog, not on the page behind it.
      setFailure(
        err instanceof Error ? err.message : "Could not show the code",
      );
    } finally {
      setBusy(false);
    }
  };

  const close = () => {
    onOpenChange(false);
    setCode(undefined);
    setReason("");
    setDeviceId("");
    setCopied(false);
    setFailure(undefined);
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => (o ? onOpenChange(true) : close())}
    >
      <DialogContent className="sm:max-w-[480px]">
        <DialogHeader>
          <DialogTitle>Get an uninstall code</DialogTitle>
          <DialogDescription>
            The code removes the agent from one device. Showing it is written to
            the Audit log with your reason (the code is not), and rotating agent
            secrets replaces it.
          </DialogDescription>
        </DialogHeader>

        {!code ? (
          <div className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="code-device">Device</Label>
              <div className="flex gap-2">
                <Input
                  id="code-device-search"
                  placeholder="Filter by name…"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  className="w-40"
                />
                <select
                  id="code-device"
                  className="h-9 flex-1 rounded-md border border-input bg-card px-2 text-sm"
                  value={selectedId}
                  onChange={(e) => setDeviceId(e.target.value)}
                >
                  {list.length === 0 ? (
                    <option value="">No devices</option>
                  ) : (
                    <option value="" disabled>
                      Choose a device…
                    </option>
                  )}
                  {list.map((d) => (
                    <option key={d.ID} value={d.ID}>
                      {d.Hostname || d.ID}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="code-reason">
                Reason (required, up to 500 characters)
              </Label>
              <Input
                id="code-reason"
                value={reason}
                maxLength={500}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Who is removing it, and why"
              />
            </div>
            {failure ? (
              <p
                role="alert"
                className="text-[13px] font-semibold text-tone-danger-fg"
              >
                {failure}
              </p>
            ) : null}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" size="sm" onClick={close}>
                Cancel
              </Button>
              <Button
                type="button"
                size="sm"
                intent="configure"
                disabled={busy || !chosen || reason.trim() === ""}
                onClick={() => void reveal()}
              >
                {busy ? "Working…" : "Show code"}
              </Button>
            </div>
          </div>
        ) : (
          <div className="flex flex-col gap-2">
            <p className="text-[13px] text-foreground-secondary">
              This code removes the agent from{" "}
              {chosen ? chosen.Hostname || chosen.ID : "the device"} only. It
              stays the same until agent secrets are rotated in Security
              controls, which replaces it.
            </p>
            <div className="flex items-center gap-2 rounded-md border border-border bg-muted px-3 py-2.5">
              <span className="min-w-0 flex-1 select-all font-mono text-sm break-all">
                {code.code}
              </span>
              <Button
                type="button"
                variant="outline"
                size="sm"
                intent="share"
                onClick={() => {
                  void navigator.clipboard
                    .writeText(code.code)
                    .then(() => setCopied(true))
                    .catch(() => {});
                }}
              >
                <Copy aria-hidden="true" />
                {copied ? "Copied" : "Copy"}
              </Button>
            </div>
            {code.note ? (
              <p className="text-[13px] font-semibold text-tone-danger-fg">
                {code.note}
              </p>
            ) : null}
            <div className="flex justify-end">
              <Button type="button" size="sm" onClick={close}>
                Done
              </Button>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

/* --- Rotate every agent secret -------------------------------------------- */

function RotateCard({
  sec,
  isOwner,
  onDone,
  onError,
}: {
  sec: AgentSecurity;
  isOwner: boolean;
  onDone: (text: string, tone: "success" | "info") => void;
  onError: (text: string) => void;
}) {
  const [asking, setAsking] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const gated = sec.approval_mode === "two_person";
  const problem = gated ? gatedReasonProblem(reason) : undefined;
  const rows = rotationRows(sec.progress);

  const rotate = async () => {
    setBusy(true);
    try {
      const result = await agentSecurityApi.rotate(reason.trim());
      setAsking(false);
      setReason("");
      if (isPendingChange(result)) {
        onDone(
          "Rotation requested. Nothing changes until a second person approves it in Change approvals.",
          "info",
        );
      } else {
        onDone(
          "Every agent secret has been rotated. Devices pick up their new certificate, code and settings at their next heartbeat.",
          "success",
        );
      }
    } catch (err) {
      onError(
        err instanceof Error ? err.message : "Could not rotate agent secrets",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      className="border-t border-border"
      aria-label="Rotate all agent secrets"
    >
      <div className="flex flex-wrap items-center gap-4 px-5 py-4 md:flex-nowrap">
        <ToneTile tone="warn">
          <RefreshCw aria-hidden="true" />
        </ToneTile>
        <div className="min-w-[min(100%,220px)] flex-1">
          <h3 className="text-sm leading-[21px] font-semibold">
            Rotate all agent secrets
          </h3>
          <p className="mt-0.5 max-w-[640px] text-[13px] leading-[1.5] text-foreground-secondary">
            After a suspected compromise of the console, a leaked code, or an
            administrator leaving: new uninstall codes, new device certificates
            and new signed settings for every device.
            {gated
              ? " This workspace requires a second person to approve it."
              : ""}
          </p>
          {rows.length > 0 ? (
            <ul
              className="mt-3 flex flex-col gap-1.5"
              aria-label="Rotation progress"
            >
              {rows.map((r) => (
                <li
                  key={r.label}
                  className="flex items-center gap-3 text-[13px]"
                >
                  <span className="w-28 shrink-0 text-foreground-secondary">
                    {r.label}
                  </span>
                  <span
                    className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted"
                    aria-hidden="true"
                  >
                    <span
                      className="block h-full rounded-full bg-primary"
                      style={{
                        width: `${Math.max(r.percent, r.percent > 0 ? 2 : 0)}%`,
                      }}
                    />
                  </span>
                  <span className="w-12 text-right font-mono text-xs tabular-nums text-foreground-secondary">
                    {r.done}/{r.total}
                  </span>
                </li>
              ))}
            </ul>
          ) : null}
        </div>
        {/* The confirm takes its own full-width line on a narrow screen
            rather than running past the card's edge. */}
        <div
          className={
            asking && isOwner ? "w-full md:w-auto md:shrink-0" : "shrink-0"
          }
        >
          {!isOwner ? (
            <p className="text-[13px] text-foreground-secondary">
              Only the workspace owner can rotate.
            </p>
          ) : !asking ? (
            // Danger outline on the page; the filled red is kept for the
            // confirm's own button below (theme §4).
            <Button
              type="button"
              size="sm"
              variant="destructive-outline"
              disabled={!sec.available || busy}
              onClick={() => setAsking(true)}
            >
              <RefreshCw aria-hidden="true" />
              Rotate all agent secrets
            </Button>
          ) : (
            <form
              className="w-full rounded-lg border border-tone-danger-dot/40 bg-tone-danger-bg p-3 md:w-[380px]"
              aria-label="Confirm rotation"
              onSubmit={(e) => {
                e.preventDefault();
                if (!problem && !busy) void rotate();
              }}
            >
              <strong className="block text-sm">
                Rotate every agent secret?
              </strong>
              <span className="mt-0.5 block text-[13px] text-foreground-secondary">
                {rotateConfirm(sec)}
              </span>
              <Input
                className="mt-2"
                type="text"
                aria-label={gated ? "Reason (required)" : "Reason (optional)"}
                placeholder={
                  gated
                    ? "Why: the approver reads this, and so does the audit log"
                    : "Why (optional): written to the audit log"
                }
                maxLength={500}
                autoFocus
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
              <div className="mt-2 flex gap-2">
                <Button
                  type="submit"
                  variant="destructive"
                  size="sm"
                  disabled={busy || !!problem}
                >
                  {busy
                    ? "Working…"
                    : gated
                      ? "Ask for approval"
                      : "Rotate now"}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={busy}
                  onClick={() => setAsking(false)}
                >
                  Cancel
                </Button>
              </div>
              {problem && reason ? (
                <span className="mt-1.5 block text-[12.5px] font-medium text-tone-danger-fg">
                  {problem}
                </span>
              ) : null}
            </form>
          )}
        </div>
      </div>
    </section>
  );
}

/* --- Where new agent versions sit on the rings ---------------------------- */

function AgentUpdates({
  updates,
  canHold,
  mode,
}: {
  updates: AsyncState<
    Awaited<ReturnType<typeof agentUpdateApi.status>> | undefined
  >;
  canHold: boolean;
  /** gaps-p8 (GC5): the Automatic | Hold at pilot control. */
  mode?: ReactNode;
}) {
  const [holding, setHolding] = useState(false);
  const [haltReason, setHaltReason] = useState("");
  const [haltError, setHaltError] = useState<string>();
  const [haltedNotice, setHaltedNotice] = useState<string>();
  const s = updates.data;
  const active = s?.active;

  if (updates.error)
    return (
      <Group label="Agent updates">
        <ErrorState
          what="agent updates"
          hint={updates.error}
          onRetry={updates.reload}
        />
      </Group>
    );
  if (!s)
    return (
      <Group label="Agent updates">
        <BlockSkeleton rows={2} />
      </Group>
    );

  const rolling = active && active.status === "rolling";
  const halted = active && active.status === "halted";

  const hold = async () => {
    setHolding(true);
    setHaltError(undefined);
    setHaltedNotice(undefined);
    try {
      await agentUpdateApi.halt(active!.id, haltReason.trim());
      setHaltedNotice(
        `Update ${active!.version} is halted. Rings it already reached keep it; manage the stop on Publish & rollout.`,
      );
      setHaltReason("");
      updates.reload();
    } catch (err) {
      setHaltError(
        err instanceof Error ? err.message : "Could not hold the update",
      );
    } finally {
      setHolding(false);
    }
  };

  return (
    <Group
      label="Agent updates"
      action={
        <Link
          to="/rollout"
          className="text-[12.5px] font-medium text-link underline-offset-2 hover:underline"
        >
          Manage on Publish &amp; rollout →
        </Link>
      }
    >
      <div className="flex items-start gap-4 px-5 py-4">
        <ToneTile tone="primary">
          <RefreshCw aria-hidden="true" />
        </ToneTile>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 flex-1">
              <h3 className="text-sm leading-[21px] font-semibold">
                Self-update by ring
              </h3>
              <p className="mt-0.5 text-[13px] leading-[1.5] text-foreground-secondary">
                New agent versions reach the pilot ring first, then each ring in
                turn, the same way a policy rollout walks the rings.
              </p>
            </div>
            {mode}
          </div>

          {active?.status === "superseded" ||
          (!active && !rolling && !halted) ? (
            !active || active.status === "superseded" ? (
              <p className="mt-3 text-[13px] text-muted-foreground">
                No agent update is running. New versions are started on Publish
                &amp; rollout
                {mode
                  ? "; the Automatic or Hold at pilot choice is standing and applies to the next one."
                  : "."}
              </p>
            ) : null
          ) : null}

          <div className="mt-3 grid grid-cols-2 gap-2.5 sm:grid-cols-3">
            {s.rings.map((r) => {
              const isAt =
                active && active.ring === r.ring && (rolling || halted);
              const onTarget =
                r.versions.find((v) => v.version === r.target)?.devices ?? 0;
              return (
                <div
                  key={r.ring}
                  className={cn(
                    "rounded-[10px] border p-3",
                    isAt
                      ? "border-ring bg-primary/5 ring-1 ring-ring"
                      : "border-border bg-card",
                  )}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={cn(
                        "text-[13px] font-semibold",
                        isAt ? "text-link" : "text-foreground",
                      )}
                    >
                      {r.name}
                    </span>
                    {r.target ? (
                      <StatusChip
                        tone={isAt ? "success" : "neutral"}
                        dot={false}
                        variant="outline"
                      >
                        {r.target}
                      </StatusChip>
                    ) : null}
                  </div>
                  <div className="mt-1 text-[12.5px] text-foreground-secondary tabular-nums">
                    {r.devices} device{r.devices === 1 ? "" : "s"}
                    {r.target
                      ? ` · ${onTarget} on ${r.target}`
                      : " · no update offered"}
                  </div>
                  {isAt && halted ? (
                    <div className="mt-1 text-[12px] text-tone-danger-fg">
                      Halted
                      {active!.halt_reason ? `: ${active!.halt_reason}` : ""}
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>

          {notSeenRingNote(s) ? (
            <p className="mt-2 text-[12.5px] text-muted-foreground">
              {notSeenRingNote(s)}
            </p>
          ) : null}

          {rolling ? (
            canHold ? (
              <div className="mt-3.5 flex flex-wrap items-end gap-2">
                <div className="flex min-w-40 flex-1 flex-col gap-1.5">
                  <Label
                    htmlFor="halt-reason"
                    className="text-[12px] text-muted-foreground"
                  >
                    Reason for holding (optional)
                  </Label>
                  <Input
                    id="halt-reason"
                    value={haltReason}
                    maxLength={200}
                    onChange={(e) => setHaltReason(e.target.value)}
                    placeholder="Why the rollout should stop here"
                  />
                </div>
                <Button
                  type="button"
                  size="sm"
                  intent="undo"
                  disabled={holding}
                  onClick={() => void hold()}
                >
                  <Pause aria-hidden="true" />
                  {holding ? "Holding…" : "Hold this update"}
                </Button>
              </div>
            ) : (
              <p className="mt-3 text-[13px] text-muted-foreground">
                Only an owner or admin can hold the update; the owner can also
                do it on Publish &amp; rollout.
              </p>
            )
          ) : null}
          {haltError ? (
            <p className="mt-2 text-[13px] font-medium text-tone-danger-fg">
              {haltError}
            </p>
          ) : null}
          {haltedNotice ? (
            <p className="mt-2 text-[13px] text-foreground-secondary">
              {haltedNotice}
            </p>
          ) : null}
        </div>
      </div>
    </Group>
  );
}

/* --- What this page has recently done, from the Audit log ------------------ */

/** Every audit action a change on this page writes (internal/server:
 *  tamper.go, itops.go, remote.go, agentupdate.go, identity.go,
 *  recoverycode.go), so "every change here" is the truth. */
export const RECENT_ACTIONS = [
  "agent.tamper_protection",
  "agent.secrets.rotate",
  "device.uninstall_code.reveal",
  "device.tamper.acknowledge",
  "capability.enable",
  "capability.disable",
  "capability.options",
  "remote.settings.update",
  "agent_update.halt",
  "identity.settings",
  "signin.recovery_code_rotated",
  "mfa.reset",
  // gaps-p8 (GC5): the rotation schedule and the update mode.
  "agent.security_policy",
] as const;

function RecentChanges({
  onUnauthenticated,
  version = 0,
}: {
  onUnauthenticated: () => void;
  /** Changes when something on the page changed: read again now. */
  version?: number;
}) {
  // One request for every action (the server takes several), not one per
  // action: the card refreshes every minute and shares the per-person rate
  // limit with the rest of the console.
  const recent = useAsync(
    () =>
      auditP8Api
        .list({ actions: [...RECENT_ACTIONS] }, { limit: 6 })
        .then((r) => r.entries),
    [version],
    { refreshMs: 60_000, onUnauthenticated },
  );

  return (
    <section
      className="h-fit rounded-lg border border-border bg-card p-5 shadow-sm"
      aria-label="Recent changes"
    >
      <h2 className="text-[15px] leading-[1.5] font-semibold text-foreground">
        Recent changes
      </h2>
      <p className="mt-0.5 text-[13px] leading-[1.5] text-foreground-secondary">
        From the Audit log: every kind of change made on this page.
      </p>
      <div className="mt-3">
        {recent.loading && !recent.data ? (
          <BlockSkeleton rows={4} size="sm" />
        ) : recent.error ? (
          <div className="flex items-center justify-between gap-3 text-[13px] text-muted-foreground">
            Couldn't load recent changes
            <Button
              type="button"
              size="sm"
              intent="refresh"
              onClick={recent.reload}
            >
              <RefreshCw aria-hidden="true" />
              Retry
            </Button>
          </div>
        ) : (recent.data ?? []).length === 0 ? (
          <p className="text-[13px] text-muted-foreground">
            Nothing on this page has been changed yet.
          </p>
        ) : (
          <ul className="flex flex-col divide-y divide-border">
            {recent.data!.map((e) => {
              // An email stays as written ("samiran@acme.in", not
              // "Samiran@acme.in"); other actor names read as words.
              const who = e.actor
                ? e.actor.includes("@")
                  ? e.actor
                  : humanize(e.actor)
                : "The scheduled sweep";
              return (
                <li
                  key={`${e.seq}`}
                  className="flex gap-3 py-3 text-[13px] first:pt-0"
                >
                  <span
                    aria-hidden="true"
                    className="grid size-7 shrink-0 place-items-center rounded-full bg-(--tile-indigo-bg) text-[10.5px] font-semibold text-(--tile-indigo-fg)"
                  >
                    {initials(who)}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block leading-[1.45]">
                      <span className="font-semibold">{who}</span>{" "}
                      <span title={e.action}>
                        <PartsText parts={actionLine(e)} />
                      </span>
                    </span>
                    <span
                      className="mt-0.5 block text-[12px] text-muted-foreground tabular-nums"
                      title={absoluteTime(e.occurred_at)}
                    >
                      {relativeTime(e.occurred_at)}
                    </span>
                  </span>
                </li>
              );
            })}
          </ul>
        )}
        <Link
          to="/audit"
          className="mt-3.5 inline-block text-[13px] font-medium text-link underline-offset-2 hover:underline"
        >
          Open Audit log →
        </Link>
      </div>
    </section>
  );
}

/** Two letters for the avatar: the first of two name parts, else two letters. */
function initials(name: string): string {
  const parts = name
    .replace(/@.*$/, "")
    .split(/[\s._-]+/)
    .filter(Boolean);
  if (parts.length >= 2)
    return ((parts[0]?.[0] ?? "") + (parts[1]?.[0] ?? "")).toUpperCase();
  return (parts[0] ?? "?").slice(0, 2).toUpperCase();
}

function actionLine(e: AuditEntry): Part[] {
  switch (e.action) {
    case "agent.secrets.rotate": {
      // A scoped rotation (codes only, certificates only) is the Audit
      // log's own sentence; only a full rotation touched everything.
      const scope = e.detail?.scope;
      if (scope === "codes")
        return ["rotated the uninstall codes (certificates were not touched)"];
      if (scope === "certificates")
        return [
          "rotated the device certificates (uninstall codes were not touched)",
        ];
      if (scope === undefined || scope === "all")
        return [
          "rotated every agent secret (codes, certificates, signed settings)",
        ];
      return lowerFirst(actionParts(e));
    }
    case "device.uninstall_code.reveal":
      return ["was shown a device's uninstall code"];
    case "device.tamper.acknowledge":
      return ["marked tamper reports as dealt with"];
    default:
      // Tamper protection on or off, capabilities, remote connect, agent
      // update holds and sign-in security: the Audit log's own sentence.
      return lowerFirst(actionParts(e));
  }
}

/* --- Tamper reports -------------------------------------------------------- */

function TamperReports({
  summary,
  canAcknowledge,
  onError,
}: {
  summary: AsyncState<TamperSummary>;
  canAcknowledge: boolean;
  onError: (text: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const data = summary.data;

  const acknowledge = async (deviceId?: string) => {
    setBusy(true);
    try {
      await agentSecurityApi.acknowledge(deviceId);
      summary.reload();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Could not acknowledge");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Group label="Tamper reports">
      {summary.error && !data ? (
        <div className="p-5">
          <ErrorState
            what="tamper reports"
            hint={summary.error}
            onRetry={summary.reload}
          />
        </div>
      ) : !data ? (
        <div className="p-5">
          <BlockSkeleton rows={3} />
        </div>
      ) : (
        <div className="flex items-start gap-4 px-5 py-4">
          <ToneTile tone="danger">
            <ShieldAlert aria-hidden="true" />
          </ToneTile>
          <div className="min-w-0 flex-1">
            <p className="pt-2 text-[13px] text-foreground-secondary">
              {data.devices_tampered === 0 && data.open_reports === 0
                ? "Nothing open: no device reports tampering."
                : `${data.devices_tampered} device${data.devices_tampered === 1 ? "" : "s"} reporting tampering now · ${data.open_reports} open report${data.open_reports === 1 ? "" : "s"}.`}
            </p>
            {data.recent.length === 0 ? (
              // The line above already says "Nothing open" when that is so;
              // saying it twice reads as two different facts.
              data.devices_tampered === 0 && data.open_reports === 0 ? null : (
                <EmptyState
                  title="No recent reports to list."
                  className="mt-2 border-0 p-0 py-2"
                />
              )
            ) : (
              <ul className="mt-3 flex flex-col divide-y divide-border">
                {data.recent.map((r) => (
                  <li
                    key={r.id}
                    className="flex flex-wrap items-center gap-x-4 gap-y-2 py-2.5"
                  >
                    <span className="min-w-0 flex-1 text-[13px] font-medium">
                      {r.hostname || r.device_id.slice(0, 8)}
                    </span>
                    <StatusChip tone={statusToneOf(tamperKindTone(r.kind))} dot>
                      {tamperKindLabel(r.kind)}
                    </StatusChip>
                    <span
                      className="text-[12.5px] text-muted-foreground tabular-nums"
                      title={absoluteTime(r.occurred_at)}
                    >
                      {relativeTime(r.occurred_at)}
                    </span>
                    {r.detail ? (
                      <span className="text-[12.5px] text-muted-foreground">
                        {r.detail}
                      </span>
                    ) : null}
                    {canAcknowledge ? (
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={busy}
                        onClick={() => void acknowledge(r.device_id)}
                      >
                        Dealt with
                      </Button>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
            {canAcknowledge && data.open_reports > 0 ? (
              <div className="mt-3">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  intent="approve"
                  disabled={busy}
                  onClick={() => void acknowledge()}
                >
                  Mark every open report as dealt with
                </Button>
              </div>
            ) : null}
          </div>
        </div>
      )}
    </Group>
  );
}

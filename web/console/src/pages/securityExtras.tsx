import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { FileBadge, Lock, RefreshCw } from "lucide-react";
import {
  agentSecurityDetailApi,
  type AgentSecurityDetail,
  type AgentUpdateMode,
  type RotateScope,
} from "../lib/api-p8";
import { gatedReasonProblem, isPendingChange } from "../lib/changeApprovals";
import { absoluteTime, relativeTime } from "../lib/format";
import { Segmented, Switch } from "../components/ui";
import { InfoTooltip } from "../components/InfoTooltip";
import { ToneTile } from "../components/SettingsTile";
import { StatusChip } from "@/components/ui/status-chip";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

/**
 * gaps-p8 (GC5) pieces of Security controls: the Certificates section, the
 * per-kind rotation buttons, and the standing agent-update mode. Every
 * figure comes from GET /api/v1/security/agent/detail.
 */

const DAY = (iso?: string) =>
  iso
    ? new Date(iso).toLocaleDateString("en-GB", {
        day: "numeric",
        month: "short",
        year: "numeric",
      })
    : "—";

const SCOPE_TEXT: Record<
  Exclude<RotateScope, "all">,
  { label: string; ask: string; done: string; pending: string; hint: string }
> = {
  codes: {
    label: "Rotate codes…",
    ask: "Every uninstall code issued so far stops working as each device checks in; certificates are not touched.",
    done: "Uninstall codes rotated. Each device takes its new code at its next heartbeat.",
    pending:
      "Code rotation requested. Nothing changes until a second person approves it in Change approvals.",
    hint: "Replaces every device's uninstall code; codes already used aren't affected.",
  },
  certificates: {
    label: "Rotate now…",
    ask: "Every device is told to renew its certificate at its next heartbeat; uninstall codes are not touched.",
    done: "Certificates rotated. Each device renews its own at its next heartbeat.",
    pending:
      "Certificate rotation requested. Nothing changes until a second person approves it in Change approvals.",
    hint: "Has every device renew its certificate at its next heartbeat; its current one keeps working until then.",
  },
};

/** A rotate button for one kind of secret, with its inline confirm. Owner only. */
export function ScopedRotate({
  scope,
  gated,
  available,
  onDone,
  onError,
}: {
  scope: Exclude<RotateScope, "all">;
  gated: boolean;
  available: boolean;
  onDone: (text: string, tone: "success" | "info") => void;
  onError: (text: string) => void;
}) {
  const t = SCOPE_TEXT[scope];
  const [asking, setAsking] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const problem = gated ? gatedReasonProblem(reason) : undefined;

  const go = async () => {
    setBusy(true);
    try {
      const out = await agentSecurityDetailApi.rotate(scope, reason.trim());
      setAsking(false);
      setReason("");
      onDone(
        isPendingChange(out) ? t.pending : t.done,
        isPendingChange(out) ? "info" : "success",
      );
    } catch (err) {
      onError(err instanceof Error ? err.message : "Could not rotate");
    } finally {
      setBusy(false);
    }
  };

  if (!asking)
    return (
      <InfoTooltip text={t.hint + (gated ? " Needs a second approver." : "")}>
        <Button
          type="button"
          size="sm"
          // The mockup: codes' Rotate all is sky (refresh), the certificates'
          // Rotate now… the default teal.
          intent={scope === "codes" ? "refresh" : "neutral"}
          disabled={!available || busy}
          onClick={() => setAsking(true)}
        >
          <RefreshCw aria-hidden="true" />
          {t.label}
        </Button>
      </InfoTooltip>
    );
  return (
    <form
      className="w-full rounded-lg border border-tone-warning-dot/40 bg-tone-warning-bg p-3 md:w-[360px]"
      aria-label={`Confirm: ${t.label.replace("…", "")}`}
      onSubmit={(e) => {
        e.preventDefault();
        if (!problem && !busy) void go();
      }}
    >
      <span className="block text-[13px] text-foreground-secondary">
        {t.ask}
      </span>
      <Input
        className="mt-2"
        aria-label={gated ? "Reason (required)" : "Reason (optional)"}
        placeholder={
          gated
            ? "Why: the approver reads this"
            : "Why (optional): written to the audit log"
        }
        maxLength={500}
        autoFocus
        value={reason}
        onChange={(e) => setReason(e.target.value)}
      />
      <div className="mt-2 flex gap-2">
        <Button type="submit" size="sm" disabled={busy || !!problem}>
          {busy ? "Working…" : gated ? "Ask for approval" : "Rotate"}
        </Button>
        <Button
          type="button"
          size="sm"
          variant="outline"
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
  );
}

/** Automatic | Hold at pilot, the standing agent-update mode. */
export function UpdateModeControl({
  detail,
  canChange,
  onChanged,
  onError,
}: {
  detail?: AgentSecurityDetail;
  canChange: boolean;
  onChanged: (text: string) => void;
  onError: (text: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  if (!detail) return null;
  const mode = detail.policy.update_mode;
  const set = async (next: AgentUpdateMode) => {
    if (next === mode || busy) return;
    setBusy(true);
    try {
      await agentSecurityDetailApi.setPolicy({ update_mode: next });
      onChanged(
        next === "hold_at_pilot"
          ? "Agent updates are held: none widens past the ring it is on until you switch back to Automatic."
          : "Agent updates widen ring by ring again as their health allows.",
      );
    } catch (err) {
      onError(
        err instanceof Error ? err.message : "Could not change the update mode",
      );
    } finally {
      setBusy(false);
    }
  };
  const control = (
    <Segmented<AgentUpdateMode>
      label="Update mode"
      value={mode}
      onChange={(v) => {
        if (canChange) void set(v);
      }}
      options={[
        {
          value: "automatic",
          label: "Automatic",
          hint: "New versions widen ring by ring on their own while the devices that took them stay healthy.",
        },
        {
          value: "hold_at_pilot",
          label: "Hold at pilot",
          hint: "Keeps a new version on the pilot ring (or the ring it has already reached); no update widens until you switch back.",
        },
      ]}
    />
  );
  return (
    <div className="flex flex-col items-end gap-1">
      {canChange ? (
        control
      ) : (
        <InfoTooltip text="Changing it needs the rollout permission (owners and admins).">
          <span className="pointer-events-none opacity-60">{control}</span>
        </InfoTooltip>
      )}
      {mode === "hold_at_pilot" && detail.policy.held_at ? (
        <span
          className="text-[12px] text-tone-warning-fg"
          title={absoluteTime(detail.policy.held_at)}
        >
          Held {relativeTime(detail.policy.held_at)}
          {detail.policy.held_by_email
            ? ` by ${detail.policy.held_by_email}`
            : ""}
        </span>
      ) : null}
    </div>
  );
}

function Row({
  tone,
  icon,
  title,
  chip,
  children,
  meta,
  controls,
}: {
  tone: Parameters<typeof ToneTile>[0]["tone"];
  icon: ReactNode;
  title: string;
  chip?: ReactNode;
  children: ReactNode;
  meta?: ReactNode;
  controls?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start gap-4 border-t border-border px-5 py-4 first:border-t-0 md:flex-nowrap">
      <ToneTile tone={tone}>{icon}</ToneTile>
      <div className="min-w-[min(100%,220px)] flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-sm leading-[21px] font-semibold">{title}</h3>
          {chip}
        </div>
        <p className="mt-0.5 max-w-[640px] text-[13px] leading-[1.5] text-foreground-secondary">
          {children}
        </p>
        {meta ? (
          <div className="mt-1 text-[12px] text-muted-foreground">{meta}</div>
        ) : null}
      </div>
      {controls ? (
        <div className="flex shrink-0 flex-wrap items-center gap-2.5">
          {controls}
        </div>
      ) : null}
    </div>
  );
}

const EVERY: readonly (30 | 90 | 180 | 365)[] = [30, 90, 180, 365];

/** The Certificates section: device certificates and the server's. */
export function CertificatesGroup({
  detail,
  isOwner,
  gated,
  onDone,
  onError,
}: {
  detail?: AgentSecurityDetail;
  isOwner: boolean;
  gated: boolean;
  onDone: (text: string, tone: "success" | "info") => void;
  onError: (text: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  if (!detail) return null;
  const c = detail.certificates;
  const pol = detail.policy;
  const server = detail.server_certificate;

  const setSchedule = async (on: boolean, every = pol.rotate_every_days) => {
    setBusy(true);
    try {
      const out = await agentSecurityDetailApi.setPolicy(
        on
          ? { auto_rotate: true, rotate_every_days: every }
          : { auto_rotate: false },
      );
      if (isPendingChange(out))
        onDone(
          "Turning on automatic rotation waits for a second person in Change approvals.",
          "info",
        );
      else
        onDone(
          on
            ? `Every agent secret now rotates every ${every} days.`
            : "Automatic rotation is off. Devices still renew their own certificates half-way through.",
          "success",
        );
    } catch (err) {
      onError(
        err instanceof Error ? err.message : "Could not change the schedule",
      );
    } finally {
      setBusy(false);
    }
  };

  const meta: ReactNode[] = [];
  if (c.soonest_expiry)
    meta.push(
      <span key="soon">
        Soonest expiry {DAY(c.soonest_expiry)}
        {c.soonest_expiry_device && c.soonest_expiry_device_id ? (
          <>
            {" "}
            (
            <Link
              to={`/devices/${c.soonest_expiry_device_id}`}
              className="text-link underline-offset-2 hover:underline"
            >
              {c.soonest_expiry_device}
            </Link>
            )
          </>
        ) : null}
      </span>,
    );
  for (const s of c.stale.slice(0, 2))
    meta.push(
      <span key={s.device_id}>
        <Link
          to={`/devices/${s.device_id}`}
          className="text-link underline-offset-2 hover:underline"
        >
          {s.hostname}
        </Link>
        {s.last_seen
          ? ` hasn't reported since ${DAY(s.last_seen)}`
          : "'s certificate expired"}{" "}
        and will need re-enrolling
      </span>,
    );
  if (c.expired > c.stale.length)
    meta.push(
      <span key="more">{c.expired - c.stale.length} more expired</span>,
    );
  if (c.pending_renewal > 0)
    meta.push(
      <span key="pend">
        {c.pending_renewal} still to renew after the last rotation
      </span>,
    );
  if (c.ca_expiry)
    meta.push(<span key="ca">workspace CA expires {DAY(c.ca_expiry)}</span>);

  const scheduleHint = pol.auto_rotate
    ? `Every agent secret (codes, certificates and signed settings) rotates every ${pol.rotate_every_days} days${detail.next_auto_rotation ? `; next on ${DAY(detail.next_auto_rotation)}` : ""}. When off, devices still renew their own certificates.`
    : "When on, every agent secret (codes, certificates and signed settings) rotates on a schedule; devices renew their own certificates either way.";

  return (
    <section aria-label="Certificates">
      <div className="mb-2.5">
        <h2 className="text-[13px] font-semibold text-foreground-secondary">
          Certificates
        </h2>
      </div>
      <div className="rounded-lg border border-border bg-card shadow-sm">
        <Row
          tone="warn"
          icon={<FileBadge aria-hidden="true" />}
          title="Agent certificates"
          chip={
            c.expired > 0 ? (
              <StatusChip tone="danger" dot>
                {c.expired} expired
              </StatusChip>
            ) : c.expiring_7d > 0 ? (
              <StatusChip tone="warning" dot>
                {c.expiring_7d} expire within 7 days
              </StatusChip>
            ) : null
          }
          meta={
            meta.length > 0 ? (
              <span className="inline-flex flex-wrap gap-x-1">
                {meta.map((m, i) => (
                  <span key={i}>
                    {i > 0 ? "· " : ""}
                    {m}
                  </span>
                ))}
              </span>
            ) : c.devices === 0 ? (
              "No device has enrolled yet."
            ) : undefined
          }
          controls={
            isOwner ? (
              <>
                <ScopedRotate
                  scope="certificates"
                  gated={gated}
                  available={detail.available}
                  onDone={onDone}
                  onError={onError}
                />
                <InfoTooltip text={scheduleHint}>
                  <span className="inline-flex items-center gap-2">
                    <Switch
                      checked={pol.auto_rotate}
                      onChange={(v) => void setSchedule(v)}
                      label="Rotate automatically"
                      name="auto-rotate"
                      disabled={busy || !detail.available}
                    />
                  </span>
                </InfoTooltip>
                {pol.auto_rotate ? (
                  <Select
                    value={String(pol.rotate_every_days)}
                    disabled={busy}
                    onValueChange={(v) =>
                      void setSchedule(
                        true,
                        Number(v) as 30 | 90 | 180 | 365,
                      )
                    }
                  >
                    <SelectTrigger
                      aria-label="Rotate every"
                      size="sm"
                      className="w-auto text-[13px]"
                    >
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {EVERY.map((d) => (
                        <SelectItem key={d} value={String(d)}>
                          every {d} days
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : null}
              </>
            ) : (
              <span className="text-[12.5px] text-muted-foreground">
                {pol.auto_rotate
                  ? `Rotates every ${pol.rotate_every_days} days`
                  : "No rotation schedule"}
              </span>
            )
          }
        >
          Each device proves who it is with its own certificate, valid for{" "}
          {detail.device_cert_validity_days} days. A device renews its own
          half-way through, the next time it reports.
          {pol.auto_rotate && detail.next_auto_rotation
            ? ` Every agent secret also rotates every ${pol.rotate_every_days} days; next on ${DAY(detail.next_auto_rotation)}.`
            : ""}
        </Row>
        {server ? (
          <Row
            tone="ok"
            icon={<Lock aria-hidden="true" />}
            title="Server certificate"
            chip={
              <InfoTooltip text="Loaded from this deployment's own certificate file; DSS ONE does not renew it, so whoever runs the server replaces it before it expires.">
                <span tabIndex={0}>
                  <StatusChip tone="neutral" dot={false}>
                    Provided by your deployment
                  </StatusChip>
                </span>
              </InfoTooltip>
            }
            meta={
              !server.covers_host && server.host ? (
                <span className="text-tone-danger-fg">
                  It does not cover {server.host}, so devices will fail to
                  connect.
                </span>
              ) : undefined
            }
          >
            <span className="font-mono text-[12.5px]">
              {server.host || server.subject || server.names[0]}
            </span>
            {server.self_signed
              ? " · self-signed"
              : server.issuer
                ? ` · issued by ${server.issuer}`
                : ""}
            {" · expires "}
            <span title={absoluteTime(server.not_after)}>
              {DAY(server.not_after)}
            </span>
          </Row>
        ) : null}
      </div>
    </section>
  );
}

/** The lock line shown when the workspace locked the security approvals. */
export function LockedNote() {
  return (
    <span className="inline-flex items-center gap-1 text-[12px] text-muted-foreground">
      <Lock aria-hidden="true" className="size-3.5" />
      Always on
    </span>
  );
}

import { useState } from "react";
import { ArrowDownToLine } from "lucide-react";
import { api } from "../lib/api";
import { Button } from "@/components/ui/button";
import { CodeBlock } from "@/components/ui/code-block";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Notice } from "../components/ui";

/**
 * The receiving half of a SIEM destination: a key with the siem:inbound
 * scope and the one endpoint it posts to (POST /api/v1/siem-inbound/{name},
 * server siem_inbound.go). The key is shown once, when it is made.
 */

/**
 * The API key name for a destination's inbound key. The server only lets a
 * key post for the destination its name matches (siemInboundKeyName).
 */
export function inboundKeyName(destination: string): string {
  return `siem-in-${destination}`;
}

/** Where the SIEM posts, on this console's origin. */
export function inboundURL(origin: string, destination: string): string {
  return `${origin.replace(/\/+$/, "")}/api/v1/siem-inbound/${encodeURIComponent(destination)}`;
}

/** One example body per message type, as the SIEM or SOAR would send it. */
export const INBOUND_EXAMPLES: {
  type: string;
  title: string;
  note: string;
  body: object;
}[] = [
  {
    type: "incident_update",
    title: "Incident status sync",
    note: "An analyst's status, assignee or comment in the SIEM updates the DSS ONE incident (by id or INC- number). status: new, triaged, investigating, waiting, escalated, resolved or closed (closing resolves it first if it is still open). Moves follow the same lifecycle rules as the console.",
    body: {
      type: "incident_update",
      incident_number: "INC-1043",
      status: "resolved",
      resolution: "false_positive",
      assignee_email: "analyst@example.com",
      note: "Closed in Splunk: known backup job",
    },
  },
  {
    type: "alert",
    title: "Alerts become incidents",
    note: "A SIEM detection opens an incident. The same external_id again counts on the same incident.",
    body: {
      type: "alert",
      external_id: "notable-8812",
      title: "Impossible travel for alice",
      severity: "high",
      user: "alice@example.com",
      hostname: "LAPTOP-0042",
      url: "https://siem.example.com/notable/8812",
    },
  },
  {
    type: "action",
    title: "Response actions",
    note: "Isolate or release a device. Needs the isolation switch on and the owner's grant of device isolation to this key's account.",
    body: {
      type: "action",
      action: "isolate",
      hostname: "LAPTOP-0042",
      reason: "SOAR containment playbook 7",
      duration_hours: 24,
    },
  },
  {
    type: "indicators",
    title: "Threat indicators",
    note: "SHA-256 hashes join app control (needs the owner's grant of app control); domains join the destination list for this SIEM, which a policy can block.",
    body: {
      type: "indicators",
      hashes: ["<64 hex characters>"],
      domains: ["bad.example"],
      label: "Campaign 7",
    },
  },
];

export function SiemInboundButton({ destination }: { destination: string }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button
        type="button"
        variant="outline"
        intent="neutral"
        size="sm"
        onClick={() => setOpen(true)}
      >
        <ArrowDownToLine aria-hidden="true" />
        Receive
      </Button>
      <SiemInboundDialog
        destination={destination}
        open={open}
        onOpenChange={setOpen}
      />
    </>
  );
}

export function SiemInboundDialog({
  destination,
  open,
  onOpenChange,
}: {
  destination: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [token, setToken] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const origin = typeof window === "undefined" ? "" : window.location.origin;
  const url = inboundURL(origin, destination);

  const mint = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const created = await api.createAPIKey({
        name: inboundKeyName(destination),
        scopes: ["siem:inbound"],
        expires_in_days: 365,
      });
      // 202: the workspace asks a second person to approve an Admin-level
      // account first; nothing was created, and the server says what to do.
      const held = created as unknown as { token?: string; message?: string };
      if (!held.token) {
        setError(
          held.message ??
            "The key was not created. It may be waiting for approval under Change approvals.",
        );
        return;
      }
      setToken(held.token);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create the key");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(o) => {
        if (!o) {
          setToken(undefined);
          setError(undefined);
        }
        onOpenChange(o);
      }}
    >
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>Receive from {destination}</DialogTitle>
          <DialogDescription>
            Let this SIEM or its SOAR send back: incident status, new alerts,
            isolate or release, and threat indicators. It posts JSON to one
            address with a key that can do nothing else. Every act is in the
            audit log as this SIEM's.
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-4 text-sm">
          <div>
            <div className="mb-1.5 text-xs font-semibold text-foreground-secondary">
              Address (POST, JSON)
            </div>
            <CodeBlock code={url} label="Inbound address" />
          </div>

          <div>
            <div className="mb-1.5 text-xs font-semibold text-foreground-secondary">
              Key (header: Authorization: Bearer …)
            </div>
            {token ? (
              <>
                <CodeBlock code={token} label="Inbound key" />
                <p className="mt-1.5 mb-0 text-xs text-muted-foreground">
                  Shown once. Store it in the SIEM now; it expires in a year and
                  can be revoked under Settings, Developers.
                </p>
              </>
            ) : (
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  onClick={() => void mint()}
                  disabled={busy}
                >
                  {busy ? "Creating…" : "Create inbound key"}
                </Button>
                <span className="text-xs text-muted-foreground">
                  Named {inboundKeyName(destination)}, scope siem:inbound only.
                </span>
              </div>
            )}
            {error ? <Notice>{error}</Notice> : null}
          </div>

          {INBOUND_EXAMPLES.map((ex) => (
            <section key={ex.type} aria-label={ex.title}>
              <div className="text-[13px] font-semibold">{ex.title}</div>
              <p className="mt-0.5 mb-1.5 text-xs text-muted-foreground">
                {ex.note}
              </p>
              <CodeBlock
                code={JSON.stringify(ex.body, null, 2)}
                label={`${ex.title} example`}
              />
            </section>
          ))}
        </div>
      </DialogContent>
    </Dialog>
  );
}

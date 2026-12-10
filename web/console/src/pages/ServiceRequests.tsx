import { useEffect, useState } from "react";
import { ApiError } from "../lib/api";
import { serviceRequestsApi, type ServiceRequest } from "../lib/dlpFollowUp";
import { Notice, PageHead, Segmented } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";

/**
 * The security team's queue of self-service portal requests (PRD 40):
 * USB access, DLP exceptions and software that people asked for ahead of
 * time. Deciding records who decided and tells the requester; nobody decides
 * their own request (the server refuses it). Approving carries it out: USB
 * access or a DLP exception becomes a time-boxed exception grant on the
 * named device, software a catalogue install. What the approval did -- or
 * why it could not (no device named, an app the catalogue does not have) --
 * is shown on the request.
 */

const EXEC_WORDS: Record<string, string> = {
  done: "Carried out",
  skipped: "Approved, nothing carried out",
  failed: "Approved, but carrying it out failed",
  running: "Being carried out",
};

const KIND_WORDS: Record<string, string> = {
  usb_access: "USB access",
  dlp_exception: "DLP exception",
  software: "Software",
};

const STATUS_WORDS: Record<string, string> = {
  pending: "Waiting",
  approved: "Approved",
  denied: "Denied",
  withdrawn: "Withdrawn",
};

/** "7d" is "For 7 days", "permanent" "Permanently". */
export function durationWords(d: string): string {
  if (d === "permanent") return "Permanently";
  const m = /^(\d+)([hdw])$/.exec(d);
  if (!m) return `For ${d}`;
  const n = Number(m[1]);
  const unit = { h: "hour", d: "day", w: "week" }[m[2] as "h" | "d" | "w"];
  return `For ${n} ${unit}${n === 1 ? "" : "s"}`;
}

/** "mr" is "Marathi"; a code the runtime cannot name stays as it is. */
function languageName(code: string): string {
  try {
    return new Intl.DisplayNames(["en"], { type: "language" }).of(code) ?? code;
  } catch {
    return code;
  }
}

type Filter = "pending" | "approved" | "denied" | "withdrawn" | "";

export function ServiceRequests({
  onUnauthenticated,
  canDecide,
}: {
  onUnauthenticated?: () => void;
  canDecide: boolean;
}) {
  const [filter, setFilter] = useState<Filter>("pending");
  const [rows, setRows] = useState<ServiceRequest[] | undefined>();
  const [error, setError] = useState<string>();
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [showEvents, setShowEvents] = useState<boolean | undefined>();

  const load = () =>
    serviceRequestsApi
      .queue(filter)
      .then((r) => setRows(r.requests))
      .catch((err: unknown) => {
        if (err instanceof ApiError && err.status === 401)
          onUnauthenticated?.();
        setError(
          err instanceof Error ? err.message : "Could not load requests",
        );
      });

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filter]);

  useEffect(() => {
    serviceRequestsApi
      .settings()
      .then((s) => setShowEvents(s.show_own_events))
      .catch(() => setShowEvents(undefined));
  }, []);

  const decide = async (id: string, approve: boolean) => {
    setError(undefined);
    try {
      await serviceRequestsApi.decide(id, approve, notes[id] ?? "");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not decide");
    }
  };

  const toggleEvents = async () => {
    if (showEvents === undefined) return;
    try {
      const s = await serviceRequestsApi.putSettings(!showEvents);
      setShowEvents(s.show_own_events);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    }
  };

  return (
    <div className="grid gap-4">
      <PageHead
        title="Self-service requests"
        subtitle="What people asked for in the self-service portal: USB access, exceptions and software."
      />
      <Segmented<Filter>
        label="Show"
        value={filter}
        onChange={setFilter}
        options={[
          { value: "pending", label: "Waiting" },
          { value: "approved", label: "Approved" },
          { value: "denied", label: "Denied" },
          { value: "withdrawn", label: "Withdrawn" },
          { value: "", label: "All" },
        ]}
      />
      {error ? <Notice>{error}</Notice> : null}
      {rows === undefined ? null : rows.length === 0 ? (
        <p className="text-sm text-foreground-secondary">Nothing here.</p>
      ) : (
        <ul className="grid gap-3">
          {rows.map((r) => (
            <li
              key={r.id}
              className="rounded-lg border border-border bg-card p-4"
            >
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <b>{KIND_WORDS[r.kind] ?? r.kind}</b>
                <span>for {r.requester_email}</span>
                <span className="text-foreground-secondary">
                  {new Date(r.created_at).toLocaleString()}
                </span>
                <span className="ms-auto rounded-full bg-muted px-2 py-0.5 text-xs text-foreground">
                  {STATUS_WORDS[r.status] ?? r.status}
                </span>
              </div>
              <p className="mt-2 text-sm font-medium break-words">
                {r.subject}
              </p>
              <p className="mt-1 text-sm break-words">{r.justification}</p>
              <p className="mt-1 text-xs text-foreground-secondary">
                {[
                  r.duration ? durationWords(r.duration) : "",
                  r.hostname ? `Device ${r.hostname}` : "",
                  r.policy_name ? `Rule: ${r.policy_name}` : "",
                  r.source_ref ? "Started from a message on the device" : "",
                  r.language !== "en"
                    ? `Written in ${languageName(r.language)}`
                    : "",
                ]
                  .filter(Boolean)
                  .join(" · ")}
              </p>
              {r.decision_note ? (
                <p className="mt-1 text-sm">Note: {r.decision_note}</p>
              ) : null}
              {r.execution ? (
                <p className="mt-1 text-sm" data-testid="execution">
                  <b>{EXEC_WORDS[r.execution.status] ?? r.execution.status}</b>
                  {r.execution.message ? `: ${r.execution.message}` : ""}
                  {r.execution.expires_at
                    ? ` Ends ${new Date(r.execution.expires_at).toLocaleString()}.`
                    : ""}
                </p>
              ) : null}
              {r.status === "pending" && canDecide ? (
                <div className="mt-3 grid gap-2">
                  <label
                    htmlFor={`note-${r.id}`}
                    className="text-sm font-medium"
                  >
                    Note to the requester (optional)
                  </label>
                  <Textarea
                    id={`note-${r.id}`}
                    rows={2}
                    maxLength={1000}
                    value={notes[r.id] ?? ""}
                    onChange={(e) =>
                      setNotes({ ...notes, [r.id]: e.target.value })
                    }
                  />
                  <div className="flex gap-2">
                    <Button size="sm" onClick={() => void decide(r.id, true)}>
                      Approve
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => void decide(r.id, false)}
                    >
                      Deny
                    </Button>
                  </div>
                </div>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {showEvents !== undefined ? (
        <section
          aria-labelledby="ss-settings"
          className="rounded-lg border border-border bg-card p-4"
        >
          <h2 id="ss-settings" className="text-base font-semibold">
            Portal settings
          </h2>
          <p className="mt-1 text-sm text-foreground-secondary">
            People on the employee role see their own recent DLP events in the
            portal
            {showEvents
              ? "."
              : " — switched off: they see their requests only."}
          </p>
          {canDecide ? (
            <Button
              size="sm"
              variant="outline"
              className="mt-2"
              onClick={() => void toggleEvents()}
            >
              {showEvents
                ? "Hide own events in the portal"
                : "Show own events in the portal"}
            </Button>
          ) : null}
        </section>
      ) : null}
    </div>
  );
}

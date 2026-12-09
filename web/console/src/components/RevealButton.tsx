import { useEffect, useState } from "react";
import type { Incident } from "../lib/api";
import {
  privacyApi,
  type IncidentReveals,
  type RevealRequest,
} from "../lib/privacy";
import { relativeTime } from "../lib/format";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

/**
 * Beside a pseudonym on an incident: how to see who the case is about.
 *
 * With four-eyes reveal on (the default while pseudonyms are on, PRD 38) one
 * member asks, saying why, and a different member approves; the name then
 * shows for the workspace's reveal window. Asking, approving and denying
 * are each recorded in the audit log. With it off, "Open case to see name"
 * reveals it at once, as before -- still a deliberate, audited click.
 */
export function RevealButton({
  incident,
  onRevealed,
}: {
  incident: Incident;
  /** Called after an approval, so the page can reload the case. */
  onRevealed?: () => void;
}) {
  const [name, setName] = useState<string | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [state, setState] = useState<IncidentReveals | undefined>();
  const [reason, setReason] = useState("");

  const pseudonymous = !!incident.user_pseudonymous;
  useEffect(() => {
    if (!pseudonymous) return;
    let live = true;
    privacyApi
      .revealRequests(incident.id)
      .then((s) => {
        if (live) setState(s);
      })
      .catch(() => {
        // An auditor cannot read requests; the plain button stays, and the
        // server refuses it with its own message.
        if (live)
          setState({
            requires_approval: false,
            reveal_window_hours: 0,
            requests: [],
          });
      });
    return () => {
      live = false;
    };
  }, [incident.id, pseudonymous]);

  if (!pseudonymous) return null;
  if (name !== undefined) {
    return (
      <span title="Shown because a reveal of this case was approved or it was opened. Recorded in the audit log.">
        {" "}
        → {name || "Unknown user"}
      </span>
    );
  }
  if (!state) return null;

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    setError(undefined);
    try {
      await fn();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  };
  const reload = async () =>
    setState(await privacyApi.revealRequests(incident.id));

  if (!state.requires_approval) {
    return (
      <>
        {" "}
        <Button
          variant="outline"
          size="sm"
          type="button"
          disabled={busy}
          onClick={() =>
            void run(async () => {
              setName((await privacyApi.revealIncident(incident.id)).user_ref);
            })
          }
          title="Shows who this case is about. Recorded in the audit log as a reveal."
        >
          Open case to see name
        </Button>
        {error ? <span className="muted"> {error}</span> : null}
      </>
    );
  }

  const pending: RevealRequest | undefined = state.requests.find(
    (r) => r.status === "pending",
  );

  if (pending && pending.mine) {
    return (
      <span className="inline-flex flex-wrap items-center gap-2">
        {" "}
        <span role="status">
          Reveal requested, waiting for a second person to approve.
        </span>
        <Button
          variant="outline"
          size="sm"
          type="button"
          disabled={busy}
          onClick={() =>
            void run(async () => {
              await privacyApi.cancelReveal(pending.id);
              await reload();
            })
          }
        >
          Withdraw
        </Button>
        {error ? <span className="muted"> {error}</span> : null}
      </span>
    );
  }

  if (pending) {
    return (
      <span className="inline-flex flex-wrap items-center gap-2">
        {" "}
        <span role="status">
          {pending.requested_by_email || "A member"} asked to see who this is
          about ({relativeTime(pending.requested_at)}): “{pending.reason}”
        </span>
        {pending.can_decide ? (
          <>
            <Button
              size="sm"
              type="button"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  const res = await privacyApi.decideReveal(pending.id, true);
                  setName(res.user_ref ?? "");
                  onRevealed?.();
                })
              }
              title={`Shows the name to the team for ${state.reveal_window_hours} hours. Recorded in the audit log.`}
            >
              Approve reveal
            </Button>
            <Button
              variant="outline"
              size="sm"
              type="button"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  await privacyApi.decideReveal(pending.id, false);
                  await reload();
                })
              }
            >
              Deny
            </Button>
          </>
        ) : (
          <span className="muted">Waiting for a second person.</span>
        )}
        {error ? <span className="muted"> {error}</span> : null}
      </span>
    );
  }

  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      {" "}
      <Input
        aria-label="Why you need to see who this is"
        placeholder="Why you need to see who this is"
        value={reason}
        maxLength={500}
        className="h-8 w-64"
        onChange={(e) => setReason(e.target.value)}
      />
      <Button
        variant="outline"
        size="sm"
        type="button"
        disabled={busy || reason.trim().length < 10}
        onClick={() =>
          void run(async () => {
            await privacyApi.requestReveal(incident.id, reason.trim());
            setReason("");
            await reload();
          })
        }
        title="A different member must approve before the name is shown. Both are recorded in the audit log."
      >
        Request reveal
      </Button>
      {error ? <span className="muted"> {error}</span> : null}
    </span>
  );
}

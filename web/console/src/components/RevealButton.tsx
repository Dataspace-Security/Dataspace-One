import { useState } from "react";
import type { Incident } from "../lib/api";
import { privacyApi } from "../lib/privacy";
import { Button } from "@/components/ui/button";

/**
 * "Open case to see the name", beside a pseudonym on an incident. Opening a
 * case is what shows its user while the workspace shows pseudonyms, and it
 * is recorded in the audit log as a reveal -- so it is a deliberate click,
 * not something that happens on hover. Assigning the case does the same.
 */
export function RevealButton({ incident }: { incident: Incident }) {
  const [name, setName] = useState<string | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

  if (!incident.user_pseudonymous) return null;
  if (name !== undefined) {
    return (
      <span title="Shown because this case was opened. Recorded in the audit log.">
        {" "}
        → {name || "Unknown user"}
      </span>
    );
  }
  const reveal = async () => {
    setBusy(true);
    setError(undefined);
    try {
      setName((await privacyApi.revealIncident(incident.id)).user_ref);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not open the case");
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      {" "}
      <Button
        variant="outline"
        size="sm"
        type="button"
        disabled={busy}
        onClick={() => void reveal()}
        title="Shows who this case is about. Recorded in the audit log as a reveal."
      >
        Open case to see name
      </Button>
      {error ? <span className="muted"> {error}</span> : null}
    </>
  );
}

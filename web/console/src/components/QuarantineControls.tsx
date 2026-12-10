import { useState } from "react";
import { api, ApiError } from "../lib/api";
import { Button } from "@/components/ui/button";

/**
 * A quarantined file on an event: where the endpoint put it, and -- for an
 * administrator -- releasing it back to where it was, or deleting it. Each
 * needs a reason; the device acts when it next checks in.
 */
export function QuarantineControls({
  deviceID,
  quarantineID,
  quarantineError,
  canAct,
}: {
  deviceID: string;
  quarantineID?: string;
  quarantineError?: string;
  canAct: boolean;
}) {
  const [note, setNote] = useState<string>();
  const [error, setError] = useState<string>();
  if (!quarantineID && !quarantineError) return null;
  if (!quarantineID) {
    return (
      <span>
        Not quarantined: {quarantineError}. The file was still blocked.
      </span>
    );
  }
  const act = async (action: "release" | "delete") => {
    const reason = window.prompt(
      action === "release"
        ? "Why release this file back to the user?"
        : "Why delete this quarantined file?",
    );
    if (!reason?.trim()) return;
    setError(undefined);
    try {
      await api.quarantineAction(deviceID, quarantineID, action, reason.trim());
      setNote(
        action === "release"
          ? "Release queued. The file goes back when the device next checks in."
          : "Delete queued. The device removes it when it next checks in.",
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not work.");
    }
  };
  return (
    <span className="flex flex-wrap items-center gap-2">
      <span>
        In the device's quarantine vault{" "}
        <code className="text-xs">{quarantineID.slice(0, 8)}</code>
      </span>
      {canAct && !note && (
        <>
          <Button
            size="sm"
            variant="outline"
            onClick={() => void act("release")}
          >
            Release
          </Button>
          <Button size="sm" variant="ghost" onClick={() => void act("delete")}>
            Delete
          </Button>
        </>
      )}
      {note && <span className="text-muted-foreground">{note}</span>}
      {error && <span className="text-tone-danger-fg">{error}</span>}
    </span>
  );
}

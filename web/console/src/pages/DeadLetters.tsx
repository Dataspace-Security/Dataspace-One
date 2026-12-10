import { useState } from "react";
import { api, ApiError, type DeadLetter } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";

/**
 * Events the control plane refused (0414): what was lost, why, and a way to
 * send one through again once the cause is fixed. Kept 30 days.
 */
export function DeadLetters({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [reason, setReason] = useState("");
  const list = useAsync(() => api.deadLetters(reason), [reason], {
    onUnauthenticated,
  });
  const [open, setOpen] = useState<DeadLetter>();
  const [error, setError] = useState<string>();
  const [note, setNote] = useState<string>();

  const act = async (fn: () => Promise<string>) => {
    setError(undefined);
    setNote(undefined);
    try {
      setNote(await fn());
      setOpen(undefined);
      list.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not work.");
    }
  };

  const rows = list.data?.dead_letters ?? [];
  const counts = list.data?.by_reason ?? {};
  return (
    <div className="space-y-4">
      <PageHeader
        title="Refused events"
        description={`Events endpoints sent that the server refused, kept ${list.data?.retention_days ?? 30} days so they are not lost without trace.`}
      />
      {error && <Notice>{error}</Notice>}
      {note && <Notice tone="success">{note}</Notice>}
      <div className="flex flex-wrap gap-2 text-sm">
        <Button
          size="sm"
          variant={reason === "" ? "default" : "outline"}
          onClick={() => setReason("")}
        >
          All
        </Button>
        {Object.entries(counts).map(([code, n]) => (
          <Button
            key={code}
            size="sm"
            variant={reason === code ? "default" : "outline"}
            onClick={() => setReason(code)}
          >
            {code.replace(/_/g, " ")} ({n})
          </Button>
        ))}
      </div>
      {list.data && rows.length === 0 && (
        <p className="text-sm text-muted-foreground">
          No refused events. Everything endpoints sent was stored.
        </p>
      )}
      {rows.length > 0 && (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>Received</th>
              <th>Reason</th>
              <th>Device</th>
              <th>Replays</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((d) => (
              <tr key={d.id} className="border-t">
                <td>{new Date(d.received_at).toLocaleString()}</td>
                <td title={d.message}>{d.reason_code.replace(/_/g, " ")}</td>
                <td className="font-mono text-xs">{d.device_id.slice(0, 8)}</td>
                <td>{d.replay_count}</td>
                <td className="space-x-2 text-right">
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => void api.deadLetter(d.id).then(setOpen)}
                  >
                    View
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() =>
                      void act(async () => {
                        const out = await api.replayDeadLetter(d.id);
                        return out.outcome === "rejected"
                          ? `Refused again: ${out.reason ?? "unknown reason"}`
                          : `Replayed: ${out.outcome}.`;
                      })
                    }
                  >
                    Replay
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() =>
                      void act(
                        async () => (
                          await api.deleteDeadLetter(d.id),
                          "Removed."
                        ),
                      )
                    }
                  >
                    Remove
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {open && (
        <div className="space-y-2 rounded border p-3 text-sm">
          <div className="font-medium">{open.message}</div>
          <pre className="max-h-80 overflow-auto rounded bg-muted p-2 text-xs">
            {JSON.stringify(open.raw, null, 2)}
          </pre>
          <Button size="sm" variant="ghost" onClick={() => setOpen(undefined)}>
            Close
          </Button>
        </div>
      )}
    </div>
  );
}

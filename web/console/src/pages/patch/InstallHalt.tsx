import { useState } from "react";
import { ConfirmReason } from "../../components/ui";
import { api } from "../../lib/api";
import { absoluteTime, relativeTime } from "../../lib/format";
import { useAsync } from "../../lib/useAsync";
import { Button } from "@/components/ui/button";

/**
 * The one workspace control that stops new patch installs. A deployment's
 * own pause stays on that deployment. An install already running is not
 * cancelled here.
 */
export function InstallHaltBar({
  isAdmin,
  onUnauthenticated,
}: {
  isAdmin: boolean;
  onUnauthenticated?: () => void;
}) {
  const halt = useAsync(() => api.patchInstallHalt(), [], {
    onUnauthenticated,
  });
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string>();

  const current = halt.data;
  if (!current && halt.loading) return null;
  if (!current) return null;
  if (!current.halted && !isAdmin) return null;

  const who = current.halted_by?.replace(/^user:/, "") || "someone";

  return (
    <div
      className="rounded-md border border-border bg-card px-3 py-2 text-sm"
      data-slot="install-halt"
    >
      {current.halted ? (
        <p className="m-0">
          New patch installs are stopped. {who} halted them{" "}
          <time
            dateTime={current.halted_at}
            title={absoluteTime(current.halted_at)}
          >
            {relativeTime(current.halted_at)}
          </time>
          {current.reason ? `: ${current.reason}` : ""}. An install already
          running finishes or times out.
        </p>
      ) : (
        <p className="m-0 text-muted-foreground">
          New patch installs are allowed. Stopping them leaves an install
          already running to finish or time out.
        </p>
      )}
      {isAdmin ? (
        <div className="mt-2">
          <Button
            type="button"
            size="sm"
            intent={current.halted ? "approve" : "undo"}
            disabled={busy}
            onClick={() => {
              setFailure(undefined);
              setAsking(true);
            }}
          >
            {current.halted ? "Allow installs" : "Stop new installs"}
          </Button>
          {failure ? (
            <p className="mt-1 text-xs text-destructive">{failure}</p>
          ) : null}
        </div>
      ) : null}
      {asking ? (
        <div className="mt-2">
          <ConfirmReason
            title={
              current.halted
                ? "Allow patch installs"
                : "Stop new patch installs"
            }
            body={
              current.halted
                ? "New installs can start again. The reason goes to the audit log."
                : "No new install starts. An install already running finishes or times out. Pausing one deployment stays a separate control. The reason goes to the audit log."
            }
            confirmLabel={
              current.halted ? "Allow installs" : "Stop new installs"
            }
            busy={busy}
            onCancel={() => setAsking(false)}
            onConfirm={(reason) => {
              setBusy(true);
              void api
                .setPatchInstallHalt(!current.halted, reason)
                .then(() => {
                  halt.reload();
                  setAsking(false);
                })
                .catch((err: unknown) => {
                  setFailure(
                    err instanceof Error
                      ? err.message
                      : "Could not change the halt",
                  );
                })
                .finally(() => setBusy(false));
            }}
          />
        </div>
      ) : null}
    </div>
  );
}

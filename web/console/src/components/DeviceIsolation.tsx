import { useState } from "react";
import {
  controlPathScopeWords,
  durationOptions,
  hoursWords,
  isolationStatusLabel,
  isolationTone,
  itOpsApi,
  reasonProblem,
  releaseMethodLabel,
  REASON_MAX,
  type Isolation,
  type ReleaseCode,
} from "../lib/itOps";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Hint } from "@/components/ui/hint";
// Maps the domain tone names (lib/*.ts) onto shadcn badge variants, so a
// status badge keeps its meaning on the new primitives.
function badgeVariant(
  tone: string,
): "success" | "warning" | "destructive" | "muted" | "secondary" | "info" {
  switch (tone) {
    case "good":
    case "success":
      return "success";
    case "warning":
    case "serious":
      return "warning";
    case "critical":
      return "destructive";
    case "info":
      return "info";
    default:
      return "muted";
  }
}

/**
 * "Isolation", for the device drawer: cut this device off from every network
 * except this console and the workspace's exceptions, for a time box, and let
 * it back on.
 *
 * The device lifts an isolation itself when it expires, on its own clock, so
 * it is never left cut off because the server cannot reach it. For a device
 * that cannot reach the server at all, a helpdesk can read the person an
 * offline release code. Isolate and release are separate rights, and both
 * only exist once the owner has switched isolation on.
 */
export function DeviceIsolation({ deviceId }: { deviceId: string }) {
  const st = useAsync(() => itOpsApi.isolation(deviceId), [deviceId], {
    refreshMs: 30_000,
  });
  const [mode, setMode] = useState<"isolate" | "release" | undefined>();
  const [reason, setReason] = useState("");
  const [hours, setHours] = useState(4);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [code, setCode] = useState<ReleaseCode>();

  if (!st.data) {
    return st.error ? (
      <section aria-label="Isolation" style={{ marginTop: 12 }}>
        <h3 className="card-title">Isolation</h3>
        <p
          className="text-xs font-semibold text-destructive mt-1.5"
          style={{ margin: 0 }}
        >
          Could not read this device&apos;s isolation: {st.error}
        </p>
      </section>
    ) : null;
  }
  const s = st.data;
  const current = s.current;
  const open =
    current && (current.status === "active" || current.status === "pending");

  if (!s.capability_enabled && s.history.length === 0) {
    return (
      <section aria-label="Isolation" style={{ marginTop: 12 }}>
        <h3 className="card-title">Isolation</h3>
        <p
          className="text-xs text-muted-foreground mt-1.5"
          style={{ margin: 0 }}
        >
          Device isolation is off for this workspace. The owner can switch it on
          under Settings, Security controls.
        </p>
      </section>
    );
  }

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    setError(undefined);
    try {
      await fn();
      setMode(undefined);
      setReason("");
      st.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "That did not work");
    } finally {
      setBusy(false);
    }
  };

  const minReason = mode === "release" ? 3 : 10;
  const problem = reason ? reasonProblem(reason, minReason) : undefined;
  const choices = durationOptions(s.max_hours);
  const chosen = choices.includes(hours) ? hours : (choices[0] ?? 1);

  return (
    <section aria-label="Isolation" style={{ marginTop: 12 }}>
      <h3 className="card-title">Isolation</h3>
      {open && current ? (
        <>
          <p
            className="text-xs text-muted-foreground mt-1.5"
            style={{ margin: 0 }}
          >
            <Badge
              variant={badgeVariant(isolationTone(current.status))}
              className="rounded-full border-0"
              style={{ marginRight: 6 }}
            >
              <span
                className="size-1.5 shrink-0 rounded-full bg-current"
                aria-hidden="true"
              />
              {current.status === "active"
                ? `isolated until ${absoluteTime(current.expires_at)}`
                : "isolation pending"}
            </Badge>
            {current.status === "pending"
              ? "Sent; the device applies it the next time it checks in. "
              : ""}
            {current.reason}
          </p>
          <ControlPath i={current} />
        </>
      ) : (
        <p
          className="text-xs text-muted-foreground mt-1.5"
          style={{ margin: 0 }}
        >
          Not isolated.
        </p>
      )}

      {!s.capability_enabled ? (
        <p
          className="text-xs text-muted-foreground mt-1.5"
          style={{ margin: "4px 0 0" }}
        >
          Device isolation is off for this workspace. The owner can switch it on
          under Settings, Security controls.
        </p>
      ) : mode ? (
        <div
          className="approval-actions"
          role="group"
          aria-label={mode === "isolate" ? "Isolate device" : "Release device"}
          style={{ marginTop: 8, flexWrap: "wrap" }}
        >
          {mode === "isolate" ? (
            <Select
              value={String(chosen)}
              onValueChange={(v) => setHours(Number(v))}
            >
              <SelectTrigger
                aria-label="For how long"
                className="w-fit min-w-[140px]"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {choices.map((h) => (
                  <SelectItem key={h} value={String(h)}>
                    {hoursWords(h)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          ) : null}
          <Input
            type="text"
            aria-label="Reason (recorded in the audit log)"
            placeholder="Reason (recorded in the audit log)"
            maxLength={REASON_MAX}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
          <button
            type="button"
            className={
              mode === "isolate"
                ? "button button-small button-danger"
                : "button button-small button-primary"
            }
            disabled={busy || !reason || !!reasonProblem(reason, minReason)}
            onClick={() =>
              void run(() =>
                mode === "isolate"
                  ? itOpsApi.isolate(deviceId, reason, chosen)
                  : itOpsApi.release(deviceId, reason),
              )
            }
          >
            {busy ? "Working…" : mode === "isolate" ? "Isolate" : "Release"}
          </button>
          <Button
            variant="outline"
            size="sm"
            type="button"
            disabled={busy}
            onClick={() => {
              setMode(undefined);
              setReason("");
              setError(undefined);
            }}
          >
            Cancel
          </Button>
          {mode === "isolate" ? (
            <p
              className="text-xs text-muted-foreground mt-1.5"
              style={{ margin: 0, width: "100%" }}
            >
              Only this console and the workspace&apos;s exceptions stay
              reachable. The device lifts it itself after {hoursWords(chosen)},
              on its own clock.
            </p>
          ) : null}
          {problem ? (
            <p
              className="text-xs font-semibold text-destructive mt-1.5"
              style={{ margin: 0, width: "100%" }}
            >
              {problem}
            </p>
          ) : null}
        </div>
      ) : (
        <div className="approval-actions" style={{ marginTop: 8 }}>
          {!open && s.can_isolate ? (
            <Button
              variant="destructive"
              size="sm"
              type="button"
              onClick={() => setMode("isolate")}
            >
              Isolate…
            </Button>
          ) : null}
          {open && s.can_release ? (
            <>
              <Button
                variant="outline"
                size="sm"
                type="button"
                onClick={() => setMode("release")}
              >
                Release…
              </Button>
              <Button
                variant="outline"
                size="sm"
                type="button"
                disabled={busy}
                onClick={() =>
                  void (async () => {
                    setBusy(true);
                    setError(undefined);
                    try {
                      setCode(await itOpsApi.releaseCode(deviceId));
                    } catch (err) {
                      setError(
                        err instanceof Error
                          ? err.message
                          : "Could not issue a release code",
                      );
                    } finally {
                      setBusy(false);
                    }
                  })()
                }
              >
                Offline release code
              </Button>
            </>
          ) : null}
        </div>
      )}

      {code ? (
        <div style={{ marginTop: 8 }}>
          <p
            className="text-xs text-muted-foreground mt-1.5"
            style={{ margin: 0 }}
          >
            Read this to the person. They type it into the code box on a blocked
            page, or an administrator runs{" "}
            <code>dssone-agent isolation release -code …</code>. It releases
            this isolation only, until {absoluteTime(code.expires_at)}. It is
            not shown again.
          </p>
          <p
            className="mono"
            data-testid="release-code"
            style={{ fontSize: 20, letterSpacing: "0.08em", margin: "6px 0" }}
          >
            {code.code}
          </p>
          <Button
            variant="outline"
            size="sm"
            type="button"
            onClick={() => setCode(undefined)}
          >
            Done
          </Button>
        </div>
      ) : null}

      {error ? (
        <p
          className="text-xs font-semibold text-destructive mt-1.5"
          style={{ margin: "6px 0 0" }}
        >
          {error}
        </p>
      ) : null}

      {s.history.length > 0 ? (
        <details style={{ marginTop: 8 }}>
          <summary className="text-xs text-muted-foreground mt-1.5">
            History ({s.history.length})
          </summary>
          <ul style={{ listStyle: "none", padding: 0, margin: "4px 0 0" }}>
            {s.history.map((h) => (
              <HistoryRow key={h.id} h={h} />
            ))}
          </ul>
        </details>
      ) : null}
    </section>
  );
}

/**
 * Who on the isolated device can still reach this console and the proxy the
 * agent rides to it. Anything wider than the agent is a way out of the
 * isolation, so it is flagged rather than left implied by "isolated".
 */
function ControlPath({ i }: { i: Isolation }) {
  const words = controlPathScopeWords(i);
  if (!words) return null;
  return (
    <p
      className={
        words.open
          ? "text-xs font-semibold text-destructive mt-1.5"
          : "text-xs text-muted-foreground mt-1.5"
      }
      style={{ margin: "4px 0 0" }}
      data-testid="control-path-scope"
    >
      <Hint text={words.hint}>
        <span tabIndex={0} className="cursor-help">
          {words.label}
        </span>
      </Hint>
    </p>
  );
}

function HistoryRow({ h }: { h: Isolation }) {
  return (
    <li
      className="text-xs text-muted-foreground mt-1.5"
      style={{ margin: "4px 0" }}
    >
      <Badge
        variant={badgeVariant(isolationTone(h.status))}
        className="rounded-full border-0"
      >
        <span
          className="size-1.5 shrink-0 rounded-full bg-current"
          aria-hidden="true"
        />
        {isolationStatusLabel(h.status)}
      </Badge>{" "}
      <span title={absoluteTime(h.requested_at)}>
        {relativeTime(h.requested_at)}
      </span>
      {h.requested_by_email ? ` by ${h.requested_by_email}` : ""}, until{" "}
      {absoluteTime(h.expires_at)}. {h.reason}
      {h.released_at ? (
        <>
          {" "}
          — {releaseMethodLabel(h.release_method) || "released"}{" "}
          <span title={absoluteTime(h.released_at)}>
            {relativeTime(h.released_at)}
          </span>
          {h.released_by_email ? ` by ${h.released_by_email}` : ""}
          {h.release_reason ? ` (${h.release_reason})` : ""}.
        </>
      ) : null}
      {h.last_error ? (
        <span className="attention"> The device said: {h.last_error}</span>
      ) : null}
    </li>
  );
}

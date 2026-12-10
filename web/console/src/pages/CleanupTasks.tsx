import { useState } from "react";
import { absoluteTime, relativeTime, shortPath } from "../lib/format";
import {
  CLEANUP_ACTIONS,
  cleanupActionLabel,
  cleanupResolution,
  integrationsApi,
  type CleanupAction,
  type CleanupStatus,
  type CleanupTask,
} from "../lib/integrations";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice, Switch } from "../components/ui";
import { buttonVariants } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

/**
 * Clean-up tasks: files from the data-at-rest scan, sent to the person they
 * belong to with a suggested action. The owner confirms through a link in
 * the email that needs no console account; a later scan that no longer
 * finds the file closes the task on its own.
 */
export function CleanupTasks({
  canTriage,
  reloadKey,
  onUnauthenticated,
}: {
  canTriage: boolean;
  reloadKey: number;
  onUnauthenticated: () => void;
}) {
  const [status, setStatus] = useState<CleanupStatus>("open");
  const [busy, setBusy] = useState<string | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();
  const tasks = useAsync(
    () => integrationsApi.cleanupTasks(status),
    [status, reloadKey],
    { onUnauthenticated },
  );
  const rows = tasks.data?.tasks ?? [];
  const counts = tasks.data?.counts;

  const act = async (
    t: CleanupTask,
    fn: () => Promise<unknown>,
    done: string,
  ) => {
    setBusy(t.id);
    setError(undefined);
    setNote(undefined);
    try {
      await fn();
      setNote(done);
      tasks.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not do that");
    } finally {
      setBusy(undefined);
    }
  };

  const resend = (t: CleanupTask) =>
    act(
      t,
      async () => {
        const r = await integrationsApi.notifyCleanupOwner(t.id);
        if (!r.ok) throw new Error(r.error ?? "Could not send");
      },
      `A fresh link was sent for ${shortPath(t.path)}; earlier links no longer work.`,
    );

  return (
    <div className="card" style={{ marginTop: 20 }}>
      <h2 className="card-title">Clean-up tasks</h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        A file sent to its owner with what to do about it. The owner is the
        account in the file's home folder, or else the device's usual user,
        matched to a member the way an incident's manager escalation is. The
        email names the file and the kinds of data found — never anything from
        inside it — and carries a link the owner confirms with, no sign-in
        needed, valid for 14 days.
      </p>
      {error ? <Notice>{error}</Notice> : null}
      {note ? <Notice tone="success">{note}</Notice> : null}
      <div className="filters" style={{ marginBottom: 12 }}>
        {(["open", "done", "dismissed"] as CleanupStatus[]).map((s) => (
          <button
            key={s}
            className={
              s === status
                ? buttonVariants({ variant: "default" })
                : buttonVariants({ variant: "outline" })
            }
            onClick={() => setStatus(s)}
          >
            {s.charAt(0).toUpperCase() + s.slice(1)}
            {counts ? ` (${counts[s] ?? 0})` : ""}
          </button>
        ))}
      </div>
      {tasks.loading && !tasks.data ? (
        <Loading />
      ) : tasks.error ? (
        <Notice>{tasks.error}</Notice>
      ) : rows.length === 0 ? (
        <EmptyState>
          {status === "open"
            ? "No open clean-up tasks. Select files above and create them."
            : `No ${status} tasks.`}
        </EmptyState>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>File</th>
                <th>Owner</th>
                <th>Holds</th>
                <th>Suggested</th>
                <th>Emailed</th>
                <th>Status</th>
                {canTriage ? <th /> : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((t) => (
                <tr key={t.id}>
                  <td>
                    <span className="path" title={t.path}>
                      {shortPath(t.path)}
                    </span>
                    <div className="tile-note" style={{ margin: 0 }}>
                      {t.hostname || "—"}
                    </div>
                  </td>
                  <td className="muted">
                    {t.owner_ref || "unknown"}
                    {t.owner_email ? (
                      <div className="tile-note" style={{ margin: 0 }}>
                        {t.owner_email}
                      </div>
                    ) : (
                      <div
                        className="tile-note attention"
                        style={{ margin: 0 }}
                      >
                        no matching member
                      </div>
                    )}
                  </td>
                  <td className="muted">{t.data_types.join(", ") || "—"}</td>
                  <td>{cleanupActionLabel(t.action)}</td>
                  <td className="muted">
                    {t.notified_at ? (
                      <span title={absoluteTime(t.notified_at)}>
                        {relativeTime(t.notified_at)}
                      </span>
                    ) : t.notify_error ? (
                      <span className="attention" title={t.notify_error}>
                        not sent
                      </span>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td>
                    {cleanupResolution(t)}
                    {t.note ? (
                      <div className="tile-note" style={{ margin: 0 }}>
                        “{t.note}”
                      </div>
                    ) : null}
                  </td>
                  {canTriage ? (
                    <td style={{ whiteSpace: "nowrap" }}>
                      {t.status === "open" ? (
                        <>
                          <button
                            className={buttonVariants({
                              variant: "outline",
                              size: "sm",
                            })}
                            disabled={busy === t.id}
                            onClick={() =>
                              void act(
                                t,
                                () =>
                                  integrationsApi.setCleanupStatus(
                                    t.id,
                                    "done",
                                  ),
                                "Marked done.",
                              )
                            }
                          >
                            Done
                          </button>{" "}
                          <button
                            className={buttonVariants({
                              variant: "outline",
                              size: "sm",
                            })}
                            disabled={busy === t.id}
                            onClick={() =>
                              void act(
                                t,
                                () =>
                                  integrationsApi.setCleanupStatus(
                                    t.id,
                                    "dismissed",
                                  ),
                                "Dismissed.",
                              )
                            }
                          >
                            Dismiss
                          </button>{" "}
                          {t.owner_email ? (
                            <button
                              className={buttonVariants({
                                variant: "outline",
                                size: "sm",
                              })}
                              disabled={busy === t.id}
                              onClick={() => void resend(t)}
                            >
                              {t.notified_at ? "Resend" : "Email owner"}
                            </button>
                          ) : null}
                        </>
                      ) : (
                        <button
                          className={buttonVariants({
                            variant: "outline",
                            size: "sm",
                          })}
                          disabled={busy === t.id}
                          onClick={() =>
                            void act(
                              t,
                              () =>
                                integrationsApi.setCleanupStatus(t.id, "open"),
                              "Reopened.",
                            )
                          }
                        >
                          Reopen
                        </button>
                      )}
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/** The toolbar above the findings table: what to suggest, whether to email. */
export function CleanupToolbar({
  selected,
  onCreated,
  onClear,
}: {
  selected: string[];
  onCreated: (message: string) => void;
  onClear: () => void;
}) {
  const [action, setAction] = useState<CleanupAction>("delete");
  const [notify, setNotify] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const create = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const r = await integrationsApi.createCleanupTasks(
        selected,
        action,
        notify,
      );
      const parts = [`${r.created} task${r.created === 1 ? "" : "s"} created`];
      if (r.existing) parts.push(`${r.existing} already open`);
      if (notify)
        parts.push(`${r.notified} owner${r.notified === 1 ? "" : "s"} emailed`);
      if (r.no_owner) parts.push(`${r.no_owner} with no matching member`);
      onCreated(parts.join(", ") + ".");
      onClear();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create tasks");
    } finally {
      setBusy(false);
    }
  };

  if (selected.length === 0) return null;
  return (
    <div className="filters" style={{ marginBottom: 12 }}>
      <span className="tile-note" style={{ margin: 0 }}>
        {selected.length} selected
      </span>
      <Select
        value={action}
        onValueChange={(v) => setAction(v as CleanupAction)}
      >
        <SelectTrigger aria-label="Suggested action" size="sm">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {CLEANUP_ACTIONS.map((a) => (
            <SelectItem key={a.value} value={a.value}>
              {a.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Switch checked={notify} onChange={setNotify} label="Email the owners" />
      <button
        className={buttonVariants({ variant: "default" })}
        disabled={busy}
        onClick={() => void create()}
      >
        {busy ? "Creating…" : "Create clean-up tasks"}
      </button>
      <button
        className={buttonVariants({ variant: "outline" })}
        onClick={onClear}
        disabled={busy}
      >
        Clear
      </button>
      {error ? <span className="attention">{error}</span> : null}
    </div>
  );
}

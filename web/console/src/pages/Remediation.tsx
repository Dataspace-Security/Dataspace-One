import { useEffect, useId, useState } from "react";
import { useLocation } from "react-router-dom";
import { ApiError } from "../lib/api";
import {
  ACTION_LABELS,
  DEVICE_ACTIONS,
  remediationApi,
  type ConnectorFindingRemediation,
  type ExposureRow,
  type RemediationAction,
  type RemediationFilter,
  type RemediationPreview,
  type RemediationRow,
  type RemediationSettings,
} from "../lib/dlpFollowUp";
import { Notice, PageHead } from "../components/ui";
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
 * Discovery remediation (PRD 39): act on what discovery found, for one file
 * or a filtered set, after a dry-run preview.
 *
 *  - Preview first: how many files, a sample of their paths, which devices.
 *    The run names the count it was shown; if the set changed, the server
 *    refuses and asks for a new preview. One run touches at most the
 *    workspace's maximum.
 *  - Delete waits for a second person (Change approvals); the other device
 *    actions are sent at once as signed commands.
 *  - A move or a quarantine can be put back for the undo window.
 *  - "Ask the owner" opens a clean-up task with a deadline; an owner who does
 *    not answer is escalated to the administrators.
 *  - A cloud or database finding (from a connector) has no device: the
 *    actions offered are its connector's -- remove a public link, stop
 *    external sharing, apply the provider's label, tell the owner -- and
 *    only when that connector's remediation switch is on.
 */

const STATUS_WORDS: Record<string, string> = {
  pending_approval: "Waiting for a second person",
  queued: "Sent to the device",
  done: "Done",
  failed: "Failed",
  denied: "Approval denied",
  cancelled: "Cancelled",
  undo_queued: "Undo sent",
  undone: "Undone",
  undo_failed: "Undo failed",
};

export function Remediation({
  onUnauthenticated,
  isAdmin,
}: {
  onUnauthenticated?: () => void;
  isAdmin: boolean;
}) {
  const ids = useId();
  const location = useLocation();
  const finding = new URLSearchParams(location.search).get("finding") ?? "";
  const [action, setAction] = useState<RemediationAction>("encrypt");
  const [labelFilter, setLabelFilter] = useState("");
  const [pathContains, setPathContains] = useState("");
  const [applyLabel, setApplyLabel] = useState("");
  const [reason, setReason] = useState("");
  const [preview, setPreview] = useState<RemediationPreview>();
  const [message, setMessage] = useState<{
    tone: "success" | "error";
    text: string;
  }>();
  const [history, setHistory] = useState<RemediationRow[]>([]);
  const [exposure, setExposure] = useState<ExposureRow[]>([]);
  const [settings, setSettings] = useState<RemediationSettings>();
  const [undoFor, setUndoFor] = useState<string>();
  const [undoReason, setUndoReason] = useState("");
  const [cloud, setCloud] = useState<ConnectorFindingRemediation>();
  const actions: RemediationAction[] = cloud
    ? cloud.available_actions
    : DEVICE_ACTIONS;

  const filter = (): RemediationFilter => ({
    label: labelFilter.trim() || undefined,
    path_contains: pathContains.trim() || undefined,
    finding_ids: finding ? [finding] : undefined,
  });

  const fail = (err: unknown) => {
    if (err instanceof ApiError && err.status === 401) onUnauthenticated?.();
    setMessage({
      tone: "error",
      text: err instanceof Error ? err.message : "Something went wrong",
    });
  };

  const reload = () => {
    remediationApi
      .actions(finding ? `?finding_id=${encodeURIComponent(finding)}` : "")
      .then((r) => setHistory(r.actions))
      .catch(fail);
    remediationApi
      .exposure()
      .then((r) => setExposure(r.labels))
      .catch(() => {});
  };

  useEffect(() => {
    setCloud(undefined);
    if (finding) {
      remediationApi
        .finding(finding)
        .then((r) => {
          if (r.source === "connector") {
            const c = r as ConnectorFindingRemediation;
            setCloud(c);
            if (c.available_actions.length > 0)
              setAction(c.available_actions[0]!);
          }
        })
        .catch(() => {});
    }
    reload();
    remediationApi
      .settings()
      .then(setSettings)
      .catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [finding]);

  const runPreview = async () => {
    setMessage(undefined);
    setPreview(undefined);
    try {
      setPreview(
        await remediationApi.preview(action, filter(), applyLabel || undefined),
      );
    } catch (err) {
      fail(err);
    }
  };

  const run = async () => {
    if (!preview) return;
    try {
      const res = await remediationApi.run(
        action,
        filter(),
        reason.trim(),
        preview.eligible,
        applyLabel || undefined,
      );
      setMessage({
        tone: "success",
        text: cloud
          ? `Done through ${cloud.connector.name}. The connector's history below says what the provider answered.`
          : res.status === "pending_approval"
            ? "Waiting for a second person to approve the delete under Change approvals. Nothing has been deleted."
            : `Sent for ${preview.eligible} file${preview.eligible === 1 ? "" : "s"}. Each device answers when it next checks in.`,
      });
      setPreview(undefined);
      setReason("");
      reload();
    } catch (err) {
      fail(err);
    }
  };

  const undo = async (id: string) => {
    try {
      await remediationApi.undo(id, undoReason.trim());
      setUndoFor(undefined);
      setUndoReason("");
      reload();
    } catch (err) {
      fail(err);
    }
  };

  const saveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!settings) return;
    try {
      setSettings(await remediationApi.putSettings(settings));
      setMessage({ tone: "success", text: "Remediation settings saved." });
    } catch (err) {
      fail(err);
    }
  };

  return (
    <div className="grid gap-5">
      <PageHead
        title="Remediation"
        subtitle="Act on sensitive files discovery found: preview first, then encrypt, label, move, quarantine, delete with approval, or ask the owner."
      />
      <div role="status" aria-live="polite">
        {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      </div>

      {isAdmin ? (
        <section
          aria-labelledby={`${ids}-plan`}
          className="rounded-lg border border-border bg-card p-4"
        >
          <h2 id={`${ids}-plan`} className="text-base font-semibold">
            Choose files and an action
          </h2>
          {finding ? (
            <p className="mt-1 text-sm">
              {cloud
                ? `One file in ${cloud.connector.name}, a cloud or database connector: its connector's actions apply.`
                : "One finding, from the inventory."}
            </p>
          ) : null}
          {cloud && !cloud.connector.remediate ? (
            <Notice>
              {cloud.connector.name} is monitor-only. Turn on remediation on the
              connector (Settings, Connectors) to act on its files.
            </Notice>
          ) : null}
          <div className="mt-3 grid gap-3 sm:grid-cols-2">
            <div className="grid gap-1">
              <label htmlFor={`${ids}-action`} className="text-sm font-medium">
                Action
              </label>
              <Select
                value={action}
                onValueChange={(v) => {
                  setAction(v as RemediationAction);
                  setPreview(undefined);
                }}
              >
                <SelectTrigger id={`${ids}-action`} className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {actions.map((a) => (
                    <SelectItem key={a} value={a}>
                      {ACTION_LABELS[a]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            {action === "label" ? (
              <div className="grid gap-1">
                <label htmlFor={`${ids}-apply`} className="text-sm font-medium">
                  Label to apply
                </label>
                <Input
                  id={`${ids}-apply`}
                  value={applyLabel}
                  onChange={(e) => setApplyLabel(e.target.value)}
                  placeholder="RESTRICTED"
                />
              </div>
            ) : null}
            {!finding ? (
              <>
                <div className="grid gap-1">
                  <label
                    htmlFor={`${ids}-label`}
                    className="text-sm font-medium"
                  >
                    Only files labelled
                  </label>
                  <Input
                    id={`${ids}-label`}
                    value={labelFilter}
                    onChange={(e) => setLabelFilter(e.target.value)}
                    placeholder="Any label"
                  />
                </div>
                <div className="grid gap-1">
                  <label
                    htmlFor={`${ids}-path`}
                    className="text-sm font-medium"
                  >
                    Path contains
                  </label>
                  <Input
                    id={`${ids}-path`}
                    value={pathContains}
                    onChange={(e) => setPathContains(e.target.value)}
                    placeholder="e.g. Downloads"
                  />
                </div>
              </>
            ) : null}
          </div>
          <Button
            className="mt-3"
            variant="outline"
            onClick={() => void runPreview()}
          >
            Preview (changes nothing)
          </Button>

          {preview ? (
            <div
              className="mt-4 grid gap-2 rounded-md border border-border p-3"
              data-testid="remediation-preview"
            >
              <p className="text-sm">
                <b>{preview.eligible}</b> file
                {preview.eligible === 1 ? "" : "s"} on{" "}
                {preview.source === "connector" ? (
                  <b>{(preview.connectors ?? []).length} connector</b>
                ) : (
                  <>
                    <b>{preview.devices.length}</b> device
                    {preview.devices.length === 1 ? "" : "s"}
                  </>
                )}{" "}
                would be acted on
                {preview.matched !== preview.eligible
                  ? ` (${preview.matched} matched the filter)`
                  : ""}
                .
                {preview.undo_days
                  ? ` It can be undone for ${preview.undo_days} days.`
                  : ""}
              </p>
              {preview.over_limit ? (
                <Notice>
                  More than {preview.max_targets} files match: narrow the
                  filter. One run touches at most {preview.max_targets}.
                </Notice>
              ) : null}
              {preview.needs_approval ? (
                <Notice tone="warning">
                  Deleting needs a second person to approve it. Nothing is
                  deleted until then.
                </Notice>
              ) : null}
              {preview.sample_paths.length > 0 ? (
                <>
                  <h3 className="text-sm font-medium">Sample</h3>
                  <ul className="list-disc ps-5 text-sm break-all">
                    {preview.sample_paths.map((p) => (
                      <li key={p}>{p}</li>
                    ))}
                  </ul>
                </>
              ) : null}
              {preview.devices.length > 0 ? (
                <p className="text-sm">
                  Devices:{" "}
                  {preview.devices
                    .map((d) => `${d.hostname || d.device_id} (${d.files})`)
                    .join(", ")}
                </p>
              ) : null}
              {preview.skipped.length > 0 ? (
                <p className="text-sm">
                  Skipped:{" "}
                  {preview.skipped
                    .map((s) => `${s.files} ${s.reason}`)
                    .join("; ")}
                </p>
              ) : null}
              <label htmlFor={`${ids}-reason`} className="text-sm font-medium">
                Reason (written to the audit log)
              </label>
              <Input
                id={`${ids}-reason`}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
              <div>
                <Button
                  disabled={
                    preview.over_limit ||
                    preview.eligible === 0 ||
                    reason.trim().length < 10
                  }
                  onClick={() => void run()}
                >
                  {preview.needs_approval
                    ? `Ask to delete ${preview.eligible}`
                    : `Run on ${preview.eligible} file${preview.eligible === 1 ? "" : "s"}`}
                </Button>
              </div>
            </div>
          ) : null}
        </section>
      ) : null}

      <section
        aria-labelledby={`${ids}-exposure`}
        className="rounded-lg border border-border bg-card p-4"
      >
        <h2 id={`${ids}-exposure`} className="text-base font-semibold">
          Exposure before and after
        </h2>
        <table className="mt-2 w-full text-sm">
          <thead>
            <tr className="text-start">
              <th scope="col" className="text-start font-medium">
                Label
              </th>
              <th scope="col" className="text-end font-medium">
                Before
              </th>
              <th scope="col" className="text-end font-medium">
                Remediated
              </th>
              <th scope="col" className="text-end font-medium">
                Kept by owner
              </th>
              <th scope="col" className="text-end font-medium">
                Still exposed
              </th>
            </tr>
          </thead>
          <tbody>
            {exposure.map((r) => (
              <tr key={r.label}>
                <th scope="row" className="text-start font-normal">
                  {r.label}
                </th>
                <td className="text-end tabular-nums">{r.before}</td>
                <td className="text-end tabular-nums">{r.remediated}</td>
                <td className="text-end tabular-nums">{r.kept}</td>
                <td className="text-end tabular-nums">{r.exposed}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {cloud && cloud.connector_actions.length > 0 ? (
        <section
          aria-label="What the connector did"
          className="rounded-lg border border-border bg-card p-4"
        >
          <h2 className="text-base font-semibold">What the connector did</h2>
          <ul className="mt-2 grid gap-2">
            {cloud.connector_actions.map((a) => (
              <li
                key={a.id}
                className="rounded-md border border-border p-3 text-sm"
              >
                <b>
                  {ACTION_LABELS[a.action as RemediationAction] ?? a.action}
                </b>{" "}
                {a.status}
                {a.detail ? ` — ${a.detail}` : ""}
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      <section
        aria-labelledby={`${ids}-history`}
        className="rounded-lg border border-border bg-card p-4"
      >
        <h2 id={`${ids}-history`} className="text-base font-semibold">
          History
        </h2>
        {history.length === 0 ? (
          <p className="mt-2 text-sm text-foreground-secondary">
            No remediation yet.
          </p>
        ) : (
          <ul className="mt-2 grid gap-2">
            {history.map((h) => (
              <li
                key={h.id}
                className="rounded-md border border-border p-3 text-sm"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <b>{ACTION_LABELS[h.action] ?? h.action}</b>
                  <span>{STATUS_WORDS[h.status] ?? h.status}</span>
                  <span className="text-foreground-secondary">
                    {h.hostname}
                  </span>
                  <time
                    className="ms-auto text-foreground-secondary"
                    dateTime={h.created_at}
                  >
                    {new Date(h.created_at).toLocaleString()}
                  </time>
                </div>
                <p className="mt-1 break-all">{h.path}</p>
                {h.result_path ? (
                  <p className="break-all text-foreground-secondary">
                    Now at {h.result_path}
                  </p>
                ) : null}
                {h.error ? (
                  <p className="text-tone-danger-fg">{h.error}</p>
                ) : null}
                {h.undoable && isAdmin ? (
                  undoFor === h.id ? (
                    <div className="mt-2 flex flex-wrap items-end gap-2">
                      <div className="grid gap-1">
                        <label
                          htmlFor={`${ids}-undo-${h.id}`}
                          className="font-medium"
                        >
                          Why put it back?
                        </label>
                        <Input
                          id={`${ids}-undo-${h.id}`}
                          value={undoReason}
                          onChange={(e) => setUndoReason(e.target.value)}
                        />
                      </div>
                      <Button
                        size="sm"
                        disabled={undoReason.trim().length < 10}
                        onClick={() => void undo(h.id)}
                      >
                        Undo
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => setUndoFor(undefined)}
                      >
                        Cancel
                      </Button>
                    </div>
                  ) : (
                    <Button
                      size="sm"
                      variant="outline"
                      className="mt-2"
                      onClick={() => setUndoFor(h.id)}
                    >
                      Undo (until{" "}
                      {h.undo_until
                        ? new Date(h.undo_until).toLocaleDateString()
                        : "—"}
                      )
                    </Button>
                  )
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </section>

      {settings && isAdmin ? (
        <section
          aria-labelledby={`${ids}-settings`}
          className="rounded-lg border border-border bg-card p-4"
        >
          <h2 id={`${ids}-settings`} className="text-base font-semibold">
            Settings
          </h2>
          <form
            className="mt-2 grid gap-3 sm:grid-cols-2"
            onSubmit={(e) => void saveSettings(e)}
          >
            {(
              [
                ["move_dest_windows", "Secure folder on Windows"],
                ["move_dest_macos", "Secure folder on macOS"],
                ["move_dest_linux", "Secure folder on Linux"],
              ] as const
            ).map(([k, label]) => (
              <div key={k} className="grid gap-1">
                <label htmlFor={`${ids}-${k}`} className="text-sm font-medium">
                  {label}
                </label>
                <Input
                  id={`${ids}-${k}`}
                  value={settings[k]}
                  onChange={(e) =>
                    setSettings({ ...settings, [k]: e.target.value })
                  }
                />
              </div>
            ))}
            {(
              [
                ["undo_days", "Undo window (days)"],
                ["owner_deadline_days", "Owner's deadline (days)"],
                ["max_bulk_targets", "Most files in one run"],
              ] as const
            ).map(([k, label]) => (
              <div key={k} className="grid gap-1">
                <label htmlFor={`${ids}-${k}`} className="text-sm font-medium">
                  {label}
                </label>
                <Input
                  id={`${ids}-${k}`}
                  type="number"
                  value={settings[k]}
                  onChange={(e) =>
                    setSettings({ ...settings, [k]: Number(e.target.value) })
                  }
                />
              </div>
            ))}
            <div>
              <Button type="submit" variant="outline">
                Save settings
              </Button>
            </div>
          </form>
        </section>
      ) : null}
    </div>
  );
}

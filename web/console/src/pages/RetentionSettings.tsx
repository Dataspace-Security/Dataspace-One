import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  api,
  type RetentionClass,
  type RetentionWindows,
  type SessionInfo,
} from "../lib/api";
import { gatedReasonProblem, isPendingChange } from "../lib/changeApprovals";
import { relativeTime } from "../lib/format";
import { capLabel, cappedByPlan, daysLabel } from "../lib/reportPacks";
import { useAsync } from "../lib/useAsync";
import { Loading, LoadError, Notice, PageHead } from "../components/ui";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import { capNote } from "./Compliance";
import { LegalHoldCard, LegalHoldNotice } from "../components/LegalHold";

type Field = keyof RetentionWindows;

/**
 * Settings › Data retention: every kind of data this product keeps, how long,
 * what the plan allows and what the tenant chose.
 *
 * Readable by every role, as the API is: how long a vendor keeps your data is
 * the auditor's question. The windows the plan allows to change are edited
 * here by owners and administrators, through the same PUT the Compliance
 * page's card uses -- and where the workspace requires a second person for
 * "retention.change", the change is sent for approval rather than applied.
 */
export function RetentionSettings({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const data = useAsync(() => api.retention(), [], { onUnauthenticated });
  const canEdit = session.role === "owner" || session.role === "admin";
  // The legal hold is the owner's alone: the server refuses an admin.
  const isOwner = session.role === "owner";
  const hold = useAsync(() => api.legalHold(), [], { onUnauthenticated });
  const gate = useAsync(
    () => (canEdit ? api.changeSettings() : Promise.resolve(undefined)),
    [canEdit],
    {},
  );
  const gated = gate.data?.settings["retention.change"] === "two_person";

  const [draft, setDraft] = useState<Partial<Record<Field, string>>>({});
  const [reason, setReason] = useState("");
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState<
    { tone: "success" | "error"; text: string } | undefined
  >();

  const classes: RetentionClass[] = data.data?.classes ?? [];

  // Reset to what the server holds whenever it answers, so a value the server
  // adjusted (evidence clamped to a shorter event window) is what shows.
  useEffect(() => {
    if (!data.data) return;
    const next: Partial<Record<Field, string>> = {};
    for (const c of data.data.classes ?? []) {
      if (!c.field) continue;
      const stored = data.data.retention[c.field];
      if (stored !== undefined) next[c.field] = String(stored);
    }
    setDraft(next);
  }, [data.data]);

  if (data.loading && !data.data) return <Loading />;
  if (data.error && !data.data)
    return (
      <>
        <PageHead title="Data retention" />
        <LoadError message={data.error} onRetry={data.reload} />
      </>
    );
  const d = data.data;
  if (!d) return null;

  const changed = (Object.keys(draft) as Field[]).filter(
    (f) => draft[f] !== String(d.retention[f] ?? ""),
  );

  const save = async () => {
    setSaving(true);
    setNote(undefined);
    try {
      const body: Partial<RetentionWindows> & { reason?: string } = {};
      for (const f of changed) body[f] = Number(draft[f]);
      if (gated) body.reason = reason.trim();
      const result = await api.setRetention(body);
      if (isPendingChange(result)) {
        setNote({
          tone: "success",
          text: "Sent for approval. Nothing has changed yet: a second person has to approve it under Settings › Change approvals within 24 hours.",
        });
        setReason("");
      } else {
        setNote({
          tone: "success",
          text: result.clamped
            ? `Saved. Match evidence was shortened to ${result.retention.evidence_days} days: it is stored on the event, so it cannot outlive it.`
            : "Saved. The next sweep applies it.",
        });
      }
      data.reload();
    } catch (err) {
      setNote({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not save",
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <PageHead
        title="Data retention"
        subtitle="How long each kind of data is kept, the most your plan keeps, and what this workspace has chosen."
      />
      <LegalHoldNotice hold={hold.data} />
      <p className="tile-note">
        {d.retention.is_default
          ? "Nothing has been configured for this workspace: the shipped defaults apply."
          : `Configured ${d.retention.updated_at ? relativeTime(d.retention.updated_at) : ""}${d.retention.updated_by_email ? ` by ${d.retention.updated_by_email}` : ""}.`}{" "}
        Deletion runs every six hours, in batches, and each pass that deletes
        anything is written to the <Link to="/audit">audit log</Link>.
      </p>
      {capNote(d) ? <Notice tone="warning">{capNote(d)}</Notice> : null}
      {classes.length === 0 ? (
        <Notice tone="info">
          This server does not list its data types yet. The windows can still be
          changed from <Link to="/compliance">Compliance</Link>.
        </Notice>
      ) : null}

      {classes.length > 0 ? (
        <div className="card" style={{ marginBottom: 20 }}>
          <div className="max-w-full overflow-x-auto">
            <table>
              <thead>
                <tr>
                  <th>Data type</th>
                  <th>You set</th>
                  <th>Default</th>
                  <th>Plan cap</th>
                  <th>Applies</th>
                  <th>Note</th>
                </tr>
              </thead>
              <tbody>
                {classes.map((c) => (
                  <tr key={c.key}>
                    <td>
                      <strong>{c.label}</strong>
                      <div className="tile-note" style={{ margin: 0 }}>
                        {c.description}
                      </div>
                    </td>
                    <td>
                      {c.field && canEdit ? (
                        <>
                          <Input
                            type="number"
                            min={c.min_days}
                            max={c.max_days}
                            value={draft[c.field] ?? ""}
                            onChange={(e) =>
                              setDraft({ ...draft, [c.field!]: e.target.value })
                            }
                            style={{ width: 90 }}
                            aria-label={`${c.label} retention in days`}
                          />{" "}
                          days
                          {c.min_days !== undefined ? (
                            <div className="tile-note" style={{ margin: 0 }}>
                              {c.min_days} to {c.max_days ?? "…"}
                            </div>
                          ) : null}
                        </>
                      ) : c.set_days !== null ? (
                        daysLabel(c.set_days)
                      ) : c.field ? (
                        "Default"
                      ) : (
                        <span className="tile-note">Not adjustable</span>
                      )}
                    </td>
                    <td>{daysLabel(c.default_days)}</td>
                    <td>{c.field ? capLabel(c.plan_cap_days) : "—"}</td>
                    <td>
                      {daysLabel(c.effective_days)}
                      {cappedByPlan(c) ? (
                        <div className="tile-note" style={{ margin: 0 }}>
                          cut to the plan's cap
                        </div>
                      ) : null}
                    </td>
                    <td className="tile-note">{c.note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {canEdit && gated ? (
            <div className="field">
              <label htmlFor="retention-settings-reason">
                Reason for the change (a second person approves it)
              </label>
              <Input
                id="retention-settings-reason"
                value={reason}
                maxLength={500}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Why these windows are changing"
              />
              {changed.length > 0 && gatedReasonProblem(reason) ? (
                <div className="tile-note" style={{ margin: "4px 0 0" }}>
                  {gatedReasonProblem(reason)}
                </div>
              ) : null}
            </div>
          ) : null}

          {canEdit ? (
            <p>
              <button
                className={buttonVariants({ variant: "outline", size: "sm" })}
                onClick={save}
                disabled={
                  saving ||
                  changed.length === 0 ||
                  (gated && gatedReasonProblem(reason) !== undefined)
                }
              >
                {saving ? "Saving…" : gated ? "Send for approval" : "Save"}
              </button>{" "}
              <span className="tile-note">
                Shortening a window deletes data on the next sweep and cannot be
                undone.
              </span>
            </p>
          ) : (
            <p className="tile-note">
              Only an owner or administrator can change these.
            </p>
          )}
          {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}
        </div>
      ) : null}

      <LegalHoldCard isOwner={isOwner} hold={hold} />

      {d.not_swept.length > 0 ? (
        <p className="tile-note">
          <strong>Not covered by the sweep.</strong>{" "}
          {d.not_swept.map((n) => `${n.class} — ${n.reason}`).join("; ")}.
        </p>
      ) : null}
    </>
  );
}

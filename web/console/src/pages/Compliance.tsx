import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  api,
  type ComplianceControl,
  type ComplianceFramework,
  type ComplianceGap,
  type ComplianceSnapshotRow,
  type ComplianceSummary,
  type ControlStatus,
  type RetentionResponse,
  type SessionInfo,
  type SubjectErasure,
  type SubjectExport,
  type PrivilegedUsers as PrivilegedUsersSettings,
  type WorkingHours as WorkingHoursSettings,
} from "../lib/api";
import { humanize, relativeTime, sentence, severityTone } from "../lib/format";
import { gatedReasonProblem, isPendingChange } from "../lib/changeApprovals";
import { useAsync } from "../lib/useAsync";
import { saveText } from "../lib/reportPacks";
import {
  erasureKeptSummary,
  LEGAL_HOLD_ERASURE,
  LEGAL_HOLD_ERASURE_KEPT,
} from "../lib/legalHold";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  EmptyState,
  Loading,
  Notice,
  PageHead,
  Segmented,
  StatTile,
} from "../components/ui";

/**
 * The Compliance Center.
 *
 * The design constraint that shapes every decision on this page: it will be
 * shown to an auditor. So it never states more than it can evidence. A control
 * the product cannot see reads "not verifiable here" and says why, rather than
 * leaving a blank that a reader fills in generously.
 *
 * There is no percentage anywhere. A single number invites a slide, and the
 * only honest headline is a fraction with its denominator in view.
 */
export function Compliance({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const status = useAsync(() => api.compliance(), [], { onUnauthenticated });
  const gaps = useAsync(() => api.complianceGaps(), [], { onUnauthenticated });
  const history = useAsync(() => api.complianceHistory(), [], {
    onUnauthenticated,
  });
  const retention = useAsync(() => api.retention(), [], { onUnauthenticated });
  const workingHours = useAsync(() => api.workingHours(), [], {
    onUnauthenticated,
  });
  const privilegedUsers = useAsync(() => api.privilegedUsers(), [], {
    onUnauthenticated,
  });
  const [fwId, setFwId] = useState<string | undefined>();
  const [recording, setRecording] = useState(false);
  const [note, setNote] = useState<string | undefined>();

  const record = async () => {
    setRecording(true);
    setNote(undefined);
    try {
      const result = await api.takeComplianceSnapshot();
      setNote(result.note);
      history.reload();
    } catch (err) {
      setNote(err instanceof Error ? err.message : "Could not record today");
    } finally {
      setRecording(false);
    }
  };

  if (status.loading && !status.data) return <Loading />;
  if (status.error)
    return (
      <>
        <PageHead title="Compliance" />
        <Notice>{status.error}</Notice>
      </>
    );

  const frameworks = status.data?.frameworks ?? [];
  const totals = status.data?.totals;

  // Owners outrank admins everywhere else in this console; the admin-only
  // check here left them unable to change retention or working hours.
  const canEdit = session.role === "owner" || session.role === "admin";
  const current = frameworks.find((fw) => fw.id === fwId) ?? frameworks[0];

  return (
    <>
      <PageHead
        title="Compliance"
        subtitle="Every status here is a query against this deployment's own data, run just now — not a setting anyone ticked."
        actions={
          <>
            <a
              className={buttonVariants({ variant: "outline", size: "sm" })}
              href="/api/v1/compliance/export.csv"
            >
              Export CSV
            </a>{" "}
            <a
              className={buttonVariants({ variant: "outline", size: "sm" })}
              href="/api/v1/compliance/export.pdf"
            >
              Export PDF
            </a>{" "}
            {/* Recording a snapshot is an owner/admin action (the server
                refuses anyone else), so an auditor or analyst is not offered
                a button that can only fail. */}
            {canEdit ? (
              <>
                <button
                  className={buttonVariants({ variant: "outline", size: "sm" })}
                  onClick={record}
                  disabled={recording}
                >
                  {recording ? "Recording…" : "Record today"}
                </button>{" "}
              </>
            ) : null}
            <button
              className={buttonVariants({ variant: "outline", size: "sm" })}
              onClick={() => {
                status.reload();
                gaps.reload();
                history.reload();
              }}
            >
              Re-evaluate
            </button>
          </>
        }
      />

      {note ? <Notice tone="success">{note}</Notice> : null}

      {totals ? <Totals totals={totals} /> : null}

      <div className="split-layout">
        <div className="split-main">
          {frameworks.length > 1 ? (
            <div className="filters">
              <Segmented
                kind="tabs"
                label="Framework"
                value={current?.id ?? ""}
                onChange={setFwId}
                options={frameworks.map((fw) => ({
                  value: fw.id,
                  label: fw.name,
                  count: fw.summary.satisfied,
                }))}
              />
            </div>
          ) : null}

          {current ? <FrameworkCard fw={current} /> : null}

          <Remediation gaps={gaps.data ?? []} loading={gaps.loading} />
        </div>

        <div className="split-aside">
          <History
            rows={history.data ?? []}
            onUnauthenticated={onUnauthenticated}
          />

          <Retention
            data={retention.data}
            canEdit={canEdit}
            onSaved={() => {
              retention.reload();
              // The retention probe reads these windows, so the control status is
              // stale the moment they change.
              status.reload();
              gaps.reload();
            }}
          />

          <WorkingHoursCard
            data={workingHours.data}
            canEdit={canEdit}
            onSaved={workingHours.reload}
          />

          <PrivilegedUsersCard
            data={privilegedUsers.data}
            canEdit={canEdit}
            onSaved={privilegedUsers.reload}
          />

          {canEdit ? <DataSubjectRequests /> : null}
        </div>
      </div>
    </>
  );
}

/**
 * One framework's controls, evidenced or not.
 *
 * Its own local `open` state -- not shared across cards the way an earlier
 * version of this page had it -- so expanding one control's evidence in one
 * framework's card never collapses whatever was open in another's, and the
 * same component works unmodified inside a historical snapshot, where two
 * copies of the same framework (live and archived) can legitimately be on
 * screen with different controls expanded in each.
 */
function FrameworkCard({ fw }: { fw: ComplianceFramework }) {
  const [open, setOpen] = useState<string | null>(null);

  return (
    <div className="card" style={{ marginBottom: 20 }}>
      <h2 className="card-title">{fw.name}</h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        {fw.authority} · {fw.summary.satisfied} of {fw.summary.total} controls
        evidenced
        {fw.summary.manual > 0
          ? ` · ${fw.summary.manual} not verifiable here`
          : ""}
        {fw.summary.gaps > 0 ? ` · ${fw.summary.gaps} gaps` : ""}
      </p>

      <div className="max-w-full overflow-x-auto">
        <table>
          <thead>
            <tr>
              <th>Reference</th>
              <th>Control</th>
              <th>Status</th>
              <th>Evidence</th>
            </tr>
          </thead>
          <tbody>
            {fw.controls.map((c) => {
              const key = `${fw.id}:${c.ref}`;
              return (
                <tr key={key}>
                  <td className="path">{c.ref}</td>
                  <td>
                    {c.title}
                    <div className="tile-note" style={{ margin: 0 }}>
                      {c.requirement}
                    </div>
                  </td>
                  <td>
                    <StatusBadge status={c.status} />
                  </td>
                  <td>
                    <Evidence
                      control={c}
                      expanded={open === key}
                      onToggle={() => setOpen(open === key ? null : key)}
                    />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/**
 * The headline, as a fraction rather than a score.
 *
 * "Evidenced" and "not verifiable here" are kept apart on purpose. Adding them
 * together would produce a bigger, friendlier number that means nothing: the
 * second group is precisely the set of controls this product has no opinion on.
 */
function Totals({ totals }: { totals: ComplianceSummary }) {
  return (
    <div className="tile-row">
      <StatTile
        label="Evidenced"
        value={`${totals.satisfied} / ${totals.total}`}
        note="checked against live data"
      />
      <StatTile
        label="Gaps"
        value={totals.gaps}
        note={
          totals.gaps === 0 ? "nothing failing" : "listed below, worst first"
        }
        attention={totals.gaps > 0}
      />
      <StatTile
        label="Not verifiable here"
        value={totals.manual}
        note="needs evidence from outside this product"
      />
      <StatTile
        label="Could not check"
        value={totals.unknown}
        note={
          totals.unknown === 0 ? "every check ran" : "a probe failed to run"
        }
        attention={totals.unknown > 0}
      />
    </div>
  );
}

/**
 * How long this product keeps the tenant's data, and the controls for changing
 * it.
 *
 * On the compliance page rather than a settings page, because "what does your
 * vendor hold and for how long" is a question an auditor asks in the same
 * sitting as the rest of this. It is also the one page where a reader is
 * primed to notice what is missing, which is why the classes the sweep does
 * *not* touch are listed beside the ones it does rather than left to a doc.
 */
function Retention({
  data,
  canEdit,
  onSaved,
}: {
  data: RetentionResponse | undefined;
  canEdit: boolean;
  onSaved: () => void;
}) {
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState<string | undefined>();
  // Whether this tenant makes a retention change wait for a second person
  // (Governance > Change approvals). When it does the server wants a reason
  // with the change and queues it instead of applying it, so the form asks
  // for one and says "sent for approval" rather than "saved". Asked only for
  // someone who can edit; a failure leaves the form as it always was.
  const [reason, setReason] = useState("");
  const gate = useAsync(
    () => (canEdit ? api.changeSettings() : Promise.resolve(undefined)),
    [canEdit],
    {},
  );
  const gated = gate.data?.settings["retention.change"] === "two_person";

  // Reset the form whenever the server's answer changes, so a save that the
  // server adjusted -- the evidence window clamped to a shortened event window
  // -- shows what was actually stored rather than what was typed.
  useEffect(() => {
    if (!data) return;
    setDraft({
      event_days: String(data.retention.event_days),
      evidence_days: String(data.retention.evidence_days),
      incident_days: String(data.retention.incident_days),
    });
  }, [data]);

  if (!data) return null;

  const fields = [
    {
      key: "event_days" as const,
      label: "Raw events",
      min: data.limits.min_event_days,
      note: "every observation the agents report",
    },
    {
      key: "evidence_days" as const,
      label: "Match evidence",
      min: data.limits.min_evidence_days,
      note: "the redacted matched text — the most sensitive thing held, and deleted first",
    },
    {
      key: "incident_days" as const,
      label: "Incidents",
      min: data.limits.min_incident_days,
      note: "the investigation record and its notes",
    },
  ];

  const changed = fields.filter(
    (f) => draft[f.key] !== String(data.retention[f.key]),
  );

  const save = async () => {
    setSaving(true);
    setNote(undefined);
    try {
      // Only what changed. Sending all three would overwrite a window somebody
      // else altered between this page loading and this click.
      const body: Record<string, number> & { reason?: string } = {};
      for (const f of changed) body[f.key] = Number(draft[f.key]);
      if (gated) body.reason = reason.trim();
      const result = await api.setRetention(body);
      if (isPendingChange(result)) {
        // Nothing was applied: the windows on screen go back to what is
        // stored, and the request waits on the Change approvals page.
        setNote(
          "Sent for approval. Nothing has changed yet: a second person has to approve it under Governance › Change approvals within 24 hours.",
        );
        setReason("");
        onSaved();
        return;
      }
      setNote(
        result.clamped
          ? `Saved. Match evidence was shortened to ${result.retention.evidence_days} days: it is stored on the event row, so it cannot outlive it.`
          : "Saved. The next sweep applies it.",
      );
      onSaved();
    } catch (err) {
      setNote(err instanceof Error ? err.message : "Could not save");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="card" style={{ marginBottom: 20 }}>
      <h2 className="card-title">Retention</h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        {data.retention.is_default
          ? "These are the shipped defaults; nothing has been configured for this tenant."
          : `Configured ${data.retention.updated_at ? relativeTime(data.retention.updated_at) : "for this tenant"}` +
            `${data.retention.updated_by_email ? ` by ${data.retention.updated_by_email}` : ""}.`}{" "}
        Deletion runs every six hours, in batches, and each pass that deletes
        anything is written to the audit log. Every kind of data and its plan
        limit: <Link to="/settings/retention">Settings › Data retention</Link>.
      </p>
      {capNote(data) ? <Notice tone="warning">{capNote(data)}</Notice> : null}

      <div className="max-w-full overflow-x-auto">
        <table>
          <thead>
            <tr>
              <th>Class</th>
              <th>Kept for</th>
              <th>What it covers</th>
            </tr>
          </thead>
          <tbody>
            {fields.map((f) => (
              <tr key={f.key}>
                <td>{f.label}</td>
                <td>
                  {canEdit ? (
                    <>
                      <Input
                        type="number"
                        min={f.min}
                        max={data.limits.max_days}
                        value={draft[f.key] ?? ""}
                        onChange={(e) =>
                          setDraft({ ...draft, [f.key]: e.target.value })
                        }
                        style={{ width: 90 }}
                        aria-label={`${f.label} retention in days`}
                      />{" "}
                      days
                      <div className="tile-note" style={{ margin: 0 }}>
                        no less than {f.min}
                      </div>
                    </>
                  ) : (
                    `${data.retention[f.key]} days`
                  )}
                </td>
                <td className="tile-note">{f.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {canEdit && gated ? (
        <div className="field">
          <label htmlFor="retention-reason">
            Reason for the change (a second person approves it)
          </label>
          <Input
            id="retention-reason"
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
      ) : null}

      {note ? (
        <Notice
          tone={/^(Saved|Sent for approval)/.test(note) ? "success" : undefined}
        >
          {note}
        </Notice>
      ) : null}

      <p className="tile-note">
        <strong>Not covered by this sweep.</strong>{" "}
        {data.not_swept.map((n) => `${n.class} — ${n.reason}`).join("; ")}.
      </p>
    </div>
  );
}

const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

const minutesToClock = (minutes: number) =>
  `${String(Math.floor(minutes / 60)).padStart(2, "0")}:${String(minutes % 60).padStart(2, "0")}`;

const clockToMinutes = (clock: string) => {
  const parts = clock.split(":").map(Number);
  return (parts[0] ?? 0) * 60 + (parts[1] ?? 0);
};

/**
 * A data-subject access request: find and download everything this
 * tenant's database holds about one person, by email, and -- the harder
 * half -- erase it. Admin-only on the server for both actions, so this
 * card only renders for an admin in the first place rather than showing a
 * form that would just 403.
 */
function DataSubjectRequests() {
  const [identifier, setIdentifier] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<SubjectExport | undefined>();

  // Erasure is irreversible, so it gets its own stage rather than firing on
  // one click: "eraseConfirming" reveals a warning naming exactly what will
  // be redacted and requires retyping the identifier before "Erase" itself
  // is even clickable -- the same weight GitHub's own "type the repo name"
  // pattern gives a delete, which nothing else in this console currently
  // asks for because nothing else here is this hard to take back.
  const [eraseConfirming, setEraseConfirming] = useState(false);
  const [eraseConfirmText, setEraseConfirmText] = useState("");
  const [erasing, setErasing] = useState(false);
  const [eraseError, setEraseError] = useState<string | undefined>();
  const [erasure, setErasure] = useState<SubjectErasure | undefined>();

  const search = async () => {
    const trimmed = identifier.trim();
    if (!trimmed) return;
    setLoading(true);
    setError(undefined);
    setResult(undefined);
    setErasure(undefined);
    setEraseConfirming(false);
    setEraseConfirmText("");
    try {
      setResult(await api.dsarExport(trimmed));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not search");
    } finally {
      setLoading(false);
    }
  };

  const download = () => {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `dsar-${result.identifier}-${result.generated_at.slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const confirmErase = async () => {
    if (!result || eraseConfirmText.trim() !== result.identifier) return;
    setErasing(true);
    setEraseError(undefined);
    try {
      const erased = await api.dsarErase(result.identifier);
      setErasure(erased);
      setEraseConfirming(false);
      setEraseConfirmText("");
      // The identifying link is now gone -- re-running the search shows
      // that directly, the same "prove it, don't just claim it" reasoning
      // the operation-selector's own live verification used.
      setResult(await api.dsarExport(result.identifier));
    } catch (err) {
      setEraseError(err instanceof Error ? err.message : "Could not erase");
    } finally {
      setErasing(false);
    }
  };

  const downloadSummary = () => {
    if (!result?.summary) return;
    saveText(
      `dsar-${result.identifier}-${result.generated_at.slice(0, 10)}-summary.txt`,
      result.summary.text,
    );
  };

  // A server that reports its own per-category summary is the authority on
  // what it searched; an older one gets the five categories it always had.
  const counts: [string, number, boolean][] = result
    ? result.summary
      ? result.summary.categories.map(
          (c) => [c.label, c.count, c.truncated] as [string, number, boolean],
        )
      : [
          ["Events", result.events.length, false],
          ["Incidents", result.incidents.length, false],
          ["Incident notes", result.incident_notes.length, false],
          ["Approval requests", result.approval_requests.length, false],
          ["Audit entries", result.audit_entries.length, false],
        ]
    : [];
  const nothingLeftToErase = result
    ? result.events.length === 0 &&
      result.incidents.length === 0 &&
      result.incident_notes.length === 0 &&
      result.approval_requests.length === 0 &&
      (result.exception_grants?.length ?? 0) === 0 &&
      (result.false_positive_reports?.length ?? 0) === 0 &&
      (result.adaptive_escalations?.length ?? 0) === 0
    : false;

  return (
    <div className="card" style={{ marginBottom: 20 }}>
      <h2 className="card-title">Data subject requests</h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        Find everything this tenant's database holds about one person, by email
        — for an access, portability, or erasure request. Every search and every
        erasure is itself recorded in the audit log.
      </p>

      <p
        style={{
          display: "flex",
          gap: 8,
          alignItems: "center",
          flexWrap: "wrap",
        }}
      >
        <Input
          type="email"
          placeholder="employee@bank.example"
          value={identifier}
          onChange={(e) => setIdentifier(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && search()}
          style={{ minWidth: 280 }}
          aria-label="Email address to search for"
        />
        <button
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={search}
          disabled={loading || !identifier.trim()}
        >
          {loading ? "Searching…" : "Search"}
        </button>
      </p>

      {error ? <Notice>{error}</Notice> : null}

      {erasure?.erased.withheld ? (
        <Notice tone="warning">
          {LEGAL_HOLD_ERASURE_KEPT}{" "}
          {erasureKeptSummary(erasure.erased.withheld)} The request is recorded
          beside the audit log.
        </Notice>
      ) : erasure ? (
        <Notice tone="success">
          Erased {erasure.identifier}: {erasure.erased.events} event(s),{" "}
          {erasure.erased.incidents} incident(s),{" "}
          {erasure.erased.incident_notes} note(s),{" "}
          {erasure.erased.approval_requests} approval request(s)
          {erasure.erased.exception_grants !== undefined
            ? `, ${erasure.erased.exception_grants} exception grant(s)`
            : ""}
          {erasure.erased.false_positive_reports !== undefined
            ? `, ${erasure.erased.false_positive_reports} false-positive comment(s)`
            : ""}
          {erasure.erased.adaptive_escalations !== undefined
            ? `, ${erasure.erased.adaptive_escalations} stricter-on-repeat block(s)`
            : ""}
          {erasure.erased.tamper_reports !== undefined
            ? `, ${erasure.erased.tamper_reports} tamper report(s)`
            : ""}
          . The audit log is not rewritten: the erasure is recorded beside it,
          so its hash chain still verifies.
        </Notice>
      ) : null}

      {result ? (
        <>
          <p className="tile-note">{result.coverage_note}</p>
          {result.truncated && result.truncated.length > 0 ? (
            <Notice>
              This export may be incomplete: {result.truncated.join(", ")} hit
              the page cap and were cut off.
            </Notice>
          ) : null}

          <div className="max-w-full overflow-x-auto">
            <table>
              <tbody>
                <tr>
                  <td>Console account</td>
                  <td>
                    {result.account
                      ? `${result.account.email} (${result.account.role}${result.account.disabled ? ", disabled" : ""})`
                      : "none — not a console user"}
                  </td>
                </tr>
                {counts.map(([label, n, cut]) => (
                  <tr key={label}>
                    <td>{label}</td>
                    <td className="num">
                      {n}
                      {cut ? " (cut off at the page cap)" : ""}
                    </td>
                  </tr>
                ))}
                {result.erasures && result.erasures.length > 0 ? (
                  <tr>
                    <td>Earlier erasures</td>
                    <td>
                      {result.erasures
                        .map((e) =>
                          e.withheld
                            ? `${relativeTime(e.erased_at)} (${erasureKeptSummary(e.withheld)})`
                            : relativeTime(e.erased_at),
                        )
                        .join(", ")}
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>

          <p style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button className={buttonVariants({ variant: "outline", size: "sm" })} onClick={download}>
              Download JSON
            </button>
            {result.summary ? (
              <button className={buttonVariants({ variant: "outline", size: "sm" })} onClick={downloadSummary}>
                Download summary
              </button>
            ) : null}
            {!eraseConfirming ? (
              <button
                className={buttonVariants({ variant: "destructive", size: "sm" })}
                onClick={() => setEraseConfirming(true)}
                disabled={nothingLeftToErase}
                title={
                  nothingLeftToErase
                    ? "Nothing found to erase"
                    : "Redact this person's identifier out of events, incidents, incident notes, and approval requests"
                }
              >
                Erase this person's data…
              </button>
            ) : null}
          </p>

          {eraseConfirming ? (
            <div
              className="card"
              style={{
                marginTop: 4,
                background: "var(--wash)",
                borderColor: "var(--status-critical)",
              }}
            >
              <Notice tone="error">
                This redacts <strong>{result.identifier}</strong> out of{" "}
                {result.events.length} event(s), {result.incidents.length}{" "}
                incident(s), {result.incident_notes.length} incident note(s),
                and {result.approval_requests.length} approval request(s) in
                this tenant. It cannot be undone. The audit log itself is never
                touched — see the coverage note above. {LEGAL_HOLD_ERASURE}
              </Notice>
              <div className="field" style={{ marginTop: 8 }}>
                <label htmlFor="erase-confirm">
                  Type <strong>{result.identifier}</strong> to confirm
                </label>
                <Input
                  id="erase-confirm"
                  value={eraseConfirmText}
                  onChange={(e) => setEraseConfirmText(e.target.value)}
                  autoComplete="off"
                  placeholder={result.identifier}
                />
              </div>
              {eraseError ? <Notice>{eraseError}</Notice> : null}
              <p style={{ display: "flex", gap: 8, marginBottom: 0 }}>
                <button
                  className={buttonVariants({ variant: "destructive", size: "sm" })}
                  onClick={confirmErase}
                  disabled={
                    erasing || eraseConfirmText.trim() !== result.identifier
                  }
                >
                  {erasing ? "Erasing…" : "Erase, permanently"}
                </button>
                <button
                  className={buttonVariants({ variant: "outline", size: "sm" })}
                  onClick={() => {
                    setEraseConfirming(false);
                    setEraseConfirmText("");
                    setEraseError(undefined);
                  }}
                  disabled={erasing}
                >
                  Cancel
                </button>
              </p>
            </div>
          ) : null}
        </>
      ) : null}
    </div>
  );
}

/**
 * What the risk scorer's off-hours factor is evaluated against
 * (`internal/server/risk/score.go`'s `Input.OffHours`, computed from this in
 * `internal/server/ingest/hours.go`). A restricted file going to a USB stick
 * at 03:00 on a Sunday is not the same event as the identical copy at 11:00
 * on a Tuesday, and this is the one place a tenant tells the scorer which is
 * which.
 */
function WorkingHoursCard({
  data,
  canEdit,
  onSaved,
}: {
  data: WorkingHoursSettings | undefined;
  canEdit: boolean;
  onSaved: () => void;
}) {
  const [draft, setDraft] = useState<{
    start: string;
    end: string;
    days: number;
    timezone: string;
  } | null>(null);
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState<string | undefined>();

  // Reset the form whenever the server's answer changes, the same reason
  // Retention's form does: show what is actually stored, not what was typed.
  useEffect(() => {
    if (!data) return;
    setDraft({
      start: minutesToClock(data.start_minute),
      end: minutesToClock(data.end_minute),
      days: data.days,
      timezone: data.timezone,
    });
  }, [data]);

  if (!data || !draft) return null;

  const changed =
    draft.start !== minutesToClock(data.start_minute) ||
    draft.end !== minutesToClock(data.end_minute) ||
    draft.days !== data.days ||
    draft.timezone !== data.timezone;

  const toggleDay = (bit: number) => {
    setDraft({ ...draft, days: draft.days ^ (1 << bit) });
  };

  const save = async () => {
    setSaving(true);
    setNote(undefined);
    try {
      await api.setWorkingHours({
        start_minute: clockToMinutes(draft.start),
        end_minute: clockToMinutes(draft.end),
        days: draft.days,
        timezone: draft.timezone,
      });
      setNote("Saved. Every event scored from now on uses this working week.");
      onSaved();
    } catch (err) {
      setNote(err instanceof Error ? err.message : "Could not save");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="card" style={{ marginBottom: 20 }}>
      <h2 className="card-title">Working hours</h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        Risk scoring weighs a restricted action outside this window more heavily
        than the same action during it — a copy to a USB stick at 03:00 on a
        Sunday is not the same event as the identical one at 11:00 on a Tuesday.
        Every tenant starts on the shipped default (09:00–19:00, Monday–Friday,
        India time) until this is changed.
      </p>

      {canEdit ? (
        <>
          <div className="inline-form">
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="wh-start">Start</label>
              <Input
                id="wh-start"
                type="time"
                value={draft.start}
                onChange={(e) => setDraft({ ...draft, start: e.target.value })}
              />
            </div>
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="wh-end">End</label>
              <Input
                id="wh-end"
                type="time"
                value={draft.end}
                onChange={(e) => setDraft({ ...draft, end: e.target.value })}
              />
            </div>
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="wh-tz">Timezone</label>
              <Input
                id="wh-tz"
                placeholder="Asia/Kolkata"
                value={draft.timezone}
                onChange={(e) =>
                  setDraft({ ...draft, timezone: e.target.value })
                }
                style={{ width: 160 }}
              />
            </div>
          </div>

          <div style={{ marginTop: 10 }}>
            {WEEKDAYS.map((label, bit) => {
              const on = (draft.days & (1 << bit)) !== 0;
              return (
                <label
                  key={label}
                  style={{
                    marginRight: 14,
                    fontSize: "0.9em",
                    userSelect: "none",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={on}
                    onChange={() => toggleDay(bit)}
                    style={{ marginRight: 4 }}
                  />
                  {label}
                </label>
              );
            })}
          </div>

          <p style={{ marginBottom: 0 }}>
            <button
              className={buttonVariants({ variant: "outline", size: "sm" })}
              onClick={save}
              // A week with no day ticked is refused by the server: it would
              // score every event as off-hours.
              disabled={saving || !changed || draft.days === 0}
              title={
                draft.days === 0 ? "Choose at least one working day" : undefined
              }
              style={{ marginTop: 12 }}
            >
              {saving ? "Saving…" : "Save"}
            </button>
          </p>
        </>
      ) : (
        <p className="tile-note">
          {minutesToClock(data.start_minute)}–{minutesToClock(data.end_minute)},{" "}
          {WEEKDAYS.filter((_, bit) => data.days & (1 << bit)).join("/")},{" "}
          {data.timezone}. Changing this requires an admin role.
        </p>
      )}

      {note ? (
        <Notice
          tone={/^(Saved|Sent for approval)/.test(note) ? "success" : undefined}
        >
          {note}
        </Notice>
      ) : null}
    </div>
  );
}

/**
 * What the risk scorer's privileged-actor factor is evaluated against
 * (`internal/server/risk/score.go`'s `Input.PrivilegedUser`, matched in
 * `internal/server/ingest/privileged.go`). A factor declared since the
 * scorer was written and never reachable before this shipped, because
 * nothing told the server which actor held elevated rights for a given
 * tenant.
 */
function PrivilegedUsersCard({
  data,
  canEdit,
  onSaved,
}: {
  data: PrivilegedUsersSettings | undefined;
  canEdit: boolean;
  onSaved: () => void;
}) {
  const [draft, setDraft] = useState<string[] | null>(null);
  const [entry, setEntry] = useState("");
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState<string | undefined>();

  // Reset the form whenever the server's answer changes, the same reason
  // WorkingHoursCard's form does: show what is actually stored, not what
  // was typed.
  useEffect(() => {
    if (!data) return;
    setDraft(data.identifiers);
  }, [data]);

  if (!data || !draft) return null;

  const changed =
    draft.length !== data.identifiers.length ||
    draft.some((id, i) => id !== data.identifiers[i]);

  const addEntry = () => {
    const id = entry.trim();
    if (
      !id ||
      draft.some((existing) => existing.toLowerCase() === id.toLowerCase())
    ) {
      setEntry("");
      return;
    }
    setDraft([...draft, id]);
    setEntry("");
  };

  const removeEntry = (id: string) => {
    setDraft(draft.filter((existing) => existing !== id));
  };

  const save = async () => {
    setSaving(true);
    setNote(undefined);
    try {
      await api.setPrivilegedUsers(draft);
      setNote("Saved. Every event scored from now on checks this list.");
      onSaved();
    } catch (err) {
      setNote(err instanceof Error ? err.message : "Could not save");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="card" style={{ marginBottom: 20 }}>
      <h2 className="card-title">Privileged users</h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        Risk scoring adds points when the actor on an event matches one of these
        identifiers — an executive, an administrator, anyone whose ordinary
        access already carries more risk if misused. Enter the exact form an
        endpoint reports (check an event's actor on the{" "}
        <Link to="/events">Events</Link> page) — an email address, an OS
        username, and a domain-qualified name count as different identifiers,
        not variations of one.
      </p>

      {canEdit ? (
        <>
          <div className="inline-form">
            <div className="field" style={{ margin: 0, flex: 1 }}>
              <label htmlFor="pu-entry">Add an identifier</label>
              <Input
                id="pu-entry"
                placeholder="jane.doe@bank.example"
                value={entry}
                onChange={(e) => setEntry(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    addEntry();
                  }
                }}
              />
            </div>
            <button
              type="button"
              className={buttonVariants({ variant: "outline", size: "sm" })}
              onClick={addEntry}
              disabled={!entry.trim()}
              style={{ alignSelf: "flex-end" }}
            >
              Add
            </button>
          </div>

          {draft.length > 0 ? (
            <ul
              className="chips"
              style={{ listStyle: "none", margin: "10px 0 0", padding: 0 }}
            >
              {draft.map((id) => (
                <li key={id} className="chip" style={{ cursor: "default" }}>
                  {id}
                  <button
                    type="button"
                    className="chip-remove"
                    aria-label={`Remove ${id}`}
                    onClick={() => removeEntry(id)}
                  >
                    ×
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <p className="tile-note" style={{ marginTop: 10 }}>
              No privileged users configured. Every event scores as an ordinary
              actor.
            </p>
          )}

          <p style={{ marginBottom: 0 }}>
            <button
              className={buttonVariants({ variant: "outline", size: "sm" })}
              onClick={save}
              disabled={saving || !changed}
              style={{ marginTop: 12 }}
            >
              {saving ? "Saving…" : "Save"}
            </button>
          </p>
        </>
      ) : (
        <p className="tile-note">
          {data.identifiers.length === 0
            ? "No privileged users configured."
            : `${data.identifiers.length} identifier${data.identifiers.length === 1 ? "" : "s"} configured.`}{" "}
          Changing this requires an admin role.
        </p>
      )}

      {note ? (
        <Notice
          tone={/^(Saved|Sent for approval)/.test(note) ? "success" : undefined}
        >
          {note}
        </Notice>
      ) : null}
    </div>
  );
}

/**
 * The remediation list, grouped by the thing that needs fixing.
 *
 * One weakness fails controls under several frameworks at once. Listing it per
 * control would read as several problems and hide that one afternoon's work
 * clears all of them — so the row is the fix, and the controls are what it buys.
 */
function Remediation({
  gaps,
  loading,
}: {
  gaps: ComplianceGap[];
  loading: boolean;
}) {
  if (loading && gaps.length === 0) return null;

  return (
    <div className="card" style={{ marginBottom: 20 }}>
      <div className="flow-chart-head">
        <h2 className="card-title">What to fix</h2>
        {gaps.length > 0 ? (
          <a
            className={buttonVariants({ variant: "outline", size: "sm" })}
            href="/api/v1/compliance/gaps/export.csv"
          >
            Export CSV
          </a>
        ) : null}
      </div>
      {gaps.length === 0 ? (
        <EmptyState>
          Nothing is failing. Controls marked "not verifiable here" still need
          evidence from outside this product.
        </EmptyState>
      ) : (
        <div className="max-w-full overflow-x-auto">
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Finding</th>
                <th>Unblocks</th>
              </tr>
            </thead>
            <tbody>
              {gaps.map((g) => (
                <tr key={g.probe_id}>
                  <td>
                    <Badge className="badge" data-tone={severityTone(g.severity)}>
                      <span className="badge-dot" aria-hidden="true" />
                      {g.severity}
                    </Badge>
                  </td>
                  <td>
                    {sentence(g.summary)}
                    <div className="tile-note" style={{ margin: 0 }}>
                      Check: {humanize(g.probe_id).toLowerCase()}
                    </div>
                  </td>
                  <td>
                    {g.controls.length} control
                    {g.controls.length === 1 ? "" : "s"}
                    <div className="tile-note" style={{ margin: 0 }}>
                      {g.controls
                        .map((c) => `${c.framework} ${c.ref}`)
                        .join(" · ")}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/**
 * Evidence for one control.
 *
 * Shown for passing controls as well as failing ones. Answering "why do you
 * believe this" only for the failures would make the green rows the ones nobody
 * could check, which is the wrong way round for a page an auditor reads.
 */
function Evidence({
  control,
  expanded,
  onToggle,
}: {
  control: ComplianceControl;
  expanded: boolean;
  onToggle: () => void;
}) {
  if (control.findings.length === 0) {
    return (
      <div className="tile-note" style={{ margin: 0 }}>
        {control.note || "This product cannot evidence this control."}
      </div>
    );
  }

  return (
    <>
      <button className={buttonVariants({ variant: "outline", size: "sm" })} onClick={onToggle}>
        {expanded
          ? "Hide"
          : `${control.findings.length} check${control.findings.length === 1 ? "" : "s"}`}
      </button>
      {control.note ? (
        <div className="tile-note" style={{ margin: 0 }}>
          {control.note}
        </div>
      ) : null}
      {expanded
        ? control.findings.map((f) => (
            <div
              className="tile-note"
              style={{ marginTop: 6, marginBottom: 0 }}
              key={f.probe_id}
            >
              <strong>{f.probe_id}</strong> — {f.summary}
              <br />
              <span className="muted">
                measured {relativeTime(f.measured_at)}
              </span>
            </div>
          ))
        : null}
    </>
  );
}

function StatusBadge({ status }: { status: ControlStatus }) {
  const label: Record<ControlStatus, string> = {
    satisfied: "evidenced",
    gap: "gap",
    manual: "not verifiable here",
    unknown: "could not check",
  };
  const tone: Record<ControlStatus, string> = {
    satisfied: "good",
    gap: "critical",
    manual: "neutral",
    unknown: "warning",
  };
  return (
    <Badge className="badge" data-tone={tone[status]}>
      <span className="badge-dot" aria-hidden="true" />
      {label[status]}
    </Badge>
  );
}

/**
 * The point-in-time archive.
 *
 * The page above answers "how are we doing now". The question a regulator
 * actually asks is "how were you doing on 12 March", and that cannot be
 * recomputed: by April the events have rolled off and the devices have been
 * rebuilt. Each row is a stored evaluation, filed once a day and never edited.
 *
 * Shown as a list rather than a chart on purpose. A line going up is a picture
 * somebody puts on a slide; a dated row with a count beside it is a record
 * somebody can be asked to produce.
 */
function History({
  rows,
  onUnauthenticated,
}: {
  rows: ComplianceSnapshotRow[];
  onUnauthenticated: () => void;
}) {
  const [expanded, setExpanded] = useState<string | null>(null);

  if (rows.length === 0) {
    return (
      <div className="card" style={{ marginBottom: 20 }}>
        <h2 className="card-title">Recorded history</h2>
        <EmptyState>
          Nothing recorded yet. One snapshot is filed automatically each day;
          "Record today" files one now.
        </EmptyState>
      </div>
    );
  }

  return (
    <div className="card" style={{ marginBottom: 20 }}>
      <h2 className="card-title">Recorded history</h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        One evaluation stored per day, append-only. This is what answers "how
        were you doing on the 12th" — a question the live page cannot, because
        the evidence behind it has its own retention.
      </p>
      <div className="max-w-full overflow-x-auto">
        <table>
          <thead>
            <tr>
              <th>Date</th>
              <th className="num">Evidenced</th>
              <th className="num">Gaps</th>
              <th className="num">Not verifiable</th>
              <th>Recorded</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((s) => {
              const date = s.taken_on.slice(0, 10);
              return (
                <SnapshotRow
                  key={s.id}
                  row={s}
                  date={date}
                  expanded={expanded === date}
                  onToggle={() => setExpanded(expanded === date ? null : date)}
                  onUnauthenticated={onUnauthenticated}
                />
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function SnapshotRow({
  row: s,
  date,
  expanded,
  onToggle,
  onUnauthenticated,
}: {
  row: ComplianceSnapshotRow;
  date: string;
  expanded: boolean;
  onToggle: () => void;
  onUnauthenticated: () => void;
}) {
  return (
    <>
      <tr>
        <td className="path">{date}</td>
        <td className="num">
          {s.controls_satisfied} / {s.controls_total}
        </td>
        <td className="num">{s.controls_gaps}</td>
        <td className="num">{s.controls_manual}</td>
        <td className="muted">{s.created_by ? "by hand" : "scheduled"}</td>
        <td>
          <button className={buttonVariants({ variant: "outline", size: "sm" })} onClick={onToggle}>
            {expanded ? "Hide" : "View"}
          </button>
        </td>
      </tr>
      {expanded ? (
        <tr>
          <td colSpan={6} style={{ background: "var(--wash)" }}>
            <SnapshotDetail date={date} onUnauthenticated={onUnauthenticated} />
          </td>
        </tr>
      ) : null}
    </>
  );
}

/**
 * What this date's evaluation actually found, loaded only when the row is
 * opened -- fetching all ninety days' full documents up front for a list
 * that only ever shows their aggregate counts would be ninety framework
 * evaluations nobody asked to see yet.
 */
function SnapshotDetail({
  date,
  onUnauthenticated,
}: {
  date: string;
  onUnauthenticated: () => void;
}) {
  const detail = useAsync(() => api.complianceSnapshot(date), [date], {
    onUnauthenticated,
  });

  if (detail.loading && !detail.data)
    return <div className="empty">Loading…</div>;
  if (detail.error) return <Notice>{detail.error}</Notice>;

  const frameworks = detail.data?.document.frameworks ?? [];
  return (
    <div style={{ padding: "10px 0" }}>
      {frameworks.map((fw) => (
        <FrameworkCard key={fw.id} fw={fw} />
      ))}
    </div>
  );
}

/**
 * Said when an events, evidence or log-lake window is set longer than the plan
 * keeps: the sweep deletes those at the plan's cap, so the longer number is a
 * setting that takes no effect. Incident history is never cut by a plan, so
 * its window is not part of the comparison.
 */
export function capNote(data: {
  retention: {
    event_days: number;
    evidence_days: number;
    lake_days?: number;
  };
  plan_cap_days?: number;
}): string | undefined {
  const cap = data.plan_cap_days ?? 0;
  if (cap <= 0) return undefined;
  const r = data.retention;
  if (Math.max(r.event_days, r.evidence_days, r.lake_days ?? 0) <= cap)
    return undefined;
  return `Your plan keeps events and evidence for at most ${cap} days. Longer windows for those take no effect: anything older is deleted at ${cap} days. Incident history is kept for its own window.`;
}

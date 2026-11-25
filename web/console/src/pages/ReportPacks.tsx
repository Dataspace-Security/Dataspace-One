import { useState } from "react";
import {
  api,
  type ReportCadence,
  type ReportPack,
  type ReportSchedule,
  type ReportScheduleInput,
  type SessionInfo,
} from "../lib/api";
import { absoluteTime, formatBytes, relativeTime } from "../lib/format";
import {
  CADENCE_LABEL,
  defaultPeriod,
  generateProblem,
  packAuthor,
  packDelivery,
  packDownloadURL,
  parseRecipients,
  scheduleProblem,
} from "../lib/reportPacks";
import { useAsync } from "../lib/useAsync";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  ConfirmButton,
  EmptyState,
  Loading,
  LoadError,
  Notice,
  PageHead,
  Switch,
} from "../components/ui";

/**
 * Reports › Report packs: the document a regulator is handed.
 *
 * One PDF per framework -- a cover page, a summary, and per control its
 * status, the evidence (masked) and the date range it was observed over --
 * produced on demand or on a schedule that emails it or keeps it for
 * download. Every pack is kept, so the history below can hand back the very
 * file that was sent. Administrators and the auditor read and generate;
 * schedules, which email outside the console, are the administrators'.
 */
export function ReportPacks({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const meta = useAsync(() => api.reportPackFrameworks(), [], {
    onUnauthenticated,
  });
  const packs = useAsync(() => api.reportPacks(100), [], {
    onUnauthenticated,
  });
  const schedules = useAsync(() => api.reportSchedules(), [], {
    onUnauthenticated,
  });
  const canSchedule = session.role === "owner" || session.role === "admin";

  if (meta.loading && !meta.data) return <Loading />;
  if (meta.error && !meta.data)
    return (
      <>
        <PageHead title="Report packs" />
        <LoadError message={meta.error} onRetry={meta.reload} />
      </>
    );
  const m = meta.data;
  if (!m) return null;
  const names = new Map(m.frameworks.map((f) => [f.id, f.name]));

  return (
    <>
      <PageHead
        title="Report packs"
        subtitle="One PDF per framework for a regulator or auditor: a cover page, a summary, and each control's status, evidence and the dates it was observed over."
      />
      <Notice tone="info">
        Evidence in a pack is masked: it carries counts and measurements, never
        a matched value or a person's name. Each control shows the date range
        its status was observed over, from the daily compliance record.
      </Notice>

      <Generate frameworks={m.frameworks} onDone={() => packs.reload()} />

      <Schedules
        state={schedules}
        frameworks={m.frameworks}
        names={names}
        cadences={m.cadences}
        mailConfigured={m.mail_configured}
        canEdit={canSchedule}
      />

      <div className="card" style={{ marginBottom: 20 }}>
        <h2 className="card-title">Pack history</h2>
        {packs.error ? <Notice>{packs.error}</Notice> : null}
        {packs.data && packs.data.length === 0 ? (
          <EmptyState>No packs yet. Generate one above.</EmptyState>
        ) : null}
        {packs.data && packs.data.length > 0 ? (
          <PackTable packs={packs.data} />
        ) : null}
      </div>
    </>
  );
}

function Generate({
  frameworks,
  onDone,
}: {
  frameworks: { id: string; name: string; authority: string }[];
  onDone: () => void;
}) {
  const initial = defaultPeriod();
  const [chosen, setChosen] = useState<string[]>([]);
  const [from, setFrom] = useState(initial.from);
  const [to, setTo] = useState(initial.to);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [made, setMade] = useState<ReportPack[] | undefined>();

  const problem = generateProblem(chosen, from, to);
  const toggle = (id: string, on: boolean) =>
    setChosen((c) => (on ? [...c, id] : c.filter((x) => x !== id)));

  const generate = async () => {
    if (problem) return;
    setBusy(true);
    setError(undefined);
    setMade(undefined);
    try {
      setMade(
        await api.generateReportPacks({ framework_ids: chosen, from, to }),
      );
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not generate");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card" style={{ marginBottom: 20 }}>
      <h2 className="card-title">Generate a pack</h2>
      <FrameworkChoice
        frameworks={frameworks}
        chosen={chosen}
        onToggle={toggle}
        idPrefix="gen"
      />
      <p
        style={{
          display: "flex",
          gap: 12,
          alignItems: "flex-end",
          flexWrap: "wrap",
        }}
      >
        <label>
          From{" "}
          <Input
            type="date"
            value={from}
            max={to}
            onChange={(e) => setFrom(e.target.value)}
          />
        </label>
        <label>
          To{" "}
          <Input
            type="date"
            value={to}
            min={from}
            onChange={(e) => setTo(e.target.value)}
          />
        </label>
        <button
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={generate}
          disabled={busy || problem !== undefined}
          title={problem}
        >
          {busy
            ? "Generating…"
            : chosen.length > 1
              ? `Generate ${chosen.length} packs`
              : "Generate"}
        </button>
      </p>
      {error ? <Notice>{error}</Notice> : null}
      {made && made.length > 0 ? (
        <Notice tone="success">
          Ready:{" "}
          {made.map((p, i) => (
            <span key={p.id}>
              {i > 0 ? ", " : null}
              <a href={packDownloadURL(p.id)}>{p.framework_name} (PDF)</a>
            </span>
          ))}
          .
        </Notice>
      ) : null}
    </div>
  );
}

function FrameworkChoice({
  frameworks,
  chosen,
  onToggle,
  idPrefix,
  disabled,
}: {
  frameworks: { id: string; name: string; authority: string }[];
  chosen: string[];
  onToggle: (id: string, on: boolean) => void;
  idPrefix: string;
  disabled?: boolean;
}) {
  return (
    <fieldset style={{ border: 0, padding: 0, margin: "0 0 8px" }}>
      <legend className="tile-note">Frameworks</legend>
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))",
          gap: 6,
        }}
      >
        {frameworks.map((f) => (
          <label key={f.id} htmlFor={`${idPrefix}-${f.id}`} title={f.authority}>
            <input
              id={`${idPrefix}-${f.id}`}
              type="checkbox"
              checked={chosen.includes(f.id)}
              disabled={disabled}
              onChange={(e) => onToggle(f.id, e.target.checked)}
            />{" "}
            {f.name}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

function PackTable({ packs }: { packs: ReportPack[] }) {
  return (
    <table>
      <thead>
        <tr>
          <th>Framework</th>
          <th>Period</th>
          <th>Generated</th>
          <th>By</th>
          <th>Controls</th>
          <th>Delivery</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {packs.map((p) => (
          <tr key={p.id}>
            <td>{p.framework_name || p.framework_id}</td>
            <td>
              {p.period_from} to {p.period_to}
            </td>
            <td title={absoluteTime(p.generated_at)}>
              {relativeTime(p.generated_at)}
            </td>
            <td>{packAuthor(p)}</td>
            <td className="tile-note">
              {p.summary.satisfied} of {p.summary.total} evidenced,{" "}
              {p.summary.gaps} gap{p.summary.gaps === 1 ? "" : "s"},{" "}
              {p.summary.manual} manual
              {p.summary.unknown > 0
                ? `, ${p.summary.unknown} not checked`
                : ""}
            </td>
            <td className="tile-note">{packDelivery(p)}</td>
            <td>
              <a
                className={buttonVariants({ variant: "outline", size: "sm" })}
                href={packDownloadURL(p.id)}
                title={`SHA-256 ${p.sha256}`}
              >
                Download PDF
              </a>{" "}
              <span className="tile-note">{formatBytes(p.size_bytes)}</span>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

type Draft = ReportScheduleInput & { recipientsText: string; enabled: boolean };

const emptyDraft = (): Draft => ({
  name: "",
  framework_ids: [],
  cadence: "monthly",
  delivery: "download",
  recipients: [],
  recipientsText: "",
  enabled: true,
});

function Schedules({
  state,
  frameworks,
  names,
  cadences,
  mailConfigured,
  canEdit,
}: {
  state: {
    data: ReportSchedule[] | undefined;
    error: string | undefined;
    reload: () => void;
  };
  frameworks: { id: string; name: string; authority: string }[];
  names: Map<string, string>;
  cadences: ReportCadence[];
  mailConfigured: boolean;
  canEdit: boolean;
}) {
  // undefined: no form open; "" a new schedule; otherwise the id edited.
  const [editing, setEditing] = useState<string | undefined>();
  const [draft, setDraft] = useState<Draft>(emptyDraft());
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<
    { tone: "success" | "error"; text: string } | undefined
  >();

  const input: ReportScheduleInput = {
    name: draft.name.trim(),
    framework_ids: draft.framework_ids,
    cadence: draft.cadence,
    delivery: draft.delivery,
    recipients: parseRecipients(draft.recipientsText),
  };
  const problem = scheduleProblem(input);

  const open = (s?: ReportSchedule) => {
    setMessage(undefined);
    if (!s) {
      setDraft({
        ...emptyDraft(),
        delivery: mailConfigured ? "email" : "download",
      });
      setEditing("");
      return;
    }
    setDraft({
      ...s,
      recipientsText: s.recipients.join(", "),
    });
    setEditing(s.id);
  };

  const save = async () => {
    if (problem || editing === undefined) return;
    setBusy(true);
    setMessage(undefined);
    try {
      if (editing === "") await api.createReportSchedule(input);
      else
        await api.updateReportSchedule(editing, {
          ...input,
          enabled: draft.enabled,
        });
      setEditing(undefined);
      setMessage({ tone: "success", text: "Schedule saved." });
      state.reload();
    } catch (err) {
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not save",
      });
    } finally {
      setBusy(false);
    }
  };

  const remove = async (s: ReportSchedule) => {
    setMessage(undefined);
    try {
      await api.deleteReportSchedule(s.id);
      setMessage({ tone: "success", text: `Deleted “${s.name}”.` });
      state.reload();
    } catch (err) {
      setMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not delete",
      });
    }
  };

  const list = state.data ?? [];

  return (
    <div className="card" style={{ marginBottom: 20 }}>
      <h2 className="card-title">Scheduled reports</h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        A schedule produces one pack per framework each week, month or quarter,
        covering the period just ended, and emails it to the recipients or keeps
        it here for download.
      </p>
      {!mailConfigured ? (
        <Notice tone="warning">
          This deployment has no mail relay configured, so packs cannot be
          emailed. Scheduled packs are saved here for download instead.
        </Notice>
      ) : null}
      {state.error ? <Notice>{state.error}</Notice> : null}
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}

      {list.length === 0 && state.data ? (
        <EmptyState>No schedules.</EmptyState>
      ) : null}
      {list.length > 0 ? (
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Frameworks</th>
              <th>Cadence</th>
              <th>Delivery</th>
              <th>Next run</th>
              <th>Last run</th>
              {canEdit ? <th /> : null}
            </tr>
          </thead>
          <tbody>
            {list.map((s) => (
              <tr key={s.id}>
                <td>
                  {s.name}
                  {!s.enabled ? (
                    <span className="tile-note"> (paused)</span>
                  ) : null}
                </td>
                <td className="tile-note">
                  {s.framework_ids.map((id) => names.get(id) ?? id).join(", ")}
                </td>
                <td>{CADENCE_LABEL[s.cadence] ?? s.cadence}</td>
                <td className="tile-note">
                  {s.delivery === "email"
                    ? `Email to ${s.recipients.join(", ")}`
                    : "Saved for download"}
                </td>
                <td title={absoluteTime(s.next_run_at)}>
                  {s.enabled ? absoluteTime(s.next_run_at) : "—"}
                </td>
                <td>
                  {s.last_run_at ? relativeTime(s.last_run_at) : "never"}
                  {s.last_error ? (
                    <div className="tile-note" style={{ margin: 0 }}>
                      {s.last_error}
                    </div>
                  ) : null}
                </td>
                {canEdit ? (
                  <td style={{ whiteSpace: "nowrap" }}>
                    <button
                      className={buttonVariants({ variant: "outline", size: "sm" })}
                      onClick={() => open(s)}
                    >
                      Edit
                    </button>{" "}
                    <ConfirmButton
                      className={buttonVariants({ variant: "outline", size: "sm" })}
                      label="Delete"
                      armedLabel="Delete schedule"
                      danger
                      onConfirm={() => remove(s)}
                    />
                  </td>
                ) : null}
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}

      {canEdit && editing === undefined ? (
        <p>
          <button className={buttonVariants({ variant: "outline", size: "sm" })} onClick={() => open()}>
            New schedule
          </button>
        </p>
      ) : null}

      {canEdit && editing !== undefined ? (
        <div
          className="card"
          style={{ marginTop: 12, background: "var(--wash)" }}
        >
          <h3 style={{ marginTop: 0 }}>
            {editing === "" ? "New schedule" : "Edit schedule"}
          </h3>
          <div className="field">
            <label htmlFor="schedule-name">Name</label>
            <Input
              id="schedule-name"
              maxLength={120}
              value={draft.name}
              placeholder="Quarterly RBI and CERT-In"
              onChange={(e) => setDraft({ ...draft, name: e.target.value })}
            />
          </div>
          <FrameworkChoice
            frameworks={frameworks}
            chosen={draft.framework_ids}
            idPrefix="sched"
            onToggle={(id, on) =>
              setDraft({
                ...draft,
                framework_ids: on
                  ? [...draft.framework_ids, id]
                  : draft.framework_ids.filter((x) => x !== id),
              })
            }
          />
          <p style={{ display: "flex", gap: 16, flexWrap: "wrap" }}>
            <label>
              Cadence{" "}
              <select
                value={draft.cadence}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    cadence: e.target.value as ReportCadence,
                  })
                }
              >
                {cadences.map((c) => (
                  <option key={c} value={c}>
                    {CADENCE_LABEL[c] ?? c}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Delivery{" "}
              <select
                value={draft.delivery}
                onChange={(e) =>
                  setDraft({
                    ...draft,
                    delivery: e.target.value as "email" | "download",
                  })
                }
              >
                <option value="email" disabled={!mailConfigured}>
                  Email the PDFs
                </option>
                <option value="download">Save for download only</option>
              </select>
            </label>
          </p>
          <div className="field">
            <label htmlFor="schedule-recipients">
              Recipients{" "}
              {draft.delivery === "email" ? "" : "(optional, not emailed)"}
            </label>
            <Input
              id="schedule-recipients"
              value={draft.recipientsText}
              placeholder="ciso@bank.example, auditor@firm.example"
              onChange={(e) =>
                setDraft({ ...draft, recipientsText: e.target.value })
              }
            />
          </div>
          {editing !== "" ? (
            <Switch
              checked={draft.enabled}
              onChange={(on) => setDraft({ ...draft, enabled: on })}
              label="Enabled"
            />
          ) : null}
          {problem ? (
            <p className="tile-note" style={{ margin: "8px 0 0" }}>
              {problem}
            </p>
          ) : null}
          <p style={{ display: "flex", gap: 8, marginBottom: 0 }}>
            <button
              className={buttonVariants({ variant: "outline", size: "sm" })}
              onClick={save}
              disabled={busy || problem !== undefined}
            >
              {busy ? "Saving…" : "Save schedule"}
            </button>
            <button
              className={buttonVariants({ variant: "outline", size: "sm" })}
              onClick={() => setEditing(undefined)}
              disabled={busy}
            >
              Cancel
            </button>
          </p>
        </div>
      ) : null}
    </div>
  );
}

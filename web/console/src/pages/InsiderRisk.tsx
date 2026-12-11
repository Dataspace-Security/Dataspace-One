import { useEffect, useId, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { ApiError } from "../lib/api";
import {
  insiderApi,
  RULE_23_NOTICE,
  type Anomaly,
  type ChainIncident,
  type ChainStep,
  type RepeatOffender,
  type TimelineEntry,
} from "../lib/dlpFollowUp";
import { Notice, PageHead, Segmented } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

/**
 * Insider-risk indicators (PRD 4 and 5): repeat offenders, unusual activity
 * against each person's own baseline, and timelines.
 *
 * Rule 23 is the first thing on every view here: these are indicators for a
 * person to review. Nothing on these pages blocks, disciplines or reports
 * anyone, and there is no button that does. A reviewer can only record that
 * they looked (reviewed or dismissed). Risk changes what the product does to
 * a person only through a policy condition an administrator wrote.
 */

export function Rule23Notice({ text }: { text?: string }) {
  return (
    <div role="note" data-testid="rule-23">
      <Notice tone="info">{text || RULE_23_NOTICE}</Notice>
    </div>
  );
}

const fmtNumber = (n: number) =>
  Number.isInteger(n) ? String(n) : n.toFixed(1);

export function InsiderRisk({
  onUnauthenticated,
  canReview,
  isAdmin,
  embedded = false,
}: {
  onUnauthenticated?: () => void;
  canReview: boolean;
  isAdmin: boolean;
  /** Shown as a view of All activity: its header is the page's own. */
  embedded?: boolean;
}) {
  const ids = useId();
  const [status, setStatus] = useState<"open" | "reviewed" | "dismissed">(
    "open",
  );
  const [people, setPeople] = useState<RepeatOffender[]>([]);
  const [win, setWin] = useState<{ days: number; threshold: number }>();
  const [anomalies, setAnomalies] = useState<Anomaly[]>([]);
  const [notice, setNotice] = useState<string>();
  const [error, setError] = useState<string>();
  const [notes, setNotes] = useState<Record<string, string>>({});

  const fail = (err: unknown) => {
    if (err instanceof ApiError && err.status === 401) onUnauthenticated?.();
    setError(err instanceof Error ? err.message : "Could not load");
  };

  const load = () => {
    insiderApi
      .repeatOffenders()
      .then((r) => {
        setPeople(r.people);
        setWin({ days: r.window_days, threshold: r.threshold });
        setNotice(r.notice);
      })
      .catch(fail);
    insiderApi
      .anomalies(status)
      .then((r) => setAnomalies(r.anomalies))
      .catch(fail);
  };

  useEffect(
    load, // eslint-disable-line react-hooks/exhaustive-deps
    [status],
  );

  const review = async (id: string, to: "reviewed" | "dismissed") => {
    try {
      await insiderApi.review(id, to, notes[id] ?? "");
      load();
    } catch (err) {
      fail(err);
    }
  };

  const detect = async () => {
    try {
      const r = await insiderApi.detect();
      setError(undefined);
      setNotice(`${r.new} new indicator(s) to review. ${RULE_23_NOTICE}`);
      load();
    } catch (err) {
      fail(err);
    }
  };

  return (
    <div className="grid gap-5">
      {embedded ? (
        isAdmin ? (
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-sm text-foreground-secondary">
              Patterns across a person's incidents and activity, for a person to
              review.
            </p>
            <Button variant="outline" onClick={() => void detect()}>
              Check today's activity now
            </Button>
          </div>
        ) : null
      ) : (
        <PageHead
          title="Insider risk"
          subtitle="Patterns across a person's incidents and activity, for a person to review."
          actions={
            isAdmin ? (
              <Button variant="outline" onClick={() => void detect()}>
                Check today's activity now
              </Button>
            ) : null
          }
        />
      )}
      <Rule23Notice text={notice} />
      {error ? <Notice>{error}</Notice> : null}

      <section
        aria-labelledby={`${ids}-repeat`}
        className="rounded-lg border border-border bg-card p-4"
      >
        <h2 id={`${ids}-repeat`} className="text-base font-semibold">
          Repeat incidents
        </h2>
        <p className="mt-1 text-sm text-foreground-secondary">
          People with {win?.threshold ?? 3} or more incidents in the last{" "}
          {win?.days ?? 30} days, not counting incidents closed as false
          positives.
        </p>
        {people.length === 0 ? (
          <p className="mt-2 text-sm">Nobody is over the threshold.</p>
        ) : (
          <table className="mt-2 w-full text-sm">
            <thead>
              <tr>
                <th scope="col" className="text-start font-medium">
                  Person
                </th>
                <th scope="col" className="text-end font-medium">
                  Incidents
                </th>
                <th scope="col" className="text-start font-medium">
                  Channels
                </th>
                <th scope="col" className="text-start font-medium">
                  <span className="sr-only">Timeline</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {people.map((p) => (
                <tr key={p.latest_incident_id}>
                  <th scope="row" className="text-start font-normal">
                    {p.user_ref}
                  </th>
                  <td className="text-end tabular-nums">{p.incidents}</td>
                  <td>{p.channels.join(", ")}</td>
                  <td>
                    <Link
                      className="underline"
                      to={`/timeline?incident=${encodeURIComponent(p.latest_incident_id)}`}
                    >
                      Timeline<span className="sr-only"> for {p.user_ref}</span>
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section
        aria-labelledby={`${ids}-anomalies`}
        className="rounded-lg border border-border bg-card p-4"
      >
        <h2 id={`${ids}-anomalies`} className="text-base font-semibold">
          Unusual activity
        </h2>
        <p className="mt-1 text-sm text-foreground-secondary">
          Bulk copying, USB volume, printing and downloads well above the
          person's own 14-day usual.
        </p>
        <div className="mt-2">
          <Segmented
            label="Show"
            value={status}
            onChange={setStatus}
            options={[
              { value: "open", label: "To review" },
              { value: "reviewed", label: "Reviewed" },
              { value: "dismissed", label: "Dismissed" },
            ]}
          />
        </div>
        {anomalies.length === 0 ? (
          <p className="mt-2 text-sm">Nothing here.</p>
        ) : (
          <ul className="mt-2 grid gap-2">
            {anomalies.map((a) => (
              <li
                key={a.id}
                className="rounded-md border border-border p-3 text-sm"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <b>{a.title || a.detector}</b>
                  <span>{a.user_ref}</span>
                  <time
                    className="ms-auto text-foreground-secondary"
                    dateTime={a.day}
                  >
                    {new Date(a.day).toLocaleDateString()}
                  </time>
                </div>
                <p className="mt-1">
                  {fmtNumber(a.observed)} {a.unit} that day against a usual{" "}
                  {fmtNumber(a.baseline)} a day for this person.
                </p>
                {a.review_note ? (
                  <p className="mt-1">Reviewer's note: {a.review_note}</p>
                ) : null}
                <div className="mt-2 flex flex-wrap items-end gap-2">
                  <Link
                    className="underline"
                    to={`/timeline?anomaly=${encodeURIComponent(a.id)}`}
                  >
                    Open the person's timeline
                  </Link>
                  {a.status === "open" && canReview ? (
                    <>
                      <span className="grid gap-1">
                        <label
                          htmlFor={`${ids}-n-${a.id}`}
                          className="font-medium"
                        >
                          Note (optional)
                        </label>
                        <Input
                          id={`${ids}-n-${a.id}`}
                          value={notes[a.id] ?? ""}
                          onChange={(e) =>
                            setNotes({ ...notes, [a.id]: e.target.value })
                          }
                        />
                      </span>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => void review(a.id, "reviewed")}
                      >
                        Mark reviewed
                      </Button>
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => void review(a.id, "dismissed")}
                      >
                        Dismiss
                      </Button>
                    </>
                  ) : null}
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

function TimelineList({ entries }: { entries: TimelineEntry[] }) {
  if (entries.length === 0)
    return <p className="text-sm">Nothing recorded in this period.</p>;
  return (
    <ol className="grid gap-2" aria-label="Timeline, newest first">
      {entries.map((e) => (
        <li
          key={`${e.kind}-${e.id}`}
          className="rounded-md border border-border p-3 text-sm"
        >
          <div className="flex flex-wrap items-center gap-2">
            <b className="capitalize">
              {e.kind === "anomaly" ? "Indicator" : e.kind}
            </b>
            {e.channel ? <span>{e.channel}</span> : null}
            {e.detector ? <span>{e.detector}</span> : null}
            {e.operation ? (
              <span className="text-foreground-secondary">{e.operation}</span>
            ) : null}
            {e.verdict ? (
              <span className="text-foreground-secondary">{e.verdict}</span>
            ) : null}
            <time className="ms-auto text-foreground-secondary" dateTime={e.at}>
              {new Date(e.at).toLocaleString()}
            </time>
          </div>
          {e.object_path ? (
            <p className="mt-1 break-all">{e.object_path}</p>
          ) : null}
          {e.hostname || e.user_ref ? (
            <p className="text-foreground-secondary">
              {[e.user_ref, e.hostname].filter(Boolean).join(" on ")}
            </p>
          ) : null}
          {e.kind === "incident" ? (
            <Link
              className="underline"
              to={`/incidents/${encodeURIComponent(e.id)}`}
            >
              Open the incident
            </Link>
          ) : null}
        </li>
      ))}
    </ol>
  );
}

/** Timeline: one person's (from an incident or an indicator) or one file's
 *  (by content hash, or from an incident). */
export function Timeline({
  onUnauthenticated,
}: {
  onUnauthenticated?: () => void;
}) {
  const q = new URLSearchParams(useLocation().search);
  const incident = q.get("incident") ?? "";
  const anomaly = q.get("anomaly") ?? "";
  const sha256 = q.get("sha256") ?? "";
  const mode = sha256 || q.get("file") === "1" ? "file" : "person";
  const [title, setTitle] = useState("");
  const [entries, setEntries] = useState<TimelineEntry[]>();
  const [notice, setNotice] = useState<string>();
  const [error, setError] = useState<string>();
  // A timeline is always of someone or something: with nothing named there
  // is nothing to ask the server for.
  const named =
    mode === "file" ? !!(sha256 || incident) : !!(incident || anomaly);

  useEffect(() => {
    if (!named) return;
    const done = (t: string, e: TimelineEntry[], n: string) => {
      setTitle(t);
      setEntries(e);
      setNotice(n);
    };
    const fail = (err: unknown) => {
      if (err instanceof ApiError && err.status === 401) onUnauthenticated?.();
      setError(
        err instanceof Error ? err.message : "Could not load the timeline",
      );
    };
    if (mode === "file") {
      insiderApi
        .fileTimeline(sha256 ? { sha256 } : { incident })
        .then((r) =>
          done(
            `File ${r.sha256.slice(0, 12)}… across ${r.channels} channel(s)`,
            r.entries,
            r.notice,
          ),
        )
        .catch(fail);
    } else {
      insiderApi
        .personTimeline(incident ? { incident } : { anomaly })
        .then((r) =>
          done(
            `${r.user_ref}, last ${r.days} days${r.repeat_offender ? " (repeat incidents)" : ""}`,
            r.entries,
            r.notice,
          ),
        )
        .catch(fail);
    }
  }, [named, mode, incident, anomaly, sha256, onUnauthenticated]);

  if (!named) {
    return (
      <div className="grid gap-4">
        <PageHead
          title={mode === "file" ? "File timeline" : "Person timeline"}
        />
        <p
          className="text-sm text-foreground-secondary"
          data-testid="timeline-pick"
        >
          Pick what to follow first. Open an{" "}
          <Link className="underline" to="/incidents">
            incident
          </Link>{" "}
          and choose Person timeline or File timeline, or open a person from an
          indicator under{" "}
          <Link className="underline" to="/activity?view=people">
            People &amp; risk
          </Link>
          .
        </p>
      </div>
    );
  }

  return (
    <div className="grid gap-4">
      <PageHead
        title={mode === "file" ? "File timeline" : "Person timeline"}
        subtitle={title}
      />
      <Rule23Notice text={notice} />
      {error ? <Notice>{error}</Notice> : null}
      {entries ? <TimelineList entries={entries} /> : null}
    </div>
  );
}

/** IncidentChain is the cross-channel chain card on an incident: the same
 *  person's or the same file's incidents across channels in the window, and
 *  the file's own steps (downloaded, copied to USB, printed ...). */
export function IncidentChain({ incidentId }: { incidentId: string }) {
  const ids = useId();
  const [chain, setChain] = useState<{
    incidents: ChainIncident[];
    steps: ChainStep[];
    cross_channel: boolean;
    window_hours: number;
    notice: string;
  }>();

  useEffect(() => {
    insiderApi
      .chain(incidentId)
      .then(setChain)
      .catch(() => setChain(undefined));
  }, [incidentId]);

  if (!chain || (chain.incidents.length < 2 && chain.steps.length < 2))
    return null;
  return (
    <section
      aria-labelledby={`${ids}-chain`}
      className="rounded-lg border border-border bg-card p-4"
      data-testid="incident-chain"
    >
      <h2 id={`${ids}-chain`} className="text-base font-semibold">
        {chain.cross_channel ? "Across channels" : "Related activity"}
      </h2>
      <p className="mt-1 text-sm text-foreground-secondary">
        The same person or the same file within {chain.window_hours} hours.
      </p>
      {chain.steps.length > 1 ? (
        <ol
          className="mt-2 flex flex-wrap items-center gap-2 text-sm"
          aria-label="The file's path, in order"
        >
          {chain.steps.map((s, i) => (
            <li key={s.event_id} className="flex items-center gap-2">
              {i > 0 ? <span aria-hidden="true">→</span> : null}
              <span className="rounded-md border border-border px-2 py-1">
                <b>{s.channel}</b>{" "}
                <span className="text-foreground-secondary">{s.operation}</span>
                <span className="sr-only">
                  {" "}
                  at {new Date(s.occurred_at).toLocaleString()}
                </span>
              </span>
            </li>
          ))}
        </ol>
      ) : null}
      {chain.incidents.length > 1 ? (
        <ul className="mt-3 grid gap-1 text-sm">
          {chain.incidents.map((c) => (
            <li key={c.id}>
              <Link
                className="underline"
                to={`/incidents/${encodeURIComponent(c.id)}`}
              >
                {c.number ? `INC-${c.number}` : "Incident"}
              </Link>{" "}
              {c.channel} · risk {c.risk_score} ·{" "}
              {new Date(c.first_seen).toLocaleString()}
              {c.same_file ? " · same file" : ""}
              {c.same_person ? " · same person" : ""}
            </li>
          ))}
        </ul>
      ) : null}
      <p className="mt-3 text-xs text-foreground-secondary">{chain.notice}</p>
      <div className="mt-2 flex gap-3 text-sm">
        <Link
          className="underline"
          to={`/timeline?incident=${encodeURIComponent(incidentId)}`}
        >
          Person timeline
        </Link>
        <Link
          className="underline"
          to={`/timeline?incident=${encodeURIComponent(incidentId)}&file=1`}
        >
          File timeline
        </Link>
      </div>
    </section>
  );
}

import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { motion } from "motion/react";
import {
  api,
  type PrivilegedUsers as PrivilegedUsersSettings,
  type SessionInfo,
  type WorkingHours as WorkingHoursSettings,
} from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ErrorState } from "../components/ErrorState";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

const TITLE = "Risk scoring";
const DESCRIPTION =
  "What the risk score checks besides the policy, and how long an open incident has. A change applies to events scored from then on. An incident already open keeps the time it was given.";

const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

const minutesToClock = (minutes: number) =>
  `${String(Math.floor(minutes / 60)).padStart(2, "0")}:${String(minutes % 60).padStart(2, "0")}`;

const clockToMinutes = (clock: string) => {
  const parts = clock.split(":").map(Number);
  return (parts[0] ?? 0) * 60 + (parts[1] ?? 0);
};

/** "09:00–19:00, Mon/Tue/Wed/Thu/Fri, Asia/Kolkata": the stored working
 *  week in one line (Compliance's summary reads it too). */
export function workingWeek(data: WorkingHoursSettings): string {
  return `${minutesToClock(data.start_minute)}–${minutesToClock(data.end_minute)}, ${WEEKDAYS.filter((_, bit) => data.days & (1 << bit)).join("/")}, ${data.timezone}`;
}

/**
 * Settings › Risk scoring: the two tenant inputs the risk scorer reads
 * (`internal/server/risk/score.go`). Every other factor -- the policy's
 * severity, what matched, the destination, how many events an incident
 * holds -- is fixed in the product and shown on each event's score.
 *
 * SEG-1: these used to sit on Compliance, which is about evidence, not
 * scoring; they are edited here only, and Compliance links here. Readable
 * by every role, as the API is: they explain a number an analyst or an
 * auditor already reads. Changing them is an owner's or administrator's,
 * and is audited on the server.
 */
export function RiskScoring({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const workingHours = useAsync(() => api.workingHours(), [], {
    onUnauthenticated,
  });
  const privilegedUsers = useAsync(() => api.privilegedUsers(), [], {
    onUnauthenticated,
  });
  const incidentSLA = useAsync(() => api.incidentSLA(), [], {
    onUnauthenticated,
  });
  const canEdit = session.role === "owner" || session.role === "admin";
  const stagger = useStaggerContainer();

  const card = (
    state: {
      data?: unknown;
      error?: string;
      loading: boolean;
      reload: () => void;
    },
    what: string,
    body: React.ReactNode,
  ) =>
    state.error && !state.data ? (
      <div className="rounded-lg border border-border bg-card shadow-sm">
        <ErrorState
          what={what}
          hint={state.error}
          onRetry={state.reload}
          retrying={state.loading}
        />
      </div>
    ) : !state.data ? (
      <BlockSkeleton rows={4} label={`Loading ${what}`} />
    ) : (
      body
    );

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader title={TITLE} description={DESCRIPTION} />
      </motion.div>
      <motion.div
        variants={StaggerChildVariants}
        className="grid grid-cols-[minmax(0,1fr)] items-start gap-4 lg:grid-cols-2"
      >
        {card(
          workingHours,
          "working hours",
          <WorkingHoursCard
            data={workingHours.data}
            canEdit={canEdit}
            onSaved={workingHours.reload}
          />,
        )}
        {card(
          privilegedUsers,
          "privileged users",
          <PrivilegedUsersCard
            data={privilegedUsers.data}
            canEdit={canEdit}
            onSaved={privilegedUsers.reload}
          />,
        )}
      </motion.div>
      <motion.div variants={StaggerChildVariants}>
        {card(
          incidentSLA,
          "response hours",
          <IncidentSLACard
            data={incidentSLA.data}
            canEdit={canEdit}
            onSaved={incidentSLA.reload}
          />,
        )}
      </motion.div>
    </motion.div>
  );
}

/* --- Working hours --------------------------------------------------------- */

/**
 * What the risk scorer's off-hours factor is evaluated against
 * (`internal/server/risk/score.go`'s `Input.OffHours`, computed from this in
 * `internal/server/ingest/hours.go`). A restricted file going to a USB stick
 * at 03:00 on a Sunday is not the same event as the identical copy at 11:00
 * on a Tuesday, and this is the one place a tenant tells the scorer which is
 * which.
 */
export function WorkingHoursCard({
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

  // Reset the form whenever the server's answer changes: show what is
  // actually stored, not what was typed.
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
    <section className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
      <div className="border-b border-border px-5 py-3.5">
        <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
          Working hours
        </h3>
        <p className="text-[13px] text-foreground-secondary">
          Risk scoring weighs a restricted action outside this window more
          heavily than the same action during it — a copy to a USB stick at
          03:00 on a Sunday is not the same event as the identical one at 11:00
          on a Tuesday. Every tenant starts on the shipped default (09:00–19:00,
          Monday–Friday, India time) until this is changed.
        </p>
      </div>
      <div className="flex flex-col gap-4 p-5">
        {canEdit ? (
          <>
            <div className="flex flex-wrap items-end gap-4">
              <div>
                <label
                  htmlFor="wh-start"
                  className="mb-1.5 block text-[13px] font-medium text-foreground"
                >
                  Start
                </label>
                <Input
                  id="wh-start"
                  type="time"
                  value={draft.start}
                  onChange={(e) =>
                    setDraft({ ...draft, start: e.target.value })
                  }
                />
              </div>
              <div>
                <label
                  htmlFor="wh-end"
                  className="mb-1.5 block text-[13px] font-medium text-foreground"
                >
                  End
                </label>
                <Input
                  id="wh-end"
                  type="time"
                  value={draft.end}
                  onChange={(e) => setDraft({ ...draft, end: e.target.value })}
                />
              </div>
              <div>
                <label
                  htmlFor="wh-tz"
                  className="mb-1.5 block text-[13px] font-medium text-foreground"
                >
                  Timezone
                </label>
                <Input
                  id="wh-tz"
                  placeholder="Asia/Kolkata"
                  value={draft.timezone}
                  onChange={(e) =>
                    setDraft({ ...draft, timezone: e.target.value })
                  }
                  className="w-40"
                />
              </div>
            </div>

            <div className="flex flex-wrap gap-3">
              {WEEKDAYS.map((label, bit) => {
                const on = (draft.days & (1 << bit)) !== 0;
                return (
                  <label
                    key={label}
                    className="flex cursor-default items-center gap-1.5 text-[13px] text-foreground select-none"
                  >
                    <input
                      type="checkbox"
                      checked={on}
                      onChange={() => toggleDay(bit)}
                    />
                    {label}
                  </label>
                );
              })}
            </div>

            <div>
              <Button
                variant="outline"
                intent="neutral"
                size="sm"
                onClick={save}
                // A week with no day ticked is refused by the server: it
                // would score every event as off-hours.
                disabled={saving || !changed || draft.days === 0}
                title={
                  draft.days === 0
                    ? "Choose at least one working day"
                    : undefined
                }
              >
                {saving ? "Saving…" : "Save"}
              </Button>
            </div>
          </>
        ) : (
          <p className="text-[13px] text-foreground-secondary">
            {workingWeek(data)}. Changing this requires an admin role.
          </p>
        )}

        {note ? (
          <Notice tone={/^Saved/.test(note) ? "success" : undefined}>
            {note}
          </Notice>
        ) : null}
      </div>
    </section>
  );
}

/* --- Privileged users ------------------------------------------------------ */

/**
 * What the risk scorer's privileged-actor factor is evaluated against
 * (`internal/server/risk/score.go`'s `Input.PrivilegedUser`, matched in
 * `internal/server/ingest/privileged.go`). A factor declared since the
 * scorer was written and never reachable before this shipped, because
 * nothing told the server which actor held elevated rights for a given
 * tenant.
 */
export function PrivilegedUsersCard({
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
  // WorkingHoursCard's form does: show what is actually stored, not what was
  // typed.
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
    <section className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
      <div className="border-b border-border px-5 py-3.5">
        <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
          Privileged users
        </h3>
        <p className="text-[13px] text-foreground-secondary">
          Risk scoring adds points when the actor on an event matches one of
          these identifiers — an executive, an administrator, anyone whose
          ordinary access already carries more risk if misused. Enter the exact
          form an endpoint reports (check an event&rsquo;s actor on the{" "}
          <Link
            to="/events"
            className="font-medium text-foreground hover:underline"
          >
            Events
          </Link>{" "}
          page) — an email address, an OS username, and a domain-qualified name
          count as different identifiers, not variations of one.
        </p>
      </div>
      <div className="flex flex-col gap-4 p-5">
        {canEdit ? (
          <>
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-60 flex-1">
                <label
                  htmlFor="pu-entry"
                  className="mb-1.5 block text-[13px] font-medium text-foreground"
                >
                  Add an identifier
                </label>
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
              <Button
                variant="outline"
                size="sm"
                onClick={addEntry}
                disabled={!entry.trim()}
              >
                Add
              </Button>
            </div>

            {draft.length > 0 ? (
              <ul className="m-0 flex list-none flex-wrap gap-2 p-0">
                {draft.map((id) => (
                  <li
                    key={id}
                    className="flex items-center gap-1.5 rounded-md border border-border bg-background px-2.5 py-1 text-[13px]"
                  >
                    {id}
                    <button
                      type="button"
                      aria-label={`Remove ${id}`}
                      onClick={() => removeEntry(id)}
                      className="text-foreground-secondary hover:text-foreground"
                    >
                      ×
                    </button>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-[13px] text-foreground-secondary">
                No privileged users configured. Every event scores as an
                ordinary actor.
              </p>
            )}

            <div>
              <Button
                variant="outline"
                intent="neutral"
                size="sm"
                onClick={save}
                disabled={saving || !changed}
              >
                {saving ? "Saving…" : "Save"}
              </Button>
            </div>
          </>
        ) : (
          <p className="text-[13px] text-foreground-secondary">
            {data.identifiers.length === 0
              ? "No privileged users configured."
              : `${data.identifiers.length} identifier${data.identifiers.length === 1 ? "" : "s"} configured.`}{" "}
            Changing this requires an admin role.
          </p>
        )}

        {note ? (
          <Notice tone={/^Saved/.test(note) ? "success" : undefined}>
            {note}
          </Notice>
        ) : null}
      </div>
    </section>
  );
}

/** Whole hours in 1..720, matching slahours.Clean on the server. */
function parseResponseHours(raw: string): number | undefined {
  if (!/^\d+$/.test(raw.trim())) return undefined;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 720) return undefined;
  return n;
}

function IncidentSLACard({
  data,
  canEdit,
  onSaved,
}: {
  data:
    | {
        high_hours: number;
        medium_hours: number;
        low_hours: number;
        custom: boolean;
      }
    | undefined;
  canEdit: boolean;
  onSaved: () => void;
}) {
  const [high, setHigh] = useState("");
  const [medium, setMedium] = useState("");
  const [low, setLow] = useState("");
  const [saving, setSaving] = useState(false);
  const [note, setNote] = useState<string | undefined>();

  useEffect(() => {
    if (!data) return;
    setHigh(String(data.high_hours));
    setMedium(String(data.medium_hours));
    setLow(String(data.low_hours));
  }, [data]);

  if (!data) return null;

  const highN = parseResponseHours(high);
  const mediumN = parseResponseHours(medium);
  const lowN = parseResponseHours(low);
  const valid =
    highN !== undefined && mediumN !== undefined && lowN !== undefined;
  const changed =
    highN !== data.high_hours ||
    mediumN !== data.medium_hours ||
    lowN !== data.low_hours;

  const save = async () => {
    if (highN === undefined || mediumN === undefined || lowN === undefined) {
      setNote("Each window is a whole number of hours between 1 and 720.");
      return;
    }
    setSaving(true);
    setNote(undefined);
    try {
      await api.setIncidentSLA({
        high_hours: highN,
        medium_hours: mediumN,
        low_hours: lowN,
      });
      setNote(
        "Saved. An incident opened from now on uses these hours. One already open keeps its time.",
      );
      onSaved();
    } catch (err) {
      setNote(err instanceof Error ? err.message : "The hours were not saved.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
      <div className="border-b border-border px-5 py-3.5">
        <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
          Response hours
        </h3>
        <p className="text-[13px] text-foreground-secondary">
          How long an open incident has before it is overdue. High, medium, and
          low are separate. A severity that is neither high nor low uses the
          medium hours. This is not a support contract.
          {data.custom
            ? ""
            : " These are the defaults, because this workspace has not set its own."}
        </p>
      </div>
      <div className="flex flex-col gap-4 p-5">
        {canEdit ? (
          <>
            <div className="flex flex-wrap items-end gap-4">
              <div>
                <label
                  htmlFor="sla-high"
                  className="mb-1.5 block text-[13px] font-medium text-foreground"
                >
                  High
                </label>
                <Input
                  id="sla-high"
                  inputMode="numeric"
                  value={high}
                  onChange={(e) => setHigh(e.target.value)}
                  className="w-28"
                />
              </div>
              <div>
                <label
                  htmlFor="sla-medium"
                  className="mb-1.5 block text-[13px] font-medium text-foreground"
                >
                  Medium
                </label>
                <Input
                  id="sla-medium"
                  inputMode="numeric"
                  value={medium}
                  onChange={(e) => setMedium(e.target.value)}
                  className="w-28"
                />
              </div>
              <div>
                <label
                  htmlFor="sla-low"
                  className="mb-1.5 block text-[13px] font-medium text-foreground"
                >
                  Low
                </label>
                <Input
                  id="sla-low"
                  inputMode="numeric"
                  value={low}
                  onChange={(e) => setLow(e.target.value)}
                  className="w-28"
                />
              </div>
            </div>
            <div>
              <Button
                type="button"
                variant="outline"
                intent="neutral"
                size="sm"
                disabled={saving || !valid || !changed}
                title={
                  !valid
                    ? "Each window is a whole number of hours between 1 and 720"
                    : undefined
                }
                onClick={() => void save()}
              >
                {saving ? "Saving…" : "Save"}
              </Button>
            </div>
          </>
        ) : (
          <p className="text-[13px] text-foreground-secondary">
            {data.high_hours} / {data.medium_hours} / {data.low_hours} hours.
            Changing this requires an admin role.
          </p>
        )}
        {note ? (
          <Notice tone={/^Saved/.test(note) ? "success" : undefined}>
            {note}
          </Notice>
        ) : null}
      </div>
    </section>
  );
}

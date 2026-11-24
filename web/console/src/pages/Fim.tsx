import { useState } from "react";
import { Link } from "react-router-dom";
import type { SessionInfo } from "../lib/api";
import {
  fimDaySentence,
  fimKindLabel,
  fullySuppressed,
  itOpsApi,
  suppressedLabel,
  type FimDay,
  type FimGroup,
} from "../lib/itOps";
import { absoluteTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  EmptyState,
  Loading,
  LoadError,
  PageHead,
  Segmented,
} from "../components/ui";

/**
 * File integrity: a quiet, daily view of changes to the system files every
 * device watches -- hosts, sudoers, cron, services, start-up items -- once
 * the owner switches it on.
 *
 * One line per file per day, however many times it changed, and changes made
 * by a package manager's run or by the agent's own update are counted but
 * folded away. A day with nothing to look at says so.
 */
export function Fim({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [days, setDays] = useState<"7" | "30">("7");
  const res = useAsync(() => itOpsApi.fimSummary(Number(days)), [days], {
    refreshMs: 300_000,
    onUnauthenticated,
  });
  const head = (
    <PageHead
      title="File integrity"
      subtitle="Changes to the system files devices watch, one line per file per day. Changes made by package or agent updates are folded away."
      actions={
        <Segmented
          value={days}
          onChange={setDays}
          options={[
            { value: "7", label: "7 days" },
            { value: "30", label: "30 days" },
          ]}
          label="Period"
        />
      }
    />
  );

  if (res.loading && !res.data) return <Loading />;
  if (res.error && !res.data)
    return (
      <>
        {head}
        <LoadError message={res.error} onRetry={res.reload} />
      </>
    );
  const d = res.data;
  if (!d) return null;
  if (d.forbidden)
    return (
      <>
        {head}
        <EmptyState>You need the fim.view permission to see this.</EmptyState>
      </>
    );
  if (!d.capability_enabled)
    return (
      <>
        {head}
        <EmptyState>
          File integrity monitoring is off for this workspace.{" "}
          {session.role === "owner" ? (
            <>
              Switch it on under{" "}
              <Link to="/settings/security">Security controls</Link>.
            </>
          ) : (
            "The owner can switch it on under Settings, Security controls."
          )}
        </EmptyState>
      </>
    );

  return (
    <>
      {head}
      {res.error ? (
        <LoadError message={res.error} onRetry={res.reload} stale />
      ) : null}
      {d.days.length === 0 ? (
        <EmptyState>No watched file has changed in this period.</EmptyState>
      ) : (
        d.days.map((day) => <DayBlock key={day.day} day={day} />)
      )}
    </>
  );
}

function DayBlock({ day }: { day: FimDay }) {
  const [showHidden, setShowHidden] = useState(false);
  const visible = day.groups.filter((g) => !fullySuppressed(g));
  const hidden = day.groups.filter(fullySuppressed);
  return (
    <section className="card" aria-label={`Changes on ${day.day}`}>
      <h2 className="card-title">{day.day}</h2>
      <p className="tile-note" style={{ marginTop: 0 }}>
        {fimDaySentence(day)}
      </p>
      {visible.length > 0 ? <GroupTable groups={visible} /> : null}
      {hidden.length > 0 ? (
        <>
          <button
            type="button"
            className="linklike"
            onClick={() => setShowHidden((v) => !v)}
            aria-expanded={showHidden}
          >
            {showHidden
              ? "Hide changes made by updates"
              : `Show ${hidden.length} file${hidden.length === 1 ? "" : "s"} changed only by updates`}
          </button>
          {showHidden ? <GroupTable groups={hidden} /> : null}
        </>
      ) : null}
    </section>
  );
}

function GroupTable({ groups }: { groups: FimGroup[] }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>File</th>
            <th>Device</th>
            <th>What</th>
            <th>Times</th>
            <th>Last</th>
          </tr>
        </thead>
        <tbody>
          {groups.map((g) => (
            <tr key={`${g.device_id}|${g.path}|${g.kind}`}>
              <td>
                <span className="path mono" title={g.path}>
                  {g.path}
                </span>{" "}
                <span className="muted">{g.category}</span>
              </td>
              <td>{g.hostname || g.device_id.slice(0, 12)}</td>
              <td>{fimKindLabel(g.kind)}</td>
              <td>
                ×{g.count}
                {g.suppressed_count > 0
                  ? ` (${g.suppressed_count} by ${suppressedLabel(g.suppressed)})`
                  : ""}
              </td>
              <td title={absoluteTime(g.last_at)}>
                {new Date(g.last_at).toLocaleTimeString()}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

import { absoluteTime, relativeTime } from "../lib/format";

export interface Checkin {
  seen_at: string;
  agent_version: string;
  bundle_version: number;
}

/** A stretch of consecutive check-ins on the same agent and policy. */
export interface CheckinRun {
  agent: string;
  policy: number;
  /** The newest and oldest check-in in the stretch. */
  newest: string;
  oldest: string;
  count: number;
}

/**
 * checkinRuns folds a device's check-ins (newest first, as the server sends
 * them) into stretches on the same agent version and policy: hourly rows that
 * all say the same thing become one, and each new row is a change.
 */
export function checkinRuns(checkins: Checkin[]): CheckinRun[] {
  const runs: CheckinRun[] = [];
  for (const c of checkins) {
    const agent = c.agent_version || "unknown";
    const last = runs[runs.length - 1];
    if (last && last.agent === agent && last.policy === c.bundle_version) {
      last.oldest = c.seen_at;
      last.count++;
      continue;
    }
    runs.push({
      agent,
      policy: c.bundle_version,
      newest: c.seen_at,
      oldest: c.seen_at,
      count: 1,
    });
  }
  return runs;
}

/**
 * The device's recent check-ins, under its name: one line saying what it runs
 * and since when, and the changes behind a "Check-in history" toggle, rather
 * than every hourly check-in spelled out in the page header.
 */
export function CheckinHistory({ checkins }: { checkins: Checkin[] }) {
  const runs = checkinRuns(checkins);
  const now = runs[0];
  if (!now) return null;
  return (
    <div className="mt-2 text-xs text-foreground-secondary">
      <p className="m-0">
        Agent {now.agent} · policy {now.policy}
        {runs.length > 1 ? (
          <>
            {" since "}
            <time dateTime={now.oldest} title={absoluteTime(now.oldest)}>
              {relativeTime(now.oldest)}
            </time>
          </>
        ) : null}
      </p>
      {runs.length > 1 ? (
        <details className="mt-1">
          <summary className="cursor-pointer select-none text-primary">
            Check-in history ({runs.length} changes)
          </summary>
          <table className="mt-1 border-collapse text-xs">
            <thead>
              <tr className="text-left text-muted-foreground">
                <th className="py-0.5 pr-4 font-medium">From</th>
                <th className="py-0.5 pr-4 font-medium">To</th>
                <th className="py-0.5 pr-4 font-medium">Agent</th>
                <th className="py-0.5 pr-4 font-medium">Policy</th>
                <th className="py-0.5 font-medium">Check-ins</th>
              </tr>
            </thead>
            <tbody>
              {runs.map((r) => (
                <tr key={r.newest}>
                  <td className="py-0.5 pr-4">
                    <time dateTime={r.oldest} title={absoluteTime(r.oldest)}>
                      {relativeTime(r.oldest)}
                    </time>
                  </td>
                  <td className="py-0.5 pr-4">
                    <time dateTime={r.newest} title={absoluteTime(r.newest)}>
                      {relativeTime(r.newest)}
                    </time>
                  </td>
                  <td className="py-0.5 pr-4 font-mono">{r.agent}</td>
                  <td className="py-0.5 pr-4">{r.policy}</td>
                  <td className="py-0.5">{r.count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      ) : null}
    </div>
  );
}

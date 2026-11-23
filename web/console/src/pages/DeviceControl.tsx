import { Link } from "react-router-dom";
import { Notice, PageHead } from "../components/ui";
import {
  OSES,
  deviceControlRows,
  deviceLevel,
  type DeviceLevel,
} from "../lib/enforcement";

/**
 * What the agent can do to each kind of device and channel today, per
 * operating system. Shown instead of rules the agent could not carry out:
 * a USB "Block" switch that only records on Windows would promise what the
 * product does not do. The rows come from lib/enforcement.ts, the same
 * table the policy editor's notes read, and change there when the Windows
 * and macOS enforcement components ship (roadmap phase 5).
 */
const LEVEL: Record<DeviceLevel, { label: string; tone: string }> = {
  block: { label: "Can block", tone: "good" },
  record: { label: "Records only", tone: "warning" },
  none: { label: "Not yet", tone: "neutral" },
};

export function DeviceControl() {
  return (
    <>
      <PageHead
        title="Device control"
        subtitle="What DSS ONE can stop, and what it can only record, on each operating system today."
      />
      <Notice tone="info">
        USB, print and clipboard rules are written as ordinary policies with the
        matching channel. Where a system can only record, a Block policy is
        recorded as "would have blocked" and nobody is stopped. Start in
        Simulate on the <Link to="/policies">Policies</Link> page.
      </Notice>
      <div className="table-wrap">
        <table>
          <caption className="sr-only">
            Enforcement by channel and operating system
          </caption>
          <thead>
            <tr>
              <th scope="col">Channel</th>
              <th scope="col">Windows</th>
              <th scope="col">macOS</th>
              <th scope="col">Linux</th>
              <th scope="col">Notes</th>
            </tr>
          </thead>
          <tbody>
            {deviceControlRows().map((r) => (
              <tr key={r.channel}>
                <th scope="row">{r.what}</th>
                {OSES.map((os) => {
                  const l = deviceLevel(r[os]);
                  return (
                    <td key={os}>
                      <span className="badge" data-tone={LEVEL[l].tone}>
                        {LEVEL[l].label}
                      </span>
                    </td>
                  );
                })}
                <td className="muted">{r.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="tile-note">
        macOS: the agent is not yet available. Windows blocking for USB, print
        and file copy arrives with the signed driver; until then those channels
        are recorded, never silently skipped.
      </p>
    </>
  );
}

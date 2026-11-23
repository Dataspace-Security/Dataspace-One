import { Link } from "react-router-dom";
import { Notice, PageHead } from "../components/ui";

type Level = "block" | "record" | "none";

interface Row {
  what: string;
  windows: Level;
  macos: Level;
  linux: Level;
  note: string;
}

/**
 * What the agent can do to each kind of device and channel today, per
 * operating system. Shown instead of rules the agent could not carry out:
 * a USB "Block" switch that only records on Windows would promise what the
 * product does not do. The rows change when the Windows and macOS
 * enforcement components ship (roadmap phase 5).
 */
const ROWS: readonly Row[] = [
  {
    what: "Copy to USB storage",
    windows: "record",
    macos: "none",
    linux: "block",
    note: "Linux blocks through the kernel's own file-access hook. Windows records the copy; blocking needs the signed file-system driver.",
  },
  {
    what: "Print",
    windows: "record",
    macos: "none",
    linux: "none",
    note: "Windows records each print job with the matched data types.",
  },
  {
    what: "Clipboard",
    windows: "record",
    macos: "none",
    linux: "none",
    note: "Pasting into a web page is covered by the browser extension on every system.",
  },
  {
    what: "Upload or paste in the browser, AI assistants",
    windows: "block",
    macos: "block",
    linux: "block",
    note: "Through the DSS ONE browser extension: block, warn, ask for a reason, or redact.",
  },
  {
    what: "Save or copy a file on the device",
    windows: "record",
    macos: "none",
    linux: "block",
    note: "Files in the watched folders are scanned when written.",
  },
];

const LEVEL: Record<Level, { label: string; tone: string }> = {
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
            {ROWS.map((r) => (
              <tr key={r.what}>
                <th scope="row">{r.what}</th>
                {([r.windows, r.macos, r.linux] as const).map((l, i) => (
                  <td key={i}>
                    <span className="badge" data-tone={LEVEL[l].tone}>
                      {LEVEL[l].label}
                    </span>
                  </td>
                ))}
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

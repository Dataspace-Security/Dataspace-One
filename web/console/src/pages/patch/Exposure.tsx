import { useState } from "react";
import { Link } from "react-router-dom";
import { Input } from "@/components/ui/input";
import {
  daysPastDeadline,
  exposureRows,
  patchLiveApi,
  type PatchUpdate,
} from "../../lib/patchLive";

/**
 * Packages a device still misses, ordered by known-exploited status, then
 * imported CVSS, then severity, then days past the install deadline.
 * A blank CVSS or EPSS means no score file named that CVE. This server does
 * not call NVD or FIRST.
 */
export function ExposurePanel({
  rows,
  isAdmin,
  onUnauthenticated,
  onImported,
}: {
  rows: readonly PatchUpdate[];
  isAdmin: boolean;
  onUnauthenticated: () => void;
  onImported: () => void;
}) {
  const now = new Date();
  const shown = exposureRows(rows, now);
  const [note, setNote] = useState<string | undefined>();
  const [err, setErr] = useState<string | undefined>();

  const upload = async (file: File) => {
    setNote(undefined);
    setErr(undefined);
    try {
      const imp = await patchLiveApi.importCVEScores(file);
      setNote(
        `Imported ${imp.entries} score${imp.entries === 1 ? "" : "s"}${imp.skipped ? `, ${imp.skipped} skipped` : ""}.`,
      );
      onImported();
    } catch (e) {
      if (e instanceof Error && /unauthor/i.test(e.message))
        onUnauthenticated();
      setErr(
        e instanceof Error ? e.message : "The score file was not imported",
      );
    }
  };

  return (
    <div className="flex min-w-0 flex-col gap-3">
      <p
        className="text-sm text-muted-foreground"
        title="Scores are whatever an imported file recorded. A blank cell is a CVE with no imported score, not a score of zero."
      >
        Known-exploited fixes come first, then the highest imported CVSS. People
        ranked by incident risk stay on the Overview. Incidents past their SLA
        stay on the Incidents queue.{" "}
        <Link to="/" className="underline">
          Overview
        </Link>
        {" · "}
        <Link to="/incidents" className="underline">
          Incidents
        </Link>
      </p>
      {isAdmin ? (
        <label
          className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground"
          title="JSON file of CVE scores. The server stores the file. It does not fetch NVD or FIRST."
        >
          <span>Import CVSS / EPSS file</span>
          <Input
            type="file"
            accept="application/json,.json"
            className="max-w-xs text-xs"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) void upload(file);
              e.target.value = "";
            }}
          />
        </label>
      ) : null}
      {note ? <p className="text-sm">{note}</p> : null}
      {err ? <p className="text-sm text-destructive">{err}</p> : null}
      {shown.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          No device is missing an approved patch.
        </p>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-border">
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-muted-foreground">
              <tr>
                <th className="px-3 py-2 font-medium">Package</th>
                <th
                  className="px-3 py-2 font-medium"
                  title="Vendor severity, not a CVSS score."
                >
                  Severity
                </th>
                <th
                  className="px-3 py-2 font-medium"
                  title="Highest imported CVSS among this package's CVEs. Blank means no score was imported."
                >
                  CVSS
                </th>
                <th
                  className="px-3 py-2 font-medium"
                  title="EPSS of that same CVE. Blank means no score was imported."
                >
                  EPSS
                </th>
                <th className="px-3 py-2 font-medium">Missing</th>
                <th className="px-3 py-2 font-medium">Past deadline</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((r) => {
                const late = daysPastDeadline(r.deadline, now);
                return (
                  <tr key={r.package_id} className="border-t border-border">
                    <td className="px-3 py-2">
                      <div>{r.title}</div>
                      <div className="text-xs text-muted-foreground">
                        {r.kev.length
                          ? "Known exploited"
                          : r.cves.slice(0, 2).join(", ") || r.kb}
                      </div>
                    </td>
                    <td className="px-3 py-2">{r.severity || "—"}</td>
                    <td
                      className="px-3 py-2"
                      title={
                        r.cvss_version
                          ? `CVSS ${r.cvss_version}`
                          : "No imported CVSS"
                      }
                    >
                      {r.cvss === undefined ? "—" : r.cvss.toFixed(1)}
                    </td>
                    <td className="px-3 py-2">
                      {r.epss === undefined ? "—" : r.epss.toFixed(2)}
                    </td>
                    <td className="px-3 py-2">{r.missing}</td>
                    <td className="px-3 py-2">
                      {late > 0 ? `${late} d` : r.deadline ? "In window" : "—"}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

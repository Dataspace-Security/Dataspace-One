import { useState } from "react";
import { api, ApiError } from "../lib/api";
import { relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { EmptyState, Loading, Notice } from "../components/ui";
import { Button } from "@/components/ui/button";

/**
 * One catalogue line: product, version, CVE, and an optional title,
 * separated by |. The version is the exact string the agent must have read.
 */
function parseLines(
  text: string,
): { product: string; version: string; cve: string; title: string }[] {
  const out: {
    product: string;
    version: string;
    cve: string;
    title: string;
  }[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const [product, version, cve, ...rest] = line.split("|");
    out.push({
      product: (product ?? "").trim(),
      version: (version ?? "").trim(),
      cve: (cve ?? "").trim(),
      title: rest.join("|").trim(),
    });
  }
  return out;
}

export function Vulnerabilities({
  canImport,
  onUnauthenticated,
}: {
  canImport: boolean;
  onUnauthenticated: () => void;
}) {
  const catalogue = useAsync(() => api.vulnCatalogue(), [], {
    onUnauthenticated,
  });
  const findings = useAsync(() => api.vulnFindings(), [], {
    onUnauthenticated,
  });
  const [source, setSource] = useState("");
  const [lines, setLines] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const meta = catalogue.data;
  const rows = findings.data?.findings ?? [];

  const submit = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await api.importVulnCatalogue({
        source: source.trim(),
        records: parseLines(lines),
      });
      setLines("");
      catalogue.reload();
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "The catalogue was not imported.",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Vulnerabilities"
        description="The agent matches software it read on that machine to this signed catalogue. It does not scan the network and it does not call NVD. A CVE on the imported CISA KEV list is marked known exploited. Without that list, exploited is unknown, not zero."
      />
      {catalogue.loading ? <Loading /> : null}
      {meta && meta.record_count > 0 ? (
        <p className="text-sm text-muted-foreground">
          Source {meta.source}. Imported {relativeTime(meta.imported_at)}.{" "}
          {meta.record_count} records.
        </p>
      ) : catalogue.loading ? null : (
        <EmptyState>
          No catalogue has been imported. Until one is, the agent has nothing to
          match and reports no findings.
        </EmptyState>
      )}
      {findings.data && !findings.data.kev_imported ? (
        <p className="text-sm text-muted-foreground">
          No CISA KEV list has been imported, so none of these findings can be
          called known exploited.
        </p>
      ) : null}
      {rows.length > 0 ? (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-muted-foreground">
              <th className="py-2 pr-3 font-medium">Device</th>
              <th className="py-2 pr-3 font-medium">Product</th>
              <th className="py-2 pr-3 font-medium">Version read</th>
              <th className="py-2 pr-3 font-medium">CVE</th>
              <th className="py-2 font-medium">Title</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((f) => (
              <tr
                key={`${f.device_id}-${f.cve}-${f.product}-${f.version}`}
                className="border-t"
              >
                <td className="py-2 pr-3">{f.hostname}</td>
                <td className="py-2 pr-3">{f.product}</td>
                <td className="py-2 pr-3">{f.version}</td>
                <td className="py-2 pr-3">
                  {f.cve}
                  {f.known_exploited ? " · Known exploited" : ""}
                </td>
                <td className="py-2">{f.title}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
      {canImport ? (
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
        >
          <h2 className="text-base font-medium">Import a catalogue</h2>
          <p className="text-sm text-muted-foreground">
            One record a line: product | version | CVE | title. The version is
            the exact string the agent must have read. This import does not
            contact NVD.
          </p>
          <input
            className="h-9 w-full rounded-md border bg-transparent px-3 text-sm"
            placeholder="Source, for example the file name"
            value={source}
            onChange={(e) => setSource(e.target.value)}
          />
          <textarea
            className="min-h-32 w-full rounded-md border bg-transparent p-3 font-mono text-sm"
            placeholder={"openssl | 3.0.2 | CVE-2024-0001 | openssl"}
            value={lines}
            onChange={(e) => setLines(e.target.value)}
          />
          {error ? <Notice tone="error">{error}</Notice> : null}
          <Button type="submit" disabled={busy || source.trim() === ""}>
            Import
          </Button>
        </form>
      ) : null}
    </div>
  );
}

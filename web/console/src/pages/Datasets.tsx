import { useState } from "react";
import { api, type DatasetSummary, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  EmptyState,
  Loading,
  Notice,
  PageHead,
  ConfirmButton,
} from "../components/ui";
import { PlanNotice } from "../components/PlanNotice";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";

/**
 * Exact-match datasets.
 *
 * The page a privacy reviewer will ask to see, so it says plainly what happens
 * to the file: it is read, hashed, and dropped. Nothing here offers to download
 * a dataset back, because there is nothing to download — the server holds a
 * Bloom filter and a row count.
 */
export function Datasets({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const datasets = useAsync(() => api.datasets(), [], { onUnauthenticated });
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

  const isAdmin = session.role === "owner" || session.role === "admin";

  const upload = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    // Captured before the await: React 19 nulls currentTarget once the handler
    // yields, and reading it afterwards throws on a request that succeeded.
    const form = event.currentTarget;
    const data = new FormData(form);
    const name = String(data.get("name") ?? "").trim();
    const file = data.get("file");

    if (!(file instanceof File) || file.size === 0) {
      setError("Choose a CSV file to index.");
      return;
    }

    setBusy(true);
    setError(undefined);
    setResult(undefined);
    try {
      // Streamed as the request body rather than read into a string here: the
      // browser should not hold the customer list in memory any longer than the
      // server does.
      const summary = await api.uploadDataset(name, file);
      setResult(
        `Indexed ${summary.indexed.toLocaleString()} of ${summary.rows.toLocaleString()} rows ` +
          `across ${summary.fields.length} columns (${Math.round(summary.size_bytes / 1024)} KB index).` +
          (summary.skipped > 0
            ? ` ${summary.skipped.toLocaleString()} rows contributed nothing — check the delimiter.`
            : "") +
          (summary.linked
            ? " A match needs two values from the same customer."
            : " Too large to link its columns: this dataset matches any two of its values on a line. Upload fewer columns to match by customer."),
      );
      form.reset();
      datasets.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not index the file");
    } finally {
      setBusy(false);
    }
  };

  const remove = async (name: string) => {
    setError(undefined);
    try {
      await api.deleteDataset(name);
      datasets.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  const rows = datasets.data ?? [];

  return (
    <>
      <PageHead
        title="Your records"
        subtitle="Exact data matching: detect your own records, not anything shaped like a record."
      />
      <PlanNotice feature="edm" />

      {error ? <Notice>{error}</Notice> : null}
      {result ? <Notice tone="success">{result}</Notice> : null}

      <div className="card" style={{ marginBottom: 20 }}>
        <h2 className="card-title">What happens to the file</h2>
        <p className="tile-note" style={{ marginTop: -6 }}>
          The CSV is read a row at a time, hashed into a filter, and discarded.
          It is never written to disk, never stored, and never logged — what is
          kept is a filter, a row count, and your column names. There is
          therefore nothing to download back, and a leaked database backup
          contains none of it.
        </p>
        <p className="tile-note">
          A file matches when two values from the same customer appear on the
          same line: a name and that person&apos;s PAN, not one customer&apos;s
          name beside another&apos;s. One value on its own is a city or a common
          surname, so it never matches alone. A dataset too wide or too large to
          link its columns is marked below; it matches any two of its values on
          a line, so index the identifying columns.
        </p>

        {isAdmin ? (
          <form className="inline-form" onSubmit={upload}>
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="dataset-name">Name</label>
              <Input
                id="dataset-name"
                name="name"
                placeholder="customers"
                pattern="[a-z0-9][a-z0-9_\-]{1,62}"
                title="Lowercase letters, digits, hyphen or underscore"
                required
              />
            </div>
            <div className="field" style={{ margin: 0, flex: 1 }}>
              <label htmlFor="dataset-file">CSV, with a header row</label>
              <Input
                id="dataset-file"
                name="file"
                type="file"
                accept=".csv,text/csv"
                required
              />
            </div>
            <button
              className={buttonVariants({ variant: "default" })}
              type="submit"
              disabled={busy}
            >
              {busy ? "Indexing…" : "Index"}
            </button>
          </form>
        ) : (
          <p className="tile-note attention">
            Uploading a dataset requires an admin role.
          </p>
        )}
      </div>

      {datasets.loading && !datasets.data ? (
        <Loading />
      ) : datasets.error ? (
        <Notice>{datasets.error}</Notice>
      ) : (
        <div className="table-wrap">
          {rows.length === 0 ? (
            <EmptyState>
              No datasets indexed. Policies can still match on detectors; exact
              matching adds "and it is one of ours".
            </EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Columns</th>
                  <th className="num">Records</th>
                  <th>Matching</th>
                  <th className="num">Index size</th>
                  <th>Updated</th>
                  {isAdmin ? <th /> : null}
                </tr>
              </thead>
              <tbody>
                {rows.map((d: DatasetSummary) => (
                  <tr key={d.id}>
                    <td>
                      <code>{d.name}</code>
                    </td>
                    <td className="muted">{d.fields.join(", ")}</td>
                    <td className="num">{d.records.toLocaleString()}</td>
                    <td
                      className="muted"
                      title={
                        d.linked
                          ? "A line matches only when two of its values come from one customer's row."
                          : "Uploaded before same-customer matching, or too large to link: any two of its values on a line match. Re-upload to link it."
                      }
                    >
                      {d.linked ? "same customer" : "any two values"}
                    </td>
                    <td className="num">
                      {Math.round(d.size_bytes / 1024).toLocaleString()} KB
                    </td>
                    <td className="muted" title={absoluteTime(d.updated_at)}>
                      {relativeTime(d.updated_at)}
                    </td>
                    {isAdmin ? (
                      <td>
                        <ConfirmButton
                          className={buttonVariants({ variant: "destructive", size: "sm" })}
                          label="Delete"
                          onConfirm={() => remove(d.name)}
                        />
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      <p className="tile-note" style={{ marginTop: 16 }}>
        Re-uploading under the same name replaces the index. That is deliberate:
        a dataset mirrors a system of record you re-export, and keeping the
        previous filter would mean keeping a record of who was a customer
        yesterday.
      </p>
    </>
  );
}

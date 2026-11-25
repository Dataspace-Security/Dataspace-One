import { useState } from "react";
import { api, type FingerprintSummary, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  EmptyState,
  Loading,
  Notice,
  PageHead,
  ConfirmButton,
} from "../components/ui";

/**
 * Document fingerprints.
 *
 * Datasets.tsx's own page, for the other exact-content match: recognising a
 * specific document -- or an excerpt of one -- by its own content rather
 * than anything shaped like a regulated identifier. The same privacy claim
 * applies and is stated the same way: the document is read, shingled into a
 * filter, and discarded. There is nothing here to download back.
 */
export function Fingerprints({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const fingerprints = useAsync(() => api.fingerprints(), [], {
    onUnauthenticated,
  });
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

  const isAdmin = session.role === "owner" || session.role === "admin";

  const upload = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    // Captured before the await: React 19 nulls currentTarget once the
    // handler yields, and reading it afterwards throws on a request that
    // succeeded.
    const form = event.currentTarget;
    const data = new FormData(form);
    const name = String(data.get("name") ?? "").trim();
    const file = data.get("file");

    if (!(file instanceof File) || file.size === 0) {
      setError("Choose a document to fingerprint.");
      return;
    }

    setBusy(true);
    setError(undefined);
    setResult(undefined);
    try {
      // Streamed as the request body rather than read into a string here:
      // the browser should not hold the document's text any longer than the
      // server does.
      const summary = await api.uploadFingerprint(name, file);
      setResult(
        `Indexed ${summary.shingles.toLocaleString()} shingles ` +
          `(${Math.round(summary.size_bytes / 1024)} KB index)` +
          (summary.kind
            ? ` from the ${summary.kind.toUpperCase()}'s text`
            : "") +
          "." +
          (summary.truncated
            ? " The document was longer than the 8 MB limit, so only its first part was fingerprinted."
            : ""),
      );
      form.reset();
      fingerprints.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not fingerprint the file",
      );
    } finally {
      setBusy(false);
    }
  };

  const remove = async (name: string) => {
    setError(undefined);
    try {
      await api.deleteFingerprint(name);
      fingerprints.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  const rows = fingerprints.data ?? [];

  return (
    <>
      <PageHead
        title="Your documents"
        subtitle="Document fingerprints: recognise a specific document, or an excerpt of one, by its own content."
      />

      {error ? <Notice>{error}</Notice> : null}
      {result ? <Notice tone="success">{result}</Notice> : null}

      <div className="card" style={{ marginBottom: 20 }}>
        <h2 className="card-title">What happens to the file</h2>
        <p className="tile-note" style={{ marginTop: -6 }}>
          The document is broken into overlapping word shingles, hashed into a
          filter, and discarded. It is never written to disk, never stored, and
          never logged — what is kept is a filter and a shingle count. There is
          therefore nothing to download back, and a leaked database backup
          contains none of it.
        </p>
        <p className="tile-note">
          A file matches when enough of the reference document's own shingles
          are found in it — reformatting, added headers, and surrounding text do
          not defeat the match, and neither does only part of the document being
          present.
        </p>

        {isAdmin ? (
          <form className="inline-form" onSubmit={upload}>
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="fingerprint-name">Name</label>
              <Input
                id="fingerprint-name"
                name="name"
                placeholder="merger-memo"
                pattern="[a-z0-9][a-z0-9_\-]{1,62}"
                title="Lowercase letters, digits, hyphen or underscore"
                required
              />
            </div>
            <div className="field" style={{ margin: 0, flex: 1 }}>
              <label htmlFor="fingerprint-file">
                Reference document (Word, Excel, PowerPoint, PDF, OpenDocument
                or plain text)
              </label>
              <Input
                id="fingerprint-file"
                name="file"
                type="file"
                accept=".txt,.md,.csv,.docx,.xlsx,.pptx,.odt,.ods,.odp,.pdf,text/plain"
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
            Uploading a fingerprint requires an admin role.
          </p>
        )}
      </div>

      {fingerprints.loading && !fingerprints.data ? (
        <Loading />
      ) : fingerprints.error ? (
        <Notice>{fingerprints.error}</Notice>
      ) : (
        <div className="table-wrap">
          {rows.length === 0 ? (
            <EmptyState>
              No documents fingerprinted. Policies can still match on detectors
              and datasets; fingerprinting adds "and it is one of our own
              known-sensitive documents".
            </EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th className="num">Shingles</th>
                  <th className="num">Index size</th>
                  <th>Updated</th>
                  {isAdmin ? <th /> : null}
                </tr>
              </thead>
              <tbody>
                {rows.map((f: FingerprintSummary) => (
                  <tr key={f.id}>
                    <td>
                      <code>{f.name}</code>
                    </td>
                    <td className="num">{f.shingles.toLocaleString()}</td>
                    <td className="num">
                      {Math.round(f.size_bytes / 1024).toLocaleString()} KB
                    </td>
                    <td className="muted" title={absoluteTime(f.updated_at)}>
                      {relativeTime(f.updated_at)}
                    </td>
                    {isAdmin ? (
                      <td>
                        <ConfirmButton
                          className={buttonVariants({ variant: "destructive", size: "sm" })}
                          label="Delete"
                          onConfirm={() => remove(f.name)}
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
        Re-uploading under the same name replaces the fingerprint. A file that
        already matched keeps its label; only later scans stop matching this
        name.
      </p>
    </>
  );
}

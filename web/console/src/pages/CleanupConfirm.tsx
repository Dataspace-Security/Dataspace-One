import { useEffect, useState } from "react";
import { Textarea } from "@/components/ui/textarea";
import { buttonVariants } from "@/components/ui/button";
import {
  cleanupActionLabel,
  integrationsApi,
  tokenFromHash,
  type CleanupOwnerView,
} from "../lib/integrations";

/**
 * The file owner's page, from the link in a clean-up email. Public: the
 * owner usually has no console account. The token is in the URL fragment,
 * which the browser never sends to the server, and is posted back in a
 * request body; the page shows the owner's own file and the kinds of data
 * found in it, and nothing else.
 */
export function CleanupConfirm() {
  const [token] = useState(() => tokenFromHash(window.location.hash));
  const [view, setView] = useState<CleanupOwnerView | undefined>();
  const [error, setError] = useState<string | undefined>(
    token ? undefined : "This page needs the link from your email.",
  );
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!token) return;
    integrationsApi
      .cleanupView(token)
      .then(setView)
      .catch((err: unknown) =>
        setError(
          err instanceof Error ? err.message : "This link is not valid.",
        ),
      );
  }, [token]);

  const [why, setWhy] = useState("");

  // PRD 39: the owner's other two answers.
  const act = async (fn: () => Promise<CleanupOwnerView>) => {
    setBusy(true);
    setError(undefined);
    try {
      setView(await fn());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not send");
    } finally {
      setBusy(false);
    }
  };

  const confirm = async () => {
    setBusy(true);
    setError(undefined);
    try {
      setView(
        await integrationsApi.cleanupConfirm(token, note.trim() || undefined),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not confirm");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="login">
      <div className="card" style={{ maxWidth: 560 }}>
        <h1 className="card-title">A file that needs your attention</h1>
        {error ? <p className="notice notice-error">{error}</p> : null}
        {view ? (
          <>
            <dl>
              <dt>Device</dt>
              <dd>{view.hostname || "—"}</dd>
              <dt>File</dt>
              <dd className="path">{view.path}</dd>
              <dt>What it holds</dt>
              <dd>
                {view.data_types.length > 0
                  ? view.data_types.join(", ")
                  : "sensitive data"}
              </dd>
              <dt>Suggested</dt>
              <dd>{cleanupActionLabel(view.action)}</dd>
            </dl>
            {view.status === "open" ? (
              <>
                <label htmlFor="cleanup-note" className="tile-note">
                  Anything security should know (optional)
                </label>
                <Textarea
                  id="cleanup-note"
                  rows={3}
                  maxLength={1000}
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                />
                <button
                  className={buttonVariants({ variant: "default" })}
                  style={{ marginTop: 12 }}
                  disabled={busy}
                  onClick={() => void confirm()}
                >
                  {busy ? "Confirming…" : "I have dealt with this file"}
                </button>

                <h2
                  className="card-title"
                  style={{ marginTop: 20, fontSize: 16 }}
                >
                  I need to keep it
                </h2>
                <label htmlFor="cleanup-why" className="tile-note">
                  Why you need this file where it is (at least 10 characters;
                  your security team reads this)
                </label>
                <Textarea
                  id="cleanup-why"
                  rows={3}
                  maxLength={1000}
                  value={why}
                  onChange={(e) => setWhy(e.target.value)}
                />
                <button
                  className={buttonVariants({ variant: "outline" })}
                  style={{ marginTop: 12 }}
                  disabled={busy || why.trim().length < 10}
                  onClick={() =>
                    void act(() =>
                      integrationsApi.cleanupKeep(token, why.trim()),
                    )
                  }
                >
                  Keep the file, with this reason
                </button>

                <h2
                  className="card-title"
                  style={{ marginTop: 20, fontSize: 16 }}
                >
                  Secure it for me
                </h2>
                <p className="tile-note">
                  Your security team will move or encrypt it for you. They can
                  put it back for a limited time if you need it.
                </p>
                <button
                  className={buttonVariants({ variant: "outline" })}
                  disabled={busy}
                  onClick={() =>
                    void act(() => integrationsApi.cleanupAskRemediation(token))
                  }
                >
                  Ask the security team to secure it
                </button>
              </>
            ) : (
              <p className="notice notice-success">
                {view.status === "done"
                  ? "Thank you — this is recorded as done."
                  : view.status === "kept"
                    ? "Thank you — your reason is recorded and the file stays where it is."
                    : "Your security team has closed this request."}
              </p>
            )}
          </>
        ) : null}
        <p className="tile-note">
          DSS ONE records policy events, not people. Nothing from inside the
          file is shown here or was sent to you.
        </p>
      </div>
    </main>
  );
}

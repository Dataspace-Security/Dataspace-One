import { useState } from "react";
import { api, ApiError } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";

export function SecretsSettings({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const current = useAsync(() => api.secretSource(), [], { onUnauthenticated });
  const findings = useAsync(() => api.secretFindings(), [], {
    onUnauthenticated,
  });
  const [baseURL, setBaseURL] = useState("");
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();

  const conn = current.data?.connection;
  const names = current.data?.names ?? [];

  const save = async () => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      await api.saveSecretSource({
        base_url: baseURL.trim(),
        token: token.trim(),
      });
      setToken("");
      setNote("Connected. A read has not been run yet.");
      current.reload();
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "The connection was not saved.",
      );
    } finally {
      setBusy(false);
    }
  };

  const read = async () => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      const out = await api.readSecrets();
      setNote(`Read ${out.read} names.`);
      current.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "The read failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Secret names"
        description="Reads the names of secrets. It does not read a secret's value, and it does not rotate one. A detected key in a file is still only a detection."
      />
      {current.data && !current.data.connected ? (
        <p className="text-sm text-muted-foreground">
          No secret-name read is connected.
        </p>
      ) : null}
      {conn ? (
        <p className="text-sm text-muted-foreground">
          Connected at {conn.base_url}. Last read{" "}
          {conn.last_read_at ? conn.last_read_at : "has not run"}.{" "}
          {conn.read_count} names in that read.
          {conn.last_error ? ` Last error: ${conn.last_error}` : ""}
        </p>
      ) : null}
      {canEdit ? (
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          <label className="block text-sm">
            Address
            <input
              className="mt-1 h-9 w-full rounded-md border bg-transparent px-3"
              placeholder="https://vault.example"
              value={baseURL}
              onChange={(e) => setBaseURL(e.target.value)}
            />
          </label>
          <p className="text-sm text-muted-foreground">
            Give the host only. Names are read at /v1/secret-names. The token is
            not shown again after you save.
          </p>
          <label className="block text-sm">
            Read token
            <input
              className="mt-1 h-9 w-full rounded-md border bg-transparent px-3"
              type="password"
              autoComplete="off"
              value={token}
              onChange={(e) => setToken(e.target.value)}
            />
          </label>
          {error ? <Notice tone="error">{error}</Notice> : null}
          {note ? <Notice tone="info">{note}</Notice> : null}
          <div className="flex gap-2">
            <Button type="submit" disabled={busy || token.trim() === ""}>
              Connect
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={busy || !current.data?.connected}
              onClick={() => void read()}
            >
              Read now
            </Button>
          </div>
        </form>
      ) : null}
      {names.length > 0 ? (
        <ul className="text-sm">
          {names.map((name) => (
            <li key={name}>{name}</li>
          ))}
        </ul>
      ) : null}
      <section className="space-y-2">
        <h2 className="text-sm font-medium">Secret-shaped findings</h2>
        <p className="text-sm text-muted-foreground">
          Events whose detector list names a secret-shaped pattern. The matched
          text is not shown. Whether a key is still live is{" "}
          {findings.data?.liveness ?? "unknown"}. Nothing here is rotated.
        </p>
        {findings.error && !findings.data ? (
          <p className="text-sm text-muted-foreground">{findings.error}</p>
        ) : findings.loading && !findings.data ? (
          <p className="text-sm text-muted-foreground">Loading findings…</p>
        ) : (findings.data?.findings ?? []).length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No secret-shaped detector has been recorded on an event.
          </p>
        ) : (
          <ul className="text-sm">
            {findings.data?.findings.map((row) => (
              <li key={row.detector}>
                {row.detector} · {row.events}
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

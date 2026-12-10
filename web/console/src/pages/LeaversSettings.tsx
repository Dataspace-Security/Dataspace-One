import { useState } from "react";
import { api, ApiError } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";

export function LeaversSettings({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const current = useAsync(() => api.hrSource(), [], { onUnauthenticated });
  const [baseURL, setBaseURL] = useState("");
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();

  const conn = current.data?.connection;
  const emails = current.data?.emails ?? [];

  const save = async () => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      await api.saveHRSource({ base_url: baseURL.trim(), token: token.trim() });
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
      const out = await api.readHR();
      setNote(`Read ${out.read} addresses.`);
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
        title="People leaving"
        description="Reads email addresses of people who are leaving. An event whose actor is one of those addresses scores higher. This page does not read role changes or performance plans, and it does not write to a directory."
      />
      {current.data && !current.data.connected ? (
        <p className="text-sm text-muted-foreground">
          No leaving list is connected. Without one, leaving is unknown, not a
          count of zero.
        </p>
      ) : null}
      {conn ? (
        <p className="text-sm text-muted-foreground">
          Connected at {conn.base_url}. Last read{" "}
          {conn.last_read_at ? conn.last_read_at : "has not run"}.{" "}
          {conn.read_count} addresses in that read.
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
              placeholder="https://hr.example"
              value={baseURL}
              onChange={(e) => setBaseURL(e.target.value)}
            />
          </label>
          <p className="text-sm text-muted-foreground">
            Give the host only. Addresses are read at /v1/leavers. The token is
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
      {emails.length > 0 ? (
        <ul className="text-sm">
          {emails.map((email) => (
            <li key={email}>{email}</li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

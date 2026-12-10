import { useState } from "react";
import { api, ApiError } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

export function CloudSettings({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const current = useAsync(() => api.cloudSource(), [], { onUnauthenticated });
  const [kind, setKind] = useState<"database" | "kubernetes">("database");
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
      await api.saveCloudSource({
        kind,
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
      const out = await api.readCloud();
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
        title="Cloud"
        description="Reads names of managed databases or managed Kubernetes clusters. A virtual machine is patched by the agent on that machine. This page does not install a package."
      />
      {current.data && !current.data.connected ? (
        <p className="text-sm text-muted-foreground">
          No cloud API is connected.
        </p>
      ) : null}
      {conn ? (
        <p className="text-sm text-muted-foreground">
          {conn.kind === "kubernetes"
            ? "Managed Kubernetes"
            : "Managed databases"}{" "}
          at {conn.base_url}. Last read{" "}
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
            Source
            <Select
              value={kind}
              onValueChange={(v) =>
                setKind(v as "database" | "kubernetes")
              }
            >
              <SelectTrigger className="mt-1 w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="database">Managed databases</SelectItem>
                <SelectItem value="kubernetes">Managed Kubernetes</SelectItem>
              </SelectContent>
            </Select>
          </label>
          <label className="block text-sm">
            Address
            <input
              className="mt-1 h-9 w-full rounded-md border bg-transparent px-3"
              placeholder="https://cloud.example"
              value={baseURL}
              onChange={(e) => setBaseURL(e.target.value)}
            />
          </label>
          <p className="text-sm text-muted-foreground">
            Give the host only. Databases are read at /v1/managed-databases.
            Clusters are read at /v1/managed-clusters. The token is not shown
            again after you save.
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
    </div>
  );
}

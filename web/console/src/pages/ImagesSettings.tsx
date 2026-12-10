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

export function ImagesSettings({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const current = useAsync(() => api.imageSource(), [], { onUnauthenticated });
  const [kind, setKind] = useState<"registry" | "kubernetes">("registry");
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
      await api.saveImageSource({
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
      const out = await api.readImages();
      setNote(`Read ${out.read} image names.`);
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
        title="Container images"
        description="Reads image names from a registry catalogue or a Kubernetes pod list. This does not SSH, and it does not run anything in the cluster."
      />
      {current.data && !current.data.connected ? (
        <p className="text-sm text-muted-foreground">
          No registry or cluster API is connected.
        </p>
      ) : null}
      {conn ? (
        <p className="text-sm text-muted-foreground">
          {conn.kind === "kubernetes" ? "Kubernetes" : "Registry"} is connected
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
                setKind(v as "registry" | "kubernetes")
              }
            >
              <SelectTrigger className="mt-1 w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="registry">Container registry</SelectItem>
                <SelectItem value="kubernetes">Kubernetes API</SelectItem>
              </SelectContent>
            </Select>
          </label>
          <label className="block text-sm">
            Address
            <input
              className="mt-1 h-9 w-full rounded-md border bg-transparent px-3"
              placeholder="https://registry.example"
              value={baseURL}
              onChange={(e) => setBaseURL(e.target.value)}
            />
          </label>
          <p className="text-sm text-muted-foreground">
            Give the host only. A registry is read at /v2/_catalog. A cluster is
            read at /api/v1/pods. The token is a bearer token for that read and
            is not shown again after you save.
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

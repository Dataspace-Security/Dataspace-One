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

export function MdmSettings({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const current = useAsync(() => api.mdmConnection(), [], {
    onUnauthenticated,
  });
  const [kind, setKind] = useState<"intune" | "jamf">("intune");
  const [baseURL, setBaseURL] = useState("");
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();

  const conn = current.data?.connection;

  const save = async () => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      await api.saveMdm({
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
      const out = await api.readMdm();
      setNote(
        `Read ${out.read} computers. ${out.matched} matched a device here.`,
      );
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
        title="MDM"
        description="Reads posture Intune or Jamf already has. This does not enrol, lock, or wipe a device."
      />
      {current.data && !current.data.connected ? (
        <p className="text-sm text-muted-foreground">MDM is not connected.</p>
      ) : null}
      {conn ? (
        <p className="text-sm text-muted-foreground">
          {conn.kind === "jamf" ? "Jamf" : "Intune"} is connected
          {conn.kind === "jamf" ? ` at ${conn.base_url}` : ""}. Last read{" "}
          {conn.last_read_at ? conn.last_read_at : "has not run"}.{" "}
          {conn.read_count} computers in that read.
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
            MDM
            <Select
              value={kind}
              onValueChange={(v) => setKind(v as "intune" | "jamf")}
            >
              <SelectTrigger className="mt-1 w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="intune">Intune</SelectItem>
                <SelectItem value="jamf">Jamf</SelectItem>
              </SelectContent>
            </Select>
          </label>
          {kind === "jamf" ? (
            <label className="block text-sm">
              Jamf server
              <input
                className="mt-1 h-9 w-full rounded-md border bg-transparent px-3"
                placeholder="https://example.jamfcloud.com"
                value={baseURL}
                onChange={(e) => setBaseURL(e.target.value)}
              />
            </label>
          ) : (
            <p className="text-sm text-muted-foreground">
              Intune is read from Microsoft Graph. The token is a Graph token
              that can list managed devices. It is not stored in the page after
              you save.
            </p>
          )}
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
              Read posture
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={busy || !current.data?.connected}
              onClick={() => {
                void api.disconnectMdm().then(() => current.reload());
              }}
            >
              Disconnect
            </Button>
          </div>
        </form>
      ) : null}
    </div>
  );
}

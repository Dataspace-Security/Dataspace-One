import { useState } from "react";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { api, ApiError } from "../lib/api";
import { isPendingChange } from "../lib/changeApprovals";
import { type AsyncState, useAsync } from "../lib/useAsync";

const connectors = {
  vector: {
    title: "Vector indexes",
    description: "Reads vector index names, not vectors or embedded text.",
    empty: "No vector-index read is connected.",
    host: "https://vectors.example",
    path: "/v1/vector-indexes",
    load: api.vectorSource,
    save: api.saveVectorSource,
    read: api.readVectors,
    disconnect: api.disconnectVectorSource,
  },
  saas: {
    title: "Cloud locations",
    description:
      "Reads drive, site, and channel names, not the files in them. This is not a direct connector for Drive, SharePoint, Salesforce, or Slack.",
    empty: "No cloud-location read is connected.",
    host: "https://saas.example",
    path: "/v1/saas-locations",
    load: api.saasSource,
    save: api.saveSaaSSource,
    read: api.readSaaS,
    disconnect: api.disconnectSaaSSource,
  },
};

export interface NamesConnectorProps {
  canEdit: boolean;
  onUnauthenticated: () => void;
}

type ConnectorData = Awaited<ReturnType<typeof api.vectorSource>>;

function ConnectionStatus({
  state,
  data,
  empty,
}: {
  state: AsyncState<ConnectorData | undefined>;
  data: ConnectorData | undefined;
  empty: string;
}) {
  const conn = data?.connection;
  return (
    <>
      {state.loading ? <p role="status">Loading connection…</p> : null}
      {state.error ? (
        <Notice tone="error">
          {state.error}{" "}
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={state.reload}
          >
            Retry
          </Button>
        </Notice>
      ) : null}
      {data && !data.connected ? (
        <p className="text-sm text-muted-foreground">{empty}</p>
      ) : null}
      {conn ? (
        <p className="text-sm text-muted-foreground">
          Connected at {conn.base_url}. Last read{" "}
          {conn.last_read_at || "has not run"}. {conn.read_count} names in that
          read.
          {conn.last_error ? ` Last error: ${conn.last_error}` : ""}
        </p>
      ) : null}
    </>
  );
}

function DisconnectConfirmation({
  disabled,
  onDisconnect,
}: {
  disabled: boolean;
  onDisconnect: () => void;
}) {
  return (
    <AlertDialog>
      <AlertDialogTrigger asChild>
        <Button type="button" variant="outline" disabled={disabled}>
          Disconnect
        </Button>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Disconnect this source?</AlertDialogTitle>
          <AlertDialogDescription>
            This removes the saved token and the names read from this source.
            You can connect it again later.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction variant="destructive" onClick={onDisconnect}>
            Disconnect source
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

export function NamesConnectorSettings({
  kind,
  canEdit,
  onUnauthenticated,
}: NamesConnectorProps & { kind: keyof typeof connectors }) {
  const connector = connectors[kind];
  const current = useAsync(
    () => (canEdit ? connector.load() : Promise.resolve(undefined)),
    [kind, canEdit],
    { onUnauthenticated },
  );
  const [baseURL, setBaseURL] = useState("");
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{
    tone: "info" | "error";
    text: string;
  }>();
  const [invalidated, setInvalidated] = useState<typeof current.data>();
  const data = current.data !== invalidated ? current.data : undefined;
  const names = data?.names ?? [];

  const run = async (action: "connect" | "read" | "disconnect") => {
    setBusy(true);
    setNotice(undefined);
    try {
      if (action === "read") {
        const out = await connector.read();
        setNotice({ tone: "info", text: `Read ${out.read} names.` });
        current.reload();
        return;
      }
      const out =
        action === "connect"
          ? await connector.save({
              base_url: baseURL.trim(),
              token: token.trim(),
            })
          : await connector.disconnect();
      setToken("");
      if (isPendingChange(out)) {
        setNotice({
          tone: "info",
          text:
            out.message ?? "Waiting for a second Owner or Admin to approve.",
        });
        return;
      }
      // The old names no longer belong to a live connection. Hide them while
      // fetching the new snapshot, including if that refresh fails.
      setInvalidated(current.data);
      if (action === "disconnect") setBaseURL("");
      setNotice({
        tone: "info",
        text:
          action === "disconnect"
            ? "Disconnected. Stored names were removed."
            : "Connected. A read has not been run yet.",
      });
      current.reload();
    } catch (err) {
      if (err instanceof ApiError && err.isUnauthenticated) onUnauthenticated();
      else
        setNotice({
          tone: "error",
          text:
            err instanceof ApiError
              ? err.message
              : "The connector action failed. Try again.",
        });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader title={connector.title} description={connector.description} />
      {canEdit ? (
        <>
          <ConnectionStatus
            state={current}
            data={data}
            empty={connector.empty}
          />
          <form
            className="space-y-3"
            onSubmit={(event) => {
              event.preventDefault();
              if (!busy && baseURL.trim() && token.trim()) void run("connect");
            }}
          >
            <label className="block text-sm">
              Address
              <input
                className="mt-1 h-9 w-full rounded-md border bg-transparent px-3"
                placeholder={connector.host}
                value={baseURL}
                onChange={(event) => setBaseURL(event.target.value)}
              />
            </label>
            <p className="text-sm text-muted-foreground">
              Give the host only. Names are read at {connector.path}, 100 a page
              while the response gives a next cursor, up to 10,000. The token is
              not shown again after you save.
            </p>
            <label className="block text-sm">
              Read token
              <input
                className="mt-1 h-9 w-full rounded-md border bg-transparent px-3"
                type="password"
                autoComplete="off"
                value={token}
                onChange={(event) => setToken(event.target.value)}
              />
            </label>
            {notice ? <Notice tone={notice.tone}>{notice.text}</Notice> : null}
            <div className="flex flex-wrap gap-2">
              <Button
                type="submit"
                disabled={busy || !baseURL.trim() || !token.trim()}
              >
                Connect
              </Button>
              <Button
                type="button"
                variant="outline"
                disabled={busy || !data?.connected}
                onClick={() => void run("read")}
              >
                Read now
              </Button>
              <DisconnectConfirmation
                disabled={busy || !data?.connected}
                onDisconnect={() => void run("disconnect")}
              />
            </div>
          </form>
          {names.length > 0 ? (
            <ul className="text-sm">
              {names.map((name) => (
                <li key={name}>{name}</li>
              ))}
            </ul>
          ) : null}
        </>
      ) : (
        <Notice tone="info">
          Only workspace Owners and Admins can view or manage this connection.
        </Notice>
      )}
    </div>
  );
}

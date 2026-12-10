import { useState } from "react";
import { Link } from "react-router-dom";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import type { SessionInfo } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { platformApi, type IntegrationHealth } from "../lib/platformGaps";

const STATE_LABEL: Record<IntegrationHealth["state"], string> = {
  ok: "Working",
  failing: "Failing",
  idle: "Not run yet",
  disabled: "Off",
};

const when = (t?: string) => (t ? new Date(t).toLocaleString() : "—");

/**
 * Settings › Integrations (PRD 20): every connected integration with its
 * last success and last failure, the OAuth clients scripts and platforms
 * use to get short-lived API tokens, and the event streams that carry
 * events, incidents and the audit log out at least once.
 */
export function IntegrationsHub({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const canEdit = session.role === "owner" || session.role === "admin";
  const health = useAsync(() => platformApi.integrationHealth(), [], {
    onUnauthenticated,
    refreshMs: 60000,
  });
  const clients = useAsync(
    () => (canEdit ? platformApi.oauthClients() : Promise.resolve(undefined)),
    [canEdit],
    {
      onUnauthenticated,
    },
  );
  const streams = useAsync(() => platformApi.streams(), [], {
    onUnauthenticated,
  });
  const [message, setMessage] = useState<{
    tone: "error" | "success";
    text: string;
  }>();
  const [secret, setSecret] = useState<{ label: string; value: string }>();
  const [client, setClient] = useState({ name: "", scopes: [] as string[] });
  const [stream, setStream] = useState({
    name: "",
    kinds: ["event"] as string[],
    mode: "pull" as "pull" | "push",
    push_url: "",
  });

  const run = async (fn: () => Promise<string>) => {
    setMessage(undefined);
    try {
      setMessage({ tone: "success", text: await fn() });
      health.reload();
      clients.reload();
      streams.reload();
    } catch (e) {
      setMessage({
        tone: "error",
        text: e instanceof Error ? e.message : "That did not work",
      });
    }
  };
  const toggle = (list: string[], v: string, on: boolean) =>
    on ? [...list, v] : list.filter((x) => x !== v);
  const rows = health.data?.integrations ?? [];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Integration health"
        description="What is connected, whether it is working, and the ways other systems read from this workspace."
      />
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      {secret ? (
        <Notice tone="warning">
          {secret.label}: <code className="break-all">{secret.value}</code> —
          copy it now; it is not shown again.
        </Notice>
      ) : null}

      <section
        aria-labelledby="health-title"
        className="rounded-lg border border-border bg-card p-5"
      >
        <h2 id="health-title" className="text-[15px] font-semibold">
          Health
        </h2>
        {health.error ? <Notice>{health.error}</Notice> : null}
        {health.data && rows.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            Nothing is connected yet.
          </p>
        ) : null}
        {rows.length > 0 ? (
          <table className="mt-2 w-full text-sm">
            <thead>
              <tr className="text-left">
                <th>Integration</th>
                <th>State</th>
                <th>Last success</th>
                <th>Last failure</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((h, i) => (
                <tr key={`${h.category}-${h.name}-${i}`} className="border-t">
                  <td>
                    <Link to={h.link} className="text-link hover:underline">
                      {h.category}
                    </Link>{" "}
                    <span className="text-muted-foreground">{h.name}</span>
                  </td>
                  <td>{STATE_LABEL[h.state]}</td>
                  <td>{when(h.last_ok_at)}</td>
                  <td title={h.last_error}>
                    {h.last_error
                      ? `${when(h.last_error_at)} — ${h.last_error}`
                      : when(h.last_error_at)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : null}
      </section>

      {canEdit && clients.data ? (
        <section
          aria-labelledby="oauth-title"
          className="rounded-lg border border-border bg-card p-5"
        >
          <h2 id="oauth-title" className="text-[15px] font-semibold">
            OAuth clients
          </h2>
          <p className="mb-2 text-[13px] text-foreground-secondary">
            A client exchanges its id and secret at{" "}
            <code>{clients.data.token_path}</code> (client credentials) for an
            access token that lasts minutes. Scopes mean what they mean on API
            keys.
          </p>
          <ul className="space-y-2 text-sm">
            {clients.data.clients.map((c) => (
              <li
                key={c.id}
                className="flex flex-wrap items-center gap-3 rounded border p-2"
              >
                <span className="font-medium">{c.name}</span>
                <code className="text-xs">{c.client_id}</code>
                <span>{c.scopes.join(", ")}</span>
                {c.revoked_at ? (
                  <span className="text-muted-foreground">revoked</span>
                ) : (
                  <>
                    <span className="text-muted-foreground">
                      {c.live_tokens} live tokens
                    </span>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() =>
                        void run(async () => {
                          const r = await platformApi.rotateOAuthClient(
                            c.id,
                            24,
                          );
                          setSecret({
                            label: `New secret for ${c.name}`,
                            value: r.client_secret,
                          });
                          return "Rotated. The old secret keeps working for 24 hours.";
                        })
                      }
                    >
                      Rotate secret
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() =>
                        void run(async () => {
                          const r = await platformApi.revokeOAuthClient(c.id);
                          return `Revoked; ${r.access_tokens_ended} access tokens ended.`;
                        })
                      }
                    >
                      Revoke
                    </Button>
                  </>
                )}
              </li>
            ))}
          </ul>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Input
              aria-label="Client name"
              placeholder="Name"
              value={client.name}
              onChange={(e) => setClient({ ...client, name: e.target.value })}
              className="w-48"
            />
            {clients.data.scopes.map((sc) => (
              <label
                key={sc}
                className="inline-flex items-center gap-1 text-[13px]"
              >
                <input
                  type="checkbox"
                  checked={client.scopes.includes(sc)}
                  onChange={(e) =>
                    setClient({
                      ...client,
                      scopes: toggle(client.scopes, sc, e.target.checked),
                    })
                  }
                />
                {sc}
              </label>
            ))}
            <Button
              size="sm"
              disabled={!client.name.trim() || client.scopes.length === 0}
              onClick={() =>
                void run(async () => {
                  const r = await platformApi.createOAuthClient({
                    name: client.name.trim(),
                    scopes: client.scopes,
                  });
                  setSecret({
                    label: `Secret for ${r.client.client_id}`,
                    value: r.client_secret,
                  });
                  setClient({ name: "", scopes: [] });
                  return "Client registered.";
                })
              }
            >
              Register client
            </Button>
          </div>
        </section>
      ) : null}

      <section
        aria-labelledby="stream-title"
        className="rounded-lg border border-border bg-card p-5"
      >
        <h2 id="stream-title" className="text-[15px] font-semibold">
          Event streams
        </h2>
        <p className="mb-2 text-[13px] text-foreground-secondary">
          Each stream reads events, incidents or audit entries from its own
          position and gets anything it has not confirmed again, so nothing is
          lost; receivers must tolerate repeats. Kept{" "}
          {streams.data?.retention_days ?? 7} days. Pull with Server-Sent Events
          at <code>/api/v1/stream/consumers/&lt;id&gt;/sse</code>, or have
          batches pushed.
        </p>
        {streams.error ? <Notice>{streams.error}</Notice> : null}
        <ul className="space-y-2 text-sm">
          {(streams.data?.consumers ?? []).map((c) => (
            <li
              key={c.id}
              className="flex flex-wrap items-center gap-3 rounded border p-2"
            >
              <span className="font-medium">{c.name}</span>
              <span>
                {c.mode === "push" ? `pushed to ${c.push_url}` : "pulled"}
              </span>
              <span>{c.kinds.join(", ")}</span>
              <span className="text-muted-foreground">
                {c.delivered} delivered ·{" "}
                {c.pending > 10000 ? "over 10,000" : c.pending} waiting
              </span>
              {c.last_error ? (
                <span className="text-tone-danger-fg">{c.last_error}</span>
              ) : null}
              {canEdit ? (
                <>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() =>
                      void run(
                        async () => (
                          await platformApi.setStreamEnabled(c.id, !c.enabled),
                          c.enabled ? "Paused." : "Resumed."
                        ),
                      )
                    }
                  >
                    {c.enabled ? "Pause" : "Resume"}
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() =>
                      void run(
                        async () => (
                          await platformApi.deleteStream(c.id),
                          "Deleted."
                        ),
                      )
                    }
                  >
                    Delete
                  </Button>
                </>
              ) : null}
            </li>
          ))}
        </ul>
        {canEdit ? (
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Input
              aria-label="Stream name"
              placeholder="name (a-z, 0-9, -)"
              value={stream.name}
              onChange={(e) => setStream({ ...stream, name: e.target.value })}
              className="w-48"
            />
            {["event", "incident", "audit"].map((k) => (
              <label
                key={k}
                className="inline-flex items-center gap-1 text-[13px]"
              >
                <input
                  type="checkbox"
                  checked={stream.kinds.includes(k)}
                  onChange={(e) =>
                    setStream({
                      ...stream,
                      kinds: toggle(stream.kinds, k, e.target.checked),
                    })
                  }
                />
                {k}
              </label>
            ))}
            <Select
              value={stream.mode}
              onValueChange={(v) =>
                setStream({
                  ...stream,
                  mode: v as "pull" | "push",
                })
              }
            >
              <SelectTrigger aria-label="Delivery" size="sm">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="pull">Pulled (SSE or pages)</SelectItem>
                <SelectItem value="push">Pushed to HTTPS</SelectItem>
              </SelectContent>
            </Select>
            {stream.mode === "push" ? (
              <Input
                aria-label="Push address"
                placeholder="https://receiver.example/in"
                value={stream.push_url}
                onChange={(e) =>
                  setStream({ ...stream, push_url: e.target.value })
                }
                className="w-72"
              />
            ) : null}
            <Button
              size="sm"
              disabled={
                !stream.name.trim() ||
                stream.kinds.length === 0 ||
                (stream.mode === "push" &&
                  !stream.push_url.startsWith("https://"))
              }
              onClick={() =>
                void run(async () => {
                  const r = await platformApi.createStream({
                    name: stream.name.trim(),
                    kinds: stream.kinds,
                    mode: stream.mode,
                    ...(stream.mode === "push"
                      ? { push_url: stream.push_url.trim() }
                      : {}),
                  });
                  if (r.signing_secret)
                    setSecret({
                      label: `Signing secret for ${r.consumer.name}`,
                      value: r.signing_secret,
                    });
                  setStream({
                    name: "",
                    kinds: ["event"],
                    mode: "pull",
                    push_url: "",
                  });
                  return "Stream added. It starts from now.";
                })
              }
            >
              Add stream
            </Button>
          </div>
        ) : null}
      </section>
    </div>
  );
}

import { useState } from "react";
import { api, ApiError, type DiscoveryKind } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Notice } from "./ui";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

type Field = {
  key: string;
  label: string;
  list?: boolean;
  bool?: boolean;
  multiline?: boolean;
  placeholder?: string;
};

const KINDS: Record<
  DiscoveryKind,
  { label: string; secret: string; fields: Field[] }
> = {
  entra: {
    label: "Microsoft Entra ID",
    secret: "Client secret",
    fields: [
      { key: "directory_id", label: "Directory (tenant) ID" },
      { key: "client_id", label: "Application (client) ID" },
      {
        key: "sync_groups",
        label: "Also sync groups for policy scoping",
        bool: true,
      },
      { key: "group_prefix", label: "Only groups starting with (optional)" },
    ],
  },
  azure: {
    label: "Azure virtual machines",
    secret: "Client secret",
    fields: [
      { key: "directory_id", label: "Directory (tenant) ID" },
      { key: "client_id", label: "Application (client) ID" },
      {
        key: "subscriptions",
        label: "Subscription IDs (comma-separated)",
        list: true,
      },
    ],
  },
  aws: {
    label: "AWS EC2",
    secret: "Secret access key",
    fields: [
      { key: "access_key_id", label: "Access key ID" },
      {
        key: "regions",
        label: "Regions (comma-separated)",
        list: true,
        placeholder: "ap-south-1",
      },
    ],
  },
  gcp: {
    label: "Google Cloud",
    secret: "Service account JSON key",
    fields: [
      { key: "projects", label: "Project IDs (comma-separated)", list: true },
    ],
  },
  ldap: {
    label: "Active Directory (LDAP)",
    secret: "Bind password",
    fields: [
      {
        key: "ldap_url",
        label: "Server",
        placeholder: "ldaps://dc1.corp.example:636",
      },
      { key: "base_dn", label: "Base DN", placeholder: "DC=corp,DC=example" },
      { key: "bind_dn", label: "Bind DN (read-only account)" },
      {
        key: "start_tls",
        label: "Use StartTLS (required for ldap://)",
        bool: true,
      },
      {
        key: "ca_pem",
        label: "CA certificate, PEM (optional)",
        multiline: true,
      },
      {
        key: "sync_groups",
        label: "Also sync groups for policy scoping",
        bool: true,
      },
      { key: "group_prefix", label: "Only groups starting with (optional)" },
    ],
  },
  sccm: {
    label: "Configuration Manager (SCCM)",
    secret: "Account password",
    fields: [
      {
        key: "sccm_url",
        label: "Administration service",
        placeholder: "https://sms01.corp.example/AdminService",
      },
      {
        key: "sccm_user",
        label: "Read-only account",
        placeholder: "CORP\\svc-dssone",
      },
      {
        key: "ca_pem",
        label: "CA certificate, PEM (optional)",
        multiline: true,
      },
    ],
  },
};

/**
 * PRD 33: directory and cloud accounts the server reads machines from, to
 * find those without the agent. Credentials are sealed on the server and
 * never shown again.
 */
export function DiscoverySourcesCard({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const list = useAsync(() => api.discoverySources(), [], {
    onUnauthenticated,
  });
  const [kind, setKind] = useState<DiscoveryKind>("entra");
  const [values, setValues] = useState<Record<string, string | boolean>>({});
  const [secret, setSecret] = useState("");
  const [error, setError] = useState<string>();
  const [note, setNote] = useState<string>();

  const run = async (
    fn: () => Promise<unknown>,
    done: (out: unknown) => string,
  ) => {
    setError(undefined);
    setNote(undefined);
    try {
      const out = await fn();
      setNote(done(out));
      list.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not work.");
    }
  };

  const config = () => {
    const out: Record<string, unknown> = {};
    for (const f of KINDS[kind].fields) {
      const v = values[f.key];
      if (f.bool) {
        if (v) out[f.key] = true;
      } else if (typeof v === "string" && v.trim()) {
        out[f.key] = f.list
          ? v
              .split(",")
              .map((x) => x.trim())
              .filter(Boolean)
          : v.trim();
      }
    }
    return out;
  };

  const sources = list.data?.sources ?? [];
  return (
    <section className="space-y-2" aria-label="Discovery sources">
      <h2 className="text-base font-semibold">Directory and cloud sources</h2>
      {error && <Notice>{error}</Notice>}
      {note && <Notice tone="success">{note}</Notice>}
      {sources.length > 0 && (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>Source</th>
              <th>Last read</th>
              <th className="text-right">Reads</th>
              <th>Last error</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {sources.map((s) => (
              <tr key={s.kind} className="border-t">
                <td>{KINDS[s.kind]?.label ?? s.kind}</td>
                <td>
                  {s.last_read_at
                    ? new Date(s.last_read_at).toLocaleString()
                    : "never"}
                </td>
                <td className="text-right">{s.read_count}</td>
                <td className="text-tone-danger-fg">{s.last_error}</td>
                <td className="space-x-2 text-right">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() =>
                      void run(
                        () => api.readDiscoverySource(s.kind),
                        (o) => {
                          const r = o as {
                            read: number;
                            new_without_agent: number;
                            groups?: number;
                            group_error?: string;
                          };
                          return (
                            `Read ${r.read} machines, ${r.new_without_agent} new without the agent` +
                            (r.groups ? `, ${r.groups} groups` : "") +
                            (r.group_error
                              ? `. Groups failed: ${r.group_error}`
                              : ".")
                          );
                        },
                      )
                    }
                  >
                    Read now
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => {
                      if (
                        window.confirm(
                          `Disconnect ${KINDS[s.kind]?.label ?? s.kind}?`,
                        )
                      )
                        void run(
                          () => api.deleteDiscoverySource(s.kind),
                          () => "Disconnected.",
                        );
                    }}
                  >
                    Disconnect
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div className="grid gap-2 rounded border p-3 text-sm md:grid-cols-2">
        <label className="flex flex-col gap-1">
          Connect
          <Select
            value={kind}
            onValueChange={(v) => {
              setKind(v as DiscoveryKind);
              setValues({});
            }}
          >
            <SelectTrigger aria-label="Source kind" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {(Object.keys(KINDS) as DiscoveryKind[]).map((k) => (
                <SelectItem key={k} value={k}>
                  {KINDS[k].label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </label>
        {KINDS[kind].fields.map((f) =>
          f.bool ? (
            <label key={f.key} className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={!!values[f.key]}
                onChange={(e) =>
                  setValues({ ...values, [f.key]: e.target.checked })
                }
              />
              {f.label}
            </label>
          ) : (
            <label key={f.key} className="flex flex-col">
              {f.label}
              {f.multiline ? (
                <textarea
                  aria-label={f.label}
                  className="rounded border px-2 py-1 font-mono text-xs"
                  rows={3}
                  value={(values[f.key] as string) ?? ""}
                  onChange={(e) =>
                    setValues({ ...values, [f.key]: e.target.value })
                  }
                />
              ) : (
                <input
                  aria-label={f.label}
                  className="rounded border px-2 py-1"
                  placeholder={f.placeholder}
                  value={(values[f.key] as string) ?? ""}
                  onChange={(e) =>
                    setValues({ ...values, [f.key]: e.target.value })
                  }
                />
              )}
            </label>
          ),
        )}
        <label className="flex flex-col">
          {KINDS[kind].secret}
          {kind === "gcp" ? (
            <textarea
              aria-label="Credential"
              className="rounded border px-2 py-1 font-mono text-xs"
              rows={3}
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
            />
          ) : (
            <input
              aria-label="Credential"
              type="password"
              autoComplete="off"
              className="rounded border px-2 py-1"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
            />
          )}
        </label>
        <div className="md:col-span-2">
          <Button
            size="sm"
            disabled={!secret}
            onClick={() =>
              void run(
                async () => {
                  await api.putDiscoverySource(kind, config(), secret);
                  setSecret("");
                },
                () => `${KINDS[kind].label} saved. Use Read now to check it.`,
              )
            }
          >
            Save connection
          </Button>
        </div>
      </div>
    </section>
  );
}

/**
 * Devices that report their local network's neighbours (passive: what the
 * operating system already knows), so machines without the agent on the
 * same network are found (0418).
 */
export function NetworkObserversCard({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const observers = useAsync(() => api.networkObservers(), [], {
    onUnauthenticated,
  });
  const devices = useAsync(() => api.devices(), [], { onUnauthenticated });
  const [pick, setPick] = useState("");
  const [error, setError] = useState<string>();
  const set = async (id: string, on: boolean) => {
    setError(undefined);
    try {
      await api.setNetworkObserver(id, on);
      observers.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not work.");
    }
  };
  const list = observers.data?.observers ?? [];
  const taken = new Set(list.map((o) => o.device_id));
  const choices = (devices.data ?? []).filter((d) => !taken.has(d.ID));
  return (
    <section className="space-y-2" aria-label="Network observers">
      <h2 className="text-base font-semibold">Network discovery</h2>
      <p className="text-sm text-muted-foreground">
        Chosen devices report the machines their network already knows about
        (ARP and neighbour tables), every six hours. Nothing is scanned.
      </p>
      {error && <Notice>{error}</Notice>}
      {list.length > 0 && (
        <ul className="text-sm">
          {list.map((o) => (
            <li key={o.device_id} className="flex items-center gap-2">
              {o.hostname}
              <Button
                size="sm"
                variant="ghost"
                onClick={() => void set(o.device_id, false)}
              >
                Stop
              </Button>
            </li>
          ))}
        </ul>
      )}
      <div className="flex items-center gap-2 text-sm">
        <Select
          value={pick || "__choose__"}
          onValueChange={(v) => setPick(v === "__choose__" ? "" : v)}
        >
          <SelectTrigger
            size="sm"
            aria-label="Device to observe from"
            className="w-fit min-w-[180px]"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__choose__">Choose a device</SelectItem>
            {choices.map((d) => (
              <SelectItem key={d.ID} value={d.ID}>
                {d.Hostname}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button
          size="sm"
          disabled={!pick}
          onClick={() => void set(pick, true).then(() => setPick(""))}
        >
          Observe from this device
        </Button>
      </div>
    </section>
  );
}

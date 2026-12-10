import { useState, type ReactNode } from "react";
import {
  Ban,
  FileDown,
  FileSearch,
  MonitorSmartphone,
  Radar,
  SquareTerminal,
  Unplug,
} from "lucide-react";
import {
  enableConsequence,
  fimOptions,
  fimProblem,
  hasOptions,
  heldLine,
  isolationOptions,
  isolationProblem,
  itOpsApi,
  lines,
  networkScanOptions,
  networkScanProblem,
  retrievalOptions,
  retrievalProblem,
  type Capability,
  type FimOptions,
  type IsolationOptions,
  type NetworkScanOptions,
  type RetrievalOptions,
} from "../lib/itOps";
import { relativeTime, absoluteTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { LoadError, Loading, Switch } from "./ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { ToneTile, type ToneTileTone } from "./SettingsTile";
import { buttonVariants } from "@/components/ui/button";

/**
 * "Risky capabilities", on Security controls: the one place a workspace
 * switches on what can act on a device -- isolating it, taking a copy of a
 * file, connecting to it, running a script on it, watching its system files.
 *
 * Each starts off. Only the owner may switch one on or change its settings,
 * after a fresh second factor and a reason (the step-up prompt asks), and
 * each has its own permissions, which no role holds by default but the
 * owner's. Every use is audited. DSS ONE records policy events, not people:
 * none of these is a way to watch someone.
 */
export function CapabilitiesCard({
  onUnauthenticated,
  onChanged,
}: {
  onUnauthenticated: () => void;
  /** A switch or its settings were saved (Remote connect's card listens). */
  onChanged?: () => void;
}) {
  const caps = useAsync(() => itOpsApi.capabilities(), [], {
    onUnauthenticated,
  });
  const [message, setMessage] = useState<
    { tone: "success" | "error"; text: string } | undefined
  >();

  if (caps.loading && !caps.data) return <Loading />;
  if (caps.error && !caps.data)
    return <LoadError message={caps.error} onRetry={caps.reload} />;
  const data = caps.data;
  if (!data) return null;

  return (
    <section role="region" aria-label="Risky capabilities">
      <h2 className="text-[13px] font-semibold text-foreground-secondary">
        Risky capabilities
      </h2>
      <p className="mt-0.5 mb-2.5 text-[12.5px] text-muted-foreground">
        Each starts off. Only the owner can switch one on, after confirming
        it&apos;s them; each has its own permissions, and every use is recorded
        in the audit log.
      </p>
      {message ? (
        <div
          className={`notice notice-${message.tone} mb-2.5`}
          role={message.tone === "error" ? "alert" : "status"}
        >
          {message.text}
        </div>
      ) : null}
      <ul className="m-0 list-none rounded-xl border border-border bg-card p-0 shadow-sm">
        {data.capabilities.map((c) => (
          <CapabilityRow
            key={c.name}
            cap={c}
            canChange={data.can_change}
            onSaved={(next, text) => {
              caps.reload();
              onChanged?.();
              setMessage({ tone: "success", text });
              void next;
            }}
            onError={(text) => setMessage({ tone: "error", text })}
          />
        ))}
      </ul>
    </section>
  );
}

/** Each capability's decorative tile (the mockup's risky-capability rows). */
const CAP_TILE: Record<string, { tone: ToneTileTone; icon: ReactNode }> = {
  "script.run": { tone: "danger", icon: <SquareTerminal /> },
  file_retrieval: { tone: "warn", icon: <FileDown /> },
  remote_connect: { tone: "primary", icon: <MonitorSmartphone /> },
  device_isolation: { tone: "violet", icon: <Unplug /> },
  fim: { tone: "indigo", icon: <FileSearch /> },
  app_control: { tone: "danger", icon: <Ban /> },
  network_scan: { tone: "warn", icon: <Radar /> },
};

function CapabilityRow({
  cap,
  canChange,
  onSaved,
  onError,
}: {
  cap: Capability;
  canChange: boolean;
  onSaved: (next: Capability, text: string) => void;
  onError: (text: string) => void;
}) {
  const [asking, setAsking] = useState<boolean>();
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const held = heldLine(cap);

  const save = async (enabled: boolean, options?: Record<string, unknown>) => {
    setBusy(true);
    try {
      const next = await itOpsApi.setCapability(cap.name, enabled, options);
      setAsking(undefined);
      setEditing(false);
      onSaved(
        next,
        options
          ? `${cap.label} settings saved.`
          : enabled
            ? `${cap.label} is on.`
            : `${cap.label} is off.`,
      );
    } catch (err) {
      onError(
        err instanceof Error ? err.message : `Could not change ${cap.label}`,
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <li className="flex items-center gap-4 border-t border-border px-5 py-4 first:border-t-0">
      <ToneTile tone={CAP_TILE[cap.name]?.tone ?? "indigo"}>
        {CAP_TILE[cap.name]?.icon ?? <SquareTerminal />}
      </ToneTile>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-sm leading-[21px] font-semibold text-foreground">
            {cap.label}
          </h3>
          {canChange && hasOptions(cap.name) && !editing ? (
            <button
              type="button"
              className="inline-flex h-[22px] items-center rounded-[6px] border border-border bg-card px-2 text-xs font-medium text-foreground-secondary hover:bg-muted"
              onClick={() => setEditing(true)}
            >
              Settings
            </button>
          ) : null}
        </div>
        <p className="mt-0.5 text-[13px] leading-[1.5] text-foreground-secondary">
          {cap.description}
        </p>
        <p className="mt-1 text-[12.5px] text-muted-foreground">
          Needs{" "}
          {cap.permissions.map((p, i) => (
            <span key={p}>
              {i > 0 ? ", " : ""}
              <code>{p}</code>
            </span>
          ))}
          . {held}
          {cap.changed_at ? (
            <>
              {" "}
              Last changed{" "}
              <span title={absoluteTime(cap.changed_at)}>
                {relativeTime(cap.changed_at)}
              </span>
              {cap.changed_by_email ? ` by ${cap.changed_by_email}` : ""}.
            </>
          ) : null}
        </p>
        {asking !== undefined ? (
          <div
            className={`notice ${asking ? "notice-warning" : "notice-info"} confirm-inline`}
            role="group"
            aria-label={`Confirm ${cap.label}`}
          >
            <strong>
              {asking ? `Switch ${cap.label} on?` : `Switch ${cap.label} off?`}
            </strong>
            <span>
              {asking
                ? `${enableConsequence(cap.name)} Every use is recorded in the audit log.`
                : "Nobody can use it until it is switched on again. What is already under way on a device finishes or lapses on its own."}
            </span>
            <div className="confirm-inline-row">
              <button
                type="button"
                className={
                  asking
                    ? buttonVariants({ variant: "default", size: "sm" })
                    : buttonVariants({ variant: "outline", size: "sm" })
                }
                disabled={busy}
                onClick={() => void save(asking)}
              >
                {busy ? "Working…" : asking ? "Switch on" : "Switch off"}
              </button>
              <Button
                variant="outline"
                size="sm"
                type="button"
                disabled={busy}
                onClick={() => setAsking(undefined)}
              >
                Cancel
              </Button>
            </div>
          </div>
        ) : null}
        {editing ? (
          <OptionsEditor
            cap={cap}
            busy={busy}
            onCancel={() => setEditing(false)}
            onSave={(options) => void save(cap.enabled, options)}
          />
        ) : hasOptions(cap.name) ? (
          <OptionsSummary cap={cap} />
        ) : null}
      </div>
      <div className="shrink-0 pt-1">
        <Switch
          checked={cap.enabled}
          onChange={(v) => setAsking(v)}
          label={<span className="sr-only">{cap.label}</span>}
          disabled={!canChange || busy || asking !== undefined}
          title={!canChange ? "Only the owner can switch this on." : undefined}
        />
      </div>
    </li>
  );
}

function OptionsSummary({ cap }: { cap: Capability }) {
  let text = "";
  if (cap.name === "device_isolation") {
    const o = isolationOptions(cap.options);
    text =
      `Up to ${o.max_hours} hours. ` +
      (o.allow.length
        ? `Still reachable: ${o.allow.map((a) => (a.port ? `${a.host}:${a.port}` : a.host)).join(", ")}`
        : "Only this console is reachable") +
      (o.allow_dns ? ", and any DNS resolver." : ".");
  } else if (cap.name === "file_retrieval") {
    const o = retrievalOptions(cap.options);
    text = `Up to ${o.max_mb} MB, kept ${o.keep_days} days. ${o.notify_employee ? "Asked to show a notice: on Windows one is shown on the device, elsewhere none yet (no desktop notifier)." : "No notice is shown on the device."}`;
  } else if (cap.name === "app_control") {
    const o = appControlOptions(cap.options);
    text =
      (o.mode === "enforce"
        ? "Enforce: disallowed programs are stopped before they run on Linux, and terminated just after they start on Windows and macOS."
        : o.mode === "learning"
          ? "Learning: every program that runs is recorded; nothing is stopped."
          : "Audit: disallowed programs are recorded when they start, not stopped.") +
      (o.list === "allow"
        ? " Allow list: only allowed programs and the operating system's own may run."
        : " Block list.") +
      (o.windows_native
        ? ` Windows ${o.windows_native === "auto" ? "AppLocker or WDAC" : o.windows_native === "wdac" ? "WDAC" : "AppLocker"} policy applied (audit until enforce).`
        : "") +
      " Rules are under Settings → App control.";
  } else if (cap.name === "network_scan") {
    const o = networkScanOptions(cap.options);
    text = `Each scanner runs every ${o.interval_hours} hours at up to ${o.rate_per_second} probes a second. Scanner devices are chosen under Devices, Coverage.`;
  } else if (cap.name === "fim") {
    const o = fimOptions(cap.options);
    text = o.extra_paths.length
      ? `Built-in watch set plus ${o.extra_paths.length} more path${o.extra_paths.length === 1 ? "" : "s"}.`
      : "Built-in watch set for each operating system.";
  }
  return text ? (
    <p className="mt-1 text-[12.5px] text-muted-foreground">{text}</p>
  ) : null;
}

type AppControlOptions = { mode: string; list: string; windows_native: string };

function appControlOptions(raw: unknown): AppControlOptions {
  const o = (raw ?? {}) as Partial<AppControlOptions>;
  return {
    mode: o.mode === "enforce" || o.mode === "learning" ? o.mode : "audit",
    list: o.list === "allow" ? "allow" : "block",
    windows_native: ["auto", "applocker", "wdac"].includes(
      o.windows_native ?? "",
    )
      ? (o.windows_native as string)
      : "",
  };
}

function OptionsEditor({
  cap,
  busy,
  onCancel,
  onSave,
}: {
  cap: Capability;
  busy: boolean;
  onCancel: () => void;
  onSave: (options: Record<string, unknown>) => void;
}) {
  const [iso, setIso] = useState<IsolationOptions>(() =>
    isolationOptions(cap.options),
  );
  const [ret, setRet] = useState<RetrievalOptions>(() =>
    retrievalOptions(cap.options),
  );
  const [fimText, setFimText] = useState(() =>
    fimOptions(cap.options).extra_paths.join("\n"),
  );
  const fim: FimOptions = { extra_paths: lines(fimText) };
  const [app, setApp] = useState<AppControlOptions>(() =>
    appControlOptions(cap.options),
  );

  const [scan, setScan] = useState<NetworkScanOptions>(() =>
    networkScanOptions(cap.options),
  );

  const problem =
    cap.name === "app_control"
      ? undefined
      : cap.name === "network_scan"
        ? networkScanProblem(scan)
        : cap.name === "device_isolation"
          ? isolationProblem(iso)
          : cap.name === "file_retrieval"
            ? retrievalProblem(ret)
            : fimProblem(fim);
  const value: Record<string, unknown> =
    cap.name === "app_control"
      ? { ...app }
      : cap.name === "network_scan"
        ? { ...scan }
        : cap.name === "device_isolation"
          ? { ...iso }
          : cap.name === "file_retrieval"
            ? { ...ret }
            : { ...fim };

  return (
    <div
      className="notice notice-info"
      role="group"
      aria-label={`${cap.label} settings`}
      style={{ marginTop: 8, display: "grid", gap: 8 }}
    >
      {cap.name === "device_isolation" ? (
        <>
          <span>
            What an isolated device can still reach, besides this console: your
            identity provider, an update server, a DNS resolver.
          </span>
          {iso.allow.map((a, i) => (
            <div key={i} className="approval-actions">
              <Input
                aria-label="Address, CIDR block or host name"
                placeholder="10.0.0.53, 10.1.0.0/16 or login.example.com"
                value={a.host}
                onChange={(e) =>
                  setIso({
                    ...iso,
                    allow: iso.allow.map((x, j) =>
                      j === i ? { ...x, host: e.target.value.trim() } : x,
                    ),
                  })
                }
              />
              <Input
                aria-label="Port (blank for every port)"
                placeholder="Port"
                inputMode="numeric"
                style={{ width: 80 }}
                value={a.port ?? ""}
                onChange={(e) => {
                  const v = e.target.value.trim();
                  setIso({
                    ...iso,
                    allow: iso.allow.map((x, j) =>
                      j === i
                        ? {
                            host: x.host,
                            ...(x.note ? { note: x.note } : {}),
                            ...(v ? { port: Number(v) } : {}),
                          }
                        : x,
                    ),
                  });
                }}
              />
              <Input
                aria-label="Note"
                placeholder="Note"
                maxLength={100}
                value={a.note ?? ""}
                onChange={(e) =>
                  setIso({
                    ...iso,
                    allow: iso.allow.map((x, j) =>
                      j === i ? { ...x, note: e.target.value } : x,
                    ),
                  })
                }
              />
              <Button
                variant="outline"
                size="sm"
                type="button"
                onClick={() =>
                  setIso({
                    ...iso,
                    allow: iso.allow.filter((_, j) => j !== i),
                  })
                }
              >
                Remove
              </Button>
            </div>
          ))}
          <div className="approval-actions">
            <Button
              variant="outline"
              size="sm"
              type="button"
              disabled={iso.allow.length >= 32}
              onClick={() =>
                setIso({ ...iso, allow: [...iso.allow, { host: "" }] })
              }
            >
              Add an exception
            </Button>
          </div>
          <Switch
            checked={iso.allow_dns}
            onChange={(v) => setIso({ ...iso, allow_dns: v })}
            label="Let name lookups out to any DNS resolver"
          />
          <label>
            Longest isolation, in hours (1 to 168){" "}
            <Input
              type="number"
              min={1}
              max={168}
              style={{ width: 90 }}
              value={iso.max_hours}
              onChange={(e) =>
                setIso({ ...iso, max_hours: Number(e.target.value) })
              }
            />
          </label>
        </>
      ) : cap.name === "network_scan" ? (
        <>
          <label>
            Scan every, in hours (6 to 720){" "}
            <Input
              type="number"
              min={6}
              max={720}
              style={{ width: 90 }}
              value={scan.interval_hours}
              onChange={(e) =>
                setScan({ ...scan, interval_hours: Number(e.target.value) })
              }
            />
          </label>
          <label>
            Probes a second per scanner (1 to 50){" "}
            <Input
              type="number"
              min={1}
              max={50}
              style={{ width: 90 }}
              value={scan.rate_per_second}
              onChange={(e) =>
                setScan({ ...scan, rate_per_second: Number(e.target.value) })
              }
            />
          </label>
        </>
      ) : cap.name === "app_control" ? (
        <>
          <label className="flex flex-col gap-1">
            Mode
            <Select
              value={app.mode}
              onValueChange={(v) => setApp({ ...app, mode: v })}
            >
              <SelectTrigger aria-label="App control mode" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="learning">
                  Learning: record everything that runs
                </SelectItem>
                <SelectItem value="audit">
                  Audit: record what would be stopped
                </SelectItem>
                <SelectItem value="enforce">
                  Enforce: stop disallowed programs
                </SelectItem>
              </SelectContent>
            </Select>
          </label>
          <label className="flex flex-col gap-1">
            List
            <Select
              value={app.list}
              onValueChange={(v) => setApp({ ...app, list: v })}
            >
              <SelectTrigger aria-label="App control list" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="block">
                  Block list: stop what is listed
                </SelectItem>
                <SelectItem value="allow">
                  Allow list: stop what is not allowed
                </SelectItem>
              </SelectContent>
            </Select>
          </label>
          <label className="flex flex-col gap-1">
            Windows policy
            <Select
              value={app.windows_native || "__none__"}
              onValueChange={(v) =>
                setApp({
                  ...app,
                  windows_native: v === "__none__" ? "" : v,
                })
              }
            >
              <SelectTrigger
                aria-label="Windows native policy"
                className="w-full"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="__none__">
                  None: terminate after launch only
                </SelectItem>
                <SelectItem value="auto">
                  Automatic: AppLocker where the edition supports it, otherwise
                  WDAC
                </SelectItem>
                <SelectItem value="applocker">
                  AppLocker (Enterprise, Education, Server)
                </SelectItem>
                <SelectItem value="wdac">WDAC (block lists only)</SelectItem>
              </SelectContent>
            </Select>
          </label>
        </>
      ) : cap.name === "file_retrieval" ? (
        <>
          <Switch
            checked={ret.notify_employee}
            onChange={(v) => setRet({ ...ret, notify_employee: v })}
            label="Tell the person at the device when a copy is taken"
          />
          <label>
            Largest file, in MB (1 to 100){" "}
            <Input
              type="number"
              min={1}
              max={100}
              style={{ width: 90 }}
              value={ret.max_mb}
              onChange={(e) =>
                setRet({ ...ret, max_mb: Number(e.target.value) })
              }
            />
          </label>
          <label>
            Keep copies for, in days (1 to 30){" "}
            <Input
              type="number"
              min={1}
              max={30}
              style={{ width: 90 }}
              value={ret.keep_days}
              onChange={(e) =>
                setRet({ ...ret, keep_days: Number(e.target.value) })
              }
            />
          </label>
        </>
      ) : (
        <label style={{ display: "grid", gap: 4 }}>
          <span>
            Extra files or folders to watch, one per line. A folder is watched
            one level deep.
          </span>
          <Textarea
            rows={4}
            value={fimText}
            onChange={(e) => setFimText(e.target.value)}
          />
        </label>
      )}
      {problem ? (
        <p
          className="text-xs font-semibold text-destructive mt-1.5"
          style={{ margin: 0 }}
        >
          {problem}
        </p>
      ) : null}
      <div className="confirm-inline-row">
        <Button
          variant="default"
          size="sm"
          type="button"
          disabled={busy || !!problem}
          onClick={() => onSave(value)}
        >
          {busy ? "Saving…" : "Save settings"}
        </Button>
        <Button
          variant="outline"
          size="sm"
          type="button"
          disabled={busy}
          onClick={onCancel}
        >
          Cancel
        </Button>
      </div>
    </div>
  );
}

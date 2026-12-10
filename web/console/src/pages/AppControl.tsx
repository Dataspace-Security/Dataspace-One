import { useState } from "react";
import { Link } from "react-router-dom";
import {
  api,
  ApiError,
  type AppRuleAction,
  type AppRuleMatch,
} from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { ConfirmButton, Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

const MATCH_LABEL: Record<AppRuleMatch, string> = {
  name: "File name",
  path: "Full path",
  sha256: "SHA-256",
  publisher: "Publisher (signer)",
  thumbprint: "Certificate thumbprint (Windows)",
  team_id: "Team ID (macOS)",
  package: "Package (Linux)",
};

const PLACEHOLDER: Record<AppRuleMatch, string> = {
  name: "anydesk",
  path: "/opt/games/* or C:\\Tools\\*",
  sha256: "64 hexadecimal characters",
  publisher: "AnyDesk Software GmbH, or O=CONTOSO LTD, L=..., C=US",
  thumbprint: "40 hexadecimal characters",
  team_id: "10 letters and digits",
  package: "netcat-openbsd, or * for any packaged program",
};

const METHOD_LABEL: Record<string, string> = {
  exec_gate: "Stopped before it runs",
  terminate_after_launch: "Terminated just after it starts",
  none: "Nothing stopped",
};

type Tab =
  "rules" | "learning" | "admins" | "launches" | "devices" | "software";

const TABS: { id: Tab; label: string }[] = [
  { id: "rules", label: "Rules" },
  { id: "learning", label: "Learning results" },
  { id: "admins", label: "Local administrators" },
  { id: "launches", label: "Privileged and portable" },
  { id: "devices", label: "Enforcement by device" },
  { id: "software", label: "Unauthorized software" },
];

/**
 * App control (0420, 0570): which programs may run. Rules match a file,
 * path, name or publisher and block or allow; the list is a block list or
 * an allow list, with a learning phase first. The switch, the mode, the
 * list kind and the Windows native policy are under Security controls.
 */
export function AppControl({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const [tab, setTab] = useState<Tab>("rules");
  return (
    <section className="space-y-3">
      <h1 className="text-lg font-semibold">App control</h1>
      <p className="text-sm text-muted-foreground">
        Decide which programs may run. Turn it on and choose the mode (learning,
        audit, enforce), a block list or an allow list, and the Windows native
        policy under{" "}
        <Link className="underline" to="/settings/security">
          Security controls
        </Link>
        . Linux stops a program before it runs. Windows and macOS have no
        pre-launch hook from this agent: a disallowed program starts and is
        terminated within about a second, so it may already have done something.
        On Windows an AppLocker or WDAC policy generated from these rules can
        also stop programs before they run, for the rules it can express.
      </p>
      <div role="tablist" className="flex flex-wrap gap-1 border-b text-sm">
        {TABS.map((t) => (
          <button
            key={t.id}
            role="tab"
            aria-selected={tab === t.id}
            className={`px-2 py-1 ${tab === t.id ? "border-b-2 border-foreground font-medium" : "text-muted-foreground"}`}
            onClick={() => setTab(t.id)}
          >
            {t.label}
          </button>
        ))}
      </div>
      {tab === "rules" && (
        <Rules canEdit={canEdit} onUnauthenticated={onUnauthenticated} />
      )}
      {tab === "learning" && (
        <Learning canEdit={canEdit} onUnauthenticated={onUnauthenticated} />
      )}
      {tab === "admins" && <Admins onUnauthenticated={onUnauthenticated} />}
      {tab === "launches" && (
        <Launches canEdit={canEdit} onUnauthenticated={onUnauthenticated} />
      )}
      {tab === "devices" && <Devices onUnauthenticated={onUnauthenticated} />}
      {tab === "software" && <Software onUnauthenticated={onUnauthenticated} />}
    </section>
  );
}

type Props = { canEdit: boolean; onUnauthenticated: () => void };

function useRun(reload: () => void) {
  const [error, setError] = useState<string>();
  const run = async (fn: () => Promise<unknown>) => {
    setError(undefined);
    try {
      await fn();
      reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "That did not work.");
    }
  };
  return { error, run };
}

function Rules({ canEdit, onUnauthenticated }: Props) {
  const list = useAsync(() => api.appRules(), [], { onUnauthenticated });
  const [match, setMatch] = useState<AppRuleMatch>("name");
  const [action, setAction] = useState<AppRuleAction>("block");
  const [value, setValue] = useState("");
  const [note, setNote] = useState("");
  const { error, run } = useRun(list.reload);
  const rules = list.data?.rules ?? [];
  return (
    <div className="space-y-2">
      <p className="text-sm text-muted-foreground">
        A block rule stops what it matches. An allow rule only matters on an
        allow list, where everything not allowed is stopped except the operating
        system's own programs. Each start of a stopped program appears in Events
        under the app launch channel.
      </p>
      {error && <Notice>{error}</Notice>}
      {list.error && <Notice>{list.error}</Notice>}
      {list.data && rules.length === 0 && (
        <p className="text-sm text-muted-foreground">No applications listed.</p>
      )}
      {rules.length > 0 && (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>Action</th>
              <th>Matched by</th>
              <th>Value</th>
              <th>Note</th>
              <th>Added by</th>
              {canEdit && <th />}
            </tr>
          </thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.id} className="border-t">
                <td>{r.action === "allow" ? "Allow" : "Block"}</td>
                <td>{MATCH_LABEL[r.match] ?? r.match}</td>
                <td className="font-mono text-xs break-all">{r.value}</td>
                <td>{r.note}</td>
                <td>{r.created_by}</td>
                {canEdit && (
                  <td className="text-right">
                    <ConfirmButton
                      label="Remove"
                      armedLabel="Confirm remove"
                      ariaLabel={`Remove the ${r.action === "allow" ? "allow" : "block"} rule for ${r.value}`}
                      danger
                      onConfirm={() => void run(() => api.deleteAppRule(r.id))}
                    />
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {canEdit && (
        <div className="flex flex-wrap items-end gap-2 text-sm">
          <Select
            value={action}
            onValueChange={(v) => setAction(v as AppRuleAction)}
          >
            <SelectTrigger aria-label="Action" size="sm" className="w-auto">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="block">Block</SelectItem>
              <SelectItem value="allow">Allow</SelectItem>
            </SelectContent>
          </Select>
          <Select
            value={match}
            onValueChange={(v) => setMatch(v as AppRuleMatch)}
          >
            <SelectTrigger aria-label="Match by" size="sm" className="w-auto">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {(Object.keys(MATCH_LABEL) as AppRuleMatch[]).map((m) => (
                <SelectItem key={m} value={m}>
                  {MATCH_LABEL[m]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <input
            aria-label="Value"
            className="min-w-72 rounded border px-2 py-1"
            placeholder={PLACEHOLDER[match]}
            value={value}
            onChange={(e) => setValue(e.target.value)}
          />
          <input
            aria-label="Note"
            className="rounded border px-2 py-1"
            placeholder="Why (optional)"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
          <Button
            size="sm"
            disabled={!value.trim()}
            onClick={() =>
              void run(async () => {
                await api.addAppRule({
                  match,
                  value: value.trim(),
                  note: note.trim(),
                  action,
                });
                setValue("");
                setNote("");
              })
            }
          >
            Add
          </Button>
        </div>
      )}
    </div>
  );
}

function Learning({ canEdit, onUnauthenticated }: Props) {
  const data = useAsync(() => api.appLearning(), [], { onUnauthenticated });
  const { error, run } = useRun(data.reload);
  const apps = data.data?.apps ?? [];
  const allow = (match: AppRuleMatch, value: string) =>
    run(() =>
      api.addAppRule({ match, value, note: "From learning", action: "allow" }),
    );
  return (
    <div className="space-y-2">
      <p className="text-sm text-muted-foreground">
        While the mode is learning, every program that runs is recorded here and
        nothing is stopped. Allow what belongs, by publisher where it has one,
        then switch to audit to see what the allow list would stop, then to
        enforce.
      </p>
      {error && <Notice>{error}</Notice>}
      {data.error && <Notice>{data.error}</Notice>}
      {data.data && apps.length === 0 && (
        <p className="text-sm text-muted-foreground">Nothing learned yet.</p>
      )}
      {apps.length > 0 && (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>Program</th>
              <th>Publisher</th>
              <th>Devices</th>
              <th>Starts</th>
              <th>Allowed</th>
              {canEdit && <th />}
            </tr>
          </thead>
          <tbody>
            {apps.map((a) => (
              <tr key={a.path + (a.sha256 ?? "")} className="border-t">
                <td className="font-mono text-xs break-all">{a.path}</td>
                <td>{a.publisher || a.team_id || a.package || "Unsigned"}</td>
                <td>{a.devices}</td>
                <td>{a.launches}</td>
                <td>{a.covered ? "Yes" : "No"}</td>
                {canEdit && (
                  <td className="space-x-1 text-right whitespace-nowrap">
                    {!a.covered && a.publisher && (
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => void allow("publisher", a.publisher!)}
                      >
                        Allow publisher
                      </Button>
                    )}
                    {!a.covered && a.sha256 && (
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => void allow("sha256", a.sha256!)}
                      >
                        Allow this file
                      </Button>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function Admins({ onUnauthenticated }: { onUnauthenticated: () => void }) {
  const data = useAsync(() => api.localAdmins(), [], { onUnauthenticated });
  const devices = data.data?.devices ?? [];
  const changes = data.data?.changes ?? [];
  return (
    <div className="space-y-3">
      <p className="text-sm text-muted-foreground">
        Members of each device's administrator groups (Administrators on
        Windows, admin on macOS, sudo, wheel and admin on Linux), and every
        change since a device first reported. Accounts that get administration
        from a directory group are shown as that group.
      </p>
      {data.error && <Notice>{data.error}</Notice>}
      <h2 className="font-medium">Recent changes</h2>
      {data.data && changes.length === 0 && (
        <p className="text-sm text-muted-foreground">No changes seen.</p>
      )}
      {changes.length > 0 && (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>When</th>
              <th>Device</th>
              <th>Account</th>
              <th>Change</th>
            </tr>
          </thead>
          <tbody>
            {changes.map((c, i) => (
              <tr key={i} className="border-t">
                <td>{new Date(c.observed_at).toLocaleString()}</td>
                <td>{c.hostname}</td>
                <td>
                  {c.account} ({c.group})
                </td>
                <td>{c.change === "added" ? "Added" : "Removed"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <h2 className="font-medium">Administrators now</h2>
      {data.data && devices.length === 0 && (
        <p className="text-sm text-muted-foreground">No device has reported.</p>
      )}
      {devices.length > 0 && (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>Device</th>
              <th>Administrators</th>
            </tr>
          </thead>
          <tbody>
            {devices.map((d) => (
              <tr key={d.device_id} className="border-t">
                <td>{d.hostname}</td>
                <td>
                  {(d.admins ?? []).map((a) => a.account).join(", ") ||
                    "None besides the built-in account"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function Launches({ canEdit, onUnauthenticated }: Props) {
  const [kind, setKind] = useState<"privileged" | "portable">("portable");
  const data = useAsync(() => api.appLaunches(kind), [kind], {
    onUnauthenticated,
  });
  const { error, run } = useRun(data.reload);
  const [notice, setNotice] = useState<string>();
  const rows = data.data?.launches ?? [];
  return (
    <div className="space-y-2">
      <div className="flex gap-2 text-sm">
        <label>
          <input
            type="radio"
            checked={kind === "portable"}
            onChange={() => setKind("portable")}
          />{" "}
          Portable (Downloads, temporary folders, removable media)
        </label>
        <label>
          <input
            type="radio"
            checked={kind === "privileged"}
            onChange={() => setKind("privileged")}
          />{" "}
          Privileged (sudo, su, elevated on Windows)
        </label>
      </div>
      {(error || data.error) && <Notice>{error ?? data.error}</Notice>}
      {notice && <Notice>{notice}</Notice>}
      {data.data && rows.length === 0 && (
        <p className="text-sm text-muted-foreground">None seen.</p>
      )}
      {rows.length > 0 && (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>Device</th>
              <th>Program</th>
              <th>User</th>
              <th>Starts</th>
              <th>Last seen</th>
              {canEdit && kind === "portable" && <th />}
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr
                key={r.device_id + r.path + (r.user ?? "")}
                className="border-t"
              >
                <td>{r.hostname}</td>
                <td className="font-mono text-xs break-all">{r.path}</td>
                <td>{r.user}</td>
                <td>{r.launches}</td>
                <td>{new Date(r.last_seen).toLocaleString()}</td>
                {canEdit && kind === "portable" && (
                  <td className="text-right">
                    {r.sha256 && (
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() =>
                          void run(async () => {
                            const reason = window.prompt(
                              "Why may this program run on this device for a day?",
                            );
                            if (!reason) return;
                            await api.authorizeApp({
                              device_id: r.device_id,
                              sha256: r.sha256,
                              duration: "1d",
                              reason,
                            });
                            setNotice(
                              `Allowed on ${r.hostname} for a day; the device picks it up within two minutes.`,
                            );
                          })
                        }
                      >
                        Allow for a day
                      </Button>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function Devices({ onUnauthenticated }: { onUnauthenticated: () => void }) {
  const data = useAsync(() => api.appControlStatus(), [], {
    onUnauthenticated,
  });
  const rows = data.data?.devices ?? [];
  return (
    <div className="space-y-2">
      <p className="text-sm text-muted-foreground">
        How each device acts on the list, as it last reported. Only "Stopped
        before it runs" prevents a program from running at all.
      </p>
      {data.error && <Notice>{data.error}</Notice>}
      {data.data && rows.length === 0 && (
        <p className="text-sm text-muted-foreground">No device has reported.</p>
      )}
      {rows.length > 0 && (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>Device</th>
              <th>Method</th>
              <th>Windows policy</th>
              <th>Not in the Windows policy</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((d) => (
              <tr key={d.device_id} className="border-t">
                <td>{d.hostname}</td>
                <td title={d.detail}>{METHOD_LABEL[d.method] ?? d.method}</td>
                <td title={d.native?.detail}>
                  {d.native
                    ? `${d.native.kind.toUpperCase()} ${d.native.mode}: ${d.native.state.replace("_", " ")}`
                    : "None"}
                </td>
                <td className="text-xs">
                  {(d.native?.not_expressed ?? []).join("; ")}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function Software({ onUnauthenticated }: { onUnauthenticated: () => void }) {
  const [approvedOnly, setApprovedOnly] = useState(false);
  const data = useAsync(
    () => api.unauthorizedSoftware(approvedOnly),
    [approvedOnly],
    { onUnauthenticated },
  );
  const rows = data.data?.software ?? [];
  return (
    <div className="space-y-2">
      <p className="text-sm text-muted-foreground">
        Installed software compared with the software catalogue's approved and
        blocked apps (Devices, Software). Reporting only: nothing is
        uninstalled.
      </p>
      <label className="text-sm">
        <input
          type="checkbox"
          checked={approvedOnly}
          onChange={(e) => setApprovedOnly(e.target.checked)}
        />{" "}
        Also show everything not approved
      </label>
      {data.error && <Notice>{data.error}</Notice>}
      {data.data && rows.length === 0 && (
        <p className="text-sm text-muted-foreground">
          Nothing unauthorized found.
        </p>
      )}
      {rows.length > 0 && (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>Device</th>
              <th>Software</th>
              <th>Publisher</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r, i) => (
              <tr key={i} className="border-t">
                <td>{r.hostname}</td>
                <td>
                  {r.name} {r.version}
                </td>
                <td>{r.publisher}</td>
                <td>{r.status === "blocked" ? "Blocked" : "Not approved"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

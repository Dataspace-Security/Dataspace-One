import { useState } from "react";
import { api } from "../../lib/api";
import {
  downloadDiagnostics,
  FAILURE_CLASS_HINT,
  patchOpsApi,
  type BlackoutInput,
  type DeadLetter,
  type DeviceEncryption,
  type EscrowedKey,
} from "../../lib/patchOps";
import { useAsync } from "../../lib/useAsync";
import { EmptyState, Notice } from "../../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  CARD,
  CardHead,
  TABLE_CARD,
  isPatchAdmin,
  type PatchPageProps,
} from "./shared";

/*
 * Safety & software: the patch controls that keep installs out of the way
 * (blackouts and holidays, emergency stops), what happens when they fail
 * (the dead-letter queue and diagnostics bundles), waking machines for
 * off-hours work and where they download from, disk encryption, the
 * self-service catalogue, and holds that stop auto-approval.
 */

function errText(err: unknown, fallback: string): string {
  return err instanceof Error ? err.message : fallback;
}

/** One reason box a card's actions share: every change here is audited with it. */
function ReasonField({
  id,
  value,
  onChange,
}: {
  id: string;
  value: string;
  onChange: (v: string) => void;
}) {
  return (
    <div className="field min-w-64 flex-1">
      <Label htmlFor={id}>Reason (goes in the audit log)</Label>
      <Input id={id} value={value} onChange={(e) => onChange(e.target.value)} />
    </div>
  );
}

export function PatchOperations({
  session,
  onUnauthenticated,
}: PatchPageProps) {
  const isAdmin = isPatchAdmin(session);
  const isOwner = session.role === "owner";
  return (
    <div className="flex min-w-0 flex-col gap-6">
      <StopsCard isAdmin={isAdmin} onUnauthenticated={onUnauthenticated} />
      <BlackoutsCard isAdmin={isAdmin} onUnauthenticated={onUnauthenticated} />
      <DeadLettersCard
        isAdmin={isAdmin}
        onUnauthenticated={onUnauthenticated}
      />
      <CatalogueCard isAdmin={isAdmin} onUnauthenticated={onUnauthenticated} />
      <EncryptionCard
        isAdmin={isAdmin}
        canReadKeys={isOwner}
        onUnauthenticated={onUnauthenticated}
      />
      <WakeCard isAdmin={isAdmin} onUnauthenticated={onUnauthenticated} />
      <RuleHoldsCard isAdmin={isAdmin} onUnauthenticated={onUnauthenticated} />
    </div>
  );
}

type CardProps = { isAdmin: boolean; onUnauthenticated: () => void };

/* --- Emergency stops ----------------------------------------------------- */

export function StopsCard({ isAdmin, onUnauthenticated }: CardProps) {
  const stops = useAsync(() => patchOpsApi.stops(), [], { onUnauthenticated });
  const devices = useAsync(
    () => (isAdmin ? api.devices() : Promise.resolve([])),
    [isAdmin],
    { onUnauthenticated },
  );
  const [device, setDevice] = useState("");
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string>();
  const run = async (fn: () => Promise<unknown>) => {
    setError(undefined);
    try {
      await fn();
      stops.reload();
    } catch (err) {
      setError(errText(err, "Could not change the stop"));
    }
  };
  const halted = stops.data?.devices ?? [];
  return (
    <section className={CARD} aria-label="Emergency stops">
      <CardHead
        title="Emergency stops"
        description="Stop new installs on one device while you look at it. The workspace stop is the bar at the top of Patches; the platform operator can stop installs in every workspace. An install already running finishes or times out."
      />
      {stops.data?.global ? (
        <Notice tone="warning">
          The platform operator has stopped patch installs in every workspace.
          Nothing new installs until they lift it.
        </Notice>
      ) : null}
      {error ? <Notice>{error}</Notice> : null}
      {halted.length === 0 ? (
        <p className="text-sm text-muted-foreground">No device is stopped.</p>
      ) : (
        <ul className="flex flex-col gap-1 text-sm">
          {halted.map((h) => (
            <li key={h.device_id} className="flex items-center gap-3">
              <span>
                <strong>{h.hostname || h.device_id}</strong>: {h.reason} (
                {h.halted_by})
              </span>
              {isAdmin ? (
                <Button
                  size="sm"
                  intent="neutral"
                  disabled={!reason.trim()}
                  onClick={() =>
                    void run(() =>
                      patchOpsApi.setDeviceHalt(h.device_id, false, reason),
                    )
                  }
                >
                  Resume
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {isAdmin ? (
        <div className="mt-3 flex flex-wrap items-end gap-3">
          <div className="field min-w-64">
            <Label htmlFor="stop-device">Device</Label>
            <Select value={device} onValueChange={setDevice}>
              <SelectTrigger id="stop-device" className="w-full">
                <SelectValue placeholder="Choose a device" />
              </SelectTrigger>
              <SelectContent>
                {(Array.isArray(devices.data) ? devices.data : []).map((d) => (
                  <SelectItem key={d.ID} value={d.ID}>
                    {d.Hostname}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <ReasonField id="stop-reason" value={reason} onChange={setReason} />
          <Button
            intent="danger"
            disabled={!device || !reason.trim()}
            onClick={() =>
              void run(() => patchOpsApi.setDeviceHalt(device, true, reason))
            }
          >
            Stop installs on this device
          </Button>
        </div>
      ) : null}
    </section>
  );
}

/* --- Blackouts and holidays -------------------------------------------------- */

const EMPTY_BLACKOUT: BlackoutInput = {
  name: "",
  kind: "blackout",
  calendar: "",
  timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC",
  recurrence: "none",
  starts_local: "",
  ends_local: "",
  days: [],
  day_start: "",
  day_end: "",
  allow_emergency: false,
};

const DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

function blackoutWhen(b: BlackoutInput): string {
  if (b.recurrence === "weekly")
    return `every ${b.days.join(", ")} ${b.day_start}-${b.day_end}`;
  const fmt = (s?: string) =>
    (b.recurrence === "yearly" ? (s ?? "").slice(5) : (s ?? "")).replace(
      "T",
      " ",
    );
  return `${fmt(b.starts_local)} to ${fmt(b.ends_local)}${b.recurrence === "yearly" ? ", every year" : ""}`;
}

export function BlackoutsCard({ isAdmin, onUnauthenticated }: CardProps) {
  const list = useAsync(() => patchOpsApi.blackouts(), [], {
    onUnauthenticated,
  });
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  const [draft, setDraft] = useState<BlackoutInput | undefined>();
  const [error, setError] = useState<string>();
  const save = async () => {
    if (!draft) return;
    setError(undefined);
    try {
      await patchOpsApi.createBlackout(draft);
      setDraft(undefined);
      list.reload();
    } catch (err) {
      setError(errText(err, "Could not save the blackout"));
    }
  };
  const rows = list.data?.blackouts ?? [];
  const groupName = (id?: string | null) =>
    id
      ? ((groups.data ?? []).find((g) => g.ID === id)?.Name ?? "a group")
      : "Every device";
  return (
    <section className={CARD} aria-label="Blackouts and holidays">
      <CardHead
        title="Blackouts and holidays"
        description="Times when no install starts, whatever the maintenance window says: a change freeze, a public holiday, Friday afternoons. Each is read in its own time zone. A staged update waits too. An emergency deployment waits unless the blackout allows it."
      />
      {error ? <Notice>{error}</Notice> : null}
      {rows.length === 0 ? (
        <EmptyState>No blackouts or holidays.</EmptyState>
      ) : (
        <div className={TABLE_CARD}>
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>When</th>
                <th>Applies to</th>
                <th>Now</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.map((b) => (
                <tr key={b.id}>
                  <td>
                    {b.name}
                    {b.kind === "holiday"
                      ? ` (holiday${b.calendar ? `, ${b.calendar}` : ""})`
                      : ""}
                  </td>
                  <td>
                    {blackoutWhen(b)} {b.timezone}
                  </td>
                  <td>{groupName(b.group_id)}</td>
                  <td>{b.active_now ? "In force" : "Not now"}</td>
                  <td>
                    {isAdmin ? (
                      <Button
                        size="sm"
                        intent="danger"
                        onClick={() =>
                          void patchOpsApi
                            .deleteBlackout(b.id)
                            .then(() => list.reload())
                        }
                      >
                        Delete
                      </Button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {isAdmin && !draft ? (
        <Button
          className="mt-2"
          intent="approve"
          onClick={() => setDraft({ ...EMPTY_BLACKOUT })}
        >
          Add a blackout or holiday
        </Button>
      ) : null}
      {isAdmin && draft ? (
        <form
          className="mt-3 flex flex-col gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void save();
          }}
        >
          <div className="flex flex-wrap gap-3">
            <div className="field">
              <Label htmlFor="bo-name">Name</Label>
              <Input
                id="bo-name"
                value={draft.name}
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
              />
            </div>
            <div className="field">
              <Label htmlFor="bo-kind">Kind</Label>
              <Select
                value={draft.kind}
                onValueChange={(v) =>
                  setDraft({
                    ...draft,
                    kind: v as "blackout" | "holiday",
                  })
                }
              >
                <SelectTrigger id="bo-kind">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="blackout">Blackout</SelectItem>
                  <SelectItem value="holiday">Holiday</SelectItem>
                </SelectContent>
              </Select>
            </div>
            {draft.kind === "holiday" ? (
              <div className="field">
                <Label htmlFor="bo-cal">Calendar</Label>
                <Input
                  id="bo-cal"
                  value={draft.calendar}
                  onChange={(e) =>
                    setDraft({ ...draft, calendar: e.target.value })
                  }
                />
              </div>
            ) : null}
            <div className="field">
              <Label htmlFor="bo-group">Applies to</Label>
              <Select
                value={draft.group_id || "__all__"}
                onValueChange={(v) =>
                  setDraft({ ...draft, group_id: v === "__all__" ? null : v })
                }
              >
                <SelectTrigger id="bo-group">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__all__">Every device</SelectItem>
                  {(groups.data ?? []).map((g) => (
                    <SelectItem key={g.ID} value={g.ID}>
                      {g.Name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="field">
              <Label htmlFor="bo-tz">Time zone</Label>
              <Input
                id="bo-tz"
                value={draft.timezone}
                onChange={(e) =>
                  setDraft({ ...draft, timezone: e.target.value })
                }
              />
            </div>
            <div className="field">
              <Label htmlFor="bo-rec">Repeats</Label>
              <Select
                value={draft.recurrence}
                onValueChange={(v) =>
                  setDraft({
                    ...draft,
                    recurrence: v as BlackoutInput["recurrence"],
                  })
                }
              >
                <SelectTrigger id="bo-rec">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none">Once</SelectItem>
                  <SelectItem value="yearly">Every year</SelectItem>
                  <SelectItem value="weekly">Every week</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          {draft.recurrence === "weekly" ? (
            <div className="flex flex-wrap items-end gap-3">
              <fieldset className="flex gap-2">
                <legend className="text-sm">Days</legend>
                {DAYS.map((d) => (
                  <label key={d} className="checkbox">
                    <input
                      type="checkbox"
                      checked={draft.days.includes(d)}
                      onChange={() =>
                        setDraft({
                          ...draft,
                          days: draft.days.includes(d)
                            ? draft.days.filter((x) => x !== d)
                            : [...draft.days, d],
                        })
                      }
                    />
                    {d}
                  </label>
                ))}
              </fieldset>
              <div className="field">
                <Label htmlFor="bo-ds">From</Label>
                <Input
                  id="bo-ds"
                  type="time"
                  value={draft.day_start}
                  onChange={(e) =>
                    setDraft({ ...draft, day_start: e.target.value })
                  }
                />
              </div>
              <div className="field">
                <Label htmlFor="bo-de">Until</Label>
                <Input
                  id="bo-de"
                  type="time"
                  value={draft.day_end}
                  onChange={(e) =>
                    setDraft({ ...draft, day_end: e.target.value })
                  }
                />
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap gap-3">
              <div className="field">
                <Label htmlFor="bo-start">Starts (local)</Label>
                <Input
                  id="bo-start"
                  type="datetime-local"
                  value={draft.starts_local}
                  onChange={(e) =>
                    setDraft({ ...draft, starts_local: e.target.value })
                  }
                />
              </div>
              <div className="field">
                <Label htmlFor="bo-end">Ends (local)</Label>
                <Input
                  id="bo-end"
                  type="datetime-local"
                  value={draft.ends_local}
                  onChange={(e) =>
                    setDraft({ ...draft, ends_local: e.target.value })
                  }
                />
              </div>
            </div>
          )}
          <label className="checkbox">
            <input
              type="checkbox"
              checked={draft.allow_emergency}
              onChange={(e) =>
                setDraft({ ...draft, allow_emergency: e.target.checked })
              }
            />
            Let an emergency deployment install during it
          </label>
          <div className="flex gap-2">
            <Button type="submit" disabled={!draft.name.trim()}>
              Save
            </Button>
            <Button
              type="button"
              intent="neutral"
              onClick={() => setDraft(undefined)}
            >
              Cancel
            </Button>
          </div>
        </form>
      ) : null}
    </section>
  );
}

/* --- Dead-letter queue and diagnostics --------------------------------------- */

export function DeadLettersCard({ isAdmin, onUnauthenticated }: CardProps) {
  const queue = useAsync(() => patchOpsApi.deadLetters(), [], {
    onUnauthenticated,
  });
  const diags = useAsync(() => patchOpsApi.diagnostics(), [], {
    onUnauthenticated,
  });
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string>();
  const [notice, setNotice] = useState<string>();
  const act = async (fn: () => Promise<unknown>, done: string) => {
    setError(undefined);
    setNotice(undefined);
    try {
      await fn();
      setNotice(done);
      queue.reload();
      diags.reload();
    } catch (err) {
      setError(errText(err, "Could not do that"));
    }
  };
  const rows: DeadLetter[] = queue.data?.dead_letters ?? [];
  const received = (diags.data?.diagnostics ?? [])
    .filter((d) => d.state !== "requested")
    .slice(0, 10);
  return (
    <section className={CARD} aria-label="Dead-letter queue">
      <CardHead
        title="Failed installs waiting for a person"
        description="An install that failed in a way a retry would not fix (a signature, a missing dependency, a pre-install script), or that used all its retries after backing off. Read why, ask the device for a diagnostics bundle, retry it once more, or abandon it."
      />
      {error ? <Notice>{error}</Notice> : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}
      {isAdmin ? (
        <ReasonField id="dl-reason" value={reason} onChange={setReason} />
      ) : null}
      {rows.length === 0 ? (
        <EmptyState>Nothing is waiting.</EmptyState>
      ) : (
        <div className={TABLE_CARD}>
          <table>
            <thead>
              <tr>
                <th>Device</th>
                <th>Deployment</th>
                <th>Why</th>
                <th>Tries</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.map((d) => (
                <tr key={d.deployment_id + d.endpoint_id}>
                  <td>{d.hostname || d.endpoint_id}</td>
                  <td>{d.deployment_name}</td>
                  <td>
                    <strong title={FAILURE_CLASS_HINT[d.failure_class]}>
                      {d.failure_label}
                    </strong>
                    : {d.detail}
                    {d.scripts.length ? (
                      <div className="text-xs text-muted-foreground">
                        {d.scripts
                          .map(
                            (s) =>
                              `${s.phase}-install script exited ${s.exit_code}${s.output ? `: ${s.output}` : ""}`,
                          )
                          .join("; ")}
                      </div>
                    ) : null}
                  </td>
                  <td>{d.attempts}</td>
                  <td>
                    {isAdmin ? (
                      <div className="flex gap-1">
                        <Button
                          size="sm"
                          disabled={!reason.trim()}
                          onClick={() =>
                            void act(
                              () =>
                                patchOpsApi.deadLetterAction(
                                  "retry",
                                  d,
                                  reason,
                                ),
                              "Sent again.",
                            )
                          }
                        >
                          Retry
                        </Button>
                        <Button
                          size="sm"
                          intent="neutral"
                          disabled={!reason.trim()}
                          onClick={() =>
                            void act(
                              () =>
                                patchOpsApi.requestDiagnostics(
                                  d.endpoint_id,
                                  d.deployment_id,
                                  reason,
                                ),
                              "Diagnostics asked for. The bundle arrives when the device next checks in.",
                            )
                          }
                        >
                          Diagnostics
                        </Button>
                        <Button
                          size="sm"
                          intent="danger"
                          disabled={!reason.trim()}
                          onClick={() =>
                            void act(
                              () =>
                                patchOpsApi.deadLetterAction(
                                  "abandon",
                                  d,
                                  reason,
                                ),
                              "Abandoned.",
                            )
                          }
                        >
                          Abandon
                        </Button>
                      </div>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {received.length ? (
        <div className="mt-3">
          <h4 className="text-sm font-semibold">Diagnostics bundles</h4>
          <ul className="flex flex-col gap-1 text-sm">
            {received.map((x) => (
              <li key={x.id} className="flex items-center gap-2">
                <span>
                  {x.device_id.slice(0, 8)}:{" "}
                  {x.state === "received"
                    ? `${Math.round(x.size / 1024)} KB`
                    : `failed (${x.error})`}
                </span>
                {x.state === "received" && isAdmin ? (
                  <Button
                    size="sm"
                    intent="neutral"
                    disabled={!reason.trim()}
                    onClick={() =>
                      void act(
                        () => downloadDiagnostics(x.id, reason),
                        "Downloaded. The opening is in the audit log.",
                      )
                    }
                  >
                    Download
                  </Button>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}

/* --- Self-service catalogue ---------------------------------------------------- */

export function CatalogueCard({ isAdmin, onUnauthenticated }: CardProps) {
  const apps = useAsync(() => patchOpsApi.apps(), [], { onUnauthenticated });
  const requests = useAsync(() => patchOpsApi.appRequests(), [], {
    onUnauthenticated,
  });
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  const [pkg, setPkg] = useState("");
  const [name, setName] = useState("");
  const [needsApproval, setNeedsApproval] = useState(false);
  const [groupByApp, setGroupByApp] = useState<Record<string, string>>({});
  const [error, setError] = useState<string>();
  const act = async (fn: () => Promise<unknown>) => {
    setError(undefined);
    try {
      await fn();
      apps.reload();
      requests.reload();
    } catch (err) {
      setError(errText(err, "Could not do that"));
    }
  };
  const pending = (requests.data?.requests ?? []).filter(
    (r) => r.state === "pending",
  );
  return (
    <section className={CARD} aria-label="Self-service catalogue">
      <CardHead
        title="Self-service catalogue"
        description="Approved packages people may install on their own devices. Assign an app to a group as available (people ask for it) or required (it installs, after the usual deployment approval). Software you block is uninstalled with the block on the Needed tab."
      />
      {error ? <Notice>{error}</Notice> : null}
      {(apps.data?.apps ?? []).length === 0 ? (
        <EmptyState>No apps are published.</EmptyState>
      ) : (
        <ul className="flex flex-col gap-2 text-sm">
          {(apps.data?.apps ?? []).map((a) => (
            <li
              key={a.id}
              className="border-t border-border pt-2 first:border-t-0"
            >
              <strong>{a.name}</strong> ({a.package_id})
              {a.requires_approval ? ", needs approval" : ""}
              {a.retired_at ? ", retired" : ""}
              <div className="text-muted-foreground">
                {a.assignments.length
                  ? a.assignments
                      .map((x) => `${x.intent} for ${x.group_name}`)
                      .join("; ")
                  : "Not assigned"}
              </div>
              {isAdmin && !a.retired_at ? (
                <div className="mt-1 flex flex-wrap gap-1">
                  <Select
                    value={groupByApp[a.id] ?? "__all__"}
                    onValueChange={(v) =>
                      setGroupByApp((prev) => ({ ...prev, [a.id]: v }))
                    }
                  >
                    <SelectTrigger
                      aria-label={`Group for ${a.name}`}
                      id={`grp-${a.id}`}
                      size="sm"
                    >
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="__all__">Every device</SelectItem>
                      {(groups.data ?? []).map((g) => (
                        <SelectItem key={g.ID} value={g.ID}>
                          {g.Name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  {(["available", "required"] as const).map((intent) => (
                    <Button
                      key={intent}
                      size="sm"
                      intent="neutral"
                      onClick={() => {
                        const selected = groupByApp[a.id];
                        void act(() =>
                          patchOpsApi.assignApp(
                            a.id,
                            selected && selected !== "__all__"
                              ? selected
                              : null,
                            intent,
                          ),
                        );
                      }}
                    >
                      Make {intent}
                    </Button>
                  ))}
                  <Button
                    size="sm"
                    intent="danger"
                    onClick={() => void act(() => patchOpsApi.retireApp(a.id))}
                  >
                    Retire
                  </Button>
                </div>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {pending.length ? (
        <div className="mt-3">
          <h4 className="text-sm font-semibold">Requests waiting</h4>
          <ul className="flex flex-col gap-1 text-sm">
            {pending.map((r) => (
              <li key={r.id} className="flex items-center gap-2">
                <span>
                  {r.requested_by || "Someone"} on {r.hostname || r.device_id}{" "}
                  asked for {r.app_name}
                  {r.note ? `: ${r.note}` : ""}
                </span>
                {isAdmin ? (
                  <>
                    <Button
                      size="sm"
                      onClick={() =>
                        void act(() =>
                          patchOpsApi.decideAppRequest(r.id, true, ""),
                        )
                      }
                    >
                      Approve
                    </Button>
                    <Button
                      size="sm"
                      intent="danger"
                      onClick={() =>
                        void act(() =>
                          patchOpsApi.decideAppRequest(r.id, false, ""),
                        )
                      }
                    >
                      Reject
                    </Button>
                  </>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {isAdmin ? (
        <div className="mt-3 flex flex-wrap items-end gap-3">
          <div className="field">
            <Label htmlFor="app-pkg">Approved package id</Label>
            <Input
              id="app-pkg"
              value={pkg}
              onChange={(e) => setPkg(e.target.value)}
            />
          </div>
          <div className="field">
            <Label htmlFor="app-name">Name people see</Label>
            <Input
              id="app-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={needsApproval}
              onChange={(e) => setNeedsApproval(e.target.checked)}
            />
            Needs approval
          </label>
          <Button
            intent="approve"
            disabled={!pkg.trim() || !name.trim()}
            onClick={() =>
              void act(() =>
                patchOpsApi.publishApp({
                  package_id: pkg.trim(),
                  name,
                  description: "",
                  category: "",
                  requires_approval: needsApproval,
                }),
              ).then(() => {
                setPkg("");
                setName("");
              })
            }
          >
            Publish
          </Button>
        </div>
      ) : null}
    </section>
  );
}

/* --- Disk encryption ------------------------------------------------------------- */

export function EncryptionCard({
  isAdmin,
  canReadKeys,
  onUnauthenticated,
}: CardProps & { canReadKeys: boolean }) {
  const data = useAsync(() => patchOpsApi.encryption(), [], {
    onUnauthenticated,
  });
  const reqs = useAsync(() => patchOpsApi.encryptionRequests(), [], {
    onUnauthenticated,
  });
  const [reason, setReason] = useState("");
  const [keys, setKeys] = useState<{ device: string; list: EscrowedKey[] }>();
  const [shown, setShown] = useState<EscrowedKey>();
  const [error, setError] = useState<string>();
  const [notice, setNotice] = useState<string>();
  const act = async (fn: () => Promise<unknown>, done?: string) => {
    setError(undefined);
    setNotice(undefined);
    try {
      await fn();
      if (done) setNotice(done);
      data.reload();
      reqs.reload();
    } catch (err) {
      setError(errText(err, "Could not do that"));
    }
  };
  const policy = data.data?.policy;
  const devices: DeviceEncryption[] = data.data?.devices ?? [];
  const waiting = (reqs.data?.requests ?? []).filter(
    (r) => r.state === "awaiting_approval",
  );
  return (
    <section className={CARD} aria-label="Disk encryption">
      <CardHead
        title="Disk encryption"
        description="BitLocker, FileVault and LUKS status from each device, and BitLocker recovery passwords escrowed sealed. Reading a recovery key needs its own permission and a reason, and is audited. Turning BitLocker on needs a second administrator, and starts only after the new recovery password is escrowed."
      />
      {error ? <Notice>{error}</Notice> : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}
      {policy && isAdmin ? (
        <div className="flex flex-wrap gap-4 text-sm">
          <label className="checkbox">
            <input
              type="checkbox"
              checked={policy.require_encryption}
              onChange={(e) =>
                void act(() =>
                  patchOpsApi.setEncryptionPolicy({
                    ...policy,
                    require_encryption: e.target.checked,
                  }),
                )
              }
            />
            Require disk encryption (an unencrypted device is a compliance gap)
          </label>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={policy.remediate_windows}
              disabled={!policy.require_encryption}
              onChange={(e) =>
                void act(() =>
                  patchOpsApi.setEncryptionPolicy({
                    ...policy,
                    remediate_windows: e.target.checked,
                  }),
                )
              }
            />
            Let administrators turn BitLocker on from here (Windows, after
            approval)
          </label>
        </div>
      ) : null}
      {isAdmin ? (
        <ReasonField id="enc-reason" value={reason} onChange={setReason} />
      ) : null}
      {waiting.length ? (
        <ul
          className="my-2 flex flex-col gap-1 text-sm"
          aria-label="Waiting for approval"
        >
          {waiting.map((r) => (
            <li key={r.id} className="flex items-center gap-2">
              <span>
                Turn BitLocker on for{" "}
                {devices.find((d) => d.device_id === r.device_id)?.hostname ??
                  r.device_id}
                , asked by {r.requested_by}: {r.reason}
              </span>
              {isAdmin ? (
                <>
                  <Button
                    size="sm"
                    disabled={!reason.trim()}
                    onClick={() =>
                      void act(() =>
                        patchOpsApi.decideEnable(r.id, true, reason),
                      )
                    }
                  >
                    Approve
                  </Button>
                  <Button
                    size="sm"
                    intent="danger"
                    disabled={!reason.trim()}
                    onClick={() =>
                      void act(() =>
                        patchOpsApi.decideEnable(r.id, false, reason),
                      )
                    }
                  >
                    Reject
                  </Button>
                </>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
      {devices.length === 0 ? (
        <EmptyState>No device has reported its encryption yet.</EmptyState>
      ) : (
        <div className={TABLE_CARD}>
          <table>
            <thead>
              <tr>
                <th>Device</th>
                <th>Encrypted</th>
                <th>Escrowed keys</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {devices.map((d) => (
                <tr key={d.device_id}>
                  <td>{d.hostname}</td>
                  <td>
                    {d.encrypted}
                    {d.gap ? " (gap)" : ""}
                  </td>
                  <td>{d.escrowed}</td>
                  <td>
                    <div className="flex gap-1">
                      {isAdmin ? (
                        <Button
                          size="sm"
                          intent="neutral"
                          disabled={!reason.trim()}
                          onClick={() =>
                            void act(
                              () =>
                                patchOpsApi.requestEscrow(d.device_id, reason),
                              "Asked the device for its recovery keys.",
                            )
                          }
                        >
                          Escrow keys
                        </Button>
                      ) : null}
                      {isAdmin &&
                      d.gap &&
                      policy?.remediate_windows &&
                      d.os.toLowerCase().includes("windows") ? (
                        <Button
                          size="sm"
                          disabled={!reason.trim()}
                          onClick={() =>
                            void act(
                              () =>
                                patchOpsApi.requestEnable(d.device_id, reason),
                              "Waiting for a second administrator.",
                            )
                          }
                        >
                          Turn BitLocker on
                        </Button>
                      ) : null}
                      {d.escrowed > 0 ? (
                        <Button
                          size="sm"
                          intent="neutral"
                          onClick={() =>
                            void patchOpsApi
                              .escrowedKeys(d.device_id)
                              .then((r) =>
                                setKeys({ device: d.device_id, list: r.keys }),
                              )
                              .catch((err) =>
                                setError(
                                  errText(err, "Could not list the keys"),
                                ),
                              )
                          }
                        >
                          Keys
                        </Button>
                      ) : null}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {keys ? (
        <ul
          className="mt-2 flex flex-col gap-1 text-sm"
          aria-label="Escrowed keys"
        >
          {keys.list.map((k) => (
            <li key={k.id} className="flex items-center gap-2">
              <span>
                {k.kind} {k.volume} protector {k.protector_id}
                {k.last_read_by ? `, last read by ${k.last_read_by}` : ""}
              </span>
              {canReadKeys ? (
                <Button
                  size="sm"
                  intent="neutral"
                  disabled={!reason.trim()}
                  onClick={() =>
                    void patchOpsApi
                      .readKey(keys.device, k.id, reason)
                      .then(setShown)
                      .catch((err) =>
                        setError(errText(err, "Could not read the key")),
                      )
                  }
                >
                  Show recovery key
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
      {shown?.secret ? (
        <Notice tone="info">
          Recovery key for {shown.volume} ({shown.protector_id}):{" "}
          <code>{shown.secret}</code>. This reading is in the audit log.
        </Notice>
      ) : null}
    </section>
  );
}

/* --- Wake-on-LAN and nearest source ---------------------------------------------- */

export function WakeCard({ isAdmin, onUnauthenticated }: CardProps) {
  const sites = useAsync(() => patchOpsApi.siteSources(), [], {
    onUnauthenticated,
  });
  const devices = useAsync(
    () => (isAdmin ? api.devices() : Promise.resolve([])),
    [isAdmin],
    { onUnauthenticated },
  );
  const [device, setDevice] = useState("");
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string>();
  const [notice, setNotice] = useState<string>();
  const wake = async () => {
    setError(undefined);
    setNotice(undefined);
    try {
      const w = await patchOpsApi.wake(device, reason);
      setNotice(
        `A neighbour on the same network will send the wake-up packet (${w.broadcast}).`,
      );
    } catch (err) {
      setError(errText(err, "Could not wake the device"));
    }
  };
  const rows = sites.data?.sites ?? [];
  return (
    <section className={CARD} aria-label="Wake and download sources">
      <CardHead
        title="Wake-on-LAN and download sources"
        description="Wake a sleeping machine for off-hours patching: an awake device on its network sends the wake-up packet, only ever for the workspace's own devices. Below, the download source each site measured as nearest; packages still come from the vendor's own address where there is one, never through this server."
      />
      {error ? <Notice>{error}</Notice> : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}
      {isAdmin ? (
        <div className="flex flex-wrap items-end gap-3">
          <div className="field min-w-64">
            <Label htmlFor="wake-device">Device to wake</Label>
            <Select value={device} onValueChange={setDevice}>
              <SelectTrigger id="wake-device" className="w-full">
                <SelectValue placeholder="Choose a device" />
              </SelectTrigger>
              <SelectContent>
                {(Array.isArray(devices.data) ? devices.data : []).map((d) => (
                  <SelectItem key={d.ID} value={d.ID}>
                    {d.Hostname}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <ReasonField id="wake-reason" value={reason} onChange={setReason} />
          <Button
            disabled={!device || !reason.trim()}
            onClick={() => void wake()}
          >
            Wake
          </Button>
        </div>
      ) : null}
      {rows.length === 0 ? (
        <p className="mt-2 text-sm text-muted-foreground">
          No site has measured its sources yet.
        </p>
      ) : (
        <div className={TABLE_CARD + " mt-3"}>
          <table>
            <thead>
              <tr>
                <th>Site</th>
                <th>Nearest source</th>
                <th>Speed</th>
                <th>First byte</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => (
                <tr key={s.site}>
                  <td>{s.site}</td>
                  <td>
                    {s.source}
                    {s.source_ref ? ` (${s.source_ref.slice(0, 8)})` : ""}
                  </td>
                  <td>{(s.kbps / 1000).toFixed(1)} Mbit/s</td>
                  <td>{s.latency_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

/* --- Auto-approval holds ---------------------------------------------------------- */

export function RuleHoldsCard({ isAdmin, onUnauthenticated }: CardProps) {
  const holds = useAsync(() => patchOpsApi.ruleHolds(), [], {
    onUnauthenticated,
  });
  const [vendor, setVendor] = useState("");
  const [product, setProduct] = useState("");
  const [version, setVersion] = useState("");
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string>();
  const act = async (fn: () => Promise<unknown>) => {
    setError(undefined);
    try {
      await fn();
      holds.reload();
    } catch (err) {
      setError(errText(err, "Could not change the hold"));
    }
  };
  const rows = holds.data?.holds ?? [];
  return (
    <section className={CARD} aria-label="Auto-approval holds">
      <CardHead
        title="Auto-approval holds"
        description="Stop every auto-approve rule for a vendor, a product, or one version of it (a known-bad update), until you lift the hold. People can still approve by hand."
      />
      {error ? <Notice>{error}</Notice> : null}
      {rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">No holds.</p>
      ) : (
        <ul className="flex flex-col gap-1 text-sm">
          {rows.map((h) => (
            <li key={h.id} className="flex items-center gap-2">
              <span>
                {[h.vendor, h.product, h.version].filter(Boolean).join(" ")}:{" "}
                {h.reason} ({h.created_by})
              </span>
              {isAdmin ? (
                <Button
                  size="sm"
                  intent="neutral"
                  onClick={() =>
                    void act(() => patchOpsApi.deleteRuleHold(h.id))
                  }
                >
                  Lift
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {isAdmin ? (
        <div className="mt-3 flex flex-wrap items-end gap-3">
          <div className="field">
            <Label htmlFor="hold-vendor">Vendor</Label>
            <Input
              id="hold-vendor"
              value={vendor}
              onChange={(e) => setVendor(e.target.value)}
            />
          </div>
          <div className="field">
            <Label htmlFor="hold-product">Product</Label>
            <Input
              id="hold-product"
              value={product}
              onChange={(e) => setProduct(e.target.value)}
            />
          </div>
          <div className="field">
            <Label htmlFor="hold-version">Version (empty: all)</Label>
            <Input
              id="hold-version"
              value={version}
              onChange={(e) => setVersion(e.target.value)}
            />
          </div>
          <div className="field min-w-64">
            <Label htmlFor="hold-reason">Why</Label>
            <Input
              id="hold-reason"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </div>
          <Button
            intent="danger"
            disabled={(!vendor.trim() && !product.trim()) || !reason.trim()}
            onClick={() =>
              void act(() =>
                patchOpsApi.createRuleHold({
                  vendor,
                  product,
                  version,
                  reason,
                }),
              ).then(() => {
                setVendor("");
                setProduct("");
                setVersion("");
                setReason("");
              })
            }
          >
            Hold
          </Button>
        </div>
      ) : null}
    </section>
  );
}

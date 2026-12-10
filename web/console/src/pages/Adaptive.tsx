import { useState } from "react";
import { api, type PolicyStage, type SessionInfo } from "../lib/api";
import {
  DAY_CHOICES,
  MAX_THRESHOLD,
  WATCH_VERDICTS,
  adaptiveApi,
  draftProblem,
  emptyDraft,
  escalationState,
  refreshNote,
  rulesLine,
  sortEscalations,
  sortWatches,
  strictRepeatSummary,
  thresholdProblem,
  timeLeft,
  watchState,
  type AdaptiveSettings,
  type WatchDraft,
  type WatchVerdict,
} from "../lib/adaptive";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  ConfirmButton,
  EmptyState,
  Loading,
  Notice,
  PageHead,
  Switch,
} from "../components/ui";

/**
 * Protect -> Adaptive: the watchlist and stricter-on-repeat.
 *
 * Both are off until the workspace owner switches them on, and both only
 * ever make a policy stricter, for a fixed time. Nothing extra is collected:
 * a watch is about a device group, and a block is opened from events the
 * endpoints already report. Devices enforce what the server decided, offline
 * too, until it ends on its own.
 */
export function Adaptive({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const settings = useAsync(() => adaptiveApi.settings(), [], {
    onUnauthenticated,
  });
  const watches = useAsync(() => adaptiveApi.watches(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });
  const escalations = useAsync(() => adaptiveApi.escalations(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const policies = useAsync(() => api.policies(), [], { onUnauthenticated });
  // Each policy's stage: a watch only tightens an enforcing one. A failed
  // read leaves every policy offered, and the server's refusal says why.
  const evidence = useAsync(() => api.policyEvidence(), [], {
    onUnauthenticated,
  });
  const stageOf = new Map<string, PolicyStage>(
    (evidence.data ?? []).map((e) => [e.policy_id, e.stage]),
  );
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });

  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

  const s = settings.data;
  const canManage = s?.can_manage ?? false;
  const policyName = (id: string) =>
    policies.data?.find((p) => p.ID === id)?.Name ?? "a deleted policy";

  /** Runs one change; true when it was saved. */
  const act = async (
    fn: () => Promise<string | undefined>,
  ): Promise<boolean> => {
    setError(undefined);
    setNote(undefined);
    setBusy(true);
    try {
      setNote(await fn());
      return true;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
      return false;
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHead
        title="Adaptive protection"
        subtitle="Make chosen policies stricter for a while, for a device group or for one person who keeps overriding a rule. Nothing extra is collected, and every change ends on its own."
      />
      {/* One 16 px stack for the notices and the three cards, so card
          borders never touch (L1). */}
      <div className="flex flex-col gap-4">
        {error ? <Notice>{error}</Notice> : null}
        {note ? <Notice tone="warning">{note}</Notice> : null}

        {settings.loading && !s ? (
          <Loading />
        ) : settings.error ? (
          <Notice>{settings.error}</Notice>
        ) : s ? (
          <SettingsCard
            settings={s}
            session={session}
            busy={busy}
            onSave={(patch) =>
              act(async () => {
                await adaptiveApi.saveSettings(patch);
                settings.reload();
                escalations.reload();
                return undefined;
              })
            }
          />
        ) : null}

        <section className="card">
          <h2 className="card-title">Active blocks</h2>
          <p className="tile-note" style={{ marginTop: -6 }}>
            Opened by stricter-on-repeat. Each names the user the way their own
            events already do, and ends by itself after 24 hours.
          </p>
          {escalations.loading && !escalations.data ? (
            <Loading />
          ) : escalations.error ? (
            <Notice>{escalations.error}</Notice>
          ) : (escalations.data ?? []).length === 0 ? (
            <EmptyState>No one is under a stricter rule right now.</EmptyState>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>User</th>
                    <th>Policy</th>
                    <th>Why</th>
                    <th>Ends</th>
                    {canManage ? <th /> : null}
                  </tr>
                </thead>
                <tbody>
                  {sortEscalations(escalations.data ?? []).map((e) => {
                    const state = escalationState(e);
                    return (
                      <tr
                        key={e.id}
                        className={state === "blocking" ? "" : "muted"}
                      >
                        <td className="mono">{e.actor_user}</td>
                        <td>{e.policy_name || policyName(e.policy_id)}</td>
                        <td className="muted">
                          {e.trigger_count} justified overrides in 24 hours ·{" "}
                          {relativeTime(e.created_at)}
                        </td>
                        <td title={absoluteTime(e.expires_at)}>
                          {state === "blocking"
                            ? timeLeft(e.expires_at)
                            : state === "lifted"
                              ? `Lifted ${relativeTime(e.lifted_at)}`
                              : `Ended ${relativeTime(e.expires_at)}`}
                        </td>
                        {canManage ? (
                          <td style={{ textAlign: "right" }}>
                            {state === "blocking" ? (
                              <ConfirmButton
                                className={buttonVariants({
                                  variant: "outline",
                                  size: "sm",
                                })}
                                label="Lift now"
                                armedLabel="Confirm lift"
                                disabled={busy}
                                onConfirm={() =>
                                  void act(async () => {
                                    const r = await adaptiveApi.lift(e.id);
                                    escalations.reload();
                                    return refreshNote(r.refresh);
                                  })
                                }
                              />
                            ) : null}
                          </td>
                        ) : null}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="card">
          <h2 className="card-title">Watchlist</h2>
          <p className="tile-note" style={{ marginTop: -6 }}>
            Hold a device group to a stricter verdict on chosen policies until a
            date, for example a notice-period group that is blocked instead of
            warned for 30 days.
          </p>
          {watches.loading && !watches.data ? (
            <Loading />
          ) : watches.error ? (
            <Notice>{watches.error}</Notice>
          ) : (watches.data ?? []).length === 0 ? (
            <EmptyState>No device group is being watched.</EmptyState>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Group</th>
                    <th>Stricter rules</th>
                    <th>Until</th>
                    {canManage ? <th /> : null}
                  </tr>
                </thead>
                <tbody>
                  {sortWatches(watches.data ?? []).map((w) => {
                    const state = watchState(w);
                    return (
                      <tr
                        key={w.id}
                        className={state === "live" ? "" : "muted"}
                      >
                        <td>
                          {w.group_name}
                          {w.label && w.label !== w.group_name ? (
                            <span className="muted"> · {w.label}</span>
                          ) : null}
                        </td>
                        <td>{rulesLine(w.rules, policyName)}</td>
                        <td title={absoluteTime(w.until)}>
                          {state === "live"
                            ? timeLeft(w.until)
                            : state === "revoked"
                              ? `Ended early ${relativeTime(w.revoked_at)}`
                              : `Ended ${relativeTime(w.until)}`}
                        </td>
                        {canManage ? (
                          <td style={{ textAlign: "right" }}>
                            {state === "live" ? (
                              <ConfirmButton
                                className={buttonVariants({
                                  variant: "outline",
                                  size: "sm",
                                })}
                                label="End now"
                                armedLabel="Confirm end"
                                disabled={busy}
                                onConfirm={() =>
                                  void act(async () => {
                                    const r = await adaptiveApi.revokeWatch(
                                      w.id,
                                    );
                                    watches.reload();
                                    return refreshNote(r.refresh);
                                  })
                                }
                              />
                            ) : null}
                          </td>
                        ) : null}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {canManage && s?.watchlist_enabled ? (
            <WatchEditor
              busy={busy}
              groups={(groups.data ?? []).map((g) => ({
                id: g.ID,
                name: g.Name,
              }))}
              policies={(policies.data ?? [])
                .filter((p) => p.Enabled)
                .map((p) => ({
                  id: p.ID,
                  name: p.Name,
                  stage: stageOf.get(p.ID),
                }))}
              onCreate={(draft) =>
                act(async () => {
                  const r = await adaptiveApi.createWatch(draft);
                  watches.reload();
                  return refreshNote(r.refresh);
                })
              }
            />
          ) : canManage && s && !s.watchlist_enabled ? (
            <p className="tile-note">
              The watchlist is switched off. The workspace owner can switch it
              on above.
            </p>
          ) : null}
        </section>
      </div>
    </>
  );
}

function SettingsCard({
  settings,
  session,
  busy,
  onSave,
}: {
  settings: AdaptiveSettings;
  session: SessionInfo;
  busy: boolean;
  onSave: (
    patch: Partial<
      Pick<
        AdaptiveSettings,
        | "watchlist_enabled"
        | "strict_repeat_enabled"
        | "strict_repeat_threshold"
      >
    >,
  ) => Promise<boolean>;
}) {
  const [threshold, setThreshold] = useState(
    String(settings.strict_repeat_threshold),
  );
  const n = Number(threshold);
  const problem = thresholdProblem(n);
  const locked = !settings.can_configure;
  const why = locked ? "Only the workspace owner can change this." : undefined;

  return (
    <section className="card">
      <h2 className="card-title">Switches</h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        {locked
          ? `Only the workspace owner can switch these on or off${session.role === "auditor" ? "" : ", or change the threshold"}.`
          : "Off by default. Every change is recorded in the audit log and reaches devices within a minute."}
      </p>
      <div style={{ display: "grid", gap: 12 }}>
        <div>
          <Switch
            checked={settings.watchlist_enabled}
            disabled={locked || busy}
            title={why}
            label="Watchlist"
            onChange={(on) => void onSave({ watchlist_enabled: on })}
          />
          <p className="tile-note mt-1 pl-[46px]">
            Lets admins hold a device group to a stricter verdict for a set
            time. Switching it off ends every watch's effect on devices.
          </p>
        </div>
        <div>
          <Switch
            checked={settings.strict_repeat_enabled}
            disabled={locked || busy}
            title={why}
            label="Stricter on repeat"
            onChange={(on) => void onSave({ strict_repeat_enabled: on })}
          />
          <p className="tile-note mt-1 pl-[46px]">
            {strictRepeatSummary(settings.strict_repeat_threshold)} Admins are
            told, and can lift a block early.
          </p>
        </div>
        <div className="field">
          <label htmlFor="adaptive-threshold">
            Justified overrides before blocking
          </label>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <Input
              id="adaptive-threshold"
              type="number"
              min={1}
              max={MAX_THRESHOLD}
              style={{ width: 90 }}
              value={threshold}
              disabled={locked || busy}
              title={why}
              aria-invalid={problem !== undefined}
              onChange={(e) => setThreshold(e.target.value)}
            />
            {!locked ? (
              <button
                type="button"
                className={buttonVariants({ variant: "outline", size: "sm" })}
                title={
                  n === settings.strict_repeat_threshold
                    ? "Change the number to save it; it is already the saved value."
                    : "Save this threshold. Devices pick it up within a minute."
                }
                disabled={
                  busy ||
                  problem !== undefined ||
                  n === settings.strict_repeat_threshold
                }
                onClick={() => void onSave({ strict_repeat_threshold: n })}
              >
                Save
              </button>
            ) : null}
          </div>
          {problem ? (
            <span className="tile-note attention">{problem}</span>
          ) : null}
        </div>
      </div>
    </section>
  );
}

function WatchEditor({
  busy,
  groups,
  policies,
  onCreate,
}: {
  busy: boolean;
  groups: { id: string; name: string }[];
  /** `stage` absent or "enforce" may be watched; Simulate and Notify not. */
  policies: { id: string; name: string; stage?: PolicyStage }[];
  onCreate: (draft: WatchDraft) => Promise<boolean>;
}) {
  const [draft, setDraft] = useState<WatchDraft>(emptyDraft);
  const [touched, setTouched] = useState(false);
  // A pick made before the stages arrived never goes to a policy still in
  // Simulate or Notify.
  const trialIds = new Set(
    policies
      .filter((p) => p.stage === "simulate" || p.stage === "notify")
      .map((p) => p.id),
  );
  const sendable: WatchDraft = {
    ...draft,
    rules: Object.fromEntries(
      Object.entries(draft.rules).filter(([id]) => !trialIds.has(id)),
    ),
  };
  const problem = draftProblem(sendable);

  const setRule = (id: string, v: WatchVerdict | "") =>
    setDraft((d) => ({
      ...d,
      rules: { ...d.rules, [id]: v === "" ? undefined : v },
    }));

  return (
    <form
      style={{ marginTop: 16 }}
      onSubmit={(e) => {
        e.preventDefault();
        setTouched(true);
        if (problem) return;
        void onCreate(sendable).then((saved) => {
          if (!saved) return;
          setDraft(emptyDraft());
          setTouched(false);
        });
      }}
    >
      <h3 style={{ margin: "0 0 8px" }}>Watch a device group</h3>
      <div style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
        <div className="field">
          <label htmlFor="watch-group">Device group</label>
          <Select
            value={draft.device_group_id}
            onValueChange={(v) =>
              setDraft((d) => ({ ...d, device_group_id: v }))
            }
          >
            <SelectTrigger id="watch-group">
              <SelectValue placeholder="Choose a group" />
            </SelectTrigger>
            <SelectContent>
              {groups.map((g) => (
                <SelectItem key={g.id} value={g.id}>
                  {g.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="field">
          <label htmlFor="watch-label">Label (optional)</label>
          <Input
            id="watch-label"
            value={draft.label}
            placeholder="Notice period"
            onChange={(e) => setDraft((d) => ({ ...d, label: e.target.value }))}
          />
        </div>
        <div className="field">
          <label htmlFor="watch-days">For</label>
          <Select
            value={String(draft.days)}
            onValueChange={(v) =>
              setDraft((d) => ({ ...d, days: Number(v) }))
            }
          >
            <SelectTrigger id="watch-days">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {DAY_CHOICES.map((c) => (
                <SelectItem key={c.days} value={String(c.days)}>
                  {c.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      <fieldset style={{ border: 0, padding: 0, margin: "12px 0" }}>
        <legend className="tile-note">
          Which policies to make stricter. A watch can only tighten: the server
          refuses a verdict that is not stricter than the policy's own, and a
          policy still in Simulate or Notify.
        </legend>
        {policies.length === 0 ? (
          <EmptyState>No enabled policies.</EmptyState>
        ) : (
          <div className="table-wrap">
            <table>
              <tbody>
                {policies.map((p) => {
                  // The server refuses a policy still in Simulate or Notify.
                  const trial =
                    p.stage === "simulate" || p.stage === "notify"
                      ? `Still in ${p.stage === "simulate" ? "Simulate" : "Notify"}: a watch only tightens enforcing policies.`
                      : undefined;
                  return (
                    <tr key={p.id}>
                      <td>
                        {p.name}
                        {trial ? (
                          <div
                            className="tile-note"
                            id={`watch-trial-${p.id}`}
                            style={{ margin: 0 }}
                          >
                            {trial}
                          </div>
                        ) : null}
                      </td>
                      <td style={{ textAlign: "right" }}>
                        <Select
                          disabled={Boolean(trial)}
                          value={
                            trial
                              ? "__unchanged__"
                              : (draft.rules[p.id] || "__unchanged__")
                          }
                          onValueChange={(v) =>
                            setRule(
                              p.id,
                              (v === "__unchanged__"
                                ? ""
                                : v) as WatchVerdict | "",
                            )
                          }
                        >
                          <SelectTrigger
                            size="sm"
                            aria-label={`While watched, ${p.name}`}
                            aria-describedby={
                              trial ? `watch-trial-${p.id}` : undefined
                            }
                            disabled={Boolean(trial)}
                          >
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            <SelectItem value="__unchanged__">
                              Unchanged
                            </SelectItem>
                            {WATCH_VERDICTS.map((v) => (
                              <SelectItem key={v.value} value={v.value}>
                                {v.label}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </fieldset>

      {touched && problem ? <Notice tone="warning">{problem}</Notice> : null}
      <button
        type="submit"
        className={buttonVariants({ variant: "default" })}
        disabled={busy}
      >
        {busy ? "Saving…" : "Start watch"}
      </button>
    </form>
  );
}

import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import {
  KIND_LABEL,
  MODE_LABEL,
  SHELL_LABEL,
  TIER_HELP,
  TIER_LABEL,
  blankDraft,
  draftOf,
  draftProblem,
  findingLine,
  isPending,
  modesFor,
  reasonProblem,
  runBlocked,
  runRequirement,
  scriptsApi,
  summaryLine,
  tierTone,
  type Draft,
  type LintResult,
  type RunMode,
  type Script,
  type ScriptKind,
  type Shell,
  type Tier,
} from "../lib/scripts";
import { useAsync } from "../lib/useAsync";
import { ApiError } from "../lib/api";
import {
  ConfirmButton,
  EmptyState,
  Loading,
  Notice,
  PageHead,
  Switch,
} from "../components/ui";
import { RunOutput } from "../components/ScriptRunOutput";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";

/**
 * Devices › Scripts: the workspace's script library, the editor, running a
 * script on devices or groups, the dry run of a detect/fix pair, and the
 * history of every run with its output.
 *
 * DSS ONE records policy events, not people: the library refuses a script
 * that looks like it collects anything about employees, and the rules say
 * so above the library. Who may run what is the server's call; this page
 * says what it will ask for before it asks.
 */
export function Scripts({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const lib = useAsync(() => scriptsApi.library(), [], { onUnauthenticated });
  const templates = useAsync(() => scriptsApi.templates(), [], {
    onUnauthenticated,
  });
  const runs = useAsync(() => scriptsApi.runs(), [], {
    onUnauthenticated,
    refreshMs: 15_000,
  });

  const [editing, setEditing] = useState<
    { script?: Script; draft: Draft } | undefined
  >();
  const [running, setRunning] = useState<
    { script: Script; mode: RunMode } | undefined
  >();
  const [notice, setNotice] = useState<
    { tone?: "success" | "info"; text: string; link?: boolean } | undefined
  >();
  const [error, setError] = useState<string>();

  const data = lib.data;
  const blocked = data ? runBlocked(data) : undefined;
  const canWrite = data?.can_run ?? false;

  const addTemplate = async (key: string) => {
    setError(undefined);
    try {
      const { script } = await scriptsApi.addTemplate(key);
      setNotice({
        tone: "success",
        text: `${script.name} added to the library.`,
      });
      lib.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not add it");
    }
  };

  const archive = async (s: Script) => {
    setError(undefined);
    try {
      await scriptsApi.archive(s.id);
      lib.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not archive it");
    }
  };

  return (
    <>
      <PageHead
        title="Scripts"
        subtitle="Checks and fixes you run on devices: signed, tiered by risk, and recorded."
      />
      {error ? <Notice>{error}</Notice> : null}
      {notice ? (
        <Notice tone={notice.tone}>
          {notice.text}
          {notice.link ? (
            <>
              {" "}
              <Link to="/change-approvals">Open change approvals</Link>
            </>
          ) : null}
        </Notice>
      ) : null}

      {lib.loading && !data ? (
        <Loading />
      ) : lib.error ? (
        <Notice>{lib.error}</Notice>
      ) : data ? (
        <>
          {blocked ? (
            <Notice tone="warning">
              {blocked}{" "}
              {!data.capability.enabled && session.role === "owner" ? (
                <Link to="/settings/security">Security controls</Link>
              ) : null}
            </Notice>
          ) : null}

          <details className="card" style={{ marginBottom: 20 }}>
            <summary>
              <strong>The library's rules</strong>
            </summary>
            <ul style={{ margin: "8px 0 0", paddingLeft: 18 }}>
              {data.rules.map((r) => (
                <li key={r} className="tile-note">
                  {r}
                </li>
              ))}
            </ul>
          </details>

          {canWrite && !editing ? (
            <div className="inline-form" style={{ marginBottom: 16 }}>
              <button
                className={buttonVariants({ variant: "default" })}
                onClick={() => {
                  setNotice(undefined);
                  setRunning(undefined);
                  setEditing({ draft: blankDraft("single") });
                }}
              >
                New script
              </button>
              <button
                className={buttonVariants({ variant: "outline" })}
                onClick={() => {
                  setNotice(undefined);
                  setRunning(undefined);
                  setEditing({ draft: blankDraft("detect_fix") });
                }}
              >
                New detect and fix pair
              </button>
            </div>
          ) : null}

          {editing ? (
            <ScriptEditor
              script={editing.script}
              draft={editing.draft}
              onChange={(draft) => setEditing({ ...editing, draft })}
              onCancel={() => setEditing(undefined)}
              onSaved={(s) => {
                setEditing(undefined);
                setNotice({
                  tone: "success",
                  text: `${s.name} saved as version ${s.current_version}.`,
                });
                lib.reload();
              }}
            />
          ) : null}

          {running ? (
            <RunForm
              script={running.script}
              mode={running.mode}
              onCancel={() => setRunning(undefined)}
              onDone={(text, link) => {
                setRunning(undefined);
                setNotice({ tone: link ? "info" : "success", text, link });
                runs.reload();
                lib.reload();
              }}
            />
          ) : null}

          <h2 className="card-title">Library</h2>
          {data.scripts.length === 0 ? (
            <EmptyState>
              No scripts yet. Start from one of the starters below, or write
              your own.
            </EmptyState>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Script</th>
                    <th>Kind</th>
                    <th>Tier</th>
                    <th>Version</th>
                    <th>Last run</th>
                    {canWrite ? <th /> : null}
                  </tr>
                </thead>
                <tbody>
                  {data.scripts.map((s) => (
                    <tr key={s.id}>
                      <td>
                        <strong>{s.name}</strong>
                        <div className="tile-note" style={{ margin: 0 }}>
                          {SHELL_LABEL[s.current.shell]}
                          {s.description ? ` — ${s.description}` : ""}
                        </div>
                      </td>
                      <td>{KIND_LABEL[s.kind]}</td>
                      <td>
                        <TierBadge tier={s.current.tier} />
                      </td>
                      <td title={absoluteTime(s.updated_at)}>
                        v{s.current_version}
                      </td>
                      <td>
                        {s.last_run_at ? relativeTime(s.last_run_at) : "Never"}
                      </td>
                      {canWrite ? (
                        <td style={{ whiteSpace: "nowrap" }}>
                          {modesFor(s.kind).map((m) => (
                            <button
                              key={m}
                              className={buttonVariants({ variant: "outline", size: "sm" })}
                              disabled={Boolean(blocked)}
                              title={blocked}
                              onClick={() => {
                                setNotice(undefined);
                                setEditing(undefined);
                                setRunning({ script: s, mode: m });
                              }}
                            >
                              {m === "dry_run" ? "Dry run" : "Run"}
                            </button>
                          ))}{" "}
                          <button
                            className={buttonVariants({ variant: "outline", size: "sm" })}
                            onClick={() => {
                              setNotice(undefined);
                              setRunning(undefined);
                              setEditing({ script: s, draft: draftOf(s) });
                            }}
                          >
                            Edit
                          </button>{" "}
                          <ConfirmButton
                            className={buttonVariants({ variant: "outline", size: "sm" })}
                            label="Archive"
                            onConfirm={() => void archive(s)}
                          />
                        </td>
                      ) : null}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {canWrite && templates.data && templates.data.length > 0 ? (
            <details className="card" style={{ marginTop: 16 }}>
              <summary>
                <strong>Starters</strong>{" "}
                <span className="muted">
                  read-only and change tier, each saying what its exit code
                  means
                </span>
              </summary>
              <ul
                style={{ margin: "8px 0 0", paddingLeft: 0, listStyle: "none" }}
              >
                {templates.data.map((t) => (
                  <li key={t.key} style={{ marginBottom: 10 }}>
                    <strong>{t.name}</strong> <TierBadge tier={t.tier} />{" "}
                    <span className="muted">
                      {KIND_LABEL[t.kind]} · {SHELL_LABEL[t.shell]} ·{" "}
                      {t.platforms}
                    </span>
                    <div className="tile-note" style={{ margin: "2px 0" }}>
                      {t.description}
                    </div>
                    <button
                      className={buttonVariants({ variant: "outline", size: "sm" })}
                      onClick={() => void addTemplate(t.key)}
                    >
                      Add to library
                    </button>
                  </li>
                ))}
              </ul>
            </details>
          ) : null}

          <ScriptSettingsCard
            settings={data.settings}
            isOwner={data.is_owner}
            onSaved={lib.reload}
          />
        </>
      ) : null}

      <h2 className="card-title" style={{ marginTop: 24 }}>
        Run history
      </h2>
      {runs.loading && !runs.data ? (
        <Loading />
      ) : runs.error ? (
        <Notice>{runs.error}</Notice>
      ) : (runs.data ?? []).length === 0 ? (
        <EmptyState>No script has run yet.</EmptyState>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>When</th>
                <th>Script</th>
                <th>Who and why</th>
                <th>Result</th>
              </tr>
            </thead>
            <tbody>
              {(runs.data ?? []).map((s) => (
                <tr key={s.run.id}>
                  <td title={absoluteTime(s.run.created_at)}>
                    {relativeTime(s.run.created_at)}
                  </td>
                  <td>
                    {s.run.script_name}{" "}
                    <span className="muted">v{s.run.version}</span>
                    <div className="tile-note" style={{ margin: 0 }}>
                      {MODE_LABEL[s.run.mode]} · <TierBadge tier={s.run.tier} />
                    </div>
                  </td>
                  <td>
                    {s.run.requested_by_email || s.run.source}
                    {s.run.approved_by_email ? (
                      <div className="tile-note" style={{ margin: 0 }}>
                        approved by {s.run.approved_by_email}
                      </div>
                    ) : null}
                    <div className="tile-note" style={{ margin: 0 }}>
                      {s.run.reason}
                    </div>
                  </td>
                  <td>
                    {summaryLine(s)}
                    <RunOutput runId={s.run.id} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

export function TierBadge({ tier }: { tier: Tier }) {
  return (
    <Badge className="badge" data-tone={tierTone(tier)} title={TIER_HELP[tier]}>
      <span className="badge-dot" aria-hidden="true" />
      {TIER_LABEL[tier]}
    </Badge>
  );
}

function LintFindings({ lint, kind }: { lint?: LintResult; kind: ScriptKind }) {
  if (!lint) return null;
  const items = [...lint.prohibited, ...lint.raised];
  if (items.length === 0)
    return (
      <p className="tile-note" style={{ margin: "6px 0 0" }}>
        Nothing here raises the tier above read-only.
      </p>
    );
  return (
    <div style={{ marginTop: 6 }}>
      <p className="tile-note" style={{ margin: 0 }}>
        The lowest tier this can be saved under is{" "}
        <strong>{TIER_LABEL[lint.floor]}</strong>.
      </p>
      <ul className="tile-note" style={{ margin: "4px 0 0", paddingLeft: 18 }}>
        {lint.prohibited.map((f, i) => (
          <li key={`p${i}`} className="attention">
            Not allowed: {findingLine(f, kind)}
          </li>
        ))}
        {lint.raised.map((f, i) => (
          <li key={`r${i}`}>
            {f.tier ? `${TIER_LABEL[f.tier]}: ` : ""}
            {findingLine(f, kind)}
          </li>
        ))}
      </ul>
    </div>
  );
}

function ScriptEditor({
  script,
  draft,
  onChange,
  onCancel,
  onSaved,
}: {
  script?: Script;
  draft: Draft;
  onChange: (d: Draft) => void;
  onCancel: () => void;
  onSaved: (s: Script) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [lint, setLint] = useState<LintResult>();
  const set = (patch: Partial<Draft>) => onChange({ ...draft, ...patch });
  const pair = draft.kind === "detect_fix";

  const check = async () => {
    setError(undefined);
    try {
      const r = await scriptsApi.lint(draft);
      setLint(r.lint);
      if (r.error) setError(r.error);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not check it");
    }
  };

  const save = async () => {
    const problem = draftProblem(draft);
    if (problem) {
      setError(problem);
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const r = script
        ? await scriptsApi.revise(script.id, script.current_version, draft)
        : await scriptsApi.create(draft);
      onSaved(r.script);
    } catch (err) {
      if (err instanceof ApiError) {
        const body = err.body as { lint?: LintResult } | undefined;
        if (body?.lint) setLint(body.lint);
      }
      setError(err instanceof Error ? err.message : "Could not save it");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      className="card"
      style={{ marginBottom: 20 }}
      aria-label={script ? `Edit ${script.name}` : "New script"}
      onSubmit={(e) => {
        e.preventDefault();
        if (!busy) void save();
      }}
    >
      <h3 className="card-title" style={{ marginTop: 0 }}>
        {script
          ? `Edit ${script.name} (v${script.current_version} → v${script.current_version + 1})`
          : pair
            ? "New detect and fix pair"
            : "New script"}
      </h3>
      <div className="inline-form">
        <div className="field" style={{ margin: 0, flex: 1 }}>
          <label htmlFor="sc-name">Name</label>
          <Input
            id="sc-name"
            maxLength={100}
            value={draft.name}
            onChange={(e) => set({ name: e.target.value })}
          />
        </div>
        <div className="field" style={{ margin: 0 }}>
          <label htmlFor="sc-shell">Shell</label>
          <Select
            value={draft.shell}
            onValueChange={(v) => set({ shell: v as Shell })}
          >
            <SelectTrigger id="sc-shell">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="powershell">
                PowerShell (Windows)
              </SelectItem>
              <SelectItem value="bash">
                bash (macOS, Linux)
              </SelectItem>
              <SelectItem value="zsh">
                zsh (macOS)
              </SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="field" style={{ margin: 0 }}>
          <label htmlFor="sc-tier">Risk tier</label>
          <select
            id="sc-tier"
            className="input"
            value={draft.tier}
            onChange={(e) => set({ tier: e.target.value as Tier })}
          >
            {(["read_only", "change", "high"] as Tier[]).map((t) => (
              <option key={t} value={t}>
                {TIER_LABEL[t]} — {TIER_HELP[t]}
              </option>
            ))}
          </select>
        </div>
        <div className="field" style={{ margin: 0 }}>
          <label htmlFor="sc-timeout">Timeout (seconds)</label>
          <Input
            id="sc-timeout"
            type="number"
            min={5}
            max={3600}
            style={{ width: 110 }}
            value={draft.timeout_seconds}
            onChange={(e) => set({ timeout_seconds: Number(e.target.value) })}
          />
        </div>
      </div>
      <div className="field" style={{ marginTop: 12 }}>
        <label htmlFor="sc-desc">What it does</label>
        <Input
          id="sc-desc"
          maxLength={1000}
          value={draft.description}
          onChange={(e) => set({ description: e.target.value })}
        />
      </div>
      <div className="field">
        <label htmlFor="sc-body">
          {pair
            ? "Detect — exit 0 when compliant, 1 when it needs fixing; change nothing"
            : "Script"}
        </label>
        <Textarea
          id="sc-body"
          className="mono"
          rows={pair ? 8 : 14}
          spellCheck={false}
          value={draft.body}
          onChange={(e) => set({ body: e.target.value })}
        />
      </div>
      {pair ? (
        <div className="field">
          <label htmlFor="sc-fix">Fix — runs only where detect exited 1</label>
          <Textarea
            id="sc-fix"
            className="mono"
            rows={8}
            spellCheck={false}
            value={draft.fix_body}
            onChange={(e) => set({ fix_body: e.target.value })}
          />
        </div>
      ) : null}
      {script ? (
        <div className="field">
          <label htmlFor="sc-note">What changed in this version</label>
          <Input
            id="sc-note"
            maxLength={500}
            value={draft.note}
            onChange={(e) => set({ note: e.target.value })}
          />
        </div>
      ) : null}
      <LintFindings lint={lint} kind={draft.kind} />
      {error ? (
        <p className="attention" role="alert" style={{ margin: "8px 0 0" }}>
          {error}
        </p>
      ) : null}
      <div className="inline-form" style={{ marginTop: 12 }}>
        <button type="submit" className={buttonVariants({ variant: "default" })} disabled={busy}>
          {busy ? "Saving…" : "Save"}
        </button>
        <button type="button" className={buttonVariants({ variant: "outline" })} onClick={() => void check()}>
          Check
        </button>
        <button type="button" className={buttonVariants({ variant: "outline" })} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function RunForm({
  script,
  mode,
  onCancel,
  onDone,
}: {
  script: Script;
  mode: RunMode;
  onCancel: () => void;
  onDone: (text: string, approvalLink?: boolean) => void;
}) {
  const devices = useAsync(() => api.devices(), []);
  const groups = useAsync(() => api.deviceGroups(), []);
  const [deviceIds, setDeviceIds] = useState<string[]>([]);
  const [groupIds, setGroupIds] = useState<string[]>([]);
  const [filter, setFilter] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const tier: Tier = mode === "dry_run" ? "read_only" : script.current.tier;

  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return (devices.data ?? [])
      .filter((d) => !d.RetiredAt)
      .filter((d) => !q || d.Hostname.toLowerCase().includes(q));
  }, [devices.data, filter]);

  const toggle = (list: string[], id: string) =>
    list.includes(id) ? list.filter((x) => x !== id) : [...list, id];

  const submit = async () => {
    const problem =
      deviceIds.length + groupIds.length === 0
        ? "Choose at least one device or group."
        : reasonProblem(reason);
    if (problem) {
      setError(problem);
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const r = await scriptsApi.run(script.id, {
        mode,
        version: script.current_version,
        device_ids: deviceIds,
        group_ids: groupIds,
        reason: reason.trim(),
      });
      if (isPending(r)) {
        onDone(
          "This is a high-tier script, so it waits for a second person to approve it before it runs.",
          true,
        );
      } else {
        onDone(
          `${MODE_LABEL[r.run.mode]} of ${script.name} sent: ${summaryLine(r.summary)}.`,
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not run it");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      className="card"
      style={{ marginBottom: 20 }}
      aria-label={`${MODE_LABEL[mode]} ${script.name}`}
      onSubmit={(e) => {
        e.preventDefault();
        if (!busy) void submit();
      }}
    >
      <h3 className="card-title" style={{ marginTop: 0 }}>
        {MODE_LABEL[mode]}: {script.name}{" "}
        <span className="muted">v{script.current_version}</span>{" "}
        <TierBadge tier={tier} />
      </h3>
      <p className="tile-note" style={{ marginTop: 0 }}>
        {mode === "dry_run"
          ? "Sends detect alone and changes nothing: you will see how many devices would be fixed. "
          : mode === "detect_fix"
            ? "Runs detect on each device, and fix only where detect says it needs fixing. "
            : ""}
        {runRequirement(tier)}
      </p>
      <div className="inline-form">
        <div className="field" style={{ margin: 0, flex: 1 }}>
          <label htmlFor="run-filter">Devices</label>
          <Input
            id="run-filter"
            placeholder="Filter by name"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        </div>
      </div>
      <div
        style={{ maxHeight: 180, overflowY: "auto", margin: "6px 0" }}
        role="group"
        aria-label="Devices"
      >
        {devices.loading && !devices.data ? <Loading /> : null}
        {visible.map((d) => (
          <label key={d.ID} style={{ display: "block" }}>
            <input
              type="checkbox"
              checked={deviceIds.includes(d.ID)}
              onChange={() => setDeviceIds(toggle(deviceIds, d.ID))}
            />{" "}
            {d.Hostname} <span className="muted">{d.OS}</span>
          </label>
        ))}
      </div>
      {(groups.data ?? []).length > 0 ? (
        <div
          role="group"
          aria-label="Device groups"
          style={{ margin: "6px 0" }}
        >
          <span className="tile-note" style={{ margin: 0 }}>
            Groups:{" "}
          </span>
          {(groups.data ?? []).map((g) => (
            <label key={g.ID} style={{ marginRight: 12 }}>
              <input
                type="checkbox"
                checked={groupIds.includes(g.ID)}
                onChange={() => setGroupIds(toggle(groupIds, g.ID))}
              />{" "}
              {g.Name}
            </label>
          ))}
        </div>
      ) : null}
      <div className="field">
        <label htmlFor="run-reason">Reason (recorded in the audit log)</label>
        <Input
          id="run-reason"
          maxLength={500}
          value={reason}
          onChange={(e) => setReason(e.target.value)}
        />
      </div>
      {error ? (
        <p className="attention" role="alert" style={{ margin: "8px 0 0" }}>
          {error}
        </p>
      ) : null}
      <div className="inline-form" style={{ marginTop: 12 }}>
        <button type="submit" className={buttonVariants({ variant: "default" })} disabled={busy}>
          {busy
            ? "Sending…"
            : tier === "high"
              ? "Ask for approval"
              : mode === "dry_run"
                ? "Start dry run"
                : "Run"}
        </button>
        <button type="button" className={buttonVariants({ variant: "outline" })} onClick={onCancel}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function ScriptSettingsCard({
  settings,
  isOwner,
  onSaved,
}: {
  settings: { allow_user_installs: boolean; output_retention_days: number };
  isOwner: boolean;
  onSaved: () => void;
}) {
  const [days, setDays] = useState(settings.output_retention_days);
  const [error, setError] = useState<string>();
  const save = async (patch: {
    allow_user_installs?: boolean;
    output_retention_days?: number;
  }) => {
    setError(undefined);
    try {
      await scriptsApi.settings(patch);
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    }
  };
  return (
    <section
      className="card"
      style={{ marginTop: 16 }}
      aria-label="Script settings"
    >
      <h3 className="card-title" style={{ marginTop: 0 }}>
        Settings
      </h3>
      <Switch
        checked={settings.allow_user_installs}
        disabled={!isOwner}
        onChange={(on) => void save({ allow_user_installs: on })}
        label="Let per-user installs run scripts"
      />
      <p className="tile-note" style={{ margin: "4px 0 10px" }}>
        A per-user install runs as the person signed in, not as a service
        account, so it runs nothing unless you allow it.
      </p>
      <div className="inline-form">
        <div className="field" style={{ margin: 0 }}>
          <label htmlFor="sc-retention">Keep output for (days)</label>
          <Input
            id="sc-retention"
            type="number"
            min={1}
            max={365}
            style={{ width: 100 }}
            disabled={!isOwner}
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
          />
        </div>
        {isOwner && days !== settings.output_retention_days ? (
          <button
            className={buttonVariants({ variant: "outline", size: "sm" })}
            onClick={() => void save({ output_retention_days: days })}
          >
            Save
          </button>
        ) : null}
      </div>
      <p className="tile-note" style={{ margin: "4px 0 0" }}>
        After that the output is cleared; who ran what, why, where and the
        result stay in the run history and the audit log.
        {isOwner ? "" : " Only the owner changes these."}
      </p>
      {error ? (
        <p className="attention" role="alert">
          {error}
        </p>
      ) : null}
    </section>
  );
}

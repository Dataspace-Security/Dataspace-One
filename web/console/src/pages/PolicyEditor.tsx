import { useState } from "react";
import {
  policyApi,
  type Condition,
  type PolicyDocument,
  type PolicyInput,
  type SimulationResult,
} from "../lib/api";
import { absoluteTime, relativeTime, shortPath } from "../lib/format";
import { Notice } from "../components/ui";

const CHANNELS = [
  "usb",
  "print",
  "clipboard",
  "browser_upload",
  "email",
  "cloud_sync",
  "network_share",
  "archive",
] as const;

const DETECTORS = [
  "aadhaar",
  "pan",
  "gstin",
  "ifsc",
  "payment_card",
  "in_bank_account",
  "upi_vpa",
  "in_mobile",
  "email",
  "aws_access_key",
  "private_key",
  "jwt",
] as const;

const LABELS = [
  "",
  "RESTRICTED",
  "CONFIDENTIAL",
  "INTERNAL",
  "PUBLIC",
] as const;

const VERDICTS = [
  { value: "log", label: "Log only" },
  { value: "warn", label: "Warn the user" },
  { value: "justify", label: "Require a justification" },
  { value: "block", label: "Block" },
  { value: "quarantine", label: "Quarantine" },
] as const;

/** The guided form's state. The condition tree is derived from it on save. */
export interface EditorState {
  name: string;
  severity: string;
  evalOrder: number;
  enabled: boolean;
  channels: string[];
  detector: string;
  minCount: number;
  minConfidence: number;
  label: string;
  verdict: string;
  message: string;
}

export function emptyEditorState(): EditorState {
  return {
    name: "",
    severity: "medium",
    evalOrder: 100,
    enabled: false,
    channels: [],
    detector: "",
    minCount: 1,
    minConfidence: 0.8,
    label: "",
    verdict: "warn",
    message: "",
  };
}

/**
 * Builds the condition tree the evaluator consumes.
 *
 * The form covers the shape almost every real rule takes — a channel, a
 * detector, a label — and produces the same `all`/`data`/`channel` structure a
 * hand-written policy would. Richer conditions, such as a nested `not`, are
 * still valid over the API; this is a guided path, not a reduced model.
 *
 * This comment used to offer subject groups and device tags as examples of
 * that. They were the wrong examples: nothing on an endpoint reports a group or
 * a tag, so those rules compiled, shipped and never fired. The API now refuses
 * them at publish time rather than storing a rule that cannot mean what its
 * author meant.
 */
export function buildDocument(state: EditorState): PolicyDocument {
  const clauses: Condition[] = [];

  if (state.channels.length > 0) {
    clauses.push({ channel: state.channels });
  }
  if (state.detector) {
    clauses.push({
      data: {
        detector: state.detector,
        min_count: state.minCount,
        min_confidence: state.minConfidence,
      },
    });
  }
  if (state.label) {
    clauses.push({ data: { label: state.label } });
  }

  // A single clause needs no wrapper; the evaluator treats `all` of one the
  // same way, but an unwrapped condition is what a human would have written.
  const match: Condition =
    clauses.length === 1 ? clauses[0]! : { all: clauses };

  return {
    match,
    action: {
      verdict: state.verdict,
      notify_user: state.verdict !== "log",
      message: state.message || undefined,
      create_incident: state.verdict !== "log",
    },
  };
}

/** The detail shape the editor loads from. */
export interface PolicyDetail {
  Name: string;
  Severity: string;
  EvalOrder: number;
  Enabled: boolean;
  document: PolicyDocument;
}

/**
 * Fills the form from a stored policy — the inverse of buildDocument, and kept
 * beside it so the pair can be read together.
 *
 * Only conditions the form can express are read back. Everything else in the
 * document is dropped here and, because buildDocument rebuilds the rule from
 * the form alone, never written back. See editorCanRepresent: that asymmetry is
 * the reason it exists.
 */
export function stateFromDetail(detail: PolicyDetail): EditorState {
  const state = emptyEditorState();
  state.name = detail.Name;
  state.severity = detail.Severity || "medium";
  state.evalOrder = detail.EvalOrder;
  state.enabled = detail.Enabled;
  state.verdict = detail.document.action?.verdict ?? "warn";
  state.message = detail.document.action?.message ?? "";

  const match = detail.document.match as Record<string, unknown> | undefined;
  const clauses = Array.isArray(match?.all)
    ? (match.all as Array<Record<string, unknown>>)
    : [match as Record<string, unknown>];

  for (const clause of clauses) {
    if (Array.isArray(clause?.channel)) {
      state.channels = clause.channel as string[];
    }
    const data = clause?.data as
      | {
          detector?: string;
          label?: string;
          min_count?: number;
          min_confidence?: number;
        }
      | undefined;
    if (data?.detector) {
      state.detector = data.detector;
      if (data.min_count) state.minCount = data.min_count;
      if (data.min_confidence) state.minConfidence = data.min_confidence;
    }
    if (data?.label) {
      state.label = data.label;
    }
  }

  return state;
}

/**
 * Whether this form can hold the whole of a stored rule.
 *
 * The defect this was written after. `stateFromDetail` reads four things —
 * channel, and the detector, count and label parts of a data condition — and
 * `buildDocument` rebuilds the rule from the form and nothing else. A
 * `Condition` has nine fields. So a policy carrying a `destination`, `subject`,
 * `device` or `application` clause, an `any`/`not`, or an exact-match
 * `dataset`, loaded into this form and saved, was published as **a different
 * rule** with no message anywhere — and usually a broader one, because the
 * clauses sit under an `all` and dropping one removes a restriction. The
 * editor's own placeholder name is "Block Aadhaar to removable media": a policy
 * it cannot represent, which saved through the form becomes "block Aadhaar over
 * USB" and stops work that was always allowed.
 *
 * Worse, until the enable/disable endpoint existed the only way to switch a
 * policy off went through this form, so an administrator whose entire intent
 * was "stop this firing" could quietly rewrite what it matched.
 *
 * Checked by round-tripping rather than by listing the clauses the form does
 * not model. A list has to be remembered every time the policy model grows, and
 * forgetting is exactly how this happened; a round-trip asks the real question
 * — would saving change the rule? — and keeps asking it for free.
 */
export function editorCanRepresent(detail: PolicyDetail): boolean {
  return (
    canonical(detail.document) ===
    canonical(buildDocument(stateFromDetail(detail)))
  );
}

/**
 * A stable string for comparing two documents by value.
 *
 * Object keys are sorted, so key order never reads as a difference. Arrays are
 * *not* sorted: `all` is order-insensitive to the evaluator, but the form emits
 * its clauses in a fixed order, so a hand-written rule listing them the other
 * way round would be flagged. That is the safe direction to be wrong in: it
 * refuses to edit a rule it would reorder, rather than reordering it.
 *
 * An absent field and an explicit `undefined` compare equal without any help
 * here, because JSON.stringify drops undefined object values — which matters,
 * since buildDocument writes `message: undefined` when there is no message.
 */
function canonical(value: unknown): string {
  return JSON.stringify(sortKeys(value));
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      out[key] = sortKeys((value as Record<string, unknown>)[key]);
    }
    return out;
  }
  return value;
}

export function toInput(state: EditorState): PolicyInput {
  return {
    name: state.name,
    severity: state.severity,
    eval_order: state.evalOrder,
    enabled: state.enabled,
    document: buildDocument(state),
  };
}

export function PolicyEditor({
  initial,
  policyId,
  onSaved,
  onCancel,
}: {
  initial: EditorState;
  policyId?: string;
  onSaved: () => void;
  onCancel: () => void;
}) {
  const [state, setState] = useState<EditorState>(initial);
  const [simulation, setSimulation] = useState<SimulationResult | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState<"simulate" | "save" | undefined>();

  const set = <K extends keyof EditorState>(key: K, value: EditorState[K]) => {
    setState((s) => ({ ...s, [key]: value }));
    // Any edit invalidates the previous result. Leaving a stale simulation on
    // screen beside changed rules is how someone enables the wrong thing.
    setSimulation(undefined);
  };

  const toggleChannel = (channel: string) => {
    setState((s) => ({
      ...s,
      channels: s.channels.includes(channel)
        ? s.channels.filter((c) => c !== channel)
        : [...s.channels, channel],
    }));
    setSimulation(undefined);
  };

  const conditionIsEmpty =
    state.channels.length === 0 && !state.detector && !state.label;

  const simulate = async () => {
    if (conditionIsEmpty) {
      setError("Add at least one condition before simulating.");
      return;
    }
    setBusy("simulate");
    setError(undefined);
    try {
      setSimulation(
        await policyApi.simulate({
          name: state.name || "candidate",
          severity: state.severity,
          document: buildDocument(state),
        }),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not simulate");
    } finally {
      setBusy(undefined);
    }
  };

  const save = async () => {
    if (!state.name.trim()) {
      setError("Give the policy a name.");
      return;
    }
    if (conditionIsEmpty) {
      setError("A policy with no conditions would never fire.");
      return;
    }
    setBusy("save");
    setError(undefined);
    try {
      if (policyId) {
        await policyApi.update(policyId, toInput(state));
      } else {
        await policyApi.create(toInput(state));
      }
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
      setBusy(undefined);
    }
  };

  const blocking = state.verdict === "block" || state.verdict === "quarantine";

  return (
    <div className="card" style={{ marginBottom: 20 }}>
      <h2 className="card-title">{policyId ? "Edit policy" : "New policy"}</h2>

      {error ? <Notice>{error}</Notice> : null}

      <div className="editor-grid">
        <div className="field">
          <label htmlFor="pname">Name</label>
          <input
            id="pname"
            className="input"
            value={state.name}
            onChange={(e) => set("name", e.target.value)}
            placeholder="Block Aadhaar to removable media"
          />
        </div>

        <div className="field">
          <label htmlFor="pseverity">Severity</label>
          <select
            id="pseverity"
            className="select"
            value={state.severity}
            onChange={(e) => set("severity", e.target.value)}
          >
            {["low", "medium", "high", "critical"].map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>

        <div className="field">
          <label htmlFor="porder">Order</label>
          <input
            id="porder"
            className="input"
            type="number"
            value={state.evalOrder}
            onChange={(e) => set("evalOrder", Number(e.target.value))}
          />
        </div>
      </div>

      <p className="tile-note" style={{ marginTop: -6, marginBottom: 16 }}>
        Lower order runs first. The first policy that matches decides the
        verdict, so an earlier rule shadows later ones.
      </p>

      <fieldset className="fieldset">
        <legend>When</legend>

        <div className="field">
          <label>Channels</label>
          <div className="chips">
            {CHANNELS.map((channel) => (
              <button
                key={channel}
                type="button"
                className={
                  state.channels.includes(channel) ? "chip chip-on" : "chip"
                }
                aria-pressed={state.channels.includes(channel)}
                onClick={() => toggleChannel(channel)}
              >
                {channel}
              </button>
            ))}
          </div>
          <p className="tile-note">
            Leave all unselected to match every channel.
          </p>
        </div>

        <div className="editor-grid">
          <div className="field">
            <label htmlFor="pdetector">Detector</label>
            <select
              id="pdetector"
              className="select"
              value={state.detector}
              onChange={(e) => set("detector", e.target.value)}
            >
              <option value="">any / none</option>
              {DETECTORS.map((d) => (
                <option key={d} value={d}>
                  {d}
                </option>
              ))}
            </select>
          </div>

          <div className="field">
            <label htmlFor="pcount">Minimum matches</label>
            <input
              id="pcount"
              className="input"
              type="number"
              min={1}
              value={state.minCount}
              onChange={(e) => set("minCount", Number(e.target.value))}
              disabled={!state.detector}
            />
          </div>

          <div className="field">
            <label htmlFor="pconf">Minimum confidence</label>
            <input
              id="pconf"
              className="input"
              type="number"
              step={0.05}
              min={0}
              max={1}
              value={state.minConfidence}
              onChange={(e) => set("minConfidence", Number(e.target.value))}
              disabled={!state.detector}
            />
          </div>

          <div className="field">
            <label htmlFor="plabel">Classification</label>
            <select
              id="plabel"
              className="select"
              value={state.label}
              onChange={(e) => set("label", e.target.value)}
            >
              {LABELS.map((l) => (
                <option key={l} value={l}>
                  {l || "any"}
                </option>
              ))}
            </select>
          </div>
        </div>
      </fieldset>

      <fieldset className="fieldset">
        <legend>Then</legend>

        <div className="editor-grid">
          <div className="field">
            <label htmlFor="pverdict">Action</label>
            <select
              id="pverdict"
              className="select"
              value={state.verdict}
              onChange={(e) => set("verdict", e.target.value)}
            >
              {VERDICTS.map((v) => (
                <option key={v.value} value={v.value}>
                  {v.label}
                </option>
              ))}
            </select>
          </div>

          <div className="field" style={{ gridColumn: "span 2" }}>
            <label htmlFor="pmessage">Message shown to the user</label>
            <input
              id="pmessage"
              className="input"
              value={state.message}
              onChange={(e) => set("message", e.target.value)}
              placeholder="Aadhaar data cannot be copied to removable media."
            />
          </div>
        </div>

        <label className="checkbox">
          <input
            type="checkbox"
            checked={state.enabled}
            onChange={(e) => set("enabled", e.target.checked)}
          />
          Enabled — included in the next published bundle
        </label>

        {blocking && state.enabled ? (
          <Notice tone="warning">
            This will stop people working once it is published. Simulate it
            first.
          </Notice>
        ) : null}
      </fieldset>

      <details className="rule-json">
        <summary>Generated rule</summary>
        <pre>{JSON.stringify(buildDocument(state), null, 2)}</pre>
      </details>

      <div className="filters" style={{ marginTop: 16, marginBottom: 0 }}>
        <button
          className="button"
          onClick={simulate}
          disabled={busy !== undefined}
        >
          {busy === "simulate" ? "Simulating…" : "Simulate"}
        </button>
        <button
          className="button button-primary"
          onClick={save}
          disabled={busy !== undefined}
        >
          {busy === "save"
            ? "Saving…"
            : policyId
              ? "Save changes"
              : "Create policy"}
        </button>
        <button
          className="button"
          onClick={onCancel}
          disabled={busy !== undefined}
        >
          Cancel
        </button>
      </div>

      {simulation ? <SimulationReport result={simulation} /> : null}
    </div>
  );
}

/**
 * What the rule would have done against this tenant's own history.
 *
 * The number that leads is `newly_blocked`, because that is the one an admin is
 * actually deciding about: how much work this stops that is not already stopped.
 */
function SimulationReport({ result }: { result: SimulationResult }) {
  const sampled = result.available > result.evaluated;
  const samples = result.samples ?? [];

  return (
    <div className="simulation">
      <h3 className="card-title" style={{ marginTop: 20 }}>
        Simulation
      </h3>

      <p className="tile-note" style={{ marginTop: -6 }}>
        Replayed {result.evaluated.toLocaleString()} event
        {result.evaluated === 1 ? "" : "s"} recorded since{" "}
        <span title={absoluteTime(result.since)}>
          {relativeTime(result.since)}
        </span>
        {sampled
          ? ` — a sample of ${result.available.toLocaleString()}, so treat these as indicative.`
          : "."}
      </p>

      <div className="tile-row" style={{ marginTop: 12 }}>
        <div className="tile">
          <div className="tile-label">Would match</div>
          <div className="tile-value">{result.matched.toLocaleString()}</div>
        </div>
        <div className="tile">
          <div className="tile-label">Newly blocked</div>
          <div className="tile-value">
            {result.newly_blocked.toLocaleString()}
          </div>
          <div
            className={
              result.newly_blocked > 0 ? "tile-note attention" : "tile-note"
            }
          >
            {result.newly_blocked > 0
              ? "operations that are permitted today"
              : "nothing new would be stopped"}
          </div>
        </div>
        <div className="tile">
          <div className="tile-label">People affected</div>
          <div className="tile-value">{result.affected_users}</div>
          <div className="tile-note">
            on {result.affected_devices}{" "}
            {result.affected_devices === 1 ? "device" : "devices"}
          </div>
        </div>
      </div>

      {result.matched === 0 ? (
        <Notice tone="warning">
          Nothing in the replayed history matches. Either the rule is narrower
          than intended, or this activity has not happened recently.
        </Notice>
      ) : null}

      {samples.length > 0 ? (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>When</th>
                <th>User</th>
                <th>Channel</th>
                <th>Object</th>
                <th>Recorded</th>
                <th>Would be</th>
              </tr>
            </thead>
            <tbody>
              {samples.map((s) => (
                <tr key={s.event_id}>
                  <td className="muted" title={absoluteTime(s.occurred_at)}>
                    {relativeTime(s.occurred_at)}
                  </td>
                  <td>
                    <span className="path">{shortPath(s.user, 24)}</span>
                  </td>
                  <td className="muted">{s.channel}</td>
                  <td>
                    <span className="path" title={s.object_path}>
                      {shortPath(s.object_path, 36) || "—"}
                    </span>
                  </td>
                  <td className="muted">{s.actual}</td>
                  <td>
                    <strong>{s.simulated}</strong>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </div>
  );
}

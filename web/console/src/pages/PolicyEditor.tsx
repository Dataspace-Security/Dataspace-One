import { Link } from "react-router-dom";
import {
  Fragment,
  useEffect,
  useState,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import { Eye, PencilLine, Plus, SlidersHorizontal, X } from "lucide-react";
import {
  api,
  DESTINATION_KINDS,
  policyApi,
  type PolicyStage,
  type SimulationResult,
} from "../lib/api";
import { absoluteTime, relativeTime, shortPath } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { destinationsApi } from "../lib/destinations";
import { filterChipClass, Notice, Segmented } from "../components/ui";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { Hint } from "@/components/ui/hint";
import {
  APPROVE_SAFE_CHANNELS,
  CHANNEL_LABELS,
  DESTINATION_KIND_LABELS,
  DETECTORS,
  EDITOR_STEPS,
  LABELS,
  MAX_REASONS,
  POLICY_CHANNELS,
  POLICY_VERDICTS,
  REDACT_SAFE_CHANNELS,
  SANITIZE_SAFE_CHANNELS,
  STEP_LABELS,
  SUGGESTED_REASONS,
  buildDocument,
  canonical,
  emptyDetectorRow,
  modifierAllowed,
  parseList,
  stepProblems,
  toInput,
  toggle,
  type DetectorRow,
  type EditorState,
  type EditorStep,
  detectorLabel,
  withVerdict,
} from "../lib/policyForm";
import {
  LADDER,
  RUNG_INFO,
  TRIAL_VERDICTS,
  modeChangeSentence,
  modeFor,
  notifyNote,
  rungOf,
  type Mode,
  type Rung,
} from "../lib/modeLadder";
import {
  OSES,
  OS_LABELS,
  enforcementNotes,
  enforcementSummary,
  outcomeLabel,
  outcomeTone,
} from "../lib/enforcement";
import {
  IMPACT_WINDOW_DAYS,
  impactSentence,
  weekImpact,
} from "../lib/draftImpact";

// The form's state and its mapping to and from the stored document live in
// lib/policyForm.ts, where they can be tested without a DOM. Re-exported so
// Policies.tsx and the tests keep the names they have always imported.
export {
  buildDocument,
  editorCanRepresent,
  emptyEditorState,
  stateFromDetail,
  toInput,
  type EditorState,
  type PolicyDetail,
} from "../lib/policyForm";
// The full collector.Op* vocabulary a policy can name. Grouped for the
// "Custom" picker below; the two presets most rules actually want --
// read-only enforcement, docs/features/02-data-channels.md's own "Granular
// device-control modes" gap -- get their own quick-pick buttons instead of
// making every author assemble the write list by hand.
/**
 * The mode ladder's tooltips, one per rung, before it is picked: what the
 * person at the keyboard meets (lib/modeLadder.ts RUNG_INFO; Simulate is the
 * simulate stage, which policy.ApplyStage compiles to a silent log).
 */
export const RUNG_HINT: Record<Rung, string> = {
  log: "Records every match on the device and shows or stops nothing.",
  simulate:
    "Records on every device what the verdict you pick below would have done, without showing or stopping anything.",
  warn: "Shows the person your message where the endpoint can, and lets them carry on.",
  justify:
    "Makes the person give a business reason before carrying on, where the endpoint can ask, and records the reason.",
  block:
    "Stops the operation and shows the person your message, where the endpoint can stop it.",
};

/** The server opens an incident for a match from the policy's own
 *  create_incident once a bundle published after migration 0124 carries an
 *  enforcing policy; staged policies and older bundles keep the verdict
 *  rule, which is also the box's default (internal/server/ingest). */
export const CREATE_INCIDENT_HINT =
  "Ticked, each match of this policy opens an incident in Incidents once the policy is published and enforcing; it starts ticked for Warn, Justify, Approve, Block, Quarantine and Encrypt.";

/** The browser host shows a Warn's message only with notify_user set; a
 *  Block's message it shows either way (agent/browser/server.go). */
export const NOTIFY_USER_HINT =
  "In the browser, a Warn shows the person your message only when this is ticked, while a Block there shows it either way.";

const WRITE_OPERATIONS = [
  "create",
  "modify",
  "file_copy",
  "rename",
  "delete",
] as const;
const READ_OPERATIONS = ["read"] as const;
const OTHER_OPERATIONS = [
  "clipboard_copy",
  "print_job",
  "volume_mount",
  "upload",
  "prompt",
  "paste_out",
  "response",
  "integrity_changed",
  "integrity_deleted",
] as const;
const ALL_OPERATIONS = [
  ...WRITE_OPERATIONS,
  ...READ_OPERATIONS,
  ...OTHER_OPERATIONS,
] as const;

const OPERATION_LABELS: Record<string, string> = {
  create: "Create",
  modify: "Modify",
  file_copy: "Copy",
  rename: "Rename",
  delete: "Delete",
  read: "Read",
  clipboard_copy: "Clipboard copy",
  print_job: "Print",
  volume_mount: "Volume mount",
  upload: "Upload",
  prompt: "AI prompt",
  paste_out: "Paste out",
  response: "AI response",
  integrity_changed: "File changed",
  integrity_deleted: "File deleted",
};

/** Order-independent equality, for detecting which preset (if any) is active. */
function sameOperations(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const as = [...a].sort();
  const bs = [...b].sort();
  return as.every((v, i) => v === bs[i]);
}

/**
 * A list of free-text entries -- hostnames, user names, USB vendor ids --
 * entered one or several at a time (comma, semicolon or newline separated)
 * and shown as removable chips. Enter or leaving the field adds what was
 * typed, so nothing typed is lost to a click on Save.
 */
function ListInput({
  id,
  label,
  values,
  onChange,
  placeholder,
  hint,
}: {
  id: string;
  label: string;
  values: string[];
  onChange: (values: string[]) => void;
  placeholder?: string;
  hint?: ReactNode;
}) {
  const [draft, setDraft] = useState("");

  const commit = () => {
    const added = parseList(draft).filter((v) => !values.includes(v));
    if (added.length) onChange([...values, ...added]);
    setDraft("");
  };
  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") {
      e.preventDefault();
      commit();
    }
  };

  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {values.length > 0 ? (
        <ul className="chips list-chips" aria-label={label}>
          {values.map((v) => (
            <li key={v} className="chip" style={{ cursor: "default" }}>
              {v}
              <button
                type="button"
                className="chip-remove"
                aria-label={`Remove ${v}`}
                onClick={() => onChange(values.filter((x) => x !== v))}
              >
                <X size={12} strokeWidth={2.5} />
              </button>
            </li>
          ))}
        </ul>
      ) : null}
      <Input
        id={id}
        value={draft}
        placeholder={placeholder}
        onChange={(e) => setDraft(e.target.value)}
        onKeyDown={onKey}
        onBlur={commit}
      />
      {hint ? <p className="tile-note">{hint}</p> : null}
    </div>
  );
}

/** Field-setter shapes the step sections share. */
type SetField = <K extends keyof EditorState>(
  key: K,
  value: EditorState[K],
) => void;
type Edit = (fn: (s: EditorState) => EditorState) => void;

/**
 * The policy editor, in three steps:
 *
 * 1. **What** -- the data: detectors, a classification label, exact matches.
 * 2. **Where & who** -- channels and operations, destinations, and the
 *    people, devices and applications it applies to.
 * 3. **What happens** -- the mode ladder (Log → Simulate → Warn → Justify →
 *    Block), what the employee sees, justification reasons, evidence, and
 *    what this would have done over the last week.
 *
 * Every control the single-page editor had is still here, in the step it
 * belongs to; the generated rule (the JSON the server stores) stays beside
 * the form. Steps are free to move between -- the header marks the ones
 * with something to fix -- and Save is never more than one click away.
 *
 * A new policy starts in Simulate. `initial` is any EditorState: an empty
 * one, an opened policy's, or a template's (lib/templates.ts in the gallery
 * builds one through the same stateFromDetail an opened policy uses), so a
 * template opens here pre-filled, in Simulate, ready to be moved up the
 * ladder on the same page.
 */
export function PolicyEditor({
  initial,
  policyId,
  stage: initialStageProp,
  onSaved,
  onCancel,
}: {
  initial: EditorState;
  policyId?: string;
  /** The stored policy's stage. Omitted for a new policy, which starts in Simulate. */
  stage?: PolicyStage;
  onSaved: () => void;
  onCancel: () => void;
}) {
  const initialStage: PolicyStage = policyId
    ? (initialStageProp ?? "enforce")
    : "simulate";
  const [state, setState] = useState<EditorState>(initial);
  const [stage, setStage] = useState<PolicyStage>(initialStage);
  const [step, setStep] = useState<EditorStep>("what");
  const [simulation, setSimulation] = useState<SimulationResult | undefined>();
  // Any edit makes the last simulation stale. It stays on screen, marked, so
  // the numbers can still be read against what changed; the board's own
  // "re-run to see the effect" state.
  const [simStale, setSimStale] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState<"simulate" | "save" | undefined>();

  const edit: Edit = (fn) => {
    setState(fn);
    setSimStale(true);
  };
  const set: SetField = (key, value) => {
    edit((s) => ({ ...s, [key]: value }));
  };

  const content = useAsync(() => api.content(), []);
  // The workspace's own detectors, offered beside the built-ins.
  const customs = useAsync(() => api.customDetectors(), []);
  // Named destination lists (Protect > Destinations), offered by name.
  const destinationLists = useAsync(() => destinationsApi.list(), []);
  const tagged = stepProblems(
    state,
    content.data?.distributing.confidence_ceilings,
  );
  const problems = tagged.map((p) => p.message);
  const document = buildDocument(state);
  const kept = state.passthrough.kept;

  const mode: Mode = { verdict: state.verdict, stage };
  const startMode: Mode = { verdict: initial.verdict, stage: initialStage };

  const simulate = async () => {
    if (problems.length) {
      setError("Fix the problems listed below before simulating.");
      return;
    }
    setBusy("simulate");
    setError(undefined);
    try {
      setSimulation(
        await policyApi.simulate({
          name: state.name || "candidate",
          severity: state.severity,
          document,
        }),
      );
      setSimStale(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not simulate");
    } finally {
      setBusy(undefined);
    }
  };

  const save = async () => {
    if (!state.name.trim()) {
      setError("Give the policy a name.");
      setStep("what");
      return;
    }
    if (problems.length) {
      setError("Fix the problems listed below before saving.");
      setStep(tagged[0]!.step);
      return;
    }
    setBusy("save");
    setError(undefined);
    try {
      if (policyId) {
        // A rung that only changes the stage goes through the stage API
        // alone, and writes no new version of the rule.
        const ruleChanged =
          canonical(toInput(state)) !== canonical(toInput(initial));
        const stageChanged = stage !== initialStage;
        const writeRule = () =>
          ruleChanged
            ? policyApi.update(policyId, toInput(state))
            : Promise.resolve();
        const writeStage = () =>
          stageChanged
            ? api.setPolicyStage(policyId, stage, "policy editor")
            : Promise.resolve();
        // Stepping back towards a trial moves the stage first, and stepping
        // up writes the rule first, so neither half ever sits on its own as
        // something stricter than either end.
        if (STAGE_RANK[stage] < STAGE_RANK[initialStage]) {
          await writeStage();
          await writeRule();
        } else {
          await writeRule();
          await writeStage();
        }
      } else {
        const created = await policyApi.create(toInput(state));
        if (stage !== "enforce") {
          await api.setPolicyStage(created.ID, stage, "new policy");
        }
      }
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
      setBusy(undefined);
    }
  };

  const stepIndex = EDITOR_STEPS.indexOf(step);
  const countOn = (s: EditorStep) => tagged.filter((p) => p.step === s).length;

  return (
    <div className="card" style={{ marginBottom: 20 }}>
      <h2 className="card-title">{policyId ? "Edit policy" : "New policy"}</h2>

      {error ? <Notice>{error}</Notice> : null}

      {kept.length > 0 ? (
        <Notice tone="warning">
          This policy uses {kept.length === 1 ? "a setting" : "settings"} this
          form has no control for:{" "}
          {kept.map((k, i) => (
            <Fragment key={k}>
              {i > 0 ? ", " : ""}
              <code>{k}</code>
            </Fragment>
          ))}
          . {kept.length === 1 ? "It is" : "They are"} kept exactly as stored
          and written back unchanged when you save; the generated rule beside
          the form shows them.
        </Notice>
      ) : null}

      <div className="editor-layout">
        <div className="editor-main">
          <div className="editor-grid">
            <div className="field">
              <label htmlFor="pname">Name</label>
              <Input
                id="pname"
                value={state.name}
                onChange={(e) => set("name", e.target.value)}
                placeholder="Block Aadhaar to removable media"
              />
            </div>

            <div className="field">
              <label id="pseverity-label">Severity</label>
              <Segmented
                label="Severity"
                value={state.severity}
                onChange={(v) => set("severity", v)}
                options={[
                  { value: "low", label: "Low" },
                  { value: "medium", label: "Medium" },
                  { value: "high", label: "High" },
                  { value: "critical", label: "Critical" },
                ]}
              />
            </div>

            <div className="field">
              <label htmlFor="porder">Evaluation order</label>
              <Input
                id="porder"
                type="number"
                min={1}
                value={state.evalOrder}
                onChange={(e) => set("evalOrder", Number(e.target.value))}
              />
            </div>
          </div>

          <p className="tile-note" style={{ marginTop: -6, marginBottom: 16 }}>
            When several policies match, the strictest verdict wins; order only
            breaks a tie. An allow rule cannot override a stricter one; use an
            exception on that policy instead.
          </p>

          <div className="editor-steps">
            <Segmented
              kind="tabs"
              label="Policy editor steps"
              value={step}
              onChange={setStep}
              options={EDITOR_STEPS.map((s, i) => ({
                value: s,
                label: `${i + 1}. ${STEP_LABELS[s]}`,
                count: countOn(s) > 0 ? countOn(s) : undefined,
              }))}
            />
          </div>

          {step === "what" ? (
            <WhatStep
              state={state}
              set={set}
              edit={edit}
              customs={customs.data ?? []}
            />
          ) : step === "where" ? (
            <WhereStep
              state={state}
              set={set}
              lists={destinationLists.data ?? []}
            />
          ) : (
            <ThenStep
              state={state}
              set={set}
              mode={mode}
              startMode={startMode}
              existing={Boolean(policyId)}
              problemsFree={problems.length === 0}
              setVerdict={(v) => edit((s) => withVerdict(s, v))}
              onMode={(m) => {
                edit((s) => ({
                  ...withVerdict(s, m.verdict),
                  // Picking Justify for the first time offers the usual
                  // reasons; the author unticks what does not apply.
                  reasons:
                    m.verdict === "justify" &&
                    s.verdict !== "justify" &&
                    s.reasons.length === 0
                      ? [...SUGGESTED_REASONS]
                      : s.reasons,
                }));
                setStage(m.stage);
              }}
              document={document}
            />
          )}

          {problems.length > 0 ? (
            <Notice tone="warning">
              <ul className="problem-list">
                {tagged.map((p) => (
                  <li key={p.message}>
                    {p.step !== step ? (
                      <button
                        type="button"
                        className={buttonVariants({ variant: "link" })}
                        onClick={() => setStep(p.step)}
                      >
                        {STEP_LABELS[p.step]}:
                      </button>
                    ) : null}{" "}
                    {p.message}
                  </li>
                ))}
              </ul>
            </Notice>
          ) : null}

          <div className="filters" style={{ marginTop: 16, marginBottom: 0 }}>
            {stepIndex > 0 ? (
              <button
                type="button"
                className={buttonVariants({ variant: "outline" })}
                onClick={() => setStep(EDITOR_STEPS[stepIndex - 1]!)}
                disabled={busy !== undefined}
              >
                Back
              </button>
            ) : null}
            {stepIndex < EDITOR_STEPS.length - 1 ? (
              <button
                type="button"
                className={buttonVariants({ variant: "outline" })}
                onClick={() => setStep(EDITOR_STEPS[stepIndex + 1]!)}
                disabled={busy !== undefined}
              >
                Next: {STEP_LABELS[EDITOR_STEPS[stepIndex + 1]!]}
              </button>
            ) : null}
            <button
              className={buttonVariants({ variant: "default" })}
              onClick={save}
              disabled={busy !== undefined}
            >
              {busy === "save"
                ? "Saving…"
                : policyId
                  ? "Save changes"
                  : `Create policy in ${RUNG_INFO[rungOf(state.verdict, stage)].label}`}
            </button>
            <button
              className={buttonVariants({ variant: "outline" })}
              onClick={onCancel}
              disabled={busy !== undefined}
            >
              Cancel
            </button>
          </div>
        </div>

        <div className="editor-side">
          <div className="editor-panel">
            <div className="field-head">
              <h3 className="card-title" style={{ margin: 0 }}>
                Simulate against recent events
              </h3>
              <button
                className={buttonVariants({ variant: "outline", size: "sm" })}
                onClick={simulate}
                disabled={busy !== undefined}
              >
                {busy === "simulate"
                  ? "Simulating…"
                  : simulation
                    ? "Re-run"
                    : "Run"}
              </button>
            </div>
            {!simulation ? (
              <p className="tile-note">
                Replays the stored events through this candidate before you
                publish it. Nothing changes on any endpoint.
              </p>
            ) : null}
            {simulation && simStale ? (
              <Notice tone="warning">
                The rule changed since the last run. Re-run to see the effect.
              </Notice>
            ) : null}
            {simulation ? <SimulationReport result={simulation} /> : null}
          </div>

          <details className="rule-json editor-panel" open>
            <summary>Generated rule (advanced)</summary>
            <pre>{JSON.stringify(document, null, 2)}</pre>
            <p className="tile-note">
              The document the server stores. To edit it as JSON, export the
              policies from the Policies page, change the file and import it.
            </p>
          </details>
        </div>
      </div>
    </div>
  );
}

const STAGE_RANK: Record<PolicyStage, number> = {
  simulate: 0,
  notify: 1,
  enforce: 2,
};

/* --- Step 1: What ----------------------------------------------------------- */

function WhatStep({
  state,
  set,
  edit,
  customs,
}: {
  state: EditorState;
  set: SetField;
  edit: Edit;
  customs: readonly { id: string; name: string }[];
}) {
  // Sections most rules never need start folded, unless the loaded rule
  // uses them: a clause somebody wrote must not be hidden on reopen.
  const [showExact, setShowExact] = useState(
    Boolean(state.dataset || state.fingerprint),
  );
  const setDetector = (i: number, patch: Partial<DetectorRow>) => {
    edit((s) => ({
      ...s,
      detectors: s.detectors.map((r, j) => (j === i ? { ...r, ...patch } : r)),
    }));
  };

  return (
    <fieldset className="fieldset">
      <legend>What data — all of these hold</legend>
      <p className="tile-note" style={{ marginTop: 0 }}>
        Leave this step empty to match on where the data goes alone.
      </p>

      <div className="field">
        <div className="field-head">
          <label>Detectors</label>
          {state.detectors.length >= 2 ? (
            <Segmented
              label="Detector match mode"
              value={state.detectorMode}
              onChange={(v) => set("detectorMode", v)}
              options={[
                { value: "all", label: "All of these" },
                { value: "any", label: "Any of these" },
              ]}
            />
          ) : null}
        </div>

        {state.detectors.map((row, i) => (
          <div
            className="detector-row"
            key={i}
            role="group"
            aria-label={`Detector ${i + 1}`}
          >
            <div className="field">
              <label htmlFor={`pdetector-${i}`}>Detector</label>
              <select
                id={`pdetector-${i}`}
                className="select"
                value={row.detector}
                onChange={(e) => setDetector(i, { detector: e.target.value })}
              >
                <option value="">choose…</option>
                {DETECTORS.map((d) => (
                  <option key={d} value={d}>
                    {detectorLabel(d)}
                  </option>
                ))}
                {customs.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} (custom)
                  </option>
                ))}
                {row.detector &&
                !(DETECTORS as readonly string[]).includes(row.detector) &&
                !customs.some((c) => c.id === row.detector) ? (
                  <option value={row.detector}>{row.detector}</option>
                ) : null}
              </select>
            </div>
            <div className="field">
              <label htmlFor={`pcount-${i}`}>Minimum matches</label>
              <Input
                id={`pcount-${i}`}
                type="number"
                min={0}
                value={row.minCount}
                onChange={(e) =>
                  setDetector(i, { minCount: Number(e.target.value) })
                }
              />
            </div>
            <div className="field">
              <label htmlFor={`pconf-${i}`}>Minimum confidence</label>
              <Input
                id={`pconf-${i}`}
                type="number"
                step={0.05}
                min={0}
                max={1}
                placeholder="0 = detector default"
                title="0 uses the detector's own threshold. Detectors without a checksum (PAN, IFSC, passport, ABHA) score about 0.7 with their label beside them."
                value={row.minConfidence}
                onChange={(e) =>
                  setDetector(i, {
                    minConfidence: Number(e.target.value),
                  })
                }
              />
            </div>
            <button
              type="button"
              className={cn(buttonVariants({ variant: "outline", size: "sm" }), "detector-remove")}
              aria-label={`Remove detector ${i + 1}`}
              onClick={() =>
                set(
                  "detectors",
                  state.detectors.filter((_, j) => j !== i),
                )
              }
            >
              <X size={13} strokeWidth={2} />
            </button>
          </div>
        ))}

        <div>
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "sm" })}
            onClick={() =>
              set("detectors", [...state.detectors, emptyDetectorRow()])
            }
          >
            <Plus size={13} strokeWidth={2} />
            Add detector
          </button>
        </div>
        <p className="tile-note">
          {state.detectors.length === 0
            ? "No detector: matches whatever the other conditions select, regardless of content."
            : state.detectors.length === 1
              ? "Minimum matches 0 means the evaluator's default of 1; minimum confidence 0 means no threshold."
              : state.detectorMode === "all"
                ? "Every detector listed must hit, each at its own minimum."
                : "Any one detector hitting at its minimum is enough."}
        </p>
      </div>

      <div className="editor-grid">
        <div className="field">
          <label htmlFor="plabel">Classification label</label>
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
            {state.label &&
            !(LABELS as readonly string[]).includes(state.label) ? (
              <option value={state.label}>{state.label}</option>
            ) : null}
          </select>
        </div>
      </div>

      <details
        className="editor-more"
        open={showExact}
        onToggle={(e) => setShowExact(e.currentTarget.open)}
      >
        <summary>
          Exact match
          {state.dataset || state.fingerprint ? (
            <span className="muted"> · in use</span>
          ) : null}
        </summary>
        <div className="editor-grid">
          <div className="field">
            <label htmlFor="pdataset">Dataset</label>
            <Input
              id="pdataset"
              value={state.dataset}
              placeholder="customers"
              onChange={(e) => set("dataset", e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="pminrecords">Minimum records</label>
            <Input
              id="pminrecords"
              type="number"
              min={0}
              value={state.minRecords}
              disabled={!state.dataset}
              onChange={(e) => set("minRecords", Number(e.target.value))}
            />
          </div>
          <div className="field">
            <label htmlFor="pminfields">Fields per record</label>
            <Input
              id="pminfields"
              type="number"
              min={0}
              value={state.minFields}
              disabled={!state.dataset}
              onChange={(e) => set("minFields", Number(e.target.value))}
            />
          </div>
        </div>
        <p className="tile-note">
          Matches when at least this many of the named dataset's records appear
          (0 means 1), each needing this many indexed values on one line (0
          means 2).
        </p>
        <div className="editor-grid">
          <div className="field">
            <label htmlFor="pfingerprint">Document fingerprint</label>
            <Input
              id="pfingerprint"
              value={state.fingerprint}
              placeholder="board-minutes-2026"
              onChange={(e) => set("fingerprint", e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="pminsim">Minimum similarity</label>
            <Input
              id="pminsim"
              type="number"
              step={0.05}
              min={0}
              max={1}
              value={state.minSimilarity}
              disabled={!state.fingerprint}
              onChange={(e) => set("minSimilarity", Number(e.target.value))}
            />
          </div>
        </div>
        <p className="tile-note">
          The fraction of the reference document that must be present (0 means
          0.5). A name the bundle does not carry matches nothing.
        </p>
      </details>
      <ListInput
        id="psource"
        label="Only files downloaded from (optional)"
        values={state.sourceDomains}
        onChange={(v) => set("sourceDomains", v)}
        placeholder="crm.example.com, *.sharepoint.com"
        hint="Matched against where Windows and macOS record a file was downloaded from. Linux records no source, so there this never matches."
      />
    </fieldset>
  );
}

/* --- Step 2: Where & who ---------------------------------------------------- */

function WhereStep({
  state,
  set,
  lists,
}: {
  state: EditorState;
  set: SetField;
  lists: readonly { slug: string; name: string; domains: string[] }[];
}) {
  const setOperations = (operations: string[]) => set("operations", operations);
  const [showCustomOperations, setShowCustomOperations] = useState(
    state.operations.length > 0 &&
      !sameOperations(state.operations, READ_OPERATIONS) &&
      !sameOperations(state.operations, WRITE_OPERATIONS),
  );
  const [showWho, setShowWho] = useState(
    state.users.length +
      state.deviceIds.length +
      state.deviceOS.length +
      state.processes.length >
      0,
  );

  return (
    <>
      <fieldset className="fieldset">
        <legend>Where it goes</legend>
        <p className="tile-note" style={{ marginTop: 0 }}>
          Leave a group empty to match everything.
        </p>

        <div className="field">
          <label>Channels</label>
          <div className="chips">
            {POLICY_CHANNELS.map((channel) => (
              <button
                key={channel}
                type="button"
                className={filterChipClass}
                aria-pressed={state.channels.includes(channel)}
                title={channel}
                onClick={() => set("channels", toggle(state.channels, channel))}
              >
                {CHANNEL_LABELS[channel] ?? channel}
              </button>
            ))}
          </div>
          <p className="tile-note">
            What each channel can do on Windows, macOS and Linux is shown on the
            last step, for the verdict you pick.
          </p>
        </div>

        <div className="field">
          <label>Operations</label>
          <div className="chips" role="group" aria-label="Operation preset">
            <button
              type="button"
              className={filterChipClass}
              aria-pressed={state.operations.length === 0}
              onClick={() => {
                setOperations([]);
                setShowCustomOperations(false);
              }}
            >
              All operations
            </button>
            <button
              type="button"
              className={filterChipClass}
              aria-pressed={sameOperations(state.operations, READ_OPERATIONS)}
              onClick={() => {
                setOperations([...READ_OPERATIONS]);
                setShowCustomOperations(false);
              }}
            >
              <Eye size={13} strokeWidth={2} />
              Reads only
            </button>
            <button
              type="button"
              className={filterChipClass}
              aria-pressed={sameOperations(state.operations, WRITE_OPERATIONS)}
              onClick={() => {
                setOperations([...WRITE_OPERATIONS]);
                setShowCustomOperations(false);
              }}
            >
              <PencilLine size={13} strokeWidth={2} />
              Writes only
            </button>
            <button
              type="button"
              className={filterChipClass}
              aria-pressed={showCustomOperations}
              onClick={() => setShowCustomOperations((v) => !v)}
            >
              <SlidersHorizontal size={13} strokeWidth={2} />
              Custom&hellip;
            </button>
          </div>

          {showCustomOperations ? (
            <div
              className="chips"
              style={{ marginTop: 8 }}
              role="group"
              aria-label="Custom operations"
            >
              {ALL_OPERATIONS.map((op) => (
                <button
                  key={op}
                  type="button"
                  className={filterChipClass}
                  aria-pressed={state.operations.includes(op)}
                  onClick={() =>
                    set("operations", toggle(state.operations, op))
                  }
                >
                  {OPERATION_LABELS[op] ?? op}
                </button>
              ))}
            </div>
          ) : null}

          <p className="tile-note">
            {state.operations.length === 0
              ? "Matches every operation on the selected channel(s) — read, write, print, and so on. A read-only device policy needs “Reads only” named explicitly here, and a matching “Writes only” rule for what to do about the rest."
              : `Matches only: ${state.operations
                  .map((o) => OPERATION_LABELS[o] ?? o)
                  .join(", ")}.`}
          </p>
        </div>
      </fieldset>

      <fieldset className="fieldset">
        <legend>Destination</legend>
        <div className="field">
          <span className="field-heading">Whose account</span>
          <Segmented
            label="Whose account"
            value={state.destinationAccount}
            onChange={(v) => set("destinationAccount", v)}
            options={[
              { value: "", label: "Either" },
              { value: "personal", label: "Personal account" },
              { value: "corporate", label: "Company account" },
            ]}
          />
          <p className="tile-note">
            Read by the browser extension from the signed-in account on Gmail,
            Google Drive, OneDrive and SharePoint (Outlook for work only
            sometimes). Where it cannot tell, the rule does not match. Company
            domains are set under Settings.
          </p>
        </div>
        <div className="field">
          <Segmented
            label="Destination mode"
            value={state.destinationMode}
            onChange={(v) => set("destinationMode", v)}
            options={[
              { value: "deny", label: "Only these destinations" },
              { value: "allow", label: "Any destination except these" },
            ]}
          />
          <p className="tile-note">
            {state.destinationMode === "deny"
              ? "A denylist: the rule fires when the data is going to one of these."
              : "An allowlist: the rule fires when the data is going anywhere but these trusted destinations."}{" "}
            Leave everything below empty to not consider the destination.
          </p>
        </div>
        <div className="field">
          <label>Kinds</label>
          <div className="chips">
            {DESTINATION_KINDS.map((kind) => (
              <button
                key={kind}
                type="button"
                className={filterChipClass}
                aria-pressed={state.destinationKinds.includes(kind)}
                title={kind}
                onClick={() =>
                  set("destinationKinds", toggle(state.destinationKinds, kind))
                }
              >
                {DESTINATION_KIND_LABELS[kind] ?? kind}
              </button>
            ))}
          </div>
        </div>
        <div className="field">
          <label>Destination lists</label>
          {lists.length === 0 && state.destinationGroups.length === 0 ? (
            <p className="tile-note">
              No lists yet. Lists like "GenAI services" or "Personal webmail"
              are kept on <Link to="/destinations">Destinations</Link> and stay
              current in every policy that names them.
            </p>
          ) : (
            <div className="chips">
              {[
                ...lists.map((l) => ({
                  slug: l.slug,
                  label: l.name,
                  title: l.domains.join(", "),
                })),
                // A list this policy names that no longer exists still shows,
                // so it can be removed.
                ...state.destinationGroups
                  .filter((g) => !lists.some((l) => l.slug === g))
                  .map((g) => ({
                    slug: g,
                    label: `${g} (missing)`,
                    title: "This list no longer exists",
                  })),
              ].map((l) => (
                <button
                  key={l.slug}
                  type="button"
                  className={filterChipClass}
                  aria-pressed={state.destinationGroups.includes(l.slug)}
                  title={l.title}
                  onClick={() =>
                    set(
                      "destinationGroups",
                      toggle(state.destinationGroups, l.slug),
                    )
                  }
                >
                  {l.label}
                </button>
              ))}
            </div>
          )}
        </div>
        <div className="editor-grid">
          <ListInput
            id="pdomains"
            label="Hostnames"
            values={state.destinationDomains}
            onChange={(v) => set("destinationDomains", v)}
            placeholder="drive.google.com, *.dropbox.com"
            hint="A leading *. matches every subdomain."
          />
          <ListInput
            id="pusbvids"
            label="USB vendor ids"
            values={state.usbVids}
            onChange={(v) => set("usbVids", v)}
            placeholder="0781, 0951"
          />
          <ListInput
            id="pusbpids"
            label="USB product ids"
            values={state.usbPids}
            onChange={(v) => set("usbPids", v)}
            placeholder="5583"
          />
          <ListInput
            id="pserials"
            label="Device serials"
            values={state.serials}
            onChange={(v) => set("serials", v)}
            placeholder="4C530001230512114352"
          />
        </div>
      </fieldset>

      <details
        className="editor-more fieldset-more"
        open={showWho}
        onToggle={(e) => setShowWho(e.currentTarget.open)}
      >
        <summary>
          Who and which devices
          {state.users.length +
            state.deviceIds.length +
            state.deviceOS.length +
            state.processes.length >
          0 ? (
            <span className="muted"> · in use</span>
          ) : null}
        </summary>
        <p className="tile-note">
          To apply a policy to one device group, publish it to that group from
          Publish &amp; rollout; a policy reaches only the groups its bundle is
          published to.
        </p>
        <div className="editor-grid">
          <ListInput
            id="pusers"
            label="Users"
            values={state.users}
            onChange={(v) => set("users", v)}
            placeholder="priya.n@acme.in"
            hint="Groups and departments need a directory integration that is not built; the server refuses them."
          />
          <ListInput
            id="pdeviceids"
            label="Device ids"
            values={state.deviceIds}
            onChange={(v) => set("deviceIds", v)}
          />
          <ListInput
            id="pdeviceos"
            label="Device OS"
            values={state.deviceOS}
            onChange={(v) => set("deviceOS", v)}
            placeholder="windows, darwin, linux"
            hint="Spelled as the agent reports it: windows, darwin, linux."
          />
          <ListInput
            id="pprocesses"
            label="Applications"
            values={state.processes}
            onChange={(v) => set("processes", v)}
            placeholder="winword.exe, chrome.exe"
            hint="Executable names. Publisher and signature checks are not built; the server refuses them."
          />
        </div>
      </details>
    </>
  );
}

/* --- Step 3: What happens --------------------------------------------------- */

function ThenStep({
  state,
  set,
  mode,
  startMode,
  existing,
  problemsFree,
  onMode,
  setVerdict,
  document,
}: {
  state: EditorState;
  set: SetField;
  /** Sets the verdict, carrying "Open an incident" along (withVerdict). */
  setVerdict: (verdict: string) => void;
  mode: Mode;
  startMode: Mode;
  existing: boolean;
  problemsFree: boolean;
  onMode: (m: Mode) => void;
  document: ReturnType<typeof buildDocument>;
}) {
  const rung = rungOf(mode.verdict, mode.stage);
  const redactAllowed = modifierAllowed(state, REDACT_SAFE_CHANNELS);
  const sanitizeAllowed = modifierAllowed(state, SANITIZE_SAFE_CHANNELS);
  const approveAllowed = modifierAllowed(state, APPROVE_SAFE_CHANNELS);
  const change = modeChangeSentence(startMode, mode, existing);
  const notify = notifyNote(mode);
  const blocking = state.verdict === "block" || state.verdict === "quarantine";

  return (
    <>
      <fieldset className="fieldset">
        <legend>What happens</legend>

        <div className="field">
          <label id="pladder-label">Mode</label>
          <Segmented
            label="Mode"
            value={rung}
            onChange={(r: Rung) => onMode(modeFor(r, mode))}
            options={LADDER.map((r) => ({
              value: r,
              label: RUNG_INFO[r].label,
              hint: RUNG_HINT[r],
            }))}
          />
          <p className="ladder-employee">
            <strong>For the employee:</strong> {RUNG_INFO[rung].employee}
          </p>
          <p className="tile-note" style={{ marginTop: 0 }}>
            {RUNG_INFO[rung].admin}
          </p>
          {rung === "simulate" ? (
            <div className="field" style={{ marginTop: 8 }}>
              <label id="ptrial-label">Trial of</label>
              <Segmented
                label="Trial of"
                value={
                  (TRIAL_VERDICTS as readonly string[]).includes(mode.verdict)
                    ? mode.verdict
                    : "block"
                }
                onChange={(v) => onMode({ verdict: v, stage: "simulate" })}
                options={TRIAL_VERDICTS.map((v) => ({
                  value: v,
                  label: RUNG_INFO[v].label,
                }))}
              />
              <p className="tile-note">
                The verdict this rule is meant to have. It is recorded as “would
                have” until you move the rule up to it.
              </p>
            </div>
          ) : null}
          {notify ? <p className="tile-note attention">{notify}</p> : null}
          {change ? <p className="tile-note">{change}</p> : null}
        </div>

        <WeekImpactLine
          document={document}
          name={state.name}
          severity={state.severity}
          rung={rung}
          ready={problemsFree}
        />

        <EnforcementNotes
          channels={state.channels}
          verdict={state.verdict}
          trial={rung === "simulate"}
        />

        <details className="editor-more">
          <summary>
            All verdicts
            {!["log", "warn", "justify", "block"].includes(state.verdict) ? (
              <span className="muted"> · {state.verdict}</span>
            ) : null}
          </summary>
          <p className="tile-note">
            The ladder covers the common verdicts. Allow, Approve and Quarantine
            are here; the rung above follows whichever you pick.
          </p>
          <Segmented
            label="Verdict"
            value={state.verdict}
            onChange={setVerdict}
            options={POLICY_VERDICTS}
          />
        </details>
        {state.verdict === "approve" && !approveAllowed ? (
          <p className="tile-note attention">
            Approve only holds an operation on the Browser upload and AI prompt
            channels. Scope the channels to those.
          </p>
        ) : null}
        {state.verdict === "encrypt" ? (
          <p className="tile-note">
            Encrypt is in the schema and validated, but the endpoint has no
            encryption subsystem yet; it is recorded and not applied.
          </p>
        ) : null}
      </fieldset>

      <fieldset className="fieldset">
        <legend>What the employee sees</legend>
        <div className="field">
          <label htmlFor="pmessage">Message shown to the user</label>
          <Input
            id="pmessage"
            value={state.message}
            onChange={(e) => set("message", e.target.value)}
            placeholder="Aadhaar data cannot be copied to removable media."
          />
        </div>
        <div className="field">
          <label htmlFor="pinstead">What to do instead</label>
          <Input
            id="pinstead"
            value={state.instead}
            maxLength={300}
            onChange={(e) => set("instead", e.target.value)}
            placeholder="Use the approved file share."
          />
          <p className="tile-note">
            Shown beside the reason, with a button to ask for an exception.
          </p>
        </div>
        {state.channels.length === 0 || state.channels.includes("ai_prompt") ? (
          <div className="field">
            <label htmlFor="paitool">Approved AI tool (optional)</label>
            <Input
              id="paitool"
              type="url"
              value={state.approvedAITool}
              onChange={(e) => set("approvedAITool", e.target.value)}
              placeholder="https://ai.company.com"
            />
            <p className="tile-note">
              When an AI prompt is stopped or redacted, the person is offered
              "Use this instead".
            </p>
          </div>
        ) : null}

        {state.verdict === "justify" ? (
          <ReasonsPicker
            reasons={state.reasons}
            onChange={(r) => set("reasons", r)}
          />
        ) : null}

        <div className="editor-grid">
          <Hint text={NOTIFY_USER_HINT}>
            <label className="checkbox">
              <input
                type="checkbox"
                checked={state.notifyUser}
                onChange={(e) => set("notifyUser", e.target.checked)}
              />
              Notify the user
            </label>
          </Hint>
          <Hint text={CREATE_INCIDENT_HINT}>
            <label className="checkbox">
              <input
                type="checkbox"
                checked={state.createIncident}
                onChange={(e) => {
                  set("createIncident", e.target.checked);
                  set("createIncidentChosen", true);
                }}
              />
              Open an incident
            </label>
          </Hint>
        </div>

        <label className="checkbox">
          <input
            type="checkbox"
            checked={state.redactContent}
            disabled={!state.redactContent && !redactAllowed}
            onChange={(e) => set("redactContent", e.target.checked)}
          />
          Redact matched content and let the rest through
        </label>
        <p className="tile-note" style={{ marginTop: -8 }}>
          {redactAllowed
            ? "Masks the matched spans before the prompt or paste leaves the endpoint. Composes with the verdict rather than replacing it."
            : "Only available when the channels are scoped to AI prompt and Browser upload: those are the only channels with the machinery to answer with different content than was sent. On every other channel it would be evaluated and do nothing, so the server refuses it."}
        </p>

        <label className="checkbox">
          <input
            type="checkbox"
            checked={state.sanitizeAttachment}
            disabled={!state.sanitizeAttachment && !sanitizeAllowed}
            onChange={(e) => set("sanitizeAttachment", e.target.checked)}
          />
          Sanitise attachments (strip macros) and let the disarmed copy through
        </label>
        <p className="tile-note" style={{ marginTop: -8 }}>
          {sanitizeAllowed
            ? "Removes embedded macros from an OOXML upload. Cannot be combined with redaction on one rule."
            : "Only available when the channels are scoped to Browser upload: a file already on disk has nowhere synchronous to send a disarmed copy back to, so the server refuses it elsewhere."}
        </p>
      </fieldset>

      <fieldset className="fieldset">
        <legend>Evidence</legend>
        <div className="field">
          <label id="pevidence-label">Evidence kept with the incident</label>
          <Segmented
            label="Evidence capture"
            value={state.captureEvidence === "redacted" ? "redacted" : "none"}
            onChange={(v) => set("captureEvidence", v)}
            options={[
              { value: "none", label: "None" },
              { value: "redacted", label: "Redacted" },
            ]}
          />
          <p className="tile-note">
            Redacted keeps masked values only. Full capture is not available: it
            would store regulated identifiers in plaintext.
          </p>
        </div>

        <label className="checkbox">
          <input
            type="checkbox"
            checked={state.enabled}
            onChange={(e) => set("enabled", e.target.checked)}
          />
          Enabled — included in the next published bundle
        </label>

        {blocking && state.enabled && mode.stage === "enforce" ? (
          <Notice tone="warning">
            Block or quarantine on an enabled policy will stop people working
            once it is published. Simulate it first.
          </Notice>
        ) : null}
      </fieldset>
    </>
  );
}

/**
 * The choices a Justify prompt offers. The usual four are one click each;
 * anything else is typed. Order is the order the employee sees them in.
 */
function ReasonsPicker({
  reasons,
  onChange,
}: {
  reasons: string[];
  onChange: (reasons: string[]) => void;
}) {
  const custom = reasons.filter(
    (r) => !(SUGGESTED_REASONS as readonly string[]).includes(r),
  );
  return (
    <div className="field">
      <label>Reasons the employee can choose from</label>
      <div className="chips" role="group" aria-label="Suggested reasons">
        {SUGGESTED_REASONS.map((r) => (
          <button
            key={r}
            type="button"
            className={filterChipClass}
            aria-pressed={reasons.includes(r)}
            onClick={() => onChange(toggle(reasons, r))}
          >
            {r}
          </button>
        ))}
      </div>
      <ListInput
        id="preasons"
        label="Your own reasons"
        values={custom}
        onChange={(next) =>
          onChange([
            ...reasons.filter((r) =>
              (SUGGESTED_REASONS as readonly string[]).includes(r),
            ),
            ...next,
          ])
        }
        placeholder="Regulator filing"
        hint={`Up to ${MAX_REASONS} in all. The employee can always add their own words; a reason starting “Other” requires them. With none chosen, the prompt asks for free text.`}
      />
    </div>
  );
}

/**
 * "In the last 7 days this would have blocked N / warned M", for the rule as
 * drafted. Re-asked a moment after the rule stops changing, and only while
 * it is valid -- the server would refuse anything else.
 */
function WeekImpactLine({
  document,
  name,
  severity,
  rung,
  ready,
}: {
  document: ReturnType<typeof buildDocument>;
  name: string;
  severity: string;
  rung: Rung;
  ready: boolean;
}) {
  const key = canonical(document);
  const [answer, setAnswer] = useState<
    { key: string; result?: SimulationResult; error?: string } | undefined
  >();

  useEffect(() => {
    if (!ready) return;
    let cancelled = false;
    const timer = setTimeout(() => {
      policyApi
        .simulate({
          name: name || "candidate",
          severity,
          document,
          window_days: IMPACT_WINDOW_DAYS,
        })
        .then(
          (result) => !cancelled && setAnswer({ key, result }),
          (err: unknown) =>
            !cancelled &&
            setAnswer({
              key,
              error:
                err instanceof Error ? err.message : "Could not count the week",
            }),
        );
    }, 400);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
    // The key stands for the document; name and severity do not change it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, ready]);

  let text: ReactNode;
  if (!ready) {
    text = "Fix the problems below to see what this would have done last week.";
  } else if (!answer || answer.key !== key) {
    text = `Counting the last ${IMPACT_WINDOW_DAYS} days…`;
  } else if (answer.error) {
    text = `Could not count the last ${IMPACT_WINDOW_DAYS} days: ${answer.error}`;
  } else if (answer.result) {
    text = impactSentence(weekImpact(answer.result), rung);
  }
  return (
    <p className="week-impact" aria-live="polite">
      {text}
    </p>
  );
}

/**
 * Where the chosen verdict is carried out, where it is only recorded, and
 * where it is not available, per channel and operating system. Read from
 * lib/enforcement.ts, the same table Device control shows.
 */
function EnforcementNotes({
  channels,
  verdict,
  trial,
}: {
  channels: string[];
  verdict: string;
  trial: boolean;
}) {
  const notes = enforcementNotes(channels, verdict, CHANNEL_LABELS);
  const summary = enforcementSummary(notes);
  const table = (
    <div className="table-wrap">
      <table>
        <caption className="sr-only">
          What this verdict does per channel and operating system
        </caption>
        <thead>
          <tr>
            <th scope="col">Channel</th>
            {OSES.map((os) => (
              <th key={os} scope="col">
                {OS_LABELS[os]}
              </th>
            ))}
            <th scope="col">How</th>
          </tr>
        </thead>
        <tbody>
          {notes.map((n) => (
            <tr key={n.channel}>
              <th scope="row">{n.label}</th>
              {OSES.map((os) => (
                <td key={os}>
                  <Badge
                    className="badge"
                    data-tone={outcomeTone(n.outcomes[os])}
                  >
                    {outcomeLabel(n.outcomes[os], verdict)}
                  </Badge>
                </td>
              ))}
              <td className="muted">{n.note}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
  return (
    <div className="field enforcement-notes">
      <label>Where this is enforced</label>
      <p className="tile-note" style={{ marginTop: 0 }}>
        {trial
          ? "In Simulate nothing is shown or stopped anywhere. Once enforced: "
          : ""}
        {channels.length === 0
          ? "No channel is chosen, so this rule can fire on every channel. "
          : ""}
        {summary}
      </p>
      {channels.length === 0 || channels.length > 4 ? (
        <details className="editor-more">
          <summary>Per channel and system</summary>
          {table}
        </details>
      ) : (
        table
      )}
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
      <p className="tile-note">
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

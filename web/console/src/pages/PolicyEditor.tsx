import { Fragment, useState, type KeyboardEvent, type ReactNode } from "react";
import { Eye, PencilLine, Plus, SlidersHorizontal, X } from "lucide-react";
import {
  api,
  DESTINATION_KINDS,
  policyApi,
  type PolicyStage,
  type SimulationResult,
} from "../lib/api";
import { STAGE_INFO, STAGES } from "../lib/stages";
import { absoluteTime, relativeTime, shortPath } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Notice, Segmented } from "../components/ui";
import {
  APPROVE_SAFE_CHANNELS,
  CHANNEL_LABELS,
  DESTINATION_KIND_LABELS,
  DETECTORS,
  LABELS,
  POLICY_CHANNELS,
  POLICY_VERDICTS,
  REDACT_SAFE_CHANNELS,
  SANITIZE_SAFE_CHANNELS,
  buildDocument,
  documentProblems,
  emptyDetectorRow,
  modifierAllowed,
  parseList,
  toInput,
  toggle,
  type DetectorRow,
  type EditorState,
  detectorLabel,
} from "../lib/policyForm";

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
      <input
        id={id}
        className="input"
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
  // Any edit makes the last simulation stale. It stays on screen, marked, so
  // the numbers can still be read against what changed; the board's own
  // "re-run to see the effect" state.
  const [simStale, setSimStale] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState<"simulate" | "save" | undefined>();
  // Where a new policy starts. Simulate by default: a rule written against
  // real data almost always matches more than its author expected, and the
  // evidence on the Policies page is what says when it is safe to move on.
  const [startStage, setStartStage] = useState<PolicyStage>("simulate");

  const edit = (fn: (s: EditorState) => EditorState) => {
    setState(fn);
    setSimStale(true);
  };
  const set = <K extends keyof EditorState>(key: K, value: EditorState[K]) => {
    edit((s) => ({ ...s, [key]: value }));
  };

  const setOperations = (operations: string[]) => set("operations", operations);

  const setDetector = (i: number, patch: Partial<DetectorRow>) => {
    edit((s) => ({
      ...s,
      detectors: s.detectors.map((r, j) => (j === i ? { ...r, ...patch } : r)),
    }));
  };

  const [showCustomOperations, setShowCustomOperations] = useState(
    initial.operations.length > 0 &&
      !sameOperations(initial.operations, READ_OPERATIONS) &&
      !sameOperations(initial.operations, WRITE_OPERATIONS),
  );

  // Sections most rules never need start folded, unless the loaded rule
  // uses them: a clause somebody wrote must not be hidden on reopen.
  const [showExact, setShowExact] = useState(
    Boolean(initial.dataset || initial.fingerprint),
  );
  const [showWho, setShowWho] = useState(
    initial.users.length +
      initial.deviceIds.length +
      initial.deviceOS.length +
      initial.processes.length >
      0,
  );

  const content = useAsync(() => api.content(), []);
  // The workspace's own detectors, offered beside the built-ins.
  const customs = useAsync(() => api.customDetectors(), []);
  const problems = documentProblems(
    state,
    content.data?.distributing.confidence_ceilings,
  );
  const document = buildDocument(state);
  const kept = state.passthrough.kept;

  const redactAllowed = modifierAllowed(state, REDACT_SAFE_CHANNELS);
  const sanitizeAllowed = modifierAllowed(state, SANITIZE_SAFE_CHANNELS);
  const approveAllowed = modifierAllowed(state, APPROVE_SAFE_CHANNELS);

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
      return;
    }
    if (problems.length) {
      setError("Fix the problems listed below before saving.");
      return;
    }
    setBusy("save");
    setError(undefined);
    try {
      if (policyId) {
        await policyApi.update(policyId, toInput(state));
      } else {
        const created = await policyApi.create(toInput(state));
        if (startStage !== "enforce") {
          await api.setPolicyStage(created.ID, startStage, "new policy");
        }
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
          and written back unchanged when you save; the generated rule below
          shows them.
        </Notice>
      ) : null}

      <div className="editor-layout">
        <div className="editor-main">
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
              <input
                id="porder"
                className="input"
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

          <fieldset className="fieldset">
            <legend>When — all of these hold</legend>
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
                    className={
                      state.channels.includes(channel) ? "chip chip-on" : "chip"
                    }
                    aria-pressed={state.channels.includes(channel)}
                    title={channel}
                    onClick={() =>
                      set("channels", toggle(state.channels, channel))
                    }
                  >
                    {CHANNEL_LABELS[channel] ?? channel}
                  </button>
                ))}
              </div>
            </div>

            <div className="field">
              <label>Operations</label>
              <div className="chips" role="group" aria-label="Operation preset">
                <button
                  type="button"
                  className={
                    state.operations.length === 0 ? "chip chip-on" : "chip"
                  }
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
                  className={
                    sameOperations(state.operations, READ_OPERATIONS)
                      ? "chip chip-on"
                      : "chip"
                  }
                  aria-pressed={sameOperations(
                    state.operations,
                    READ_OPERATIONS,
                  )}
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
                  className={
                    sameOperations(state.operations, WRITE_OPERATIONS)
                      ? "chip chip-on"
                      : "chip"
                  }
                  aria-pressed={sameOperations(
                    state.operations,
                    WRITE_OPERATIONS,
                  )}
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
                  className={showCustomOperations ? "chip chip-on" : "chip"}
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
                      className={
                        state.operations.includes(op) ? "chip chip-on" : "chip"
                      }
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
                      onChange={(e) =>
                        setDetector(i, { detector: e.target.value })
                      }
                    >
                      <option value="">choose…</option>
                      {DETECTORS.map((d) => (
                        <option key={d} value={d}>
                          {detectorLabel(d)}
                        </option>
                      ))}
                      {(customs.data ?? []).map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name} (custom)
                        </option>
                      ))}
                      {row.detector &&
                      !(DETECTORS as readonly string[]).includes(
                        row.detector,
                      ) &&
                      !(customs.data ?? []).some(
                        (c) => c.id === row.detector,
                      ) ? (
                        <option value={row.detector}>{row.detector}</option>
                      ) : null}
                    </select>
                  </div>
                  <div className="field">
                    <label htmlFor={`pcount-${i}`}>Minimum matches</label>
                    <input
                      id={`pcount-${i}`}
                      className="input"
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
                    <input
                      id={`pconf-${i}`}
                      className="input"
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
                    className="button button-small detector-remove"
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
                  className="button button-small"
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
                  <input
                    id="pdataset"
                    className="input"
                    value={state.dataset}
                    placeholder="customers"
                    onChange={(e) => set("dataset", e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="pminrecords">Minimum records</label>
                  <input
                    id="pminrecords"
                    className="input"
                    type="number"
                    min={0}
                    value={state.minRecords}
                    disabled={!state.dataset}
                    onChange={(e) => set("minRecords", Number(e.target.value))}
                  />
                </div>
                <div className="field">
                  <label htmlFor="pminfields">Fields per record</label>
                  <input
                    id="pminfields"
                    className="input"
                    type="number"
                    min={0}
                    value={state.minFields}
                    disabled={!state.dataset}
                    onChange={(e) => set("minFields", Number(e.target.value))}
                  />
                </div>
              </div>
              <p className="tile-note">
                Matches when at least this many of the named dataset's records
                appear (0 means 1), each needing this many indexed values on one
                line (0 means 2).
              </p>
              <div className="editor-grid">
                <div className="field">
                  <label htmlFor="pfingerprint">Document fingerprint</label>
                  <input
                    id="pfingerprint"
                    className="input"
                    value={state.fingerprint}
                    placeholder="board-minutes-2026"
                    onChange={(e) => set("fingerprint", e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="pminsim">Minimum similarity</label>
                  <input
                    id="pminsim"
                    className="input"
                    type="number"
                    step={0.05}
                    min={0}
                    max={1}
                    value={state.minSimilarity}
                    disabled={!state.fingerprint}
                    onChange={(e) =>
                      set("minSimilarity", Number(e.target.value))
                    }
                  />
                </div>
              </div>
              <p className="tile-note">
                The fraction of the reference document that must be present (0
                means 0.5). A name the bundle does not carry matches nothing.
              </p>
            </details>
          </fieldset>

          <fieldset className="fieldset">
            <legend>Destination</legend>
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
                  : "An allowlist: the rule fires when the data is going anywhere but these sanctioned destinations."}{" "}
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
                    className={
                      state.destinationKinds.includes(kind)
                        ? "chip chip-on"
                        : "chip"
                    }
                    aria-pressed={state.destinationKinds.includes(kind)}
                    title={kind}
                    onClick={() =>
                      set(
                        "destinationKinds",
                        toggle(state.destinationKinds, kind),
                      )
                    }
                  >
                    {DESTINATION_KIND_LABELS[kind] ?? kind}
                  </button>
                ))}
              </div>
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
              Who and where
              {state.users.length +
                state.deviceIds.length +
                state.deviceOS.length +
                state.processes.length >
              0 ? (
                <span className="muted"> · in use</span>
              ) : null}
            </summary>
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

          <fieldset className="fieldset">
            <legend>Then</legend>

            <div className="field">
              <label id="pverdict-label">Verdict</label>
              <Segmented
                label="Verdict"
                value={state.verdict}
                onChange={(v) => set("verdict", v)}
                options={POLICY_VERDICTS}
              />
              {state.verdict === "approve" && !approveAllowed ? (
                <p className="tile-note attention">
                  Approve only holds an operation on the Browser upload and AI
                  prompt channels. Scope the channels to those.
                </p>
              ) : null}
              {state.verdict === "encrypt" ? (
                <p className="tile-note">
                  Encrypt is in the schema and validated, but the endpoint has
                  no encryption subsystem yet; it is recorded and not applied.
                </p>
              ) : null}
            </div>

            <div className="field">
              <label htmlFor="pmessage">Message shown to the user</label>
              <input
                id="pmessage"
                className="input"
                value={state.message}
                onChange={(e) => set("message", e.target.value)}
                placeholder="Aadhaar data cannot be copied to removable media."
              />
            </div>

            <div className="editor-grid">
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={state.notifyUser}
                  onChange={(e) => set("notifyUser", e.target.checked)}
                />
                Notify the user
              </label>
              <label className="checkbox">
                <input
                  type="checkbox"
                  checked={state.createIncident}
                  onChange={(e) => set("createIncident", e.target.checked)}
                />
                Open an incident
              </label>
            </div>

            <div className="field">
              <label id="pevidence-label">
                Evidence kept with the incident
              </label>
              <Segmented
                label="Evidence capture"
                value={
                  state.captureEvidence === "redacted" ? "redacted" : "none"
                }
                onChange={(v) => set("captureEvidence", v)}
                options={[
                  { value: "none", label: "None" },
                  { value: "redacted", label: "Redacted" },
                ]}
              />
              <p className="tile-note">
                Redacted keeps masked values only. Full capture is not
                available: it would store regulated identifiers in plaintext.
              </p>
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
              Sanitise attachments (strip macros) and let the disarmed copy
              through
            </label>
            <p className="tile-note" style={{ marginTop: -8 }}>
              {sanitizeAllowed
                ? "Removes embedded macros from an OOXML upload. Cannot be combined with redaction on one rule."
                : "Only available when the channels are scoped to Browser upload: a file already on disk has nowhere synchronous to send a disarmed copy back to, so the server refuses it elsewhere."}
            </p>

            <label className="checkbox">
              <input
                type="checkbox"
                checked={state.enabled}
                onChange={(e) => set("enabled", e.target.checked)}
              />
              Enabled — included in the next published bundle
            </label>

            {blocking &&
            state.enabled &&
            (policyId || startStage === "enforce") ? (
              <Notice tone="warning">
                Block or quarantine on an enabled policy will stop people
                working once enforcement is on. Simulate it first.
              </Notice>
            ) : null}
          </fieldset>

          {problems.length > 0 ? (
            <Notice tone="warning">
              <ul className="problem-list">
                {problems.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            </Notice>
          ) : null}

          {!policyId ? (
            <div className="field" style={{ marginTop: 16, marginBottom: 0 }}>
              <span className="field-heading">Start in</span>
              <Segmented
                label="Start in"
                value={startStage}
                onChange={setStartStage}
                options={STAGES.map((s) => ({
                  value: s,
                  label: STAGE_INFO[s].label,
                }))}
              />
              <p className="tile-note" style={{ margin: "6px 0 0" }}>
                {STAGE_INFO[startStage].short} You can move it on from the
                Policies page once its evidence looks right.
              </p>
            </div>
          ) : null}

          <div className="filters" style={{ marginTop: 16, marginBottom: 0 }}>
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
        </div>

        <div className="editor-side">
          <div className="editor-panel">
            <div className="field-head">
              <h3 className="card-title" style={{ margin: 0 }}>
                Simulate against recent events
              </h3>
              <button
                className="button button-small"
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
            <summary>Generated rule</summary>
            <pre>{JSON.stringify(document, null, 2)}</pre>
          </details>
        </div>
      </div>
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

import { v2Enabled } from "../lib/v2flag";
import { WhereItStands } from "../components/WhereItStands";
import { STATE_INFO } from "../lib/policyState";
import { Link } from "react-router-dom";
import {
  Fragment,
  useEffect,
  useId,
  useRef,
  useState,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import {
  ArrowLeft,
  ArrowRight,
  Ban,
  Check,
  ChevronRight,
  Eye,
  FileCode2,
  FileText,
  FlaskConical,
  Fingerprint,
  Hand,
  MessageSquareText,
  MessageSquareWarning,
  NotebookPen,
  PencilLine,
  Play,
  Plus,
  RefreshCw,
  Route,
  SlidersHorizontal,
  Users,
  X,
  type LucideIcon,
} from "lucide-react";
import {
  api,
  DESTINATION_KINDS,
  policyApi,
  type DeviceGroup,
  type PolicyStage,
  type SimulationResult,
} from "../lib/api";
import { writeErrorText } from "../lib/protection";
import {
  absoluteTime,
  channelColor,
  channelLabel,
  relativeTime,
  shortPath,
} from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  directoryGroups,
  directoryGroupDetail,
  directoryGroupWarning,
  discardPolicyDraft,
  type DirectoryGroup,
} from "../lib/api-p5";
import { destinationsApi } from "../lib/destinations";
import { filterChipClass, Notice, Segmented } from "../components/ui";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { InfoTooltip } from "@/components/InfoTooltip";
import { toast } from "sonner";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { cn } from "@/lib/utils";
import { EmployeeExplanationCard } from "../components/EmployeeExplanationCard";
import { useLeaveGuard } from "../components/LeaveGuard";
import { UI_STEPS, type UiStep } from "../lib/editorSteps";
import { Hint } from "@/components/ui/hint";
import {
  APPROVE_SAFE_CHANNELS,
  PROMPT_SAFE_CHANNELS,
  CHANNEL_LABELS,
  DESTINATION_KIND_LABELS,
  DETECTORS,
  policyLabelOptions,
  MAX_REASONS,
  POLICY_CHANNELS,
  TRUE_TYPES,
  TRUE_TYPE_LABELS,
  POLICY_VERDICTS,
  REDACT_SAFE_CHANNELS,
  SANITIZE_SAFE_CHANNELS,
  STEP_LABELS,
  SUGGESTED_REASONS,
  buildDocument,
  buildMatch,
  canonical,
  conditionCanReachChannel,
  emptyDetectorRow,
  modifierAllowed,
  parseList,
  stepProblems,
  toInput,
  toggle,
  type DetectorRow,
  type EditorState,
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
import {
  COMPLIANCE_CHECKS,
  COMPLIANCE_LABELS,
  DAY_LABELS,
  RISK_BANDS,
  WEEK_DAYS,
  contextApi,
  findingsFor,
  fromLocalInput,
  toLocalInput,
  type PolicyFinding,
  type TimeWindowRow,
} from "../lib/policyContext";
import { whatSummary, whereSummary, whoSummary } from "../lib/policySummaries";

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

/* --- Shared look (DESIGN-SYSTEM §3: cards 12 px, inner pieces 10 px) ------ */

const CARD = "min-w-0 rounded-lg border border-border bg-card p-5 shadow-sm";
const LABEL = "text-[13px] font-medium text-foreground";
const NOTE = "m-0 text-[12.5px] leading-normal text-foreground-secondary";
const ATTENTION =
  "m-0 text-[12.5px] leading-normal font-medium text-tone-warning-fg";
const FIELD = "flex min-w-0 flex-col gap-1.5";
const GRID = "grid gap-4 sm:grid-cols-2 xl:grid-cols-3";
const CHECK = "mt-0.5 size-4 shrink-0 accent-primary";
const CHIP_ROW = "m-0 flex list-none flex-wrap gap-1.5 p-0";

/**
 * A folded section ("Exact match", "All verdicts"…): a 10 px bordered
 * block with a rotating chevron, open on its own when the loaded rule uses
 * it. `open`/`onToggle` are optional; without them it is uncontrolled.
 */
function MoreDetails({
  summary,
  open,
  onToggle,
  children,
  className,
}: {
  summary: ReactNode;
  open?: boolean;
  onToggle?: (open: boolean) => void;
  children: ReactNode;
  className?: string;
}) {
  return (
    <details
      className={cn(
        "group rounded-[10px] border border-border bg-card",
        className,
      )}
      open={open}
      onToggle={onToggle ? (e) => onToggle(e.currentTarget.open) : undefined}
    >
      <summary className="flex cursor-pointer list-none items-center gap-2 rounded-[10px] px-3.5 py-2.5 text-[13px] font-semibold text-foreground hover:bg-muted/40 [&::-webkit-details-marker]:hidden">
        <ChevronRight
          aria-hidden="true"
          className="size-4 shrink-0 text-foreground-secondary transition-transform group-open:rotate-90"
        />
        {summary}
      </summary>
      <div className="flex flex-col gap-3 border-t border-border px-3.5 py-3">
        {children}
      </div>
    </details>
  );
}

/** One step card: eyebrow, title and one-line sub (policy-editor.md §4.3),
 *  a fieldset so the controls stay grouped under their legend. */
function StepCard({
  eyebrow,
  title,
  sub,
  aside,
  children,
}: {
  eyebrow?: string;
  title: string;
  sub?: ReactNode;
  aside?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className={CARD}>
      <fieldset className="m-0 min-w-0 border-0 p-0">
        <legend className="float-left mb-4 w-full p-0">
          <span className="flex flex-wrap items-start justify-between gap-3">
            <span className="min-w-0">
              {eyebrow ? (
                <span className="block text-[11.5px] font-semibold uppercase tracking-[0.02em] text-link">
                  {eyebrow}
                </span>
              ) : null}
              <span className="block text-[15px] font-semibold text-foreground">
                {title}
              </span>
              {sub ? (
                <span className="mt-0.5 block text-[13px] font-normal text-foreground-secondary">
                  {sub}
                </span>
              ) : null}
            </span>
            {aside}
          </span>
        </legend>
        <div className="clear-both flex flex-col gap-4">{children}</div>
      </fieldset>
    </div>
  );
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
    <div className={FIELD}>
      <label htmlFor={id} className={LABEL}>
        {label}
      </label>
      {values.length > 0 ? (
        <ul className={CHIP_ROW} aria-label={label}>
          {values.map((v) => (
            <li
              key={v}
              className="inline-flex h-[26px] max-w-full items-center gap-1 rounded-[7px] border border-border bg-card pl-2.5 pr-1 text-[12.5px] text-foreground"
            >
              <span className="truncate">{v}</span>
              <button
                type="button"
                className="grid size-5 shrink-0 place-items-center rounded text-foreground-secondary hover:bg-muted hover:text-foreground"
                aria-label={`Remove ${v}`}
                onClick={() => onChange(values.filter((x) => x !== v))}
              >
                <X className="size-3" strokeWidth={2.5} aria-hidden="true" />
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
      {hint ? <p className={NOTE}>{hint}</p> : null}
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
 * The editor's five steps on screen (policy-editor.md §4.2). The form's own
 * three (lib/policyForm EDITOR_STEPS: what, where, then) keep tagging the
 * problems; "Who it applies to" is the people/devices half of "where", and
 * "Review & save" holds the name, severity, order and the Enabled switch.
 */
// The five steps, shared with the address (?step=) the Policies page keeps.
export { UI_STEPS, uiStepOf, type UiStep } from "../lib/editorSteps";

const UI_STEP_LABELS: Record<UiStep, string> = {
  what: "What data",
  where: "Where it goes",
  then: STEP_LABELS.then,
  who: "Who it applies to",
  review: "Review & save",
};

/** The look of each rung's card: a lucide icon on a soft tile. */
const RUNG_LOOK: Record<Rung, { icon: LucideIcon; tile: string }> = {
  log: { icon: Eye, tile: "bg-(--tile-sky-bg) text-(--tile-sky-fg)" },
  simulate: {
    icon: FlaskConical,
    tile: "bg-(--tile-indigo-bg) text-(--tile-indigo-fg)",
  },
  warn: {
    icon: MessageSquareWarning,
    tile: "bg-(--tile-orange-bg) text-(--tile-orange-fg)",
  },
  justify: {
    icon: MessageSquareText,
    tile: "bg-(--tile-orange-bg) text-(--tile-orange-fg)",
  },
  block: { icon: Ban, tile: "bg-tone-danger-bg text-tone-danger-fg" },
};

/** The rung, and the verdict a trial is a trial of. */
function thenSummary(rung: Rung, verdict: string): string {
  const label = RUNG_INFO[rung].label;
  return rung === "simulate" &&
    (TRIAL_VERDICTS as readonly string[]).includes(verdict)
    ? `${label} · trial of ${RUNG_INFO[verdict as Rung].label}`
    : label;
}

/**
 * The policy editor, in five steps on screen:
 *
 * 1. **What data** -- detectors, a classification label, exact matches.
 * 2. **Where it goes** -- channels and operations, destinations.
 * 3. **What happens** -- the mode ladder (Log → Simulate → Warn → Justify →
 *    Block), what the employee sees, justification reasons, evidence, and
 *    what this would have done over the last week.
 * 4. **Who it applies to** -- people, devices, systems and applications.
 * 5. **Review & save** -- name, severity, evaluation order, Enabled.
 *
 * Every control the single-page editor had is still here, in the step it
 * belongs to; the generated rule (the JSON the server stores) stays beside
 * the form. Steps are free to move between -- the stepper marks the ones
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
  back,
  version,
  initialStep,
  onStepChange,
}: {
  initial: EditorState;
  /** The step to open on (from the address's ?step=); "what" otherwise. */
  initialStep?: UiStep;
  /** Told each time the step changes, so the host can keep it in the
   *  address. */
  onStepChange?: (step: UiStep) => void;
  policyId?: string;
  /** The saved version this editor opened, for "Draft v2" (gaps-p5). */
  version?: number;
  /** The stored policy's stage. Omitted for a new policy, which starts in Simulate. */
  stage?: PolicyStage;
  onSaved: () => void;
  onCancel: () => void;
  /** The editor as a page of its own (policy-editor.html): the "← Policies"
   *  link above the title, which leaves the editor the way Cancel does, and
   *  the title as the page's h1. */
  back?: { label: string; to: string; onBack: () => void };
}) {
  const initialStage: PolicyStage = policyId
    ? (initialStageProp ?? "enforce")
    : "simulate";
  const [state, setState] = useState<EditorState>(initial);
  const [stage, setStage] = useState<PolicyStage>(initialStage);
  const [step, setStep] = useState<UiStep>(initialStep ?? "what");
  const reportedStep = useRef(step);
  useEffect(() => {
    if (reportedStep.current === step) return;
    reportedStep.current = step;
    onStepChange?.(step);
    // Only a change of step is reported; the callback is a fresh closure.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step]);
  const [simulation, setSimulation] = useState<SimulationResult | undefined>();
  // Any edit makes the last simulation stale. It stays on screen, marked, so
  // the numbers can still be read against what changed; the board's own
  // "re-run to see the effect" state.
  const [simStale, setSimStale] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState<"simulate" | "save" | undefined>();
  const headingId = useId();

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
  const tenantLabels = useAsync(() => api.labels(), []);
  // Named destination lists (Protect > Destinations), offered by name.
  const destinationLists = useAsync(() => destinationsApi.list(), []);
  // Directory and device groups for "Who it applies to" (GA23).
  const dirGroups = useAsync(() => directoryGroups(), []);
  // Whether this policy's saved version is a draft beside a live one
  // (bundlePending's per-policy state), for the Draft badge and Discard.
  const liveRead = useAsync(
    () => (policyId ? api.bundlePending() : Promise.resolve(undefined)),
    [policyId],
  );
  const liveStatus = policyId ? liveRead.data?.policies[policyId] : undefined;
  const isDraft = liveStatus?.state === "changed" && !!liveStatus.in_bundle;
  const [discardOpen, setDiscardOpen] = useState(false);
  const discard = async () => {
    if (!policyId) return;
    setDiscardOpen(false);
    setBusy("save");
    setError(undefined);
    try {
      const res = await discardPolicyDraft(policyId);
      toast(
        `Draft discarded. v${res.to} is what devices run, and nothing was published.`,
      );
      guard.release();
      onSaved();
    } catch (err) {
      setError(writeErrorText(err, "Could not discard the draft"));
      setBusy(undefined);
    }
  };
  const devGroups = useAsync(() => api.deviceGroups(), []);
  // Rules this one is shadowed by or contradicts (PRD 3.1), as saved.
  const analysis = useAsync(
    () => (policyId ? contextApi.analysis() : Promise.resolve(undefined)),
    [policyId],
  );
  const warnings = policyId
    ? findingsFor(analysis.data?.findings ?? [], policyId)
    : [];
  const tagged = stepProblems(
    state,
    content.data?.distributing.confidence_ceilings,
  );
  const problems = tagged.map((p) => p.message);
  const document = buildDocument(state);
  const kept = state.passthrough.kept;

  const mode: Mode = { verdict: state.verdict, stage };
  const startMode: Mode = { verdict: initial.verdict, stage: initialStage };
  const rung = rungOf(state.verdict, stage);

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
          // The mockup's "last 7 days", and the live version replayed over
          // the same window for "+17 vs v1" (GA21).
          window_days: 7,
          policy_id: policyId,
        }),
      );
      setSimStale(false);
    } catch (err) {
      setError(writeErrorText(err, "Could not simulate"));
    } finally {
      setBusy(undefined);
    }
  };

  // A new policy whose create went through but a later step did not: the
  // next Save finishes that policy instead of creating another.
  const createdId = useRef<string | undefined>(undefined);
  // A failed save is reported at the top of the form, while the person is
  // at the sticky footer's button: bring the message into view when it
  // appears.
  const errorRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (error) errorRef.current?.scrollIntoView?.({ block: "nearest" });
  }, [error]);
  const save = async () => {
    if (!state.name.trim()) {
      setError("Give the policy a name.");
      // The name lives on the last step now.
      setStep("review");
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
            ? policyApi.update(policyId, toInput(state)).then(announceWarnings)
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
      } else if (stage === "enforce") {
        announceWarnings(await policyApi.create(toInput(state)));
      } else {
        // Created switched off, moved to its stage, then switched on (as
        // Device control does): never a moment where it is live in Enforce,
        // and lowering the stage of a live Enforce policy is a step-up the
        // create would trip over. A step that fails leaves it switched off;
        // Save again resumes on the same policy rather than a second one.
        const input = { ...toInput(state), enabled: false };
        let id = createdId.current;
        if (id) {
          await policyApi.update(id, input);
        } else {
          const created = await policyApi.create(input);
          announceWarnings(created);
          id = created.ID;
          createdId.current = id;
        }
        await api.setPolicyStage(id, stage, "new policy");
        if (state.enabled) await policyApi.setEnabled(id, true);
      }
      guard.release();
      onSaved();
    } catch (err) {
      setError(writeErrorText(err, "Could not save"));
      setBusy(undefined);
    }
  };

  // The server's warnings on a save (PRD 3.1): saved anyway, and said.
  function announceWarnings(res: unknown) {
    const found = (res as { warnings?: PolicyFinding[] } | undefined)?.warnings;
    for (const f of found ?? []) toast.warning(f.message);
  }

  const stepIndex = UI_STEPS.indexOf(step);
  const Heading = back ? "h1" : "h2";
  // The form tags problems on its three steps; "who" and "review" carry none
  // of their own (a "where" problem is a channel or destination one).
  const countOn = (s: UiStep) => tagged.filter((p) => p.step === s).length;
  const changed = policyId
    ? canonical(toInput(state)) !== canonical(toInput(initial)) ||
      stage !== initialStage
    : undefined;
  // Unsaved work, for the leave guard: a saved policy that differs from
  // what it opened as, or a new one with anything filled in (E-1).
  const dirty =
    changed ??
    (canonical(toInput(state)) !== canonical(toInput(initial)) ||
      stage !== initialStage);
  const guard = useLeaveGuard(
    dirty,
    state.name.trim() ? `“${state.name.trim()}”` : "this policy",
  );
  const cancel = () => guard.leave(onCancel);
  // Ctrl+S (⌘S on a Mac) saves from anywhere in the editor, as the footer's
  // button does, instead of the browser's "save page".
  const saveRef = useRef(save);
  saveRef.current = save;
  const busyRef = useRef(busy);
  busyRef.current = busy;
  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey) return;
      if (e.key.toLowerCase() !== "s") return;
      e.preventDefault();
      if (busyRef.current === undefined) void saveRef.current();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  const summaries: Record<UiStep, string> = {
    what: whatSummary(state, customs.data ?? []),
    where: whereSummary(state),
    then: thenSummary(rung, state.verdict),
    who: whoSummary(
      state,
      new Map<string, string>([
        ...(dirGroups.data ?? []).map(
          (g) => [g.id, g.name] as [string, string],
        ),
        ...(devGroups.data ?? []).map(
          (g) => [g.ID, g.Name] as [string, string],
        ),
      ]),
    ),
    review: state.enabled
      ? "Enabled · in the next bundle"
      : "Not enabled · left out of bundles",
  };

  const stepContent =
    step === "what" ? (
      <WhatStep
        state={state}
        set={set}
        edit={edit}
        customs={customs.data ?? []}
        tenantLabels={(tenantLabels.data ?? []).map((l) => l.name)}
      />
    ) : step === "where" ? (
      <WhereStep state={state} set={set} lists={destinationLists.data ?? []} />
    ) : step === "then" ? (
      <>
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
        {/* What the people it applies to read on My activity (GA18); a saved
          policy only, since it is stored beside the policy. */}
        {policyId ? (
          <EmployeeExplanationCard policyId={policyId} className={CARD} />
        ) : null}
      </>
    ) : step === "who" ? (
      <>
        <WhoStep
          state={state}
          set={set}
          directory={dirGroups.data ?? []}
          deviceGroups={devGroups.data ?? []}
        />
        <ContextCard state={state} set={set} directory={dirGroups.data ?? []} />
      </>
    ) : (
      <>
        <ReviewStep state={state} set={set} mode={mode} />
        <ScheduleCard state={state} set={set} />
        <PolicyWarnings findings={warnings} />
      </>
    );

  return (
    <section
      aria-labelledby={headingId}
      className="mb-5 flex min-w-0 flex-col gap-4"
    >
      {/* Detail header (policy-editor.md §4.1): title, status, meta. */}
      <header className="flex min-w-0 flex-col gap-1">
        {back ? (
          <Link
            to={back.to}
            onClick={(e) => {
              e.preventDefault();
              if (busy === undefined) guard.leave(back.onBack);
            }}
            className="mb-1 inline-flex w-fit items-center gap-1.5 text-[13px] font-medium text-muted-foreground no-underline hover:text-link focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring"
            title="Leaves the editor without saving, as Cancel does."
          >
            <ArrowLeft aria-hidden="true" className="size-3.5" />
            {back.label}
          </Link>
        ) : (
          <p className="m-0 text-[13px] text-muted-foreground">
            {policyId ? "Edit policy" : "New policy"}
          </p>
        )}
        <Heading
          id={headingId}
          data-crumb-child={
            back
              ? state.name.trim() ||
                (policyId ? "Untitled policy" : "New policy")
              : undefined
          }
          className="m-0 flex min-w-0 flex-wrap items-center gap-2.5 text-[24px] leading-normal font-semibold tracking-[-0.02em] text-foreground"
        >
          <span className="min-w-0 break-words">
            {state.name.trim() || (policyId ? "Untitled policy" : "New policy")}
          </span>
          {isDraft ? (
            <StatusChip
              tone="info"
              title={`Version ${version ?? "?"} is saved but not published; devices run version ${liveStatus?.in_bundle}.`}
            >
              Draft{version ? ` v${version}` : ""}
            </StatusChip>
          ) : liveStatus?.state === "unpublished" ? (
            <StatusChip
              tone="neutral"
              title="The live bundle does not carry this policy, so no device runs it until you publish."
            >
              Not in live bundle
            </StatusChip>
          ) : null}
          {policyId ? (
            changed ? (
              <StatusChip tone="info">Unsaved changes</StatusChip>
            ) : liveStatus?.state === "live" ? (
              // "Saved" on a live, unchanged policy undersold it: what is
              // saved is exactly what the live bundle carries.
              <StatusChip
                tone="neutral"
                title="Nothing is unsaved, and the live bundle carries this policy exactly as saved."
              >
                Matches what devices run
              </StatusChip>
            ) : (
              <StatusChip
                tone="neutral"
                title="Nothing is unsaved. Saved changes reach devices only when a bundle is published."
              >
                Saved
              </StatusChip>
            )
          ) : (
            <StatusChip tone="neutral">Not saved yet</StatusChip>
          )}
          <StatusChip variant="tint" tone="neutral">
            {RUNG_INFO[rung].label}
          </StatusChip>
        </Heading>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="m-0 text-sm text-foreground-secondary">
            {isDraft
              ? `v${liveStatus?.in_bundle} is live. Nothing in this draft reaches a device until you publish it.`
              : policyId
                ? "Saving a changed rule writes a new version of it. Nothing reaches a device until a bundle is published."
                : "Nothing is saved until you create the policy, and nothing reaches a device until a bundle is published."}
          </p>
          {isDraft ? (
            <InfoTooltip
              text={`Deletes this draft. v${liveStatus?.in_bundle} stays live and unchanged; nothing is published.`}
            >
              <Button
                type="button"
                variant="destructive-outline"
                size="sm"
                onClick={() => setDiscardOpen(true)}
                disabled={busy !== undefined}
              >
                Discard draft
              </Button>
            </InfoTooltip>
          ) : null}
        </div>
        <AlertDialog open={discardOpen} onOpenChange={setDiscardOpen}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>
                Discard draft{version ? ` v${version}` : ""}?
              </AlertDialogTitle>
              <AlertDialogDescription>
                v{liveStatus?.in_bundle} stays live and unchanged. The policy
                goes back to v{liveStatus?.in_bundle}&apos;s rule, name,
                severity and order; the draft is kept in the version history,
                marked discarded. Nothing is published, and the on/off switch
                and stage stay as they are.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Keep the draft</AlertDialogCancel>
              <AlertDialogAction
                className={buttonVariants({ variant: "destructive" })}
                onClick={() => void discard()}
              >
                Discard draft
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </header>
      {v2Enabled() && policyId ? (
        <WhereItStands
          policyId={policyId}
          name={state.name}
          severity={state.severity}
          document={document}
          stage={stage}
          enabled={state.enabled}
          canChange={busy === undefined}
          onMoved={(next) => setStage(next)}
          compact
        />
      ) : null}

      {error ? (
        <div ref={errorRef} role="alert">
          <Notice>{error}</Notice>
        </div>
      ) : null}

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

      {/* The stepper card: free to move between, problems marked. */}
      <div
        role="tablist"
        aria-label="Policy editor steps"
        className="grid grid-cols-5 overflow-hidden rounded-lg border border-border bg-card shadow-sm"
      >
        {UI_STEPS.map((s, i) => {
          const on = s === step;
          const n = countOn(s);
          // A step behind the current one with nothing to fix reads as done
          // (the mockup's tick); one with a problem keeps its number and dot.
          const done = i < stepIndex && n === 0;
          return (
            <button
              key={s}
              type="button"
              role="tab"
              aria-selected={on}
              aria-label={`${i + 1}. ${UI_STEP_LABELS[s]}${n > 0 ? `, ${n} to fix` : done ? ", done" : ""}`}
              onClick={() => setStep(s)}
              className={cn(
                "relative flex min-w-0 items-center justify-center gap-2.5 px-2 py-3 text-left outline-none transition-colors focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring min-[1440px]:items-start min-[1440px]:justify-start min-[1440px]:px-4 min-[1440px]:py-3.5 lg:justify-start lg:px-3",
                i > 0 && "border-l border-border",
                on
                  ? "bg-[color-mix(in_srgb,var(--primary)_10%,var(--card))] after:absolute after:inset-x-0 after:bottom-0 after:h-[3px] after:bg-primary"
                  : "hover:bg-muted/45",
              )}
            >
              <span
                aria-hidden="true"
                className={cn(
                  "relative grid size-[26px] shrink-0 place-items-center rounded-full text-xs font-semibold tabular-nums",
                  on
                    ? "border-2 border-primary bg-card text-link"
                    : done
                      ? "border border-primary bg-primary text-primary-foreground"
                      : "border border-input bg-card text-foreground-secondary",
                )}
              >
                {done ? <Check className="size-3.5" strokeWidth={3} /> : i + 1}
                {n > 0 ? (
                  <span className="absolute -right-0.5 -top-0.5 size-2 rounded-full bg-tone-danger-dot ring-2 ring-card" />
                ) : null}
              </span>
              <span aria-hidden="true" className="hidden min-w-0 lg:block">
                <span
                  className={cn(
                    "block truncate text-[13.5px] font-semibold",
                    on ? "text-link" : "text-foreground",
                  )}
                >
                  {UI_STEP_LABELS[s]}
                </span>
                <span
                  className={cn(
                    "hidden truncate text-xs min-[1440px]:block",
                    n > 0 ? "text-tone-danger-fg" : "text-foreground-secondary",
                  )}
                >
                  {n > 0 ? `${n} to fix` : summaries[s]}
                </span>
              </span>
            </button>
          );
        })}
      </div>
      {/* Below 1024 the stepper is numbers only; the current step's name
          is said once here instead. */}
      <p className="m-0 -mt-2 text-[13px] font-semibold text-link lg:hidden">
        Step {stepIndex + 1} of {UI_STEPS.length}: {UI_STEP_LABELS[step]}
      </p>

      <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_340px] min-[1440px]:grid-cols-[minmax(0,1fr)_380px]">
        <div className="flex min-w-0 flex-col gap-4">
          {stepContent}

          {problems.length > 0 ? (
            <Notice tone="warning">
              <ul className="m-0 flex list-none flex-col gap-1 p-0">
                {tagged.map((p) => (
                  <li key={p.message}>
                    {p.step !== step ? (
                      <Button
                        type="button"
                        variant="link"
                        className="h-auto p-0 text-[13px]"
                        onClick={() => setStep(p.step)}
                      >
                        {UI_STEP_LABELS[p.step]}:
                      </Button>
                    ) : null}{" "}
                    {p.message}
                  </li>
                ))}
              </ul>
            </Notice>
          ) : null}
        </div>

        <aside
          aria-label="Policy summary and simulation"
          className="flex min-w-0 flex-col gap-4"
        >
          <section className={CARD} aria-labelledby={`${headingId}-sum`}>
            <h3
              id={`${headingId}-sum`}
              className="m-0 flex items-center gap-2 text-[15px] font-semibold"
            >
              <FileText aria-hidden="true" className="size-4 text-primary" />
              Policy summary
            </h3>
            <dl className="m-0 mt-3 border-t border-border">
              {(
                [
                  ["what", Fingerprint, "What data"],
                  ["where", Route, "Where"],
                  ["then", Hand, "What happens"],
                  ["who", Users, "Who"],
                  ["review", NotebookPen, "Bundle"],
                ] as const
              ).map(([s, Icon, label]) => (
                <div
                  key={s}
                  className="grid grid-cols-[22px_92px_minmax(0,1fr)] items-baseline gap-2 border-b border-border py-2 text-[13px]"
                >
                  <Icon
                    aria-hidden="true"
                    className={cn(
                      "relative top-0.5 size-[15px]",
                      s === step ? "text-primary" : "text-foreground-secondary",
                    )}
                  />
                  <dt className="text-foreground-secondary">{label}</dt>
                  <dd
                    className={cn(
                      "m-0 min-w-0 break-words",
                      s === step
                        ? "font-medium text-foreground"
                        : "text-foreground-secondary",
                    )}
                  >
                    {summaries[s]}
                  </dd>
                </div>
              ))}
            </dl>
          </section>

          <section className={CARD} aria-labelledby={`${headingId}-sim`}>
            <div className="flex items-center gap-2">
              <h3
                id={`${headingId}-sim`}
                className="m-0 flex-1 text-[15px] font-semibold"
              >
                Simulate on last 7 days
              </h3>
              <Button
                type="button"
                size="sm"
                intent={simulation ? "refresh" : "approve"}
                onClick={simulate}
                disabled={busy !== undefined}
              >
                {simulation ? (
                  <RefreshCw aria-hidden="true" />
                ) : (
                  <Play aria-hidden="true" />
                )}
                {busy === "simulate"
                  ? "Simulating…"
                  : simulation
                    ? "Re-run"
                    : "Run"}
              </Button>
            </div>
            <div className="mt-3 flex flex-col gap-3">
              {!simulation ? (
                <p className={NOTE}>
                  Runs this draft against the detections devices reported in the
                  last 7 days. Files aren&apos;t scanned again, and nothing
                  changes on any endpoint.
                </p>
              ) : null}
              {simulation && simStale ? (
                <Notice tone="warning">
                  The rule changed since the last run. Re-run to see the effect.
                </Notice>
              ) : null}
              {simulation ? <SimulationBreakdown result={simulation} /> : null}
              {simulation ? <SimulationReport result={simulation} /> : null}
            </div>
          </section>

          <details className={cn(CARD, "group p-0")} open>
            <summary className="flex cursor-pointer list-none items-center gap-2 rounded-lg px-5 py-4 text-[15px] font-semibold hover:bg-muted/30 [&::-webkit-details-marker]:hidden">
              <FileCode2 aria-hidden="true" className="size-4 text-primary" />
              <span className="flex-1">Generated rule (advanced)</span>
              <ChevronRight
                aria-hidden="true"
                className="size-4 text-foreground-secondary transition-transform group-open:rotate-90"
              />
            </summary>
            <div className="flex flex-col gap-2 border-t border-border px-5 pb-5 pt-3">
              <pre className="m-0 max-h-[420px] overflow-auto rounded-[10px] border border-border bg-muted/40 p-3 font-mono text-xs leading-relaxed text-foreground">
                {JSON.stringify(document, null, 2)}
              </pre>
              <p className={NOTE}>
                The document the server stores. To edit it as JSON, export the
                policies from the Policies page, change the file and import it.
              </p>
            </div>
          </details>
        </aside>
      </div>

      {/* The footer bar (policy-editor.md §4.5), pinned to the bottom of the
          panel while the editor is on screen. */}
      <div className="sticky bottom-0 z-10 flex flex-wrap items-center gap-2 rounded-lg border max-[899.98px]:bottom-[calc(57px+env(safe-area-inset-bottom))] border-border bg-[color-mix(in_srgb,var(--background)_90%,transparent)] px-4 py-3 shadow-sm backdrop-blur-md">
        <span className="mr-auto inline-flex min-w-0 items-center gap-1.5 text-[13px] text-foreground-secondary">
          {changed ? (
            <span
              aria-hidden="true"
              className="size-2 shrink-0 rounded-full bg-tone-warning-dot"
            />
          ) : null}
          {policyId
            ? changed
              ? "Unsaved changes"
              : "No changes yet"
            : "Not saved yet"}
          <span aria-hidden="true">·</span>
          <span>
            Step {stepIndex + 1} of {UI_STEPS.length}
          </span>
        </span>
        <Button
          type="button"
          variant="ghost"
          onClick={cancel}
          disabled={busy !== undefined}
        >
          Cancel
        </Button>
        {stepIndex > 0 ? (
          <Button
            type="button"
            variant="ghost"
            className="text-foreground-secondary"
            onClick={() => setStep(UI_STEPS[stepIndex - 1]!)}
            disabled={busy !== undefined}
          >
            <ArrowLeft aria-hidden="true" />
            Back
          </Button>
        ) : null}
        {stepIndex < UI_STEPS.length - 1 ? (
          <Button
            type="button"
            intent="neutral"
            onClick={() => setStep(UI_STEPS[stepIndex + 1]!)}
            disabled={busy !== undefined}
          >
            Next: {UI_STEP_LABELS[UI_STEPS[stepIndex + 1]!]}
            <ArrowRight aria-hidden="true" />
          </Button>
        ) : null}
        <InfoTooltip text="Saves the policy; Ctrl+S (⌘S on a Mac) does the same from any step. Nothing reaches a device until a bundle is published.">
          <Button
            type="button"
            onClick={save}
            disabled={busy !== undefined}
            aria-keyshortcuts="Control+S Meta+S"
          >
            {busy === "save"
              ? "Saving…"
              : policyId
                ? "Save changes"
                : `Create policy in ${
                    v2Enabled() && rungOf(state.verdict, stage) === "simulate"
                      ? STATE_INFO.monitoring.label
                      : RUNG_INFO[rungOf(state.verdict, stage)].label
                  }`}
          </Button>
        </InfoTooltip>
      </div>
      {guard.element}
    </section>
  );
}

const STAGE_RANK: Record<PolicyStage, number> = {
  simulate: 0,
  notify: 1,
  enforce: 2,
};

/* --- Step 1: What data ------------------------------------------------------ */

function WhatStep({
  state,
  set,
  edit,
  customs,
  tenantLabels,
}: {
  state: EditorState;
  set: SetField;
  edit: Edit;
  customs: readonly { id: string; name: string }[];
  tenantLabels: readonly string[];
}) {
  // Sections most rules never need start folded, unless the loaded rule
  // uses them: a clause somebody wrote must not be hidden on reopen.
  const moreInUse = Boolean(
    state.label ||
    state.dataset ||
    state.fingerprint ||
    state.sourceDomains.length > 0 ||
    state.trueTypes.length > 0 ||
    state.disguisedOnly,
  );
  const [showMore, setShowMore] = useState(moreInUse);
  const setDetector = (i: number, patch: Partial<DetectorRow>) => {
    edit((s) => ({
      ...s,
      detectors: s.detectors.map((r, j) => (j === i ? { ...r, ...patch } : r)),
    }));
  };

  return (
    <StepCard
      eyebrow="Step 1 of 5"
      title="What data — all of these hold"
      sub="Leave this step empty to match on where the data goes alone."
    >
      <div className={FIELD}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label className={LABEL}>Detectors</label>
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
            key={i}
            role="group"
            aria-label={`Detector ${i + 1}`}
            className="rounded-[10px] border border-border bg-muted/30 p-3"
          >
            <div className="grid items-end gap-3 sm:grid-cols-[minmax(0,1fr)_auto]">
              <div className={FIELD}>
                <label htmlFor={`pdetector-${i}`} className={LABEL}>
                  Detector
                </label>
                <Select
                  value={row.detector}
                  onValueChange={(v) => setDetector(i, { detector: v })}
                >
                  <SelectTrigger id={`pdetector-${i}`} className="w-full">
                    <SelectValue placeholder="choose…" />
                  </SelectTrigger>
                  <SelectContent>
                    {DETECTORS.map((d) => (
                      <SelectItem key={d} value={d}>
                        {detectorLabel(d)}
                      </SelectItem>
                    ))}
                    {customs.map((c) => (
                      <SelectItem key={c.id} value={c.id}>
                        {c.name} (custom)
                      </SelectItem>
                    ))}
                    {row.detector &&
                    !(DETECTORS as readonly string[]).includes(row.detector) &&
                    !customs.some((c) => c.id === row.detector) ? (
                      <SelectItem value={row.detector}>
                        {row.detector}
                      </SelectItem>
                    ) : null}
                  </SelectContent>
                </Select>
              </div>
              <Button
                type="button"
                variant="outline"
                size="icon"
                intent="danger"
                aria-label={`Remove detector ${i + 1}`}
                onClick={() =>
                  set(
                    "detectors",
                    state.detectors.filter((_, j) => j !== i),
                  )
                }
              >
                <X aria-hidden="true" />
              </Button>
            </div>
            <details
              className="mt-2"
              open={row.minCount > 1 || row.minConfidence > 0}
            >
              <summary className="cursor-pointer text-[12px] font-medium text-foreground-secondary hover:text-foreground">
                Fine-tune: minimum matches and confidence
              </summary>
              <div className="mt-2 grid gap-3 sm:grid-cols-2">
                <div className={FIELD}>
                  <label htmlFor={`pcount-${i}`} className={LABEL}>
                    Minimum matches
                  </label>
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
                <div className={FIELD}>
                  <label htmlFor={`pconf-${i}`} className={LABEL}>
                    Minimum confidence (0 to 1)
                  </label>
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
              </div>
            </details>
          </div>
        ))}

        <div>
          <Button
            type="button"
            size="sm"
            intent="approve"
            onClick={() =>
              set("detectors", [...state.detectors, emptyDetectorRow()])
            }
          >
            <Plus aria-hidden="true" />
            Add detector
          </Button>
        </div>
        <p className={NOTE}>
          {state.detectors.length === 0
            ? "No detector: matches whatever the other conditions select, regardless of content."
            : state.detectors.length === 1
              ? "Minimum matches 0 means the evaluator's default of 1. Minimum confidence runs from 0 to 1; 0 keeps the detector's own threshold."
              : state.detectorMode === "all"
                ? "Every detector listed must hit, each at its own minimum."
                : "Any one detector hitting at its minimum is enough."}
        </p>
      </div>

      <MoreDetails
        open={showMore}
        onToggle={setShowMore}
        summary={
          <>
            More conditions
            <span className="font-normal text-foreground-secondary">
              {moreInUse
                ? " · in use"
                : " · label, exact match, download source, file type"}
            </span>
          </>
        }
      >
        <div className={GRID}>
          <div className={FIELD}>
            <label htmlFor="plabel" className={LABEL}>
              Classification label
            </label>
            <Select
              value={state.label || "__any__"}
              onValueChange={(v) => set("label", v === "__any__" ? "" : v)}
            >
              <SelectTrigger id="plabel" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {policyLabelOptions(tenantLabels, state.label).map((l) => (
                  <SelectItem key={l || "__any__"} value={l || "__any__"}>
                    {l || "any"}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <p className={NOTE}>
              A label this workspace defined matches by its name. Automatic
              classification still uses the built-in labels.
            </p>
          </div>
        </div>

        <h3 className="m-0 text-[13px] font-semibold">Exact match</h3>
        <div className={GRID}>
          <div className={FIELD}>
            <label htmlFor="pdataset" className={LABEL}>
              Dataset
            </label>
            <Input
              id="pdataset"
              value={state.dataset}
              placeholder="customers"
              onChange={(e) => set("dataset", e.target.value)}
            />
          </div>
          <div className={FIELD}>
            <label htmlFor="pminrecords" className={LABEL}>
              Minimum records
            </label>
            <Input
              id="pminrecords"
              type="number"
              min={0}
              value={state.minRecords}
              disabled={!state.dataset}
              onChange={(e) => set("minRecords", Number(e.target.value))}
            />
          </div>
          <div className={FIELD}>
            <label htmlFor="pminfields" className={LABEL}>
              Fields per record
            </label>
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
        <p className={NOTE}>
          Matches when at least this many of the named dataset's records appear
          (0 means 1), each needing this many indexed values on one line (0
          means 2).
        </p>
        <div className={GRID}>
          <div className={FIELD}>
            <label htmlFor="pfingerprint" className={LABEL}>
              Document fingerprint
            </label>
            <Input
              id="pfingerprint"
              value={state.fingerprint}
              placeholder="board-minutes-2026"
              onChange={(e) => set("fingerprint", e.target.value)}
            />
          </div>
          <div className={FIELD}>
            <label htmlFor="pminsim" className={LABEL}>
              Minimum similarity (0 to 1)
            </label>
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
        <p className={NOTE}>
          The fraction of the reference document that must be present (0 means
          0.5). A name the bundle does not carry matches nothing.
        </p>
        <ListInput
          id="psource"
          label="Only files downloaded from (optional)"
          values={state.sourceDomains}
          onChange={(v) => set("sourceDomains", v)}
          placeholder="crm.example.com, *.sharepoint.com"
          hint="Matched against where Windows and macOS record a file was downloaded from. Linux records no source, so there this never matches."
        />
        <FileTypeControl state={state} set={set} />
      </MoreDetails>
    </StepCard>
  );
}

/**
 * What a file really is (PRD 37): the type the endpoint reads from its bytes,
 * whatever it is called, and "only files whose name hides that type". The
 * second is the renamed spreadsheet -- customers.xlsx sent as holiday.jpg.
 */
export function FileTypeControl({
  state,
  set,
}: {
  state: EditorState;
  set: SetField;
}) {
  return (
    <div className={FIELD}>
      <span id="ptruetype-label" className={LABEL}>
        Real file type (optional)
      </span>
      <div
        className="flex flex-wrap gap-1.5"
        role="group"
        aria-labelledby="ptruetype-label"
      >
        {TRUE_TYPES.map((t) => (
          <button
            key={t}
            type="button"
            className={filterChipClass}
            aria-pressed={state.trueTypes.includes(t)}
            title={t}
            onClick={() => set("trueTypes", toggle(state.trueTypes, t))}
          >
            {TRUE_TYPE_LABELS[t] ?? t}
          </button>
        ))}
      </div>
      <label className="mt-2 flex items-start gap-2 text-[13px]">
        <input
          type="checkbox"
          checked={state.disguisedOnly}
          onChange={(e) => set("disguisedOnly", e.target.checked)}
        />
        <span>
          Only disguised files: the name says one type and the content is
          another
        </span>
      </label>
      <p className={NOTE}>
        {state.trueTypes.length === 0 && !state.disguisedOnly
          ? "Leave empty to match every file. The type is read from the file's first bytes on the device, so renaming a file does not change it."
          : "Read from the file's first bytes on the device. A file whose type cannot be told matches neither choice, and devices on an agent that predates file types do not match it at all."}
      </p>
    </div>
  );
}

/* --- Step 2: Where it goes -------------------------------------------------- */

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
  const destInUse = Boolean(
    state.destinationAccount ||
    state.destinationDomains.length ||
    state.destinationGroups.length ||
    state.destinationKinds.length ||
    state.serials.length ||
    state.usbPids.length ||
    state.usbVids.length,
  );
  const [showDest, setShowDest] = useState(destInUse);
  const [showCustomOperations, setShowCustomOperations] = useState(
    state.operations.length > 0 &&
      !sameOperations(state.operations, READ_OPERATIONS) &&
      !sameOperations(state.operations, WRITE_OPERATIONS),
  );

  return (
    <>
      <StepCard
        eyebrow="Step 2 of 5"
        title="Where it goes"
        sub="Leave a group empty to match everything."
      >
        <div className={FIELD}>
          <label className={LABEL}>Channels</label>
          <div className="flex flex-wrap gap-1.5">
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
          <p className={NOTE}>
            What each channel can do on Windows, macOS and Linux is shown on the
            What happens step, for the verdict you pick.
          </p>
        </div>

        <div className={FIELD}>
          <label className={LABEL}>Operations</label>
          <div
            className="flex flex-wrap gap-1.5"
            role="group"
            aria-label="Operation preset"
          >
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
              <Eye aria-hidden="true" />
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
              <PencilLine aria-hidden="true" />
              Writes only
            </button>
            <button
              type="button"
              className={filterChipClass}
              aria-pressed={showCustomOperations}
              onClick={() => setShowCustomOperations((v) => !v)}
            >
              <SlidersHorizontal aria-hidden="true" />
              Custom&hellip;
            </button>
          </div>

          {showCustomOperations ? (
            <div
              className="flex flex-wrap gap-1.5 rounded-[10px] border border-border bg-muted/30 p-2.5"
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

          <p className={NOTE}>
            {state.operations.length === 0
              ? "Matches every operation on the selected channel(s) — read, write, print, and so on. A read-only device policy needs “Reads only” named explicitly here, and a matching “Writes only” rule for what to do about the rest."
              : `Matches only: ${state.operations
                  .map((o) => OPERATION_LABELS[o] ?? o)
                  .join(", ")}.`}
          </p>
        </div>
      </StepCard>

      <MoreDetails
        open={showDest}
        onToggle={setShowDest}
        summary={
          <>
            Destination
            <span className="font-normal text-foreground-secondary">
              {destInUse
                ? " · in use"
                : " · account, domains, kinds, USB devices"}
            </span>
          </>
        }
      >
        <div className={FIELD}>
          <span className={LABEL}>Whose account</span>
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
          <p className={NOTE}>
            Read by the browser extension from the signed-in account on Gmail,
            Google Drive, OneDrive and SharePoint (Outlook for work only
            sometimes). Where it cannot tell, the rule does not match. Company
            domains are set under Settings.
          </p>
        </div>
        <div className={FIELD}>
          <Segmented
            label="Destination mode"
            value={state.destinationMode}
            onChange={(v) => set("destinationMode", v)}
            options={[
              { value: "deny", label: "Only these destinations" },
              { value: "allow", label: "Any destination except these" },
            ]}
          />
          <p className={NOTE}>
            {state.destinationMode === "deny"
              ? "A denylist: the rule fires when the data is going to one of these."
              : "An allowlist: the rule fires when the data is going anywhere but these trusted destinations."}{" "}
            Leave everything below empty to not consider the destination.
          </p>
        </div>
        <div className={FIELD}>
          <label className={LABEL}>Kinds</label>
          <div className="flex flex-wrap gap-1.5">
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
        <div className={FIELD}>
          <label className={LABEL}>Destination lists</label>
          {lists.length === 0 && state.destinationGroups.length === 0 ? (
            <p className={NOTE}>
              No lists yet. Lists like "GenAI services" or "Personal webmail"
              are kept on{" "}
              <Link to="/destinations" className="text-link hover:underline">
                Destinations
              </Link>{" "}
              and stay current in every policy that names them.
            </p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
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
        <div className="grid gap-4 sm:grid-cols-2">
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
      </MoreDetails>
    </>
  );
}

/* --- Step 4: Who it applies to --------------------------------------------- */

function GroupChecks({
  legend,
  groups,
  selected,
  onChange,
  empty,
  hint,
  warnings,
}: {
  legend: string;
  groups: { id: string; name: string; detail?: string }[];
  selected: string[];
  onChange: (ids: string[]) => void;
  empty: string;
  hint?: string;
  /** Per selected group, a sentence about who the rule cannot reach yet,
   *  shown as a wrapping notice under the chips rather than inside one. */
  warnings?: (id: string) => string | undefined;
}) {
  const known = new Set(groups.map((g) => g.id));
  const missing = selected.filter((id) => !known.has(id));
  return (
    <div className={FIELD}>
      <span className={LABEL}>{legend}</span>
      {groups.length === 0 && missing.length === 0 ? (
        <p className={NOTE}>{empty}</p>
      ) : (
        <div
          className="flex flex-wrap gap-1.5"
          role="group"
          aria-label={legend}
        >
          {groups.map((g) => {
            const on = selected.includes(g.id);
            return (
              <button
                key={g.id}
                type="button"
                aria-pressed={on}
                title={g.detail}
                onClick={() =>
                  onChange(
                    on
                      ? selected.filter((x) => x !== g.id)
                      : [...selected, g.id],
                  )
                }
                className={filterChipClass}
              >
                {on ? <Check aria-hidden="true" className="size-3.5" /> : null}
                {g.name}
                {g.detail ? (
                  <span className="text-[11px] text-muted-foreground">
                    {g.detail}
                  </span>
                ) : null}
              </button>
            );
          })}
          {missing.map((id) => (
            <button
              key={id}
              type="button"
              aria-pressed
              onClick={() => onChange(selected.filter((x) => x !== id))}
              className={filterChipClass}
              title="This group no longer exists, so it matches no one. Click to remove it."
            >
              Removed group
              <X aria-hidden="true" className="size-3.5" />
            </button>
          ))}
        </div>
      )}
      {warnings
        ? selected
            .map((id) => warnings(id))
            .filter((w): w is string => !!w)
            .map((w) => (
              <p
                key={w}
                role="note"
                className="m-0 rounded-md border border-tone-warning-dot/40 bg-card px-3 py-2 text-[12.5px] leading-[1.5] break-words whitespace-normal text-foreground-secondary"
              >
                {w}
              </p>
            ))
        : null}
      {hint ? <p className={NOTE}>{hint}</p> : null}
    </div>
  );
}

/** How a device's signed-in user is matched to the people in a group:
 *  the server's rule (policy.IdentityMatches), in words. */
const IDENTITY_HINT =
  "The people in these groups. A device matches someone by their address, or by CORP\\priya.n when the Windows domain CORP is mapped to their verified email domain (Settings › Email domains). A bare sign-in name (priya.n), a local account (LAPTOP-7\\priya.n) or an unmapped domain is not them.";

function WhoStep({
  state,
  set,
  directory,
  deviceGroups,
}: {
  state: EditorState;
  set: SetField;
  directory: DirectoryGroup[];
  deviceGroups: DeviceGroup[];
}) {
  const groupDetail = directoryGroupDetail;
  const moreWhoInUse = Boolean(
    state.users.length ||
    state.deviceIds.length ||
    state.deviceOS.length ||
    state.processes.length ||
    state.agentProcess,
  );
  const [showMoreWho, setShowMoreWho] = useState(moreWhoInUse);
  return (
    <>
      <StepCard
        eyebrow="Step 4 of 5"
        title="Who it applies to"
        sub="Leave these empty to apply to everyone on the devices the policy is published to. Groups are read when a bundle is published: someone who joins a group is covered from the next publish."
      >
        <GroupChecks
          legend="Directory groups"
          groups={directory.map((g) => ({
            id: g.id,
            name: g.name,
            detail: groupDetail(g),
          }))}
          selected={state.directoryGroups}
          onChange={(v) => set("directoryGroups", v)}
          empty="No directory groups yet. They come from your identity provider over SCIM (Settings › Identity)."
          hint={IDENTITY_HINT}
          warnings={(id) => {
            const g = directory.find((x) => x.id === id);
            return g ? directoryGroupWarning(g) : undefined;
          }}
        />
        <GroupChecks
          legend="Device groups"
          groups={deviceGroups.map((g) => ({ id: g.ID, name: g.Name }))}
          selected={state.deviceGroups}
          onChange={(v) => set("deviceGroups", v)}
          empty="No device groups yet. Create them on the Devices page."
          hint="The devices in these groups when the bundle is published."
        />
        <MoreDetails
          open={showMoreWho}
          onToggle={setShowMoreWho}
          summary={
            <>
              More targeting
              <span className="font-normal text-foreground-secondary">
                {moreWhoInUse
                  ? " · in use"
                  : " · people, device ids, operating system, applications"}
              </span>
            </>
          }
        >
          <div className="grid gap-4 sm:grid-cols-2">
            <ListInput
              id="pusers"
              label="Users"
              values={state.users}
              onChange={(v) => set("users", v)}
              placeholder="priya.n@acme.in"
              hint="An address also matches CORP\priya.n when the Windows domain CORP is mapped to its verified email domain (Settings › Email domains). A bare sign-in name (priya.n) never matches an address."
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
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={state.agentProcess}
                onChange={(e) => set("agentProcess", e.target.checked)}
              />
              Only a process on the MCP list. The tool-call arguments are not
              read.
            </label>
          </div>
          <p className={NOTE}>
            Departments are not offered: the directory gives no department per
            person, so a rule on one could never match. Use a directory group.
          </p>
        </MoreDetails>
      </StepCard>

      <StepCard
        title="Excluded people"
        sub="This policy never matches them. Other policies still apply to them."
      >
        <GroupChecks
          legend="Excluded directory groups"
          groups={directory.map((g) => ({
            id: g.id,
            name: g.name,
            detail: groupDetail(g),
          }))}
          selected={state.excludedGroups}
          onChange={(v) => set("excludedGroups", v)}
          empty="No directory groups to exclude."
          warnings={(id) => {
            const g = directory.find((x) => x.id === id);
            return g ? directoryGroupWarning(g, true) : undefined;
          }}
        />
        <ListInput
          id="pexcluded"
          label="Excluded people"
          values={state.excludedUsers}
          onChange={(v) => set("excludedUsers", v)}
          placeholder="audit.lead@acme.in"
        />
      </StepCard>
    </>
  );
}

/* --- Step 5: Review & save ------------------------------------------------- */

function ReviewStep({
  state,
  set,
  mode,
}: {
  state: EditorState;
  set: SetField;
  mode: Mode;
}) {
  const blocking = state.verdict === "block" || state.verdict === "quarantine";
  const [showOrder, setShowOrder] = useState(state.evalOrder !== 100);
  return (
    <>
      <StepCard
        eyebrow="Step 5 of 5"
        title="Name and order"
        sub="When several policies match, the strictest verdict wins; order only breaks a tie. An allow rule cannot override a stricter one; use an exception on that policy instead."
      >
        <div className={FIELD}>
          <label htmlFor="pname" className={LABEL}>
            Name
          </label>
          <Input
            id="pname"
            value={state.name}
            onChange={(e) => set("name", e.target.value)}
            placeholder="Block Aadhaar to removable media"
          />
        </div>
        <div className={FIELD}>
          <label htmlFor="pdescription" className={LABEL}>
            Description (optional)
          </label>
          <Input
            id="pdescription"
            value={state.description}
            maxLength={300}
            onChange={(e) => set("description", e.target.value)}
            placeholder="Copies of files with Aadhaar numbers to USB drives"
          />
          <p className={NOTE}>
            One plain line shown under the name on the Policies list. It never
            reaches a device.
          </p>
        </div>
        <div className="grid gap-4 sm:grid-cols-[auto_minmax(0,10rem)]">
          <div className={FIELD}>
            <label id="pseverity-label" className={LABEL}>
              Severity
            </label>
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
        </div>
        <MoreDetails
          open={showOrder}
          onToggle={setShowOrder}
          summary={
            <>
              Evaluation order
              <span className="font-normal text-foreground-secondary">
                {state.evalOrder !== 100
                  ? ` · ${state.evalOrder}`
                  : " · only breaks a tie between equal verdicts"}
              </span>
            </>
          }
        >
          <div className={FIELD}>
            <label htmlFor="porder" className={LABEL}>
              Evaluation order
            </label>
            <Input
              id="porder"
              type="number"
              min={1}
              value={state.evalOrder}
              onChange={(e) => set("evalOrder", Number(e.target.value))}
            />
          </div>
        </MoreDetails>
      </StepCard>

      <StepCard title="Bundle">
        <label className="flex items-start gap-2.5 text-sm">
          <input
            type="checkbox"
            className={CHECK}
            checked={state.enabled}
            onChange={(e) => set("enabled", e.target.checked)}
          />
          <span>Enabled — included in the next published bundle</span>
        </label>

        {blocking && state.enabled && mode.stage === "enforce" ? (
          <Notice tone="warning">
            Block or quarantine on an enabled policy will stop people working
            once it is published. Simulate it first.
          </Notice>
        ) : null}
      </StepCard>
    </>
  );
}

/* --- Message languages (gaps-p5 GA24) --------------------------------------- */

/** The languages offered for a translated message, by tag, in their own
 *  script: Hindi first, as the mockup's English | हिन्दी. */
const MESSAGE_LANGUAGES: { tag: string; name: string; native: string }[] = [
  { tag: "hi", name: "Hindi", native: "हिन्दी" },
  { tag: "bn", name: "Bengali", native: "বাংলা" },
  { tag: "mr", name: "Marathi", native: "मराठी" },
  { tag: "ta", name: "Tamil", native: "தமிழ்" },
  { tag: "te", name: "Telugu", native: "తెలుగు" },
  { tag: "gu", name: "Gujarati", native: "ગુજરાતી" },
  { tag: "kn", name: "Kannada", native: "ಕನ್ನಡ" },
  { tag: "ml", name: "Malayalam", native: "മലയാളം" },
];

function languageName(tag: string): string {
  return MESSAGE_LANGUAGES.find((l) => l.tag === tag)?.name ?? tag;
}

/** English | हिन्दी, plus any other language the policy already carries or
 *  the author adds. */
function MessageLanguages({
  value,
  onChange,
  translations,
}: {
  value: string;
  onChange: (tag: string) => void;
  translations: Record<string, string>;
}) {
  const shown = new Set(["en", "hi", ...Object.keys(translations)]);
  if (value !== "en") shown.add(value);
  const extra = MESSAGE_LANGUAGES.filter((l) => !shown.has(l.tag));
  return (
    <span className="flex flex-wrap items-center gap-2">
      <Hint text="Employees see the message in the language their browser uses, when you have written it in that language.">
        <span
          role="radiogroup"
          aria-label="Message language"
          className="inline-flex overflow-hidden rounded-md border border-input text-[13px]"
        >
          {[...shown].map((tag) => {
            const on = tag === value;
            const label =
              tag === "en"
                ? "English"
                : (MESSAGE_LANGUAGES.find((l) => l.tag === tag)?.native ?? tag);
            return (
              <button
                key={tag}
                type="button"
                role="radio"
                aria-checked={on}
                lang={tag === "en" ? undefined : tag}
                onClick={() => onChange(tag)}
                className={cn(
                  "px-2.5 py-1 font-medium",
                  on
                    ? "bg-primary text-primary-foreground"
                    : "bg-card text-foreground-secondary hover:bg-muted",
                )}
              >
                {label}
                {tag !== "en" && translations[tag] ? (
                  <span className="sr-only"> (written)</span>
                ) : null}
              </button>
            );
          })}
        </span>
      </Hint>
      {extra.length > 0 ? (
        <Select value="" onValueChange={(v) => v && onChange(v)}>
          <SelectTrigger
            aria-label="Add a language"
            size="sm"
            className="h-7 px-1.5 text-[12.5px] text-foreground-secondary"
          >
            <SelectValue placeholder="+ Language" />
          </SelectTrigger>
          <SelectContent>
            {extra.map((l) => (
              <SelectItem key={l.tag} value={l.tag}>
                {l.name} · {l.native}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      ) : null}
    </span>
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
  // Which language's message the card is editing (GA24); English is the
  // message itself, every other language a translation beside it.
  const [msgLang, setMsgLang] = useState("en");
  const [linkOn, setLinkOn] = useState(state.policyLink.trim() !== "");
  const rung = rungOf(mode.verdict, mode.stage);
  const redactAllowed = modifierAllowed(state, REDACT_SAFE_CHANNELS);
  const sanitizeAllowed = modifierAllowed(state, SANITIZE_SAFE_CHANNELS);
  const approveAllowed = modifierAllowed(state, APPROVE_SAFE_CHANNELS);
  // Warn and Justify (also as a Simulate rule's trial verdict) need a
  // screen to ask on; the server refuses them anywhere else.
  const promptAllowed = modifierAllowed(state, PROMPT_SAFE_CHANNELS);
  const change = modeChangeSentence(startMode, mode, existing);
  const notify = notifyNote(mode);
  const ids = useId();

  return (
    <>
      <StepCard
        eyebrow="Step 3 of 5"
        title="When it matches"
        sub="Pick what happens to the person at the keyboard. The last 7 days of this draft are counted below the options."
      >
        <div className={FIELD}>
          <label id="pladder-label" className={LABEL}>
            {v2Enabled() ? "Goal" : "Mode"}
          </label>
          {v2Enabled() ? (
            // v2: the verdict is where the policy is headed; its release
            // walks it there one state at a time.
            <p
              className="-mt-1 text-sm text-foreground-secondary"
              data-testid="goal-note"
            >
              {existing
                ? "Where this policy is headed. Its release moves it there one step at a time."
                : `Where this policy is headed. A new policy starts in ${STATE_INFO.monitoring.label}: it records what it would do and blocks nothing until you release it.`}
            </p>
          ) : null}
          {/* The ladder as cards (policy-editor.md §4.3): every rung the
              console has, a toggle each, the selected one teal. */}
          <div
            role="group"
            aria-label={v2Enabled() ? "Goal" : "Mode"}
            className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3"
          >
            {LADDER.map((r) => {
              const on = r === rung;
              const look = RUNG_LOOK[r];
              const Icon = look.icon;
              return (
                <button
                  key={r}
                  type="button"
                  aria-pressed={on}
                  aria-label={RUNG_INFO[r].label}
                  aria-describedby={`${ids}-${r}`}
                  onClick={() => onMode(modeFor(r, mode))}
                  className={cn(
                    "relative flex min-w-0 flex-col items-start gap-2 rounded-[10px] border p-3.5 text-left outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background",
                    on
                      ? "border-primary bg-[color-mix(in_srgb,var(--primary)_5%,var(--card))] shadow-[0_0_0_1px_var(--primary)]"
                      : "border-border bg-card hover:border-input",
                  )}
                >
                  <span
                    aria-hidden="true"
                    className={cn(
                      "absolute right-3.5 top-3.5 size-[18px] rounded-full bg-card",
                      on
                        ? "border-[5px] border-primary"
                        : "border-[1.5px] border-input",
                    )}
                  />
                  <span
                    aria-hidden="true"
                    className={cn(
                      "inline-flex size-9 items-center justify-center rounded-[10px] [&_svg]:size-[18px]",
                      look.tile,
                    )}
                  >
                    <Icon />
                  </span>
                  <span className="text-sm font-semibold text-foreground">
                    {RUNG_INFO[r].label}
                  </span>
                  <span
                    id={`${ids}-${r}`}
                    className="text-[12.5px] leading-normal text-foreground-secondary"
                  >
                    {RUNG_HINT[r]}
                  </span>
                </button>
              );
            })}
          </div>
          <div className="mt-1 rounded-[10px] bg-muted/45 px-3 py-2.5 text-[13px] leading-normal">
            <p className="m-0">
              <strong>For the employee:</strong> {RUNG_INFO[rung].employee}
            </p>
            <p className={cn(NOTE, "mt-1")}>{RUNG_INFO[rung].admin}</p>
          </div>
          {rung === "simulate" ? (
            <div className={cn(FIELD, "mt-1")}>
              <label id="ptrial-label" className={LABEL}>
                Trial of
              </label>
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
              <p className={NOTE}>
                The verdict this rule is meant to have. It is recorded as “would
                have” until you move the rule up to it.
              </p>
            </div>
          ) : null}
          {conditionCanReachChannel(buildMatch(state), "ai_response") &&
          (mode.verdict === "block" ||
            mode.verdict === "quarantine" ||
            mode.verdict === "justify") ? (
            <p className={ATTENTION} data-slot="ai-response-note">
              An AI response is recorded after the person has already seen it.
              Block, quarantine, and justify do not stop that reply. They still
              apply to a prompt, an upload, or a file on the same policy.
            </p>
          ) : null}
          {(mode.verdict === "warn" || mode.verdict === "justify") &&
          !promptAllowed ? (
            <p className={ATTENTION} data-slot="prompt-channels-note">
              {mode.verdict === "warn"
                ? "Warn shows the employee a notice"
                : "Justify asks the employee why"}
              {rung === "simulate" ? ", even as a trial," : ""} only on the{" "}
              {mode.verdict === "warn"
                ? "Browser upload, AI prompt, AI response and Email"
                : "Browser upload, AI prompt and Email"}{" "}
              channels; the server refuses it for any other channel, such as USB
              or print. Scope the channels to those, or pick{" "}
              {rung === "simulate" ? "Block as the trial" : "another mode"}.
            </p>
          ) : null}
          {notify ? <p className={ATTENTION}>{notify}</p> : null}
          {change ? <p className={NOTE}>{change}</p> : null}
        </div>

        <WeekImpactLine
          document={document}
          name={state.name}
          severity={state.severity}
          rung={rung}
          ready={problemsFree}
        />

        <MoreDetails
          summary={
            <>
              All verdicts
              {!["log", "warn", "justify", "block"].includes(state.verdict) ? (
                <span className="font-normal text-foreground-secondary">
                  {" "}
                  · {state.verdict}
                </span>
              ) : null}
            </>
          }
        >
          <p className={NOTE}>
            The ladder covers the common verdicts. Allow, Approve and Quarantine
            are here; the rung above follows whichever you pick.
          </p>
          <Segmented
            label="Verdict"
            value={state.verdict}
            onChange={setVerdict}
            options={POLICY_VERDICTS}
          />
        </MoreDetails>
        {state.verdict === "approve" && !approveAllowed ? (
          <p className={ATTENTION}>
            Approve only holds an operation on the Browser upload and AI prompt
            channels. Scope the channels to those.
          </p>
        ) : null}
        {state.verdict === "encrypt" ? (
          <p className={NOTE}>
            Encrypt is in the schema and validated, but the endpoint has no
            encryption subsystem yet; it is recorded and not applied.
          </p>
        ) : null}
      </StepCard>

      <div className={CARD}>
        <EnforcementNotes
          channels={state.channels}
          verdict={state.verdict}
          trial={rung === "simulate"}
        />
      </div>

      <StepCard
        title="What the employee sees"
        sub="Shown on the device when the policy matches, where the endpoint can show it. Keep it short and say what to do instead."
        aside={
          <MessageLanguages
            value={msgLang}
            onChange={setMsgLang}
            translations={state.translations}
          />
        }
      >
        <div className="grid gap-5 min-[1440px]:grid-cols-2">
          <div className="flex min-w-0 flex-col gap-4">
            <div className={FIELD}>
              <label htmlFor="pmessage" className={LABEL}>
                Message shown to the user
                {msgLang !== "en" ? ` · ${languageName(msgLang)}` : ""}
              </label>
              {msgLang === "en" ? (
                <Input
                  id="pmessage"
                  value={state.message}
                  onChange={(e) => set("message", e.target.value)}
                  placeholder="Aadhaar data cannot be copied to removable media."
                />
              ) : (
                <Input
                  id="pmessage"
                  lang={msgLang}
                  value={state.translations[msgLang] ?? ""}
                  maxLength={1000}
                  onChange={(e) => {
                    const next = { ...state.translations };
                    if (e.target.value) next[msgLang] = e.target.value;
                    else delete next[msgLang];
                    set("translations", next);
                  }}
                  placeholder={`The message in ${languageName(msgLang)}, as you want it read`}
                />
              )}
              {msgLang !== "en" ? (
                <p className={NOTE}>
                  Written by you, never machine-translated. The browser prompt
                  shows it to people whose browser uses {languageName(msgLang)};
                  everyone else, and other prompts, see the English message.
                </p>
              ) : null}
            </div>
            <div className={FIELD}>
              <label className="flex items-start gap-2.5 text-sm">
                <input
                  type="checkbox"
                  className={CHECK}
                  checked={linkOn}
                  onChange={(e) => {
                    setLinkOn(e.target.checked);
                    if (!e.target.checked) set("policyLink", "");
                  }}
                />
                <span>
                  Link to the data-handling policy
                  <span className="block text-[12.5px] text-foreground-secondary">
                    The browser prompt links to your organisation&apos;s own
                    policy page.
                  </span>
                </span>
              </label>
              {linkOn ? (
                <Input
                  id="ppolicylink"
                  type="url"
                  aria-label="Data-handling policy address"
                  value={state.policyLink}
                  onChange={(e) => set("policyLink", e.target.value)}
                  placeholder="https://acme.in/policies/data-handling"
                />
              ) : null}
            </div>
            <div className={FIELD}>
              <label htmlFor="pinstead" className={LABEL}>
                What to do instead
              </label>
              <Input
                id="pinstead"
                value={state.instead}
                maxLength={300}
                onChange={(e) => set("instead", e.target.value)}
                placeholder="Use the approved file share."
              />
              <p className={NOTE}>
                Shown beside the reason, with a button to ask for an exception.
              </p>
            </div>
            {state.channels.length === 0 ||
            state.channels.includes("ai_prompt") ? (
              <div className={FIELD}>
                <label htmlFor="paitool" className={LABEL}>
                  Approved AI tool (optional)
                </label>
                <Input
                  id="paitool"
                  type="url"
                  value={state.approvedAITool}
                  onChange={(e) => set("approvedAITool", e.target.value)}
                  placeholder="https://ai.company.com"
                />
                <p className={NOTE}>
                  When an AI prompt is stopped or redacted, the person is
                  offered "Use this instead".
                </p>
              </div>
            ) : null}

            {state.verdict === "justify" ? (
              <ReasonsPicker
                reasons={state.reasons}
                onChange={(r) => set("reasons", r)}
              />
            ) : null}
          </div>

          {/* What the person reads, from the fields on the left. Each channel
              draws its own window, so this is the wording, not the frame. */}
          <div className="min-w-0 rounded-lg border border-dashed border-input bg-muted/50 p-3.5">
            <p className="m-0 mb-2.5 text-xs text-foreground-secondary">
              The wording the person reads
            </p>
            <div
              aria-label="Preview of the message"
              className="overflow-hidden rounded-[10px] border border-border bg-card shadow-[0_8px_24px_rgba(0,0,0,0.10)] dark:shadow-[0_8px_24px_rgba(0,0,0,0.4)]"
            >
              <div className="flex items-center gap-2 border-b border-border px-3 py-2 text-xs text-foreground-secondary">
                <MessageSquareWarning
                  aria-hidden="true"
                  className="size-3.5 text-tone-warning-dot"
                />
                DSS ONE
              </div>
              <div className="flex flex-col gap-2 px-3.5 py-3 text-[13px] leading-normal">
                <p
                  className="m-0 font-medium text-foreground"
                  lang={msgLang === "en" ? undefined : msgLang}
                >
                  {(msgLang === "en"
                    ? state.message
                    : (state.translations[msgLang] ?? "")
                  ).trim() || (
                    <span className="font-normal italic text-foreground-secondary">
                      {msgLang === "en"
                        ? "No message written yet."
                        : `No ${languageName(msgLang)} message yet; the English one is shown.`}
                    </span>
                  )}
                </p>
                {state.policyLink.trim() ? (
                  <span className="text-[12.5px] font-medium text-link underline">
                    Read the data-handling policy
                  </span>
                ) : null}
                {state.instead.trim() ? (
                  <p className="m-0 text-foreground-secondary">
                    {state.instead}
                  </p>
                ) : null}
                {state.verdict === "justify" && state.reasons.length > 0 ? (
                  <ul className="m-0 flex list-none flex-col gap-1 p-0 text-foreground-secondary">
                    {state.reasons.map((r) => (
                      <li key={r} className="flex items-center gap-2">
                        <span
                          aria-hidden="true"
                          className="size-3 rounded-full border border-input"
                        />
                        {r}
                      </li>
                    ))}
                  </ul>
                ) : null}
              </div>
            </div>
          </div>
        </div>
      </StepCard>

      <StepCard title="Also">
        <div className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
          <Hint text={NOTIFY_USER_HINT}>
            <label className="flex items-start gap-2.5 text-sm">
              <input
                type="checkbox"
                className={CHECK}
                checked={state.notifyUser}
                onChange={(e) => set("notifyUser", e.target.checked)}
              />
              Notify the user
            </label>
          </Hint>
          <Hint text={CREATE_INCIDENT_HINT}>
            <label className="flex items-start gap-2.5 text-sm">
              <input
                type="checkbox"
                className={CHECK}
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

        <label className="flex items-start gap-2.5 text-sm">
          <input
            type="checkbox"
            className={CHECK}
            checked={state.redactContent}
            disabled={!state.redactContent && !redactAllowed}
            onChange={(e) => set("redactContent", e.target.checked)}
          />
          <span>
            Redact matched content and let the rest through
            <span className="mt-0.5 block text-[12.5px] leading-normal text-foreground-secondary">
              {redactAllowed
                ? "Masks the matched spans before the prompt or paste leaves the endpoint. Composes with the verdict rather than replacing it."
                : "Only available when the channels are scoped to AI prompt and Browser upload: those are the only channels with the machinery to answer with different content than was sent. On every other channel it would be evaluated and do nothing, so the server refuses it."}
            </span>
          </span>
        </label>

        <label className="flex items-start gap-2.5 text-sm">
          <input
            type="checkbox"
            className={CHECK}
            checked={state.sanitizeAttachment}
            disabled={!state.sanitizeAttachment && !sanitizeAllowed}
            onChange={(e) => set("sanitizeAttachment", e.target.checked)}
          />
          <span>
            Sanitise attachments (strip macros) and let the disarmed copy
            through
            <span className="mt-0.5 block text-[12.5px] leading-normal text-foreground-secondary">
              {sanitizeAllowed
                ? "Removes embedded macros from an OOXML upload. Cannot be combined with redaction on one rule."
                : "Only available when the channels are scoped to Browser upload: a file already on disk has nowhere synchronous to send a disarmed copy back to, so the server refuses it elsewhere."}
            </span>
          </span>
        </label>

        <div className={cn(FIELD, "border-t border-border pt-4")}>
          <label id="pevidence-label" className={LABEL}>
            Evidence kept with the incident
          </label>
          <Segmented
            label="Evidence capture"
            value={
              state.captureEvidence === "redacted" ||
              state.captureEvidence === "hash"
                ? state.captureEvidence
                : "none"
            }
            onChange={(v) => set("captureEvidence", v)}
            options={[
              { value: "none", label: "None" },
              { value: "hash", label: "Hash only" },
              { value: "redacted", label: "Redacted" },
            ]}
          />
          <p className={NOTE}>
            Hash only keeps which data types matched, how often, and a hash of
            the file -- no part of any value. Redacted keeps masked values only.
            Full capture is not available: it would store regulated identifiers
            in plaintext.
          </p>
        </div>
      </StepCard>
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
    <div className={FIELD}>
      <label className={LABEL}>Reasons the employee can choose from</label>
      <div
        className="flex flex-wrap gap-1.5"
        role="group"
        aria-label="Suggested reasons"
      >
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
    // Where a block would actually stop something (GA21): devices in
    // Enforce mode carry it out, devices in Monitor mode only log it.
    const stop = answer.result.would_stop ?? 0;
    const logged = answer.result.only_logged ?? 0;
    if (stop + logged > 0) {
      text += ` ${stop} would be stopped on Enforce-mode devices; ${logged} on Monitor-mode devices would only be logged.`;
    }
  }
  return (
    <div className="flex items-start gap-2 rounded-[10px] border border-[color-mix(in_srgb,var(--primary)_22%,transparent)] bg-[color-mix(in_srgb,var(--primary)_7%,var(--card))] px-3 py-2.5 text-[13px] text-link">
      <Play aria-hidden="true" className="mt-0.5 size-3.5 shrink-0" />
      <p className="m-0" aria-live="polite">
        {text}
      </p>
    </div>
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
    <div className="overflow-x-auto rounded-[10px] border border-border">
      <table className="w-full border-collapse text-[13px]">
        <caption className="sr-only">
          What this verdict does per channel and operating system
        </caption>
        <thead>
          <tr className="bg-muted/50 text-left text-xs text-foreground-secondary">
            <th scope="col" className="px-3 py-2 font-medium">
              Channel
            </th>
            {OSES.map((os) => (
              <th key={os} scope="col" className="px-3 py-2 font-medium">
                {OS_LABELS[os]}
              </th>
            ))}
            <th scope="col" className="px-3 py-2 font-medium">
              How
            </th>
          </tr>
        </thead>
        <tbody>
          {notes.map((n) => (
            <tr key={n.channel} className="border-t border-border align-top">
              <th
                scope="row"
                className="px-3 py-2 text-left font-sans text-[13px] font-medium text-foreground"
              >
                {n.label}
              </th>
              {OSES.map((os) => (
                <td key={os} className="px-3 py-2">
                  <StatusChip
                    variant="tint"
                    tone={statusToneOf(outcomeTone(n.outcomes[os]))}
                  >
                    {outcomeLabel(n.outcomes[os], verdict)}
                  </StatusChip>
                </td>
              ))}
              <td className="min-w-[12rem] px-3 py-2 text-foreground-secondary">
                {n.note}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
  return (
    <div className={FIELD}>
      <span className="text-[15px] font-semibold text-foreground">
        Where this is enforced
      </span>
      <p className={NOTE}>
        {trial
          ? "In Simulate nothing is shown or stopped anywhere. Once enforced: "
          : ""}
        {channels.length === 0
          ? "No channel is chosen, so this rule can fire on every channel. "
          : ""}
        {summary}
      </p>
      {channels.length === 0 || channels.length > 4 ? (
        <MoreDetails summary="Per channel and system" className="mt-1">
          {table}
        </MoreDetails>
      ) : (
        <div className="mt-1">{table}</div>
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

/**
 * The simulation's breakdown (policy-editor.md §4.4, GA21): the live
 * version's count in the same window, matches per channel, and the devices
 * with the most matches, each with its person and mode. All of it from the
 * one simulate call; nothing here is estimated.
 */
function SimulationBreakdown({ result }: { result: SimulationResult }) {
  const channels = Object.entries(result.by_channel ?? {}).sort(
    (a, b) => b[1] - a[1],
  );
  const devices = result.devices ?? [];
  const top = Math.max(1, ...devices.map((d) => d.matched));
  const live = result.live;
  const delta = live ? result.matched - live.matched : undefined;
  return (
    <div className="flex flex-col gap-3" data-testid="simulation-breakdown">
      <div className="flex flex-wrap items-baseline gap-2">
        <span className="text-[30px] font-semibold leading-none tracking-tight tabular-nums">
          {result.matched.toLocaleString()}
        </span>
        <span className="text-sm text-foreground-secondary">
          {result.matched === 1 ? "event" : "events"} on{" "}
          {result.affected_devices}{" "}
          {result.affected_devices === 1 ? "device" : "devices"}
        </span>
        {live && delta !== undefined ? (
          <StatusChip
            variant="tint"
            tone="info"
            title={`v${live.version} matched ${live.matched} ${live.matched === 1 ? "event" : "events"} in the same 7 days.`}
          >
            {delta === 0
              ? `same as v${live.version}`
              : `${delta > 0 ? "+" : "−"}${Math.abs(delta)} vs v${live.version}`}
          </StatusChip>
        ) : null}
      </div>
      <p className={NOTE}>
        {result.matched === 0
          ? "No events in the last 7 days would have matched."
          : `Would have matched ${result.matched.toLocaleString()} ${result.matched === 1 ? "event" : "events"} from ${result.affected_users} ${result.affected_users === 1 ? "person" : "people"}. Files weren't scanned again; this uses detections already reported.`}
      </p>
      {channels.length > 0 && result.matched > 0 ? (
        <div>
          <div
            className="flex h-2.5 overflow-hidden rounded-full bg-muted"
            role="img"
            aria-label={channels
              .map(([c, n]) => `${channelLabel(c)} ${n}`)
              .join(", ")}
          >
            {channels.map(([c, n]) => (
              <span
                key={c}
                style={{
                  width: `${(n / result.matched) * 100}%`,
                  background: channelColor(c),
                }}
              />
            ))}
          </div>
          <ul className="m-0 mt-2 flex list-none flex-wrap gap-x-3 gap-y-1 p-0 text-xs text-foreground-secondary">
            {channels.map(([c, n]) => (
              <li key={c} className="inline-flex items-center gap-1.5">
                <span
                  aria-hidden="true"
                  className="size-2 rounded-full"
                  style={{ background: channelColor(c) }}
                />
                {channelLabel(c)} {n.toLocaleString()}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {(result.enforce_matched ?? 0) + (result.monitor_matched ?? 0) > 0 ? (
        <p
          className={NOTE}
          title="By each device's mode now: Enforce-mode devices carry out a Block; Monitor-mode devices only log it."
        >
          {result.enforce_matched ?? 0} on Enforce-mode devices ·{" "}
          {result.monitor_matched ?? 0} on Monitor-mode devices
        </p>
      ) : null}
      {devices.length > 0 ? (
        <ul
          className="m-0 flex list-none flex-col gap-2 p-0"
          aria-label="Devices with the most matches"
        >
          {devices.map((d) => (
            <li
              key={d.device_id}
              className="grid grid-cols-[minmax(0,1fr)_56px_32px] items-center gap-2 text-[13px]"
            >
              <span className="min-w-0 truncate">
                <Link
                  to={`/devices/${d.device_id}`}
                  className="font-semibold text-foreground hover:text-link hover:underline"
                  title={`${d.hostname || d.device_id} · ${d.mode === "enforce" ? "Enforce mode" : "Monitor mode"}`}
                >
                  {d.hostname || "Unnamed device"}
                </Link>
                {d.user ? (
                  <span className="ml-1.5 text-foreground-secondary">
                    {d.user.split("@")[0]}
                  </span>
                ) : null}
              </span>
              <span
                aria-hidden="true"
                className="h-[5px] overflow-hidden rounded-full bg-muted"
              >
                <span
                  className="block h-full rounded-full bg-primary"
                  style={{ width: `${Math.max(6, (d.matched / top) * 100)}%` }}
                />
              </span>
              <b className="text-right font-semibold tabular-nums">
                {d.matched}
              </b>
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

function SimulationReport({ result }: { result: SimulationResult }) {
  const sampled = result.available > result.evaluated;
  const samples = result.samples ?? [];

  return (
    <div className="flex flex-col gap-3">
      <p className={NOTE}>
        Replayed {result.evaluated.toLocaleString()} event
        {result.evaluated === 1 ? "" : "s"} recorded since{" "}
        <span title={absoluteTime(result.since)}>
          {relativeTime(result.since)}
        </span>
        {sampled
          ? ` — a sample of ${result.available.toLocaleString()}, so treat these as indicative.`
          : "."}
      </p>

      <div className="grid grid-cols-2 gap-2">
        <div className="rounded-[10px] border border-border px-3 py-2.5">
          <div className="text-xs text-foreground-secondary">Newly blocked</div>
          <div className="text-xl font-semibold tabular-nums">
            {result.newly_blocked.toLocaleString()}
          </div>
          <div
            className={cn(
              "text-xs",
              result.newly_blocked > 0
                ? "font-medium text-tone-warning-fg"
                : "text-foreground-secondary",
            )}
          >
            {result.newly_blocked > 0
              ? "operations that are permitted today"
              : "nothing new would be stopped"}
          </div>
        </div>
        <div className="rounded-[10px] border border-border px-3 py-2.5">
          <div className="text-xs text-foreground-secondary">
            People affected
          </div>
          <div className="text-xl font-semibold tabular-nums">
            {result.affected_users}
          </div>
          <div className="text-xs text-foreground-secondary">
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
        <div className="overflow-x-auto rounded-[10px] border border-border">
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr className="bg-muted/50 text-left text-foreground-secondary">
                <th className="px-2 py-1.5 font-medium">When</th>
                <th className="px-2 py-1.5 font-medium">User</th>
                <th className="px-2 py-1.5 font-medium">Channel</th>
                <th className="px-2 py-1.5 font-medium">Object</th>
                <th className="px-2 py-1.5 font-medium">Recorded</th>
                <th className="px-2 py-1.5 font-medium">Would be</th>
              </tr>
            </thead>
            <tbody>
              {samples.map((s) => (
                <tr key={s.event_id} className="border-t border-border">
                  <td
                    className="whitespace-nowrap px-2 py-1.5 text-foreground-secondary"
                    title={absoluteTime(s.occurred_at)}
                  >
                    {relativeTime(s.occurred_at)}
                  </td>
                  <td className="px-2 py-1.5">
                    <span className="font-mono">{shortPath(s.user, 24)}</span>
                  </td>
                  <td className="px-2 py-1.5 text-foreground-secondary">
                    {s.channel}
                  </td>
                  <td className="px-2 py-1.5">
                    <span className="font-mono" title={s.object_path}>
                      {shortPath(s.object_path, 36) || "—"}
                    </span>
                  </td>
                  <td className="px-2 py-1.5 text-foreground-secondary">
                    {s.actual}
                  </td>
                  <td className="px-2 py-1.5">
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

/* --- Context conditions, schedule and conflict warnings (PRD 3.2, 3.1) ----- */

/**
 * "When and in what context": the time, network, location, risk, compliance
 * and owner conditions. Each narrows the rule; left at "Any" it says nothing.
 * Facts a device does not have (no corporate network configured, an agent too
 * old to report one) match neither choice, so "Not known on" is offered as its
 * own option: it also covers a device that cannot tell.
 */
function ContextCard({
  state,
  set,
  directory,
}: {
  state: EditorState;
  set: SetField;
  directory: DirectoryGroup[];
}) {
  const windows = state.timeWindows;
  const setWindow = (i: number, w: TimeWindowRow) =>
    set(
      "timeWindows",
      windows.map((x, j) => (j === i ? w : x)),
    );
  return (
    <StepCard
      title="When and in what context"
      sub="Narrow the rule to a time, a network, a place, a person's risk, the device's compliance or the file's owner. Each is decided on the device, offline too. Leave them at Any to apply everywhere."
    >
      <div className={GRID}>
        <div className={FIELD}>
          <span className={LABEL}>Business hours</span>
          <Segmented
            label="Business hours"
            value={state.businessHours || "any"}
            onChange={(v) =>
              set(
                "businessHours",
                v === "any" ? "" : (v as "inside" | "outside"),
              )
            }
            options={[
              { value: "any", label: "Any time" },
              { value: "inside", label: "Inside" },
              {
                value: "outside",
                label: "Outside",
                hint: "Outside the working week set under Settings › Policy context, in the device's own time zone.",
              },
            ]}
          />
        </div>
        <div className={FIELD}>
          <span className={LABEL}>Network</span>
          <Segmented
            label="Network"
            value={state.network || "any"}
            onChange={(v) =>
              set("network", v === "any" ? "" : (v as "on" | "off" | "not_on"))
            }
            options={[
              { value: "any", label: "Any" },
              { value: "on", label: "Corporate" },
              { value: "off", label: "Off corporate" },
              {
                value: "not_on",
                label: "Not known on",
                hint: "Also catches a device that cannot tell which network it is on.",
              },
            ]}
          />
        </div>
        <div className={FIELD}>
          <label htmlFor="pminrisk" className={LABEL}>
            User risk at least
          </label>
          <Select
            value={state.minRisk || "__any__"}
            onValueChange={(v) => set("minRisk", v === "__any__" ? "" : v)}
          >
            <SelectTrigger id="pminrisk" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__any__">Any risk</SelectItem>
              {RISK_BANDS.map((b) => (
                <SelectItem key={b} value={b}>
                  {b[0]!.toUpperCase() + b.slice(1)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      <div className={FIELD}>
        <span className={LABEL}>Time windows (device-local)</span>
        {windows.map((w, i) => (
          <div
            key={i}
            className="flex flex-wrap items-center gap-2"
            role="group"
            aria-label={`Time window ${i + 1}`}
          >
            {WEEK_DAYS.map((d) => (
              <label key={d} className="flex items-center gap-1 text-[12.5px]">
                <input
                  type="checkbox"
                  className={CHECK}
                  checked={w.days.includes(d)}
                  onChange={() =>
                    setWindow(i, { ...w, days: toggle(w.days, d) })
                  }
                />
                {DAY_LABELS[d]}
              </label>
            ))}
            <Input
              aria-label={`Window ${i + 1} start`}
              className="w-24"
              value={w.start}
              placeholder="22:00"
              onChange={(e) => setWindow(i, { ...w, start: e.target.value })}
            />
            <span className="text-[12.5px]">to</span>
            <Input
              aria-label={`Window ${i + 1} end`}
              className="w-24"
              value={w.end}
              placeholder="06:00"
              onChange={(e) => setWindow(i, { ...w, end: e.target.value })}
            />
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() =>
                set(
                  "timeWindows",
                  windows.filter((_, j) => j !== i),
                )
              }
            >
              Remove
            </Button>
          </div>
        ))}
        <div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() =>
              set("timeWindows", [...windows, { days: [], start: "", end: "" }])
            }
          >
            Add a time window
          </Button>
        </div>
        <p className={NOTE}>
          Any window matching is enough. No days ticked means every day; an end
          before the start runs past midnight.
        </p>
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        <ListInput
          id="plocsites"
          label="Sites"
          values={state.locationSites}
          onChange={(v) => set("locationSites", v)}
          placeholder="Pune, Head office"
          hint="The site of the corporate subnet the device is on, or the device's own site."
        />
        <ListInput
          id="ploccountries"
          label="Countries"
          values={state.locationCountries}
          onChange={(v) => set("locationCountries", v)}
          placeholder="IN, SG"
          hint="Two-letter codes, from the site's country. No GPS is used."
        />
      </div>

      <div className={FIELD}>
        <span className={LABEL}>Device compliance</span>
        <div className="flex flex-wrap items-center gap-3">
          <Segmented
            label="Compliance"
            value={state.complianceMode}
            onChange={(v) => set("complianceMode", v)}
            options={[
              { value: "fails", label: "Fails any of" },
              { value: "passes", label: "Passes all of" },
            ]}
          />
          {COMPLIANCE_CHECKS.map((c) => (
            <label key={c} className="flex items-center gap-1.5 text-sm">
              <input
                type="checkbox"
                className={CHECK}
                checked={state.complianceChecks.includes(c)}
                onChange={() =>
                  set("complianceChecks", toggle(state.complianceChecks, c))
                }
              />
              {COMPLIANCE_LABELS[c]}
            </label>
          ))}
        </div>
        <p className={NOTE}>
          From what the server knows: the disk encryption the agent reported,
          the agent&apos;s own health, and a patch installed within the age set
          under Settings › Policy context. A check with no fact counts for
          neither.
        </p>
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        <ListInput
          id="powners"
          label="File owned by"
          values={state.ownerUsers}
          onChange={(v) => set("ownerUsers", v)}
          placeholder="cfo@acme.in, jdoe"
          hint="The owner the operating system records: an address matches CORP\name where the domain is mapped; on Linux and macOS write the login name."
        />
        <GroupChecks
          legend="Owning department (directory group)"
          groups={directory.map((g) => ({ id: g.id, name: g.name }))}
          selected={state.ownerGroups}
          onChange={(v) => set("ownerGroups", v)}
          empty="No directory groups yet."
        />
      </div>
    </StepCard>
  );
}

/** Scheduled activation: the device applies the rule only in this window, by
 *  its own clock, offline too. */
function ScheduleCard({ state, set }: { state: EditorState; set: SetField }) {
  return (
    <StepCard
      title="Schedule"
      sub="Optional. The rule applies from the start until the end on each device's own clock, even offline. Leave both empty to apply whenever the policy is on."
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <div className={FIELD}>
          <label htmlFor="pactivefrom" className={LABEL}>
            Starts
          </label>
          <Input
            id="pactivefrom"
            type="datetime-local"
            value={toLocalInput(state.activeFrom)}
            onChange={(e) => set("activeFrom", fromLocalInput(e.target.value))}
          />
        </div>
        <div className={FIELD}>
          <label htmlFor="pactiveuntil" className={LABEL}>
            Ends
          </label>
          <Input
            id="pactiveuntil"
            type="datetime-local"
            value={toLocalInput(state.activeUntil)}
            onChange={(e) => set("activeUntil", fromLocalInput(e.target.value))}
          />
        </div>
      </div>
    </StepCard>
  );
}

/** Rules this one collides with (PRD 3.1): advice, never a refusal. */
function PolicyWarnings({ findings }: { findings: PolicyFinding[] }) {
  if (findings.length === 0) return null;
  return (
    <Notice tone="warning">
      <div className="flex flex-col gap-1">
        <strong>This rule may not do what you expect</strong>
        <ul className="m-0 flex list-disc flex-col gap-1 pl-5">
          {findings.map((f) => (
            <li key={`${f.kind}:${f.policy_id}:${f.other_id}`}>{f.message}</li>
          ))}
        </ul>
      </div>
    </Notice>
  );
}

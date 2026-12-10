import { useEffect, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { motion } from "motion/react";
import {
  ArrowDown,
  ArrowUp,
  Ban,
  Bell,
  CircleCheck,
  Copy,
  Download,
  Eye,
  FlaskConical,
  HardDrive,
  Lock,
  MoreHorizontal,
  Pencil,
  Plus,
  Power,
  Printer,
  ShieldCheck,
  Trash2,
  Usb,
  User,
  Users,
  Laptop,
} from "lucide-react";
import {
  api,
  policyApi,
  type DeviceGroup,
  type PolicyStage,
  type SessionInfo,
} from "../lib/api";
import {
  ACTION_HINTS,
  ACTION_LABELS,
  CLASSES,
  EXPIRY_CHOICES,
  canExpire,
  EXPIRY_HINT,
  deviceControlApi,
  describeExpiry,
  describeExpiryAt,
  stageNote,
  describeMatch,
  describeScope,
  devicesInScope,
  duplicateForm,
  emptyForm,
  enforcedOn,
  enforcedSummary,
  expiryDate,
  fleetByOs,
  formFromRule,
  insertionIndex,
  isExpired,
  moveRule,
  prefillFromQuery,
  shadowedBy,
  toPolicyInput,
  toRule,
  validateForm,
  withAction,
  allowFormFromSeen,
  scopeKind,
  type RuleScope,
  type DeviceAction,
  type DeviceControlRule,
  type AllowPrefill,
  type DeviceMatchKind,
  type DeviceRuleForm,
  type ExpiryChoice,
} from "../lib/deviceControl";
import {
  OSES,
  OS_LABELS,
  deviceControlRows,
  deviceLevel,
  outcomeTone,
  type DeviceLevel,
  type OS,
} from "../lib/enforcement";
import { absoluteTime, relativeTime } from "../lib/format";
import { deleteConsequence, writeErrorText } from "../lib/protection";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { Hint } from "@/components/ui/hint";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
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
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import { OsMark } from "../components/OsMark";
import {
  FacetSelect,
  FacetToggle,
  FieldLabel,
  FieldNote,
  FootNote,
  SectionHead,
  SegmentFilter,
  TableCard,
  TD,
  TH,
  TR,
  ToolbarSearch,
  ResetButton,
} from "./protectParts";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { csvCell } from "../lib/csv";
import { p6Api, type RemovableSeenRow } from "../lib/api-p6";
import { SeenInFleet } from "./DeviceControlSeen";

/**
 * Device control: rules for USB storage and printers, and -- kept from
 * before -- the honest per-system table of what the agent can stop and what
 * it can only record. Each rule says, per system, whether it is carried out
 * there, read from the same table (lib/enforcement.ts), so a rule never
 * promises a block the endpoint cannot make.
 *
 * A rule is an ordinary policy (lib/deviceControl.ts): it is published,
 * rolled out and simulated with the rest. A new rule starts in the stage
 * picked on the form: Simulate, or for "Allow this USB device" the stage of
 * the device rule that stopped the stick.
 *
 * Laid out as the device-control mockup: Rules (grid rows with an order
 * pill, a stage badge and a ⋯ menu), Allowed devices (the Allow rules for
 * one device or one model, for everyone, a group, one person or one
 * computer), Seen in the fleet (every removable device seen per computer
 * and serial, GET /api/v1/device-control/seen), and What each OS can do.
 */
const LEVEL: Record<DeviceLevel, { label: string; tone: string }> = {
  block: { label: "Can block", tone: "good" },
  record: { label: "Records only", tone: "warning" },
  none: { label: "Not yet", tone: "neutral" },
};

const STAGE_LABELS: Record<PolicyStage, string> = {
  simulate: "Simulate",
  notify: "Notify",
  enforce: "Enforce",
};

const STAGE_HINT =
  "Simulate records what the rule would do and changes nothing, Notify warns the person and lets them carry on, and Enforce applies it; you can change it later from the list.";

/** The stage badge's tooltip: what the stage does to a device. */
const STAGE_BADGE_HINT: Record<PolicyStage, string> = {
  simulate: "Simulate records what this rule would do and stops nothing.",
  notify: "Notify warns the person and lets them carry on; nothing is stopped.",
  enforce:
    "Enforce applies the rule on the systems that can; the Enforced on line says where.",
};

const MATCH_KINDS: { value: DeviceMatchKind; label: string }[] = [
  { value: "any_removable", label: "Any removable storage" },
  { value: "class", label: "Device class" },
  { value: "vid_pid", label: "Vendor and product id" },
  { value: "serial", label: "One device (serial)" },
];

const ACTIONS: DeviceAction[] = [
  "allow",
  "read_only",
  "block",
  "encrypted_only",
];

/** The rule row's icon tile, by what the rule does. */
const ACTION_TILE: Record<
  DeviceAction,
  { tone: IconTileTone; icon: typeof Usb }
> = {
  allow: { tone: "emerald", icon: ShieldCheck },
  read_only: { tone: "sky", icon: HardDrive },
  block: { tone: "orange", icon: Ban },
  encrypted_only: { tone: "indigo", icon: Lock },
};

const OS_TILE: Record<OS, IconTileTone> = {
  windows: "windows",
  macos: "macos",
  linux: "linux",
};

type Editing =
  | { mode: "closed" }
  | {
      mode: "new";
      form: DeviceRuleForm;
      prefill?: AllowPrefill;
      /** The rule a Duplicate was made from (the form's key). */
      from?: string;
    }
  | { mode: "edit"; rule: DeviceControlRule; form: DeviceRuleForm };

type StageFilter = "all" | PolicyStage | "off";

const DAY = 24 * 60 * 60 * 1000;

/** An Allow for one device or one model: an allow-list entry. */
function isAllowEntry(r: DeviceControlRule): boolean {
  return (
    r.rule.action === "allow" &&
    (r.rule.match.kind === "serial" || r.rule.match.kind === "vid_pid")
  );
}

/** An allow entry whose end date falls within 30 days (not yet passed). */
function expiresSoon(r: DeviceControlRule, now: Date): boolean {
  if (!r.rule.expires_at || isExpired(r.rule, now)) return false;
  const t = new Date(r.rule.expires_at).getTime();
  return !Number.isNaN(t) && t - now.getTime() <= 30 * DAY;
}

/** The rules as a CSV file, in evaluation order. */
function rulesCsv(
  list: DeviceControlRule[],
  groupName: (id: string) => string | undefined,
): string {
  const head = [
    "order",
    "name",
    "switched_on",
    "stage",
    "match",
    "action",
    "applies_to",
    "expires_at",
  ];
  const rows = list.map((r, i) =>
    [
      String(i + 1),
      r.name,
      r.enabled ? "yes" : "no",
      r.stage,
      describeMatch(r.rule),
      ACTION_LABELS[r.rule.action],
      describeScope(r.rule, groupName),
      r.rule.expires_at ?? "",
    ]
      .map(csvCell)
      .join(","),
  );
  return [head.join(","), ...rows].join("\n") + "\n";
}

function download(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function DeviceControl({
  session,
  onUnauthenticated,
}: {
  session?: SessionInfo;
  onUnauthenticated?: () => void;
}) {
  const isAdmin = session?.role === "owner" || session?.role === "admin";
  const rules = useAsync(() => deviceControlApi.rules(), [], {
    onUnauthenticated,
  });
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  // The fleet, for the device counts beside a rule's scope and on the OS
  // cards; a failed read only leaves those counts out.
  const devices = useAsync(() => api.devices(), [], { onUnauthenticated });
  // Every removable device seen per computer and serial in 30 days.
  const seen = useAsync(() => p6Api.removableSeen(30), [], {
    onUnauthenticated,
  });
  // Each rule's state against the live bundle, so the delete confirm says
  // truthfully whether a device still runs it; a failed read only leaves the
  // general sentence.
  const pending = useAsync(() => api.bundlePending(), [], {
    onUnauthenticated,
  });
  const [editing, setEditing] = useState<Editing>({ mode: "closed" });
  const [deleting, setDeleting] = useState<DeviceControlRule | undefined>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();
  const [stageFilter, setStageFilter] = useState<StageFilter>("all");
  const [allowQuery, setAllowQuery] = useState("");
  const [allowSoon, setAllowSoon] = useState(false);
  const [allowType, setAllowType] = useState<AllowType>("all");
  const [allowFor, setAllowFor] = useState("all");
  const location = useLocation();
  const navigate = useNavigate();
  const stagger = useStaggerContainer();

  // "Allow this USB device" from an event or an incident lands here with
  // the stick, the computer's group and the deciding policy in the query
  // string. Once the rules and groups are in (the scope and stage are read
  // against them), open the prefilled rule once, then drop the query so a
  // reload does not open it again.
  const rulesReady = rules.data !== undefined || rules.error !== undefined;
  const groupsReady = !groups.loading;
  useEffect(() => {
    if (!rulesReady || !groupsReady) return;
    const prefilled = prefillFromQuery(
      location.search,
      rules.data ?? [],
      (groups.data ?? []).map((g) => g.ID),
    );
    if (!prefilled) return;
    if (isAdmin)
      setEditing({ mode: "new", form: prefilled.form, prefill: prefilled });
    else
      setError(
        "Only an administrator can add a device rule. Ask one to allow this USB device.",
      );
    navigate("/device-control", { replace: true });
  }, [
    location.search,
    isAdmin,
    navigate,
    rulesReady,
    groupsReady,
    rules.data,
    groups.data,
  ]);

  const list = rules.data ?? [];
  const groupList: DeviceGroup[] = groups.data ?? [];
  const groupName = (id: string) => groupList.find((g) => g.ID === id)?.Name;
  const deviceName = (id: string) =>
    (devices.data ?? []).find((d) => d.ID === id)?.Hostname;

  const run = async (what: () => Promise<unknown>, done?: string) => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      await what();
      if (done) setNote(done);
      rules.reload();
      seen.reload();
    } catch (err) {
      setError(writeErrorText(err, "Something went wrong"));
      rules.reload();
    } finally {
      setBusy(false);
    }
  };

  const save = (form: DeviceRuleForm) => {
    if (editing.mode === "edit") {
      const r = editing.rule;
      return run(async () => {
        await policyApi.update(
          r.policy_id,
          toPolicyInput(form, r.eval_order, r.enabled),
        );
        setEditing({ mode: "closed" });
      }, `Saved "${form.name.trim()}". Takes effect after the next publish.`);
    }
    return run(
      async () => {
        const at = insertionIndex(list, toRule(form));
        // Created switched off, moved to its stage, then switched on: never
        // a moment where a publish could pick it up in another stage.
        const created = await policyApi.create(
          toPolicyInput(form, 1000 + list.length * 10, false),
        );
        await api.setPolicyStage(created.ID, form.stage, "device control");
        await policyApi.setEnabled(created.ID, true);
        const ids = list.map((r) => r.policy_id);
        ids.splice(at, 0, created.ID);
        await deviceControlApi.reorder(ids);
        setEditing({ mode: "closed" });
      },
      `Added "${form.name.trim()}" in ${STAGE_LABELS[form.stage]}. Takes effect after the next publish.` +
        (form.stage === "enforce"
          ? ""
          : " Move it to Enforce when the simulation looks right."),
    );
  };

  const move = (id: string, by: -1 | 1) =>
    run(() =>
      deviceControlApi.reorder(
        moveRule(
          list.map((r) => r.policy_id),
          id,
          by,
        ),
      ),
    );

  const setStage = (r: DeviceControlRule, stage: PolicyStage) =>
    run(
      () => api.setPolicyStage(r.policy_id, stage, "device control"),
      "Stage changed. It reaches devices at the next publish.",
    );

  const edit = (r: DeviceControlRule) =>
    setEditing({ mode: "edit", rule: r, form: formFromRule(r.name, r.rule) });
  // Duplicate: the New-rule form filled from this rule; nothing is saved
  // until the form is, and it then goes through the usual create path.
  const duplicate = (r: DeviceControlRule) =>
    setEditing({
      mode: "new",
      form: duplicateForm(r.name, r.rule, r.stage),
      from: r.policy_id,
    });

  const loading = rules.loading && !rules.data;
  const now = new Date();
  const allowEntries = list.filter(isAllowEntry);
  const count = (f: StageFilter) =>
    f === "all"
      ? list.length
      : f === "off"
        ? list.filter((r) => !r.enabled).length
        : list.filter((r) => r.enabled && r.stage === f).length;
  // The filter is a view of the ordered list; positions stay the real ones.
  const shown = list
    .map((r, i) => ({ r, i }))
    .filter(({ r }) =>
      stageFilter === "all"
        ? true
        : stageFilter === "off"
          ? !r.enabled
          : r.enabled && r.stage === stageFilter,
    );

  const seenRows = seen.data ?? [];
  const seenMedia = new Set(
    seenRows.map(
      (d) => `${d.vid ?? ""}:${d.pid ?? ""}:${d.serial ?? d.device_id}`,
    ),
  ).size;
  const flagged = seenRows.reduce(
    (n, d) => n + d.blocked_7d + d.would_block_7d,
    0,
  );
  const blocked = seenRows.reduce((n, d) => n + d.blocked_7d, 0);
  const cells: StatCell[] = [
    {
      key: "seen",
      icon: <Usb aria-hidden="true" />,
      tileTone: "c1",
      ...(seen.data ? { value: seenMedia } : { valueLabel: "—" }),
      label: "devices seen · 30 d",
      hint: "Distinct removable devices (by vendor, product and serial) that connected to any computer in the last 30 days; one with no serial counts once per computer.",
    },
    {
      key: "allowed",
      icon: <CircleCheck aria-hidden="true" />,
      tileTone: "ok",
      value: allowEntries.length,
      label: "on the allow-list",
      hint: "Allow rules for one device (by serial) or one model (by vendor and product id).",
    },
    {
      key: "flagged",
      icon: <Ban aria-hidden="true" />,
      tileTone: "danger",
      ...(seen.data ? { value: flagged } : { valueLabel: "—" }),
      label: "blocked or flagged · 7 d",
      hint: `${blocked} ${blocked === 1 ? "was" : "were"} blocked on a device that enforces; ${flagged - blocked} ${flagged - blocked === 1 ? "was" : "were"} recorded as would-block on devices in Monitor mode and not stopped.`,
    },
    {
      key: "enforce",
      icon: <Lock aria-hidden="true" />,
      tileTone: "indigo",
      value: count("enforce"),
      label: "in Enforce",
      hint: "Switched-on rules in Enforce. A rule in Simulate only records, and one in Notify warns and lets the person carry on.",
    },
  ];

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Device control"
          description="USB storage, printers and other removable devices: what may connect, and what happens when something else does."
          actions={
            <>
              <InfoTooltip
                text={
                  list.length === 0
                    ? "There are no rules to export yet; Export turns on once the first rule is added."
                    : "Downloads the rules on this page, in the order they are checked, as a CSV file."
                }
              >
                {/* A disabled button takes no hover or focus, so the reason
                    sits on a focusable wrapper (L9). */}
                <span
                  className="inline-flex"
                  tabIndex={list.length === 0 ? 0 : undefined}
                >
                  <Button
                    intent="export"
                    disabled={list.length === 0}
                    onClick={() =>
                      download(
                        "device-control-rules.csv",
                        rulesCsv(list, groupName),
                      )
                    }
                  >
                    <Download aria-hidden="true" />
                    Export
                  </Button>
                </span>
              </InfoTooltip>
              {isAdmin ? (
                <InfoTooltip text="Opens the form for a new rule. Nothing changes on devices until the next publish.">
                  <Button
                    onClick={() =>
                      setEditing({ mode: "new", form: emptyForm() })
                    }
                  >
                    <Plus aria-hidden="true" />
                    New rule
                  </Button>
                </InfoTooltip>
              ) : null}
            </>
          }
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        <StatBand cells={cells} loading={loading} />
      </motion.div>

      {error ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice>{error}</Notice>
        </motion.div>
      ) : null}
      {note ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice tone="success">{note}</Notice>
        </motion.div>
      ) : null}
      {rules.error && rules.data ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice>{rules.error}</Notice>
        </motion.div>
      ) : null}

      {/* Rules */}
      <motion.div
        variants={StaggerChildVariants}
        className="flex flex-col gap-2.5"
      >
        <SectionHead
          title="Rules"
          description="Checked top to bottom on every connect; the first rule that matches decides."
          actions={
            list.length > 0 ? (
              <SegmentFilter
                label="Show rules in"
                value={stageFilter}
                onChange={setStageFilter}
                options={[
                  { value: "all", label: "All", count: count("all") },
                  {
                    value: "simulate",
                    label: "Simulate",
                    count: count("simulate"),
                  },
                  { value: "notify", label: "Notify", count: count("notify") },
                  {
                    value: "enforce",
                    label: "Enforce",
                    count: count("enforce"),
                  },
                  { value: "off", label: "Off", count: count("off") },
                ]}
              />
            ) : null
          }
        />
        {loading ? (
          <BlockSkeleton label="Loading device rules" rows={4} size="lg" />
        ) : rules.error && !rules.data ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <ErrorState
              what="rules"
              onRetry={rules.reload}
              hint={rules.error}
            />
          </div>
        ) : list.length === 0 ? (
          <div className="rounded-lg border border-border bg-card shadow-sm">
            <EmptyState
              title="No device rules yet. Every device is allowed and recorded."
              hint={
                isAdmin
                  ? "Add a rule to make USB storage read-only or blocked."
                  : undefined
              }
              action={
                isAdmin ? (
                  <Button
                    size="sm"
                    onClick={() =>
                      setEditing({ mode: "new", form: emptyForm() })
                    }
                  >
                    <Plus aria-hidden="true" />
                    New rule
                  </Button>
                ) : undefined
              }
            />
          </div>
        ) : (
          <div
            role="table"
            aria-label="Device rules, in the order they are checked"
            className="overflow-hidden rounded-lg border border-border bg-card shadow-sm"
          >
            <div role="rowgroup">
              <div
                role="row"
                className="hidden grid-cols-[36px_minmax(0,1fr)_220px_120px_100px_32px] items-center gap-3.5 bg-head px-4 py-2.5 text-xs font-medium text-muted-foreground lg:grid"
              >
                <span role="columnheader" aria-label="Order" />
                <span role="columnheader">Rule</span>
                <span role="columnheader">Applies to</span>
                <span role="columnheader">Stage</span>
                <span role="columnheader">Changed</span>
                <span role="columnheader" aria-label="Actions" />
              </div>
            </div>
            <div role="rowgroup">
              {shown.length === 0 ? (
                <p className="border-t border-border px-4 py-6 text-center text-[13px] text-foreground-secondary">
                  No rule is in this stage.
                </p>
              ) : null}
              {shown.map(({ r, i }) => (
                <RuleRow
                  key={r.policy_id}
                  rule={r}
                  index={i}
                  last={i === list.length - 1}
                  shadow={shadowedBy(list, i, now)}
                  now={now}
                  isAdmin={isAdmin}
                  busy={busy}
                  scope={describeScope(r.rule, groupName, deviceName)}
                  scopeDevices={
                    devices.data
                      ? devicesInScope(r.rule, devices.data)
                      : undefined
                  }
                  onEdit={() => edit(r)}
                  onDuplicate={() => duplicate(r)}
                  onToggle={() =>
                    run(() => policyApi.setEnabled(r.policy_id, !r.enabled))
                  }
                  onMove={(by) => move(r.policy_id, by)}
                  onStage={(s) => setStage(r, s)}
                  onDelete={() => setDeleting(r)}
                />
              ))}
            </div>
          </div>
        )}
        <FootNote>
          Changes reach devices when they are published from{" "}
          <Link
            to="/policies"
            className="text-link underline-offset-4 hover:underline"
          >
            Policies
          </Link>
          . A rule in Simulate records what it would do and stops nothing, and
          an Allow in Simulate does not yet exempt its devices from the rules
          below it. Rules about sensitive data still apply to an allowed device.
        </FootNote>
      </motion.div>

      {/* Allowed devices */}
      {!loading && !(rules.error && !rules.data) ? (
        <motion.div
          variants={StaggerChildVariants}
          className="flex flex-col gap-2.5"
        >
          <SectionHead
            id="allowed-devices"
            title="Allowed devices"
            description="Allow rules for one device, matched on its serial, or one model, matched on vendor and product id. Each is a rule above and is checked in the same order."
            actions={
              isAdmin ? (
                <InfoTooltip text="Opens the new-rule form set to Allow one device by serial. It takes effect after the next publish.">
                  <Button
                    intent="approve"
                    size="sm"
                    className="h-[30px] px-2.5 text-[13px]"
                    onClick={() =>
                      setEditing({
                        mode: "new",
                        form: {
                          ...withAction(emptyForm(), "allow"),
                          kind: "serial",
                        },
                      })
                    }
                  >
                    <Plus aria-hidden="true" />
                    Add device
                  </Button>
                </InfoTooltip>
              ) : null
            }
          />
          <AllowedDevices
            entries={allowEntries}
            now={now}
            query={allowQuery}
            onQuery={setAllowQuery}
            soon={allowSoon}
            onSoon={setAllowSoon}
            type={allowType}
            onType={setAllowType}
            allowedFor={allowFor}
            onAllowedFor={setAllowFor}
            isAdmin={isAdmin}
            busy={busy}
            groupName={groupName}
            deviceName={deviceName}
            onEdit={edit}
            onDelete={setDeleting}
          />
        </motion.div>
      ) : null}

      {/* Seen in the fleet */}
      <motion.div
        variants={StaggerChildVariants}
        className="flex flex-col gap-2.5"
      >
        <SectionHead
          title="Seen in the fleet"
          description="Every removable device that connected in the last 30 days, newest first."
        />
        <SeenInFleet
          rows={seen.data}
          loading={seen.loading && !seen.data}
          error={seen.error}
          onRetry={seen.reload}
          isAdmin={isAdmin}
          ruleName={(id) => list.find((r) => r.policy_id === id)?.name}
          onAllow={(row: RemovableSeenRow) =>
            setEditing({ mode: "new", form: allowFormFromSeen(row, list) })
          }
          onViewEntry={(id) => {
            const r = list.find((x) => x.policy_id === id);
            if (r && isAdmin) edit(r);
            else
              document
                .getElementById("allowed-devices")
                ?.scrollIntoView({ behavior: "smooth", block: "start" });
          }}
        />
      </motion.div>

      {/* What each system can do */}
      <motion.div
        variants={StaggerChildVariants}
        className="flex flex-col gap-2.5"
      >
        <SectionHead
          title="What each system can do today"
          description="Rules are the same everywhere; how far the agent can act depends on the operating system."
        />
        <OsCards fleet={devices.data ? fleetByOs(devices.data) : undefined} />
        <ChannelNotes />
        <FootNote>
          macOS: the agent is not yet available. Windows blocking for USB, print
          and file copy arrives with the signed driver; until then those
          channels are recorded, never silently skipped.
        </FootNote>
      </motion.div>

      <Sheet
        open={editing.mode !== "closed"}
        onOpenChange={(open) => {
          if (!open) setEditing({ mode: "closed" });
        }}
      >
        <SheetContent className="w-full gap-0 overflow-y-auto sm:max-w-[520px]">
          {editing.mode !== "closed" ? (
            <RuleForm
              key={
                editing.mode === "edit"
                  ? editing.rule.policy_id
                  : `new-${editing.from ?? ""}`
              }
              initial={editing.form}
              isNew={editing.mode === "new"}
              prefill={editing.mode === "new" ? editing.prefill : undefined}
              busy={busy}
              groups={groupList}
              devices={(devices.data ?? []).filter(
                (d) => !d.RetiredAt && !d.UninstalledAt,
              )}
              onSave={save}
              onCancel={() => setEditing({ mode: "closed" })}
            />
          ) : null}
        </SheetContent>
      </Sheet>

      <AlertDialog
        open={!!deleting}
        onOpenChange={(open) => {
          if (!open) setDeleting(undefined);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete “{deleting?.name}”?</AlertDialogTitle>
            <AlertDialogDescription>
              The rule is deleted now.{" "}
              {deleteConsequence(
                deleting
                  ? pending.data?.policies[deleting.policy_id]
                  : undefined,
                pending.data?.own_bundle_groups?.length ?? 0,
                "rule",
              )}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                const r = deleting;
                setDeleting(undefined);
                if (r)
                  void run(
                    () => policyApi.remove(r.policy_id),
                    `Deleted "${r.name}". ${deleteConsequence(
                      pending.data?.policies[r.policy_id],
                      pending.data?.own_bundle_groups?.length ?? 0,
                      "rule",
                    )}`,
                  );
              }}
            >
              <Trash2 aria-hidden="true" />
              Delete rule
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </motion.div>
  );
}

/** The outline stage badge with its icon and tooltip. */
function StageBadge({ stage }: { stage: PolicyStage }) {
  const Icon = stage === "enforce" ? Lock : stage === "notify" ? Bell : Eye;
  return (
    <InfoTooltip text={STAGE_BADGE_HINT[stage]}>
      <span tabIndex={0} className="w-fit">
        <StatusChip tone="neutral" dot={false}>
          <Icon
            aria-hidden="true"
            className={
              stage === "enforce"
                ? "text-tone-success-dot"
                : "text-foreground-secondary"
            }
          />
          {STAGE_LABELS[stage]}
        </StatusChip>
      </span>
    </InfoTooltip>
  );
}

/** Per-system chips: where a rule is carried out. */
function EnforcedChips({ rule }: { rule: DeviceControlRule["rule"] }) {
  const on = enforcedOn(rule);
  return (
    <span className="flex flex-wrap gap-1">
      {OSES.map((os) => (
        <StatusChip
          key={os}
          variant="tint"
          tone={statusToneOf(outcomeTone(on[os].outcome))}
        >
          {on[os].text}
        </StatusChip>
      ))}
    </span>
  );
}

function RuleRow({
  rule: r,
  index: i,
  last,
  shadow,
  now,
  isAdmin,
  busy,
  scope,
  scopeDevices,
  onEdit,
  onDuplicate,
  onToggle,
  onMove,
  onStage,
  onDelete,
}: {
  rule: DeviceControlRule;
  index: number;
  last: boolean;
  shadow: ReturnType<typeof shadowedBy>;
  now: Date;
  isAdmin: boolean;
  busy: boolean;
  scope: string;
  /** Fleet devices the scope covers; absent while the fleet is unread. */
  scopeDevices?: number;
  onEdit: () => void;
  onDuplicate: () => void;
  onToggle: () => void;
  onMove: (by: -1 | 1) => void;
  onStage: (s: PolicyStage) => void;
  onDelete: () => void;
}) {
  const expiry = describeExpiry(r.rule, now);
  const tile = ACTION_TILE[r.rule.action];
  const TileIcon =
    r.rule.match.kind === "class" && r.rule.match.class === "printer"
      ? Printer
      : tile.icon;
  return (
    <div
      role="row"
      className={
        "grid grid-cols-[34px_minmax(0,1fr)_auto] items-start gap-3.5 border-t border-border px-4 py-3.5 first:border-t-0 lg:grid-cols-[36px_minmax(0,1fr)_220px_120px_100px_32px] lg:items-center " +
        (r.enabled ? "" : "[&>*:not(:last-child)]:opacity-60")
      }
    >
      <span role="cell" className="pt-0.5 lg:pt-0">
        <IconTile tone={tile.tone} className="size-[34px]">
          <TileIcon aria-hidden="true" />
        </IconTile>
      </span>
      <div role="cell" className="min-w-0">
        <div className="font-semibold text-foreground">
          <span
            className="mr-1.5 rounded-[5px] border border-border px-[5px] align-[1px] font-mono text-[11px] font-normal text-foreground-secondary"
            aria-label={`Number ${i + 1}`}
          >
            {i + 1}
          </span>
          {r.name}
        </div>
        <div className="mt-0.5 text-[12.5px] text-foreground-secondary">
          {describeMatch(r.rule)} · {ACTION_LABELS[r.rule.action]}
          <span className="lg:hidden"> · {scope}</span>
        </div>
        {!r.enabled ? (
          <div className="text-[12.5px] text-foreground-secondary">
            switched off
          </div>
        ) : null}
        {expiry ? (
          <div className="text-[12.5px] text-foreground-secondary">
            {expiry}
          </div>
        ) : null}
        {shadow ? (
          <div className="text-[12.5px] text-tone-warning-fg">
            Never reached for these devices: "{shadow.name}" above matches them
            first.
          </div>
        ) : null}
        {/* Per system, as chips, where Applies to has no column. */}
        <div className="mt-1.5 lg:hidden">
          <EnforcedChips rule={r.rule} />
        </div>
      </div>
      <div
        role="cell"
        className="hidden min-w-0 text-[13px] text-foreground lg:block"
      >
        <div>
          {scope}
          {scopeDevices !== undefined ? (
            <span className="tabular-nums"> · {scopeDevices}</span>
          ) : null}
        </div>
        {/* Where it is carried out, in one line (the mockup's "macOS
            records only"); every system's own words in the tooltip. */}
        <InfoTooltip
          text={OSES.map((os) => enforcedOn(r.rule)[os].text).join(" · ")}
        >
          <span
            tabIndex={0}
            className="block cursor-help text-[12.5px] text-foreground-secondary"
          >
            {enforcedSummary(r.rule)}
          </span>
        </InfoTooltip>
      </div>
      <div role="cell" className="flex items-center gap-2 lg:block">
        <StageBadge stage={r.stage} />
        {isAdmin ? (
          <span className="lg:hidden">
            <RuleMenu
              rule={r}
              first={i === 0}
              last={last}
              busy={busy}
              onEdit={onEdit}
              onDuplicate={onDuplicate}
              onToggle={onToggle}
              onMove={onMove}
              onStage={onStage}
              onDelete={onDelete}
            />
          </span>
        ) : null}
      </div>
      <div
        role="cell"
        className="hidden text-[12.5px] text-foreground-secondary lg:block"
        title={r.updated_at ? absoluteTime(r.updated_at) : undefined}
      >
        {r.updated_at ? relativeTime(r.updated_at) : "—"}
      </div>
      <div role="cell" className="hidden lg:block">
        {isAdmin ? (
          <RuleMenu
            rule={r}
            first={i === 0}
            last={last}
            busy={busy}
            onEdit={onEdit}
            onDuplicate={onDuplicate}
            onToggle={onToggle}
            onMove={onMove}
            onStage={onStage}
            onDelete={onDelete}
          />
        ) : null}
      </div>
    </div>
  );
}

/** The rule's ⋯: edit, switch on/off, order, stage, delete. */
function RuleMenu({
  rule: r,
  first,
  last,
  busy,
  onEdit,
  onDuplicate,
  onToggle,
  onMove,
  onStage,
  onDelete,
}: {
  rule: DeviceControlRule;
  first: boolean;
  last: boolean;
  busy: boolean;
  onEdit: () => void;
  onDuplicate: () => void;
  onToggle: () => void;
  onMove: (by: -1 | 1) => void;
  onStage: (s: PolicyStage) => void;
  onDelete: () => void;
}) {
  return (
    <DropdownMenu>
      <InfoTooltip text="Edit, duplicate, switch off, move, change the stage of or delete this rule.">
        <DropdownMenuTrigger asChild>
          <Button
            variant="ghost"
            size="icon-sm"
            disabled={busy}
            aria-label={`Actions for ${r.name}`}
            className="text-foreground-secondary"
          >
            <MoreHorizontal aria-hidden="true" />
          </Button>
        </DropdownMenuTrigger>
      </InfoTooltip>
      <DropdownMenuContent align="end" className="w-52">
        <DropdownMenuItem onSelect={onEdit}>
          <Pencil aria-hidden="true" />
          Edit
        </DropdownMenuItem>
        <DropdownMenuItem
          onSelect={onDuplicate}
          title="Opens the new-rule form filled from this rule; nothing is saved until you save it."
        >
          <Copy aria-hidden="true" />
          Duplicate…
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={onToggle}>
          <Power aria-hidden="true" />
          {r.enabled ? "Switch off" : "Switch on"}
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem
          disabled={first}
          onSelect={() => onMove(-1)}
          aria-label={`Move ${r.name} up`}
        >
          <ArrowUp aria-hidden="true" />
          Move up
        </DropdownMenuItem>
        <DropdownMenuItem
          disabled={last}
          onSelect={() => onMove(1)}
          aria-label={`Move ${r.name} down`}
        >
          <ArrowDown aria-hidden="true" />
          Move down
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        {(["simulate", "notify", "enforce"] as const)
          .filter((s) => s !== r.stage)
          .map((s) => (
            <DropdownMenuItem key={s} onSelect={() => onStage(s)}>
              {s === "enforce" ? (
                <Lock aria-hidden="true" />
              ) : s === "notify" ? (
                <Bell aria-hidden="true" />
              ) : (
                <FlaskConical aria-hidden="true" />
              )}
              Switch to {STAGE_LABELS[s]}
            </DropdownMenuItem>
          ))}
        <DropdownMenuSeparator />
        <DropdownMenuItem variant="destructive" onSelect={onDelete}>
          <Trash2 aria-hidden="true" />
          Delete…
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/** The allow-list's Type facet: one device (by serial) or one model. */
type AllowType = "all" | "serial" | "vid_pid";

/** The allow-list: the Allow rules for one device or one model. */
function AllowedDevices({
  entries,
  now,
  query,
  onQuery,
  soon,
  onSoon,
  type,
  onType,
  allowedFor,
  onAllowedFor,
  isAdmin,
  busy,
  groupName,
  deviceName,
  onEdit,
  onDelete,
}: {
  entries: DeviceControlRule[];
  now: Date;
  query: string;
  onQuery: (q: string) => void;
  soon: boolean;
  onSoon: (on: boolean) => void;
  type: AllowType;
  onType: (t: AllowType) => void;
  /** "all", or the scope text an entry reads ("All devices", a group). */
  allowedFor: string;
  onAllowedFor: (v: string) => void;
  isAdmin: boolean;
  busy: boolean;
  groupName: (id: string) => string | undefined;
  deviceName: (id: string) => string | undefined;
  onEdit: (r: DeviceControlRule) => void;
  onDelete: (r: DeviceControlRule) => void;
}) {
  const q = query.trim().toLowerCase();
  const scopeOf = (r: DeviceControlRule) =>
    describeScope(r.rule, groupName, deviceName);
  const rows = entries.filter((r) => {
    if (soon && !expiresSoon(r, now)) return false;
    if (type !== "all" && r.rule.match.kind !== type) return false;
    if (allowedFor !== "all" && scopeOf(r) !== allowedFor) return false;
    if (!q) return true;
    const m = r.rule.match;
    return [r.name, m.serial, m.vid, m.pid, scopeOf(r)]
      .filter(Boolean)
      .some((v) => String(v).toLowerCase().includes(q));
  });
  const soonCount = entries.filter((r) => expiresSoon(r, now)).length;
  const typeCount = (k: AllowType) =>
    entries.filter((r) => k === "all" || r.rule.match.kind === k).length;
  const scopes = [...new Set(entries.map(scopeOf))].sort((a, b) =>
    a === "All devices" ? -1 : b === "All devices" ? 1 : a.localeCompare(b),
  );
  const th = TH;
  return (
    <TableCard
      toolbar={
        <>
          <ToolbarSearch
            value={query}
            onChange={onQuery}
            placeholder="Filter by model, serial or person…"
            label="Filter allowed devices"
          />
          <FacetSelect<AllowType>
            label="Type"
            value={type}
            anyValue="all"
            onChange={onType}
            options={[
              { value: "all", label: "All", count: typeCount("all") },
              {
                value: "serial",
                label: "One device (serial)",
                count: typeCount("serial"),
              },
              {
                value: "vid_pid",
                label: "One model (vendor and product)",
                count: typeCount("vid_pid"),
              },
            ]}
          />
          <FacetSelect<string>
            label="Allowed for"
            value={allowedFor}
            anyValue="all"
            onChange={onAllowedFor}
            options={[
              { value: "all", label: "Everywhere", count: entries.length },
              ...scopes.map((sc) => ({
                value: sc,
                label: sc,
                count: entries.filter((r) => scopeOf(r) === sc).length,
              })),
            ]}
          />
          <FacetToggle
            label="Expiry"
            value="Within 30 d"
            on={soon}
            onToggle={() => onSoon(!soon)}
            hint="Shows only the entries whose end date falls within 30 days."
          />
          <ResetButton
            onClick={() => {
              onQuery("");
              onSoon(false);
              onType("all");
              onAllowedFor("all");
            }}
            disabled={!query && !soon && type === "all" && allowedFor === "all"}
          />
        </>
      }
      footer={
        <span>
          {entries.length}{" "}
          {entries.length === 1 ? "allowed device" : "allowed devices"}
          {" · "}
          {soonCount} {soonCount === 1 ? "expires" : "expire"} within 30 days
        </span>
      }
    >
      {entries.length === 0 ? (
        <EmptyState
          title="Nothing on the allow-list."
          hint="An Allow rule for one device or one model shows here."
        />
      ) : rows.length === 0 ? (
        <EmptyState title="No allowed device matches these filters." />
      ) : (
        <div className="max-w-full overflow-x-auto">
          <table className="w-full border-collapse text-sm">
            <caption className="sr-only">Allowed devices</caption>
            <thead>
              <tr className="bg-head">
                <th scope="col" className={th}>
                  Device
                </th>
                <th scope="col" className={`${th} hidden md:table-cell`}>
                  Serial
                </th>
                <th scope="col" className={th}>
                  Allowed for
                </th>
                {/* On a phone, Access and Stage move under the device's
                    name, so the name keeps room and no column is clipped
                    (L9). */}
                <th scope="col" className={`${th} hidden md:table-cell`}>
                  Access
                </th>
                <th scope="col" className={`${th} hidden md:table-cell`}>
                  Stage
                </th>
                <th scope="col" className={th}>
                  Expires
                </th>
                {isAdmin ? (
                  <th scope="col" className={`${TH} w-[52px]`}>
                    <span className="sr-only">Actions</span>
                  </th>
                ) : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const m = r.rule.match;
                const expired = isExpired(r.rule, now);
                return (
                  <tr key={r.policy_id} className={TR}>
                    <td className={`${TD} min-w-[150px]`}>
                      <div className="flex min-w-0 items-center gap-2.5">
                        <IconTile tone="sky" size="sm">
                          <Usb aria-hidden="true" />
                        </IconTile>
                        <div className="min-w-0">
                          <span className="block font-semibold text-foreground">
                            {r.name}
                          </span>
                          <span className="block text-xs text-muted-foreground">
                            {describeMatch(r.rule)}
                            {r.enabled ? "" : " · switched off"}
                          </span>
                          <span className="mt-1 flex flex-wrap gap-1 md:hidden">
                            <StatusChip tone="info" variant="tint">
                              {ACTION_LABELS[r.rule.action]}
                            </StatusChip>
                            <StageBadge stage={r.stage} />
                          </span>
                        </div>
                      </div>
                    </td>
                    <td
                      className={`${TD} hidden font-mono text-xs text-foreground-secondary md:table-cell`}
                    >
                      {m.kind === "serial" ? (
                        m.serial
                      ) : (
                        <InfoTooltip text="Allowed by vendor and product id, so every identical model is allowed too.">
                          <span tabIndex={0}>
                            {m.vid}:{m.pid || "any"}
                          </span>
                        </InfoTooltip>
                      )}
                    </td>
                    <td className={TD}>
                      <AllowedFor rule={r.rule} label={scopeOf(r)} />
                    </td>
                    <td className={`${TD} hidden md:table-cell`}>
                      <StatusChip tone="info" variant="tint">
                        {ACTION_LABELS[r.rule.action]}
                      </StatusChip>
                    </td>
                    <td className={`${TD} hidden md:table-cell`}>
                      <StageBadge stage={r.stage} />
                    </td>
                    <td className={`${TD} whitespace-nowrap`}>
                      {!r.rule.expires_at ? (
                        <span className="text-xs text-muted-foreground">
                          Never
                        </span>
                      ) : (
                        <span className="flex flex-wrap items-center gap-1.5">
                          <span
                            className={
                              expired
                                ? "text-foreground-secondary"
                                : "text-foreground"
                            }
                            title={describeExpiryAt(r.rule.expires_at, now)}
                          >
                            {expiryDate(r.rule.expires_at, now)}
                          </span>
                          {expiresSoon(r, now) ? (
                            <StatusChip tone="warning" variant="tint">
                              Soon
                            </StatusChip>
                          ) : null}
                        </span>
                      )}
                    </td>
                    {isAdmin ? (
                      <td className={`${TD} w-[52px]`}>
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              disabled={busy}
                              aria-label={`Actions for ${r.name} on the allow-list`}
                              className="h-[30px] w-[31px] text-foreground-secondary"
                            >
                              <MoreHorizontal aria-hidden="true" />
                            </Button>
                          </DropdownMenuTrigger>
                          <DropdownMenuContent align="end" className="w-48">
                            <DropdownMenuItem onSelect={() => onEdit(r)}>
                              <Pencil aria-hidden="true" />
                              Edit
                            </DropdownMenuItem>
                            <DropdownMenuSeparator />
                            <DropdownMenuItem
                              variant="destructive"
                              onSelect={() => onDelete(r)}
                            >
                              <Trash2 aria-hidden="true" />
                              Delete…
                            </DropdownMenuItem>
                          </DropdownMenuContent>
                        </DropdownMenu>
                      </td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </TableCard>
  );
}

/** Who an allow entry is for: everyone, a group, a person or one computer
 *  (linked to its Device 360 page). */
function AllowedFor({
  rule,
  label,
}: {
  rule: DeviceControlRule["rule"];
  label: string;
}) {
  const kind = scopeKind(rule);
  const Icon = kind === "user" ? User : kind === "device" ? Laptop : Users;
  return (
    <span className="inline-flex items-center gap-1.5 [&>svg]:size-3.5 [&>svg]:text-foreground-secondary">
      <Icon aria-hidden="true" />
      {kind === "device" && rule.device ? (
        <Link
          to={`/devices/${encodeURIComponent(rule.device)}`}
          className="text-link underline-offset-4 hover:underline"
        >
          {label}
        </Link>
      ) : (
        label
      )}
    </span>
  );
}

/** The two rows the shared table has no channel for, kept word for word. */
const EXTRA_ROWS: {
  what: string;
  level: Record<OS, DeviceLevel>;
  note: string;
}[] = [
  {
    what: "Encrypted-drive detection",
    level: { windows: "record", macos: "none", linux: "block" },
    note: "Linux reads LUKS from the kernel; Windows asks BitLocker; macOS reads diskutil once its agent ships. Hardware-encrypted sticks cannot be told apart from plain ones: allow those by vendor and product id.",
  },
  {
    what: "Print watermark (user and classification)",
    level: { windows: "record", macos: "none", linux: "none" },
    note: "Windows records who printed and the classification. The page is stamped only when a loaded print-path plugin ACKs; without that plugin the page is not stamped. macOS and Linux do not see the job.",
  },
];

/** Every capability line, per system. */
function capabilityRows(): {
  what: string;
  level: Record<OS, DeviceLevel>;
  note: string;
}[] {
  return [
    ...deviceControlRows().map((r) => ({
      what: r.what,
      level: {
        windows: deviceLevel(r.windows),
        macos: deviceLevel(r.macos),
        linux: deviceLevel(r.linux),
      },
      note: r.note,
    })),
    ...EXTRA_ROWS,
  ];
}

/** The OS card's headline, from its own lines: all block, some, none. */
function osSummary(levels: DeviceLevel[]): { label: string; tone: string } {
  if (levels.every((l) => l === "block")) return LEVEL.block;
  if (levels.some((l) => l === "block"))
    return { label: "Can block some", tone: "good" };
  if (levels.some((l) => l === "record")) return LEVEL.record;
  return LEVEL.none;
}

function OsCards({
  fleet,
}: {
  /** Devices per system and the newest agent; absent while unread. */
  fleet?: ReturnType<typeof fleetByOs>;
}) {
  const rows = capabilityRows();
  return (
    <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
      {OSES.map((os) => {
        const sum = osSummary(rows.map((r) => r.level[os]));
        return (
          <section
            key={os}
            aria-label={OS_LABELS[os]}
            className="flex flex-col gap-2.5 rounded-lg border border-border bg-card p-4 shadow-sm"
          >
            <div className="flex items-center gap-2.5">
              <IconTile tone={OS_TILE[os]} className="size-[34px]">
                <OsMark os={os} />
              </IconTile>
              <div className="min-w-0">
                <h3 className="font-semibold text-foreground">
                  {OS_LABELS[os]}
                </h3>
                {fleet ? (
                  <p className="text-[12.5px] text-foreground-secondary tabular-nums">
                    {fleet[os].devices}{" "}
                    {fleet[os].devices === 1 ? "device" : "devices"}
                    {fleet[os].agent ? ` · agent ${fleet[os].agent}` : ""}
                  </p>
                ) : null}
              </div>
              <StatusChip tone={statusToneOf(sum.tone)} className="ml-auto">
                {sum.label}
              </StatusChip>
            </div>
            <ul className="m-0 flex list-none flex-col divide-y divide-border/60 p-0 text-[13px]">
              {rows.map((r) => (
                <li
                  key={r.what}
                  className="flex items-center justify-between gap-3 py-1.5"
                >
                  <span className="text-foreground-secondary">{r.what}</span>
                  <StatusChip
                    variant="tint"
                    tone={statusToneOf(LEVEL[r.level[os]].tone)}
                  >
                    {LEVEL[r.level[os]].label}
                  </StatusChip>
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}

/** The per-line notes the old table carried in its Notes column. */
function ChannelNotes() {
  const rows = capabilityRows();
  return (
    <section
      aria-label="Notes"
      className="rounded-lg border border-border bg-card shadow-sm"
    >
      <h3 className="border-b border-border px-4 py-2.5 text-[13px] font-semibold text-foreground">
        Notes
      </h3>
      <ul className="m-0 list-none divide-y divide-border/60 p-0">
        {rows.map((r) => (
          <li key={r.what} className="px-4 py-2.5 text-[13px]">
            <span className="font-medium text-foreground">{r.what}.</span>{" "}
            <span className="text-foreground-secondary">{r.note}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** The rule form's fields that can fail validateForm, in the order they
 *  appear, with their input ids: an invalid save focuses the first. */
const FIELD_ORDER = [
  "name",
  "cls",
  "vid",
  "pid",
  "serial",
  "action",
  "user",
  "device",
  "message",
] as const;
const FIELD_IDS: Record<(typeof FIELD_ORDER)[number], string> = {
  name: "dc-name",
  cls: "dc-class",
  vid: "dc-vid",
  pid: "dc-pid",
  serial: "dc-serial",
  action: "dc-action",
  user: "dc-user",
  device: "dc-device",
  message: "dc-message",
};

function RuleForm({
  initial,
  isNew,
  prefill,
  busy,
  groups,
  devices,
  onSave,
  onCancel,
}: {
  initial: DeviceRuleForm;
  isNew: boolean;
  prefill?: AllowPrefill;
  busy: boolean;
  groups: DeviceGroup[];
  devices: { ID: string; Hostname: string }[];
  onSave: (f: DeviceRuleForm) => void;
  onCancel: () => void;
}) {
  const [form, setForm] = useState<DeviceRuleForm>(initial);
  const [touched, setTouched] = useState(false);
  const set = <K extends keyof DeviceRuleForm>(k: K, v: DeviceRuleForm[K]) =>
    setForm((f) => ({ ...f, [k]: v }));
  const errors = validateForm(form);
  const valid = Object.keys(errors).length === 0;
  const show = (k: keyof typeof errors) =>
    touched && errors[k] ? (
      <FieldNote attention role="alert">
        {errors[k]}
      </FieldNote>
    ) : null;
  const printer =
    form.kind === "class" &&
    (form.cls === "printer" || form.cls === "bluetooth");
  const on = enforcedOn(toRule(form));

  return (
    <form
      className="flex flex-col gap-4 p-5"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        setTouched(true);
        if (valid) {
          onSave(form);
          return;
        }
        // Take the person to the first field that needs fixing, in form
        // order, rather than leave a note they may have to scroll to find.
        const first = FIELD_ORDER.find((k) => errors[k]);
        if (first) window.document.getElementById(FIELD_IDS[first])?.focus();
      }}
    >
      <SheetHeader className="p-0">
        <SheetTitle>
          {isNew ? "New device rule" : `Edit ${initial.name}`}
        </SheetTitle>
        <SheetDescription>
          A rule is a policy: it reaches devices at the next publish.
        </SheetDescription>
      </SheetHeader>
      <div>
        <FieldLabel htmlFor="dc-name">Name</FieldLabel>
        <Input
          id="dc-name"
          value={form.name}
          maxLength={200}
          onChange={(e) => set("name", e.target.value)}
          placeholder="USB storage is read-only"
        />
        {show("name")}
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <FieldLabel htmlFor="dc-kind">Match</FieldLabel>
          <Select
            value={form.kind}
            onValueChange={(v) => set("kind", v as DeviceMatchKind)}
          >
            <SelectTrigger id="dc-kind" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {MATCH_KINDS.map((k) => (
                <SelectItem key={k.value} value={k.value}>
                  {k.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        {form.kind === "class" ? (
          <div>
            <FieldLabel htmlFor="dc-class">Class</FieldLabel>
            <Select
              value={form.cls}
              onValueChange={(v) => set("cls", v as DeviceRuleForm["cls"])}
            >
              <SelectTrigger id="dc-class" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CLASSES.map((c) => (
                  <SelectItem
                    key={c.value}
                    value={c.value}
                    disabled={!c.available}
                  >
                    {c.label}
                    {c.available ? "" : " (not seen yet)"}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <FieldNote>
              {CLASSES.find((c) => c.value === form.cls)?.note}
            </FieldNote>
            {show("cls")}
          </div>
        ) : null}
        {form.kind === "vid_pid" ? (
          <>
            <div>
              <FieldLabel htmlFor="dc-vid">Vendor id</FieldLabel>
              <Input
                id="dc-vid"
                className="font-mono"
                value={form.vid}
                placeholder="0781"
                onChange={(e) => set("vid", e.target.value)}
              />
              {show("vid")}
            </div>
            <div>
              <FieldLabel htmlFor="dc-pid">Product id (optional)</FieldLabel>
              <Input
                id="dc-pid"
                className="font-mono"
                value={form.pid}
                placeholder="every product"
                onChange={(e) => set("pid", e.target.value)}
              />
              {show("pid")}
            </div>
          </>
        ) : null}
        {form.kind === "serial" ? (
          <div className="sm:col-span-2">
            <FieldLabel htmlFor="dc-serial">Serial</FieldLabel>
            <Input
              id="dc-serial"
              className="font-mono"
              value={form.serial}
              onChange={(e) => set("serial", e.target.value)}
            />
            <FieldNote>
              The device's hardware serial. A device that reports none is
              identified by its volume serial on Windows, which changes when the
              stick is reformatted.
            </FieldNote>
            {show("serial")}
          </div>
        ) : null}
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <FieldLabel htmlFor="dc-action">Action</FieldLabel>
          <Select
            value={form.action}
            onValueChange={(v) =>
              setForm((f) => withAction(f, v as DeviceAction))
            }
          >
            <SelectTrigger id="dc-action" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {ACTIONS.map((a) => (
                <SelectItem
                  key={a}
                  value={a}
                  disabled={
                    printer && (a === "read_only" || a === "encrypted_only")
                  }
                >
                  {ACTION_LABELS[a]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <FieldNote>{ACTION_HINTS[form.action]}</FieldNote>
          {show("action")}
        </div>
        <div>
          <FieldLabel htmlFor="dc-group">Applies to</FieldLabel>
          <Select
            value={
              form.scope === "user"
                ? "@user"
                : form.scope === "device"
                  ? "@device"
                  : form.group || "__all__"
            }
            onValueChange={(raw) => {
              const v = raw === "__all__" ? "" : raw;
              const scope: RuleScope =
                v === "@user"
                  ? "user"
                  : v === "@device"
                    ? "device"
                    : v
                      ? "group"
                      : "all";
              setForm((f) => ({
                ...f,
                scope,
                group: scope === "group" ? v : "",
              }));
            }}
          >
            <SelectTrigger id="dc-group" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__all__">All devices</SelectItem>
              {groups.map((g) => (
                <SelectItem key={g.ID} value={g.ID}>
                  {g.Name}
                </SelectItem>
              ))}
              <SelectItem value="@user">One person…</SelectItem>
              <SelectItem value="@device">One computer…</SelectItem>
            </SelectContent>
          </Select>
          {prefill ? (
            <FieldNote>
              {prefill.groupFromDevice
                ? "Set to the group of the computer in the event."
                : "All devices: the computer in the event is in no device group."}
            </FieldNote>
          ) : null}
          {form.scope !== "user" && form.scope !== "device" && form.group ? (
            <FieldNote>
              The group's members are read when the rule is published; a device
              that joins later is covered from the next publish.
            </FieldNote>
          ) : null}
        </div>
      </div>
      {form.scope === "user" ? (
        <div>
          <FieldLabel htmlFor="dc-user">Person</FieldLabel>
          <Input
            id="dc-user"
            value={form.user}
            maxLength={256}
            onChange={(e) => set("user", e.target.value)}
            placeholder="ACME\sanjay.b"
          />
          <FieldNote>
            The user name devices report for the signed-in person, as Events
            shows it; letter case does not matter. The rule applies on any
            computer they use.
          </FieldNote>
          {show("user")}
        </div>
      ) : null}
      {form.scope === "device" ? (
        <div>
          <FieldLabel htmlFor="dc-device">Computer</FieldLabel>
          <Select
            value={form.device || "__none__"}
            onValueChange={(v) => set("device", v === "__none__" ? "" : v)}
          >
            <SelectTrigger id="dc-device" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__none__">Choose a computer</SelectItem>
              {form.device && !devices.some((d) => d.ID === form.device) ? (
                <SelectItem value={form.device}>
                  A computer not in the fleet
                </SelectItem>
              ) : null}
              {[...devices]
                .sort((a, b) =>
                  (a.Hostname ?? "").localeCompare(b.Hostname ?? ""),
                )
                .map((d) => (
                  <SelectItem key={d.ID} value={d.ID}>
                    {d.Hostname}
                  </SelectItem>
                ))}
            </SelectContent>
          </Select>
          <FieldNote>
            Applies on this computer only, whoever signs in.
          </FieldNote>
          {show("device")}
        </div>
      ) : null}
      <div className="grid gap-4 sm:grid-cols-2">
        {canExpire(form.action) ? (
          <div>
            <FieldLabel htmlFor="dc-expiry">Expires</FieldLabel>
            <Hint text={EXPIRY_HINT}>
              <Select
                value={form.expiry}
                onValueChange={(v) => set("expiry", v as ExpiryChoice)}
              >
                <SelectTrigger id="dc-expiry" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {form.expiresAt ? (
                    <SelectItem value="keep">
                      {describeExpiryAt(form.expiresAt, new Date())}
                    </SelectItem>
                  ) : null}
                  {EXPIRY_CHOICES.map((c) => (
                    <SelectItem key={c.value} value={c.value}>
                      {c.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Hint>
          </div>
        ) : form.expiresAt ? (
          <div>
            <FieldNote>
              Only an Allow can expire, so saving this rule removes its end date
              and it applies until you change or remove it.
            </FieldNote>
          </div>
        ) : null}
        {isNew ? (
          <div>
            <FieldLabel htmlFor="dc-stage">Stage</FieldLabel>
            <Hint text={STAGE_HINT}>
              <Select
                value={form.stage}
                onValueChange={(v) => set("stage", v as PolicyStage)}
              >
                <SelectTrigger id="dc-stage" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(["simulate", "notify", "enforce"] as const).map((s) => (
                    <SelectItem key={s} value={s}>
                      {STAGE_LABELS[s]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Hint>
            {prefill ? (
              <FieldNote>
                {prefill.stageFrom
                  ? `The stage of "${prefill.stageFrom.name}", the device rule that decided the event.`
                  : "Simulate: no device rule decided the event."}
              </FieldNote>
            ) : null}
          </div>
        ) : null}
      </div>
      {form.action !== "allow" ? (
        <div>
          <FieldLabel htmlFor="dc-message">
            What the person is told (optional)
          </FieldLabel>
          <Input
            id="dc-message"
            value={form.message}
            maxLength={300}
            onChange={(e) => set("message", e.target.value)}
            placeholder="Leave empty for a message that names this rule and says what to do"
          />
          {show("message")}
        </div>
      ) : null}
      <div className="text-[12.5px] text-foreground-secondary">
        <span className="mb-1 block">Enforced on:</span>
        <span className="flex flex-wrap gap-1">
          {OSES.map((os) => (
            <StatusChip
              key={os}
              variant="tint"
              tone={statusToneOf(outcomeTone(on[os].outcome))}
            >
              {on[os].text}
            </StatusChip>
          ))}
        </span>
      </div>
      <p className="text-[12.5px] text-foreground-secondary" role="note">
        Takes effect after the next publish.
        {isNew ? stageNote(form.stage) : ""}
      </p>
      {touched && !valid ? (
        <FieldNote attention role="status">
          {Object.keys(errors).length === 1
            ? "One field needs fixing before the rule can be saved; it is marked above."
            : `${Object.keys(errors).length} fields need fixing before the rule can be saved; they are marked above.`}
        </FieldNote>
      ) : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={busy}>
          {busy ? "Saving…" : isNew ? "Add rule" : "Save rule"}
        </Button>
        <Button
          type="button"
          variant="outline"
          intent="neutral"
          onClick={onCancel}
        >
          Cancel
        </Button>
      </div>
    </form>
  );
}

import type {
  Device,
  Home,
  Incident,
  OnboardingState,
  PolicyEvidence,
  PolicyInput,
  PlanFeature,
  Summary,
} from "./api";
import type { PatchCompliance } from "./patchLive";
import { incidentByDefault } from "./policyForm";
import { STEPS, type StepID } from "./onboarding";
import { incidentIsOpen } from "./incidentLifecycle";

/**
 * Home's rules, as plain functions: the "Get started" checklist, the first-run
 * "What do you want to protect?" packs, and the four posture cards. Nothing
 * here renders, so the tests call it directly.
 */

/* --- Get started ------------------------------------------------------- */

export type ChecklistId = StepID;

export interface ChecklistStep {
  id: ChecklistId;
  title: string;
  sub: string;
  /** Where the step is done. */
  href: string;
  action: string;
  done: boolean;
  detail: string;
  optional?: boolean;
}

const serverStep = (
  state: OnboardingState | undefined,
  id: OnboardingState["steps"][number]["id"],
) => state?.steps.find((s) => s.id === id);

/** Where each row is done from the Overview card, and its button. */
const CHECKLIST_LINKS: Record<StepID, { href: string; action: string }> = {
  verify_domain: { href: "/welcome?step=domain", action: "Verify" },
  invite_team: { href: "/members", action: "Invite" },
  install_agent: { href: "/devices/add", action: "Add a device" },
  publish_bundle: { href: "/welcome?step=protect", action: "Turn on" },
  siem_or_ticketing: { href: "/siem", action: "Connect" },
  alerts_routed: { href: "/notifications/settings", action: "Choose" },
};

/**
 * The welcome page's six rows (lib/onboarding STEPS), each ticked by the
 * server from what has actually happened, so the Overview card's "N of 6"
 * always equals the welcome page's.
 */
export function checklist(state: OnboardingState | undefined): ChecklistStep[] {
  return STEPS.map((s) => ({
    id: s.id,
    title: s.title,
    sub: s.sub,
    optional: s.optional,
    ...CHECKLIST_LINKS[s.id],
    done: serverStep(state, s.id)?.done ?? false,
    detail: serverStep(state, s.id)?.detail ?? "",
  }));
}

/** Whether Home still shows the checklist: until every step is done, and
 *  never after this person said "not now". */
export function showsChecklist(state: OnboardingState | undefined): boolean {
  if (!state) return false;
  if (state.dismissed) return false;
  // Until every required row is done: the optional SIEM row never keeps it.
  return checklist(state).some((s) => !s.done && !s.optional);
}

/* --- What do you want to protect? -------------------------------------- */

export type PackId = "customer" | "cards" | "health" | "financial" | "code";

export interface ProtectPack {
  id: PackId;
  title: string;
  desc: string;
  /** Built-in detector ids (internal/detection/detectors.go). */
  detectors: readonly string[];
  severity: "medium" | "high" | "critical";
  /** What the policy will do once it leaves Simulate. */
  verdict: "warn" | "block";
  message: string;
}

export const PROTECT_PACKS: readonly ProtectPack[] = [
  {
    id: "customer",
    title: "Customer data",
    desc: "Aadhaar, PAN, passport and voter ID numbers, mobile numbers.",
    detectors: ["aadhaar", "pan", "in_passport", "in_voter_id", "in_mobile"],
    severity: "high",
    verdict: "warn",
    message:
      "This contains customer identity numbers. Check it is going somewhere approved.",
  },
  {
    id: "cards",
    title: "Payment cards",
    desc: "Card numbers that pass the Luhn check, with expiry and CVV nearby.",
    detectors: ["payment_card"],
    severity: "critical",
    verdict: "block",
    message:
      "Card numbers cannot leave the company this way. Use the payment system instead.",
  },
  {
    id: "health",
    title: "Health records",
    desc: "ABHA numbers, medical record numbers and diagnosis codes.",
    detectors: ["abha_number", "medical_record_number", "icd10_code"],
    severity: "high",
    verdict: "warn",
    message:
      "This contains patient health information. Share it only through approved systems.",
  },
  {
    id: "financial",
    title: "Financial data",
    desc: "Bank account numbers with IFSC, UPI IDs, GSTIN, IBAN and SWIFT codes.",
    detectors: [
      "in_bank_account",
      "ifsc",
      "upi_vpa",
      "gstin",
      "iban",
      "swift_bic",
    ],
    severity: "high",
    verdict: "warn",
    message:
      "This contains bank or tax details. Check it is going somewhere approved.",
  },
  {
    id: "code",
    title: "Source code & secrets",
    desc: "Cloud keys, private keys, tokens and database passwords.",
    detectors: [
      "aws_access_key",
      "azure_storage_key",
      "google_api_key",
      "private_key",
      "github_token",
      "slack_token",
      "stripe_live_key",
      "db_connection_string",
      "jwt",
    ],
    severity: "critical",
    verdict: "block",
    message:
      "This contains a key or password. Secrets belong in the vault, not here.",
  },
];

/** The channels a pack watches. AI prompts only where the plan includes
 *  them: the server refuses the channel otherwise. */
export function packChannels(includes: (f: PlanFeature) => boolean): string[] {
  const base = [
    "browser_upload",
    "clipboard",
    "usb",
    "email",
    "cloud_sync",
    "file",
  ];
  return includes("ai_prompt") ? [...base, "ai_prompt"] : base;
}

export function packPolicyName(pack: ProtectPack): string {
  return `Protect ${pack.title.toLowerCase()}`;
}

/**
 * The policy a pack creates: any of its data types, on any watched channel.
 * Created disabled, moved to Simulate, then switched on -- so it can never
 * be live in Enforce, even for a moment, if a later call fails.
 */
export function packPolicy(
  pack: ProtectPack,
  order: number,
  includes: (f: PlanFeature) => boolean = () => true,
): PolicyInput {
  return {
    name: packPolicyName(pack),
    severity: pack.severity,
    eval_order: order,
    enabled: false,
    document: {
      match: {
        all: [
          { channel: packChannels(includes) },
          {
            any: pack.detectors.map((d) => ({
              data: { detector: d, min_count: 1 },
            })),
          },
        ],
      },
      action: {
        verdict: pack.verdict,
        notify_user: true,
        message: pack.message,
        create_incident: incidentByDefault(pack.verdict),
        capture_evidence: "redacted",
      },
    },
  } as PolicyInput;
}

/** The packs chosen that the workspace does not already have, by name. */
export function packsToCreate(
  chosen: readonly PackId[],
  existing: readonly { Name: string }[],
): ProtectPack[] {
  const names = new Set(existing.map((p) => p.Name));
  return PROTECT_PACKS.filter(
    (p) => chosen.includes(p.id) && !names.has(packPolicyName(p)),
  );
}

/**
 * Test data for the "trigger a test event" step. Every number is made up:
 * the Aadhaar numbers pass the Verhoeff checksum and the card the Luhn check
 * (the published Visa test number), so the detectors fire, but none belongs
 * to anyone. Two Aadhaar numbers, because one on its own is held back as a
 * possible transaction reference. The words "test" and "sample" stay off the
 * lines with the numbers: the engine rightly discounts a number labelled as
 * test data on its own line (internal/detection/engine.go negativeContext).
 */
export const TEST_TEXT = [
  "DSS ONE test file. Every number below is made up.",
  "Customer: A. Kumar, Aadhaar 2345 6789 0125",
  "Nominee: R. Kumar, Aadhaar 9876 5432 1096",
  "Card number 4111 1111 1111 1111, expiry 12/30",
].join("\n");

export const TEST_FILE_NAME = "dss-one-test.txt";

/* --- Posture ----------------------------------------------------------- */

export interface PostureCard {
  id: "devices" | "policies" | "patches" | "sla";
  label: string;
  /** 0..100, or undefined when there is nothing to measure yet. */
  percent?: number;
  value: string;
  sub: string;
  href: string;
  tone: "good" | "warning" | "critical" | "neutral";
  /** One sentence on what the card counts, shown as a tooltip on `sub`. */
  hint?: string;
}

const DAY_MS = 24 * 60 * 60 * 1000;

function toneFor(p: number | undefined): PostureCard["tone"] {
  if (p === undefined) return "neutral";
  if (p >= 90) return "good";
  if (p >= 60) return "warning";
  return "critical";
}

const pct = (n: number, d: number) =>
  d > 0 ? Math.round((n / d) * 100) : undefined;

/** Live devices: enrolled and not retired. */
export function liveDevices(devices: readonly Device[]): Device[] {
  return devices.filter((d) => !d.RetiredAt);
}

/** A device is protected when it checked in within a day and runs the latest
 *  published policy version. */
export function isProtected(
  d: Pick<Device, "LastSeenAt" | "BundleVersion">,
  latest: number,
  now: Date,
): boolean {
  if (latest <= 0 || !d.LastSeenAt) return false;
  const seen = new Date(d.LastSeenAt).getTime();
  return now.getTime() - seen < DAY_MS && d.BundleVersion >= latest;
}

/** Devices that check in but run an older policy version than the latest. */
export function outdatedCount(
  devices: readonly Device[],
  latest: number,
  now: Date,
): number {
  if (latest <= 0) return 0;
  return liveDevices(devices).filter(
    (d) =>
      d.LastSeenAt &&
      now.getTime() - new Date(d.LastSeenAt).getTime() < DAY_MS &&
      d.BundleVersion < latest,
  ).length;
}

/**
 * Home's one denominator, from the server's home.Compute (GET /home): the
 * enrolled fleet is the live devices plus the offline ones. A device removed
 * with the uninstall code is in neither, so it never counts towards "devices
 * reporting" or against "devices protected", and the header, the reporting
 * tile and the protected card all count the same devices.
 */
/** Days without a check-in after which the server quarantines a device
 *  (maintenance.StaleAfter). The Devices page chip and Home's caption both
 *  say it from here. */
export const NOT_SEEN_DAYS = 60;

export interface FleetFigures {
  /** Enrolled and not uninstalled: live + offline. */
  fleet: number;
  /** Checked in within the server's window (a day): `live`. */
  reporting: number;
  protected: number;
  /** Not in the reporting window: offline, quarantined ones included. */
  offline: number;
  /** Offline and not seen for NOT_SEEN_DAYS: a subset of `offline`. */
  quarantined: number;
}

/** The "Devices protected" caption: names its denominator, then what holds
 *  the figure down. A zero part is dropped. */
export function fleetCaption(
  f: Pick<FleetFigures, "fleet" | "offline" | "quarantined">,
): string {
  const parts = [`of ${f.fleet} in the fleet`];
  if (f.offline > 0) parts.push(`${f.offline} offline`);
  if (f.quarantined > 0)
    parts.push(`${f.quarantined} not seen in ${NOT_SEEN_DAYS} d`);
  return parts.join(" · ");
}

export const FLEET_HINT =
  "Uninstalled devices are left out. A device is protected only when it is online, in scope of a policy, set to enforce, and on an operating system that can block the operation. Windows and macOS are detection-only for file, USB and share copies, so they are not in this number. Browser uploads are still stopped by the extension.";

export function fleetFigures(c: Home["counts"]): FleetFigures {
  return {
    fleet: c.live + c.offline,
    reporting: c.live,
    protected: c.protected,
    offline: c.offline,
    quarantined: c.quarantined,
  };
}

export function posture(input: {
  summary: Pick<Summary, "bundle_version">;
  devices?: readonly Device[];
  evidence?: readonly PolicyEvidence[];
  enabledPolicyIds?: ReadonlySet<string>;
  incidents?: readonly Incident[];
  /** GET /api/v1/patch/compliance: the figure the Patches page header
   *  shows, computed once on the server from each device's reported
   *  state. Home never recomputes it. */
  patches?: PatchCompliance;
  /** The live devices set to Enforce mode, of the live devices (GET /home's
   *  in_enforce_mode and live): the scale on "Policies enforcing". Unknown
   *  until it loads, and then the card says so rather than score it. */
  devicesEnforcing?: { enforcing: number; live: number };
  /** Ids of devices with a coverage gap (GET /devices/coverage). When given,
   *  a device with a gap does not count as protected. */
  gapped?: ReadonlySet<string>;
  /** The server's "how many devices are protected" (GET /home). When present
   *  it is the answer for the card: one definition of protected, computed on
   *  the server, so Home and the Devices page cannot disagree. */
  protected?: Pick<FleetFigures, "protected" | "fleet"> &
    Partial<Pick<FleetFigures, "offline" | "quarantined">>;
  now: Date;
}): PostureCard[] {
  const cards: PostureCard[] = [];
  const latest = input.summary.bundle_version;

  if (input.protected) {
    const { fleet } = input.protected;
    const p = pct(input.protected.protected, fleet);
    cards.push({
      id: "devices",
      label: "Devices protected",
      percent: p,
      value: fleet === 0 ? "None yet" : `${input.protected.protected}`,
      sub:
        fleet === 0
          ? "Add your first device"
          : fleetCaption({
              fleet,
              offline: input.protected.offline ?? 0,
              quarantined: input.protected.quarantined ?? 0,
            }),
      hint: fleet === 0 ? undefined : FLEET_HINT,
      href: fleet === 0 ? "/devices/add" : "/devices",
      tone: fleet === 0 ? "neutral" : toneFor(p),
    });
  } else if (input.devices) {
    const live = liveDevices(input.devices);
    const ok = live.filter(
      (d) => isProtected(d, latest, input.now) && !input.gapped?.has(d.ID),
    ).length;
    const p = pct(ok, live.length);
    cards.push({
      id: "devices",
      label: "Devices protected",
      percent: p,
      value: live.length === 0 ? "None yet" : `${ok}`,
      sub:
        live.length === 0
          ? "Add your first device"
          : latest <= 0
            ? "Nothing published yet"
            : input.gapped
              ? `of ${live.length} in the fleet · reporting today, on the latest policies, no coverage gaps`
              : `of ${live.length} in the fleet · reporting today, on the latest policies`,
      href: live.length === 0 ? "/devices/add" : "/devices",
      tone: live.length === 0 ? "neutral" : toneFor(p),
    });
  }

  if (input.evidence && input.enabledPolicyIds) {
    const enabled = input.evidence.filter((e) =>
      input.enabledPolicyIds!.has(e.policy_id),
    );
    cards.push(
      policiesCard({
        enabled: enabled.length,
        enforcing: enabled.filter((e) => e.stage === "enforce").length,
        devices: input.devicesEnforcing,
      }),
    );
  }

  if (input.patches) {
    cards.push(patchCard(input.patches));
  }

  if (input.incidents) {
    const open = input.incidents.filter((i) => incidentIsOpen(i.status));
    const late = open.filter(
      (i) =>
        i.sla_due_at && new Date(i.sla_due_at).getTime() < input.now.getTime(),
    ).length;
    const p = pct(open.length - late, open.length);
    cards.push({
      id: "sla",
      label: "Incidents within SLA",
      percent: open.length === 0 ? 100 : p,
      value:
        open.length === 0
          ? "All clear"
          : `${open.length - late} of ${open.length}`,
      sub: late > 0 ? `${late} past due` : "open incidents on time",
      href: late > 0 ? "/incidents?overdue=1" : "/incidents",
      tone: open.length === 0 ? "good" : toneFor(p),
    });
  }

  return cards;
}

/**
 * The "Policies enforcing" card (O1, round 4): a policy only enforces where
 * a device is set to Enforce, so the share is the policies' share in the
 * Enforce stage times the share of devices checking in that are set to
 * Enforce mode -- the server's posture part, figure for figure. With every
 * device in Monitor it reads "4 of 4 set to enforce · 0 of 14 devices
 * enforcing" at 0%.
 */
export function policiesCard(f: {
  enabled: number;
  enforcing: number;
  devices?: { enforcing: number; live: number };
}): PostureCard {
  const base = {
    id: "policies" as const,
    label: "Policies enforcing",
    hint: POLICIES_HINT,
  };
  if (f.enabled === 0)
    return {
      ...base,
      value: "None on",
      sub: "Choose what to protect",
      href: "/welcome?step=protect",
      tone: "neutral",
    };
  const set = `${f.enforcing} of ${f.enabled} set to enforce`;
  if (!f.devices)
    return {
      ...base,
      value: `${f.enforcing} of ${f.enabled}`,
      sub: `${set} · devices in Enforce mode not read yet`,
      href: "/policies",
      tone: "neutral",
    };
  const { enforcing: de, live: dl } = f.devices;
  const scale =
    dl > 0
      ? (Math.min(f.enforcing, f.enabled) / f.enabled) *
        (Math.min(Math.max(de, 0), dl) / dl)
      : 0;
  const percent = Math.round(scale * 100);
  return {
    ...base,
    percent,
    value: `${percent}%`,
    sub:
      dl === 0
        ? `${set} · no device checking in`
        : `${set} · ${de} of ${dl} ${dl === 1 ? "device" : "devices"} enforcing`,
    // Monitor is the right place to start; it is not a failure.
    href: "/policies",
    tone: percent === 0 ? "neutral" : toneFor(percent),
  };
}

export const POLICIES_HINT =
  "Switched-on policies set to Enforce, scaled by the share of devices checking in that are set to Enforce mode: a policy blocks nothing on a device in Monitor.";

/**
 * The "Patch compliance" card: the server's figure as it is (Home and the
 * Patches page header read the same endpoint), and the reasons it is not
 * higher, unknown devices included -- silence never counts as patched.
 */
export function patchCard(c: PatchCompliance): PostureCard {
  const noCatalogue = c.approved_packages === 0;
  const percent = c.percent ?? undefined;
  const parts: string[] = [];
  if (c.missing > 0) parts.push(`${c.missing} missing an approved patch`);
  if (c.unknown > 0) parts.push(`${c.unknown} not confirmed`);
  if (c.kev_outstanding > 0)
    parts.push(
      `${c.kev_outstanding} known-exploited fix${c.kev_outstanding === 1 ? "" : "es"} outstanding`,
    );
  return {
    id: "patches",
    label: "Patch compliance",
    percent: noCatalogue ? undefined : percent,
    value:
      c.total === 0 || percent === undefined
        ? "No devices"
        : noCatalogue
          ? "No catalogue"
          : `${percent}%`,
    sub:
      c.total === 0
        ? "no devices enrolled yet"
        : noCatalogue
          ? "no approved patch yet, so there is nothing to be fully patched against"
          : parts.length > 0
            ? parts.join(" · ")
            : `all ${c.total} devices have every approved patch`,
    href: "/patches/needed",
    // An empty catalogue is not a 100 to celebrate: it is "nothing to measure".
    tone: c.total === 0 || noCatalogue ? "neutral" : toneFor(percent),
  };
}

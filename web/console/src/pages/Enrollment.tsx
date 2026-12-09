import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type FormEvent,
  type RefObject,
} from "react";
import { useSearchParams } from "react-router-dom";
import {
  BadgeCheck,
  Building2,
  CloudDownload,
  Laptop,
  History,
  Info,
  KeyRound,
  LaptopMinimal,
  Plus,
} from "lucide-react";
import {
  api,
  type CreatedToken,
  type EnrollmentToken,
  type SessionInfo,
} from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { fleetFigures } from "../lib/home";
import {
  OS_CHOICES,
  isSingleUse,
  parseAgentSums,
  sumsListMsi,
  tokenStatus,
  type OsId,
} from "../lib/agentInstall";
import { EmptyState, Loading, Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { AVExclusionsCard } from "../components/AVExclusionsCard";
import { StatBand, type StatCell } from "../components/StatBand";
import { FleetInstall } from "../components/AgentInstall";
import { GroupPicker } from "../components/GroupPicker";
import { OneDeviceEnrol } from "../components/OneDeviceEnrol";
import { PackageCards } from "../components/InstallerPackages";
import { agentInstallers, type InstallersManifest } from "../lib/api-p10";
import { EMPTY_MANIFEST, trustSummary } from "../lib/installers";
import { RowMenu } from "../components/RowMenu";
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
import { Button } from "@/components/ui/button";
import { ChoiceCard } from "@/components/ui/choice-card";
import { OsMark } from "../components/OsMark";
import { cn } from "@/lib/utils";
import { CodeBlock } from "@/components/ui/code-block";
import { Hint } from "@/components/ui/hint";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { StatusChip } from "@/components/ui/status-chip";
import { Switch } from "@/components/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";

export type AddMode = "one" | "fleet";

/**
 * Add devices: one machine in a minute, or a fleet.
 *
 * Two paths, kept in the URL (`?mode=one|fleet`) so a link lands on the
 * right one. One device mints a single-use code only when the command is
 * copied, downloaded or sent, and watches the device join; many devices
 * mints a fleet token and shows the command for each management tool. The
 * token list sits underneath both.
 */
export function Enrollment({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const tokens = useAsync(() => api.enrollmentTokens(), [], {
    onUnauthenticated,
  });
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  // The band's enrolled count, from the Overview's own figures: the page
  // reads no device list until a code is in use.
  const home = useAsync(() => api.home(), [], { onUnauthenticated });
  // Whether this deployment serves the agent installer at all (-agent-dist-dir):
  // a read from the sign-in endpoint because it is a fact about the deployment,
  // not the tenant. Absent on a server older than the flag, which then keeps
  // the page's historical wording.
  const methods = useAsync(() => api.authMethods(), []);
  const agentDistributionEnabled = methods.data?.agent_distribution_enabled;
  const { availability, msiHosted } = useAgentAvailability(
    agentDistributionEnabled === true,
  );
  // gaps-p10 (G7): the packaged installers this server lists, with their
  // sizes, versions, checksums and verified signed state.
  const installers = useInstallers(agentDistributionEnabled === true);
  const packageKinds = [
    installers?.installers.some((i) => i.kind === "msi") ? "MSI" : undefined,
    installers?.installers.some((i) => i.kind === "pkg") ? "PKG" : undefined,
  ].filter(Boolean);

  const [params, setParams] = useSearchParams();
  const mode: AddMode = params.get("mode") === "fleet" ? "fleet" : "one";
  const setMode = (next: AddMode) => {
    const p = new URLSearchParams(params);
    p.set("mode", next);
    setParams(p, { replace: true });
  };

  const isAdmin = session.role === "owner" || session.role === "admin";
  const groupList = groups.data ?? [];
  const groupName = (id?: string) =>
    id ? groupList.find((g) => g.ID === id)?.Name : undefined;

  const tokensRef = useRef<HTMLElement>(null);
  const labelRef = useRef<HTMLInputElement>(null);
  const reloadTokens = tokens.reload;
  const onMinted = useCallback(() => reloadTokens(), [reloadTokens]);

  return (
    <>
      <PageHeader
        className="mb-4"
        title="Add devices"
        description="Install the agent on one machine in a minute, or roll it out to your whole fleet."
        actions={
          <Hint text="Jump to the list of enrollment tokens and codes on this page.">
            <Button
              type="button"
              intent="export"
              onClick={() => {
                tokensRef.current?.scrollIntoView({
                  behavior: "smooth",
                  block: "start",
                });
                tokensRef.current?.focus({ preventScroll: true });
              }}
            >
              <History aria-hidden="true" />
              Enrollment tokens
            </Button>
          </Hint>
        }
      />

      <AddDevicesStatBand
        enrolled={home.data ? fleetFigures(home.data.counts).fleet : undefined}
        tokens={tokens.data}
        availability={availability}
        agentDistributionEnabled={agentDistributionEnabled}
        installers={installers}
      />

      <div className="mb-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
        <Hint text="A single-use code for one machine; this page shows it joining.">
          <ChoiceCard
            icon={<LaptopMinimal />}
            tone="indigo"
            title="One device"
            subtitle="Single-use code · you watch it join"
            selected={mode === "one"}
            className={selectedCard(mode === "one")}
            onClick={() => setMode("one")}
          />
        </Hint>
        <Hint text="A token with many uses, and the command for each management tool.">
          <ChoiceCard
            icon={<Building2 />}
            tone="emerald"
            title="Many devices"
            subtitle={
              packageKinds.length > 0
                ? `${packageKinds.join(" and ")} for Intune, Jamf, GPO, images`
                : "Intune, Jamf, GPO, images"
            }
            selected={mode === "fleet"}
            className={selectedCard(mode === "fleet")}
            onClick={() => setMode("fleet")}
          />
        </Hint>
      </div>

      {mode === "one" ? (
        <OneDeviceEnrol
          isAdmin={isAdmin}
          groups={groupList}
          reloadGroups={groups.reload}
          agentDistributionEnabled={agentDistributionEnabled}
          availability={availability}
          installers={installers}
          msiHosted={msiHosted}
          onMinted={onMinted}
        />
      ) : (
        <FleetToken
          isAdmin={isAdmin}
          groups={groupList}
          reloadGroups={groups.reload}
          groupName={groupName}
          agentDistributionEnabled={agentDistributionEnabled}
          msiHosted={msiHosted}
          installers={installers}
          labelRef={labelRef}
          onCreated={onMinted}
        />
      )}

      <TokenList
        sectionRef={tokensRef}
        tokens={tokens.data}
        loading={tokens.loading}
        error={tokens.error}
        reload={tokens.reload}
        isAdmin={isAdmin}
        groupName={groupName}
        onNewFleetToken={() => {
          setMode("fleet");
          // After the form renders.
          setTimeout(() => {
            labelRef.current?.scrollIntoView({
              behavior: "smooth",
              block: "center",
            });
            labelRef.current?.focus({ preventScroll: true });
          }, 0);
        }}
      />
      <AVExclusionsCard onUnauthenticated={onUnauthenticated} />
    </>
  );
}

/**
 * DESIGN-SYSTEM §5's selectable card on this page's two choices: a 10 px
 * radius, a 5 % teal fill and the 5 px 12 % halo around the 1 px ring, as
 * the OS tiles below already draw it.
 */
function selectedCard(on: boolean): string {
  return cn(
    "rounded-[10px]",
    on &&
      "bg-primary/5 shadow-[0_0_0_1px_var(--primary),0_0_0_5px_color-mix(in_srgb,var(--primary)_12%,transparent)]",
  );
}

/**
 * The compact header's stat band (mockup add-devices.html), from what this
 * page already reads and nothing else. The fourth cell is the installers'
 * signed state from installers.json when the server has one ("Signed" only
 * when the build verified every installer's signature), else whether agent
 * downloads are on. A figure still loading, or unknown, is left out rather
 * than shown as zero.
 */
function AddDevicesStatBand({
  enrolled,
  tokens,
  availability,
  agentDistributionEnabled,
  installers,
}: {
  enrolled?: number;
  tokens?: EnrollmentToken[];
  availability?: Record<OsId, string[]>;
  agentDistributionEnabled?: boolean;
  /** This server's installers.json (G7), when it has one. */
  installers?: InstallersManifest;
}) {
  const cells: StatCell[] = [];
  if (enrolled !== undefined) {
    cells.push({
      key: "enrolled",
      icon: <Laptop aria-hidden="true" />,
      tileTone: "c1",
      value: enrolled,
      label: "enrolled",
      hint: "Devices in the fleet, the Overview's count: uninstalled and retired ones are left out.",
      to: "/devices",
    });
  }
  if (tokens) {
    cells.push({
      key: "tokens",
      icon: <KeyRound aria-hidden="true" />,
      tileTone: "c2",
      value: tokens.filter((t) => t.usable).length,
      label: "active tokens",
      hint: "Fleet tokens and single-use codes that can still enroll a device.",
    });
  }
  if (availability) {
    const ready = OS_CHOICES.filter((c) => availability[c.id].length > 0);
    cells.push({
      key: "systems",
      icon: <OsMark os="windows" />,
      tileTone: "sky",
      valueLabel: `${ready.length} OS`,
      label:
        ready.length > 0
          ? `${ready.map((c) => c.name).join(", ")} ready`
          : "no agent published",
      hint: "Systems this server has an agent for, from the checksum list it serves beside the binaries.",
    });
  }
  if (agentDistributionEnabled === true && installers) {
    // add-devices.html's "Signed · installers verified", only when every
    // installer's signature was verified by the build; otherwise it says
    // how many are signed, or that none are.
    const trust = trustSummary(installers);
    cells.push({
      key: "installers",
      icon: <BadgeCheck aria-hidden="true" />,
      tileTone: trust.allSigned ? "ok" : "warn",
      valueLabel: trust.value,
      label: trust.label,
      hint: trust.hint,
    });
  } else if (agentDistributionEnabled !== undefined) {
    cells.push({
      key: "downloads",
      icon: <CloudDownload aria-hidden="true" />,
      tileTone: "emerald",
      valueLabel: agentDistributionEnabled ? "On" : "Off",
      label: "agent downloads",
      hint: agentDistributionEnabled
        ? "This deployment serves the agent installer downloads."
        : "This deployment was started without the agent distribution settings, so it serves no agent; the page still gives the enroll command for an agent copied to the device.",
    });
  }
  if (cells.length === 0) return null;
  return (
    <div className="mb-4" data-testid="add-devices-stat-band">
      <StatBand cells={cells} />
    </div>
  );
}

/**
 * Which systems this server has an agent for, from the SHA256SUMS it serves
 * beside the binaries (the list the install scripts check against). Undefined
 * when downloads are off or the list cannot be read: then no system is marked
 * unavailable, because "unknown" is not "missing".
 */
function useAgentAvailability(enabled: boolean): {
  availability?: Record<OsId, string[]>;
  /** The list names the Windows MSI; false until it is read and does. */
  msiHosted: boolean;
} {
  const [sums, setSums] = useState<Record<OsId, string[]> | undefined>();
  const [msi, setMsi] = useState(false);
  useEffect(() => {
    if (!enabled || typeof fetch === "undefined") return;
    let cancelled = false;
    fetch("/downloads/agent/SHA256SUMS", { credentials: "omit" })
      .then((r) =>
        r.ok ? r.text() : Promise.reject(new Error(String(r.status))),
      )
      .then((text) => {
        const parsed = parseAgentSums(text);
        const any = Object.values(parsed).some((a) => a.length > 0);
        if (cancelled) return;
        if (any) setSums(parsed);
        setMsi(sumsListMsi(text));
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [enabled]);
  return enabled
    ? { availability: sums, msiHosted: msi }
    : { availability: undefined, msiHosted: false };
}

/**
 * This server's installers.json (lib/api-p10.ts). A server with no
 * installers serves an empty manifest; an older one that answers 404 is
 * read the same way: no signed installers published. Undefined while
 * loading, when downloads are off, or when it cannot be read: the page
 * then says nothing about installer packages rather than guessing.
 */
function useInstallers(enabled: boolean): InstallersManifest | undefined {
  const [manifest, setManifest] = useState<InstallersManifest | undefined>();
  useEffect(() => {
    if (!enabled || typeof fetch === "undefined") return;
    let cancelled = false;
    agentInstallers()
      .then((m) => {
        if (!cancelled) setManifest(m ?? EMPTY_MANIFEST);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [enabled]);
  return enabled ? manifest : undefined;
}

/** The server's limit on a fleet token's label (enrollment.go maxTokenLabel). */
const TOKEN_LABEL_MAX = 80;

/** A label with a one-sentence explanation behind an info button. */
/** add-devices.html's field labels: 12 px, muted. */
const FIELD_LABEL = "text-xs font-normal text-muted-foreground";

function FieldLabel({
  htmlFor,
  children,
  hint,
}: {
  htmlFor: string;
  children: string;
  hint: string;
}) {
  return (
    <div className="flex items-center gap-1">
      <Label htmlFor={htmlFor} className={FIELD_LABEL}>
        {children}
      </Label>
      <Hint text={hint}>
        <button
          type="button"
          aria-label={`About ${children.toLowerCase()}`}
          className="inline-flex size-5 items-center justify-center rounded text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        >
          <Info className="size-3.5" aria-hidden="true" />
        </button>
      </Hint>
    </div>
  );
}

function FleetToken({
  isAdmin,
  groups,
  reloadGroups,
  groupName,
  agentDistributionEnabled,
  msiHosted,
  installers,
  labelRef,
  onCreated,
}: {
  isAdmin: boolean;
  groups: { ID: string; Name: string; TenantID: string; CreatedAt: string }[];
  reloadGroups: () => void;
  groupName: (id?: string) => string | undefined;
  agentDistributionEnabled?: boolean;
  /** This server's agent list names the Windows MSI. */
  msiHosted: boolean;
  /** This server's installers.json (G7), when it has one. */
  installers?: InstallersManifest;
  labelRef: RefObject<HTMLInputElement | null>;
  onCreated: () => void;
}) {
  const [created, setCreated] = useState<CreatedToken | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [groupID, setGroupID] = useState("");
  const [extraGroups, setExtraGroups] = useState<string[]>([]);
  const [site, setSite] = useState("");
  const [maxUses, setMaxUses] = useState("50");
  // Counted as typed, so a long label is refused with a reason rather than
  // cut off silently at the limit.
  const [label, setLabel] = useState("");
  const labelLen = [...label.trim()].length;
  const labelTooLong = labelLen > TOKEN_LABEL_MAX;
  const ids = {
    label: useId(),
    labelCount: useId(),
    group: useId(),
    site: useId(),
    max: useId(),
    days: useId(),
  };

  if (!isAdmin) {
    return (
      <Notice tone="warning">
        Creating enrollment tokens requires an admin role. Minting one grants
        the ability to add endpoints to this tenant.
      </Notice>
    );
  }

  const create = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busy) return;
    // Hold the element, not the event. React clears currentTarget once the
    // handler returns, so reaching for it after an await gives null.
    const element = event.currentTarget;
    const form = new FormData(element);
    setBusy(true);
    setError(undefined);
    try {
      const allGroups = [groupID, ...extraGroups].filter(Boolean);
      const token = await api.createEnrollmentToken({
        label: String(form.get("label") ?? "").trim(),
        max_uses: Number(form.get("max_uses") ?? 0),
        expires_in_days: Number(form.get("expires_in_days") ?? 7),
        device_group_id: groupID || undefined,
        device_group_ids: allGroups.length
          ? Array.from(new Set(allGroups))
          : undefined,
        site: site.trim() || undefined,
      });
      setCreated(token);
      onCreated();
      element.reset();
      setLabel("");
      setMaxUses("50");
      setGroupID("");
      setExtraGroups([]);
      setSite("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create token");
    } finally {
      setBusy(false);
    }
  };

  // add-devices.html: the package cards head step 2, before and after the
  // token exists (the packages themselves hold no code).
  const packages =
    agentDistributionEnabled !== false &&
    installers &&
    installers.installers.length > 0 ? (
      <PackageCards
        manifest={installers}
        origin={typeof window === "undefined" ? "" : window.location.origin}
      />
    ) : null;

  return (
    <div className="flex min-w-0 flex-col gap-3">
      {error ? <Notice>{error}</Notice> : null}
      <form
        className="rounded-xl border border-border bg-card px-4 py-3.5 text-card-foreground"
        onSubmit={create}
        aria-labelledby={`${ids.label}-title`}
      >
        <div className="mb-2.5 flex items-center gap-2">
          <StepNumber n={1} />
          <h2 id={`${ids.label}-title`} className="m-0 text-sm font-medium">
            New fleet token
          </h2>
        </div>
        <div className="grid grid-cols-1 items-start gap-3 sm:grid-cols-2 xl:grid-cols-[minmax(0,2fr)_minmax(0,1.6fr)_minmax(0,1fr)_minmax(0,1fr)_auto]">
          <div className="flex min-w-0 flex-col gap-1.5">
            <Label htmlFor={ids.label} className={FIELD_LABEL}>
              Label
            </Label>
            <Input
              ref={labelRef}
              id={ids.label}
              name="label"
              placeholder="Finance laptops"
              required
              // Not only "required": a label of spaces passes that and is
              // stored as a name nobody can see.
              pattern=".*\S.*"
              title={`A name for this token, up to ${TOKEN_LABEL_MAX} characters`}
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              aria-invalid={labelTooLong || undefined}
              aria-describedby={ids.labelCount}
            />
            <span
              id={ids.labelCount}
              className={cn(
                "text-xs tabular-nums",
                labelTooLong ? "text-destructive" : "text-muted-foreground",
              )}
              aria-live="polite"
            >
              {labelTooLong
                ? `Too long: ${labelLen} of ${TOKEN_LABEL_MAX} characters`
                : `${labelLen} of ${TOKEN_LABEL_MAX} characters`}
            </span>
          </div>
          <div className="flex min-w-0 flex-col gap-1.5">
            <FieldLabel
              htmlFor={ids.group}
              hint="Devices that enroll with this token join this group for good; policies can then be published to just that group."
            >
              Group
            </FieldLabel>
            <GroupPicker
              id={ids.group}
              groups={groups}
              value={groupID}
              onChange={setGroupID}
              onCreated={reloadGroups}
              canCreate
              onError={setError}
            />
          </div>
          <div className="flex min-w-0 flex-col gap-1.5">
            <FieldLabel
              htmlFor={ids.max}
              hint="How many devices may enroll with this token; 0 means no limit, which suits golden images but leaves a bearer credential that never runs out."
            >
              Max devices
            </FieldLabel>
            <Input
              id={ids.max}
              name="max_uses"
              type="number"
              min={0}
              max={1000000}
              // Required: an emptied field reads as 0 to the server, and 0
              // means no limit -- an unlimited token nobody asked for.
              required
              value={maxUses}
              onChange={(e) => setMaxUses(e.target.value)}
            />
            {maxUses.trim() === "0" ? (
              <StatusChip tone="warning">Unlimited</StatusChip>
            ) : null}
          </div>
          <div className="flex min-w-0 flex-col gap-1.5">
            <FieldLabel
              htmlFor={ids.days}
              hint="After this many days (1 to 90) the token stops enrolling new devices; enrolled ones are unaffected."
            >
              Expires (days)
            </FieldLabel>
            <Input
              id={ids.days}
              name="expires_in_days"
              type="number"
              min={1}
              max={90}
              required
              defaultValue={7}
            />
          </div>
          <div className="flex flex-col gap-1.5">
            {/* Lines the button up with the inputs, under the labels. */}
            <span aria-hidden="true" className="hidden h-5 xl:block" />
            <Button type="submit" disabled={busy || labelTooLong}>
              <Plus aria-hidden="true" />
              {busy ? "Creating…" : "Create"}
            </Button>
          </div>
        </div>
        <div className="mt-3 grid grid-cols-1 gap-3 border-t border-border/60 pt-3 sm:grid-cols-2">
          <div className="flex min-w-0 flex-col gap-1.5">
            <FieldLabel
              htmlFor={ids.site}
              hint="Optional site code assigned to every device enrolled with this token."
            >
              Site constraint
            </FieldLabel>
            <Input
              id={ids.site}
              name="site"
              placeholder="e.g. BLR-HQ"
              value={site}
              onChange={(e) => setSite(e.target.value)}
            />
          </div>
          {groups.length > 0 ? (
            <div className="flex min-w-0 flex-col gap-1.5">
              <FieldLabel
                htmlFor="extra-groups-list"
                hint="Optional extra groups attached alongside the primary group."
              >
                Additional groups
              </FieldLabel>
              <div className="flex flex-wrap gap-2">
                {groups
                  .filter((g) => g.ID !== groupID)
                  .map((g) => {
                    const checked = extraGroups.includes(g.ID);
                    return (
                      <label
                        key={g.ID}
                        className="flex cursor-pointer items-center gap-1.5 rounded-md border border-border px-2 py-1 text-xs"
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() =>
                            setExtraGroups((cur) =>
                              checked
                                ? cur.filter((id) => id !== g.ID)
                                : [...cur, g.ID],
                            )
                          }
                        />
                        {g.Name}
                      </label>
                    );
                  })}
              </div>
            </div>
          ) : null}
        </div>
        <p className="m-0 mt-3 text-xs text-muted-foreground">
          Prefer a finite cap: a token is a bearer credential that ends up in
          imaging scripts. A device's group is decided once, at enrollment, by
          the token it used.
        </p>
      </form>

      {!created ? (
        // add-devices.html shows step 2 all along: here with the code masked
        // until the token exists (it is shown once, when created).
        <section
          aria-label="Deploy with your tools"
          className="flex min-w-0 flex-col gap-3 rounded-xl border border-border bg-card px-4 py-3.5 text-card-foreground"
        >
          <div className="flex items-center gap-2">
            <StepNumber n={2} />
            <h3 className="m-0 text-sm font-medium">Deploy with your tools</h3>
          </div>
          {packages}
          <div
            className="flex min-w-0 items-center gap-2.5 rounded-[10px] bg-[#0f172a] px-3.5 py-3 font-mono text-[12.5px] text-[#94a3b8]"
            aria-label="Enrollment token, shown once it is created"
          >
            <span aria-hidden="true" className="truncate">
              ••••••••••••••••••••••••
            </span>
          </div>
          <p className="m-0 text-xs text-muted-foreground">
            Create the token above: its code appears here once, with the
            commands for each management tool: Intune, Configuration Manager or
            Group Policy, Jamf, Linux and golden images.
          </p>
        </section>
      ) : null}

      {created ? (
        <section
          aria-label="New fleet token"
          className="flex min-w-0 flex-col gap-3 rounded-xl border border-border bg-card px-4 py-3.5 text-card-foreground"
        >
          <div className="flex items-center gap-2">
            <StepNumber n={2} />
            <h3 className="m-0 text-sm font-medium">Deploy with your tools</h3>
          </div>
          {packages}
          <div className="flex min-w-0 flex-col gap-1.5">
            <div className="text-sm font-medium">
              Copy this now — it will not be shown again.
            </div>
            <p className="m-0 text-xs text-muted-foreground">
              {created.label.trim() || "This token"}
              {groupName(created.device_group_id)
                ? ` enrolls into ${groupName(created.device_group_id)}.`
                : " enrolls tenant-wide."}{" "}
              It is stored only as a hash, so the commands below are the only
              time it is shown.
            </p>
            <CodeBlock code={created.token} label="Enrollment token" />
          </div>
          <FleetInstall
            token={created}
            groupName={groupName(created.device_group_id)}
            agentDistributionEnabled={agentDistributionEnabled}
            msiHosted={msiHosted}
          />
        </section>
      ) : null}
    </div>
  );
}

type TokenFilter = "live" | "ended" | "all";

/** In use: a token that can still enroll a device. Ended: revoked, spent or
 *  expired, kept for the record. */
function tokenFilterOf(token: EnrollmentToken): "live" | "ended" {
  const { label } = tokenStatus(token);
  return label === "Active" || label === "Unlimited" ? "live" : "ended";
}

const SEGMENT_ITEM =
  "h-7 !rounded-[6px] border-0 px-3 text-[13px] font-medium text-foreground-secondary shadow-none hover:bg-[color-mix(in_srgb,var(--primary)_10%,transparent)] hover:text-foreground data-[state=on]:bg-primary data-[state=on]:font-semibold data-[state=on]:text-primary-foreground data-[state=on]:shadow-[0_1px_3px_color-mix(in_srgb,var(--primary)_40%,transparent)]";

function TokenList({
  sectionRef,
  tokens,
  loading,
  error,
  reload,
  isAdmin,
  groupName,
  onNewFleetToken,
}: {
  sectionRef: RefObject<HTMLElement | null>;
  tokens?: EnrollmentToken[];
  loading: boolean;
  error?: string;
  reload: () => void;
  isAdmin: boolean;
  groupName: (id?: string) => string | undefined;
  onNewFleetToken: () => void;
}) {
  const [showSingleUse, setShowSingleUse] = useState(false);
  const [revoking, setRevoking] = useState<EnrollmentToken | undefined>();
  const [revokeError, setRevokeError] = useState<string | undefined>();
  const switchId = useId();
  const headingId = useId();

  const [statusFilter, setStatusFilter] = useState<TokenFilter>("live");

  const all = tokens ?? [];
  const listed = showSingleUse ? all : all.filter((t) => !isSingleUse(t));
  const hidden = all.length - listed.length;
  const hiddenLive = showSingleUse
    ? 0
    : all.filter((t) => isSingleUse(t) && tokenFilterOf(t) === "live").length;
  // Revoked, spent and expired tokens enroll nothing more; they stay one
  // click away for the record instead of crowding the ones still in use.
  const counts = {
    live: listed.filter((t) => tokenFilterOf(t) === "live").length,
    ended: listed.filter((t) => tokenFilterOf(t) === "ended").length,
    all: listed.length,
  };
  const rows =
    statusFilter === "all"
      ? listed
      : listed.filter((t) => tokenFilterOf(t) === statusFilter);

  const revoke = async (token: EnrollmentToken) => {
    setRevokeError(undefined);
    try {
      await api.revokeEnrollmentToken(token.id);
      reload();
    } catch (err) {
      setRevokeError(
        err instanceof Error ? err.message : "Could not revoke token",
      );
    }
  };

  return (
    <section
      ref={sectionRef}
      id="enrollment-tokens"
      tabIndex={-1}
      aria-labelledby={headingId}
      className="mt-6 flex min-w-0 flex-col gap-3 outline-none"
    >
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <h2
          id={headingId}
          className="m-0 mr-auto text-base font-semibold tracking-tight"
        >
          Enrollment tokens
        </h2>
        <ToggleGroup
          type="single"
          size="sm"
          value={statusFilter}
          onValueChange={(v) => {
            // Radix sends "" when the selected segment is clicked again.
            if (v) setStatusFilter(v as TokenFilter);
          }}
          aria-label="Filter tokens by status"
          className="gap-0.5 rounded-md border border-border bg-muted p-[3px]"
        >
          <ToggleGroupItem value="live" className={SEGMENT_ITEM}>
            In use ({counts.live})
          </ToggleGroupItem>
          <ToggleGroupItem value="ended" className={SEGMENT_ITEM}>
            Revoked, spent or expired ({counts.ended})
          </ToggleGroupItem>
          <ToggleGroupItem value="all" className={SEGMENT_ITEM}>
            All ({counts.all})
          </ToggleGroupItem>
        </ToggleGroup>
        <div className="flex items-center gap-2">
          {/* The tooltip sits on a wrapper: as the trigger itself it would
              stamp its own data-state over the switch's checked state. */}
          <Hint text="Codes made on this page for one device (single use) are hidden unless this is on.">
            <span className="inline-flex">
              <Switch
                id={switchId}
                checked={showSingleUse}
                onCheckedChange={setShowSingleUse}
                // The shared track is --input when off, 1.5:1 on a card; a
                // control's boundary needs 3:1, so off reads as slate here.
                className="data-[state=unchecked]:bg-muted-foreground"
              />
            </span>
          </Hint>
          <Label htmlFor={switchId} className="text-sm font-normal">
            Show single-use codes
          </Label>
        </div>
        {isAdmin ? (
          <Button
            type="button"
            intent="approve"
            size="sm"
            onClick={onNewFleetToken}
          >
            <Plus aria-hidden="true" />
            New fleet token
          </Button>
        ) : null}
      </div>

      {revokeError ? <Notice>{revokeError}</Notice> : null}

      {loading && !tokens ? (
        <Loading />
      ) : error ? (
        <Notice>{error}</Notice>
      ) : rows.length === 0 ? (
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <EmptyState>
            {all.length === 0
              ? "No enrollment tokens yet."
              : listed.length === 0
                ? `No fleet tokens. ${hidden} single-use code${hidden === 1 ? " is" : "s are"} hidden.`
                : statusFilter === "live"
                  ? hiddenLive > 0
                    ? `No fleet token is in use. ${hiddenLive} single-use code${hiddenLive === 1 ? " is" : "s are"} still usable; turn on "Show single-use codes" to see ${hiddenLive === 1 ? "it" : "them"}.`
                    : `No token can enroll a device right now. ${counts.ended} revoked, spent or expired token${counts.ended === 1 ? " is" : "s are"} listed under "Revoked, spent or expired".`
                  : "No tokens here."}
          </EmptyState>
        </div>
      ) : (
        <div className="table-wrap overflow-hidden rounded-lg border border-border bg-card shadow-sm [&_th]:bg-head [&_th]:text-xs [&_th]:font-semibold [&_th]:text-foreground-secondary">
          <table className="table-cards">
            <thead>
              <tr>
                <th>Label</th>
                <th>Group</th>
                <th>Uses</th>
                <th>Status</th>
                <th>Expires</th>
                {isAdmin ? (
                  <th>
                    <span className="sr-only">Actions</span>
                  </th>
                ) : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((token) => {
                const status = tokenStatus(token);
                return (
                  <tr key={token.id}>
                    {/* Wraps: tokens made before labels were capped can
                        carry one long enough to push every column after it
                        out of the card. */}
                    <td
                      data-label="Label"
                      data-wide
                      className="max-w-80 [overflow-wrap:anywhere]"
                    >
                      {token.label.trim() || (
                        <span className="text-muted-foreground">
                          unlabelled
                        </span>
                      )}
                    </td>
                    <td
                      data-label="Group"
                      className="text-foreground-secondary"
                    >
                      {(token.device_group_ids &&
                      token.device_group_ids.length > 0
                        ? token.device_group_ids
                            .map((id) => groupName(id) ?? id)
                            .join(", ")
                        : (groupName(token.device_group_id) ?? "Tenant-wide")) +
                        (token.site ? ` · Site ${token.site}` : "")}
                    </td>
                    <td data-label="Uses">
                      <UsesBar uses={token.uses} max={token.max_uses} />
                    </td>
                    <td data-label="Status">
                      <StatusChip tone={status.tone}>{status.label}</StatusChip>
                    </td>
                    <td
                      data-label="Expires"
                      className="whitespace-nowrap text-foreground-secondary"
                      title={absoluteTime(token.revoked_at || token.expires_at)}
                    >
                      {status.label === "Revoked" && token.revoked_at
                        ? `revoked ${relativeTime(token.revoked_at)}`
                        : status.label === "Spent"
                          ? "all uses taken"
                          : status.label === "Expired"
                            ? `expired ${relativeTime(token.expires_at)}`
                            : `expires ${relativeTime(token.expires_at)}`}
                    </td>
                    {isAdmin ? (
                      token.revoked_at ? (
                        <td />
                      ) : (
                        <RowMenu
                          subject={token.label.trim() || "unlabelled token"}
                          items={[
                            {
                              id: "revoke",
                              label: "Revoke…",
                              danger: true,
                              title:
                                "Stop this token enrolling any more devices; it cannot be undone.",
                            },
                          ]}
                          onAction={() => setRevoking(token)}
                        />
                      )
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <AlertDialog
        open={!!revoking}
        onOpenChange={(open) => {
          if (!open) setRevoking(undefined);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              Revoke {revoking?.label.trim() || "this token"}?
            </AlertDialogTitle>
            <AlertDialogDescription>
              No new device can enroll with it. Devices that already enrolled
              stay enrolled. A revoked token cannot be un-revoked.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (revoking) void revoke(revoking);
              }}
            >
              Revoke
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  );
}

/** "12 / 50 used" with a bar; no bar when there is no limit. */
function UsesBar({ uses, max }: { uses: number; max: number }) {
  const text = `${uses} / ${max > 0 ? max : "∞"} used`;
  return (
    <div className="flex min-w-24 flex-col gap-1">
      <span className="whitespace-nowrap text-xs text-foreground-secondary">
        {text}
      </span>
      {max > 0 ? (
        <span
          aria-hidden="true"
          className="block h-1 w-full max-w-28 overflow-hidden rounded-full bg-muted"
        >
          <span
            className="block h-full rounded-full bg-primary"
            style={{ width: `${Math.min(100, (uses / max) * 100)}%` }}
          />
        </span>
      ) : null}
    </div>
  );
}

/** The round step number, drawn as the shared StepCard draws its own. */
function StepNumber({ n }: { n: number }) {
  return (
    <span
      aria-hidden="true"
      className="inline-flex size-[22px] shrink-0 items-center justify-center rounded-full bg-(--tile-indigo-bg) text-xs font-medium text-link"
    >
      {n}
    </span>
  );
}

import { useEffect, useRef, useState, type ReactElement } from "react";
import { Link } from "react-router-dom";
import { Clock, Copy, Download, Folders, QrCode } from "lucide-react";
import {
  api,
  type CreatedToken,
  type Device,
  type DeviceGroup,
} from "../lib/api";
import {
  CODE_PLACEHOLDER,
  DEFAULT_ARCHES,
  EXPIRY_CHOICES,
  OS_CHOICES,
  detectOS,
  findJoinedDevice,
  modeLabel,
  oneDeviceCommand,
  osCaption,
  osDisplay,
  previewCommand,
  type OsId,
} from "../lib/agentInstall";
import { installerFiles } from "../lib/format";
import { encodeQr, qrPath } from "../lib/qr";
import { DownloadsOffNotice, downloadInstaller } from "./AgentInstall";
import { PackageLine, TrustBadge } from "./InstallerPackages";
import type { InstallersManifest } from "../lib/api-p10";
import {
  SCRIPT_TRUST,
  osTrust,
  personalFileName,
  personalInstallers,
  personalLink,
  primaryInstaller,
} from "../lib/installers";
import { GroupPicker } from "./GroupPicker";
import { OsMark } from "./OsMark";
import { Notice } from "./ui";
import { cn } from "@/lib/utils";
import { Button, buttonVariants } from "@/components/ui/button";
import { CodeBlock, COPIED_MS } from "@/components/ui/code-block";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Hint } from "@/components/ui/hint";
import { IconTile } from "@/components/ui/icon-tile";
import { Label } from "@/components/ui/label";
import { LiveStatus } from "@/components/ui/live-status";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { StatusChip } from "@/components/ui/status-chip";
import { StepCard } from "@/components/ui/step-card";

/** How often Step 3 asks whether the code has been used. */
/** The file Download installer saves, per system (installerFiles' names). */
const INSTALLER_NAME: Record<OsId, string> = {
  windows: "Install-DSS-ONE.cmd",
  macos: "Install-DSS-ONE.zip",
  linux: "install-dss-one.sh",
};

export const JOIN_POLL_MS = 3000;
/** After this long with no device, the waiting line says what to check. */
export const JOIN_PATIENCE_MS = 10 * 60_000;

export const NON_ADMIN_REASON = "Ask an admin to create an enrollment code";

/**
 * Add devices › One device: choose the system, run one command, watch the
 * device join.
 *
 * No code exists until the person presses Copy, Download or Send: visiting
 * the page mints nothing. The code is single-use (`max_uses` 1), scoped to
 * the chosen group, with the chosen lifetime; changing either afterwards
 * makes the next copy mint a fresh one. Once it exists, Step 3 polls the
 * token list every three seconds while the page is visible until its use
 * count moves, then finds the device that enrolled with it.
 */
export function OneDeviceEnrol({
  isAdmin,
  groups,
  reloadGroups,
  agentDistributionEnabled,
  availability,
  installers,
  msiHosted = false,
  onMinted,
}: {
  isAdmin: boolean;
  groups: DeviceGroup[];
  reloadGroups: () => void;
  agentDistributionEnabled?: boolean;
  /** Architectures per system from this server's SHA256SUMS; undefined when unknown. */
  availability?: Record<OsId, string[]>;
  /** This server's installers.json (G7): the OS cards' trust chips and the
   *  installer package line. Empty when the server publishes none;
   *  undefined while unknown. */
  installers?: InstallersManifest;
  /** This server's agent list names the Windows MSI (served by its old
   *  name when there is no manifest, so its signature is unrecorded). */
  msiHosted?: boolean;
  /** A code was minted: the token list should reload. */
  onMinted?: () => void;
}) {
  const downloadsOff = agentDistributionEnabled === false;
  const available = (os: OsId) => !availability || availability[os].length > 0;

  const [picked, setPicked] = useState<OsId>(() => detectOS());
  // The visitor's own system can be one this server has no agent for.
  const os: OsId = available(picked)
    ? picked
    : (OS_CHOICES.find((c) => available(c.id))?.id ?? picked);
  const choice = OS_CHOICES.find((c) => c.id === os)!;

  const [groupId, setGroupId] = useState("");
  const [expiryDays, setExpiryDays] = useState<number>(EXPIRY_CHOICES[0].days);
  const [token, setToken] = useState<CreatedToken | undefined>();
  const [minted, setMinted] = useState<
    { at: number; groupId: string } | undefined
  >();
  const [joined, setJoined] = useState<Device | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [copied, setCopied] = useState(false);
  const [qrOpen, setQrOpen] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const pending = useRef<Promise<CreatedToken> | undefined>(undefined);
  const copiedTimer = useRef<ReturnType<typeof setTimeout> | undefined>(
    undefined,
  );
  useEffect(() => () => clearTimeout(copiedTimer.current), []);

  const groupName = (id: string) =>
    id ? (groups.find((g) => g.ID === id)?.Name ?? "a group") : "Tenant-wide";
  const expiryLabel =
    EXPIRY_CHOICES.find((e) => e.days === expiryDays)?.label ??
    `${expiryDays} days`;

  // A new group or lifetime is a new code: the next press mints it.
  const reset = () => {
    pending.current = undefined;
    setToken(undefined);
    setMinted(undefined);
    setJoined(undefined);
    setError(undefined);
  };

  /** The code, minted once, on the first action that needs it. */
  const mint = (): Promise<CreatedToken> => {
    if (token) return Promise.resolve(token);
    if (!pending.current) {
      const forGroup = groupId;
      pending.current = api
        .createEnrollmentToken({
          label: `One device · ${choice.name}`,
          max_uses: 1,
          expires_in_days: expiryDays,
          device_group_id: forGroup || undefined,
        })
        .then((t) => {
          setToken(t);
          setMinted({ at: Date.now(), groupId: forGroup });
          setNow(Date.now());
          onMinted?.();
          return t;
        })
        .catch((err) => {
          pending.current = undefined;
          throw err;
        });
    }
    return pending.current;
  };

  /** The command for this system with the code in it, minting it if need be. */
  const commandText = async (): Promise<string> => {
    setError(undefined);
    try {
      const result = oneDeviceCommand(await mint(), os);
      if (result.kind === "unavailable") throw new Error(result.reason);
      return result.command;
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Could not create the code";
      setError(message);
      throw err;
    }
  };

  const copyCommand = async () => {
    try {
      const text = await commandText();
      await navigator.clipboard.writeText(text);
      setCopied(true);
      clearTimeout(copiedTimer.current);
      copiedTimer.current = setTimeout(() => setCopied(false), COPIED_MS);
    } catch {
      setCopied(false);
    }
  };

  // The real installer with the code carried in the download, where this
  // server hosts one: the person double-clicks it and approves the
  // administrator prompt, nothing else.
  const personal = personalInstallers(installers, os);
  const [linkCopied, setLinkCopied] = useState(false);
  const personalURL = async (file: string): Promise<string> => {
    const t = await mint();
    const code = t.enrolment_code ?? "";
    const base = t.installer_url || origin;
    if (!code) throw new Error("This code cannot be put in a download link.");
    return personalLink(base, code, file);
  };
  const downloadPersonal = async (file: string) => {
    setError(undefined);
    try {
      // A plain navigation, not a script-made file, so the browser records
      // where the download came from; the installer reads the code there.
      window.location.assign(await personalURL(file));
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not create the code",
      );
    }
  };
  const copyLink = async (file: string) => {
    setError(undefined);
    try {
      await navigator.clipboard.writeText(await personalURL(file));
      setLinkCopied(true);
      setTimeout(() => setLinkCopied(false), COPIED_MS);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not copy the link");
    }
  };

  const download = async () => {
    setError(undefined);
    if (personal.length > 0) {
      await downloadPersonal(personal[0]!.file);
      return;
    }
    try {
      const t = await mint();
      const file = installerFiles(t).find((f) => f.platform === choice.name);
      if (!file) {
        setError(
          "This server does not host the agent, so there is no installer file to build. Copy the command instead.",
        );
        return;
      }
      downloadInstaller(file);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not create the code",
      );
    }
  };

  const [qrText, setQrText] = useState<string | undefined>();
  const sendToDevice = async () => {
    try {
      setQrText(
        personal.length > 0
          ? await personalURL(personal[0]!.file)
          : await commandText(),
      );
      setQrOpen(true);
    } catch (err) {
      // commandText says why itself; the download link does not.
      if (personal.length > 0) {
        setError(
          err instanceof Error ? err.message : "Could not create the code",
        );
      }
    }
  };

  // Step 3: once a code exists, ask every three seconds (while the page is
  // visible) whether it has been used, then which device it brought in.
  useEffect(() => {
    if (!token || !minted || joined) return;
    let cancelled = false;
    let inFlight = false;
    const tick = async () => {
      setNow(Date.now());
      if (inFlight || document.visibilityState === "hidden") return;
      inFlight = true;
      try {
        const tokens = await api.enrollmentTokens();
        const row = tokens.find((t) => t.id === token.id);
        if (!row || row.uses < 1 || cancelled) return;
        const device = findJoinedDevice(
          await api.devices(),
          minted.groupId,
          minted.at,
        );
        if (device && !cancelled) {
          setJoined(device);
          onMinted?.();
        }
      } catch {
        // A failed poll is retried on the next tick.
      } finally {
        inFlight = false;
      }
    };
    const id = setInterval(() => void tick(), JOIN_POLL_MS);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [token, minted, joined, onMinted]);

  // The joined line's "n s ago" keeps counting.
  useEffect(() => {
    if (!joined) return;
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, [joined]);

  const origin = typeof window === "undefined" ? "" : window.location.origin;
  const shown = (() => {
    if (!token) return previewCommand(os, downloadsOff, origin);
    const result = oneDeviceCommand(token, os);
    return result.kind === "unavailable" ? undefined : result.command;
  })();
  const unavailableReason =
    token && oneDeviceCommand(token, os).kind === "unavailable"
      ? (oneDeviceCommand(token, os) as { reason: string }).reason
      : undefined;
  const placeholderNote = !token ? (
    <p className="m-0 mt-1.5 text-xs text-muted-foreground">
      <span className="font-mono">{CODE_PLACEHOLDER}</span> is the single-use
      code. It is made when you copy, download or send the command, not before.
    </p>
  ) : null;

  const pkg = primaryInstaller(installers, os);

  const waitingTooLong = !!minted && now - minted.at >= JOIN_PATIENCE_MS;
  const joinedAgo = joined
    ? Math.max(
        0,
        Math.round((now - new Date(joined.EnrolledAt).getTime()) / 1000),
      )
    : 0;

  const adminOnly = (node: ReactElement) =>
    isAdmin ? (
      node
    ) : (
      <Hint text={NON_ADMIN_REASON}>
        <span className="inline-flex" tabIndex={0}>
          {node}
        </span>
      </Hint>
    );

  return (
    <div className="flex min-w-0 flex-col gap-3">
      {error ? <Notice>{error}</Notice> : null}

      <StepCard step={1} title="Choose the system">
        <div
          role="radiogroup"
          aria-label="System"
          className="grid grid-cols-1 gap-2.5 sm:grid-cols-3 max-sm:gap-0 max-sm:rounded-[10px] max-sm:border max-sm:border-border max-sm:px-3"
        >
          {OS_CHOICES.map((c) => {
            const ok = available(c.id);
            const selected = os === c.id;
            const arches = availability?.[c.id] ?? DEFAULT_ARCHES[c.id];
            const trust = ok ? osTrust(installers, c.id, msiHosted) : undefined;
            return (
              <button
                key={c.id}
                type="button"
                role="radio"
                aria-checked={selected}
                disabled={!ok}
                data-os={c.id}
                title={
                  trust ? `${c.name}: ${trust.label}. ${trust.hint}` : undefined
                }
                onClick={() => setPicked(c.id)}
                className={cn(
                  "flex min-w-0 items-center gap-3.5 rounded-[10px] border border-border bg-card px-4 py-3.5 text-left outline-none transition-[border-color,box-shadow,background-color]",
                  // RESPONSIVE §3: below 640 a radio list, not stacked cards.
                  "max-sm:gap-3 max-sm:rounded-none max-sm:border-0 max-sm:border-b max-sm:bg-transparent max-sm:px-1 max-sm:py-2.5 max-sm:shadow-none max-sm:last:border-b-0",
                  "hover:border-input focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background",
                  "disabled:cursor-not-allowed disabled:hover:border-border",
                  // DESIGN-SYSTEM §5 selectable card: teal border, 1 px ring
                  // plus a 5 px halo, a 5 % teal fill.
                  selected &&
                    "border-primary bg-primary/5 shadow-[0_0_0_1px_var(--primary),0_0_0_5px_color-mix(in_srgb,var(--primary)_12%,transparent)] hover:border-primary",
                )}
              >
                <span
                  aria-hidden="true"
                  className={cn(
                    "hidden size-[18px] shrink-0 rounded-full border-2 max-sm:inline-block",
                    selected
                      ? "border-primary shadow-[inset_0_0_0_3px_var(--card)] bg-primary"
                      : "border-input",
                  )}
                />
                <IconTile
                  tone={c.id}
                  className={cn(
                    ok ? undefined : "bg-muted text-foreground-secondary",
                    "max-sm:size-8",
                  )}
                >
                  <OsMark os={c.id} />
                </IconTile>
                <span className="flex min-w-0 flex-col">
                  <span className="text-sm leading-[21px] font-semibold">
                    {c.name}
                  </span>
                  <span className="text-xs leading-[18px] text-muted-foreground">
                    {ok
                      ? (c.versions ?? osCaption(c, []))
                      : "Not available on this server"}
                  </span>
                  {ok && arches.length > 0 ? (
                    <span className="mt-1 flex flex-wrap gap-1">
                      {arches.map((a) => (
                        <span
                          key={a}
                          className="inline-flex h-[22px] items-center rounded-[6px] border border-border px-2 text-[13px] font-medium text-foreground-secondary max-sm:h-[18px] max-sm:px-1.5 max-sm:text-[11px]"
                        >
                          {a}
                        </span>
                      ))}
                    </span>
                  ) : null}
                </span>
                {trust ? (
                  <TrustBadge
                    trust={trust}
                    plain
                    className="ml-auto self-start"
                  />
                ) : null}
              </button>
            );
          })}
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
          <span className="inline-flex items-center gap-1.5">
            <Folders className="size-3.5" aria-hidden="true" />
            Group:{" "}
            <span className="font-medium text-foreground">
              {groupName(groupId)}
            </span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <Clock className="size-3.5" aria-hidden="true" />
            Code expires in {expiryLabel}
          </span>
          {isAdmin ? (
            <ChangePopover
              groups={groups}
              groupId={groupId}
              expiryDays={expiryDays}
              onGroup={(g) => {
                setGroupId(g);
                if (g !== groupId) reset();
              }}
              onExpiry={(d) => {
                setExpiryDays(d);
                if (d !== expiryDays) reset();
              }}
              reloadGroups={reloadGroups}
              onError={setError}
            />
          ) : null}
        </div>
      </StepCard>

      <StepCard
        step={2}
        title={downloadsOff ? "Run this on the device" : "Install it"}
        hint={downloadsOff ? "as administrator, or with sudo" : undefined}
      >
        {downloadsOff ? (
          <DownloadsOffNotice>
            <div className="mt-2 text-xs">
              Until then, put the agent on the device from your release bundle
              and enroll it with this:
            </div>
            {shown ? (
              <CodeBlock
                className="mt-1.5"
                code={shown}
                label="Enroll command"
                onCopy={isAdmin ? commandText : undefined}
                disabledReason={isAdmin ? undefined : NON_ADMIN_REASON}
              />
            ) : null}
            {placeholderNote}
          </DownloadsOffNotice>
        ) : (
          <>
            {/* add-devices.html: the installer file first, with its
                download and Send to device; the command below it. */}
            <div className="flex flex-wrap items-center gap-3">
              <IconTile tone="sky">
                <Download aria-hidden="true" />
              </IconTile>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-1.5 text-sm leading-[21px] font-semibold">
                  {personal.length > 0
                    ? personalFileName(personal[0]!)
                    : INSTALLER_NAME[os]}
                  {personal.length > 0 ? null : (
                    <TrustBadge trust={SCRIPT_TRUST[os]} />
                  )}
                </div>
                <div className="text-xs leading-[18px] text-muted-foreground">
                  {personal.length > 0
                    ? `${choice.name} installer · the person double-clicks it and approves the administrator prompt. The download carries this code, so the device joins this workspace${groupId ? ` in ${groupName(groupId)}` : ""} and no other`
                    : `${choice.name} installer · your single-use code is built in, so the person just runs it`}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {adminOnly(
                  <Button
                    type="button"
                    onClick={() => void download()}
                    disabled={!isAdmin || (personal.length === 0 && !shown)}
                  >
                    <Download aria-hidden="true" />
                    Download installer
                  </Button>,
                )}
                {personal.length > 0
                  ? adminOnly(
                      <Button
                        type="button"
                        intent="share"
                        onClick={() => void copyLink(personal[0]!.file)}
                        disabled={!isAdmin}
                      >
                        <Copy aria-hidden="true" />
                        {linkCopied ? "Link copied" : "Copy download link"}
                      </Button>,
                    )
                  : null}
                {isAdmin ? (
                  <Hint
                    text={
                      personal.length > 0
                        ? "Show the download link as a QR code."
                        : "Show the command as a QR code, so a phone can carry it to the machine."
                    }
                  >
                    <Button
                      type="button"
                      intent="neutral"
                      onClick={() => void sendToDevice()}
                      disabled={personal.length === 0 && !shown}
                    >
                      <QrCode aria-hidden="true" />
                      Send to device
                    </Button>
                  </Hint>
                ) : (
                  adminOnly(
                    <Button type="button" intent="neutral" disabled>
                      <QrCode aria-hidden="true" />
                      Send to device
                    </Button>,
                  )
                )}
              </div>
            </div>
            {personal.length > 1 ? (
              <p className="mt-2 mb-0 text-xs text-muted-foreground">
                Fedora, RHEL or SUSE:{" "}
                <button
                  type="button"
                  className="underline"
                  disabled={!isAdmin}
                  onClick={() => void downloadPersonal(personal[1]!.file)}
                >
                  download the .rpm instead
                </button>
              </p>
            ) : null}
            {/* With an installer that carries the code, the download is the
                whole install: no command line is offered alongside it. */}
            {personal.length > 0 ? null : (
              <>
                <p className="mt-4 mb-1.5 text-xs text-muted-foreground">
                  Or run this {choice.hint}:
                </p>
                {shown ? (
                  <CodeBlock
                    code={shown}
                    label={`${choice.name} command`}
                    onCopy={isAdmin ? commandText : undefined}
                    disabledReason={isAdmin ? undefined : NON_ADMIN_REASON}
                  />
                ) : (
                  <p className="m-0 text-sm text-foreground-secondary">
                    {unavailableReason}
                  </p>
                )}
                {placeholderNote}
                <div className="mt-2.5 flex flex-wrap items-center gap-2">
                  {adminOnly(
                    <Button
                      type="button"
                      size="sm"
                      intent="share"
                      onClick={() => void copyCommand()}
                      disabled={!isAdmin || !shown}
                    >
                      <Copy aria-hidden="true" />
                      {copied ? "Copied" : "Copy command"}
                    </Button>,
                  )}
                  <span aria-live="polite" className="sr-only">
                    {copied ? "Command copied" : ""}
                  </span>
                </div>
                {pkg ? (
                  <PackageLine
                    installer={pkg}
                    howToEnrol={
                      os === "windows"
                        ? "enrolls with msiexec /i … TOKEN=<code>"
                        : "enrolls from TOKEN=<code> in /etc/dssone/agent.env"
                    }
                  />
                ) : null}
              </>
            )}
          </>
        )}
      </StepCard>

      <StepCard step={3} title="Device joins">
        {!token ? (
          <p className="m-0 text-sm text-foreground-secondary">
            {isAdmin
              ? personal.length > 0
                ? "Download the installer or send its link first; this step then follows the code until a device uses it."
                : "Copy, download or send the command first; this step then follows the code until a device uses it."
              : "Once an admin's code is run on a device, it appears on the Devices page."}
          </p>
        ) : (
          <LiveStatus
            done={!!joined}
            waiting={
              waitingTooLong
                ? personal.length > 0
                  ? "No device yet. Check the installer was run and the administrator prompt approved."
                  : "No device yet. Check the command ran as administrator (or with sudo)."
                : "Waiting for the device to check in… this page updates by itself."
            }
            title={joined ? `${joined.Hostname} joined` : undefined}
            meta={
              joined
                ? `${osDisplay(joined.OS, joined.OSVersion).name} · ${groupName(minted?.groupId ?? "")} · ${
                    joinedAgo < 120
                      ? `${joinedAgo} s ago`
                      : `${Math.round(joinedAgo / 60)} min ago`
                  }`
                : undefined
            }
            chip={
              joined ? (
                <StatusChip tone="success">{modeLabel(joined.Mode)}</StatusChip>
              ) : undefined
            }
            action={
              joined ? (
                <Link
                  className={buttonVariants({ intent: "neutral", size: "sm" })}
                  to={`/devices?device=${encodeURIComponent(joined.ID)}`}
                >
                  Open device
                </Link>
              ) : undefined
            }
          />
        )}
        {waitingTooLong && !joined ? <Troubleshooting os={os} /> : null}
        {joined ? (
          <Button
            type="button"
            variant="link"
            size="sm"
            className="mt-2 px-0"
            onClick={reset}
          >
            Add another device
          </Button>
        ) : null}
      </StepCard>

      <Dialog open={qrOpen} onOpenChange={setQrOpen}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>Send to device</DialogTitle>
            <DialogDescription>
              {personal.length > 0
                ? "Scan it with a phone to carry the download link to the machine. It holds the single-use code: whoever opens the link can enroll one device."
                : `Scan it with a phone to carry the command to the machine, then run it there ${choice.hint}. It holds the single-use code: whoever scans it can enroll one device.`}
            </DialogDescription>
          </DialogHeader>
          {qrText ? <QrImage text={qrText} /> : null}
        </DialogContent>
      </Dialog>
    </div>
  );
}

/** Dark modules on white in both themes: scanners expect it. */
function QrImage({ text }: { text: string }) {
  let qr;
  try {
    qr = encodeQr(text);
  } catch {
    return (
      <p className="m-0 text-sm text-foreground-secondary">
        This command is too long for a QR code. Copy it instead.
      </p>
    );
  }
  const side = qr.size + 8;
  return (
    <svg
      role="img"
      aria-label="QR code of the install command"
      viewBox={`0 0 ${side} ${side}`}
      shapeRendering="crispEdges"
      className="mx-auto aspect-square w-full max-w-64 rounded-md"
    >
      <rect width={side} height={side} fill="#ffffff" />
      <path d={qrPath(qr, 4)} fill="#000000" />
    </svg>
  );
}

function ChangePopover({
  groups,
  groupId,
  expiryDays,
  onGroup,
  onExpiry,
  reloadGroups,
  onError,
}: {
  groups: DeviceGroup[];
  groupId: string;
  expiryDays: number;
  onGroup: (groupId: string) => void;
  onExpiry: (days: number) => void;
  reloadGroups: () => void;
  onError: (message: string) => void;
}) {
  return (
    <Popover>
      <Hint text="Choose the device group this code enrolls into and how long it stays valid.">
        <PopoverTrigger asChild>
          <Button
            type="button"
            variant="link"
            size="sm"
            className="h-auto px-0 text-xs"
          >
            Change
          </Button>
        </PopoverTrigger>
      </Hint>
      <PopoverContent
        align="start"
        className="flex w-80 max-w-[calc(100vw-2rem)] flex-col gap-3"
      >
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="one-device-group">Device group</Label>
          <GroupPicker
            id="one-device-group"
            groups={groups}
            value={groupId}
            onChange={onGroup}
            onCreated={reloadGroups}
            canCreate
            onError={onError}
          />
          <p className="m-0 text-xs text-muted-foreground">
            A device's group is decided once, at enrollment, by the code it
            used; policies can then be published to just that group.
          </p>
        </div>
        <div className="flex flex-col gap-1.5">
          <Label htmlFor="one-device-expiry">Code expires in</Label>
          <Select
            value={String(expiryDays)}
            onValueChange={(v) => onExpiry(Number(v))}
          >
            <SelectTrigger id="one-device-expiry" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {EXPIRY_CHOICES.map((e) => (
                <SelectItem key={e.days} value={String(e.days)}>
                  {e.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <p className="m-0 text-xs text-muted-foreground">
            An unused code stops working after this; a used one already has.
          </p>
        </div>
      </PopoverContent>
    </Popover>
  );
}

/** What to check when the code has not been used after ten minutes. */
function Troubleshooting({ os }: { os: OsId }) {
  return (
    <details className="mt-2 text-xs text-foreground-secondary">
      <summary className="cursor-pointer text-link">Troubleshooting</summary>
      <ul className="m-0 mt-1.5 flex list-disc flex-col gap-1 pl-5">
        <li>
          {os === "windows"
            ? "Run PowerShell as administrator; without it the agent installs for the signed-in user only."
            : "Keep sudo in the command; without it the agent installs for this user only."}
        </li>
        <li>
          The device needs outbound HTTPS to this server's agent address,
          directly or through a proxy.
        </li>
        <li>
          On the device, <code>dssone-agent status</code> says whether it
          enrolled; a used-up, expired or revoked code is the usual reason it
          did not.
        </li>
      </ul>
    </details>
  );
}

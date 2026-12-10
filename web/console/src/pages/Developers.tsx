import { useEffect, useState, type FormEvent } from "react";
import { Link, useLocation } from "react-router-dom";
import { motion } from "motion/react";
import {
  ArrowRight,
  Ban,
  Check,
  ClockAlert,
  Copy,
  Gauge,
  KeyRound,
  Webhook,
  Activity,
} from "lucide-react";
import { p9Api, bucketByLocalDay, type ApiUsage } from "../lib/api-p9";
import {
  api,
  type APIKey,
  type APIKeyLimits,
  type APIKeyList,
  type SessionInfo,
} from "../lib/api";
import { WebhooksSection, type WebhooksSummary } from "./Webhooks";
import { ServiceAccountsCard } from "../components/ServiceAccounts";
import {
  API_KEY_SCOPES,
  scimBaseUrl,
  DEFAULT_SCOPES,
  EXPIRY_OPTIONS,
  EXPIRY_WARN_DAYS,
  canCreate,
  expiryState,
  keyPrefixDisplay,
  scopesLabel,
  toggleScope,
} from "../lib/apiKeys";
import { describeUserAgent, relativeTime } from "../lib/format";
import { heldAccountMessage } from "../lib/api-p8";
import { useAsync, type AsyncState } from "../lib/useAsync";
import { Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { InfoTooltip } from "../components/InfoTooltip";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { IconTile } from "@/components/ui/icon-tile";
import { StatusChip } from "@/components/ui/status-chip";
import { Checkbox } from "@/components/ui/checkbox";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { cn } from "@/lib/utils";

type Message = { tone: "success" | "warning" | "error"; text: string };

/**
 * API & developers: programmatic access to this workspace.
 *
 * The keys table is the page's main block: scoped API keys, each shown by
 * its stored prefix only, with the one-time secret banner above it right
 * after a create. Below it, the webhooks half (built separately as
 * `Webhooks.tsx` and mounted for owners and admins; other roles see why
 * not rather than an empty card) beside the request limit every key runs
 * under, in the slot the board gives an API-usage chart.
 *
 * No "API docs" button: the board links one, and the server has no /docs
 * route to point it at yet. A dead link is worse than no button.
 */
export function Developers({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [msg, setMsg] = useState<Message | undefined>();
  // Webhook endpoints receive every event the workspace emits, so the
  // block is an owner-or-admin control, as the server's routes are.
  const isAdmin = session.role === "owner" || session.role === "admin";
  const isOwner = session.role === "owner";
  // Sign-in & SSO links here as #service-accounts; the router does not
  // scroll to a hash by itself.
  const { hash } = useLocation();
  useEffect(() => {
    if (hash === "#service-accounts")
      document
        .getElementById("service-accounts")
        ?.scrollIntoView?.({ block: "start" });
  }, [hash]);

  // Listing and creating keys are an owner's or admin's (the server's
  // requireAdmin); anyone else who opens the page by URL -- an auditor, say
  // -- gets a read-only page, not a Create key form that can only fail.
  const keys = useAsync(
    () =>
      isAdmin
        ? api.apiKeys()
        : Promise.resolve({ keys: [] } as unknown as Awaited<
            ReturnType<typeof api.apiKeys>
          >),
    [isAdmin],
    { onUnauthenticated },
  );
  const limits = useAsync(() => api.apiKeyLimits(), [], { onUnauthenticated });
  // API usage (GC9): calls per key, counted by the server per hour. The
  // 7-day read also feeds the stat; the card can switch to 24 hours.
  const [usageRange, setUsageRange] = useState<"24h" | "7d">("7d");
  const usage7 = useAsync(
    () =>
      isAdmin
        ? p9Api.apiUsage("7d").catch(() => undefined)
        : Promise.resolve(undefined),
    [isAdmin],
    { onUnauthenticated },
  );
  const usage24 = useAsync(
    () =>
      isAdmin && usageRange === "24h"
        ? p9Api.apiUsage("24h").catch(() => undefined)
        : Promise.resolve(undefined),
    [isAdmin, usageRange],
    { onUnauthenticated },
  );
  const usage = usageRange === "24h" ? usage24 : usage7;
  const [hooks, setHooks] = useState<WebhooksSummary | undefined>();

  const [creating, setCreating] = useState(false);
  const [secret, setSecret] = useState<
    { token: string; id: string; name: string } | undefined
  >();

  const stagger = useStaggerContainer();
  const rows = keys.data?.keys ?? [];
  const now = Date.now();
  const active = rows.filter((k) => k.usable);
  const expiringSoon = active.filter((k) => {
    if (!k.expires_at) return false;
    const at = new Date(k.expires_at).getTime();
    return (
      !Number.isNaN(at) && at > now && at - now < EXPIRY_WARN_DAYS * DAY_MS
    );
  });
  const req = limits.data?.requests;

  const cells: StatCell[] = [
    {
      key: "active",
      icon: <KeyRound />,
      tileTone: "primary",
      value: active.length,
      label: active.length === 1 ? "active key" : "active keys",
      hint: "Keys that are neither revoked nor expired.",
    },
    {
      key: "expiring",
      icon: <ClockAlert />,
      tileTone: "warn",
      value: expiringSoon.length,
      label: `expire${expiringSoon.length === 1 ? "s" : ""} within ${EXPIRY_WARN_DAYS} days`,
      hint: `Active keys whose expiry date is less than ${EXPIRY_WARN_DAYS} days away.`,
    },
    isAdmin
      ? {
          key: "webhooks",
          icon: <Webhook />,
          tileTone: "c2",
          ...(hooks
            ? { value: hooks.endpoints }
            : { valueLabel: "—", countUp: false }),
          label: hooks
            ? `webhook${hooks.endpoints === 1 ? "" : "s"} · ${hooks.failing} failing`
            : "webhooks",
          hint: "Webhook endpoints in this workspace, and how many are flagged failing after three failed deliveries in a row.",
        }
      : {
          key: "webhooks",
          icon: <Webhook />,
          tileTone: "c2",
          valueLabel: "—",
          countUp: false,
          label: "webhooks",
          hint: "Only owners and admins can see webhook endpoints.",
        },
    usage7.data
      ? {
          key: "calls",
          icon: <Activity />,
          tileTone: "c3",
          value: usage7.data.total,
          label: "API calls in 7 days",
          hint: "Calls made with API keys in the last 7 days, counted by the server as each one is answered; console use isn't counted.",
        }
      : {
          key: "limit",
          icon: <Gauge />,
          tileTone: "c3",
          ...(req ? { value: req.limit } : { valueLabel: "—", countUp: false }),
          label: req
            ? `requests per key per ${req.window_seconds}s`
            : "request limit per key",
          hint: "The most requests one key may make in each rolling window.",
        },
  ];

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div
        variants={StaggerChildVariants}
        className="flex flex-col gap-5"
      >
        <PageHeader
          title="API & developers"
          description="Keys, service accounts and webhooks for your own tools. A key acts for the whole workspace, so give each one only the scopes it needs."
          actions={
            <InfoTooltip
              text={
                !isAdmin
                  ? "Only owners and admins can create API keys."
                  : secret
                    ? "Store the key shown below and tick the box first; you won't see it again."
                    : "Opens the form for a new key. You see its secret once; after that only dsdlp_sat_ and the next 8 characters are shown."
              }
            >
              {/* While a new key's secret is on screen and not yet marked as
                  stored, a second create would replace it unseen: the
                  button waits for the tick (MOCK-AUDIT-E NEW 1). A disabled
                  button takes no hover, so the span carries the tooltip. */}
              <span className="inline-flex" tabIndex={!isAdmin ? 0 : undefined}>
                <Button
                  aria-expanded={creating}
                  disabled={!!secret || !isAdmin}
                  onClick={() => setCreating(!creating)}
                >
                  <KeyRound aria-hidden="true" />
                  Create key
                </Button>
              </span>
            </InfoTooltip>
          }
        />
        <StatBand cells={cells} loading={keys.loading && !keys.data} />
      </motion.div>

      {msg ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice tone={msg.tone}>{msg.text}</Notice>
        </motion.div>
      ) : null}

      {creating && isAdmin ? (
        <CreateKeyForm
          isOwner={isOwner}
          onCancel={() => setCreating(false)}
          onMessage={setMsg}
          onCreated={(token, key) => {
            setSecret({ token, id: key.id, name: key.name });
            setCreating(false);
            keys.reload();
          }}
        />
      ) : null}

      {secret ? (
        <SecretBanner
          name={secret.name}
          secret={secret.token}
          onDone={() => setSecret(undefined)}
        />
      ) : null}

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        {isAdmin ? (
          <APIKeysTable
            keys={keys}
            rows={rows}
            justCreated={secret?.id}
            onMessage={setMsg}
            clients={usage7.data}
          />
        ) : (
          <section
            className="rounded-lg border border-border bg-card px-5 py-4 shadow-sm"
            aria-label="API keys"
          >
            <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
              API keys
            </h3>
            <p className="mt-1 text-[13px] text-foreground-secondary">
              Read-only for your role: API keys are listed, created and revoked
              by owners and admins. Every key&apos;s creation and use is
              recorded in the Audit log.
            </p>
          </section>
        )}
      </motion.div>

      {/* Service accounts sit here, beside API keys: both are credentials a
          script signs in with (they were on Sign-in & SSO). */}
      <motion.div
        variants={StaggerChildVariants}
        id="service-accounts"
        className="min-w-0 scroll-mt-20 [&>.card]:!mt-0"
      >
        <ServiceAccountsCard
          isAdmin={isAdmin}
          onUnauthenticated={onUnauthenticated}
        />
      </motion.div>

      <motion.div
        variants={StaggerChildVariants}
        className="mt-1 grid items-start gap-5 min-[1440px]:grid-cols-[minmax(0,1fr)_380px]"
      >
        <div className="min-w-0">
          {isAdmin ? (
            <WebhooksSection
              onUnauthenticated={onUnauthenticated}
              onSummary={setHooks}
            />
          ) : (
            <section className="rounded-lg border border-border bg-card px-5 py-4 shadow-sm">
              <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
                Webhooks
              </h3>
              <p className="mt-1 text-[13px] text-foreground-secondary">
                Webhook endpoints are managed by owners and admins.
              </p>
            </section>
          )}
        </div>
        {isAdmin && usage7.data ? (
          <ApiUsageCard
            usage={usage.data}
            loading={usage.loading && !usage.data}
            range={usageRange}
            onRange={setUsageRange}
            limits={limits}
          />
        ) : (
          <LimitsCard limits={limits} />
        )}
      </motion.div>
    </motion.div>
  );
}

const DAY_MS = 24 * 60 * 60 * 1000;

const FIELD_LABEL =
  "mb-1 block text-[12.5px] font-medium text-foreground-secondary";

function CreateKeyForm({
  isOwner,
  onCancel,
  onMessage,
  onCreated,
}: {
  isOwner: boolean;
  onCancel: () => void;
  onMessage: (msg: Message | undefined) => void;
  onCreated: (token: string, key: APIKey) => void;
}) {
  const [name, setName] = useState("");
  const [days, setDays] = useState(90);
  const [scopes, setScopes] = useState<string[]>([...DEFAULT_SCOPES]);
  const [busy, setBusy] = useState(false);

  const create = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (busy || !canCreate(name, scopes)) return;
    setBusy(true);
    onMessage(undefined);
    try {
      const created = await api.createAPIKey({
        name: name.trim(),
        scopes,
        expires_in_days: days,
      });
      // M1: a key whose scopes need a new Admin-level account waits for a
      // second person; nothing was minted, and the server says what next.
      const held = heldAccountMessage(created);
      if (held) {
        onMessage({ tone: "warning", text: held });
        return;
      }
      setName("");
      onCreated(created.token, created.key);
    } catch (err) {
      onMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not create key",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      onSubmit={create}
      aria-label="New API key"
      className="rounded-lg border border-border bg-card p-5 shadow-sm"
    >
      <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
        New API key
      </h3>
      <div className="mt-3 flex flex-wrap items-end gap-3">
        <div className="min-w-[220px] flex-1">
          <label htmlFor="k-name" className={FIELD_LABEL}>
            Name
          </label>
          <Input
            id="k-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="splunk-pull"
            maxLength={64}
            autoFocus
          />
        </div>
        <div className="w-full sm:w-[200px]">
          <label htmlFor="k-exp" className={FIELD_LABEL}>
            Expires
          </label>
          <Select
            value={String(days)}
            onValueChange={(v) => setDays(Number(v))}
          >
            <SelectTrigger id="k-exp" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {EXPIRY_OPTIONS.map((o) => (
                <SelectItem
                  key={o.days}
                  value={String(o.days)}
                  disabled={o.days === 0 && !isOwner}
                >
                  {o.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>
      <fieldset className="mt-4 min-w-0 border-0 p-0">
        <legend className="mb-2 text-xs font-semibold tracking-wide text-foreground-secondary uppercase">
          Scopes
        </legend>
        <div className="grid gap-x-6 gap-y-2 md:grid-cols-2">
          {API_KEY_SCOPES.map((sc) => (
            <label
              key={sc.name}
              className="flex min-w-0 items-start gap-2 text-[13px]"
            >
              <input
                type="checkbox"
                className="mt-0.5 size-4 shrink-0 accent-primary"
                checked={scopes.includes(sc.name)}
                onChange={() => setScopes(toggleScope(scopes, sc.name))}
              />
              <span className="min-w-0">
                <ScopeTag scope={sc.name} />
                {sc.note ? (
                  <span className="ml-1.5 text-foreground-secondary">
                    {sc.note}
                  </span>
                ) : null}
              </span>
            </label>
          ))}
        </div>
        {scopes.includes("scim") ? (
          <p className="mt-3 text-[13px] break-words text-foreground-secondary">
            In Okta or Entra ID, set the SCIM base URL (Entra: Tenant URL) to{" "}
            <span className="font-mono text-foreground">
              {scimBaseUrl(window.location.origin)}
            </span>{" "}
            and use this key as the bearer token. Users it creates sign in with
            an emailed code or SSO; owners are still made here.
          </p>
        ) : null}
      </fieldset>
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Button type="submit" disabled={busy || !canCreate(name, scopes)}>
          {busy ? "Creating…" : "Create key"}
        </Button>
        <Button
          type="button"
          variant="outline"
          intent="neutral"
          onClick={onCancel}
          disabled={busy}
        >
          Cancel
        </Button>
      </div>
    </form>
  );
}

/**
 * The one-time reveal. Copy goes through the clipboard API; when a browser
 * refuses it (an http origin, a denied permission) the key is still on
 * screen to select by hand, and the button says it could not copy rather
 * than claiming it did.
 */
function SecretBanner({
  name,
  secret,
  onDone,
}: {
  name: string;
  secret: string;
  onDone: () => void;
}) {
  const [copied, setCopied] = useState<"idle" | "copied" | "failed">("idle");
  // The key starts partly hidden (the mockup); Reveal shows it whole until
  // the banner closes, and Copy always copies the whole key.
  const [revealed, setRevealed] = useState(false);
  const [stored, setStored] = useState(false);
  const masked =
    secret.length > 16
      ? `${secret.slice(0, 12)}${"•".repeat(Math.min(28, secret.length - 16))}${secret.slice(-4)}`
      : "•".repeat(secret.length);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(secret);
      setCopied("copied");
    } catch {
      setCopied("failed");
    }
  };

  return (
    <section
      role="status"
      className="grid grid-cols-[minmax(0,1fr)] items-start gap-3.5 rounded-lg border border-[color-mix(in_srgb,var(--primary)_45%,transparent)] bg-[color-mix(in_srgb,var(--primary)_5%,var(--card))] p-5 shadow-[0_0_0_3px_color-mix(in_srgb,var(--primary)_10%,transparent)] md:grid-cols-[auto_minmax(0,1fr)]"
    >
      <IconTile tone="emerald" className="hidden md:inline-flex">
        <KeyRound />
      </IconTile>
      <div className="min-w-0">
        <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
          Key created: {name}
        </h3>
        <p className="mt-0.5 text-[13.5px] text-foreground-secondary">
          Copy it now and store it in your secrets manager.{" "}
          <b className="font-semibold text-foreground">
            This is the only time the full key is shown
          </b>
          ; if it's lost, revoke it and create a new one.
        </p>
        <div className="mt-3 flex max-w-[640px] flex-wrap items-center gap-2 md:flex-nowrap">
          <code
            aria-label={revealed ? "New API key" : "New API key, partly hidden"}
            className={cn(
              "flex h-[38px] min-w-0 flex-[1_1_100%] items-center overflow-x-auto rounded-[9px] border border-input bg-card px-3 font-mono text-[13px] tracking-[0.02em] whitespace-nowrap text-foreground md:flex-1",
              revealed && "select-all",
            )}
          >
            {revealed ? secret : masked}
          </code>
          <InfoTooltip text="Copies the full key to your clipboard.">
            <Button
              variant="outline"
              intent="share"
              onClick={() => void copy()}
            >
              {copied === "copied" ? (
                <Check aria-hidden="true" />
              ) : (
                <Copy aria-hidden="true" />
              )}
              {copied === "copied"
                ? "Copied"
                : copied === "failed"
                  ? "Could not copy"
                  : "Copy"}
            </Button>
          </InfoTooltip>
          {!revealed ? (
            <InfoTooltip text="Shows the full key on screen until you close this banner.">
              <Button
                variant="ghost"
                className="text-foreground-secondary"
                onClick={() => setRevealed(true)}
              >
                Reveal
              </Button>
            </InfoTooltip>
          ) : null}
          <InfoTooltip
            text={
              stored
                ? "Hides the key; it can't be shown again after this."
                : "Tick that you've stored the key first; it can't be shown again after this."
            }
          >
            {/* A disabled button takes no hover, so the wrapper carries
                the reason. */}
            <span className="inline-flex" tabIndex={stored ? undefined : 0}>
              <Button
                variant="ghost"
                className="text-foreground-secondary"
                onClick={onDone}
                disabled={!stored}
              >
                Done
              </Button>
            </span>
          </InfoTooltip>
        </div>
        <label className="mt-2.5 flex w-fit items-center gap-2 text-[13px] text-foreground">
          <Checkbox
            checked={stored}
            onCheckedChange={(v) => setStored(v === true)}
            aria-label="I've stored this key somewhere safe"
          />
          I've stored this key somewhere safe
        </label>
      </div>
    </section>
  );
}

/** A scope as a small mono tag; anything that can change data is amber. */
export function ScopeTag({ scope }: { scope: string }) {
  const writes = !scope.endsWith(":read") && scope !== "read";
  return (
    <span
      className={cn(
        "inline-flex h-5 items-center rounded-[5px] px-1.5 font-mono text-[11.5px] whitespace-nowrap",
        writes
          ? "bg-tone-warning-bg text-tone-warning-fg"
          : "bg-selection text-selection-foreground",
      )}
    >
      {scope}
    </span>
  );
}

const MONTHS = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
];

/** "27 Feb 2027", the board's date form. */
function shortDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "unknown";
  return `${d.getDate()} ${MONTHS[d.getMonth()]} ${d.getFullYear()}`;
}

/**
 * The Expires cell, from expiryState: a plain date with the days left
 * while it is more than 30 days away; an amber badge inside 30 days and
 * for a key that never expires; red once expired; neutral when revoked.
 */
function ExpiresCell({ k }: { k: APIKey }) {
  const exp = expiryState(k);
  if (exp.label === "Revoked" || exp.label === "Unknown") {
    return <StatusChip tone="neutral">{exp.label}</StatusChip>;
  }
  if (exp.label === "Never") {
    return <StatusChip tone="warning">Never</StatusChip>;
  }
  if (exp.label === "Expired") {
    return <StatusChip tone="danger">Expired</StatusChip>;
  }
  const at = k.expires_at ?? "";
  const left = Math.max(
    0,
    Math.ceil((new Date(at).getTime() - Date.now()) / DAY_MS),
  );
  const days = `${left} day${left === 1 ? "" : "s"}`;
  if (exp.tone === "warning") {
    return (
      // May wrap inside a phone card instead of sticking out of it
      // (MOCK-AUDIT-E NEW 2).
      <StatusChip
        tone="warning"
        title={exp.label}
        className="h-auto min-h-6 py-1 whitespace-normal leading-tight"
      >
        {shortDate(at)} · {days} left
      </StatusChip>
    );
  }
  return (
    <div title={exp.label}>
      <div>{shortDate(at)}</div>
      <div className="text-xs text-muted-foreground">in {days}</div>
    </div>
  );
}

const TH =
  "h-[42px] px-3 text-left font-sans text-xs font-medium whitespace-nowrap text-muted-foreground";

function APIKeysTable({
  keys,
  rows,
  justCreated,
  onMessage,
  clients,
}: {
  keys: AsyncState<APIKeyList>;
  rows: APIKey[];
  justCreated?: string;
  onMessage: (msg: Message | undefined) => void;
  clients?: ApiUsage;
}) {
  // The client a key was last used from (GC9), from the 7-day usage read.
  const clientOf = (id: string) =>
    clients?.keys.find((u) => u.key_id === id)?.last_client || undefined;
  const [confirm, setConfirm] = useState<string | undefined>();
  // "Created by": the creator's id resolved through the member list, as
  // Playbooks does; a reader who can't list members sees a dash.
  const members = useAsync(() => api.members().catch(() => []), []);
  const creator = (id: string | null) => {
    if (!id) return "—";
    const m = (members.data ?? []).find((x) => x.id === id);
    return m ? m.display_name || m.email.split("@")[0] || m.email : "—";
  };

  const revoke = async (key: APIKey) => {
    setConfirm(undefined);
    onMessage(undefined);
    try {
      await api.revokeAPIKey(key.id);
      onMessage({
        tone: "warning",
        text: `Revoked ${key.name}. Written to the audit log.`,
      });
      keys.reload();
    } catch (err) {
      onMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not revoke key",
      });
    }
  };

  const active = rows.filter((k) => k.usable).length;
  const revoked = rows.filter((k) => k.revoked_at !== null).length;

  return (
    <section aria-labelledby="api-keys-title">
      <div className="mb-2.5 flex flex-wrap items-center gap-x-2.5 gap-y-1">
        <h3
          id="api-keys-title"
          className="text-[15px] font-semibold tracking-tight text-foreground"
        >
          API keys
        </h3>
        <span className="text-xs text-muted-foreground">
          Scopes limit what a key can read or change. <ScopeTag scope="read" />{" "}
          scopes can't change anything.
        </span>
      </div>

      {keys.loading && !keys.data ? (
        <BlockSkeleton label="Loading API keys" rows={4} />
      ) : keys.error && !keys.data ? (
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <ErrorState
            what="API keys"
            hint={keys.error}
            onRetry={keys.reload}
            retrying={keys.loading}
          />
        </div>
      ) : (
        <>
          {keys.error ? (
            <div className="mb-3">
              <Notice>{keys.error}</Notice>
            </div>
          ) : null}
          <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
            {rows.length === 0 ? (
              <EmptyState
                title="No API keys yet."
                hint="Create one for each tool, with only the scopes it needs."
              />
            ) : (
              <div className="overflow-x-auto">
                {/* table-cards: below 900 each key is a card (RESPONSIVE §4),
                    so Expires and Revoke stay on screen at 390. */}
                <table className="table-cards w-full border-collapse text-sm min-[900px]:min-w-[860px]">
                  <thead>
                    <tr className="bg-head">
                      <th scope="col" className={TH}>
                        Name
                      </th>
                      <th scope="col" className={TH}>
                        Scopes
                      </th>
                      <th
                        scope="col"
                        className={cn(TH, "hidden min-[1440px]:table-cell")}
                      >
                        Created by
                      </th>
                      <th scope="col" className={TH}>
                        Last used
                      </th>
                      <th scope="col" className={TH}>
                        Expires
                      </th>
                      <th scope="col" className={cn(TH, "w-24")}>
                        <span className="sr-only">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((k) => {
                      const isRevoked = k.revoked_at !== null;
                      // "Just created" is for the key just made; once revoked it is just revoked.
                      const isNew = k.id === justCreated && !isRevoked;
                      return (
                        <tr
                          key={k.id}
                          data-new={isNew || undefined}
                          className={cn(
                            "border-t border-border",
                            isNew &&
                              "bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))] [&>td:first-child]:shadow-[inset_3px_0_0_var(--primary)]",
                            isRevoked && "text-foreground-secondary",
                          )}
                        >
                          <td
                            data-wide
                            className="h-[54px] px-3 py-2 align-middle"
                          >
                            <span
                              className={cn(
                                "block font-semibold",
                                isRevoked
                                  ? "text-foreground-secondary"
                                  : "text-foreground",
                              )}
                            >
                              {k.name}
                              {isRevoked ? (
                                <span className="font-normal"> · revoked</span>
                              ) : null}
                            </span>
                            <span className="font-mono text-[11.5px] text-muted-foreground">
                              {keyPrefixDisplay(k.prefix)}
                            </span>
                          </td>
                          <td
                            data-label="Scopes"
                            data-wide
                            className="px-3 py-2 align-middle"
                          >
                            <div className="flex flex-wrap gap-1">
                              {k.scopes.length === 0 ? (
                                <ScopeTag
                                  scope={scopesLabel(k.scopes, k.role)}
                                />
                              ) : (
                                k.scopes.map((s) => (
                                  <ScopeTag key={s} scope={s} />
                                ))
                              )}
                            </div>
                          </td>
                          <td
                            data-label="Created by"
                            className="hidden px-3 py-2 align-middle whitespace-nowrap min-[1440px]:table-cell"
                          >
                            <div>{creator(k.created_by)}</div>
                            <div className="text-xs text-muted-foreground">
                              {shortDate(k.created_at)}
                            </div>
                          </td>
                          <td
                            data-label="Last used"
                            className="px-3 py-2 align-middle whitespace-nowrap"
                          >
                            {isNew && !k.last_used_at ? (
                              <StatusChip tone="info">Just created</StatusChip>
                            ) : (
                              <>
                                <div>{relativeTime(k.last_used_at)}</div>
                                {clientOf(k.id) ? (
                                  <div
                                    className="max-w-[220px] truncate text-xs text-muted-foreground"
                                    title={`Last call's client (User-Agent): ${clientOf(k.id)}`}
                                  >
                                    {/* "Chrome on Linux", not 150 characters of
                                        Mozilla/AppleWebKit; the full string is the title. */}
                                    {describeUserAgent(clientOf(k.id))}
                                  </div>
                                ) : null}
                              </>
                            )}
                          </td>
                          <td
                            data-label="Expires"
                            className="px-3 py-2 align-middle min-[900px]:whitespace-nowrap"
                          >
                            <ExpiresCell k={k} />
                          </td>
                          <td
                            data-wide
                            className="px-3 py-2 text-right align-middle whitespace-nowrap"
                          >
                            {confirm === k.id ? (
                              <span className="inline-flex items-center gap-2">
                                <span className="text-[13px] text-foreground-secondary">
                                  Scripts using it fail at once.
                                </span>
                                <Button
                                  variant="destructive"
                                  size="sm"
                                  onClick={() => void revoke(k)}
                                >
                                  Revoke
                                </Button>
                                <Button
                                  variant="outline"
                                  intent="neutral"
                                  size="sm"
                                  onClick={() => setConfirm(undefined)}
                                >
                                  Keep
                                </Button>
                              </span>
                            ) : !isRevoked ? (
                              <InfoTooltip text="Asks you to confirm, then stops this key working at once; anything using it is refused.">
                                <Button
                                  variant="outline"
                                  intent="danger"
                                  size="sm"
                                  onClick={() => setConfirm(k.id)}
                                >
                                  <Ban aria-hidden="true" />
                                  Revoke
                                </Button>
                              </InfoTooltip>
                            ) : null}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 px-1 pt-3 text-[13px] text-muted-foreground">
            <span className="tabular-nums">
              {active} active key{active === 1 ? "" : "s"}
              {revoked > 0 ? ` · ${revoked} revoked` : ""}
            </span>
            <Link
              to="/audit"
              className="inline-flex items-center gap-1 text-link hover:underline"
            >
              Creating and revoking keys is recorded in the audit log
              <ArrowRight className="size-3.5" aria-hidden="true" />
            </Link>
          </div>
        </>
      )}
    </section>
  );
}

/**
 * The request budget every authenticated call draws on, in the slot the
 * board gives an "API usage" chart. The server keeps no call counts, no
 * 429 tally and no per-key breakdown, so the card shows the ceiling, and
 * the observed value only when the limiter reports one; a chart with
 * invented numbers is worse than none.
 */
function LimitsCard({ limits }: { limits: AsyncState<APIKeyLimits> }) {
  const req = limits.data?.requests;

  return (
    <section className="rounded-lg border border-border bg-card p-5 shadow-sm">
      <div className="flex items-center justify-between gap-3">
        <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
          Limits
        </h3>
        <span className="text-xs text-muted-foreground">
          per key, rolling {req ? `${req.window_seconds}s` : "minute"}
        </span>
      </div>
      {limits.loading && !limits.data ? (
        <BlockSkeleton className="mt-3 border-0 p-0 shadow-none" rows={3} />
      ) : limits.error ? (
        <div className="mt-3">
          <Notice>{limits.error}</Notice>
        </div>
      ) : req ? (
        <>
          <div className="mt-2.5">
            <span className="text-[28px] leading-[1.1] font-[650] tracking-[-0.03em] text-foreground tabular-nums">
              {req.observed ?? "—"}
            </span>{" "}
            <span className="text-xs text-muted-foreground tabular-nums">
              / {req.limit} requests ·{" "}
              {req.observed === null
                ? "this window · live count not kept"
                : "this window"}
            </span>
          </div>
          <div className="mt-3 text-[13px]">
            <div className="flex justify-between border-t border-border py-[7px]">
              <span className="text-foreground-secondary">Limit</span>
              <b className="font-semibold tabular-nums">{req.limit} requests</b>
            </div>
            <div className="flex justify-between border-t border-border py-[7px]">
              <span className="text-foreground-secondary">Window</span>
              <b className="font-semibold tabular-nums">
                {req.window_seconds}s, rolling
              </b>
            </div>
          </div>
        </>
      ) : null}
      {req?.note ? (
        <p className="mt-1 border-t border-border pt-2 text-[12.5px] text-foreground-secondary">
          {req.note}
        </p>
      ) : null}
    </section>
  );
}

/**
 * API usage (GC9): key calls over 24 hours or 7 days as an area sparkline,
 * how they were answered, the busiest key, and the request limit the old
 * Limits card showed. Every figure is the server's own hourly count.
 */
function ApiUsageCard({
  usage,
  loading,
  range,
  onRange,
  limits,
}: {
  usage?: ApiUsage;
  loading: boolean;
  range: "24h" | "7d";
  onRange: (r: "24h" | "7d") => void;
  limits: AsyncState<APIKeyLimits>;
}) {
  const req = limits.data?.requests;
  let points: { label: string; value: number; tip: string }[] = [];
  if (usage && range === "7d") {
    points = bucketByLocalDay(usage.hours, 7, (h) => h.calls).map(
      (b, i, all) => ({
        label:
          i === all.length - 1
            ? "Today"
            : b.date.toLocaleDateString([], { day: "numeric", month: "short" }),
        value: b.value,
        tip: `${b.date.toLocaleDateString([], { weekday: "short", day: "numeric", month: "short" })}: ${b.value.toLocaleString()} calls`,
      }),
    );
  } else if (usage) {
    const byHour = new Map(
      usage.hours.map((h) => [new Date(h.hour).getTime(), h.calls]),
    );
    const start = new Date(usage.since).getTime();
    points = Array.from({ length: 24 }, (_, i) => {
      const at = start + i * 3_600_000;
      const d = new Date(at);
      return {
        label:
          i === 23
            ? "Now"
            : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        value: byHour.get(at) ?? 0,
        tip: `${d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}: ${(byHour.get(at) ?? 0).toLocaleString()} calls`,
      };
    });
  }
  const max = Math.max(1, ...points.map((p) => p.value));
  const W = 300;
  const H = 84;
  const x = (i: number) =>
    points.length <= 1 ? 0 : (i / (points.length - 1)) * W;
  const y = (v: number) => H - 6 - (v / max) * (H - 14);
  const line = points
    .map(
      (p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(p.value).toFixed(1)}`,
    )
    .join(" ");
  const area = points.length ? `${line} L${W},${H} L0,${H} Z` : "";
  const busiest = usage?.keys[0];
  // The server's window is the last 7 x 24 (or 24) hours, so the figure
  // says so rather than naming a calendar day it may not start on.
  const sinceLabel = usage
    ? range === "7d"
      ? "last 7 days"
      : "last 24 hours"
    : "";
  const ticks = range === "7d" ? [0, 3, 6] : [0, 12, 23];

  return (
    <section
      className="rounded-lg border border-border bg-card p-5 shadow-sm"
      aria-label="API usage"
    >
      <div className="flex items-center justify-between gap-3">
        <h3 className="text-[15px] font-semibold tracking-tight text-foreground">
          API usage
        </h3>
        <div
          className="seg flex rounded-[9px] bg-muted p-0.5 text-[12.5px]"
          role="radiogroup"
          aria-label="Period"
        >
          {(["24h", "7d"] as const).map((r) => (
            <button
              key={r}
              type="button"
              role="radio"
              aria-checked={range === r}
              onClick={() => onRange(r)}
              className={cn(
                "rounded-[7px] px-2.5 py-1 font-medium",
                range === r
                  ? "bg-[linear-gradient(180deg,#0a7e93,#076b7c)] text-white dark:bg-[linear-gradient(180deg,#4fd8ec,#22c3dc)] dark:text-[#04141a]"
                  : "text-foreground-secondary",
              )}
            >
              {r === "24h" ? "24 h" : "7 days"}
            </button>
          ))}
        </div>
      </div>
      {loading || !usage ? (
        <BlockSkeleton className="mt-3 border-0 p-0 shadow-none" rows={4} />
      ) : (
        <>
          <div className="mt-2.5">
            <span className="text-[28px] leading-[1.1] font-[650] tracking-[-0.03em] text-foreground tabular-nums">
              {usage.total.toLocaleString()}
            </span>{" "}
            <span className="text-xs text-muted-foreground">
              calls · {sinceLabel}
            </span>
          </div>
          <svg
            viewBox={`0 0 ${W} ${H}`}
            className="mt-2 h-[84px] w-full overflow-visible"
            role="img"
            aria-label={`API calls ${range === "7d" ? "per day" : "per hour"}: ${points.map((p) => p.value).join(", ")}`}
            preserveAspectRatio="none"
          >
            <defs>
              <linearGradient id="p9-usage-fill" x1="0" y1="0" x2="0" y2="1">
                <stop
                  offset="0%"
                  stopColor="var(--primary)"
                  stopOpacity="0.28"
                />
                <stop
                  offset="100%"
                  stopColor="var(--primary)"
                  stopOpacity="0"
                />
              </linearGradient>
            </defs>
            <line
              x1="0"
              x2={W}
              y1={H / 3}
              y2={H / 3}
              stroke="var(--border)"
              strokeDasharray="3 4"
            />
            <line
              x1="0"
              x2={W}
              y1={(2 * H) / 3}
              y2={(2 * H) / 3}
              stroke="var(--border)"
              strokeDasharray="3 4"
            />
            {area ? <path d={area} fill="url(#p9-usage-fill)" /> : null}
            {line ? (
              <path
                d={line}
                fill="none"
                stroke="var(--primary)"
                strokeWidth="2"
                vectorEffect="non-scaling-stroke"
              />
            ) : null}
            {points.map((p, i) => (
              <circle
                key={i}
                cx={x(i)}
                cy={y(p.value)}
                r="6"
                fill="transparent"
              >
                <title>{p.tip}</title>
              </circle>
            ))}
          </svg>
          <div className="mt-1 flex justify-between text-[11.5px] text-muted-foreground">
            {ticks.map((t) => (
              <span key={t}>{points[t]?.label}</span>
            ))}
          </div>
          <div className="mt-3 text-[13px]">
            <UsageRow label="Successful" value={usage.ok.toLocaleString()} />
            <UsageRow
              label="Rate-limited (429)"
              value={usage.rate_limited.toLocaleString()}
            />
            <UsageRow
              label="Server errors (5xx)"
              value={usage.server_errors.toLocaleString()}
            />
            <UsageRow
              label="Refused (other 4xx)"
              value={usage.client_errors.toLocaleString()}
            />
            <UsageRow
              label="Busiest key"
              value={busiest ? `${busiest.name} · ${busiest.share}%` : "—"}
            />
            {req ? (
              <UsageRow
                label="Limit"
                value={`${req.limit} requests per ${req.window_seconds}s, per key`}
              />
            ) : null}
          </div>
          {usage.total === 0 ? (
            <p className="mt-2 text-[12.5px] text-foreground-secondary">
              No API key has made a call in this period.
            </p>
          ) : null}
        </>
      )}
      {req?.note ? (
        <p className="mt-1 border-t border-border pt-2 text-[12.5px] text-foreground-secondary">
          {req.note}
        </p>
      ) : null}
    </section>
  );
}

function UsageRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex justify-between gap-3 border-t border-border py-[7px]">
      <span className="text-foreground-secondary">{label}</span>
      <b
        className="min-w-0 truncate text-right font-semibold tabular-nums"
        title={value}
      >
        {value}
      </b>
    </div>
  );
}

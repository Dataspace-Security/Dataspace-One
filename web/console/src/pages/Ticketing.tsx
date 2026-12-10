import { useState } from "react";
import { resultTone, waitingForApproval } from "../lib/api-p8";
import {
  Check,
  Plus,
  SquareKanban,
  Ticket as TicketIcon,
  Webhook,
  X,
} from "lucide-react";
import {
  api,
  type EscalationContacts,
  type SessionInfo,
  type TicketingDestination,
  type TicketingKind,
} from "../lib/api";
import { fullTime, relativeTime } from "../lib/format";
import { canTestConnection } from "../lib/autoTicket";
import { useAsync } from "../lib/useAsync";
import { p9Api, type TicketingOptions } from "../lib/api-p9";
import { looksLikeEmail } from "../lib/signup";
import { ConfirmButton, Notice, Switch } from "../components/ui";
import { PlanNotice } from "../components/PlanNotice";
import { StatusChip } from "@/components/ui/status-chip";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { InfoTooltip } from "../components/InfoTooltip";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { EmptyState } from "../components/EmptyState";
import { cn } from "@/lib/utils";
import {
  IntegrationsBand,
  CardHead,
  INTEGRATIONS_DESCRIPTION,
  INTEGRATIONS_TITLE,
  IntCard,
  KeyValues,
  networkProblem,
  SentLine,
  ToneTile,
  type IntegrationTone,
} from "./integrationsUi";
import { incidentIsOpen } from "../lib/incidentLifecycle";

/**
 * Ticketing.
 *
 * Native ServiceNow and Jira destinations (the record is created here, its
 * key is linked on the incident, and its state is read back), and a generic
 * signed webhook for anything else. The native clients are tested against
 * fakes of each vendor's API, not yet a real instance.
 *
 * Modelled on the SIEM forwarding page (Siem.tsx) for the same reasons that
 * page already states: a health column so a destination that stopped
 * accepting tickets is visibly broken, not silently believed to work.
 */

const KINDS: { value: TicketingKind; label: string }[] = [
  { value: "servicenow", label: "ServiceNow" },
  { value: "jira_cloud", label: "Jira Cloud" },
  { value: "jira_dc", label: "Jira Data Center" },
  { value: "freshservice", label: "Freshservice" },
  { value: "zendesk", label: "Zendesk" },
  { value: "webhook", label: "Signed webhook" },
];

/** The risk scale's labelled ticks, where the bands begin. */
const SCALE_TICKS: readonly { at: number; band?: string }[] = [
  { at: 0, band: "Low" },
  { at: 40, band: "Medium" },
  { at: 70, band: "High" },
  { at: 90, band: "Critical" },
  { at: 100 },
];

function kindLabel(k?: TicketingKind): string {
  return KINDS.find((x) => x.value === (k ?? "webhook"))?.label ?? "Webhook";
}

/** The credential field's label and hint, per kind. */
function credentialField(
  kind: TicketingKind,
  snAuth: string,
): { label: string; hint: string } {
  switch (kind) {
    case "servicenow":
      return snAuth === "oauth"
        ? {
            label: "OAuth client secret",
            hint: "from the application registry",
          }
        : { label: "Password", hint: "the integration user's password" };
    case "jira_cloud":
      return {
        label: "API token",
        hint: "id.atlassian.net › Security › API tokens",
      };
    case "jira_dc":
      return {
        label: "Personal access token",
        hint: "Profile › Personal access tokens",
      };
    case "freshservice":
      return {
        label: "API key",
        hint: "the agent's key: Profile settings › Your API Key",
      };
    case "zendesk":
      return {
        label: "API token",
        hint: "Admin Center › Apps and integrations › Zendesk API",
      };
    default:
      return { label: "Signing secret", hint: "used to HMAC each delivery" };
  }
}

/** How many incidents GET /api/v1/incidents returns without a limit
 *  (store ListIncidents' default), newest first. */
const INCIDENT_PAGE = 100;

export function Ticketing({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const feed = useAsync(() => api.ticketing(), [], { onUnauthenticated });
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [autoFile, setAutoFile] = useState(false);
  const [kind, setKind] = useState<TicketingKind>("servicenow");
  const [snAuth, setSnAuth] = useState<"basic" | "oauth">("basic");
  const [autoCreate, setAutoCreate] = useState(true);
  const [onResolve, setOnResolve] = useState<"annotate" | "resolve">(
    "annotate",
  );
  const native = kind !== "webhook";
  const [flippingID, setFlippingID] = useState<string | undefined>();
  // Destinations whose "File on escalation" change waits for a second
  // person (INT-1), so the card can say so beside the switch.
  const [heldAutoFile, setHeldAutoFile] = useState<ReadonlySet<string>>(
    new Set(),
  );

  const threshold = useAsync(() => api.riskTicketThreshold(), [], {
    onUnauthenticated,
  });
  const contacts = useAsync(() => api.escalationContacts(), [], {
    onUnauthenticated,
  });
  // Open incidents, for the risk scale's live dots and the "N of M would
  // get a ticket" figure beside the threshold. "Open" is every status but
  // resolved: a case someone picked up and left is still open.
  const allIncidents = useAsync(() => api.incidents(), [], {
    onUnauthenticated,
  });

  const isAdmin = session.role === "owner" || session.role === "admin";
  const destinations = feed.data?.destinations ?? [];
  const openIncidents = (allIncidents.data ?? []).filter((i) =>
    incidentIsOpen(i.status),
  );
  // GET /incidents returns the newest INCIDENT_PAGE (store ListIncidents'
  // default); at that size the open figure is over those, and says so. A
  // failed read shows a dash, never a 0.
  const incidentsCapped = (allIncidents.data?.length ?? 0) >= INCIDENT_PAGE;
  const incidentsFailed = !allIncidents.data && !!allIncidents.error;
  // Only a destination with auto-file on files a ticket at the threshold.
  const autoFileOn = destinations.some((d) => d.enabled && d.auto_file_ticket);

  const save = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);

    setBusy(true);
    setError(undefined);
    setResult(undefined);
    try {
      const field = (k: string) => String(data.get(k) ?? "").trim();
      let config: Record<string, string | number> | undefined;
      if (kind === "servicenow") {
        config = {
          auth: snAuth,
          username: snAuth === "basic" ? field("username") : "",
          client_id: snAuth === "oauth" ? field("client_id") : "",
          assignment_group: field("assignment_group"),
          category: field("category"),
        };
      } else if (kind === "jira_cloud" || kind === "jira_dc") {
        config = {
          project_key: field("project_key"),
          issue_type: field("issue_type"),
          email: kind === "jira_cloud" ? field("email") : "",
        };
      } else if (kind === "freshservice") {
        config = { requester_email: field("requester_email") };
        if (field("group_id")) config.group_id = Number(field("group_id"));
      } else if (kind === "zendesk") {
        config = { email: field("email") };
        if (field("group_id")) config.group_id = Number(field("group_id"));
      }
      const saved = await api.putTicketingDestination({
        name: field("name"),
        url: field("url"),
        secret: String(data.get("secret") ?? "") || undefined,
        auto_file_ticket: autoFile,
        kind,
        config,
        auto_create: native && autoCreate,
        min_severity: native ? field("min_severity") || "high" : undefined,
        min_risk: native ? Number(data.get("min_risk") ?? 0) : undefined,
        on_external_resolve: native ? onResolve : undefined,
        resolve_as: native ? field("resolve_as") || undefined : undefined,
      });
      setResult(waitingForApproval(saved) ?? `${saved.name} saved.`);
      form.reset();
      setAutoFile(false);
      feed.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  const [testingName, setTestingName] = useState<string | undefined>();
  const testConnection = async (name: string) => {
    setError(undefined);
    setResult(undefined);
    setTestingName(name);
    try {
      const r = await api.testTicketingDestination(name);
      if (r.ok) setResult(`${name}: ${r.detail ?? "Connected."}`);
      else
        setError(
          `${name}: ${r.error ? networkProblem(r.error) : "The test failed."}`,
        );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not test");
    } finally {
      setTestingName(undefined);
    }
  };

  const remove = async (name: string) => {
    setError(undefined);
    try {
      const waiting = waitingForApproval(
        await api.deleteTicketingDestination(name),
      );
      if (waiting) setResult(waiting);
      feed.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  const toggleAutoFile = async (d: TicketingDestination, next: boolean) => {
    setError(undefined);
    setFlippingID(d.id);
    try {
      // Kind, settings and filters are left out on purpose: the server keeps
      // what is stored for anything a save does not name.
      const saved = await api.putTicketingDestination({
        name: d.name,
        url: d.url,
        enabled: d.enabled,
        auto_file_ticket: next,
      });
      // INT-1: with two-person approval on, the server holds the change
      // (202) and nothing moves. Say so in the amber tone, and leave the
      // switch on the stored value (the reload) with a note beside it,
      // rather than let it look like the click did nothing.
      const waiting = waitingForApproval(saved);
      setHeldAutoFile((s) => {
        const n = new Set(s);
        if (waiting) n.add(d.id);
        else n.delete(d.id);
        return n;
      });
      setResult(
        waiting ??
          `${d.name}: filing a ticket on escalation is ${next ? "on" : "off"}.`,
      );
      feed.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setFlippingID(undefined);
    }
  };

  // The per-destination switches (GC8): close the ticket there on resolve,
  // and real names on its tickets (turning that on is the owner's alone).
  const setOptions = async (
    d: TicketingDestination,
    opts: TicketingOptions,
  ) => {
    setError(undefined);
    setFlippingID(d.id);
    try {
      // An integration change: with two-person approval on, it waits
      // (gaps security L3); taking real names off never does.
      const waiting = waitingForApproval(
        await p9Api.putTicketingOptions(d.name, opts),
      );
      if (waiting) setResult(waiting);
      feed.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setFlippingID(undefined);
    }
  };

  const goToForm = () => {
    const el = document.getElementById("ticketing-name");
    el?.scrollIntoView({ behavior: "smooth", block: "center" });
    el?.focus({ preventScroll: true });
  };

  return (
    <>
      <PageHeader
        title={INTEGRATIONS_TITLE}
        description={INTEGRATIONS_DESCRIPTION}
        actions={
          isAdmin ? (
            <InfoTooltip text="Goes to the destination form below; nothing is sent there until you save it.">
              <Button type="button" onClick={goToForm}>
                <Plus aria-hidden="true" />
                Add destination
              </Button>
            </InfoTooltip>
          ) : undefined
        }
      />
      <PlanNotice feature="ticketing" />

      <div className="mt-4">
        <IntegrationsBand
          own="ticketing"
          ticketing={feed.data?.destinations}
          threshold={threshold.data?.threshold}
          loading={feed.loading && !feed.data}
          onUnauthenticated={onUnauthenticated}
        />
      </div>

      {error ? (
        <div className="mt-4">
          <Notice>{error}</Notice>
        </div>
      ) : null}
      {result ? (
        <div className="mt-4">
          <Notice tone={resultTone(result)}>{result}</Notice>
        </div>
      ) : null}

      {feed.loading && !feed.data ? (
        <div className="mt-4">
          <BlockSkeleton rows={3} label="Loading destinations" />
        </div>
      ) : feed.error ? (
        <IntCard className="mt-4 p-0">
          <EmptyState
            title="Couldn't load ticketing destinations."
            hint={feed.error}
            action={
              <Button
                type="button"
                intent="refresh"
                size="sm"
                onClick={feed.reload}
              >
                Retry
              </Button>
            }
          />
        </IntCard>
      ) : (
        // ServiceNow, Jira and a webhook, always in the design's three
        // places: a configured destination takes its card, an unconfigured
        // kind says so and offers the form.
        <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {TICKET_PROVIDERS.flatMap((p) => {
            const mine = destinations.filter((d) =>
              p.kinds.includes(d.kind ?? "webhook"),
            );
            if (mine.length === 0)
              return [
                <TicketProviderCard
                  key={p.kinds[0]}
                  provider={p}
                  isAdmin={isAdmin}
                  onSetUp={() => {
                    setKind(p.kinds[0]);
                    goToForm();
                  }}
                />,
              ];
            return mine.map((d) => (
              <TicketDestinationCard
                key={d.id}
                d={d}
                isAdmin={isAdmin}
                flipping={flippingID === d.id}
                autoFileHeld={heldAutoFile.has(d.id)}
                testing={testingName === d.name}
                testBusy={testingName !== undefined}
                onToggle={(next) => toggleAutoFile(d, next)}
                isOwner={session.role === "owner"}
                onOptions={(opts) => void setOptions(d, opts)}
                onTest={() => void testConnection(d.name)}
                onDelete={() => remove(d.name)}
              />
            ));
          })}
        </div>
      )}

      <RiskThresholdCard
        isAdmin={isAdmin}
        loading={threshold.loading && !threshold.data}
        error={threshold.error}
        value={threshold.data?.threshold ?? null}
        onSaved={threshold.reload}
        openIncidents={incidentsFailed ? undefined : openIncidents}
        incidentsCapped={incidentsCapped}
        autoFileOn={autoFileOn}
      />

      <div className="mt-4 grid grid-cols-1 items-start gap-4 lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
        <IntCard aria-label="Add a destination">
          <CardHead
            title="Add a destination"
            sub={
              isAdmin
                ? "Saving under a destination's name changes that destination."
                : undefined
            }
          />
          {isAdmin ? (
            <form onSubmit={save} className="flex flex-col gap-4">
              <div className="grid gap-3 sm:grid-cols-3">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="ticketing-name">Name</Label>
                  <Input
                    id="ticketing-name"
                    name="name"
                    placeholder="jira"
                    pattern="[a-z0-9][a-z0-9_\-]{1,62}"
                    title="Lowercase letters, digits, hyphen or underscore"
                    required
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="ticketing-kind">Kind</Label>
                  <Select
                    value={kind}
                    onValueChange={(v) => setKind(v as TicketingKind)}
                  >
                    <SelectTrigger id="ticketing-kind" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {KINDS.map((k) => (
                        <SelectItem key={k.value} value={k.value}>
                          {k.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="ticketing-url">
                    {kind === "servicenow"
                      ? "Instance URL"
                      : native
                        ? "Site URL"
                        : "Webhook URL"}
                  </Label>
                  <Input
                    id="ticketing-url"
                    name="url"
                    placeholder={
                      kind === "servicenow"
                        ? "https://acme.service-now.com"
                        : kind === "jira_cloud"
                          ? "https://acme.atlassian.net"
                          : kind === "jira_dc"
                            ? "https://jira.bank.example"
                            : kind === "freshservice"
                              ? "https://acme.freshservice.com"
                              : kind === "zendesk"
                                ? "https://acme.zendesk.com"
                                : "https://automation.example.com/hooks/dlp-tickets"
                    }
                    required
                  />
                </div>
              </div>

              {kind === "servicenow" ? (
                <div className="grid gap-3 sm:grid-cols-4">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="sn-auth">Sign-in</Label>
                    <Select
                      value={snAuth}
                      onValueChange={(v) => setSnAuth(v as "basic" | "oauth")}
                    >
                      <SelectTrigger id="sn-auth" className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="basic">User and password</SelectItem>
                        <SelectItem value="oauth">
                          OAuth client credentials
                        </SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  {snAuth === "basic" ? (
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="sn-user">Integration user</Label>
                      <Input
                        id="sn-user"
                        name="username"
                        placeholder="svc.dssone"
                        required
                      />
                    </div>
                  ) : (
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="sn-client">Client ID</Label>
                      <Input
                        id="sn-client"
                        name="client_id"
                        className="font-mono text-[13px]"
                        required
                      />
                    </div>
                  )}
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="sn-group">Assignment group sys_id</Label>
                    <Input
                      id="sn-group"
                      name="assignment_group"
                      className="font-mono text-[13px]"
                      placeholder="optional — 32 hex digits"
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="sn-category">Category</Label>
                    <Input
                      id="sn-category"
                      name="category"
                      placeholder="optional"
                    />
                  </div>
                </div>
              ) : null}

              {kind === "jira_cloud" || kind === "jira_dc" ? (
                <div className="grid gap-3 sm:grid-cols-3">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="jira-project">Project key</Label>
                    <Input
                      id="jira-project"
                      name="project_key"
                      className="font-mono text-[13px]"
                      placeholder="SEC"
                      required
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="jira-type">Issue type</Label>
                    <Input
                      id="jira-type"
                      name="issue_type"
                      placeholder="Task"
                    />
                  </div>
                  {kind === "jira_cloud" ? (
                    <div className="flex flex-col gap-1.5">
                      <Label htmlFor="jira-email">Account email</Label>
                      <Input
                        id="jira-email"
                        name="email"
                        type="email"
                        placeholder="the address the API token belongs to"
                        required
                      />
                    </div>
                  ) : null}
                </div>
              ) : null}

              {kind === "freshservice" || kind === "zendesk" ? (
                <div className="grid gap-3 sm:grid-cols-3">
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="itsm-email">
                      {kind === "freshservice"
                        ? "Requester email"
                        : "Agent email"}
                    </Label>
                    <Input
                      id="itsm-email"
                      name={
                        kind === "freshservice" ? "requester_email" : "email"
                      }
                      type="email"
                      placeholder={
                        kind === "freshservice"
                          ? "who tickets are raised for, e.g. soc@bank.example"
                          : "the agent the API token belongs to"
                      }
                      required
                    />
                  </div>
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="itsm-group">Group ID</Label>
                    <Input
                      id="itsm-group"
                      name="group_id"
                      inputMode="numeric"
                      pattern="[0-9]*"
                      placeholder="optional"
                    />
                  </div>
                </div>
              ) : null}

              <div className="flex items-end gap-3">
                <div className="flex min-w-0 flex-1 flex-col gap-1.5">
                  <Label htmlFor="ticketing-secret">
                    {credentialField(kind, snAuth).label}
                  </Label>
                  <Input
                    id="ticketing-secret"
                    name="secret"
                    type="password"
                    autoComplete="new-password"
                    placeholder={credentialField(kind, snAuth).hint}
                  />
                </div>
                <Button type="submit" disabled={busy}>
                  {busy ? "Saving…" : "Save destination"}
                </Button>
              </div>

              {native ? (
                <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-border pt-3">
                  <Switch
                    checked={autoCreate}
                    onChange={setAutoCreate}
                    label="Open a record when an incident opens, at or above"
                  />
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="ticketing-sev">Severity</Label>
                    <Select name="min_severity" defaultValue="high">
                      <SelectTrigger id="ticketing-sev" size="sm">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="low">Low</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="high">High</SelectItem>
                        <SelectItem value="critical">Critical</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="ticketing-risk">Risk</Label>
                    <Input
                      id="ticketing-risk"
                      name="min_risk"
                      type="number"
                      min={0}
                      max={100}
                      defaultValue={0}
                      className="h-8 w-20"
                    />
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="ticketing-onresolve">
                      When resolved there
                    </Label>
                    <Select
                      value={onResolve}
                      onValueChange={(v) =>
                        setOnResolve(v as "annotate" | "resolve")
                      }
                    >
                      <SelectTrigger id="ticketing-onresolve" size="sm">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="annotate">
                          Add a note here
                        </SelectItem>
                        <SelectItem value="resolve">
                          Resolve the incident here
                        </SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  {onResolve === "resolve" ? (
                    <div className="flex items-center gap-1.5">
                      <Label htmlFor="ticketing-resolve-as">As</Label>
                      <Select name="resolve_as" defaultValue="true_positive">
                        <SelectTrigger id="ticketing-resolve-as" size="sm">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          <SelectItem value="true_positive">
                            True positive
                          </SelectItem>
                          <SelectItem value="accepted_risk">
                            Accepted risk
                          </SelectItem>
                          <SelectItem value="false_positive">
                            False positive
                          </SelectItem>
                        </SelectContent>
                      </Select>
                    </div>
                  ) : null}
                </div>
              ) : null}

              <div className="border-t border-border pt-3">
                <Switch
                  checked={autoFile}
                  onChange={setAutoFile}
                  label="Also file here the moment an incident escalates (SLA breach or the risk threshold)"
                />
              </div>

              <p className="text-[12.5px] text-muted-foreground">
                https:// only. The {native ? "credential" : "secret"} is stored
                sealed and cannot be read back — re-enter it to rotate, or leave
                it blank to keep the current one. A record carries the
                incident's summary and detector counts — never file contents,
                file names or matched values — and names the user as your
                pseudonym setting shows them, unless an owner turns on the
                destination's real-name switch.
              </p>
            </form>
          ) : (
            <p className="text-[13px] font-medium text-tone-danger-fg">
              Changing where tickets are sent requires an admin role.
            </p>
          )}
        </IntCard>

        <div className="flex min-w-0 flex-col gap-4">
          <IntCard aria-label="How this works">
            <CardHead title="How this works" />
            <ul className="m-0 flex list-none flex-col gap-2.5 p-0">
              <SentLine icon={<Check />}>
                <strong className="text-foreground">ServiceNow and Jira</strong>{" "}
                are spoken to directly: DSS ONE creates the incident or issue,
                links it on the incident, and every few minutes reads its state
                back — a record resolved there adds a note here, or resolves the
                incident if you choose. Anything else takes a{" "}
                <strong className="text-foreground">signed webhook</strong>{" "}
                (Jira automation, a ServiceNow Flow Designer inbound webhook, or
                middleware such as Tines or n8n).
              </SentLine>
              <SentLine icon={<X />} muted>
                An analyst files a ticket from an incident's own page. What is
                sent: the incident's severity, status, risk score, channel, a
                one-line summary, and who requested it — never match evidence.
              </SentLine>
            </ul>
          </IntCard>

          <EscalationContactsCard
            isAdmin={isAdmin}
            loading={contacts.loading && !contacts.data}
            error={contacts.error}
            value={contacts.data ?? { emails: [] }}
            onSaved={contacts.reload}
          />
        </div>
      </div>
    </>
  );
}

/** The tone tile and icon for a ticketing kind. */
/** The ticketing systems the design lays out as three cards. */
const TICKET_PROVIDERS: {
  /** The first is the form's choice when the card's Set up is used. */
  kinds: [TicketingKind, ...TicketingKind[]];
  title: string;
  sub: string;
}[] = [
  {
    kinds: ["servicenow"],
    title: "ServiceNow",
    sub: "Security incident or IT task",
  },
  {
    kinds: ["jira_cloud", "jira_dc"],
    title: "Jira",
    sub: "Jira Cloud or Data Center issue",
  },
  {
    kinds: ["freshservice"],
    title: "Freshservice",
    sub: "Ticket with the incident's summary",
  },
  {
    kinds: ["zendesk"],
    title: "Zendesk",
    sub: "Incident ticket with an internal note",
  },
  {
    kinds: ["webhook"],
    title: "Webhook",
    sub: "Any tool that accepts a signed HTTPS POST",
  },
];

/** A ticketing system with no destination yet, and the way to add one. */
function TicketProviderCard({
  provider,
  isAdmin,
  onSetUp,
}: {
  provider: (typeof TICKET_PROVIDERS)[number];
  isAdmin: boolean;
  onSetUp: () => void;
}) {
  const look = kindLook(provider.kinds[0]);
  return (
    <article
      aria-label={provider.title}
      className="flex flex-col gap-3.5 rounded-lg border border-border bg-card p-5 shadow-sm"
    >
      <ToneTile tone={look.tone}>{look.icon}</ToneTile>
      <div className="min-w-0">
        <strong className="block text-[15px] leading-[1.5] font-semibold">
          {provider.title}
        </strong>
        <span className="block text-[13px] text-foreground-secondary">
          {provider.sub}
        </span>
      </div>
      <div className="mt-auto flex flex-wrap items-center gap-2">
        <StatusChip tone="neutral" dot>
          Not set up
        </StatusChip>
        {isAdmin ? (
          <span className="ml-auto">
            <InfoTooltip
              text={`Opens the destination form below with ${provider.title} chosen; no ticket is opened until you save it.`}
            >
              <Button
                type="button"
                size="sm"
                intent="neutral"
                onClick={onSetUp}
              >
                Set up
              </Button>
            </InfoTooltip>
          </span>
        ) : null}
      </div>
    </article>
  );
}

function kindLook(kind?: TicketingKind): {
  tone: IntegrationTone;
  icon: React.ReactNode;
} {
  switch (kind) {
    case "servicenow":
      return { tone: "emerald", icon: <TicketIcon /> };
    case "jira_cloud":
    case "jira_dc":
      return { tone: "indigo", icon: <SquareKanban /> };
    case "freshservice":
    case "zendesk":
      return { tone: "amber", icon: <TicketIcon /> };
    default:
      return { tone: "violet", icon: <Webhook /> };
  }
}

/** One destination as a card: kind, numbers, delivery and status-read health, actions. */
function TicketDestinationCard({
  d,
  isAdmin,
  flipping,
  autoFileHeld,
  testing,
  testBusy,
  onToggle,
  isOwner,
  onOptions,
  onTest,
  onDelete,
}: {
  d: TicketingDestination;
  isAdmin: boolean;
  flipping: boolean;
  /** The last "File on escalation" change is waiting for approval. */
  autoFileHeld?: boolean;
  testing: boolean;
  testBusy: boolean;
  onToggle: (next: boolean) => void;
  isOwner?: boolean;
  onOptions?: (opts: TicketingOptions) => void;
  onTest: () => void;
  onDelete: () => void;
}) {
  const look = kindLook(d.kind);
  const nativeKind = !!d.kind && d.kind !== "webhook";
  const delivering = !d.last_error && !!d.last_ok_at;
  const opens = d.auto_create
    ? `${d.min_severity}+${d.min_risk ? ` · ${d.min_risk}+` : ""}`
    : "off";
  return (
    <article
      aria-label={d.name}
      className={cn(
        "flex flex-col gap-3.5 rounded-lg border bg-card p-5 shadow-sm",
        delivering
          ? "border-[color-mix(in_srgb,var(--primary)_35%,var(--border))]"
          : d.last_error
            ? "border-[color-mix(in_srgb,var(--tone-danger-dot)_40%,var(--border))]"
            : "border-border",
      )}
    >
      <div className="flex items-start gap-3">
        <ToneTile tone={look.tone}>{look.icon}</ToneTile>
        <div className="min-w-0">
          <strong className="block text-[15px] font-semibold">{d.name}</strong>
          <span className="block truncate text-[13px] text-muted-foreground">
            {kindLabel(d.kind)}
            {d.enabled ? "" : " · disabled"}
          </span>
        </div>
      </div>
      <div
        className="truncate font-mono text-[12.5px] text-foreground-secondary"
        title={d.url}
      >
        {d.url}
      </div>
      <KeyValues
        items={[
          {
            label: "Tickets created",
            value: d.tickets_created.toLocaleString(),
          },
          {
            label: "Opens a record",
            text: true,
            value: nativeKind ? opens : "—",
            title: nativeKind
              ? d.auto_create
                ? `Opens a record for ${d.min_severity}+ incidents${d.min_risk ? `, risk ${d.min_risk}+` : ""}`
                : "Does not open a record when an incident opens"
              : undefined,
          },
          {
            label: "Resolved there",
            text: true,
            title: nativeKind
              ? d.on_external_resolve === "resolve"
                ? "When the record is resolved in the tool, the incident is resolved here too"
                : "When the record is resolved in the tool, a note is added to the incident here"
              : undefined,
            value: nativeKind
              ? d.on_external_resolve === "resolve"
                ? "resolves here"
                : "adds a note"
              : "—",
          },
        ]}
      />
      <Health destination={d} />
      <div className="flex items-center justify-between gap-3 border-t border-border pt-3 text-[13px]">
        <span className="text-foreground-secondary">File on escalation</span>
        {isAdmin ? (
          <Switch
            checked={d.auto_file_ticket}
            disabled={flipping}
            onChange={(next) => onToggle(next)}
            label={d.auto_file_ticket ? "On" : "Off"}
          />
        ) : (
          <span className="font-medium">
            {d.auto_file_ticket ? "On" : "Off"}
          </span>
        )}
      </div>
      {autoFileHeld ? (
        <p className="-mt-2 text-[12.5px] text-tone-warning-fg">
          Your change waits for approval in Change approvals; the switch shows
          what applies until then.
        </p>
      ) : null}
      {nativeKind && d.close_on_resolve !== undefined ? (
        <div className="flex items-center justify-between gap-3 text-[13px]">
          <InfoTooltip text="When on, resolving an incident here closes its ticket there and copies the resolution as a comment; when off, the ticket stays open.">
            <span className="text-foreground-secondary">
              Close the ticket when resolved here
            </span>
          </InfoTooltip>
          {isAdmin && onOptions ? (
            <Switch
              checked={!!d.close_on_resolve}
              disabled={flipping}
              onChange={(next) => onOptions({ close_on_resolve: next })}
              label={d.close_on_resolve ? "On" : "Off"}
            />
          ) : (
            <span className="font-medium">
              {d.close_on_resolve ? "On" : "Off"}
            </span>
          )}
        </div>
      ) : null}
      {d.include_real_name !== undefined ? (
        <div className="flex items-center justify-between gap-3 text-[13px]">
          <InfoTooltip text="Off: tickets name the person as your Employee privacy setting does. On: tickets carry the real name, where people outside the security team may see it. Only an owner can turn it on.">
            <span className="text-foreground-secondary">
              Include the person's real name
            </span>
          </InfoTooltip>
          {isAdmin && onOptions ? (
            <Switch
              checked={!!d.include_real_name}
              disabled={flipping || (!d.include_real_name && !isOwner)}
              title={
                !d.include_real_name && !isOwner
                  ? "Only an owner can put real names on tickets."
                  : undefined
              }
              onChange={(next) => onOptions({ include_real_name: next })}
              label={d.include_real_name ? "On" : "Off"}
            />
          ) : (
            <span className="font-medium">
              {d.include_real_name ? "On" : "Off"}
            </span>
          )}
        </div>
      ) : null}
      <div className="mt-auto flex flex-wrap items-center gap-2">
        {isAdmin ? (
          <>
            {canTestConnection(d) ? (
              <InfoTooltip text="Reads from the instance with the saved credential. Nothing is created.">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  intent="refresh"
                  disabled={testBusy}
                  onClick={onTest}
                >
                  {testing ? "Testing…" : "Test connection"}
                </Button>
              </InfoTooltip>
            ) : null}
            <ConfirmButton label="Delete" danger onConfirm={onDelete} />
          </>
        ) : null}
        <span className="ml-auto">
          <DeliveryChip destination={d} />
        </span>
      </div>
    </article>
  );
}

/**
 * The risk-score threshold, with the live open-incident scale beneath it:
 * one ticket per incident, never per event.
 */
function RiskThresholdCard({
  isAdmin,
  loading,
  error,
  value,
  onSaved,
  openIncidents: openRead,
  incidentsCapped,
  autoFileOn,
}: {
  isAdmin: boolean;
  loading: boolean;
  error: string | undefined;
  value: number | null;
  onSaved: () => void;
  /** Undefined when the incidents could not be read. */
  openIncidents: { id: string; risk_score: number }[] | undefined;
  /** The read stopped at its page size, so the figure is over those. */
  incidentsCapped: boolean;
  /** Some enabled destination files tickets automatically. */
  autoFileOn: boolean;
}) {
  const openIncidents = openRead ?? [];
  const [draft, setDraft] = useState("");
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<string | undefined>();
  const aboveThreshold =
    value !== null
      ? openIncidents.filter((i) => i.risk_score >= value).length
      : 0;

  const startEditing = () => {
    setDraft(value === null ? "" : String(value));
    setSaveError(undefined);
    setEditing(true);
  };

  // The ±5 steps only move the draft: nothing is saved until Save, and only
  // an admin sees them (the server refuses anyone else's save anyway).
  const step = (delta: number) => {
    const base = editing && draft.trim() !== "" ? Number(draft) : (value ?? 0);
    const next = Math.max(
      0,
      Math.min(100, (Number.isFinite(base) ? base : 0) + delta),
    );
    setDraft(String(next));
    setSaveError(undefined);
    setEditing(true);
  };

  const save = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = draft.trim();
    const next = trimmed === "" ? null : Number(trimmed);
    if (next !== null && (!Number.isInteger(next) || next < 0 || next > 100)) {
      setSaveError(
        "Enter a whole number from 0 to 100, or leave it blank to turn this off.",
      );
      return;
    }
    setBusy(true);
    setSaveError(undefined);
    try {
      await api.setRiskTicketThreshold(next);
      setEditing(false);
      onSaved();
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  const stepButton =
    "inline-flex h-full w-[30px] items-center justify-center bg-muted text-foreground-secondary hover:text-foreground";

  return (
    <IntCard className="mt-4" aria-label="Auto-file on risk score">
      <CardHead
        title="Auto-file on risk score"
        sub="One ticket per incident, never per event. The moment an incident's risk reaches the threshold, every destination with auto-file on gets a ticket for it — independent of, and in addition to, an SLA breach."
      />

      {error ? (
        <div className="mb-2">
          <Notice>{error}</Notice>
        </div>
      ) : null}
      {saveError ? (
        <div className="mb-2">
          <Notice>{saveError}</Notice>
        </div>
      ) : null}

      {loading ? (
        <BlockSkeleton rows={1} size="sm" />
      ) : editing ? (
        <form onSubmit={save} className="flex flex-wrap items-end gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            aria-label="Lower the threshold by 5"
            disabled={busy}
            onClick={() => step(-5)}
          >
            −5
          </Button>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="risk-threshold-input">Threshold (0-100)</Label>
            <Input
              id="risk-threshold-input"
              type="number"
              min={0}
              max={100}
              step={1}
              placeholder="off"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              autoFocus
              className="w-28"
            />
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            aria-label="Raise the threshold by 5"
            disabled={busy}
            onClick={() => step(5)}
          >
            +5
          </Button>
          <Button type="submit" size="sm" intent="approve" disabled={busy}>
            {busy ? "Saving…" : "Save"}
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={busy}
            onClick={() => setEditing(false)}
          >
            Cancel
          </Button>
        </form>
      ) : (
        <div className="flex flex-wrap items-center gap-x-[18px] gap-y-3">
          {value === null ? (
            <span className="flex items-center gap-2 text-[15px]">
              Auto-file on risk score is
              <StatusChip tone="neutral" dot>
                Off
              </StatusChip>
            </span>
          ) : (
            <span className="flex flex-wrap items-center gap-1 text-[15px]">
              An incident gets a ticket when its risk reaches
              <span className="mx-1 inline-flex h-[34px] items-center overflow-hidden rounded-[9px] border border-border bg-card align-middle">
                {isAdmin ? (
                  <InfoTooltip text="Opens the threshold for editing 5 lower; nothing changes until you save.">
                    <button
                      type="button"
                      className={stepButton}
                      aria-label="Lower the threshold by 5"
                      onClick={() => step(-5)}
                    >
                      −
                    </button>
                  </InfoTooltip>
                ) : null}
                <span className="px-3 font-semibold tabular-nums text-foreground">
                  {value}
                </span>
                {isAdmin ? (
                  <InfoTooltip text="Opens the threshold for editing 5 higher; nothing changes until you save.">
                    <button
                      type="button"
                      className={stepButton}
                      aria-label="Raise the threshold by 5"
                      onClick={() => step(5)}
                    >
                      +
                    </button>
                  </InfoTooltip>
                ) : null}
              </span>
            </span>
          )}
          {value !== null && openRead && openIncidents.length > 0 ? (
            autoFileOn ? (
              <InfoTooltip
                text={`Based on the ${openIncidents.length} open incidents${incidentsCapped ? ` among the newest ${INCIDENT_PAGE}` : ""}: ${aboveThreshold} at risk ${value} or above would get a ticket from the destinations with auto-file on.`}
              >
                <span>
                  <StatusChip tone="info" variant="tint">
                    {aboveThreshold} of {openIncidents.length} open incidents
                    would get one
                  </StatusChip>
                </span>
              </InfoTooltip>
            ) : (
              <InfoTooltip text="The threshold files a ticket only through a destination with auto-file on; none has it on, so no ticket opens on its own.">
                <span>
                  <StatusChip tone="neutral" variant="tint">
                    Auto-file is off on every destination
                  </StatusChip>
                </span>
              </InfoTooltip>
            )
          ) : null}
          {isAdmin ? (
            <Button
              variant="outline"
              size="sm"
              onClick={startEditing}
              className="ml-auto"
            >
              {value === null ? "Turn on" : "Change"}
            </Button>
          ) : null}
        </div>
      )}

      {!loading && !editing && openIncidents.length > 0 ? (
        <div className="mt-6">
          {/* The scale: zone tints, a dot per open incident, the knob at the threshold. */}
          <div
            aria-hidden="true"
            className="relative h-2 w-full rounded-full"
            style={{
              background:
                "linear-gradient(90deg, var(--muted) 0 40%, color-mix(in srgb, var(--tone-warning-dot) 45%, var(--muted)) 40% 70%, color-mix(in srgb, var(--tone-danger-dot) 45%, var(--muted)) 70% 90%, color-mix(in srgb, var(--tone-danger-dot) 75%, var(--muted)) 90%)",
            }}
          >
            {openIncidents.map((i) => (
              <span
                key={i.id}
                title={`risk ${i.risk_score}`}
                className="absolute top-1/2 size-1.5 -translate-x-1/2 -translate-y-1/2 rounded-full bg-foreground opacity-65"
                style={{ left: `${i.risk_score}%` }}
              />
            ))}
            {value !== null ? (
              <>
                <span
                  className="absolute top-1/2 size-[18px] -translate-x-1/2 -translate-y-1/2 rounded-full border-[3px] border-primary bg-card shadow-sm"
                  style={{ left: `${value}%` }}
                />
                {/* The threshold's value pinned above the knob (the mockup). */}
                <span
                  data-slot="scale-pin"
                  className="absolute -top-[22px] -translate-x-1/2 text-[11.5px] font-semibold text-foreground tabular-nums"
                  style={{ left: `${value}%` }}
                >
                  {value}
                </span>
              </>
            ) : null}
          </div>
          {/* Each label sits under its own tick: 0, 40, 70, 90 and 100 on
              the 0-100 scale. The band names drop on phones. */}
          <div
            className="relative mt-2 h-4 text-[11.5px] text-muted-foreground"
            data-slot="scale-labels"
          >
            {SCALE_TICKS.map((t, i) => (
              <span
                key={t.at}
                className={cn(
                  "absolute top-0 whitespace-nowrap tabular-nums",
                  i === 0
                    ? ""
                    : i === SCALE_TICKS.length - 1
                      ? "-translate-x-full"
                      : "-translate-x-1/2",
                )}
                style={{ left: `${t.at}%` }}
              >
                {t.at}
                {t.band ? (
                  <span className="max-md:hidden"> · {t.band}</span>
                ) : null}
              </span>
            ))}
          </div>
        </div>
      ) : null}
    </IntCard>
  );
}

/**
 * Delivery health and the status-read (sync) state, side by side: a standing
 * error outranks a past success, and a destination that has never filed a
 * ticket is "No tickets yet", not "Delivering". The state chip sits in the card's
 * footer (DeliveryChip); these are its detail lines.
 */
function Health({ destination }: { destination: TicketingDestination }) {
  return (
    <div className="flex flex-col gap-1">
      {destination.last_error ? (
        <p
          className="rounded-md bg-tone-danger-bg px-2.5 py-1.5 text-[12.5px] text-tone-danger-fg"
          title={`${destination.last_error_at ? `${fullTime(destination.last_error_at)} · ` : ""}${destination.last_error}`}
        >
          {destination.last_error_at
            ? relativeTime(destination.last_error_at) + " — "
            : ""}
          {networkProblem(destination.last_error)}
        </p>
      ) : destination.last_ok_at ? (
        <span
          className="text-[12.5px] text-muted-foreground"
          title={fullTime(destination.last_ok_at)}
        >
          last {relativeTime(destination.last_ok_at)}
        </span>
      ) : (
        <span className="text-[12.5px] text-muted-foreground">
          no ticket filed yet
        </span>
      )}
      {destination.last_sync_error ? (
        <span className="text-[12.5px] font-medium text-tone-warning-fg">
          Status read failing: {destination.last_sync_error}
        </span>
      ) : destination.last_sync_at ? (
        <span
          className="text-[12.5px] text-muted-foreground"
          title={fullTime(destination.last_sync_at)}
        >
          status read {relativeTime(destination.last_sync_at)}
        </span>
      ) : null}
    </div>
  );
}

function DeliveryChip({ destination }: { destination: TicketingDestination }) {
  if (destination.last_error)
    return (
      <StatusChip tone="danger" dot>
        Failing
      </StatusChip>
    );
  if (destination.last_ok_at)
    return (
      <StatusChip tone="success" dot>
        Delivering
      </StatusChip>
    );
  // INT-4: "Waiting" read like an approval state; this one only means no
  // ticket has been filed through the destination yet.
  return (
    <StatusChip
      tone="neutral"
      dot
      title="Nothing has been filed through this destination yet."
    >
      No tickets yet
    </StatusChip>
  );
}

/**
 * Who gets emailed about an escalation beyond an incident's own assignee --
 * the SOAR-playbooks gap's "auto-notify beyond the assignee" slice. Covers
 * both triggers above: an SLA breach (where the assignee also gets their own
 * copy) and a risk-threshold breach (where a tenant-configured contact is the
 * only recipient, since that trigger has no per-incident owner of its own).
 */
function EscalationContactsCard({
  isAdmin,
  loading,
  error,
  value,
  onSaved,
}: {
  isAdmin: boolean;
  loading: boolean;
  error: string | undefined;
  value: EscalationContacts;
  onSaved: () => void;
}) {
  const [newEmail, setNewEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<string | undefined>();

  // Checked as it is typed, so "Add contact" is only on for an address.
  const typed = newEmail.trim();
  const emailProblem =
    typed === ""
      ? undefined
      : !looksLikeEmail(typed)
        ? "Enter a full email address, like name@company.com."
        : value.emails.some((e) => e.toLowerCase() === typed.toLowerCase())
          ? "That address is already a contact."
          : undefined;

  const addContact = async () => {
    const email = newEmail.trim();
    if (!email) {
      setSaveError("an email address is required");
      return;
    }
    if (emailProblem) return;
    setBusy(true);
    setSaveError(undefined);
    try {
      await api.setEscalationContacts([...value.emails, email]);
      setNewEmail("");
      onSaved();
    } catch (err) {
      setSaveError(
        err instanceof Error ? err.message : "Could not add the contact",
      );
    } finally {
      setBusy(false);
    }
  };

  const removeContact = async (email: string) => {
    setBusy(true);
    setSaveError(undefined);
    try {
      await api.setEscalationContacts(value.emails.filter((e) => e !== email));
      onSaved();
    } catch (err) {
      setSaveError(
        err instanceof Error ? err.message : "Could not remove the contact",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <IntCard aria-label="Escalation contacts">
      <CardHead
        title="Escalation contacts"
        sub="A manager or an on-call rotation to notify in addition to whoever an overdue incident is assigned to — and, for a risk-threshold breach above, the only recipient, since that trigger has no per-incident owner of its own."
      />

      {error ? (
        <div className="mt-2">
          <Notice>{error}</Notice>
        </div>
      ) : null}
      {saveError ? (
        <div className="mt-2">
          <Notice>{saveError}</Notice>
        </div>
      ) : null}

      {loading ? (
        <div className="mt-2">
          <BlockSkeleton rows={2} size="sm" />
        </div>
      ) : (
        <div className="mt-3">
          <div className="flex flex-col gap-2">
            {value.emails.length === 0 ? (
              <span className="text-[13px] text-muted-foreground">
                No contacts yet. An SLA breach emails only the incident's
                assignee, and a risk-threshold breach, which has no assignee,
                emails no one.
              </span>
            ) : (
              value.emails.map((email) => (
                <div
                  key={email}
                  className="flex items-center gap-2 border-t border-border pt-2 text-[13px] first:border-t-0 first:pt-0"
                >
                  <span className="min-w-0 flex-1 truncate">{email}</span>
                  {isAdmin ? (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      intent="danger"
                      disabled={busy}
                      onClick={() => void removeContact(email)}
                    >
                      Remove
                    </Button>
                  ) : null}
                </div>
              ))
            )}
          </div>
          {isAdmin ? (
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <Input
                type="email"
                placeholder="new-contact@acme.in"
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                disabled={busy}
                aria-label="Escalation contact email"
                aria-invalid={emailProblem ? true : undefined}
                aria-describedby={
                  emailProblem ? "escalation-email-problem" : undefined
                }
                className="max-w-64"
              />
              <Button
                type="button"
                size="sm"
                intent="approve"
                disabled={
                  busy || newEmail.trim() === "" || emailProblem !== undefined
                }
                onClick={() => void addContact()}
              >
                Add contact
              </Button>
              {emailProblem ? (
                <p
                  id="escalation-email-problem"
                  role="alert"
                  className="basis-full text-[12.5px] font-medium text-tone-danger-fg"
                >
                  {emailProblem}
                </p>
              ) : null}
            </div>
          ) : null}
        </div>
      )}
    </IntCard>
  );
}

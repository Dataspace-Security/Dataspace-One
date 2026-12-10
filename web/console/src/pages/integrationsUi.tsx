import * as React from "react";
import { Clock4, Radio, Ticket as TicketIcon, Zap } from "lucide-react";
import { cn } from "@/lib/utils";
import {
  api,
  type SIEMDestination,
  type TicketingDestination,
  type TicketingKind,
} from "../lib/api";
import { integrationsApi, type Playbook } from "../lib/integrations";
import { useAsync } from "../lib/useAsync";
import { StatBand, type StatCell } from "../components/StatBand";

/**
 * Page-only building blocks shared by the three Integrations pages (SIEM,
 * Ticketing, Playbooks), drawn after the integrations mockup: a 40 px tone
 * tile tinted from its own colour, a bordered key/value strip, and the card
 * surface those pages use. Decorative only; status is always a StatusChip.
 */

export type IntegrationTone =
  "primary" | "indigo" | "emerald" | "amber" | "violet" | "neutral";

// Literal class names so Tailwind's scanner sees each one.
const TONE_TEXT: Record<IntegrationTone, string> = {
  primary: "text-primary",
  indigo: "text-(--chart-2)",
  emerald: "text-(--chart-3)",
  amber: "text-(--chart-4)",
  violet: "text-(--chart-5)",
  neutral: "text-foreground-secondary",
};

/** The 40 px tile: the icon's own colour at 10 % behind it, a 16 % hairline. */
export function ToneTile({
  tone = "primary",
  className,
  children,
}: {
  tone?: IntegrationTone;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <span
      aria-hidden="true"
      className={cn(
        "grid size-10 flex-none place-items-center rounded-[11px] bg-[color-mix(in_srgb,currentColor_10%,transparent)] shadow-[inset_0_0_0_1px_color-mix(in_srgb,currentColor_16%,transparent)] [&_svg]:size-5",
        TONE_TEXT[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

/** A bordered strip of label/value pairs, equal columns, hairline dividers. */
export function KeyValues({
  items,
  className,
}: {
  /** `text`: a phrase rather than a figure, set a size smaller so it fits. */
  items: {
    label: string;
    value: React.ReactNode;
    title?: string;
    text?: boolean;
  }[];
  className?: string;
}) {
  return (
    <div
      className={cn(
        "grid overflow-hidden rounded-[10px] border border-border text-left",
        items.length === 2 ? "grid-cols-2" : "grid-cols-3",
        className,
      )}
    >
      {items.map((it, i) => (
        <div
          key={it.label}
          className={cn("min-w-0 px-3 py-2", i > 0 && "border-l border-border")}
          title={it.title}
        >
          <span className="block text-[11.5px] text-muted-foreground">
            {it.label}
          </span>
          {/* Values wrap rather than clip, so a short phrase stays readable. */}
          <b
            className={cn(
              "block leading-snug font-semibold tabular-nums text-foreground [overflow-wrap:anywhere]",
              it.text ? "text-[13.5px]" : "text-base",
            )}
          >
            {it.value}
          </b>
        </div>
      ))}
    </div>
  );
}

/** The card surface of these pages (the mockup's .card: 20 px padding). */
export function IntCard({
  className,
  children,
  ...props
}: React.ComponentProps<"section">) {
  return (
    <section
      className={cn(
        "rounded-lg border border-border bg-card p-5 shadow-sm",
        className,
      )}
      {...props}
    >
      {children}
    </section>
  );
}

/** A card's heading and its one-line explanation. */
export function CardHead({
  title,
  sub,
  aside,
}: {
  title: React.ReactNode;
  sub?: React.ReactNode;
  aside?: React.ReactNode;
}) {
  return (
    <div className="mb-3 flex flex-wrap items-start gap-3">
      <div className="min-w-0 flex-1">
        <h2 className="text-[15px] font-semibold text-foreground">{title}</h2>
        {sub ? (
          <div className="mt-1 text-[13px] text-foreground-secondary">
            {sub}
          </div>
        ) : null}
      </div>
      {aside}
    </div>
  );
}

/** One line of a "what is sent" list: a tick for what goes, a cross for what never does. */
export function SentLine({
  icon,
  muted,
  children,
}: {
  icon: React.ReactNode;
  muted?: boolean;
  children: React.ReactNode;
}) {
  return (
    <li className="flex items-start gap-2 text-[13px] text-foreground-secondary">
      <span
        aria-hidden="true"
        className={cn(
          "mt-0.5 flex-none [&_svg]:size-4",
          muted ? "text-muted-foreground" : "text-tone-success-fg",
        )}
      >
        {icon}
      </span>
      <span className="min-w-0">{children}</span>
    </li>
  );
}

/** The shared title and line of the three Integrations pages (the mockup's one header). */
/**
 * A Go network error from a delivery or a test ("dial tcp: lookup
 * siem.example.invalid on 127.0.0.53:53: no such host") as a sentence a
 * person can act on (INT-4). Anything it does not recognise passes through
 * unchanged; the raw text stays in the line's tooltip.
 */
export function networkProblem(text: string | null | undefined): string {
  const t = (text ?? "").trim();
  if (!t) return "";
  let m = /lookup ([^\s:]+).*?: no such host/i.exec(t);
  if (m)
    return `The host name ${m[1]} could not be found. Check the address for a typo, and that this server can look it up.`;
  m = /dial tcp ([^\s]+?): connect: connection refused/i.exec(t);
  if (m)
    return `${m[1]} refused the connection. Check the port, and that the receiver is listening.`;
  if (/i\/o timeout|deadline exceeded|Client\.Timeout/i.test(t))
    return "The receiver did not answer in time. Check the address, the port and any firewall in between.";
  m = /x509: (.+)$/i.exec(t);
  if (m) return `The receiver's certificate could not be verified: ${m[1]}.`;
  return t;
}

export const INTEGRATIONS_TITLE = "Integrations";
export const INTEGRATIONS_DESCRIPTION =
  "Send detections to your SIEM, open tickets, and run playbooks when incidents match.";

const TICKETING_TOOL: Record<TicketingKind, string> = {
  servicenow: "ServiceNow",
  jira_cloud: "Jira Cloud",
  jira_dc: "Jira Data Center",
  freshservice: "Freshservice",
  zendesk: "Zendesk",
  webhook: "Signed webhook",
};

/**
 * The one stat band every Integrations tab shows (the mockup): SIEM
 * connected, delivery lag, the ticketing tool and its threshold, and
 * playbooks on. The tab passes what it already reads (`own`), and the band
 * reads the rest itself; a read that fails or is refused shows a dash.
 */
export function IntegrationsBand({
  own,
  siem,
  ticketing,
  threshold,
  playbooks,
  loading,
  onUnauthenticated,
}: {
  own: "siem" | "ticketing" | "playbooks";
  siem?: { destinations: SIEMDestination[]; lagSeconds: number };
  ticketing?: TicketingDestination[];
  threshold?: number | null;
  playbooks?: Playbook[];
  loading?: boolean;
  onUnauthenticated: () => void;
}) {
  const siemRead = useAsync(
    () =>
      own === "siem"
        ? Promise.resolve(undefined)
        : api.siem().catch(() => undefined),
    [own],
    { onUnauthenticated },
  );
  const ticketingRead = useAsync(
    () =>
      own === "ticketing"
        ? Promise.resolve(undefined)
        : Promise.all([
            api.ticketing().catch(() => undefined),
            api.riskTicketThreshold().catch(() => undefined),
          ]),
    [own],
    { onUnauthenticated },
  );
  const playbooksRead = useAsync(
    () =>
      own === "playbooks"
        ? Promise.resolve(undefined)
        : integrationsApi.playbooks().catch(() => undefined),
    [own],
    { onUnauthenticated },
  );

  const s = own === "siem" ? siem : siemRead.data;
  const t =
    own === "ticketing" ? ticketing : ticketingRead.data?.[0]?.destinations;
  const th =
    own === "ticketing" ? threshold : ticketingRead.data?.[1]?.threshold;
  const p = own === "playbooks" ? playbooks : playbooksRead.data;

  // A switched-off destination sends nothing, so it is not "connected"
  // however it last fared.
  const connected = s?.destinations.filter(
    (d) => d.enabled && d.last_ok_at && !d.last_error,
  ).length;
  const tool = t?.find((d) => d.enabled);

  const cells: StatCell[] = [
    {
      key: "connected",
      icon: <Radio aria-hidden="true" />,
      tileTone: "ok",
      valueLabel: s ? `${connected} of ${s.destinations.length}` : "—",
      label: "SIEM connected",
      hint: "Switched-on SIEM destinations with a past success and no standing error, of every SIEM destination.",
      countUp: false,
    },
    {
      key: "lag",
      icon: <Clock4 aria-hidden="true" />,
      tileTone: "c1",
      // INT-3: a design figure, not a measurement, so it is shown only when
      // there is a destination for it to describe.
      valueLabel: s && s.destinations.length > 0 ? `${s.lagSeconds} s` : "—",
      label: "expected delivery lag",
      hint:
        s && s.destinations.length === 0
          ? "No SIEM destination is set up, so nothing is delivered and there is no lag to show."
          : "SIEM delivery is at-least-once and is built to run about this far behind live; each destination's measured lag is on its card.",
      countUp: false,
    },
    {
      key: "tool",
      icon: <TicketIcon aria-hidden="true" />,
      tileTone: "c2",
      // With no destination enabled there is no tool to name.
      valueLabel: tool
        ? TICKETING_TOOL[tool.kind ?? "webhook"]
        : t?.length
          ? "None enabled"
          : "—",
      label: th != null ? `tickets at risk ${th}+` : "tickets",
      hint: "The enabled ticketing destination's tool; when a risk threshold is set, destinations with auto-file on get a ticket at or above it.",
      countUp: false,
    },
    {
      key: "playbooks",
      icon: <Zap aria-hidden="true" />,
      tileTone: "c4",
      valueLabel: p
        ? `${p.filter((x) => x.enabled).length} of ${p.length}`
        : "—",
      label: "playbooks on",
      hint: "Playbooks that run when an incident matches; the rest are off but kept.",
      countUp: false,
    },
  ];
  return <StatBand cells={cells} loading={loading} />;
}

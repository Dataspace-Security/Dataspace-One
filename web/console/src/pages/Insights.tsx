import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { BlockSkeleton } from "../components/BlockSkeleton";
import type { SessionInfo } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import {
  applyLink,
  canApply,
  contributorText,
  insightsApi,
  OWNER_STATUS,
  trendText,
  type Contributor,
  type InsightArea,
  type InsightFinding,
  type Proposal,
  type Trend,
} from "../lib/insights";

/*
 * Insights (PRD Part H, P3): intelligence and optimisation. Every figure on
 * this page is arithmetic over the workspace's own records -- medians,
 * spreads, a straight line -- shown with the parts that made it. No model
 * writes any of it, and nothing here changes what devices enforce: the most
 * this page does is file a proposal, which waits for the approval engine
 * before anyone may apply it.
 */

type Tab =
  | "patch"
  | "behaviour"
  | "remediation"
  | "data"
  | "platform"
  | "optimization"
  | "evidence"
  | "executive";

const READERS = ["owner", "admin", "auditor"];
const TRIAGE = ["owner", "admin", "analyst"];

const TABS: { id: Tab; label: string; roles: string[] }[] = [
  { id: "patch", label: "Fix these first", roles: READERS },
  { id: "behaviour", label: "Behaviour", roles: TRIAGE },
  { id: "remediation", label: "Remediation", roles: READERS },
  { id: "data", label: "Data exposure", roles: READERS },
  { id: "platform", label: "Platform health", roles: READERS },
  { id: "optimization", label: "Fleet optimisation", roles: READERS },
  { id: "evidence", label: "Compliance evidence", roles: READERS },
  { id: "executive", label: "Executive trends", roles: READERS },
];

export function visibleTabs(role: string) {
  return TABS.filter((t) => t.roles.includes(role));
}

function Contributors({ items }: { items?: Contributor[] }) {
  if (!items?.length) return null;
  return (
    <ul className="mt-1 list-disc pl-5 text-[12.5px] text-muted-foreground">
      {items.map((c, i) => (
        <li key={i}>{contributorText(c)}</li>
      ))}
    </ul>
  );
}

const SEVERITY_CLS: Record<string, string> = {
  high: "bg-tone-danger-bg text-tone-danger-fg",
  medium: "bg-tone-warning-bg text-tone-warning-fg",
  low: "bg-muted text-muted-foreground",
  info: "bg-muted text-muted-foreground",
};

function Badge({
  tone,
  children,
}: {
  tone: string;
  children: React.ReactNode;
}) {
  return (
    <span
      className={cn(
        "inline-flex rounded px-1.5 py-0.5 text-[11.5px] font-medium",
        SEVERITY_CLS[tone] ?? SEVERITY_CLS.low,
      )}
    >
      {children}
    </span>
  );
}

function errText(e: unknown, fallback: string) {
  return e instanceof Error ? e.message : fallback;
}

// --- Fix these first --------------------------------------------------------

function PatchTab({ onUnauthenticated }: { onUnauthenticated: () => void }) {
  const st = useAsync(() => insightsApi.priorities(), [], {
    onUnauthenticated,
  });
  if (st.error) return <Notice>{st.error}</Notice>;
  if (!st.data) return <BlockSkeleton />;
  const { plan, rows } = st.data;
  return (
    <div className="space-y-4">
      <section
        aria-labelledby="plan-h"
        className="rounded-lg border border-border bg-card p-4"
      >
        <h2 id="plan-h" className="text-[15px] font-semibold">
          Fix these first, week {plan.week}
        </h2>
        <p className="text-[13px] text-muted-foreground">
          {plan.outstanding} patch(es) are missing somewhere. Known-exploited
          patches due within two weeks come first, then the highest scores.
        </p>
        {plan.items.length === 0 ? (
          <p className="mt-2 text-sm">Nothing is missing. Nothing to plan.</p>
        ) : (
          <ol className="mt-3 space-y-3">
            {plan.items.map((it) => (
              <li key={it.row.package_id} className="text-[13.5px]">
                <div className="font-medium">
                  {it.rank}. {it.row.title}{" "}
                  <span className="text-muted-foreground">
                    score {it.row.score} (base {it.row.base}), {it.row.missing}{" "}
                    device(s)
                  </span>
                  {it.row.kev ? (
                    <>
                      {" "}
                      <Badge tone="high">KEV</Badge>
                    </>
                  ) : null}
                </div>
                <div>{it.approach}</div>
                {it.why?.length ? (
                  <ul className="list-disc pl-5 text-[12.5px] text-muted-foreground">
                    {it.why.map((w) => (
                      <li key={w}>{w}</li>
                    ))}
                  </ul>
                ) : null}
              </li>
            ))}
          </ol>
        )}
      </section>
      <section aria-labelledby="prio-h">
        <h2 id="prio-h" className="text-[15px] font-semibold">
          Every missing patch, by contextual priority
        </h2>
        <p className="text-[13px] text-muted-foreground">
          The documented priority score plus what this workspace knows about the
          devices missing each patch: internet-facing, holding restricted data,
          a rising EPSS, and how installs from the vendor have gone here.
        </p>
        <table className="mt-2 w-full text-[13px]">
          <thead>
            <tr className="text-left text-muted-foreground">
              <th>Patch</th>
              <th>Score</th>
              <th>Devices</th>
              <th>Why</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr
                key={r.package_id}
                className="border-t border-border align-top"
              >
                <td className="py-1.5 pr-3">
                  {r.title}
                  <div className="text-muted-foreground">{r.vendor}</div>
                </td>
                <td className="pr-3">
                  {r.score}
                  <div className="text-muted-foreground">base {r.base}</div>
                </td>
                <td className="pr-3">
                  {r.missing}
                  {r.internet_facing_hosts.length ? (
                    <div className="text-muted-foreground">
                      internet-facing: {r.internet_facing_hosts.join(", ")}
                    </div>
                  ) : null}
                </td>
                <td>
                  <Contributors items={r.contributors} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}

// --- Findings (behaviour, platform, optimisation) ---------------------------

function FindingsTab({
  area,
  canAct,
  canDraft,
  onUnauthenticated,
}: {
  area: InsightArea;
  canAct: boolean;
  canDraft: boolean;
  onUnauthenticated: () => void;
}) {
  const [status, setStatus] = useState<"" | "dismissed" | "resolved">("");
  const list = useAsync(
    () => insightsApi.findings(area, status),
    [area, status],
    {
      onUnauthenticated,
    },
  );
  const [message, setMessage] = useState<{
    tone: "error" | "success";
    text: string;
  }>();
  const act = async (
    f: InsightFinding,
    s: "acknowledged" | "dismissed" | "open",
  ) => {
    setMessage(undefined);
    try {
      await insightsApi.setStatus(f.id, s);
      list.reload();
    } catch (e) {
      setMessage({ tone: "error", text: errText(e, "Could not change it") });
    }
  };
  const draft = async (f: InsightFinding) => {
    setMessage(undefined);
    try {
      const r = await insightsApi.draft(f.id);
      setMessage({
        tone: "success",
        text: r.created
          ? `Drafted a ${r.risk_level} proposal. It is under Remediation, where it can be submitted for approval.`
          : "A proposal from this finding already exists, under Remediation.",
      });
    } catch (e) {
      setMessage({ tone: "error", text: errText(e, "Could not draft it") });
    }
  };
  return (
    <div className="space-y-3">
      {area === "behaviour" ? (
        <Notice tone="info">
          These are indicators for a person to review, built from each
          person&apos;s and device&apos;s own four-week baseline and their
          peers&apos;. They raise no incident, change no risk score and block
          nothing. Unusual is not wrong: read the figures before drawing a
          conclusion.
        </Notice>
      ) : null}
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      <div className="flex items-center gap-2 text-[13px]">
        <span>Show</span>
        <Select
          value={status || "__open__"}
          onValueChange={(v) =>
            setStatus((v === "__open__" ? "" : v) as "" | "dismissed" | "resolved")
          }
        >
          <SelectTrigger aria-label="Which findings" size="sm">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__open__">Open and acknowledged</SelectItem>
            <SelectItem value="dismissed">Dismissed</SelectItem>
            <SelectItem value="resolved">Resolved</SelectItem>
          </SelectContent>
        </Select>
      </div>
      {list.error ? <Notice>{list.error}</Notice> : null}
      {!list.data && !list.error ? <BlockSkeleton /> : null}
      {list.data?.length === 0 ? (
        <p className="text-sm text-muted-foreground">Nothing here.</p>
      ) : null}
      <ul className="space-y-2">
        {(list.data ?? []).map((f) => (
          <li
            key={f.id}
            className="rounded-lg border border-border bg-card p-3"
            data-testid="finding"
          >
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={f.severity}>{f.severity}</Badge>
              <span className="font-medium">{f.title}</span>
              {f.status === "acknowledged" ? (
                <span className="text-[12px] text-muted-foreground">
                  acknowledged
                </span>
              ) : null}
            </div>
            {f.explanation.summary ? (
              <p className="mt-1 text-[13px]">{f.explanation.summary}</p>
            ) : null}
            <Contributors items={f.explanation.contributors} />
            <div className="mt-2 flex flex-wrap gap-2">
              {canAct && f.status === "open" ? (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => void act(f, "acknowledged")}
                >
                  Acknowledge
                </Button>
              ) : null}
              {canAct &&
              (f.status === "open" || f.status === "acknowledged") ? (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => void act(f, "dismissed")}
                >
                  Dismiss
                </Button>
              ) : null}
              {canAct && f.status === "dismissed" ? (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => void act(f, "open")}
                >
                  Reopen
                </Button>
              ) : null}
              {canDraft && f.explanation.draft ? (
                <Button size="sm" onClick={() => void draft(f)}>
                  Create draft: {f.explanation.draft.title} (
                  {f.explanation.draft.risk_level})
                </Button>
              ) : null}
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

// --- Remediation -------------------------------------------------------------

function ProposalCard({
  p,
  isAdmin,
  onChanged,
}: {
  p: Proposal;
  isAdmin: boolean;
  onChanged: (msg?: { tone: "error" | "success"; text: string }) => void;
}) {
  const [reason, setReason] = useState("");
  const submit = async () => {
    try {
      const r = await insightsApi.submit(p.id, reason.trim());
      onChanged({
        tone: "success",
        text:
          r.status === "submitted"
            ? "Submitted. It now waits for an approver under Requests; you cannot approve your own."
            : "Approved: below R3 no second person is needed. Apply it from its page, then mark it applied.",
      });
    } catch (e) {
      onChanged({ tone: "error", text: errText(e, "Could not submit it") });
    }
  };
  const move = async (to: "applied" | "dismissed") => {
    try {
      await (to === "applied"
        ? insightsApi.applied(p.id)
        : insightsApi.dismiss(p.id));
      onChanged();
    } catch (e) {
      onChanged({ tone: "error", text: errText(e, "Could not change it") });
    }
  };
  return (
    <li
      className="rounded-lg border border-border bg-card p-3"
      data-testid="proposal"
    >
      <div className="flex flex-wrap items-center gap-2">
        <Badge
          tone={
            p.risk_level === "R4" || p.risk_level === "R3" ? "medium" : "low"
          }
        >
          {p.risk_level}
        </Badge>
        <span className="font-medium">{p.title}</span>
        <span className="text-[12px] text-muted-foreground">{p.status}</span>
      </div>
      <p className="mt-1 text-[13px]">{p.action_label}</p>
      {p.detail?.signal ? (
        <p className="text-[12.5px] text-muted-foreground">
          Signal: {String(p.detail.signal)}
        </p>
      ) : null}
      <p className="text-[12.5px] text-muted-foreground">
        Recovery: {p.recovery_plan}
      </p>
      {p.needs_approval && p.status === "proposed" ? (
        <p className="text-[12.5px] text-muted-foreground">
          {p.risk_level} needs an approval through the approval engine before
          anyone may apply it.
        </p>
      ) : null}
      {isAdmin ? (
        <div className="mt-2 space-y-2">
          {p.status === "proposed" ? (
            <>
              <Textarea
                aria-label={`Reason for ${p.title}`}
                placeholder="Why this should be done (the approver and the audit log read this)"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
              />
              <div className="flex gap-2">
                <Button
                  size="sm"
                  disabled={reason.trim().length < 10}
                  onClick={() => void submit()}
                >
                  {p.needs_approval ? "Submit for approval" : "Approve"}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => void move("dismissed")}
                >
                  Dismiss
                </Button>
              </div>
            </>
          ) : null}
          {canApply(p) ? (
            <div className="flex gap-2">
              <Link className="text-[13px] underline" to={applyLink(p)}>
                Apply it from its page
              </Link>
              <Button
                size="sm"
                variant="outline"
                onClick={() => void move("applied")}
              >
                Mark applied
              </Button>
            </div>
          ) : null}
        </div>
      ) : null}
    </li>
  );
}

function RemediationTab({
  isAdmin,
  onUnauthenticated,
}: {
  isAdmin: boolean;
  onUnauthenticated: () => void;
}) {
  const list = useAsync(() => insightsApi.proposals(), [], {
    onUnauthenticated,
  });
  const [message, setMessage] = useState<{
    tone: "error" | "success";
    text: string;
  }>();
  return (
    <div className="space-y-3">
      <Notice tone="info">
        Rules turn risk signals into proposals: a known-exploited patch missing
        on internet-facing devices, or repeated restricted copies to USB under
        an exception. A proposal is a draft. Nothing runs from this page; R3 and
        R4 proposals go to the approval engine, and an approved one is applied
        from the action&apos;s own page.
      </Notice>
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      {list.error ? <Notice>{list.error}</Notice> : null}
      {list.data?.length === 0 ? (
        <p className="text-sm text-muted-foreground">No proposals.</p>
      ) : null}
      <ul className="space-y-2">
        {(list.data ?? []).map((p) => (
          <ProposalCard
            key={p.id}
            p={p}
            isAdmin={isAdmin}
            onChanged={(m) => {
              setMessage(m);
              list.reload();
            }}
          />
        ))}
      </ul>
    </div>
  );
}

// --- Data exposure -----------------------------------------------------------

function DataTab({ onUnauthenticated }: { onUnauthenticated: () => void }) {
  const st = useAsync(() => insightsApi.exposure(200), [], {
    onUnauthenticated,
  });
  if (st.error) return <Notice>{st.error}</Notice>;
  if (!st.data) return <BlockSkeleton />;
  const { rows, summary: s } = st.data;
  return (
    <div className="space-y-3">
      <p className="text-[13px] text-muted-foreground">
        Exposure is sensitivity × accessibility × external sharing, out of 100.{" "}
        {s.findings} finding(s): {s.high_exposure} at 50 or more, {s.stale} not
        modified for a year, {s.duplicated} with a copy elsewhere, {s.orphaned}{" "}
        whose owner has left or is not in the directory.
        {s.directory_used
          ? ""
          : " No directory is connected, so owners are not checked."}
      </p>
      <table className="w-full text-[13px]">
        <thead>
          <tr className="text-left text-muted-foreground">
            <th>File</th>
            <th>Exposure</th>
            <th>Hygiene</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id} className="border-t border-border align-top">
              <td className="py-1.5 pr-3">
                <div className="break-all">{r.path}</div>
                <div className="text-muted-foreground">
                  {r.hostname} · {r.label}
                </div>
              </td>
              <td className="pr-3">
                {r.score}
                <Contributors items={r.contributors} />
              </td>
              <td>
                {[
                  r.stale ? "stale" : "",
                  r.duplicates
                    ? `${r.duplicates} other cop${r.duplicates === 1 ? "y" : "ies"}`
                    : "",
                  OWNER_STATUS[r.owner_status] ?? r.owner_status,
                ]
                  .filter(Boolean)
                  .join("; ")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// --- Compliance evidence -----------------------------------------------------

function EvidenceTab({ onUnauthenticated }: { onUnauthenticated: () => void }) {
  const st = useAsync(() => insightsApi.evidence(), [], { onUnauthenticated });
  const [open, setOpen] = useState<string>("");
  if (st.error) return <Notice>{st.error}</Notice>;
  if (!st.data) return <BlockSkeleton />;
  return (
    <div className="space-y-3">
      <p className="text-[13px] text-muted-foreground">
        Each control, and where its live evidence is read. Evidence packs per
        framework are produced, signed, scheduled and kept under{" "}
        <Link className="underline" to="/report-packs">
          Report packs
        </Link>
        , and print these links beside every control.
      </p>
      <ul className="space-y-2">
        {st.data.map((fw) => (
          <li
            key={fw.id}
            className="rounded-lg border border-border bg-card p-3"
          >
            <button
              type="button"
              className="text-left font-medium"
              aria-expanded={open === fw.id}
              onClick={() => setOpen(open === fw.id ? "" : fw.id)}
            >
              {fw.name}
            </button>
            <div className="text-[12px] text-muted-foreground">
              {fw.authority}
            </div>
            {open === fw.id ? (
              <ul className="mt-2 space-y-1 text-[13px]">
                {fw.controls.map((c) => (
                  <li key={c.ref}>
                    <span className="font-medium">{c.ref}</span> {c.title}:{" "}
                    {c.links.length === 0 ? (
                      <span className="text-muted-foreground">
                        organisational; nothing in the product evidences it
                      </span>
                    ) : (
                      c.links.map((l, i) => (
                        <span key={l.title}>
                          {i ? ", " : ""}
                          <Link
                            className="underline"
                            to={l.report ? "/reports" : (l.path ?? "/reports")}
                          >
                            {l.title}
                          </Link>
                        </span>
                      ))
                    )}
                  </li>
                ))}
              </ul>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

// --- Executive trends --------------------------------------------------------

/** A series as a small line, with its numbers in the label for readers
 *  who cannot see it. */
function Sparkline({ values, label }: { values: number[]; label: string }) {
  if (values.length < 2) return null;
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  const pts = values
    .map(
      (v, i) =>
        `${(i / (values.length - 1)) * 120},${28 - ((v - min) / span) * 26}`,
    )
    .join(" ");
  return (
    <svg
      role="img"
      aria-label={`${label}: from ${values[0]} to ${values[values.length - 1]}`}
      width="120"
      height="30"
      className="text-primary"
    >
      <polyline
        points={pts}
        fill="none"
        stroke="currentColor"
        strokeWidth="1.5"
      />
    </svg>
  );
}

function TrendLine({
  title,
  trend,
  unit,
  note,
  values,
}: {
  title: string;
  trend: Trend;
  unit?: string;
  note?: string;
  values: number[];
}) {
  return (
    <div className="rounded-lg border border-border bg-card p-3">
      <div className="text-[13px] font-medium">{title}</div>
      <div className="flex items-center gap-3">
        <Sparkline values={values} label={title} />
        <span className="text-[13px]">
          {values.length ? trendText(trend, unit) : "no data yet"}
        </span>
      </div>
      {note && values.length ? (
        <p className="text-[12px] text-muted-foreground">{note}</p>
      ) : null}
    </div>
  );
}

function ExecutiveTab({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [days, setDays] = useState(90);
  const st = useAsync(() => insightsApi.executive(days), [days], {
    onUnauthenticated,
  });
  if (st.error) return <Notice>{st.error}</Notice>;
  if (!st.data) return <BlockSkeleton />;
  const { executive: ex, notes } = st.data;
  const pc = ex.patch_compliance
    .map((d) => d.percent)
    .filter((v): v is number => v !== null);
  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2 text-[13px]">
        <span>Period</span>
        <Select
          value={String(days)}
          onValueChange={(v) => setDays(Number(v))}
        >
          <SelectTrigger aria-label="Period" size="sm">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="30">30 days</SelectItem>
            <SelectItem value="90">90 days</SelectItem>
            <SelectItem value="180">180 days</SelectItem>
            <SelectItem value="365">A year</SelectItem>
          </SelectContent>
        </Select>
      </div>
      <div className="grid gap-3 lg:grid-cols-2">
        <TrendLine
          title="Average incident risk"
          trend={ex.risk_trend}
          note={notes.risk}
          values={ex.risk.map((d) => Math.round(d.avg_risk))}
        />
        <TrendLine
          title="Patch compliance"
          trend={ex.patch_compliance_trend}
          unit=" points"
          note={notes.patch}
          values={pc}
        />
        <TrendLine
          title="Controls evidenced"
          trend={ex.controls_trend}
          unit=" points"
          note={notes.controls}
          values={ex.controls.map((d) => d.percent)}
        />
        <TrendLine
          title="Incident SLA breaches per week"
          trend={ex.sla_trend}
          note={notes.sla}
          values={ex.sla_weeks.map((w) => w.count)}
        />
      </div>
      <p className="text-[13px]">
        {ex.days_to_target !== undefined && ex.days_to_target !== null
          ? `On its current line, patch compliance reaches ${ex.target}% in about ${ex.days_to_target} day(s).`
          : `Patch compliance is not on a line that reaches ${ex.target}%.`}{" "}
        {ex.sla_forecast.length
          ? `Expected SLA breaches over the next four weeks: ${ex.sla_forecast.map((f) => f.expected).join(", ")}.`
          : ""}
      </p>
      <section aria-labelledby="mttr-h">
        <h2 id="mttr-h" className="text-[15px] font-semibold">
          Time to resolve, by severity
        </h2>
        <table className="mt-1 w-full text-[13px]">
          <thead>
            <tr className="text-left text-muted-foreground">
              <th>Severity</th>
              <th>Resolved</th>
              <th>Mean hours</th>
              <th>Median hours</th>
              <th>Previous mean</th>
              <th>SLA breached</th>
            </tr>
          </thead>
          <tbody>
            {ex.mttr.map((m) => (
              <tr key={m.severity} className="border-t border-border">
                <td>{m.severity}</td>
                <td>{m.resolved}</td>
                <td>{m.mean_hours.toFixed(1)}</td>
                <td>{m.median_hours.toFixed(1)}</td>
                <td>
                  {m.previous_resolved ? m.previous_mean_hours.toFixed(1) : "–"}
                </td>
                <td>
                  {m.breached_sla} of {m.with_sla_due}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      {[
        { id: "dept", title: "By department", rows: ex.departments },
        { id: "loc", title: "By site", rows: ex.locations },
      ].map((s) => (
        <section key={s.id} aria-labelledby={`${s.id}-h`}>
          <h2 id={`${s.id}-h`} className="text-[15px] font-semibold">
            {s.title}
          </h2>
          <table className="mt-1 w-full text-[13px]">
            <thead>
              <tr className="text-left text-muted-foreground">
                <th>Unit</th>
                <th>Devices</th>
                <th>Incidents</th>
                <th>Open</th>
                <th>High</th>
                <th>Average risk</th>
              </tr>
            </thead>
            <tbody>
              {s.rows.map((u) => (
                <tr key={u.unit} className="border-t border-border">
                  <td>{u.unit}</td>
                  <td>{u.devices}</td>
                  <td>{u.incidents}</td>
                  <td>{u.open_incidents}</td>
                  <td>{u.high_incidents}</td>
                  <td>{u.avg_risk.toFixed(1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      ))}
      {ex.groups.length ? (
        <section aria-labelledby="grp-h">
          <h2 id="grp-h" className="text-[15px] font-semibold">
            Patch compliance by device group
          </h2>
          <ul className="text-[13px]">
            {ex.groups.map((g) => (
              <li key={g.group}>
                {g.group}: {g.percent}% ({g.compliant} of {g.devices})
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </div>
  );
}

// --- Page --------------------------------------------------------------------

export function Insights({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const tabs = visibleTabs(session.role);
  const [params, setParams] = useSearchParams();
  const asked = params.get("tab") as Tab | null;
  const tab: Tab | undefined =
    tabs.find((t) => t.id === asked)?.id ?? tabs[0]?.id;
  const isAdmin = session.role === "owner" || session.role === "admin";
  const [ran, setRan] = useState<string>();

  const run = async () => {
    setRan(undefined);
    try {
      const r = await insightsApi.run();
      setRan(
        `Done: ${r.behaviour} behaviour indicator(s), ${r.platform} platform finding(s), ` +
          `${r.optimization} recommendation(s), ${r.proposals_new} new proposal(s).` +
          (r.patch_plane
            ? ""
            : " The patch control plane is not configured, so the patch parts were skipped."),
      );
    } catch (e) {
      setRan(errText(e, "The pass failed"));
    }
  };

  if (!tab) {
    return (
      <Notice tone="info">
        Insights are for administrators, auditors and analysts.
      </Notice>
    );
  }
  return (
    <div className="space-y-5">
      <PageHeader
        title="Insights"
        description="What to fix first, what looks unusual, and where the fleet can do better: arithmetic over this workspace's own records, with the figures behind every line. Nothing here changes what devices enforce."
        actions={
          isAdmin ? (
            <Button variant="outline" onClick={() => void run()}>
              Run the analysis now
            </Button>
          ) : undefined
        }
      />
      {ran ? <Notice tone="info">{ran}</Notice> : null}
      <div
        role="tablist"
        aria-label="Insights sections"
        className="flex flex-wrap gap-1 border-b border-border"
      >
        {tabs.map((t) => (
          <button
            key={t.id}
            role="tab"
            type="button"
            aria-selected={tab === t.id}
            className={cn(
              "-mb-px border-b-2 px-3 py-2 text-sm",
              tab === t.id
                ? "border-primary font-medium text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground",
            )}
            onClick={() => setParams({ tab: t.id })}
          >
            {t.label}
          </button>
        ))}
      </div>
      {tab === "patch" ? (
        <PatchTab onUnauthenticated={onUnauthenticated} />
      ) : null}
      {tab === "behaviour" ? (
        <FindingsTab
          area="behaviour"
          canAct
          canDraft={false}
          onUnauthenticated={onUnauthenticated}
        />
      ) : null}
      {tab === "remediation" ? (
        <RemediationTab
          isAdmin={isAdmin}
          onUnauthenticated={onUnauthenticated}
        />
      ) : null}
      {tab === "data" ? (
        <DataTab onUnauthenticated={onUnauthenticated} />
      ) : null}
      {tab === "platform" ? (
        <FindingsTab
          area="platform"
          canAct={isAdmin}
          canDraft={false}
          onUnauthenticated={onUnauthenticated}
        />
      ) : null}
      {tab === "optimization" ? (
        <FindingsTab
          area="optimization"
          canAct={isAdmin}
          canDraft={isAdmin}
          onUnauthenticated={onUnauthenticated}
        />
      ) : null}
      {tab === "evidence" ? (
        <EvidenceTab onUnauthenticated={onUnauthenticated} />
      ) : null}
      {tab === "executive" ? (
        <ExecutiveTab onUnauthenticated={onUnauthenticated} />
      ) : null}
    </div>
  );
}

export default Insights;

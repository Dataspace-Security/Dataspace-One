import { Bell, ShieldCheck } from "lucide-react";
import { Link } from "react-router-dom";
import { api, type StatusComponent, type StatusIncident } from "../lib/api";
import { relativeTime } from "../lib/format";
import {
  historySummary,
  incidentTone,
  overallLabel,
  statusLabel,
  statusTone,
  uptimeLabel,
} from "../lib/status";
import { useAsync } from "../lib/useAsync";
import { Badge } from "@/components/ui/badge";
import { buttonVariants } from "@/components/ui/button";
import {
  EmptyState,
  Loading,
  Notice,
  Segmented,
  ThemeToggle,
} from "../components/ui";

/**
 * The public status page.
 *
 * Reachable signed out, which is the point: the person reading it is often
 * the one whose console just failed to load. So it stands outside the shell
 * -- its own header, no sidebar, nothing that needs a session -- and reads
 * one unauthenticated endpoint that carries no tenant data. It refreshes on
 * the same thirty-second cadence the server caches on.
 */
export function Status() {
  const state = useAsync(() => api.status(), [], { refreshMs: 30_000 });
  const data = state.data;

  return (
    <div className="status-page">
      <header className="status-bar">
        <span className="brand-mark" aria-hidden="true">
          <ShieldCheck size={16} strokeWidth={2.25} />
        </span>
        <h1 className="status-brand">DSS ONE status</h1>
        <span className="mono muted status-bar-note">public, no sign-in</span>
        <span className="status-bar-grow" />
        {/* Honest about what is behind the button: there is no mailing list
            yet, and a button that pretends to subscribe you to one is worse
            than one that says so. */}
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          disabled
          title="Email subscriptions not built"
        >
          <Bell size={14} strokeWidth={2.25} aria-hidden="true" /> Subscribe
        </button>
        <ThemeToggle />
        <Link
          className={buttonVariants({ variant: "outline", size: "sm" })}
          to="/"
        >
          Console
        </Link>
      </header>

      <main className="status-body" id="main">
        {state.loading ? (
          <Loading />
        ) : state.error || !data ? (
          <Notice>
            The status page itself could not be loaded
            {state.error ? `: ${state.error}` : ""}. That is a signal in its own
            right -- the API that serves this page is not answering.
          </Notice>
        ) : (
          <>
            <div
              className="status-overall"
              data-tone={statusTone(data.overall)}
              role="status"
            >
              <span className="status-dot" aria-hidden="true" />
              <span className="status-overall-text">
                {overallLabel(data.overall, data.region)}
              </span>
              <span className="mono muted status-updated">
                Updated {relativeTime(data.updated_at)}
              </span>
            </div>

            {/* One deployment serves one region, so there is exactly one tab.
                It is still a tab, so the page reads the same as the one for
                a deployment elsewhere. */}
            <div className="status-region">
              <Segmented
                kind="tabs"
                label="Region"
                value="here"
                onChange={() => {}}
                options={[
                  {
                    value: "here",
                    label: (
                      <>
                        {data.region || "This deployment"}
                        <span
                          className="status-dot status-dot-small"
                          data-tone={statusTone(data.overall)}
                          aria-hidden="true"
                        />
                      </>
                    ),
                  },
                ]}
              />
              <span className="muted status-region-note">
                This deployment serves one region. A deployment in another
                region has its own status page.
              </span>
            </div>

            <section className="card status-components" aria-label="Components">
              {data.components.map((c) => (
                <ComponentRow key={c.name} component={c} />
              ))}
            </section>

            <section className="card status-incidents">
              <div className="status-incidents-head">
                <h2 className="card-title">Incidents</h2>
                <span className="muted">
                  Written by people, kept for 2 years
                </span>
              </div>
              {data.incidents.length === 0 ? (
                <EmptyState>No incidents in the last two years.</EmptyState>
              ) : (
                data.incidents.map((inc) => (
                  <IncidentCard key={inc.id} incident={inc} />
                ))
              )}
            </section>

            <p className="muted status-footnote">
              Uptime counts the API and console only. Agents enforce from a
              cached bundle during any cloud outage, so protection on endpoints
              is not interrupted by anything listed here.
            </p>
          </>
        )}
      </main>
    </div>
  );
}

function ComponentRow({ component: c }: { component: StatusComponent }) {
  return (
    <div className="status-row">
      <span className="status-row-name">
        <strong>{c.name}</strong>
        <span className="muted">{c.note}</span>
      </span>
      <div
        className="hist"
        role="img"
        aria-label={historySummary(c.history)}
        title="Last 90 days"
      >
        {c.history.map((d, i) => (
          <i key={i} data-s={d} />
        ))}
      </div>
      <span className="status-row-state">
        <Badge className="badge" data-tone={statusTone(c.status)}>
          <span className="badge-dot" aria-hidden="true" />
          {statusLabel(c.status)}
        </Badge>
        <span className="mono muted status-uptime">
          {uptimeLabel(c.uptime_90d)} · 90 d
        </span>
      </span>
    </div>
  );
}

function IncidentCard({ incident: inc }: { incident: StatusIncident }) {
  // Open while it is live; a resolved incident folds to its one line.
  return (
    <details className="status-incident" open={inc.state !== "resolved"}>
      <summary>
        <Badge className="badge" data-tone={incidentTone(inc.state)}>
          <span className="badge-dot" aria-hidden="true" />
          {capitalise(inc.state)}
        </Badge>
        <span className="status-incident-title">{inc.title}</span>
        <span className="mono muted status-incident-when">
          {dayOf(inc.created_at)}
          {inc.region ? ` · ${inc.region}` : ""}
        </span>
      </summary>
      <div className="status-timeline">
        {inc.updates.map((u, i) => (
          <div key={i} className="status-update">
            <span className="mono muted">
              {timeOf(u.created_at)} · {capitalise(u.state)}
            </span>
            <span className="status-update-text">{u.text}</span>
          </div>
        ))}
      </div>
    </details>
  );
}

function capitalise(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

function dayOf(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? ""
    : d.toLocaleDateString(undefined, {
        day: "numeric",
        month: "short",
        year: "numeric",
      });
}

function timeOf(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? ""
    : d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

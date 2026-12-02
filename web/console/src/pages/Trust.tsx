import { ShieldCheck } from "lucide-react";
import { Link } from "react-router-dom";
import { api, type TrustAdvisory, type TrustPage } from "../lib/api";
import { advisoryAnchor, certTone, safeLink } from "../lib/trust";
import { useAsync } from "../lib/useAsync";
import { Badge } from "@/components/ui/badge";
import { buttonVariants } from "@/components/ui/button";
import {
  EmptyState,
  Loading,
  Notice,
  SeverityBadge,
  ThemeToggle,
} from "../components/ui";

/**
 * The public trust page: what a buyer's security reviewer checks before
 * signing. Like the status page it stands outside the shell and needs no
 * session. Every word comes from GET /api/v1/trust -- the operator's
 * docs/trust files, the deployment's region and the compliance catalogue --
 * so it changes without a console release. The same content is served as
 * plain HTML at /public/trust, which is the address to give a reviewer.
 */
export function Trust() {
  const state = useAsync(() => api.trust(), []);
  const data = state.data;

  return (
    <div className="status-page">
      <header className="status-bar">
        <span className="brand-mark" aria-hidden="true">
          <ShieldCheck size={16} strokeWidth={2.25} />
        </span>
        <h1 className="status-brand">DSS ONE trust and security</h1>
        <span className="mono muted status-bar-note">public, no sign-in</span>
        <span className="status-bar-grow" />
        <ThemeToggle />
        <Link
          className={buttonVariants({ variant: "outline", size: "sm" })}
          to="/status"
        >
          Status
        </Link>
        <Link
          className={buttonVariants({ variant: "outline", size: "sm" })}
          to="/"
        >
          Console
        </Link>
      </header>

      <main className="status-body trust-body" id="main">
        {state.loading ? (
          <Loading />
        ) : state.error || !data ? (
          <Notice>
            The trust page could not be loaded
            {state.error ? `: ${state.error}` : ""}.
          </Notice>
        ) : (
          <TrustContent data={data} />
        )}
      </main>
    </div>
  );
}

function TrustContent({ data }: { data: TrustPage }) {
  const disclosure = safeLink(data.contact.disclosure_url);
  return (
    <>
      <p className="muted trust-lede">
        Last reviewed {data.updated_at}.
        {data.contact.security_email ? (
          <>
            {" "}
            Questions:{" "}
            <a href={`mailto:${data.contact.security_email}`}>
              {data.contact.security_email}
            </a>
            .
          </>
        ) : null}
        {disclosure ? (
          <>
            {" "}
            <a href={disclosure}>Vulnerability disclosure policy</a>.
          </>
        ) : null}{" "}
        Plain HTML for reviewers: <a href="/public/trust">/public/trust</a>.
      </p>

      <section className="card" aria-labelledby="trust-hosting">
        <h2 className="card-title" id="trust-hosting">
          Where your data is hosted
        </h2>
        <p>
          <strong>
            This deployment runs in:{" "}
            {data.hosting.deployment_region || "not stated by its operator"}.
          </strong>
        </p>
        <p>{data.hosting.statement}</p>
        {data.hosting.details.length > 0 ? (
          <ul className="trust-list">
            {data.hosting.details.map((d) => (
              <li key={d}>{d}</li>
            ))}
          </ul>
        ) : null}
        <p className="muted">
          Regions offered at sign-up:{" "}
          {data.hosting.signup_regions
            .map(
              (r) =>
                `${r.name}${r.location ? ` (${r.location})` : ""} ${r.code}`,
            )
            .join(", ")}
          .
        </p>
      </section>

      <section className="card" aria-labelledby="trust-compliance">
        <h2 className="card-title" id="trust-compliance">
          Regulatory mapping
        </h2>
        <p>{data.compliance.summary}</p>
        {safeLink(data.compliance.url) ? (
          <p>
            <a href={safeLink(data.compliance.url) ?? undefined}>
              Read the full mapping
            </a>
          </p>
        ) : (
          <p className="muted">
            Signed-in customers see the full mapping, with live results for
            their workspace, in the{" "}
            <Link to="/compliance">Compliance Center</Link>. A published copy is
            not available yet.
          </p>
        )}
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Framework</th>
                <th scope="col">Controls mapped</th>
                <th scope="col">Automated checks cited</th>
              </tr>
            </thead>
            <tbody>
              {data.compliance.frameworks.map((f) => (
                <tr key={f.id}>
                  <td>
                    <strong>{f.name}</strong>
                    <div className="muted">{f.authority}</div>
                    {f.control_list && f.control_list.length > 0 ? (
                      <ul className="trust-list trust-controls">
                        {f.control_list.map((c) => (
                          <li key={c.ref}>
                            <span className="mono">{c.ref}</span> {c.title}
                          </li>
                        ))}
                      </ul>
                    ) : null}
                  </td>
                  <td className="num">{f.controls}</td>
                  <td className="num">{f.checks}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="card" aria-labelledby="trust-never">
        <h2 className="card-title" id="trust-never">
          What we never collect
        </h2>
        <ul className="trust-list">
          {data.never_collect.map((n) => (
            <li key={n.item}>
              <strong>{n.item}.</strong> {n.detail}{" "}
              <span className="muted">Source: {n.source}</span>
            </li>
          ))}
        </ul>
      </section>

      <section className="card" aria-labelledby="trust-certs">
        <h2 className="card-title" id="trust-certs">
          Certifications and assessments
        </h2>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Certification</th>
                <th scope="col">Status</th>
                <th scope="col">As of</th>
              </tr>
            </thead>
            <tbody>
              {data.certifications.map((c) => {
                const evidence = safeLink(c.evidence_url);
                return (
                  <tr key={c.name}>
                    <td>
                      <strong>{c.name}</strong>
                      {c.detail ? (
                        <div className="muted">{c.detail}</div>
                      ) : null}
                    </td>
                    <td>
                      <Badge className="badge" data-tone={certTone(c.status)}>
                        <span className="badge-dot" aria-hidden="true" />
                        {c.status_label}
                      </Badge>
                      {evidence ? (
                        <>
                          {" "}
                          <a href={evidence}>Evidence</a>
                        </>
                      ) : null}
                    </td>
                    <td className="mono">{c.as_of}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section className="card" aria-labelledby="trust-docs">
        <h2 className="card-title" id="trust-docs">
          Documents
        </h2>
        <ul className="trust-list">
          {data.documents.map((d) => {
            const href = safeLink(d.url);
            return (
              <li key={d.id}>
                {href ? (
                  <a href={href}>{d.title}</a>
                ) : (
                  <>{d.title}: not published yet.</>
                )}
                {d.note ? <span className="muted"> {d.note}</span> : null}
              </li>
            );
          })}
        </ul>
      </section>

      <section className="card" aria-labelledby="trust-subprocessors">
        <h2 className="card-title" id="trust-subprocessors">
          Sub-processors
        </h2>
        <p className="muted">
          Third parties that process customer data for the hosted service. List
          reviewed {data.subprocessors_reviewed}.
        </p>
        {data.subprocessors.length === 0 ? (
          <EmptyState>No sub-processors are listed.</EmptyState>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Purpose</th>
                  <th scope="col">Data</th>
                  <th scope="col">Location</th>
                </tr>
              </thead>
              <tbody>
                {data.subprocessors.map((s) => {
                  const href = safeLink(s.url);
                  return (
                    <tr key={s.name}>
                      <td>{href ? <a href={href}>{s.name}</a> : s.name}</td>
                      <td>{s.purpose}</td>
                      <td>{s.data}</td>
                      <td>{s.location}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card" aria-labelledby="trust-bulletin">
        <h2 className="card-title" id="trust-bulletin">
          Security bulletin
        </h2>
        {data.advisories.length === 0 ? (
          <EmptyState>No security advisories have been published.</EmptyState>
        ) : (
          data.advisories.map((a) => <AdvisoryCard key={a.id} advisory={a} />)
        )}
      </section>
    </>
  );
}

function AdvisoryCard({ advisory: a }: { advisory: TrustAdvisory }) {
  return (
    <article className="trust-advisory" id={advisoryAnchor(a.id)}>
      <h3>
        <a href={a.permalink} className="mono">
          {a.id}
        </a>{" "}
        {a.title}
      </h3>
      <p className="muted">
        <SeverityBadge severity={a.severity} /> Published {a.published}
        {a.updated ? `, updated ${a.updated}` : ""}
        {a.cves.length > 0 ? ` · ${a.cves.join(", ")}` : ""}
      </p>
      {a.withdrawn ? (
        <Notice tone="info">Withdrawn: {a.withdrawn_reason}</Notice>
      ) : null}
      <p>{a.summary}</p>
      <dl className="trust-facts">
        <dt>Affected</dt>
        <dd>{a.affected}</dd>
        <dt>Fixed in</dt>
        <dd>{a.fixed_in || "Not yet fixed"}</dd>
        <dt>Action required</dt>
        <dd>{a.action_required || "None"}</dd>
      </dl>
    </article>
  );
}

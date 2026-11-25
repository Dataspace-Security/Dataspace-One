import { useState } from "react";
import { Link } from "react-router-dom";
import { api, type ClassifierEntry } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  EmptyState,
  Loading,
  Notice,
  PageHead,
  Segmented,
} from "../components/ui";

/**
 * The Classifiers library: every way a policy can recognise data -- built-in
 * detectors, custom detectors, fingerprints, exact-match datasets and labels
 * -- in one list, with the policies that use each and whether devices have
 * what is saved. Each kind is still created and edited on its own page; this
 * is where you find out what exists and what depends on it.
 */

type Filter = "all" | ClassifierEntry["kind"];

export const KIND_INFO: Record<
  ClassifierEntry["kind"],
  { label: string; manage?: string }
> = {
  custom_detector: {
    label: "Custom detector",
    manage: "/data-types/detectors",
  },
  fingerprint: { label: "Fingerprint", manage: "/data-types/fingerprints" },
  dataset: { label: "Exact-match dataset", manage: "/data-types/datasets" },
  label: { label: "Label", manage: "/inventory" },
  detector: { label: "Built-in detector" },
};

export const STATUS_INFO: Record<
  ClassifierEntry["status"],
  { label: string; tone: string; title: string }
> = {
  live: {
    label: "Live",
    tone: "good",
    title: "Devices have exactly what is saved.",
  },
  changed: {
    label: "Changed",
    tone: "warning",
    title: "Saved since the live bundle; publish to send it to devices.",
  },
  unpublished: {
    label: "Not yet published",
    tone: "info",
    title: "Saved but not on any device yet; publish to send it.",
  },
  not_shipped: {
    label: "Not shipped",
    tone: "neutral",
    title:
      "No enabled policy uses this dataset, so no bundle carries it to devices.",
  },
  built_in: {
    label: "Built in",
    tone: "neutral",
    title: "Part of the product's detector content; always on devices.",
  },
};

/** Narrows the list to a kind and a search over name, id and users. */
export function filterClassifiers(
  all: readonly ClassifierEntry[],
  kind: Filter,
  query: string,
  unusedOnly: boolean,
): ClassifierEntry[] {
  const q = query.trim().toLowerCase();
  return all.filter(
    (c) =>
      (kind === "all" || c.kind === kind) &&
      (!unusedOnly || c.used_by.length === 0) &&
      (!q ||
        c.name.toLowerCase().includes(q) ||
        c.id.toLowerCase().includes(q) ||
        c.used_by.some((u) => u.name.toLowerCase().includes(q))),
  );
}

export function Classifiers({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const list = useAsync(() => api.classifiers(), [], { onUnauthenticated });
  const [kind, setKind] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const [unused, setUnused] = useState(false);

  if (list.loading && !list.data) return <Loading />;
  if (list.error && !list.data) return <Notice>{list.error}</Notice>;
  const all = list.data ?? [];
  const rows = filterClassifiers(all, kind, query, unused);
  const count = (k: Filter) =>
    k === "all" ? all.length : all.filter((c) => c.kind === k).length;
  const pending = all.filter(
    (c) => c.status === "changed" || c.status === "unpublished",
  ).length;

  return (
    <>
      <PageHead
        title="Data types"
        subtitle="Everything a policy can recognise: built-in identifiers, your patterns, your records and your documents. Which policies use each, and whether devices have it."
      />

      {pending > 0 ? (
        <Notice tone="warning">
          {pending} {pending === 1 ? "classifier has" : "classifiers have"}{" "}
          changes devices do not have yet.{" "}
          <Link to="/policies">Review &amp; publish on Policies</Link>.
        </Notice>
      ) : null}

      <div className="filters">
        <Segmented
          kind="tabs"
          label="Kind"
          value={kind}
          onChange={setKind}
          options={[
            { value: "all", label: "All", count: count("all") },
            {
              value: "custom_detector",
              label: "Custom detectors",
              count: count("custom_detector"),
            },
            {
              value: "fingerprint",
              label: "Fingerprints",
              count: count("fingerprint"),
            },
            { value: "dataset", label: "Datasets", count: count("dataset") },
            { value: "label", label: "Labels", count: count("label") },
            {
              value: "detector",
              label: "Built-in detectors",
              count: count("detector"),
            },
          ]}
        />
        <Input
          style={{ maxWidth: 260 }}
          placeholder="Search names and policies"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          aria-label="Search classifiers"
        />
        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={unused}
            onChange={(e) => setUnused(e.target.checked)}
          />
          Unused only
        </label>
      </div>

      <div className="table-wrap">
        {rows.length === 0 ? (
          <EmptyState>
            {all.length === 0
              ? "No classifiers yet."
              : "Nothing matches these filters."}
          </EmptyState>
        ) : (
          <table className="table-cards">
            <thead>
              <tr>
                <th>Name</th>
                <th>Kind</th>
                <th>Status</th>
                <th>Used by</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.map((c) => {
                const st = STATUS_INFO[c.status];
                const info = KIND_INFO[c.kind];
                return (
                  <tr key={`${c.kind}-${c.id}`}>
                    <td data-label="Name" data-wide>
                      <div className="cell-text">
                        <strong>{c.name}</strong>
                        {c.id !== c.name ? (
                          <span className="muted mono"> {c.id}</span>
                        ) : null}
                      </div>
                      {c.summary ? (
                        <div className="tile-note" style={{ margin: 0 }}>
                          {c.summary}
                        </div>
                      ) : null}
                    </td>
                    <td data-label="Kind" className="muted">
                      {info.label}
                    </td>
                    <td data-label="Status">
                      <Badge
                        className="badge"
                        data-tone={st.tone}
                        title={st.title}
                      >
                        <span className="badge-dot" aria-hidden="true" />
                        {st.label}
                      </Badge>
                    </td>
                    <td data-label="Used by">
                      {c.used_by.length === 0 ? (
                        <span className="muted">no policy</span>
                      ) : (
                        <span className="used-by">
                          {c.used_by.map((u, i) => (
                            <span key={u.id}>
                              {i > 0 ? ", " : ""}
                              <Link
                                to="/policies"
                                className={u.enabled ? undefined : "muted"}
                                title={u.enabled ? undefined : "Disabled"}
                              >
                                {u.name}
                              </Link>
                            </span>
                          ))}
                        </span>
                      )}
                    </td>
                    <td>
                      {info.manage ? (
                        <Link className={buttonVariants({ variant: "outline", size: "sm" })} to={info.manage}>
                          Manage
                        </Link>
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
      <p className="tile-note" style={{ marginTop: 12 }}>
        Status compares what is saved with the bundle every device without a
        group of its own runs. Saving a classifier changes nothing on a device
        until the next publish.
      </p>
    </>
  );
}

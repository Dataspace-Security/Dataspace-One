import { useState } from "react";
import { Link } from "react-router-dom";
import { motion } from "motion/react";
import {
  Database,
  FileText,
  FingerprintPattern,
  FlaskConical,
  Library,
  Plus,
  ScanText,
  ShieldCheck,
  Tag,
  Upload,
} from "lucide-react";
import { api, type ClassifierEntry } from "../lib/api";
import { detectorLabel } from "../lib/policyForm";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { buttonVariants } from "@/components/ui/button";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { StatBand, type StatCell } from "../components/StatBand";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import {
  ColumnsMenu,
  FacetSelect,
  FacetToggle,
  SectionHead,
  TableCard,
  ToolbarSearch,
  ResetButton,
  TD,
  TH,
  TR,
} from "./protectParts";

/**
 * The Classifiers library: every way a policy can recognise data -- built-in
 * detectors, custom detectors, fingerprints, exact-match datasets and labels
 * -- in one list, with the policies that use each and whether devices have
 * what is saved. Each kind is still created and edited on its own page; this
 * is where you find out what exists and what depends on it.
 *
 * Laid out as the data-types mockup: compact header, a four-stat band,
 * the data table and "Test a sample". The server reports no match counts
 * per data type and has no on/off switch or tester for the built-in
 * identifiers (gap GB3), so the "Matches · 7 d" column and stat show a
 * dash that says why, and "Test a sample" points at Your patterns, where
 * a custom detector can be tried on sample text.
 */

type Filter = "all" | ClassifierEntry["kind"];
type StatusFilter = "all" | ClassifierEntry["status"];
/** The table's optional columns (the Identifier column always shows). */
type Column = "kind" | "status" | "matches" | "used";
const COLUMNS: readonly { id: Column; label: string }[] = [
  { id: "kind", label: "Kind" },
  { id: "status", label: "Status" },
  { id: "matches", label: "Matches · 7 d" },
  { id: "used", label: "Used by" },
];

/** The name an administrator reads: a built-in detector by its readable
 *  name ("Aadhaar number"), never its id; everything else as saved. */
export function classifierName(c: ClassifierEntry): string {
  return c.kind === "detector" ? detectorLabel(c.id) : c.name;
}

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

/** Narrows the list to a kind, a status and a search over name, id and
 *  users. */
export function filterClassifiers(
  all: readonly ClassifierEntry[],
  kind: Filter,
  query: string,
  unusedOnly: boolean,
  status: StatusFilter = "all",
): ClassifierEntry[] {
  const q = query.trim().toLowerCase();
  return all.filter(
    (c) =>
      (kind === "all" || c.kind === kind) &&
      (status === "all" || c.status === status) &&
      (!unusedOnly || c.used_by.length === 0) &&
      (!q ||
        c.name.toLowerCase().includes(q) ||
        classifierName(c).toLowerCase().includes(q) ||
        c.id.toLowerCase().includes(q) ||
        c.used_by.some((u) => u.name.toLowerCase().includes(q))),
  );
}

/** The identifier tile, by kind. */
const KIND_TILE: Record<
  ClassifierEntry["kind"],
  { tone: IconTileTone; icon: typeof Library }
> = {
  detector: { tone: "indigo", icon: ShieldCheck },
  custom_detector: { tone: "sky", icon: ScanText },
  fingerprint: { tone: "emerald", icon: FingerprintPattern },
  dataset: { tone: "orange", icon: Database },
  label: { tone: "sky", icon: Tag },
};

const NO_MATCHES_HINT =
  "The server does not report matches per data type yet, so no count is shown.";

export function Classifiers({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const list = useAsync(() => api.classifiers(), [], { onUnauthenticated });
  const [kind, setKind] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const [unused, setUnused] = useState(false);
  const [status, setStatus] = useState<StatusFilter>("all");
  const [hidden, setHidden] = useState<Column[]>([]);
  const show = (c: Column) => !hidden.includes(c);
  const stagger = useStaggerContainer();

  const loading = list.loading && !list.data;
  const all = list.data ?? [];
  const rows = filterClassifiers(all, kind, query, unused, status);
  const count = (k: Filter) =>
    k === "all" ? all.length : all.filter((c) => c.kind === k).length;
  const statusCount = (s: ClassifierEntry["status"]) =>
    all.filter((c) => c.status === s).length;
  const pending = all.filter(
    (c) => c.status === "changed" || c.status === "unpublished",
  ).length;
  const policies = new Set(all.flatMap((c) => c.used_by.map((u) => u.id)));

  const cells: StatCell[] = [
    {
      key: "builtin",
      icon: <FingerprintPattern aria-hidden="true" />,
      tileTone: "indigo",
      value: count("detector"),
      label:
        count("detector") === 1
          ? "built-in identifier"
          : "built-in identifiers",
      hint: "Part of the product's detector content; always on devices.",
    },
    {
      key: "matches",
      icon: <ScanText aria-hidden="true" />,
      tileTone: "sky",
      valueLabel: "—",
      label: "matches · 7 d",
      hint: NO_MATCHES_HINT,
    },
    {
      key: "policies",
      icon: <ShieldCheck aria-hidden="true" />,
      tileTone: "emerald",
      value: policies.size,
      label: policies.size === 1 ? "policy uses them" : "policies use them",
      hint: "Policies, on or off, that name at least one data type on this page.",
    },
    {
      key: "pending",
      icon: <Upload aria-hidden="true" />,
      tileTone: "orange",
      value: pending,
      label: "not on devices yet",
      hint: "Saved since the live bundle, or never published; publish to send them to devices.",
    },
  ];

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Data types"
          description="Everything a policy can recognise: built-in identifiers, your patterns, your records and your documents. Which policies use each, and whether devices have it."
          actions={
            <>
              <InfoTooltip text="Opens Your patterns, where an admin can try a custom detector on sample text before saving it.">
                <Link
                  to="/data-types/detectors"
                  className={buttonVariants({ intent: "approve" })}
                >
                  <FlaskConical aria-hidden="true" />
                  Test a sample
                </Link>
              </InfoTooltip>
              <InfoTooltip text="Opens Your patterns, where an admin defines a custom detector from keywords or a pattern. It reaches devices at the next publish.">
                <Link to="/data-types/detectors" className={buttonVariants()}>
                  <Plus aria-hidden="true" />
                  New detector
                </Link>
              </InfoTooltip>
            </>
          }
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        <StatBand cells={cells} loading={loading} />
      </motion.div>

      {pending > 0 ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice tone="warning">
            {pending} {pending === 1 ? "classifier has" : "classifiers have"}{" "}
            changes devices do not have yet.{" "}
            <Link to="/policies">Review &amp; publish on Policies</Link>.
          </Notice>
        </motion.div>
      ) : null}

      <motion.div variants={StaggerChildVariants}>
        <TableCard
          toolbar={
            <>
              <ToolbarSearch
                value={query}
                onChange={setQuery}
                placeholder="Search names and policies"
                label="Search classifiers"
              />
              <FacetSelect<Filter>
                label="Kind"
                value={kind}
                anyValue="all"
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
                  {
                    value: "dataset",
                    label: "Datasets",
                    count: count("dataset"),
                  },
                  { value: "label", label: "Labels", count: count("label") },
                  {
                    value: "detector",
                    label: "Built-in detectors",
                    count: count("detector"),
                  },
                ]}
              />
              <FacetSelect<StatusFilter>
                label="Status"
                value={status}
                anyValue="all"
                onChange={setStatus}
                options={[
                  { value: "all", label: "All", count: all.length },
                  ...(Object.keys(STATUS_INFO) as ClassifierEntry["status"][])
                    .filter((s) => statusCount(s) > 0 || s === status)
                    .map((s) => ({
                      value: s,
                      label: STATUS_INFO[s].label,
                      count: statusCount(s),
                    })),
                ]}
              />
              <FacetToggle
                label="Used by"
                value="Unused only"
                on={unused}
                onToggle={() => setUnused(!unused)}
                hint="Shows only the data types no policy names."
              />
              <ResetButton
                disabled={
                  kind === "all" && status === "all" && !query && !unused
                }
                onClick={() => {
                  setKind("all");
                  setStatus("all");
                  setQuery("");
                  setUnused(false);
                }}
              />
              <span className="ml-auto" aria-hidden="true" />
              <ColumnsMenu
                columns={COLUMNS}
                hidden={hidden}
                onChange={setHidden}
              />
            </>
          }
          footer={
            all.length > 0 ? (
              <>
                <span>
                  {all.length} data {all.length === 1 ? "type" : "types"}
                  {rows.length !== all.length ? ` · ${rows.length} shown` : ""}
                </span>
                <span>
                  Status compares what is saved with the bundle every device
                  without a group of its own runs. Saving a classifier changes
                  nothing on a device until the next publish.
                </span>
              </>
            ) : null
          }
        >
          {loading ? (
            <div role="status" aria-label="Loading data types">
              {Array.from({ length: 6 }).map((_, i) => (
                <div
                  key={i}
                  aria-hidden="true"
                  className="flex h-[54px] items-center gap-4 border-b border-border/60 px-3 last:border-0"
                >
                  <span className="h-4 w-40 animate-pulse rounded bg-muted" />
                  <span className="h-4 w-24 animate-pulse rounded bg-muted" />
                  <span className="h-4 w-20 animate-pulse rounded bg-muted" />
                </div>
              ))}
            </div>
          ) : list.error && !list.data ? (
            <ErrorState
              what="data types"
              onRetry={list.reload}
              hint={list.error}
            />
          ) : rows.length === 0 ? (
            <EmptyState
              title={
                all.length === 0
                  ? "No classifiers yet."
                  : "Nothing matches these filters."
              }
            />
          ) : (
            <>
              {/* Phones: one card per row (RESPONSIVE §4). */}
              <ul className="m-0 list-none divide-y divide-border/60 p-0 md:hidden">
                {rows.map((c) => {
                  const st = STATUS_INFO[c.status];
                  const info = KIND_INFO[c.kind];
                  const tile = KIND_TILE[c.kind];
                  const Icon = tile.icon;
                  return (
                    <li
                      key={`${c.kind}-${c.id}`}
                      className="flex flex-col gap-1.5 px-3 py-3"
                    >
                      <div className="flex items-center gap-2.5">
                        <IconTile tone={tile.tone} size="sm">
                          <Icon aria-hidden="true" />
                        </IconTile>
                        <span className="min-w-0 flex-1 font-semibold text-foreground">
                          {classifierName(c)}
                        </span>
                        <StatusChip
                          tone={statusToneOf(st.tone)}
                          title={st.title}
                        >
                          {st.label}
                        </StatusChip>
                      </div>
                      {c.summary ? (
                        <span className="text-[12.5px] text-foreground-secondary">
                          {c.summary}
                        </span>
                      ) : null}
                      <div className="flex flex-wrap items-center gap-x-2 text-[12.5px] text-foreground-secondary">
                        <span>{info.label}</span>
                        <span aria-hidden="true">·</span>
                        <span>
                          {c.used_by.length === 0
                            ? "no policy"
                            : c.used_by.map((u, i) => (
                                <span key={u.id}>
                                  {i > 0 ? ", " : ""}
                                  <Link
                                    to={`/policies?edit=${encodeURIComponent(u.id)}`}
                                    className={
                                      u.enabled ? "text-link" : undefined
                                    }
                                    title={u.enabled ? undefined : "Disabled"}
                                  >
                                    {u.name}
                                  </Link>
                                </span>
                              ))}
                        </span>
                        {info.manage ? (
                          <Link
                            className={`${buttonVariants({ intent: "neutral", size: "xs" })} ml-auto`}
                            to={info.manage}
                          >
                            Manage
                          </Link>
                        ) : null}
                      </div>
                    </li>
                  );
                })}
              </ul>
              <div className="hidden max-w-full overflow-x-auto md:block">
                <table className="w-full border-collapse text-sm">
                  <thead>
                    <tr className="bg-head">
                      <th scope="col" className={TH}>
                        Identifier
                      </th>
                      {show("kind") ? (
                        <th scope="col" className={TH}>
                          Kind
                        </th>
                      ) : null}
                      {show("status") ? (
                        <th scope="col" className={TH}>
                          Status
                        </th>
                      ) : null}
                      {show("matches") ? (
                        <th scope="col" className={`${TH} text-right`}>
                          Matches · 7 d
                        </th>
                      ) : null}
                      {show("used") ? (
                        <th scope="col" className={TH}>
                          Used by
                        </th>
                      ) : null}
                      <th scope="col" className={`${TH} w-24`}>
                        <span className="sr-only">Manage</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((c) => {
                      const st = STATUS_INFO[c.status];
                      const info = KIND_INFO[c.kind];
                      const tile = KIND_TILE[c.kind];
                      const Icon = tile.icon;
                      return (
                        <tr key={`${c.kind}-${c.id}`} className={TR}>
                          <td className={TD}>
                            <div className="flex min-w-0 items-center gap-3">
                              <IconTile
                                tone={tile.tone}
                                size="sm"
                                className="size-8 rounded-[9px]"
                              >
                                <Icon aria-hidden="true" />
                              </IconTile>
                              <div className="min-w-0">
                                <span className="block font-semibold text-foreground">
                                  {classifierName(c)}
                                  {c.kind !== "detector" && c.id !== c.name ? (
                                    <span className="ml-1.5 font-mono text-xs font-normal text-foreground-secondary">
                                      {c.id}
                                    </span>
                                  ) : null}
                                </span>
                                {c.summary ? (
                                  <span className="block max-w-[360px] text-[12.5px] leading-[1.35] text-muted-foreground">
                                    {c.summary}
                                  </span>
                                ) : null}
                              </div>
                            </div>
                          </td>
                          {show("kind") ? (
                            <td
                              className={`${TD} text-[13px] whitespace-nowrap text-foreground-secondary`}
                            >
                              {info.label}
                            </td>
                          ) : null}
                          {show("status") ? (
                            <td className={TD}>
                              <InfoTooltip text={st.title}>
                                <span tabIndex={0} className="inline-flex">
                                  <StatusChip tone={statusToneOf(st.tone)}>
                                    {st.label}
                                  </StatusChip>
                                </span>
                              </InfoTooltip>
                            </td>
                          ) : null}
                          {show("matches") ? (
                            <td className={`${TD} text-right`}>
                              <InfoTooltip text={NO_MATCHES_HINT}>
                                <span
                                  tabIndex={0}
                                  aria-label="Not reported"
                                  className="font-semibold text-foreground-secondary"
                                >
                                  —
                                </span>
                              </InfoTooltip>
                            </td>
                          ) : null}
                          {show("used") ? (
                            <td className={TD}>
                              {c.used_by.length === 0 ? (
                                <span className="text-foreground-secondary">
                                  no policy
                                </span>
                              ) : (
                                <span>
                                  {c.used_by.map((u, i) => (
                                    <span key={u.id}>
                                      {i > 0 ? ", " : ""}
                                      <Link
                                        to={`/policies?edit=${encodeURIComponent(u.id)}`}
                                        className={
                                          u.enabled
                                            ? "text-link underline-offset-4 hover:underline"
                                            : "text-foreground-secondary underline-offset-4 hover:underline"
                                        }
                                        title={
                                          u.enabled ? undefined : "Disabled"
                                        }
                                      >
                                        {u.name}
                                      </Link>
                                    </span>
                                  ))}
                                </span>
                              )}
                            </td>
                          ) : null}
                          <td className={`${TD} text-right`}>
                            {info.manage ? (
                              <Link
                                className={buttonVariants({
                                  intent: "neutral",
                                  size: "sm",
                                })}
                                to={info.manage}
                              >
                                Manage
                              </Link>
                            ) : null}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </TableCard>
      </motion.div>

      <motion.div
        variants={StaggerChildVariants}
        className="flex flex-col gap-2.5"
      >
        <SectionHead
          title="Test a sample"
          description="Where sample text can be tried today: on a custom detector, before it is saved."
        />
        <div className="grid overflow-hidden rounded-lg border border-border bg-card shadow-sm md:grid-cols-2">
          <div className="flex flex-col gap-2 p-4 md:px-[18px]">
            <span className="text-[12.5px] font-medium text-foreground-secondary">
              Built-in identifiers
            </span>
            <p className="text-[13px] text-foreground-secondary">
              Testing sample text against the built-in identifiers is not
              available here yet.
            </p>
          </div>
          <div className="flex flex-col items-start gap-2 border-t border-border bg-[color-mix(in_srgb,var(--muted)_35%,var(--card))] p-4 md:border-t-0 md:border-l md:px-[18px]">
            <span className="text-[12.5px] font-medium text-foreground-secondary">
              Your patterns
            </span>
            <p className="text-[13px] text-foreground-secondary">
              A custom detector can be tried on sample text before it is saved;
              the sample is not stored.
            </p>
            <Link
              to="/data-types/detectors"
              className={buttonVariants({ intent: "approve" })}
            >
              <FileText aria-hidden="true" />
              Open Your patterns
            </Link>
          </div>
        </div>
      </motion.div>
    </motion.div>
  );
}

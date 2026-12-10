import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { toast } from "sonner";
import { motion } from "motion/react";
import {
  Database,
  FingerprintPattern,
  FlaskConical,
  Laptop,
  Library,
  Loader2,
  Play,
  Plus,
  ScanText,
  ShieldCheck,
  Tag,
} from "lucide-react";
import { api, type ClassifierEntry, type SessionInfo } from "../lib/api";
import {
  p6Api,
  type ClassifierTestResult,
  type DetectorInfo,
  type StatsRange,
} from "../lib/api-p6";
import {
  countedMatches,
  groupDigits,
  highlightSegments,
  matchesById,
  resultLines,
  toneIndex,
} from "../lib/dataTypesTester";
import { detectorLabel } from "../lib/policyForm";
import { useAsync } from "../lib/useAsync";
import { StaggerChildVariants, useStaggerContainer } from "@/lib/motion";
import { Button, buttonVariants } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Checkbox } from "@/components/ui/checkbox";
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
  FootNote,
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
 * the data table and "Test a sample". Matches per identifier, the built-in
 * on/off switch and the sample tester come from the server
 * (lib/api-p6.ts): the switch reaches devices at the next publish, and the
 * tester runs the detector set the endpoints run, server-side, without
 * storing the text.
 */

type Filter = "all" | ClassifierEntry["kind"];
type StatusFilter = "all" | ClassifierEntry["status"];
type RegionFilter = "all" | "India" | "Global" | "United States";
/** The table's optional columns (the Identifier column always shows). */
type Column = "kind" | "validation" | "sample" | "status" | "matches" | "used";
const COLUMNS: readonly { id: Column; label: string }[] = [
  { id: "kind", label: "Kind" },
  { id: "validation", label: "Validation" },
  { id: "sample", label: "Sample match" },
  { id: "status", label: "Status" },
  // "Identifiers found", not "Matches": this page counts every identifier
  // (one file with 412 Aadhaar numbers adds 412), where the Policies page's
  // Matches column counts events (L5).
  { id: "matches", label: "Identifiers found" },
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
    title:
      "Part of the product's detector content; devices run it as switched here.",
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

/** Kinds whose matches the endpoints report per detector id. */
const COUNTED_KINDS: readonly ClassifierEntry["kind"][] = [
  "detector",
  "custom_detector",
];

const NOT_COUNTED_HINT =
  "Identifiers found are reported per detector; fingerprints, datasets and labels are not counted here.";

const FOUND_HINT =
  "Each identifier found counts once, so one file with 412 Aadhaar numbers adds 412. The Policies page's Matches column counts events instead.";

const SAMPLE_HINT =
  "A made-up example, masked the way a match is masked in evidence. Not a value from your data.";

const RANGE_LABEL: Record<StatsRange, string> = {
  "7d": "Last 7 days",
  "30d": "Last 30 days",
};

const RANGE_SHORT: Record<StatsRange, string> = { "7d": "7 d", "30d": "30 d" };

/** The highlight colour of a counted identifier in the tester. */
const TONE_VAR = [
  "var(--muted-foreground)",
  "var(--chart-1)",
  "var(--chart-2)",
  "var(--chart-3)",
  "var(--chart-4)",
  "var(--chart-5)",
  "var(--chart-6)",
];

export function Classifiers({
  session,
  onUnauthenticated,
}: {
  session?: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const isAdmin = session?.role === "owner" || session?.role === "admin";
  const list = useAsync(() => api.classifiers(), [], { onUnauthenticated });
  const [range, setRange] = useState<StatsRange>("7d");
  const stats = useAsync(() => p6Api.classifierStats(range), [range], {
    onUnauthenticated,
  });
  const [kind, setKind] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const [unused, setUnused] = useState(false);
  const [status, setStatus] = useState<StatusFilter>("all");
  const [region, setRegion] = useState<RegionFilter>("all");
  const [hidden, setHidden] = useState<Column[]>(["kind"]);
  const [switching, setSwitching] = useState<string | undefined>();
  const [confirmOff, setConfirmOff] = useState<ClassifierEntry | undefined>();
  const [switchError, setSwitchError] = useState<string | undefined>();
  const testerRef = useRef<HTMLTextAreaElement>(null);
  const [sample, setSample] = useState("");
  const show = (c: Column) => !hidden.includes(c);
  const stagger = useStaggerContainer();

  const loading = list.loading && !list.data;
  const all = list.data ?? [];
  const catalogue = new Map<string, DetectorInfo>(
    (stats.data?.catalogue ?? []).map((i) => [i.id, i]),
  );
  const matches = matchesById(stats.data?.detectors);
  const regionOf = (c: ClassifierEntry) =>
    c.kind === "detector" ? catalogue.get(c.id)?.region : undefined;
  const filtered = filterClassifiers(all, kind, query, unused, status).filter(
    (c) => region === "all" || regionOf(c) === region,
  );
  // Busiest first, as the mockup sorts Matches; the server's order
  // otherwise (kind, then name).
  const rows = stats.data
    ? [...filtered].sort(
        (a, b) =>
          (COUNTED_KINDS.includes(b.kind) ? (matches.get(b.id) ?? 0) : -1) -
          (COUNTED_KINDS.includes(a.kind) ? (matches.get(a.id) ?? 0) : -1),
      )
    : filtered;
  const maxMatches = Math.max(
    1,
    ...all
      .filter((c) => COUNTED_KINDS.includes(c.kind))
      .map((c) => matches.get(c.id) ?? 0),
  );
  const count = (k: Filter) =>
    k === "all" ? all.length : all.filter((c) => c.kind === k).length;
  const statusCount = (s: ClassifierEntry["status"]) =>
    all.filter((c) => c.status === s).length;
  const regionCount = (r: RegionFilter) =>
    all.filter((c) => regionOf(c) === r).length;
  const pending = all.filter(
    (c) => c.status === "changed" || c.status === "unpublished",
  ).length;
  const policies = new Set(all.flatMap((c) => c.used_by.map((u) => u.id)));
  const builtIns = all.filter((c) => c.kind === "detector");
  const builtInsOn = builtIns.filter((c) => c.enabled !== false).length;

  const cells: StatCell[] = [
    {
      key: "builtin",
      icon: <FingerprintPattern aria-hidden="true" />,
      tileTone: "c1",
      valueLabel: `${builtInsOn}/${builtIns.length}`,
      label: "built-in identifiers on",
      hint: "Built-in identifiers this workspace runs. One switched off stops matching on devices after the next publish.",
    },
    {
      key: "matches",
      icon: <ScanText aria-hidden="true" />,
      tileTone: "c2",
      ...(stats.data
        ? { value: stats.data.total }
        : { valueLabel: stats.error ? "—" : "…" }),
      label: `identifiers found · ${RANGE_SHORT[range]}`,
      hint: FOUND_HINT,
    },
    {
      key: "policies",
      icon: <ShieldCheck aria-hidden="true" />,
      tileTone: "ok",
      value: policies.size,
      label: policies.size === 1 ? "policy uses them" : "policies use them",
      hint: "Policies, on or off, that name at least one data type on this page.",
    },
    {
      key: "device",
      icon: <Laptop aria-hidden="true" />,
      tileTone: "teal",
      valueLabel: "On device",
      countUp: false,
      label: "contents stay there",
      hint: "Checks run on the device; only the data type and how many were found are sent.",
    },
  ];

  const setEnabled = async (c: ClassifierEntry, on: boolean) => {
    setSwitching(c.id);
    setSwitchError(undefined);
    try {
      await p6Api.setClassifierEnabled(c.id, on);
      toast(
        `${classifierName(c)} switched ${on ? "on" : "off"}. Takes effect at the next publish.`,
        {
          action: {
            label: "Publish",
            onClick: () => window.location.assign("/policies#publish"),
          },
        },
      );
      list.reload();
      stats.reload();
    } catch (err) {
      setSwitchError(
        err instanceof Error ? err.message : "Could not change the identifier",
      );
    } finally {
      setSwitching(undefined);
    }
  };

  const toggle = (c: ClassifierEntry) => {
    const on = c.enabled !== false;
    if (on && c.used_by.some((u) => u.enabled)) setConfirmOff(c);
    else void setEnabled(c, !on);
  };

  const switchHint = (c: ClassifierEntry): string => {
    if (!isAdmin) return "Your role can't change data types.";
    const users = c.used_by.filter((u) => u.enabled).length;
    if (c.enabled === false)
      return "Turning this on starts matching on devices after the next publish.";
    return users > 0
      ? `Turning this off stops ${classifierName(c)} matching on every device after the next publish; ${users} ${users === 1 ? "policy" : "policies"} would then miss it.`
      : `Turning this off stops ${classifierName(c)} matching on every device after the next publish. No enabled policy uses it.`;
  };

  const openTester = () => {
    setSample("");
    testerRef.current?.scrollIntoView({ behavior: "smooth", block: "center" });
    testerRef.current?.focus();
  };

  const matchesCell = (c: ClassifierEntry) => {
    if (!COUNTED_KINDS.includes(c.kind)) {
      return (
        <InfoTooltip text={NOT_COUNTED_HINT}>
          <span
            tabIndex={0}
            aria-label="Not counted"
            className="font-semibold text-foreground-secondary"
          >
            —
          </span>
        </InfoTooltip>
      );
    }
    if (c.kind === "detector" && c.enabled === false)
      return <span className="text-foreground-secondary">Off</span>;
    if (!stats.data)
      return (
        <span
          aria-label={stats.error ? "Not loaded" : "Loading"}
          className="text-foreground-secondary"
        >
          —
        </span>
      );
    const n = matches.get(c.id) ?? 0;
    return (
      <div className="flex flex-col gap-1">
        <span className="font-semibold text-foreground tabular-nums">
          {groupDigits(n)}
        </span>
        <span
          aria-hidden="true"
          className="block h-1 w-24 overflow-hidden rounded-full bg-muted"
        >
          <span
            className="block h-full rounded-full bg-primary"
            style={{ width: `${Math.round((n / maxMatches) * 100)}%` }}
          />
        </span>
      </div>
    );
  };

  const usedBy = (c: ClassifierEntry) =>
    c.used_by.length === 0 ? (
      <span className="text-foreground-secondary">No policy</span>
    ) : (
      <span>
        {c.used_by.map((u, i) => (
          <span key={u.id}>
            {i > 0 ? ", " : ""}
            <Link
              to={`/policies/${encodeURIComponent(u.id)}`}
              className={
                u.enabled
                  ? "text-link underline-offset-4 hover:underline"
                  : "text-foreground-secondary underline-offset-4 hover:underline"
              }
              title={u.enabled ? undefined : "Disabled"}
            >
              {u.name}
            </Link>
          </span>
        ))}
      </span>
    );

  const switchFor = (c: ClassifierEntry) =>
    c.kind === "detector" ? (
      <InfoTooltip text={switchHint(c)}>
        <span className="inline-flex">
          <Switch
            checked={c.enabled !== false}
            disabled={!isAdmin || switching === c.id}
            aria-label={`${classifierName(c)} enabled`}
            onCheckedChange={() => toggle(c)}
          />
        </span>
      </InfoTooltip>
    ) : null;

  return (
    <motion.div {...stagger} className="flex flex-col gap-5">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Data types"
          description="What DSS ONE recognises in files, messages and prompts. Checks run on the device; only the type and count are sent."
          actions={
            <>
              <InfoTooltip text="Opens the sample tester below with an empty box.">
                <Button intent="approve" onClick={openTester}>
                  <FlaskConical aria-hidden="true" />
                  Test a sample
                </Button>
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
      {switchError ? (
        <motion.div variants={StaggerChildVariants}>
          <Notice>{switchError}</Notice>
        </motion.div>
      ) : null}

      <motion.div variants={StaggerChildVariants}>
        <TableCard
          toolbar={
            <>
              <ToolbarSearch
                value={query}
                onChange={setQuery}
                placeholder="Filter identifiers…"
                label="Search classifiers"
              />
              <FacetSelect<RegionFilter>
                label="Region"
                value={region}
                anyValue="all"
                onChange={setRegion}
                options={[
                  { value: "all", label: "All" },
                  {
                    value: "India",
                    label: "India",
                    count: regionCount("India"),
                  },
                  {
                    value: "Global",
                    label: "Global",
                    count: regionCount("Global"),
                  },
                  {
                    value: "United States",
                    label: "United States",
                    count: regionCount("United States"),
                  },
                ]}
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
                label="Policy use"
                value="Unused only"
                on={unused}
                onToggle={() => setUnused(!unused)}
                hint="Shows only the data types no policy names."
              />
              <ResetButton
                disabled={
                  kind === "all" &&
                  status === "all" &&
                  region === "all" &&
                  !query &&
                  !unused
                }
                onClick={() => {
                  setKind("all");
                  setStatus("all");
                  setRegion("all");
                  setQuery("");
                  setUnused(false);
                }}
              />
              <span className="ml-auto" aria-hidden="true" />
              <Select
                value={range}
                onValueChange={(v) => setRange(v as StatsRange)}
              >
                <InfoTooltip text="The window the Identifiers found column and stat count over.">
                  <SelectTrigger
                    size="sm"
                    aria-label="Count identifiers over"
                    className="h-[30px] px-2 text-[12.5px] font-medium"
                  >
                    <SelectValue />
                  </SelectTrigger>
                </InfoTooltip>
                <SelectContent>
                  <SelectItem value="7d">{RANGE_LABEL["7d"]}</SelectItem>
                  <SelectItem value="30d">{RANGE_LABEL["30d"]}</SelectItem>
                </SelectContent>
              </Select>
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
                  {builtIns.length} built-in{" "}
                  {builtIns.length === 1 ? "identifier" : "identifiers"} ·{" "}
                  {builtInsOn} enabled · {all.length} data{" "}
                  {all.length === 1 ? "type" : "types"} in all
                  {rows.length !== all.length ? ` · ${rows.length} shown` : ""}
                </span>
                <span>
                  Samples are made up and masked. Full values are never stored
                  or shown. Status compares what is saved with the live bundle.
                </span>
              </>
            ) : null
          }
        >
          {loading ? (
            <div role="status" aria-label="Loading data types">
              {Array.from({ length: 9 }).map((_, i) => (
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
                  const off = c.kind === "detector" && c.enabled === false;
                  const desc =
                    c.kind === "detector"
                      ? (catalogue.get(c.id)?.description ?? c.summary)
                      : c.summary;
                  return (
                    <li
                      key={`${c.kind}-${c.id}`}
                      className="flex flex-col gap-1.5 px-3 py-3"
                    >
                      <div className="flex items-center gap-2.5">
                        <IconTile
                          tone={tile.tone}
                          size="sm"
                          className={off ? "opacity-55" : undefined}
                        >
                          <Icon aria-hidden="true" />
                        </IconTile>
                        <span
                          className={`min-w-0 flex-1 font-semibold text-foreground ${off ? "opacity-55" : ""}`}
                        >
                          {classifierName(c)}
                        </span>
                        {c.kind === "detector" ? (
                          switchFor(c)
                        ) : (
                          <StatusChip
                            tone={statusToneOf(st.tone)}
                            title={st.title}
                          >
                            {st.label}
                          </StatusChip>
                        )}
                      </div>
                      <div className={off ? "opacity-55" : undefined}>
                        {desc ? (
                          <span className="block text-[12.5px] text-foreground-secondary">
                            {desc}
                          </span>
                        ) : null}
                        <div className="mt-1 flex flex-wrap items-center gap-x-2 text-[12.5px] text-foreground-secondary">
                          {COUNTED_KINDS.includes(c.kind) ? (
                            <span>
                              {off
                                ? "Off"
                                : stats.data
                                  ? `${groupDigits(matches.get(c.id) ?? 0)} found · ${RANGE_SHORT[range]}`
                                  : "Counts not loaded"}
                            </span>
                          ) : (
                            <span>{info.label}</span>
                          )}
                          <span aria-hidden="true">·</span>
                          <span>
                            {c.used_by.length === 0
                              ? "no policy"
                              : c.used_by.map((u, i) => (
                                  <span key={u.id}>
                                    {i > 0 ? ", " : ""}
                                    <Link
                                      to={`/policies/${encodeURIComponent(u.id)}`}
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
                      {show("validation") ? (
                        <th
                          scope="col"
                          className={`${TH} hidden lg:table-cell`}
                        >
                          Validation
                        </th>
                      ) : null}
                      {show("sample") ? (
                        <th
                          scope="col"
                          className={`${TH} hidden lg:table-cell`}
                        >
                          Sample match
                        </th>
                      ) : null}
                      {show("status") ? (
                        <th scope="col" className={TH}>
                          Status
                        </th>
                      ) : null}
                      {show("matches") ? (
                        <th scope="col" className={TH}>
                          <InfoTooltip text={FOUND_HINT}>
                            <span tabIndex={0} className="cursor-help">
                              Identifiers found · {RANGE_SHORT[range]}
                            </span>
                          </InfoTooltip>
                        </th>
                      ) : null}
                      {show("used") ? (
                        <th scope="col" className={TH}>
                          Used by
                        </th>
                      ) : null}
                      <th scope="col" className={`${TH} w-[84px]`}>
                        Enabled
                      </th>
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
                      const cat =
                        c.kind === "detector" ? catalogue.get(c.id) : undefined;
                      const off = c.kind === "detector" && c.enabled === false;
                      const dim = off ? "opacity-55" : "";
                      const desc = cat?.description ?? c.summary;
                      return (
                        <tr key={`${c.kind}-${c.id}`} className={TR}>
                          <td className={`${TD} ${dim}`}>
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
                                {desc ? (
                                  <span className="block max-w-[280px] text-[12.5px] leading-[1.35] text-muted-foreground">
                                    {desc}
                                  </span>
                                ) : null}
                              </div>
                            </div>
                          </td>
                          {show("kind") ? (
                            <td
                              className={`${TD} ${dim} text-[13px] whitespace-nowrap text-foreground-secondary`}
                            >
                              {info.label}
                            </td>
                          ) : null}
                          {show("validation") ? (
                            <td
                              className={`${TD} ${dim} hidden max-w-[260px] min-w-[210px] text-[13px] text-foreground-secondary lg:table-cell`}
                            >
                              {cat?.validation ?? (
                                <span className="text-muted-foreground">—</span>
                              )}
                            </td>
                          ) : null}
                          {show("sample") ? (
                            <td className={`${TD} ${dim} hidden lg:table-cell`}>
                              {cat?.sample ? (
                                <InfoTooltip text={SAMPLE_HINT}>
                                  <span
                                    tabIndex={0}
                                    className="inline-block rounded-[6px] border border-border bg-muted px-2 py-0.5 font-mono text-[12px] whitespace-nowrap text-foreground"
                                  >
                                    {cat.sample}
                                  </span>
                                </InfoTooltip>
                              ) : (
                                <span className="text-muted-foreground">—</span>
                              )}
                            </td>
                          ) : null}
                          {show("status") ? (
                            <td className={`${TD} ${dim}`}>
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
                            <td className={`${TD} ${dim}`}>{matchesCell(c)}</td>
                          ) : null}
                          {show("used") ? (
                            <td className={`${TD} ${dim}`}>{usedBy(c)}</td>
                          ) : null}
                          <td className={TD}>{switchFor(c)}</td>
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
          description="Paste text to see what would match and why. The sample is not saved and is not sent to devices."
        />
        <SampleTester
          textareaRef={testerRef}
          text={sample}
          onText={setSample}
          isAdmin={isAdmin}
          enabledCount={builtInsOn}
          onUnauthenticated={onUnauthenticated}
        />
        <FootNote>
          Runs on the server with the same detector code and settings the
          devices use. To try a pattern of your own before saving it, use{" "}
          <Link
            to="/data-types/detectors"
            className="text-link underline-offset-4 hover:underline"
          >
            Your patterns
          </Link>
          .
        </FootNote>
      </motion.div>

      <AlertDialog
        open={!!confirmOff}
        onOpenChange={(open) => {
          if (!open) setConfirmOff(undefined);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              Turn off {confirmOff ? classifierName(confirmOff) : ""}?
            </AlertDialogTitle>
            <AlertDialogDescription>
              {(() => {
                const n =
                  confirmOff?.used_by.filter((u) => u.enabled).length ?? 0;
                return `${n} ${n === 1 ? "policy stops" : "policies stop"} detecting it after the next publish.`;
              })()}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                const c = confirmOff;
                setConfirmOff(undefined);
                if (c) void setEnabled(c, false);
              }}
            >
              Turn off
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </motion.div>
  );
}

/** "Test a sample": the text on the left, what matched and why on the right. */
function SampleTester({
  textareaRef,
  text,
  onText,
  isAdmin,
  enabledCount,
  onUnauthenticated,
}: {
  textareaRef: React.RefObject<HTMLTextAreaElement | null>;
  text: string;
  onText: (t: string) => void;
  isAdmin: boolean;
  enabledCount: number;
  onUnauthenticated: () => void;
}) {
  const [includeDisabled, setIncludeDisabled] = useState(false);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<
    { text: string; res: ClassifierTestResult } | undefined
  >();
  const [error, setError] = useState<string | undefined>();

  const run = async () => {
    setRunning(true);
    setError(undefined);
    try {
      const res = await p6Api.testClassifiers(text, includeDisabled);
      setResult({ text, res });
    } catch (err) {
      if (
        err instanceof Error &&
        "status" in err &&
        (err as { status: number }).status === 401
      )
        onUnauthenticated();
      setError(err instanceof Error ? err.message : "The test did not run");
    } finally {
      setRunning(false);
    }
  };

  const findings = result?.res.findings ?? [];
  const lines = resultLines(findings);
  const n = countedMatches(findings);

  return (
    <div className="grid overflow-hidden rounded-lg border border-border bg-card shadow-sm md:grid-cols-2">
      <div className="flex flex-col gap-2 p-4 md:px-[18px]">
        <div className="flex items-center justify-between text-[12.5px] font-medium text-foreground-secondary">
          <label htmlFor="sample-text">Sample text</label>
          <span className="tabular-nums">{text.length} characters</span>
        </div>
        <textarea
          id="sample-text"
          ref={textareaRef}
          value={text}
          onChange={(e) => onText(e.target.value)}
          maxLength={65536}
          spellCheck={false}
          className="min-h-[150px] w-full rounded-[9px] border border-input bg-card p-3 font-mono text-[13px] leading-relaxed text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring"
          placeholder="Paste text with identifiers in it"
        />
        <div className="flex flex-wrap items-center gap-2">
          <InfoTooltip
            text={
              isAdmin
                ? `Runs the ${enabledCount} enabled built-in identifiers and your own detectors against this text. Nothing is saved.`
                : "Only an administrator can run the tester."
            }
          >
            <span className="inline-flex w-full sm:w-auto">
              <Button
                size="sm"
                className="w-full sm:w-auto"
                disabled={!isAdmin || running || text.trim() === ""}
                onClick={() => void run()}
              >
                {running ? (
                  <Loader2 aria-hidden="true" className="animate-spin" />
                ) : (
                  <Play aria-hidden="true" />
                )}
                Run test
              </Button>
            </span>
          </InfoTooltip>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              onText("");
              setResult(undefined);
              setError(undefined);
            }}
          >
            Clear
          </Button>
          <InfoTooltip text="Also runs identifiers that are switched off, so you can see what they would catch.">
            <label className="ml-auto inline-flex items-center gap-2 text-[12.5px] text-foreground-secondary">
              <Checkbox
                checked={includeDisabled}
                onCheckedChange={(v) => setIncludeDisabled(v === true)}
              />
              Include disabled identifiers
            </label>
          </InfoTooltip>
        </div>
      </div>
      <div
        className="flex flex-col gap-2 border-t border-border bg-[color-mix(in_srgb,var(--muted)_35%,var(--card))] p-4 md:border-t-0 md:border-l md:px-[18px]"
        aria-live="polite"
      >
        <div className="flex items-center justify-between text-[12.5px] font-medium text-foreground-secondary">
          <span>Result</span>
          {result ? (
            <StatusChip tone={statusToneOf(n > 0 ? "good" : "neutral")}>
              {n} {n === 1 ? "match" : "matches"}
            </StatusChip>
          ) : null}
        </div>
        {error ? <Notice>{error}</Notice> : null}
        {!result ? (
          <p className="text-[13px] text-foreground-secondary">
            Run a test to see matches here.
          </p>
        ) : (
          <>
            <div className="rounded-[9px] border border-border bg-card p-3 font-mono text-[13px] leading-[1.9] break-words whitespace-pre-wrap text-foreground">
              {highlightSegments(result.text, findings).map((seg, i) => {
                if (!seg.finding) return <span key={i}>{seg.text}</span>;
                const f = seg.finding;
                if (!f.counted)
                  return (
                    <InfoTooltip key={i} text={f.reason}>
                      <span
                        tabIndex={0}
                        className="text-foreground-secondary line-through decoration-[1.5px]"
                      >
                        {seg.text}
                      </span>
                    </InfoTooltip>
                  );
                const color = TONE_VAR[toneIndex(f.id, lines)];
                return (
                  <mark
                    key={i}
                    title={`${detectorLabel(f.id)}: ${f.reason}`}
                    className="rounded-[3px] px-0.5 text-foreground"
                    style={{
                      background: `color-mix(in srgb, ${color} 18%, transparent)`,
                      boxShadow: `inset 0 -2px 0 ${color}`,
                    }}
                  >
                    {seg.text}
                  </mark>
                );
              })}
            </div>
            {lines.length === 0 ? (
              <p className="text-[13px] text-foreground-secondary">
                Nothing in this text matches the
                {result.res.include_disabled ? "" : " enabled"} identifiers.
              </p>
            ) : (
              <ul className="m-0 list-none divide-y divide-border/60 p-0">
                {lines.map((l) => {
                  const color = l.counted
                    ? TONE_VAR[toneIndex(l.id, lines)]
                    : TONE_VAR[0];
                  return (
                    <li
                      key={`${l.id}-${l.counted}`}
                      className={`flex items-center gap-2.5 py-2 text-[13px] ${l.counted ? "" : "text-foreground-secondary"}`}
                    >
                      <span
                        aria-hidden="true"
                        className="size-2.5 shrink-0 rounded-[3px]"
                        style={{ background: color }}
                      />
                      <span className="font-semibold">
                        {detectorLabel(l.id)}
                      </span>
                      <span className="min-w-0 flex-1 text-foreground-secondary">
                        {l.reason}
                      </span>
                      <span className="rounded-[6px] border border-border bg-muted px-1.5 text-[12px] tabular-nums">
                        ×{l.count}
                      </span>
                    </li>
                  );
                })}
              </ul>
            )}
          </>
        )}
      </div>
    </div>
  );
}

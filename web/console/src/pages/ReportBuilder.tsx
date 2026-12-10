import { useMemo, useState } from "react";
import { Play, Plus, Save, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Notice } from "../components/ui";
import {
  AGG_LABEL,
  aggregatesFor,
  filterValue,
  NO_VALUE_OPS,
  OP_LABEL,
  reportsApi,
  specProblem,
  type ChartKind,
  type ExportFormat,
  type ReportAggregate,
  type ReportFilter,
  type ReportOutput,
  type ReportsCatalog,
  type ReportSpec,
  type RunPeriod,
  type Visibility,
} from "../lib/reports";
import { ReportRun } from "./reportView";

/*
 * The custom report builder: dataset, then columns, filters, grouping with
 * summaries, and a chart. What it sends is ids and values from the server's
 * own catalogue; the server builds the query, so nothing typed here is ever
 * SQL. Saving keeps the report for the person (private), the workspace or
 * chosen roles.
 */

interface FilterDraft {
  column: string;
  op: string;
  raw: string;
}

export function ReportBuilder({
  catalog,
  period,
  onSaved,
  initial,
}: {
  catalog: ReportsCatalog;
  period: RunPeriod;
  onSaved: () => void;
  /** A spec to start from: a built-in report's section, say. */
  initial?: ReportSpec;
}) {
  const [datasetId, setDatasetId] = useState(
    initial?.dataset ?? catalog.datasets[0]?.id ?? "",
  );
  const ds = catalog.datasets.find((d) => d.id === datasetId);
  const [columns, setColumns] = useState<string[]>(
    initial?.columns ?? ds?.default_columns ?? [],
  );
  const [filters, setFilters] = useState<FilterDraft[]>(
    (initial?.filters ?? []).map((f) => ({
      column: f.column,
      op: f.op,
      raw: Array.isArray(f.value) ? f.value.join(", ") : String(f.value ?? ""),
    })),
  );
  const [groupBy, setGroupBy] = useState<string[]>(initial?.group_by ?? []);
  const [aggs, setAggs] = useState<ReportAggregate[]>(
    initial?.aggregates ?? [],
  );
  const [chart, setChart] = useState<ChartKind>(
    (initial?.chart as ChartKind) || "table",
  );
  const [out, setOut] = useState<ReportOutput | undefined>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<
    { tone: "error" | "success"; text: string } | undefined
  >();
  const [name, setName] = useState("");
  const [visibility, setVisibility] = useState<Visibility>("private");
  const [roles, setRoles] = useState<string[]>([]);

  const chooseDataset = (id: string) => {
    setDatasetId(id);
    const next = catalog.datasets.find((d) => d.id === id);
    setColumns(next?.default_columns ?? []);
    setFilters([]);
    setGroupBy([]);
    setAggs([]);
    setChart("table");
    setOut(undefined);
  };

  const spec: ReportSpec = useMemo(() => {
    const grouped = groupBy.length > 0 || aggs.length > 0;
    const s: ReportSpec = { dataset: datasetId };
    if (!grouped) s.columns = columns;
    if (filters.length > 0)
      s.filters = filters.map((f): ReportFilter => {
        const col = ds?.columns.find((c) => c.id === f.column);
        return {
          column: f.column,
          op: f.op,
          value: filterValue(col?.type ?? "string", f.op, f.raw),
        };
      });
    if (groupBy.length > 0) s.group_by = groupBy;
    if (aggs.length > 0) s.aggregates = aggs;
    if (grouped && chart !== "table") s.chart = chart;
    return s;
  }, [datasetId, columns, filters, groupBy, aggs, chart, ds]);

  const problem = specProblem(spec, ds);

  const run = async () => {
    setBusy(true);
    setMessage(undefined);
    try {
      setOut(await reportsApi.runSpec(spec, period));
    } catch (err) {
      setMessage({ tone: "error", text: (err as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    setMessage(undefined);
    try {
      await reportsApi.save({
        name: name.trim(),
        spec,
        visibility,
        roles: visibility === "roles" ? roles : [],
      });
      setMessage({ tone: "success", text: `Saved “${name.trim()}”.` });
      setName("");
      onSaved();
    } catch (err) {
      setMessage({ tone: "error", text: (err as Error).message });
    }
  };

  const exportAs = async (format: ExportFormat) => {
    setMessage(undefined);
    try {
      await reportsApi.exportSpec(spec, period, format);
    } catch (err) {
      setMessage({ tone: "error", text: (err as Error).message });
    }
  };

  if (!ds) return <Notice tone="warning">No datasets are available.</Notice>;

  // Columns is hidden while the report groups or summarises, so the steps
  // after it are numbered by what is on screen (1, 2, 3, 4), not 1, 3, 4, 5.
  const showColumns = groupBy.length === 0 && aggs.length === 0;
  const stepNo = (n: number) => (showColumns || n < 2 ? n : n - 1);

  return (
    <div className="space-y-5">
      <section className="space-y-2" aria-label="Dataset">
        <h3 className="text-sm font-semibold">1. Dataset</h3>
        <Select value={datasetId} onValueChange={chooseDataset}>
          <SelectTrigger aria-label="Dataset">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {catalog.datasets.map((d) => (
              <SelectItem key={d.id} value={d.id}>
                {d.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <p className="text-[13px] text-muted-foreground">
          {ds.description}
          {ds.time_column
            ? " The report period applies to it."
            : " It is the state now; the report period does not narrow it."}
        </p>
      </section>

      {showColumns && (
        <section className="space-y-2" aria-label="Columns">
          <h3 className="text-sm font-semibold">{stepNo(2)}. Columns</h3>
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            {ds.columns.map((c) => (
              <label
                key={c.id}
                className="flex items-center gap-1.5 text-[13px]"
              >
                <input
                  type="checkbox"
                  checked={columns.includes(c.id)}
                  onChange={(e) =>
                    setColumns((cur) =>
                      e.target.checked
                        ? [...cur, c.id]
                        : cur.filter((x) => x !== c.id),
                    )
                  }
                />
                {c.label}
              </label>
            ))}
          </div>
        </section>
      )}

      <section className="space-y-2" aria-label="Filters">
        <h3 className="text-sm font-semibold">{stepNo(3)}. Filters</h3>
        {filters.map((f, i) => {
          const col = ds.columns.find((c) => c.id === f.column);
          const ops = col ? (catalog.operators[col.type] ?? []) : [];
          const update = (patch: Partial<FilterDraft>) =>
            setFilters((cur) =>
              cur.map((x, j) => (j === i ? { ...x, ...patch } : x)),
            );
          return (
            <div key={i} className="flex flex-wrap items-center gap-2">
              <Select
                value={f.column}
                onValueChange={(v) => {
                  const c = ds.columns.find((x) => x.id === v);
                  update({
                    column: v,
                    op: c ? ((catalog.operators[c.type] ?? [])[0] ?? "") : "",
                    raw: "",
                  });
                }}
              >
                <SelectTrigger aria-label={`Filter ${i + 1} column`}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {ds.columns.map((c) => (
                    <SelectItem key={c.id} value={c.id}>
                      {c.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select
                value={f.op}
                onValueChange={(v) => update({ op: v })}
              >
                <SelectTrigger aria-label={`Filter ${i + 1} operator`}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {ops.map((op) => (
                    <SelectItem key={op} value={op}>
                      {OP_LABEL[op] ?? op}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {!NO_VALUE_OPS.has(f.op) && (
                <Input
                  aria-label={`Filter ${i + 1} value`}
                  className="w-56"
                  type={
                    (col?.type === "time" || col?.type === "date") &&
                    (f.op === "before" || f.op === "after")
                      ? "date"
                      : "text"
                  }
                  placeholder={
                    f.op === "in" || f.op === "not_in"
                      ? col?.values?.join(", ") || "Values, separated by commas"
                      : (col?.values?.[0] ?? "")
                  }
                  value={f.raw}
                  onChange={(e) => update({ raw: e.target.value })}
                />
              )}
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label={`Remove filter ${i + 1}`}
                onClick={() =>
                  setFilters((cur) => cur.filter((_, j) => j !== i))
                }
              >
                <Trash2 />
              </Button>
            </div>
          );
        })}
        <Button
          variant="outline"
          size="sm"
          disabled={filters.length >= 20}
          onClick={() => {
            const c = ds.columns[0];
            if (!c) return;
            setFilters((cur) => [
              ...cur,
              {
                column: c.id,
                op: (catalog.operators[c.type] ?? [])[0] ?? "",
                raw: "",
              },
            ]);
          }}
        >
          <Plus /> Add filter
        </Button>
      </section>

      <section className="space-y-2" aria-label="Grouping">
        <h3 className="text-sm font-semibold">
          {stepNo(4)}. Group and summarise
        </h3>
        <div className="flex flex-wrap gap-x-4 gap-y-1">
          {ds.columns.map((c) => (
            <label key={c.id} className="flex items-center gap-1.5 text-[13px]">
              <input
                type="checkbox"
                aria-label={`Group by ${c.label}`}
                checked={groupBy.includes(c.id)}
                disabled={!groupBy.includes(c.id) && groupBy.length >= 3}
                onChange={(e) =>
                  setGroupBy((cur) =>
                    e.target.checked
                      ? [...cur, c.id]
                      : cur.filter((x) => x !== c.id),
                  )
                }
              />
              {c.label}
            </label>
          ))}
        </div>
        {aggs.map((a, i) => {
          const numeric = ds.columns.filter(
            (c) => aggregatesFor(catalog, c.type).length > 0,
          );
          const col = ds.columns.find((c) => c.id === a.column);
          const fns = col ? aggregatesFor(catalog, col.type) : [];
          return (
            <div key={i} className="flex flex-wrap items-center gap-2">
              <Select
                value={a.fn === "count" ? "count" : (a.column ?? "")}
                onValueChange={(v) => {
                  setAggs((cur) =>
                    cur.map((x, j) => {
                      if (j !== i) return x;
                      if (v === "count") return { fn: "count" };
                      const c = ds.columns.find((y) => y.id === v);
                      const first = c ? aggregatesFor(catalog, c.type)[0] : "";
                      return { fn: first ?? "count_distinct", column: v };
                    }),
                  );
                }}
              >
                <SelectTrigger aria-label={`Summary ${i + 1}`}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="count">Count of rows</SelectItem>
                  {numeric.map((c) => (
                    <SelectItem key={c.id} value={c.id}>
                      {c.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {a.fn !== "count" && (
                <Select
                  value={a.fn}
                  onValueChange={(v) =>
                    setAggs((cur) =>
                      cur.map((x, j) => (j === i ? { ...x, fn: v } : x)),
                    )
                  }
                >
                  <SelectTrigger aria-label={`Summary ${i + 1} function`}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {fns.map((fn) => (
                      <SelectItem key={fn} value={fn}>
                        {AGG_LABEL[fn] ?? fn}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label={`Remove summary ${i + 1}`}
                onClick={() => setAggs((cur) => cur.filter((_, j) => j !== i))}
              >
                <Trash2 />
              </Button>
            </div>
          );
        })}
        <Button
          variant="outline"
          size="sm"
          disabled={aggs.length >= 6}
          onClick={() => setAggs((cur) => [...cur, { fn: "count" }])}
        >
          <Plus /> Add summary
        </Button>
      </section>

      <section className="space-y-2" aria-label="Chart">
        <h3 className="text-sm font-semibold">{stepNo(5)}. Chart</h3>
        <Select
          value={chart}
          onValueChange={(v) => setChart(v as ChartKind)}
        >
          <SelectTrigger aria-label="Chart type">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="table">Table only</SelectItem>
            <SelectItem value="bar">Bar</SelectItem>
            <SelectItem value="line">Line</SelectItem>
            <SelectItem value="pie">Pie</SelectItem>
          </SelectContent>
        </Select>
      </section>

      {message && <Notice tone={message.tone}>{message.text}</Notice>}
      {problem && (
        <p className="text-[13px] text-muted-foreground">{problem}</p>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <Button onClick={run} disabled={Boolean(problem) || busy}>
          <Play /> {busy ? "Running…" : "Run"}
        </Button>
        {(["csv", "xlsx", "pdf"] as ExportFormat[]).map((fmt) => (
          <Button
            key={fmt}
            variant="outline"
            size="sm"
            disabled={Boolean(problem)}
            onClick={() => void exportAs(fmt)}
          >
            Export {fmt.toUpperCase()}
          </Button>
        ))}
      </div>

      <section
        className="space-y-2 rounded-lg border border-border p-3"
        aria-label="Save report"
      >
        <h3 className="text-sm font-semibold">Save this report</h3>
        <div className="flex flex-wrap items-center gap-2">
          <Input
            aria-label="Report name"
            className="w-64"
            placeholder="Name"
            value={name}
            maxLength={120}
            onChange={(e) => setName(e.target.value)}
          />
          <Select
            value={visibility}
            onValueChange={(v) => setVisibility(v as Visibility)}
          >
            <SelectTrigger aria-label="Who can see it">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="private">Only me</SelectItem>
              <SelectItem value="workspace">Everyone who can read reports</SelectItem>
              <SelectItem value="roles">Chosen roles</SelectItem>
            </SelectContent>
          </Select>
          <Button
            variant="secondary"
            onClick={save}
            disabled={
              Boolean(problem) ||
              name.trim() === "" ||
              (visibility === "roles" && roles.length === 0)
            }
          >
            <Save /> Save
          </Button>
        </div>
        {visibility === "roles" && (
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            {catalog.roles.map((r) => (
              <label key={r} className="flex items-center gap-1.5 text-[13px]">
                <input
                  type="checkbox"
                  checked={roles.includes(r)}
                  onChange={(e) =>
                    setRoles((cur) =>
                      e.target.checked
                        ? [...cur, r]
                        : cur.filter((x) => x !== r),
                    )
                  }
                />
                {r}
              </label>
            ))}
          </div>
        )}
      </section>

      {out && <ReportRun out={out} />}
    </div>
  );
}

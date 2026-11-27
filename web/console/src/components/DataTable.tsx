import * as React from "react";
import { Link } from "react-router-dom";
import {
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Eye,
  MoreHorizontal,
  Search,
  X,
} from "lucide-react";
import { flexRender } from "@tanstack/react-table";
import {
  getCoreRowModel,
  getPaginationRowModel,
  getSortedRowModel,
  useLegacyTable,
  type LegacyColumnDef,
} from "@tanstack/react-table/legacy";
import type { RowSelectionState } from "@tanstack/react-table";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";
import { useMediaQuery } from "@/lib/useMediaQuery";
import { EmptyState } from "./EmptyState";
import { ErrorState } from "./ErrorState";

// The table's own row data is plain objects; the caller's `T` is read back
// through an `as T` at the boundary (the legacy hook is not generic-aware).
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type AnyRow = Record<string, any>;
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type AnyColumn = LegacyColumnDef<any>;

/**
 * The console's data table (the engine for every list table from S4 on).
 * A TanStack table flush in its card: a search field, dashed faceted-filter
 * buttons (an applied facet turns solid teal with its values as tinted
 * chips and a ×), a "View" column-visibility menu, a header checkbox with
 * an "N of M row(s) selected" count, 54 px rows, a "⋯" actions column that
 * stays quiet until the row is hovered, and a "Rows per page" + paging
 * footer.
 *
 * **Contract for the pages (S4+):**
 * - **Filters belong in the URL (the caller's job).** `search.value` and
 *   `facets` are driven by the caller; the table renders them and reports
 *   changes through `search.onSearch`, `facets[*].onToggle` /
 *   `facets[*].onClear` and `onReset`.
 * - The table owns its own **presentation state**: sort, column
 *   visibility, selection and paging. The caller reads selection through
 *   `onSelected` (the selected row ids) for bulk actions.
 * - **Below 768 the page renders card rows instead of the table**
 *   (RESPONSIVE §4): pass `renderRowCard` and the table element is
 *   replaced by the card list on phones. Without it the table keeps its
 *   horizontal scroll — the page is expected to supply cards.
 *
 * ARIA (ARIA-STANDARD.md): a native `<table>` with `scope="col"` on the
 * headers, `aria-sort` on the sortable columns, the selection count and
 * page position in `aria-live="polite"` regions, and the row "⋯" trigger
 * always keyboard-focusable (its quietness is CSS opacity, not the DOM).
 */

export interface DataTableFacet {
  id: string;
  label: string;
  /** Counts per value ("channel": { usb: 12, email: 4 }); the value-pick
   *  menu's options. When absent the facet is state-only. */
  counts?: Record<string, number>;
  /** Human labels for the value ids; defaults to the id. */
  valueLabels?: Record<string, string>;
  /** The values currently applied; when non-empty the button is the solid
   *  applied state. */
  appliedValues?: string[];
  /** Toggle one value on/off (both directions — the caller toggles). */
  onToggle?: (value: string) => void;
  /** Clear the facet back to "Any". */
  onClear?: () => void;
  /** A truthful one-sentence tooltip on the facet button. */
  hint?: string;
}

/** The facet's value ids, in counts order. */
function facetValues(f: DataTableFacet): string[] {
  return f.counts ? Object.keys(f.counts) : [];
}

export interface DataTableProps<T extends object> {
  /** The content columns; the selection and ⋯ columns are added here.
   *  Typed per row so a page's `LegacyColumnDef<Row>` arrays assign
   *  cleanly; the wrapper's own columns are AnyColumn internally. */
  columns: Array<LegacyColumnDef<T> | AnyColumn>;
  data: T[];
  /** Stable row id; defaults to the row index. */
  getRowId?: (row: T) => string;
  /** The search box; changes flow back through `onSearch` (URL state). */
  search?: {
    value: string;
    placeholder?: string;
    onSearch: (q: string) => void;
  };
  /** Faceted filters, dashed until applied (see DataTableFacet). */
  facets?: DataTableFacet[];
  /** "Reset" clears every facet and the search (the caller wires it). */
  onReset?: () => void;
  /** Show the "View" column-visibility menu; default true. */
  viewMenu?: boolean;
  /** Selection: the header checkbox and the footer count are enabled. */
  selectable?: boolean;
  /** The selected row ids, for the caller's bulk actions. */
  onSelected?: (ids: string[]) => void;
  /** "N of M row(s) selected" — M is the total, not the page. */
  totalRows?: number;
  /** The ⋯ row menu's items, per row; quiet until the row is hovered. */
  rowActions?: (row: T) => React.ReactNode;
  /** A row link: the first content column becomes a link to this. */
  getRowLink?: (row: T) => string;
  /** Card rows for phones (< 768); the real table is hidden there. */
  renderRowCard?: (row: T) => React.ReactNode;
  /** The "Rows per page" options. */
  pageSizes?: number[];
  defaultPageSize?: number;
  /** false: show every row with no pager, for lists that always showed
   *  every row before the revamp (functional parity). Default true. */
  paginate?: boolean;
  /** Six skeleton rows while the block loads. */
  loading?: boolean;
  /** "Couldn't load {error}" with a sky Retry. */
  error?: string;
  onRetry?: () => void;
  /** "Your role can't see {noPermission}". */
  noPermission?: string;
  /** The empty state: one-line explanation + the next step. */
  emptyTitle?: string;
  emptyHint?: string;
  /** A polite live announcement (e.g. after a bulk action). */
  ariaLive?: string;
  /** Optional text at the footer's left ("6 open · 4 overdue"). Absent,
   *  the footer is exactly as before. */
  footerText?: React.ReactNode;
  className?: string;
}

export function DataTable<T extends object>({
  columns: columnsProp,
  data,
  getRowId,
  search,
  facets = [],
  onReset,
  viewMenu = true,
  selectable = false,
  onSelected,
  totalRows,
  rowActions,
  getRowLink,
  renderRowCard,
  pageSizes = [10, 25, 50],
  defaultPageSize = 10,
  paginate = true,
  loading = false,
  error,
  onRetry,
  noPermission,
  emptyTitle,
  emptyHint,
  ariaLive,
  footerText,
  className,
}: DataTableProps<T>) {
  const [sorting, setSorting] = React.useState<{ id: string; desc: boolean }[]>(
    [],
  );
  const [columnVisibility, setColumnVisibility] = React.useState<
    Record<string, boolean>
  >({});
  const [rowSelection, setRowSelection] =
    React.useState<RowSelectionState>({});
  const [pagination, setPagination] = React.useState({
    pageIndex: 0,
    pageSize: defaultPageSize,
  });

  // The select column leads, the ⋯ column trails; the caller's columns sit
  // between. Both added columns are loosely typed: the legacy hook's cell
  // context is `any` at this boundary, and the caller's data row is read
  // back as `T` at the point of use.
  const cols = React.useMemo<AnyColumn[]>(() => {
    // Pages hand us typed LegacyColumnDef<Row> arrays; the table's own
    // machinery runs on AnyColumn, so widen once at the boundary.
    const content = columnsProp as AnyColumn[];
    const leading: AnyColumn[] = [];
    const trailing: AnyColumn[] = [];
    if (selectable) {
      const selectColumn: AnyColumn = {
        id: "__select",
        enableSorting: false,
        size: 44,
        header: (info) => {
          const t = info.table;
          const all = t.getIsAllPageRowsSelected();
          const some = t.getIsSomePageRowsSelected();
          return (
            <Checkbox
              aria-label="Select all rows on this page"
              className="size-4"
              checked={all ? true : some ? "indeterminate" : false}
              onCheckedChange={(v) => t.toggleAllPageRowsSelected(!!v)}
            />
          );
        },
        cell: ({ row }) => (
          <div className="pl-2">
            <Checkbox
              aria-label={`Select row ${row.index + 1}`}
              className="size-4"
              checked={row.getIsSelected()}
              onCheckedChange={(v) => row.toggleSelected(!!v)}
            />
          </div>
        ),
      };
      leading.push(selectColumn);
    }
    if (rowActions) {
      const actionsColumn: AnyColumn = {
        id: "__actions",
        enableSorting: false,
        size: 44,
        cell: ({ row }) => (
          <RowMenu row={row.original as T} render={rowActions} />
        ),
      };
      trailing.push(actionsColumn);
    }
    return [...leading, ...content, ...trailing];
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [columnsProp, selectable, rowActions]);

  const table = useLegacyTable({
    data: data as unknown as AnyRow[],
    columns: cols,
    getRowId: getRowId ? (r) => getRowId(r as unknown as T) : undefined,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    ...(paginate ? { getPaginationRowModel: getPaginationRowModel() } : {}),
    state: paginate
      ? { sorting, columnVisibility, rowSelection, pagination }
      : { sorting, columnVisibility, rowSelection },
    onSortingChange: setSorting,
    onColumnVisibilityChange: setColumnVisibility,
    onRowSelectionChange: setRowSelection,
    onPaginationChange: setPagination,
  });

  const selectedIds = Object.keys(rowSelection).filter(
    (k) => rowSelection[k],
  );
  React.useEffect(() => {
    if (selectable) onSelected?.(selectedIds);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedIds.length]);

  const phone = useMediaQuery("(max-width: 767.98px)");
  const rows = table.getRowModel().rows;
  const firstContentColumn = cols.find(
    (c) => c.id !== "__select" && c.id !== "__actions",
  )?.id;

  const m = totalRows ?? data.length;
  const anyFilterApplied =
    facets.some((f) => (f.appliedValues?.length ?? 0) > 0) ||
    (search?.value?.length ?? 0) > 0;

  // The body: the block's four states, then the table (or the phone's card
  // rows).
  let body: React.ReactNode;
  if (loading) {
    body = (
      <div role="status" aria-label="Loading">
        <div className="sr-only">Loading…</div>
        {Array.from({ length: 6 }).map((_, i) => (
          <div
            key={i}
            aria-hidden="true"
            className="border-b border-border/60 last:border-0"
          >
            <div className="flex h-[54px] items-center gap-4 px-3">
              <Skeleton className="h-4 w-24 bg-muted" />
              <Skeleton className="h-4 w-32 bg-muted" />
              <Skeleton className="h-4 w-20 bg-muted" />
            </div>
          </div>
        ))}
      </div>
    );
  } else if (error) {
    body = <ErrorState what={error} onRetry={onRetry ?? (() => {})} />;
  } else if (noPermission) {
    body = (
      <div
        role="note"
        aria-label={noPermission}
        className="px-4 py-10 text-center text-sm text-foreground-secondary"
      >
        Your role can&rsquo;t see {noPermission}.
      </div>
    );
  } else if (emptyTitle && data.length === 0) {
    body = <EmptyState title={emptyTitle} hint={emptyHint} />;
  } else if (phone && renderRowCard) {
    body = (
      <div role="list" aria-label="Rows">
        {rows.map((row) => (
          <div
            key={row.id}
            role="listitem"
            className="border-b border-border px-3 py-2 last:border-0"
          >
            {renderRowCard(row.original as unknown as T)}
          </div>
        ))}
      </div>
    );
  } else {
    body = (
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-sm">
          <thead>
            {table.getHeaderGroups().map((hg) => (
              <tr key={hg.id} className="bg-head">
                {hg.headers.map((header) => {
                  const col = header.column;
                  const sortable = col.getCanSort();
                  const sorted = col.getIsSorted();
                  return (
                    <th
                      key={header.id}
                      scope="col"
                      // ARIA-STANDARD: a sortable header states its order,
                      // "none" while unsorted; a non-sortable header has none.
                      aria-sort={
                        sortable
                          ? sorted === "asc"
                            ? "ascending"
                            : sorted === "desc"
                              ? "descending"
                              : "none"
                          : undefined
                      }
                      className={cn(
                        "h-[42px] px-3 text-left align-middle text-xs font-semibold text-foreground-secondary",
                        !header.isPlaceholder && "min-w-16",
                      )}
                    >
                      {header.isPlaceholder ? null : sortable ? (
                        <button
                          type="button"
                          onClick={col.getToggleSortingHandler()}
                          className="inline-flex items-center gap-1 hover:text-foreground"
                        >
                          {flexRender(
                            col.columnDef.header,
                            header.getContext(),
                          )}
                          <ChevronDown
                            size={12}
                            aria-hidden="true"
                            className={cn(
                              "opacity-40",
                              sorted && "opacity-100",
                              sorted === "desc" && "rotate-180",
                            )}
                          />
                        </button>
                      ) : (
                        flexRender(col.columnDef.header, header.getContext())
                      )}
                    </th>
                  );
                })}
              </tr>
            ))}
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr
                key={row.id}
                data-slot="dt-row"
                data-selected={row.getIsSelected() || undefined}
                className={cn(
                  "group h-[54px] border-b border-border/60 transition-colors last:border-0 hover:bg-muted/60",
                  row.getIsSelected() &&
                    "bg-[color-mix(in_srgb,var(--primary)_7%,var(--card))] [&>td:first-child]:shadow-[inset_3px_0_0_0_var(--primary)]",
                )}
              >
                {row.getVisibleCells().map((cell) => (
                  <td
                    key={cell.id}
                    className={cn(
                      "px-3 align-middle",
                      (cell.column.id === "__select" ||
                        cell.column.id === "__actions") &&
                        "w-11",
                    )}
                  >
                    {(() => {
                      const content = flexRender(
                        cell.column.columnDef.cell,
                        cell.getContext(),
                      );
                      if (
                        cell.column.id === "__select" ||
                        cell.column.id === "__actions"
                      )
                        return content;
                      if (getRowLink && cell.column.id === firstContentColumn) {
                        return (
                          <Link
                            to={getRowLink(row.original as unknown as T)}
                            className="text-inherit"
                          >
                            {content}
                          </Link>
                        );
                      }
                      return content;
                    })()}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  const showFooter =
    data.length > 0 && !loading && !error && !noPermission;

  return (
    <div
      data-slot="data-table"
      className={cn(
        "flex flex-col rounded-lg border border-border bg-card shadow-sm",
        className,
      )}
    >
      {search || facets.length > 0 || onReset || viewMenu ? (
        <div className="flex flex-wrap items-center gap-2 border-b border-border p-3">
          {search ? (
            <div className="relative">
              <Search
                size={14}
                aria-hidden="true"
                className="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground"
              />
              <Input
                value={search.value}
                onChange={(e) => search.onSearch(e.target.value)}
                placeholder={search.placeholder ?? "Search"}
                aria-label="Search"
                className="h-9 w-56 pl-8"
              />
            </div>
          ) : null}
          {facets.map((f) => (
            <FacetButton key={f.id} facet={f} />
          ))}
          {onReset ? (
            <Button intent="neutral" size="sm" onClick={onReset} disabled={!anyFilterApplied}>
              <X size={14} aria-hidden="true" />
              Reset
            </Button>
          ) : null}
          <span className="ml-auto" aria-hidden="true" />
          {viewMenu ? <ViewMenu table={table} /> : null}
        </div>
      ) : null}

      {body}

      {showFooter ? (
        <div className="flex flex-wrap items-center gap-2 border-t border-border p-3 text-[13px] text-foreground-secondary">
          {footerText != null ? (
            <span data-slot="dt-footer-text" className="tabular-nums">
              {footerText}
            </span>
          ) : null}
          {selectable ? (
            <span aria-live="polite" className="tabular-nums">
              {selectedIds.length} of {m} row{m === 1 ? "" : "s"} selected
            </span>
          ) : null}
          {ariaLive ? (
            <span aria-live="polite" className="sr-only">
              {ariaLive}
            </span>
          ) : null}
          {/* The desktop footer: the select + "n / m". Below 768 the
              paging collapses to "‹ Page n of m ›" (RESPONSIVE §4). */}
          {!paginate ? null : phone ? (
            <Pager table={table} mobile />
          ) : (
            <span className="ml-auto flex items-center gap-2">
              <label className="flex items-center gap-2">
                Rows per page
                <select
                  value={pagination.pageSize}
                  onChange={(e) =>
                    setPagination((p) => ({
                      ...p,
                      pageSize: Number(e.target.value),
                    }))
                  }
                  aria-label="Rows per page"
                  className="h-8 rounded-md border border-input bg-card px-2 text-[13px]"
                >
                  {pageSizes.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
              </label>
              <Pager table={table} />
            </span>
          )}
        </div>
      ) : null}
    </div>
  );
}

/** One faceted-filter button: dashed until applied, then solid teal
 *  with the applied values as small tinted chips and a × . A facet with
 *  `counts` opens the value-pick menu; clicking a value calls `onToggle`
 *  (both directions — the caller owns the state). */
function FacetButton({ facet }: { facet: DataTableFacet }) {
  const applied = (facet.appliedValues?.length ?? 0) > 0;
  const nameOf = (v: string) => facet.valueLabels?.[v] ?? v;
  const inner = (
    <>
      <span
        className={cn(
          "font-medium",
          applied ? "text-foreground" : "text-foreground-secondary",
        )}
      >
        {facet.label}
      </span>
      {applied ? (
        (facet.appliedValues ?? []).map((v) => (
          <span
            key={v}
            className="rounded-[6px] bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] px-1.5 py-0.5 text-[12px] text-foreground"
          >
            {nameOf(v)}
          </span>
        ))
      ) : null}
      {applied && facet.onClear ? (
        <button
          type="button"
          onClick={facet.onClear}
          aria-label={`Clear ${facet.label} filter`}
          className="rounded p-0.5 text-foreground-secondary hover:text-foreground"
        >
          <X size={12} aria-hidden="true" />
        </button>
      ) : null}
      {facet.counts ? <ChevronDown size={12} aria-hidden="true" /> : null}
    </>
  );
  const classes = cn(
    "inline-flex h-[34px] items-center gap-1.5 rounded-md border px-2.5 text-[13px]",
    applied
      ? "border-primary bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))]"
      : "border-dashed border-input bg-card hover:bg-muted/40",
  );

  if (!facet.counts) {
    return (
      <span
        data-facet={facet.id}
        data-applied={applied || undefined}
        title={facet.hint}
        className={classes}
      >
        {inner}
      </span>
    );
  }

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          data-facet={facet.id}
          data-applied={applied || undefined}
          className={classes}
        >
          {inner}
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="w-52">
        <DropdownMenuLabel>{facet.label}</DropdownMenuLabel>
        {facetValues(facet).map((v) => (
          <DropdownMenuCheckboxItem
            key={v}
            checked={(facet.appliedValues ?? []).includes(v)}
            onCheckedChange={() => facet.onToggle?.(v)}
            onSelect={(e) => e.stopPropagation()}
          >
            {nameOf(v)}
            <span className="ml-auto tabular-nums text-xs text-muted-foreground">
              {facet.counts?.[v]}
            </span>
          </DropdownMenuCheckboxItem>
        ))}
        {applied && facet.onClear ? (
          <DropdownMenuItem onClick={facet.onClear}>
            <X size={14} aria-hidden="true" />
            Clear
          </DropdownMenuItem>
        ) : null}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/** The "View" column-visibility menu (the views family — the neutral teal
 *  intent, DESIGN-SYSTEM §4 "Neutral, or views and filters"):
 *  hides columns and brings them back (RESPONSIVE §4). */
function ViewMenu({ table }: { table: any }) {
  const content = table
    .getAllColumns()
    .filter(
      (c: { getCanHide: () => boolean; id: string }) =>
        c.getCanHide() && c.id !== "__select" && c.id !== "__actions",
    );
  const hiddenCount = content.filter(
    (c: { getIsVisible: () => boolean }) => !c.getIsVisible(),
  ).length;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button intent="neutral" variant="secondary" size="sm">
          <Eye size={14} aria-hidden="true" />
          View
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-48">
        <DropdownMenuLabel>Visible columns</DropdownMenuLabel>
        {content.map(
          (c: {
            id: string;
            getIsVisible: () => boolean;
            toggleVisibility: (v: boolean) => void;
            columnDef: { meta?: { label?: string } };
          }) => (
            <DropdownMenuCheckboxItem
              key={c.id}
              checked={c.getIsVisible()}
              onCheckedChange={(v) => c.toggleVisibility(!!v)}
              onSelect={(e) => e.stopPropagation()}
            >
              {String(c.columnDef.meta?.label ?? c.id)}
            </DropdownMenuCheckboxItem>
          ),
        )}
        {hiddenCount > 0 ? (
          <DropdownMenuItem
            onClick={() => table.setColumnVisibility({})}
            className="text-foreground-secondary"
          >
            Show all columns
          </DropdownMenuItem>
        ) : null}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/** The row "⋯": quiet (muted) until the row is hovered or focused — the
 *  opacity is driven by the `[data-slot=dt-row] .row-menu` rule in
 *  index.css; the trigger is always keyboard-focusable. */
function RowMenu<T>({
  row,
  render,
}: {
  row: T;
  render: (row: T) => React.ReactNode;
}) {
  return (
    <span className="row-menu flex justify-end" data-row-menu>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label="Row actions"
            className="row-menu-trigger"
          >
            <MoreHorizontal size={16} aria-hidden="true" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-48">
          {render(row)}
        </DropdownMenuContent>
      </DropdownMenu>
    </span>
  );
}

/** The pager: 32 px icon squares. Desktop reads "n / m" beside a "Rows
 *  per page" select; on phones just "‹ Page n of m ›". */
function Pager({ table, mobile }: { table: any; mobile?: boolean }) {
  const pages = Math.max(1, table.getPageCount());
  const idx = table.getState().pagination.pageIndex;
  return (
    <span className="flex items-center gap-1">
      <Button
        variant="outline"
        size="icon-sm"
        onClick={() => table.previousPage()}
        disabled={!table.getCanPreviousPage()}
        aria-label="Previous page"
      >
        <ChevronLeft size={14} aria-hidden="true" />
      </Button>
      <span className="px-1 tabular-nums" aria-live="polite">
        {mobile ? `Page ${idx + 1} of ${pages}` : `${idx + 1} / ${pages}`}
      </span>
      <Button
        variant="outline"
        size="icon-sm"
        onClick={() => table.nextPage()}
        disabled={!table.getCanNextPage()}
        aria-label="Next page"
      >
        <ChevronRight size={14} aria-hidden="true" />
      </Button>
    </span>
  );
}

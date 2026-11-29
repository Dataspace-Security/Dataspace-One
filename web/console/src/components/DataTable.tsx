import * as React from "react";
import { Link } from "react-router-dom";
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  CirclePlus,
  MoreHorizontal,
  Search,
  SlidersHorizontal,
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

/** The page size behind "All": every row on one page (finite, so the
 *  pager's `pageSize × pageIndex` stays a number). */
const ALL_ROWS = Number.MAX_SAFE_INTEGER;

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
  /** A filter outside the facets and search (a date range chip in
   *  toolbarEnd) is applied, so Reset is live. Optional; absent, only the
   *  facets and search count. */
  resetActive?: boolean;
  /** Extra controls at the toolbar's right, before View (a date-range
   *  chip). Absent, the toolbar is exactly as before. */
  toolbarEnd?: React.ReactNode;
  /** Show the "View" column-visibility menu; default true. */
  viewMenu?: boolean;
  /** Selection: the header checkbox and the footer count are enabled. */
  selectable?: boolean;
  /** The selected row ids, for the caller's bulk actions. */
  onSelected?: (ids: string[]) => void;
  /** Change it to clear the selection (after a bulk action has run). */
  selectionResetKey?: unknown;
  /** The rows in the order the table shows them (its sort applied), for a
   *  caller's export that should match the screen. */
  onSortedData?: (rows: T[]) => void;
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
  /** Add an "All" choice to "Rows per page" (every row on one page), for a
   *  list that showed every row before it was paged. Default false. */
  allPageSize?: boolean;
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
   *  the footer is exactly as before. A function gets the rows on the
   *  current page and the total, for a "Showing N of M" line. */
  footerText?:
    | React.ReactNode
    | ((info: { shown: number; total: number }) => React.ReactNode);
  /** Extra classes for a row (a live or highlighted row), from its data. */
  getRowClassName?: (row: T) => string | undefined;
  /** The table sits inside another card: no card of its own, the toolbar
   *  and footer inside it with hairlines. Inferred from a caller's
   *  "border-0" when not given. */
  flush?: boolean;
  /** Classes for the table's card (the toolbar sits above it). */
  className?: string;
  /** The sort the table opens with (a column id, descending or not). */
  defaultSorting?: { id: string; desc: boolean }[];
  /** Told each time the reader changes the sort, e.g. to keep it in the URL. */
  onSortingChange?: (sorting: { id: string; desc: boolean }[]) => void;
  /** Columns hidden until the reader turns them on in View. */
  defaultHiddenColumns?: string[];
}

export function DataTable<T extends object>({
  columns: columnsProp,
  data,
  getRowId,
  search,
  facets = [],
  onReset,
  resetActive,
  toolbarEnd,
  viewMenu = true,
  selectable = false,
  onSelected,
  selectionResetKey,
  onSortedData,
  totalRows,
  rowActions,
  getRowLink,
  renderRowCard,
  pageSizes = [10, 25, 50],
  allPageSize = false,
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
  getRowClassName,
  flush: flushProp,
  className,
  defaultSorting,
  onSortingChange,
  defaultHiddenColumns,
}: DataTableProps<T>) {
  const [sorting, setSorting] = React.useState<{ id: string; desc: boolean }[]>(
    defaultSorting ?? [],
  );
  // Read through a ref so a parent handing down a new function each render
  // does not re-announce an unchanged sort.
  const sortingChangeRef = React.useRef(onSortingChange);
  sortingChangeRef.current = onSortingChange;
  const firstSort = React.useRef(true);
  React.useEffect(() => {
    if (firstSort.current) {
      firstSort.current = false;
      return;
    }
    sortingChangeRef.current?.(sorting);
  }, [sorting]);
  const [columnVisibility, setColumnVisibility] = React.useState<
    Record<string, boolean>
  >(() =>
    Object.fromEntries((defaultHiddenColumns ?? []).map((id) => [id, false])),
  );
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

  // The page never sits past the last one: rows shrinking (a search or a
  // filter) or a larger page size brings it back to the last page there is.
  const lastPage = Math.max(
    0,
    Math.ceil(data.length / Math.max(1, pagination.pageSize)) - 1,
  );
  const page =
    pagination.pageIndex > lastPage
      ? { ...pagination, pageIndex: lastPage }
      : pagination;
  React.useEffect(() => {
    if (page !== pagination) setPagination(page);
  }, [page, pagination]);

  const table = useLegacyTable({
    data: data as unknown as AnyRow[],
    columns: cols,
    getRowId: getRowId ? (r) => getRowId(r as unknown as T) : undefined,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    ...(paginate ? { getPaginationRowModel: getPaginationRowModel() } : {}),
    state: paginate
      ? { sorting, columnVisibility, rowSelection, pagination: page }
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
  // The sorted rows, told to a caller that exports what the table shows --
  // only when their order or membership changed, so a caller that stores
  // them (and re-renders with a fresh data array) does not loop.
  const sortedKey = React.useRef<string | undefined>(undefined);
  React.useEffect(() => {
    if (!onSortedData) return;
    const rows = table.getSortedRowModel().rows;
    const key = rows.map((r) => r.id).join("\u0000");
    if (key === sortedKey.current) return;
    sortedKey.current = key;
    onSortedData(rows.map((r) => r.original as unknown as T));
  });
  // The caller clears the selection by changing the key (not on mount).
  const firstReset = React.useRef(true);
  React.useEffect(() => {
    if (firstReset.current) {
      firstReset.current = false;
      return;
    }
    setRowSelection({});
  }, [selectionResetKey]);

  const phone = useMediaQuery("(max-width: 767.98px)");
  const rows = table.getRowModel().rows;
  const firstContentColumn = cols.find(
    (c) => c.id !== "__select" && c.id !== "__actions",
  )?.id;

  const m = totalRows ?? data.length;
  const anyFilterApplied =
    Boolean(resetActive) ||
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
            className="border-b border-border last:border-0"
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
      // relative: a visually hidden (absolute) header cell stays inside the
      // scroll clip instead of widening the page on a phone.
      <div className="relative overflow-x-auto">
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
                        "h-[42px] border-b border-border px-3 py-0 text-left align-middle text-xs font-medium text-muted-foreground",
                        col.id === "__select"
                          ? "w-11"
                          : col.id === "__actions"
                            ? "w-12"
                            : !header.isPlaceholder && "min-w-16",
                        colMeta(col).align === "right" && "text-right",
                      )}
                      style={
                        colMeta(col).width !== undefined
                          ? { width: colMeta(col).width }
                          : undefined
                      }
                    >
                      {header.isPlaceholder ? null : sortable ? (
                        <button
                          type="button"
                          onClick={col.getToggleSortingHandler()}
                          className="-ml-1.5 inline-flex items-center gap-1 rounded-[6px] px-1.5 py-1 font-medium hover:bg-muted hover:text-foreground"
                        >
                          {flexRender(
                            col.columnDef.header,
                            header.getContext(),
                          )}
                          {sorted === "asc" ? (
                            <ArrowUp size={12} aria-hidden="true" />
                          ) : sorted === "desc" ? (
                            <ArrowDown size={12} aria-hidden="true" />
                          ) : (
                            <ArrowUpDown size={12} aria-hidden="true" />
                          )}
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
                  getRowClassName?.(row.original as unknown as T),
                  "group h-[54px] border-b border-border transition-colors last:border-0 hover:bg-[color-mix(in_srgb,var(--muted)_45%,transparent)]",
                  row.getIsSelected() &&
                    "bg-[color-mix(in_srgb,var(--primary)_7%,var(--card))] [&>td:first-child]:shadow-[inset_3px_0_0_0_var(--primary)]",
                )}
              >
                {row.getVisibleCells().map((cell) => (
                  <td
                    key={cell.id}
                    className={cn(
                      "px-3 align-middle",
                      cell.column.id === "__select" && "w-11",
                      cell.column.id === "__actions" && "w-12",
                      colMeta(cell.column).align === "right" && "text-right",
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

  // The mockup's list table: the toolbar above the card (12 px under it),
  // the card holding only the table, the footer below it. A table embedded
  // in another card (`flush`, or a caller flattening it with "border-0")
  // keeps its toolbar and footer inside, divided by hairlines.
  const flush = flushProp ?? /(^|\s)border-0(\s|$)/.test(className ?? "");
  const toolbar =
    search || facets.length > 0 || onReset || viewMenu || toolbarEnd ? (
      <div
        data-slot="dt-bar"
        className={cn(
          "flex flex-wrap items-center gap-2",
          flush ? "border-b border-border p-3" : "mb-3",
        )}
      >
        {search ? (
          <div className="relative">
            <Search
              size={13}
              aria-hidden="true"
              className="absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground"
            />
            <Input
              value={search.value}
              onChange={(e) => search.onSearch(e.target.value)}
              placeholder={search.placeholder ?? "Search"}
              aria-label="Search"
              className="h-[34px] w-[280px] max-w-full bg-card pl-8 text-[13px]"
            />
          </div>
        ) : null}
        {facets.map((f) => (
          <FacetButton key={f.id} facet={f} />
        ))}
        {onReset ? (
          <Button
            variant="ghost"
            size="sm"
            onClick={onReset}
            disabled={!anyFilterApplied}
            className="h-[30px] bg-[color-mix(in_srgb,var(--primary)_10%,transparent)] px-2.5 text-[13px] font-medium text-link"
          >
            Reset
            <X size={13} aria-hidden="true" />
          </Button>
        ) : null}
        <span className="ml-auto" aria-hidden="true" />
        {toolbarEnd}
        {viewMenu ? <ViewMenu table={table} /> : null}
      </div>
    ) : null;

  const footer = showFooter ? (
    <div
      data-slot="dt-foot"
      className={cn(
        "flex flex-wrap items-center gap-2 text-[13px] text-muted-foreground",
        flush ? "border-t border-border p-3" : "px-1 pt-3",
      )}
    >
      {footerText != null ? (
        <span data-slot="dt-footer-text" className="tabular-nums">
          {typeof footerText === "function"
            ? footerText({ shown: rows.length, total: m })
            : footerText}
        </span>
      ) : null}
      {selectable ? (
        <span aria-live="polite" className="tabular-nums">
          {selectedIds.length} of {m} row(s) selected.
        </span>
      ) : null}
      {ariaLive ? (
        <span aria-live="polite" className="sr-only">
          {ariaLive}
        </span>
      ) : null}
      {/* The desktop footer: "Rows per page", "Page n of m" and the four
          32 px pager squares. Below 768 the paging collapses to
          "‹ Page n of m ›" (RESPONSIVE §4). */}
      {!paginate ? null : phone ? (
        // Phones keep "All" where a table offers it (MOCK-AUDIT-E NEW 3).
        <span className="ml-auto flex items-center gap-2 text-foreground">
          {allPageSize ? (
            <PageSizeBadge
              label="Rows"
              value={pagination.pageSize}
              sizes={pageSizes}
              all
              onChange={(pageSize) => setPagination({ pageIndex: 0, pageSize })}
            />
          ) : null}
          <Pager table={table} mobile />
        </span>
      ) : (
        <span className="ml-auto flex items-center gap-4 text-foreground">
          <PageSizeBadge
            label="Rows per page"
            value={pagination.pageSize}
            sizes={pageSizes}
            all={!!allPageSize}
            // A new page size starts again at the first page.
            onChange={(pageSize) => setPagination({ pageIndex: 0, pageSize })}
          />
          <Pager table={table} />
        </span>
      )}
    </div>
  ) : null;

  return (
    <div data-slot="data-table" className="flex flex-col">
      {flush ? null : toolbar}
      <div
        data-slot="dt-wrap"
        className={cn(
          "flex flex-col overflow-hidden rounded-lg border border-border bg-card shadow-sm",
          className,
        )}
      >
        {flush ? toolbar : null}
        {body}
        {flush ? footer : null}
      </div>
      {flush ? null : footer}
    </div>
  );
}

/** A column's presentation options: `meta: { width, align: "right" }`. */
function colMeta(col: { columnDef: { meta?: unknown } }): {
  width?: string | number;
  align?: "left" | "right";
} {
  return (col.columnDef.meta ?? {}) as { width?: string | number; align?: "left" | "right" };
}

/** One faceted-filter button: dashed until applied, then solid teal
 *  with the applied values as small tinted chips and a × . A facet with
 *  `counts` opens the value-pick menu; clicking a value calls `onToggle`
 *  (both directions — the caller owns the state), and the menu stays open
 *  so several values can be picked. The × is the menu button's sibling,
 *  not inside it, so it clears the facet instead of opening the menu. */
export function FacetButton({ facet }: { facet: DataTableFacet }) {
  const applied = (facet.appliedValues?.length ?? 0) > 0;
  const nameOf = (v: string) => facet.valueLabels?.[v] ?? v;
  const trigger = React.useRef<HTMLButtonElement>(null);
  const clearable = applied && !!facet.onClear;
  const content = (
    <>
      <CirclePlus
        size={13}
        aria-hidden="true"
        className={applied ? "text-primary" : "text-foreground"}
      />
      <span className="font-medium text-foreground">{facet.label}</span>
      {applied ? (
        <span className="ml-1 flex items-center gap-1 border-l border-border pl-2">
          {(facet.appliedValues ?? []).map((v) => (
            <span
              key={v}
              className="rounded-[5px] bg-selection px-1.5 text-[11.5px] leading-[1.5] font-medium text-selection-foreground"
            >
              {nameOf(v)}
            </span>
          ))}
        </span>
      ) : null}
    </>
  );
  const clear = clearable ? (
    <button
      type="button"
      onClick={() => {
        facet.onClear?.();
        // The × goes away with the filter; focus stays on the facet.
        trigger.current?.focus();
      }}
      aria-label={`Clear ${facet.label} filter`}
      className="mr-1.5 rounded p-0.5 text-foreground-secondary hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring"
    >
      <X size={12} aria-hidden="true" />
    </button>
  ) : null;
  // Dashed until applied; applied, a solid 55 % teal border on a light teal
  // fill with a teal icon and the values as small tinted chips (the mockup).
  const classes = cn(
    "inline-flex h-[34px] items-center rounded-md border text-[13px] font-medium",
    applied
      ? "border-[color-mix(in_srgb,var(--primary)_55%,transparent)] bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))]"
      : "border-dashed border-input bg-card hover:bg-[color-mix(in_srgb,var(--primary)_6%,var(--card))]",
  );
  const part = cn(
    "inline-flex h-full items-center gap-1.5 rounded-md pl-2.5",
    clear ? "pr-1" : "pr-2.5",
  );

  if (!facet.counts) {
    return (
      <span
        data-facet={facet.id}
        data-applied={applied || undefined}
        title={facet.hint}
        className={classes}
      >
        <span className={part}>{content}</span>
        {clear}
      </span>
    );
  }

  return (
    <span
      data-facet={facet.id}
      data-applied={applied || undefined}
      title={facet.hint}
      className={classes}
    >
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button
            ref={trigger}
            type="button"
            className={cn(
              part,
              "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
            )}
          >
            {content}
          </button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="start" className="w-52">
          <DropdownMenuLabel>{facet.label}</DropdownMenuLabel>
          {facetValues(facet).map((v) => (
            <DropdownMenuCheckboxItem
              key={v}
              checked={(facet.appliedValues ?? []).includes(v)}
              onCheckedChange={() => facet.onToggle?.(v)}
              // Stays open: a facet takes several values.
              onSelect={(e) => {
                e.preventDefault();
                e.stopPropagation();
              }}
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
      {clear}
    </span>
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
          <SlidersHorizontal size={14} aria-hidden="true" />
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
            columnDef: { meta?: { label?: string; width?: string | number } };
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

/**
 * "Rows per page 10 ⌄": the mockup's outline badge (`.badge-o`) over a
 * native select, so it keeps the keyboard and screen-reader behaviour of
 * one (MOCK-AUDIT-E V-M6).
 */
function PageSizeBadge({
  label,
  value,
  sizes,
  all,
  onChange,
}: {
  label: string;
  value: number;
  sizes: readonly number[];
  all: boolean;
  onChange: (size: number) => void;
}) {
  return (
    <label className="flex items-center gap-1.5">
      {label}
      <span className="relative inline-flex h-[22px] items-center rounded-[7px] border border-border text-xs font-medium text-foreground-secondary focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-ring">
        <select
          value={value}
          onChange={(e) => onChange(Number(e.target.value))}
          aria-label="Rows per page"
          className="h-full cursor-pointer appearance-none rounded-[7px] bg-transparent py-0 pr-6 pl-2 outline-none"
        >
          {sizes.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
          {all ? <option value={ALL_ROWS}>All</option> : null}
        </select>
        <ChevronDown
          size={13}
          aria-hidden="true"
          className="pointer-events-none absolute right-1.5 text-muted-foreground"
        />
      </span>
    </label>
  );
}

/** The pager: the mockup's 32 px light-teal squares. Desktop reads
 *  "Page n of m" before first / previous / next / last; on phones just
 *  "‹ Page n of m ›". */
const PAGER_SQUARE =
  "inline-flex size-8 items-center justify-center rounded-[8px] border border-[color-mix(in_srgb,var(--primary)_14%,var(--card))] bg-accent text-link hover:bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] disabled:pointer-events-none disabled:border-border disabled:bg-card disabled:text-muted-foreground disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring";

function Pager({ table, mobile }: { table: any; mobile?: boolean }) {
  const pages = Math.max(1, table.getPageCount());
  const idx = table.getState().pagination.pageIndex;
  const label = (
    <span className="tabular-nums" aria-live="polite">
      Page {idx + 1} of {pages}
    </span>
  );
  const prev = (
    <button
      type="button"
      className={PAGER_SQUARE}
      onClick={() => table.previousPage()}
      disabled={!table.getCanPreviousPage()}
      aria-label="Previous page"
    >
      <ChevronLeft size={14} aria-hidden="true" />
    </button>
  );
  const next = (
    <button
      type="button"
      className={PAGER_SQUARE}
      onClick={() => table.nextPage()}
      disabled={!table.getCanNextPage()}
      aria-label="Next page"
    >
      <ChevronRight size={14} aria-hidden="true" />
    </button>
  );
  if (mobile) {
    return (
      <span className="flex items-center gap-1.5">
        {prev}
        {label}
        {next}
      </span>
    );
  }
  return (
    <>
      {label}
      <span className="flex items-center gap-1.5">
        <button
          type="button"
          className={PAGER_SQUARE}
          onClick={() => table.setPageIndex(0)}
          disabled={!table.getCanPreviousPage()}
          aria-label="First page"
        >
          <ChevronsLeft size={14} aria-hidden="true" />
        </button>
        {prev}
        {next}
        <button
          type="button"
          className={PAGER_SQUARE}
          onClick={() => table.setPageIndex(pages - 1)}
          disabled={!table.getCanNextPage()}
          aria-label="Last page"
        >
          <ChevronsRight size={14} aria-hidden="true" />
        </button>
      </span>
    </>
  );
}

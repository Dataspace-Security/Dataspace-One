import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Boxes, Package } from "lucide-react";
import { motion } from "motion/react";
import type { LegacyColumnDef } from "@tanstack/react-table/legacy";
import { api, type SoftwareRow } from "../lib/api";
import { relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { useCountUp, useStaggerContainer, StaggerChildVariants } from "@/lib/motion";
import { PageHeader } from "../components/PageHeader";
import { DataTable } from "../components/DataTable";
import { InfoTooltip } from "../components/InfoTooltip";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";

/**
 * Fleet visibility's first slice: what is actually installed, and on which
 * devices.
 *
 * Every other page here answers a question about data in motion or at rest.
 * This is the more basic fleet question the product could not answer at all
 * before: what does a device have on it. A search by name is deliberately
 * the whole interaction -- "who has this installed" is what turns a single
 * CVE into a scoped remediation list instead of a fleet-wide fire drill, and
 * that is a search box, not a dashboard.
 *
 * The unapproved-software card, the risk and "outdated" stats and the
 * status facets are the GB5 gap: until the server carries a software
 * catalogue policy, this page shows the raw per-device inventory only.
 */
export function Software({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [query, setQuery] = useState("");
  // The request follows the box a beat after typing stops, not every
  // keystroke: each one was a 500-row fetch.
  const [sent, setSent] = useState("");
  useEffect(() => {
    const t = setTimeout(() => setSent(query), 250);
    return () => clearTimeout(t);
  }, [query]);

  const software = useAsync(
    () => api.software({ name: sent, limit: 500 }),
    [sent],
    { onUnauthenticated },
  );

  const rows = software.data ?? [];
  const deviceCount = useMemo(
    () => new Set(rows.map((r) => r.device_id)).size,
    [rows],
  );
  const loading = software.loading && !software.data;
  const stagger = useStaggerContainer();

  const columns = useMemo<LegacyColumnDef<SoftwareRow>[]>(
    () => [
      {
        id: "name",
        header: "Name",
        enableSorting: false,
        cell: ({ row }) => (
          <span className="font-medium">{row.original.name}</span>
        ),
      },
      {
        id: "version",
        header: "Version",
        enableSorting: false,
        cell: ({ row }) => (
          <span className="font-mono text-[13px]">
            {row.original.version || "—"}
          </span>
        ),
      },
      {
        id: "publisher",
        header: "Publisher",
        enableSorting: false,
        cell: ({ row }) => row.original.publisher || "—",
      },
      {
        id: "device",
        header: "Device",
        enableSorting: false,
        cell: ({ row }) => row.original.hostname || row.original.device_id,
      },
      {
        id: "first_seen",
        header: "First seen",
        enableSorting: false,
        cell: ({ row }) => (
          <span className="tabular-nums">
            {relativeTime(row.original.first_seen)}
          </span>
        ),
      },
      {
        id: "last_seen",
        header: "Last seen",
        enableSorting: false,
        cell: ({ row }) => (
          <span className="tabular-nums">
            {relativeTime(row.original.last_seen)}
          </span>
        ),
      },
    ],
    [],
  );

  const empty =
    rows.length === 0
      ? query
        ? {
            title: `No installed software matching "${query}".`,
            hint: "Try a shorter name, or clear the search.",
          }
        : {
            title: "Nothing reported yet.",
            hint: "Agents report once a day in the background — the first inventory appears within 24 hours of enrollment.",
          }
      : undefined;

  return (
    <motion.div {...stagger} className="flex flex-col gap-4">
      <motion.div variants={StaggerChildVariants}>
        <PageHeader
          title="Software"
          description="What every device in the fleet has installed, reported once a day."
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants}>
        <TileRow
          loading={loading}
          tiles={[
            {
              key: "entries",
              icon: <Package aria-hidden="true" />,
              tileTone: "emerald",
              value: rows.length,
              label: "Entries",
            },
            {
              key: "devices",
              icon: <Boxes aria-hidden="true" />,
              tileTone: "sky",
              value: deviceCount,
              label: "Devices reporting",
            },
          ]}
        />
      </motion.div>

      <motion.div variants={StaggerChildVariants} className="min-w-0">
        <DataTable
          columns={columns}
          data={rows}
          getRowId={(r) => r.id}
          search={{
            value: query,
            placeholder: "Filter apps or publishers…",
            onSearch: setQuery,
          }}
          // The server caps the list at 500; one page of 500 keeps every
          // row on screen, the way the page worked before.
          pageSizes={[500]}
          defaultPageSize={500}
          loading={loading}
          error={software.error ? "software" : undefined}
          onRetry={software.reload}
          emptyTitle={empty?.title}
          emptyHint={empty?.hint}
          renderRowCard={(row) => <SoftwareRowCard row={row} />}
        />
      </motion.div>
    </motion.div>
  );
}

/**
 * The two read-only tiles, in the stat band's visual language (the band
 * itself is four columns; this page has two numbers, so it spans two).
 * Nothing is actionable here -- the tiles just say how much arrived.
 */
function TileRow({
  tiles,
  loading = false,
}: {
  tiles: SoftwareTile[];
  loading?: boolean;
}) {
  return (
    <div
      data-slot="stat-band"
      className="grid grid-cols-2 gap-px rounded-lg border border-border bg-border bg-card shadow-sm"
      role="group"
      aria-label="Inventory summary"
    >
      {tiles.map((tile) => (
        <Tile key={tile.key} tile={tile} loading={loading} />
      ))}
    </div>
  );
}

function Tile({ tile, loading }: { tile: SoftwareTile; loading: boolean }) {
  const shown = useCountUp(tile.value, { hold: loading });
  const body = (
    <div
      className="flex items-center gap-3 bg-card px-4 py-[22px]"
      tabIndex={loading ? undefined : 0}
    >
      <IconTile tone={tile.tileTone}>
        {loading ? (
          <span className="block size-4 animate-pulse rounded bg-muted" />
        ) : (
          tile.icon
        )}
      </IconTile>
      <div className="min-w-0">
        <div
          className="text-[22px] font-semibold leading-tight tracking-tight text-foreground tabular-nums"
          aria-label={tile.label}
        >
          {loading ? (
            <span className="inline-block h-5 w-10 animate-pulse rounded bg-muted align-middle" />
          ) : (
            shown.toLocaleString()
          )}
        </div>
        <div className="text-[12.5px] text-foreground-secondary">
          {tile.label}
        </div>
      </div>
    </div>
  );
  return <InfoTooltip text={`${tile.label}: one entry per app per device, straight from the agents' last daily scan.`}>{body}</InfoTooltip>;
}

interface SoftwareTile {
  key: string;
  icon: ReactNode;
  tileTone: IconTileTone;
  value: number;
  label: string;
}

/** The phone view: one card per app, the table hidden below 768. */
function SoftwareRowCard({ row }: { row: SoftwareRow }) {
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-baseline gap-2">
        <span className="text-sm font-medium">{row.name}</span>
        <span className="ml-auto font-mono text-xs text-foreground-secondary tabular-nums">
          {row.version || "—"}
        </span>
      </div>
      <div className="text-[13px] text-foreground-secondary">
        {row.publisher || "—"} · {row.hostname || row.device_id}
      </div>
      <div className="text-xs text-foreground-secondary">
        First {relativeTime(row.first_seen)} · Last{" "}
        {relativeTime(row.last_seen)}
      </div>
    </div>
  );
}

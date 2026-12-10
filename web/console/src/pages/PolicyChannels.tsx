import { useState } from "react";
import { api, type Policy } from "../lib/api";
import {
  SETTINGS,
  SETTING_HINTS,
  SETTING_LABELS,
  channelMatrix,
  matrixPolicies,
  type Setting,
} from "../lib/channelMatrix";
import {
  OSES,
  OS_LABELS,
  enforcementFor,
  supportLine,
} from "../lib/enforcement";
import { RUNG_INFO, rungOf } from "../lib/modeLadder";
import { useAsync } from "../lib/useAsync";
import { Notice } from "../components/ui";
import { BlockSkeleton } from "@/components/BlockSkeleton";
import { EmptyState } from "@/components/EmptyState";
import { Button } from "@/components/ui/button";
import { StatusChip } from "@/components/ui/status-chip";
import { cn } from "@/lib/utils";
import { ExternalLink } from "lucide-react";

/**
 * The Channels view on Policies: one row per channel, one column per
 * setting (Record, Warn, Allow trusted, Justify, Block), counting the
 * enabled policies that put the channel there today. A cell opens the
 * policies behind it, each a click from the editor.
 *
 * Read-only on purpose. A cell is the sum of several rules' conditions, so
 * "set USB to Block" from here would have to pick which rule to rewrite, or
 * write a new one beside them; the editor, with its ladder and its replay,
 * is where that decision is made. The derivation is lib/channelMatrix.ts;
 * the per-system line under each channel is lib/enforcement.ts's.
 */
export function PolicyChannels({
  policies,
  canEdit,
  onOpen,
  onUnauthenticated,
  version,
}: {
  policies: readonly Policy[];
  canEdit: boolean;
  onOpen: (policy: Policy) => void;
  onUnauthenticated: () => void;
  /** Changes whenever the policies do, so the export is read again. */
  version: string;
}) {
  // The export carries every policy's document and stage in one read; the
  // list carries the ids, joined by name.
  const exported = useAsync(() => api.exportPolicies(), [version], {
    onUnauthenticated,
  });
  const [open, setOpen] = useState<{ channel: string; setting: Setting }>();

  if (exported.loading && !exported.data)
    return <BlockSkeleton rows={8} label="Loading the channel view" />;
  if (exported.error) return <Notice>{exported.error}</Notice>;

  const rows = channelMatrix(
    matrixPolicies(exported.data?.policies ?? [], policies),
  );
  const byId = new Map(policies.map((p) => [p.ID, p]));
  const any = rows.some((r) => r.strongest);
  const selected = open
    ? rows.find((r) => r.channel === open.channel)
    : undefined;
  const entries = selected && open ? selected.cells[open.setting] : [];

  return (
    <div className="flex flex-col gap-3">
      <p className="m-0 text-[13px] text-foreground-secondary">
        What the enabled policies do on each channel today, at their stage: a
        policy still in Simulate counts as Record. The last column is what the
        endpoint can carry out on each system, from the same table the policy
        editor reads before save. It does not add enforcement.
      </p>
      {!any ? (
        <div className="rounded-lg border border-border bg-card shadow-sm">
          <EmptyState
            title="No enabled policy applies to any channel yet"
            hint="Enable a policy, or write one, and it appears here."
          />
        </div>
      ) : null}
      <div className="overflow-x-auto rounded-lg border border-border bg-card shadow-sm">
        <table className="w-full border-collapse text-sm">
          <caption className="sr-only">
            Enabled policies by channel and setting
          </caption>
          <thead>
            <tr className="border-b border-border bg-head text-left text-xs text-foreground-secondary">
              <th scope="col" className="h-10 px-4 font-medium">
                Channel
              </th>
              {SETTINGS.map((s) => (
                <th
                  key={s}
                  scope="col"
                  title={SETTING_HINTS[s]}
                  className="h-10 px-4 text-center font-medium"
                >
                  {SETTING_LABELS[s]}
                </th>
              ))}
              <th scope="col" className="h-10 px-4 font-medium">
                Endpoint
              </th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => {
              const e = enforcementFor(row.channel);
              return (
                <tr
                  key={row.channel}
                  className="h-[53px] border-b border-border last:border-b-0"
                >
                  <th
                    scope="row"
                    className="px-4 text-left font-sans text-sm font-medium text-foreground"
                  >
                    {row.label}
                  </th>
                  {SETTINGS.map((s) => {
                    const n = row.cells[s].length;
                    const isOpen =
                      open?.channel === row.channel && open.setting === s;
                    const strongest = row.strongest === s;
                    return (
                      <td
                        key={s}
                        data-strongest={strongest || undefined}
                        className="px-2 text-center tabular-nums"
                      >
                        {n > 0 ? (
                          <button
                            type="button"
                            aria-pressed={isOpen}
                            aria-label={`${row.label}, ${SETTING_LABELS[s]}: ${n} ${n === 1 ? "policy" : "policies"}`}
                            onClick={() =>
                              setOpen(
                                isOpen
                                  ? undefined
                                  : { channel: row.channel, setting: s },
                              )
                            }
                            className={cn(
                              "inline-flex h-7 min-w-8 items-center justify-center rounded-md border px-2 text-sm outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring",
                              isOpen
                                ? "border-primary bg-[color-mix(in_srgb,var(--primary)_12%,var(--card))] text-link"
                                : "border-transparent text-link hover:bg-muted",
                              strongest ? "font-bold" : "font-medium",
                            )}
                          >
                            {n}
                          </button>
                        ) : (
                          <span
                            className="text-foreground-secondary"
                            aria-hidden="true"
                          >
                            ·
                          </span>
                        )}
                      </td>
                    );
                  })}
                  <td
                    className="px-4 text-foreground-secondary"
                    title={e?.note}
                  >
                    {e
                      ? OSES.map((os) => (
                          <div key={os}>
                            {OS_LABELS[os]}: {supportLine(row.channel, e[os])}
                          </div>
                        ))
                      : "Not in the support table"}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {selected && open ? (
        <div className="rounded-lg border border-border bg-card p-4 shadow-sm">
          <div className="flex items-start gap-2">
            <div className="min-w-0 flex-1">
              <h3 className="m-0 text-[15px] font-semibold">
                {selected.label} · {SETTING_LABELS[open.setting]}
              </h3>
              <p className="m-0 mt-0.5 text-[13px] text-foreground-secondary">
                {SETTING_HINTS[open.setting]}
              </p>
            </div>
          </div>
          <ul className="m-0 mt-3 list-none rounded-[10px] border border-border p-0">
            {entries.map((entry) => {
              const policy = entry.id ? byId.get(entry.id) : undefined;
              const rung = RUNG_INFO[rungOf(entry.verdict, entry.stage)].label;
              return (
                <li
                  key={entry.name}
                  className="flex flex-wrap items-center gap-2 border-t border-border px-3.5 py-2.5 text-[13px] first:border-t-0"
                >
                  <strong className="font-semibold">{entry.name}</strong>
                  <StatusChip variant="tint" tone="neutral">
                    {rung}
                    {entry.stage === "simulate"
                      ? ` (trial of ${entry.verdict})`
                      : ""}
                  </StatusChip>
                  {entry.anyChannel ? (
                    <span className="text-foreground-secondary">
                      names no channel, so applies to all
                    </span>
                  ) : null}
                  {canEdit && policy ? (
                    <Button
                      type="button"
                      size="sm"
                      intent="neutral"
                      className="ml-auto"
                      onClick={() => onOpen(policy)}
                    >
                      <ExternalLink aria-hidden="true" />
                      Open
                    </Button>
                  ) : null}
                </li>
              );
            })}
          </ul>
        </div>
      ) : null}
      <PrintersSeen onUnauthenticated={onUnauthenticated} />
    </div>
  );
}

function PrintersSeen({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const seen = useAsync(() => api.printersSeen(), [], { onUnauthenticated });
  const rows = seen.data?.printers ?? [];
  const stamped = seen.data?.stamped === true;
  return (
    <section className="flex flex-col gap-2">
      <h2 className="m-0 text-sm font-medium">Printers already seen</h2>
      <p className="m-0 text-[13px] text-foreground-secondary">
        Printers named on a print event.{" "}
        {seen.data
          ? stamped
            ? "At least one job reported a confirmed page stamp."
            : "No job has reported a confirmed page stamp."
          : "Checking whether any page was stamped…"}{" "}
        A printer the agent never reported is absent. macOS and Linux do not see
        print jobs.
      </p>
      {seen.error && !seen.data ? (
        <p className="m-0 text-[13px] text-foreground-secondary">
          {seen.error}
        </p>
      ) : seen.loading && !seen.data ? (
        <p className="m-0 text-[13px] text-foreground-secondary">
          Loading printers…
        </p>
      ) : rows.length === 0 ? (
        <p className="m-0 text-[13px] text-foreground-secondary">
          No printer has been recorded.
        </p>
      ) : (
        <ul className="m-0 list-none p-0 text-[13px]">
          {rows.map((row) => (
            <li key={row.printer}>
              {row.printer} · {row.jobs}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

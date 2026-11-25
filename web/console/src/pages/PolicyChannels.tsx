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
  deviceLevel,
  enforcementFor,
} from "../lib/enforcement";
import { RUNG_INFO, rungOf } from "../lib/modeLadder";
import { useAsync } from "../lib/useAsync";
import { EmptyState, Loading, Notice } from "../components/ui";
import { buttonVariants } from "@/components/ui/button";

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

  if (exported.loading && !exported.data) return <Loading />;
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
    <>
      <p className="tile-note" style={{ marginTop: 0 }}>
        What the enabled policies do on each channel today, at their stage: a
        policy still in Simulate counts as Record. The strongest setting on a
        row is in bold. Pick a number to see the policies behind it.
      </p>
      {!any ? (
        <EmptyState>
          No enabled policy applies to any channel yet. Enable a policy, or
          write one, and it appears here.
        </EmptyState>
      ) : null}
      <div className="table-wrap">
        <table className="channel-matrix">
          <caption className="sr-only">
            Enabled policies by channel and setting
          </caption>
          <thead>
            <tr>
              <th scope="col">Channel</th>
              {SETTINGS.map((s) => (
                <th key={s} scope="col" title={SETTING_HINTS[s]}>
                  {SETTING_LABELS[s]}
                </th>
              ))}
              <th scope="col">Can block on</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => {
              const e = enforcementFor(row.channel);
              const blocksOn = e
                ? OSES.filter((os) => deviceLevel(e[os]) === "block").map(
                    (os) => OS_LABELS[os],
                  )
                : [];
              return (
                <tr key={row.channel}>
                  <th scope="row">{row.label}</th>
                  {SETTINGS.map((s) => {
                    const n = row.cells[s].length;
                    const isOpen =
                      open?.channel === row.channel && open.setting === s;
                    return (
                      <td
                        key={s}
                        className={
                          row.strongest === s
                            ? "matrix-cell matrix-strongest"
                            : "matrix-cell"
                        }
                      >
                        {n > 0 ? (
                          <button
                            type="button"
                            className={buttonVariants({ variant: "link" })}
                            aria-pressed={isOpen}
                            aria-label={`${row.label}, ${SETTING_LABELS[s]}: ${n} ${n === 1 ? "policy" : "policies"}`}
                            onClick={() =>
                              setOpen(
                                isOpen
                                  ? undefined
                                  : { channel: row.channel, setting: s },
                              )
                            }
                          >
                            {n}
                          </button>
                        ) : (
                          <span className="muted" aria-hidden="true">
                            ·
                          </span>
                        )}
                      </td>
                    );
                  })}
                  <td className="muted">
                    {blocksOn.length ? blocksOn.join(", ") : "Records only"}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {selected && open ? (
        <div className="card" style={{ marginTop: 12 }}>
          <h3 className="card-title" style={{ marginTop: 0 }}>
            {selected.label} · {SETTING_LABELS[open.setting]}
          </h3>
          <p className="tile-note" style={{ marginTop: 0 }}>
            {SETTING_HINTS[open.setting]}
          </p>
          <ul className="problem-list">
            {entries.map((entry) => {
              const policy = entry.id ? byId.get(entry.id) : undefined;
              const rung = RUNG_INFO[rungOf(entry.verdict, entry.stage)].label;
              return (
                <li key={entry.name}>
                  <strong>{entry.name}</strong>{" "}
                  <span className="muted">
                    · {rung}
                    {entry.stage === "simulate"
                      ? ` (trial of ${entry.verdict})`
                      : ""}
                    {entry.anyChannel
                      ? " · names no channel, so applies to all"
                      : ""}
                  </span>{" "}
                  {canEdit && policy ? (
                    <button
                      type="button"
                      className={buttonVariants({ variant: "outline", size: "sm" })}
                      onClick={() => onOpen(policy)}
                    >
                      Open
                    </button>
                  ) : null}
                </li>
              );
            })}
          </ul>
        </div>
      ) : null}
    </>
  );
}

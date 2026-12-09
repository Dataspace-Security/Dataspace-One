import { useEffect, useState } from "react";
import { api, ApiError } from "../lib/api";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";

type Sizes = { canary_pct: number; early_pct: number; broad_pct: number };

/**
 * Percentage rollout (0415): how much of the fleet each ring holds, as
 * cumulative percentages. A device's place is a stable hash of its id, so a
 * change moves only the devices whose boundary moved; pinned devices stay.
 */
export function RingSizesCard({ canEdit }: { canEdit: boolean }) {
  const [sizes, setSizes] = useState<Sizes>();
  const [error, setError] = useState<string>();
  const [note, setNote] = useState<string>();

  useEffect(() => {
    void api
      .ringSizes()
      .then((r) => setSizes(r.sizes))
      .catch(() => {});
  }, []);

  if (!sizes) return null;
  const field = (key: keyof Sizes, label: string) => (
    <label className="flex flex-col text-sm">
      {label}
      <input
        type="number"
        min={0.1}
        max={99.99}
        step={0.1}
        disabled={!canEdit}
        aria-label={`${label} percent`}
        className="w-24 rounded border px-2 py-1"
        value={sizes[key]}
        onChange={(e) => setSizes({ ...sizes, [key]: Number(e.target.value) })}
      />
    </label>
  );

  return (
    <section className="space-y-2 rounded-[10px] border p-4">
      <h1 className="text-base font-semibold">Ring sizes</h1>
      <p className="text-sm text-muted-foreground">
        The share of the fleet each ring reaches, counted from the start: canary
        first, then early, then broad; general is everyone else. Machines you
        pinned to a ring stay where they are.
      </p>
      {error && <Notice>{error}</Notice>}
      {note && <Notice tone="success">{note}</Notice>}
      <div className="flex flex-wrap items-end gap-3">
        {field("canary_pct", "Canary up to")}
        {field("early_pct", "Early up to")}
        {field("broad_pct", "Broad up to")}
        {canEdit && (
          <Button
            size="sm"
            onClick={() => {
              setError(undefined);
              setNote(undefined);
              void api
                .setRingSizes(sizes)
                .then((r) =>
                  setNote(`Saved. ${r.devices_moved} devices changed ring.`),
                )
                .catch((err) =>
                  setError(
                    err instanceof ApiError ? err.message : "Not saved.",
                  ),
                );
            }}
          >
            Save ring sizes
          </Button>
        )}
      </div>
    </section>
  );
}

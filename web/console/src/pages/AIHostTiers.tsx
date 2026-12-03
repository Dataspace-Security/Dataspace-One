import { useState } from "react";
import { api, ApiError } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";

type Row = { host: string; tier: "enterprise" | "consumer" };

export function AIHostTiers({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const current = useAsync(() => api.aiHostTiers(), [], { onUnauthenticated });
  const [rows, setRows] = useState<Row[] | undefined>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();
  const list = rows ?? current.data?.hosts ?? [];

  const save = async () => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      await api.saveAIHostTiers(list);
      setRows(undefined);
      setNote("Saved.");
      current.reload();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "The list was not saved.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="AI host tiers"
        description="Label a host enterprise or consumer. A consumer host adds points to an AI prompt sent there. An unlabelled host is unknown, not enterprise. This page does not read a vendor's contract."
      />
      {list.map((row, i) => (
        <div key={i} className="flex gap-2">
          <input
            className="h-9 flex-1 rounded-md border bg-transparent px-3"
            value={row.host}
            aria-label="Host"
            disabled={!canEdit}
            onChange={(e) => {
              const next = list.map((r, j) => (j === i ? { ...r, host: e.target.value } : r));
              setRows(next);
            }}
          />
          <select
            className="h-9 rounded-md border bg-transparent px-3"
            value={row.tier}
            aria-label="Tier"
            disabled={!canEdit}
            onChange={(e) => {
              const tier: Row["tier"] = e.target.value === "enterprise" ? "enterprise" : "consumer";
              const next = list.map((r, j) => (j === i ? { ...r, tier } : r));
              setRows(next);
            }}
          >
            <option value="consumer">Consumer</option>
            <option value="enterprise">Enterprise</option>
          </select>
        </div>
      ))}
      {canEdit ? (
        <div className="flex gap-2">
          <Button
            type="button"
            variant="outline"
            disabled={busy || list.length >= 40}
            onClick={() => setRows([...list, { host: "", tier: "consumer" }])}
          >
            Add host
          </Button>
          <Button type="button" disabled={busy} onClick={() => void save()}>
            Save
          </Button>
        </div>
      ) : null}
      {error ? <Notice tone="error">{error}</Notice> : null}
      {note ? <Notice tone="info">{note}</Notice> : null}
    </div>
  );
}

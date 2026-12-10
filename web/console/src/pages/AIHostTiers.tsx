import { useState } from "react";
import { api, ApiError } from "../lib/api";
import { isPendingChange } from "../lib/changeApprovals";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

type Row = { host: string; tier: "enterprise" | "consumer" };

export function AIHostTiers({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const current = useAsync(() => api.aiHostTiers(), [], { onUnauthenticated });
  const seen = useAsync(() => api.aiGovernance(), [], { onUnauthenticated });
  const keep = useAsync(() => api.aiTranscript(), [], { onUnauthenticated });
  const [rows, setRows] = useState<Row[] | undefined>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();
  const [baseURL, setBaseURL] = useState("");
  const [token, setToken] = useState("");
  const list = rows ?? current.data?.hosts ?? [];

  const save = async () => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      const out = await api.saveAIHostTiers(list);
      if (isPendingChange(out)) {
        setNote(
          out.message ?? "Waiting for a second Owner or Admin to approve.",
        );
        return;
      }
      setRows(undefined);
      setNote("Saved.");
      current.reload();
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "The list was not saved.",
      );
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
              const next = list.map((r, j) =>
                j === i ? { ...r, host: e.target.value } : r,
              );
              setRows(next);
            }}
          />
          <Select
            value={row.tier}
            disabled={!canEdit}
            onValueChange={(v) => {
              const tier: Row["tier"] =
                v === "enterprise" ? "enterprise" : "consumer";
              const next = list.map((r, j) => (j === i ? { ...r, tier } : r));
              setRows(next);
            }}
          >
            <SelectTrigger aria-label="Tier" disabled={!canEdit}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="consumer">Consumer</SelectItem>
              <SelectItem value="enterprise">Enterprise</SelectItem>
            </SelectContent>
          </Select>
        </div>
      ))}
      {canEdit ? (
        <div className="space-y-2">
          <p className="text-sm text-muted-foreground">
            Read tiers from a host at /v1/ai-host-tiers. The token is used for
            this request only and is held encrypted if approval is required.
            This is not a vendor admin API. An empty read is refused, so it
            cannot clear the labels.
          </p>
          <input
            className="h-9 w-full rounded-md border bg-transparent px-3"
            placeholder="https://tiers.example"
            value={baseURL}
            aria-label="Tier source"
            onChange={(e) => setBaseURL(e.target.value)}
          />
          <input
            className="h-9 w-full rounded-md border bg-transparent px-3"
            type="password"
            autoComplete="off"
            placeholder="Read token"
            aria-label="Read token"
            value={token}
            onChange={(e) => setToken(e.target.value)}
          />
          <Button
            type="button"
            variant="outline"
            disabled={busy || !baseURL.trim() || !token.trim()}
            onClick={() => {
              setBusy(true);
              setError(undefined);
              setNote(undefined);
              void api
                .readAIHostTiers({
                  base_url: baseURL.trim(),
                  token: token.trim(),
                })
                .then((out) => {
                  setToken("");
                  if (isPendingChange(out)) {
                    setNote(
                      out.message ??
                        "Waiting for a second Owner or Admin to approve.",
                    );
                    return;
                  }
                  setRows(undefined);
                  setNote(`Read ${out.read} hosts.`);
                  current.reload();
                })
                .catch((err: unknown) => {
                  setError(
                    err instanceof ApiError ? err.message : "The read failed.",
                  );
                })
                .finally(() => setBusy(false));
            }}
          >
            Read tiers
          </Button>
        </div>
      ) : null}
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
      {canEdit ? (
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={keep.data?.enabled ?? false}
            disabled={busy}
            onChange={(e) => {
              setBusy(true);
              setError(undefined);
              void api
                .saveAITranscript(e.target.checked)
                .then(() => {
                  setNote(
                    e.target.checked
                      ? "Prompt text will be kept after the next policy publish."
                      : "Prompt text will stop being kept after the next policy publish.",
                  );
                  keep.reload();
                })
                .catch((err: unknown) => {
                  setError(
                    err instanceof ApiError
                      ? err.message
                      : "The setting was not saved.",
                  );
                })
                .finally(() => setBusy(false));
            }}
          />
          Keep the text of AI prompts and responses. People who can view
          evidence can read it. Text over 4 KB is not kept.
        </label>
      ) : null}
      <div className="space-y-2">
        <h2 className="text-sm font-medium">Hosts already seen</h2>
        <p className="text-sm text-muted-foreground">
          Destinations named on an AI prompt or response this workspace already
          recorded. A host the agent never saw is not listed.
        </p>
        {seen.error && !seen.data ? (
          <p className="text-sm text-muted-foreground">{seen.error}</p>
        ) : seen.loading && !seen.data ? (
          <p className="text-sm text-muted-foreground">Loading hosts…</p>
        ) : (seen.data?.hosts ?? []).length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No AI host has been recorded yet.
          </p>
        ) : (
          <ul className="text-sm">
            {(seen.data?.hosts ?? []).map((row) => (
              <li key={row.host}>
                {row.host} · {row.prompts}
                {row.tier ? ` · ${row.tier}` : " · tier unknown"}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

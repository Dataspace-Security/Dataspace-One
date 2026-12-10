import { useState } from "react";
import { api, ApiError } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";

export function MCPProcesses({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const current = useAsync(() => api.mcpProcesses(), [], { onUnauthenticated });
  const [names, setNames] = useState<string[] | undefined>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();
  const list = names ?? current.data?.names ?? [];

  const save = async () => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      await api.saveMCPProcesses(
        list.map((n) => n.trim()).filter((n) => n !== ""),
      );
      setNames(undefined);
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
        title="MCP processes"
        description="Name the process file of an MCP server. An event whose process matches adds points. The tool-call arguments are not read."
      />
      {list.map((name, i) => (
        <input
          key={i}
          className="h-9 w-full rounded-md border bg-transparent px-3"
          value={name}
          aria-label="Process name"
          disabled={!canEdit}
          onChange={(e) =>
            setNames(list.map((n, j) => (j === i ? e.target.value : n)))
          }
        />
      ))}
      {canEdit ? (
        <div className="flex gap-2">
          <Button
            type="button"
            variant="outline"
            disabled={busy || list.length >= 40}
            onClick={() => setNames([...list, ""])}
          >
            Add process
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

import { useState } from "react";
import { api, ApiError } from "../lib/api";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";

export function ScreenSample({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<
    | {
        label: string;
        counts: Record<string, number>;
        match_count: number;
        truncated: boolean;
      }
    | undefined
  >();

  const run = async () => {
    setBusy(true);
    setError(undefined);
    setResult(undefined);
    try {
      setResult(await api.screenSample(text));
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) onUnauthenticated();
      setError(
        err instanceof ApiError ? err.message : "The sample was not screened.",
      );
    } finally {
      setBusy(false);
    }
  };

  const counts = Object.entries(result?.counts ?? {}).filter(([, n]) => n > 0);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Screen a sample"
        description="Runs the detectors on text you paste. The sample is not stored and is not sent to a training job. A dataset you do not paste here is not screened."
      />
      <textarea
        className="min-h-40 w-full rounded-md border bg-transparent p-3 text-sm"
        value={text}
        disabled={!canEdit || busy}
        aria-label="Sample text"
        onChange={(e) => setText(e.target.value)}
      />
      {canEdit ? (
        <Button
          type="button"
          disabled={busy || text.trim() === ""}
          onClick={() => void run()}
        >
          Screen
        </Button>
      ) : null}
      {error ? <Notice tone="error">{error}</Notice> : null}
      {result ? (
        <div className="text-sm">
          <p>Label: {result.label}</p>
          <p>
            {result.match_count} match{result.match_count === 1 ? "" : "es"}
            {result.truncated
              ? ". The sample was cut at the inspection cap."
              : "."}
          </p>
          {counts.length > 0 ? (
            <ul>
              {counts.map(([name, n]) => (
                <li key={name}>
                  {name}: {n}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

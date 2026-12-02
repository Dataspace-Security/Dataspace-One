import { RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { InfoTooltip } from "./InfoTooltip";

/**
 * The per-block error state (FUNCTIONAL "States"): "Couldn't load X" plus a
 * sky Retry. A stale-data banner when a poll fails after data exists is
 * the caller's job (keep the data, show a notice); this replaces the block
 * only when there is none.
 */
export function ErrorState({
  what,
  onRetry,
  retrying = false,
  hint,
}: {
  /** What the block is, for the honest copy: "incidents", "patches"… */
  what: string;
  onRetry: () => void;
  retrying?: boolean;
  hint?: string;
}) {
  return (
    <div
      data-slot="error-state"
      role="alert"
      aria-label={`Couldn't load ${what}`}
      className="flex flex-col items-center gap-3 px-6 py-10 text-center"
    >
      <p className="text-sm font-medium text-foreground">
        Couldn't load {what}
      </p>
      {hint ? (
        <p className="max-w-md text-[13px] text-foreground-secondary">{hint}</p>
      ) : null}
      <InfoTooltip
        text={`Asks the server for ${what} again; nothing else changes.`}
      >
        <Button
          intent="refresh"
          size="sm"
          onClick={onRetry}
          disabled={retrying}
        >
          <RefreshCw
            aria-hidden="true"
            className={retrying ? "animate-spin" : undefined}
          />
          {retrying ? "Retrying…" : "Retry"}
        </Button>
      </InfoTooltip>
    </div>
  );
}

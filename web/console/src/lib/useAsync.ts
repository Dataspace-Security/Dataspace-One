import { useCallback, useEffect, useState } from "react";
import { ApiError } from "./api";

export interface AsyncState<T> {
  data: T | undefined;
  error: string | undefined;
  loading: boolean;
  reload: () => void;
}

/**
 * Loads data and keeps it fresh.
 *
 * Two behaviours worth naming. A 401 is re-thrown to `onUnauthenticated` rather
 * than rendered as an error, because a session that expired mid-shift should
 * send the analyst to sign in, not show them "401" on every panel. And the
 * refresh interval keeps polling only while the tab is visible: a console left
 * open on a wall display should not keep a database busy all weekend.
 */
export function useAsync<T>(
  load: () => Promise<T>,
  deps: unknown[],
  options: { refreshMs?: number; onUnauthenticated?: () => void } = {},
): AsyncState<T> {
  const [data, setData] = useState<T | undefined>(undefined);
  const [error, setError] = useState<string | undefined>(undefined);
  const [loading, setLoading] = useState(true);
  const [nonce, setNonce] = useState(0);

  const { refreshMs, onUnauthenticated } = options;

  const reload = useCallback(() => setNonce((n) => n + 1), []);

  useEffect(() => {
    let cancelled = false;

    const run = async () => {
      try {
        const result = await load();
        if (cancelled) return;
        setData(result);
        setError(undefined);
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError && err.isUnauthenticated) {
          onUnauthenticated?.();
          return;
        }
        setError(err instanceof Error ? err.message : "Something went wrong");
      } finally {
        if (!cancelled) setLoading(false);
      }
    };

    void run();

    if (!refreshMs) {
      return () => {
        cancelled = true;
      };
    }

    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void run();
    }, refreshMs);

    return () => {
      cancelled = true;
      clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, nonce, refreshMs]);

  return { data, error, loading, reload };
}

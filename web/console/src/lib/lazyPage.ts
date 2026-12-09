import { lazy, type ComponentType } from "react";

/**
 * A page loaded on first visit rather than in the console's entry script.
 *
 * Every page used to be imported up front, so the one script every visit
 * downloads carried all of them: about 4 MB, 1.1 MB compressed, before the
 * sign-in page could draw. Each page is now its own chunk, fetched when its
 * route is first opened.
 *
 * `name` picks the named export, since the pages export by name.
 *
 * A deploy replaces the chunks, so a tab left open across one asks for a
 * file that no longer exists. That failure reloads the page once, which
 * fetches the new entry script and its chunks. The flag in sessionStorage
 * stops a chunk that is genuinely missing from reloading forever: the second
 * failure is thrown to the route's error screen instead.
 */
export function lazyPage<M, K extends keyof M>(
  load: () => Promise<M>,
  name: K,
): M[K] {
  return lazy(async () => {
    try {
      const mod = await load();
      sessionStorage.removeItem(RELOADED_KEY);
      return { default: mod[name] as ComponentType<unknown> };
    } catch (err) {
      if (isChunkLoadError(err) && !alreadyReloaded()) {
        sessionStorage.setItem(RELOADED_KEY, "1");
        window.location.reload();
        // Never settles: the reload replaces this document.
        return new Promise<never>(() => {});
      }
      throw err;
    }
  }) as unknown as M[K];
}

export const RELOADED_KEY = "dssone.chunk-reload";

function alreadyReloaded(): boolean {
  try {
    return sessionStorage.getItem(RELOADED_KEY) === "1";
  } catch {
    // Storage refused (private mode, policy): never risk a reload loop.
    return true;
  }
}

/** A dynamic import that failed to fetch its file, as each browser words it. */
export function isChunkLoadError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /Failed to fetch dynamically imported module|Importing a module script failed|error loading dynamically imported module|Loading chunk .* failed/i.test(
    msg,
  );
}

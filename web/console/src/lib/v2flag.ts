/**
 * The v2 release-model screens are behind one flag (plan item 24): tried in
 * one workspace first, then made the default. It is read from, in order,
 * the `?v2=` query parameter (which also remembers the choice), then
 * localStorage. Off unless set, so every existing screen is unchanged.
 */
const KEY = "dssone.v2";

export function v2Enabled(
  search: string = globalThis.location?.search ?? "",
  storage: Pick<Storage, "getItem" | "setItem"> | undefined = safeStorage(),
): boolean {
  const q = new URLSearchParams(search).get("v2");
  if (q === "1" || q === "on" || q === "true") {
    storage?.setItem(KEY, "1");
    return true;
  }
  if (q === "0" || q === "off" || q === "false") {
    storage?.setItem(KEY, "0");
    return false;
  }
  return storage?.getItem(KEY) === "1";
}

function safeStorage(): Storage | undefined {
  try {
    return globalThis.localStorage;
  } catch {
    return undefined;
  }
}

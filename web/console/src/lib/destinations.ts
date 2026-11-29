import { request } from "./api";

/** One named destination group (GET /api/v1/destination-groups). */
export interface DestinationGroup {
  slug: string;
  name: string;
  domains: string[];
  kind?: string;
  account_kind: "personal" | "corporate" | "mixed";
  created_at: string;
  updated_at: string;
}

export interface DestinationGroupInput {
  slug: string;
  name: string;
  domains: string[];
  kind: string;
  account_kind: string;
}

/** The URL tester's answer: which groups would catch this URL, and by which
 *  pattern -- the endpoint's own host matcher, run on the server. */
export interface DestinationTest {
  url: string;
  host: string;
  groups: {
    slug: string;
    name: string;
    matched: boolean;
    by_pattern?: string[];
  }[];
}

/** A saved list as the PUT takes it back. */
export function groupInput(g: DestinationGroup): DestinationGroupInput {
  return {
    slug: g.slug,
    name: g.name,
    domains: g.domains,
    kind: g.kind ?? "",
    account_kind: g.account_kind,
  };
}

/**
 * Moves one host from a list to another with the two whole-list PUTs the API
 * has, in the order that can never lose the host: it is added to the new
 * list first, and taken out of the old one only once that has saved. A
 * failure says which half did not happen -- after a failed add nothing has
 * changed; after a failed removal the host is in both lists until it is
 * removed by hand -- so the page can say so.
 */
export async function moveHost(
  from: DestinationGroup,
  to: DestinationGroup,
  host: string,
  put: (g: DestinationGroupInput) => Promise<unknown> = (g) =>
    destinationsApi.put(g),
): Promise<void> {
  const reason = (err: unknown) =>
    err instanceof Error ? err.message : "the server refused";
  if (!to.domains.includes(host)) {
    try {
      await put({ ...groupInput(to), domains: [...to.domains, host] });
    } catch (err) {
      throw new Error(
        `Could not add ${host} to "${to.name}": ${reason(err)}. Nothing was changed; it is still in "${from.name}".`,
      );
    }
  }
  try {
    await put({
      ...groupInput(from),
      domains: from.domains.filter((d) => d !== host),
    });
  } catch (err) {
    throw new Error(
      `${host} was added to "${to.name}" but could not be taken out of "${from.name}": ${reason(err)}. It is in both lists now; remove it from "${from.name}" to finish the move.`,
    );
  }
}

export const destinationsApi = {
  list: () =>
    request<{ groups: DestinationGroup[] | null }>(
      "/api/v1/destination-groups",
    ).then((r) => r.groups ?? []),
  put: (g: DestinationGroupInput) =>
    request<{ group: DestinationGroup }>("/api/v1/destination-groups", {
      method: "PUT",
      body: JSON.stringify(g),
    }),
  remove: (slug: string) =>
    request<{ deleted: string }>(
      `/api/v1/destination-groups/${encodeURIComponent(slug)}`,
      { method: "DELETE" },
    ),
  test: (url: string) =>
    request<DestinationTest>(
      `/api/v1/destination-groups/test?url=${encodeURIComponent(url)}`,
    ),
};

/** The kinds a group may be tagged with (policy.DestinationKinds), "" for
 *  "host patterns only". */
export const DESTINATION_KINDS: readonly { value: string; label: string }[] = [
  { value: "", label: "Any (match by host only)" },
  { value: "external", label: "Sanctioned cloud service" },
  { value: "personal", label: "Personal mailbox or drive" },
  { value: "share", label: "Network share" },
  { value: "removable", label: "Removable media" },
  { value: "printer", label: "Printer" },
  { value: "internal", label: "Internal" },
];

/** Starter groups an empty workspace is offered, each one click to add. */
export const SUGGESTED_GROUPS: readonly DestinationGroupInput[] = [
  {
    slug: "genai-services",
    name: "GenAI services",
    domains: [
      "chatgpt.com",
      "*.openai.com",
      "gemini.google.com",
      "claude.ai",
      "copilot.microsoft.com",
      "*.perplexity.ai",
      "chat.deepseek.com",
    ],
    kind: "external",
    account_kind: "mixed",
  },
  {
    // Host-only on purpose: a kind tag beside a host list *narrows* the match
    // to destinations that report that kind, and no web destination reports
    // kind "personal" yet (personal vs corporate account detection ships in
    // N2; until then "personal" only exists as an account_kind note). With a
    // kind, this group would match nothing and "block PAN to personal
    // webmail" would silently never fire.
    slug: "personal-webmail",
    name: "Personal webmail",
    domains: [
      "mail.google.com",
      "outlook.live.com",
      "mail.yahoo.com",
      "*.rediffmail.com",
    ],
    kind: "",
    account_kind: "personal",
  },
  {
    slug: "file-sharing",
    name: "File sharing and transfer",
    domains: [
      "*.wetransfer.com",
      "*.dropbox.com",
      "drive.google.com",
      "*.mega.nz",
      "*.box.com",
    ],
    kind: "external",
    account_kind: "mixed",
  },
];

/**
 * Every destination group a policy document names, walked through the
 * condition tree (all / any / not / destination.groups). The destinations
 * page's "used by" badges and its delete warnings read the policies' own
 * documents, so a badge never invents a policy it has not seen.
 */
export function collectDestinationGroups(document: unknown): string[] {
  const out = new Set<string>();
  const walk = (cond: unknown): void => {
    if (!cond || typeof cond !== "object" || Array.isArray(cond)) return;
    const c = cond as Record<string, unknown>;
    const dest = c.destination;
    if (
      dest &&
      typeof dest === "object" &&
      !Array.isArray(dest) &&
      Array.isArray((dest as Record<string, unknown>).groups)
    )
      for (const g of (dest as { groups: unknown[] }).groups)
        if (typeof g === "string") out.add(g);
    for (const key of ["all", "any"])
      for (const child of Array.isArray(c[key]) ? c[key] : []) walk(child);
    if (c.not !== undefined) walk(c.not);
  };
  walk(document);
  return [...out];
}

/**
 * Domains as typed in a textarea: one per line or comma separated, trimmed,
 * lower-cased, with any scheme or path a person pasted stripped off, and
 * duplicates dropped in order.
 */
export function parseDomains(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[\s,]+/)) {
    let d = raw.trim().toLowerCase();
    if (!d) continue;
    d = d.replace(/^[a-z]+:\/\//, "").replace(/[/?#].*$/, "");
    d = d.replace(/:\d+$/, "").replace(/\.$/, "");
    if (d && !out.includes(d)) out.push(d);
  }
  return out;
}

/** A slug from a display name: "Personal webmail" -> "personal-webmail". */
export function slugFor(name: string): string {
  const s = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 63);
  return /^[a-z]/.test(s) ? s : s ? `g-${s}`.slice(0, 63) : "";
}

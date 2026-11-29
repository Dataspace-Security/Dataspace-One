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
  /** The saved list's updated_at as it was read: the edit's precondition.
   *  Absent on a new list, which is created, never replaced. */
  expected_updated_at?: string;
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

/** A saved list as the edit PUT takes it back, carrying the updated_at it
 *  was read at so a change someone made since is refused, not overwritten. */
export function groupInput(g: DestinationGroup): DestinationGroupInput {
  return {
    slug: g.slug,
    name: g.name,
    domains: g.domains,
    kind: g.kind ?? "",
    account_kind: g.account_kind,
    expected_updated_at: g.updated_at,
  };
}

/** The saved list a new list's name or slug would collide with, if any:
 *  the same slug, or the same name ignoring case. The server refuses such a
 *  create with a 409; the console says so before it is sent. */
export function existingList(
  groups: readonly DestinationGroup[],
  name: string,
  slug: string,
): DestinationGroup | undefined {
  const n = name.trim().toLowerCase();
  return groups.find(
    (g) =>
      (slug !== "" && g.slug === slug) ||
      (n !== "" && g.name.trim().toLowerCase() === n),
  );
}

/** The words a duplicate-name refusal uses, on the client and the server. */
export function listExistsMessage(name: string): string {
  return `A list named "${name}" already exists; open it instead.`;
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
    destinationsApi.update(g),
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
  /** Creates a new list; a slug or name in use is a 409, never a replace. */
  create: (g: DestinationGroupInput) => {
    const { expected_updated_at: _ignored, ...body } = g;
    return request<{ group: DestinationGroup }>("/api/v1/destination-groups", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },
  /** Replaces a saved list; a 409 when it changed after it was read. */
  update: (g: DestinationGroupInput) =>
    request<{ group: DestinationGroup }>(
      `/api/v1/destination-groups/${encodeURIComponent(g.slug)}`,
      { method: "PUT", body: JSON.stringify(g) },
    ),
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

const LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_RE =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

/** Whether an entry looks like an IPv6 literal: hex groups and colons, at
 *  least two colons. The server parses it exactly. */
function looksIPv6(d: string): boolean {
  return /^\[?[0-9a-f:.]+\]?$/.test(d) && (d.match(/:/g)?.length ?? 0) >= 2;
}

/**
 * Normalises one host entry the way a person pastes it -- a scheme, a path,
 * a port or a trailing dot are stripped -- without splitting it on spaces.
 */
export function normaliseHost(raw: string): string {
  let d = raw.trim().toLowerCase();
  if (!d) return "";
  // An address range is kept whole so it is refused as a range, not cut
  // down to its first address by the path stripping below.
  if (/^\[?[0-9a-f:.]+\]?\/\d{1,3}$/.test(d)) return d;
  d = d.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  if (!looksIPv6(d)) d = d.replace(/[/?#].*$/, "").replace(/:\d+$/, "");
  else d = d.replace(/^\[|\]$/g, "");
  return d.replace(/\.$/, "");
}

/**
 * What is wrong with one host pattern, or undefined when devices can match
 * it: an exact host name with a dot, a "*." wildcard over a domain, or an
 * exact IP address. It mirrors the server's check (destination_groups.go
 * destinationHostPattern), so the form says it before the save is sent.
 */
export function hostPatternError(host: string): string | undefined {
  const d = host;
  if (!d) return "A host is empty.";
  if (d.length > 253)
    return `"${d.slice(0, 57)}..." is longer than a host name can be.`;
  if (/\s/.test(d)) return `"${d}" has a space in it; enter one host per line.`;
  if (d.includes("/")) {
    return /^[0-9a-f:.]+\/\d{1,3}$/.test(d)
      ? `"${d}" is an address range; ranges are not matched, so list each address.`
      : `"${d}" is not a host name; enter just the host, such as files.example.com.`;
  }
  if (IPV4_RE.test(d) || looksIPv6(d)) return undefined;
  if (/[^\x00-\x7f]/.test(d))
    return `"${d}" has non-ASCII letters; enter its xn-- (punycode) form.`;
  const wildcard = d.startsWith("*.");
  const labels = (wildcard ? d.slice(2) : d).split(".");
  if (labels.length < 2)
    return wildcard
      ? `"${d}" would cover a whole top-level domain; name a domain such as *.example.com.`
      : `"${d}" is not a full host name; use a name with a dot, such as files.example.com.`;
  if (!labels.every((l) => LABEL_RE.test(l)))
    return `"${d}" is not a valid host name: use letters, digits, hyphens and dots, or *.example.com for every subdomain.`;
  if (/^\d+$/.test(labels[labels.length - 1] ?? ""))
    return `"${d}" is neither a host name nor an IP address.`;
  return undefined;
}

/** A host list as typed: the hosts devices can match, in order and without
 *  repeats, and each entry that is not one with the reason. */
export interface ParsedHosts {
  hosts: string[];
  invalid: { entry: string; reason: string }[];
}

/**
 * Hosts as typed in a textarea: one per line or comma separated, trimmed,
 * lower-cased, with any scheme or path a person pasted stripped off, and
 * duplicates dropped in order. A line is never split on its spaces: "not a
 * host!!" is one entry that is not a host, not three hosts.
 */
export function parseHostList(text: string): ParsedHosts {
  const out: ParsedHosts = { hosts: [], invalid: [] };
  for (const raw of text.split(/[\n\r,]+/)) {
    const entry = raw.trim();
    if (!entry) continue;
    const d = normaliseHost(entry);
    const reason = hostPatternError(d);
    if (reason) out.invalid.push({ entry, reason });
    else if (!out.hosts.includes(d)) out.hosts.push(d);
  }
  return out;
}

/** The valid hosts of a typed list (parseHostList without the refusals). */
export function parseDomains(text: string): string[] {
  return parseHostList(text).hosts;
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

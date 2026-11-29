import { describe, expect, it, vi } from "vitest";
import {
  SUGGESTED_GROUPS,
  existingList,
  hostPatternError,
  moveHost,
  parseDomains,
  parseHostList,
  slugFor,
  type DestinationGroup,
  type DestinationGroupInput,
} from "./destinations";

describe("parseDomains", () => {
  it("accepts lines, commas, pasted URLs and wildcards", () => {
    expect(
      parseDomains(
        "https://Mail.Google.com/mail/u/0\n*.dropbox.com, wetransfer.com:443\n\nwetransfer.com",
      ),
    ).toEqual(["mail.google.com", "*.dropbox.com", "wetransfer.com"]);
  });
  it("is empty for blank input", () => {
    expect(parseDomains("  \n , ")).toEqual([]);
  });
});

describe("parseHostList", () => {
  it("keeps a phrase as one refused entry instead of three hosts", () => {
    expect(parseHostList("not a host!!")).toEqual({
      hosts: [],
      invalid: [
        {
          entry: "not a host!!",
          reason: '"not a host!!" has a space in it; enter one host per line.',
        },
      ],
    });
  });
  it("accepts host names, wildcards and IP addresses, and names each bad entry", () => {
    const r = parseHostList(
      "files.example.com\n*.openai.com\n10.1.2.3\n[2001:db8::1]\na\n*.com\n10.0.0.0/8\nhost!!.example.com\n1.2.3",
    );
    expect(r.hosts).toEqual([
      "files.example.com",
      "*.openai.com",
      "10.1.2.3",
      "2001:db8::1",
    ]);
    expect(r.invalid.map((x) => x.entry)).toEqual([
      "a",
      "*.com",
      "10.0.0.0/8",
      "host!!.example.com",
      "1.2.3",
    ]);
    expect(hostPatternError("10.0.0.0/8")).toMatch(/address range/);
    expect(hostPatternError("intranet")).toMatch(/not a full host name/);
  });
});

describe("existingList", () => {
  const saved = [
    {
      slug: "personal-webmail",
      name: "Personal webmail",
      domains: [],
      account_kind: "personal" as const,
      created_at: "",
      updated_at: "",
    },
  ];
  it("finds a saved list by slug or by name, ignoring case", () => {
    expect(existingList(saved, "Other", "personal-webmail")?.slug).toBe(
      "personal-webmail",
    );
    expect(existingList(saved, " PERSONAL webmail ", "x")?.slug).toBe(
      "personal-webmail",
    );
    expect(existingList(saved, "Other", "other")).toBeUndefined();
    expect(existingList(saved, "", "")).toBeUndefined();
  });
});

describe("slugFor", () => {
  it("makes a slug the server accepts", () => {
    expect(slugFor("Personal webmail")).toBe("personal-webmail");
    expect(slugFor("2024 vendors")).toBe("g-2024-vendors");
    expect(slugFor("  ")).toBe("");
  });
  it("keeps the suggested groups valid", () => {
    for (const g of SUGGESTED_GROUPS) {
      expect(g.slug).toMatch(/^[a-z][a-z0-9_-]{1,62}$/);
      expect(parseDomains(g.domains.join("\n"))).toEqual(g.domains);
    }
  });
});

describe("moveHost", () => {
  const g = (slug: string, domains: string[]): DestinationGroup => ({
    slug,
    name: slug.toUpperCase(),
    domains,
    kind: "",
    account_kind: "mixed",
    created_at: "",
    updated_at: "",
  });
  const from = g("a", ["x.com", "y.com"]);
  const to = g("b", ["z.com"]);

  it("adds to the new list first, then takes the host out of the old one", async () => {
    const put = vi.fn<(g: DestinationGroupInput) => Promise<unknown>>(() =>
      Promise.resolve({}),
    );
    await moveHost(from, to, "y.com", put);
    expect(put.mock.calls.map(([i]) => [i.slug, i.domains])).toEqual([
      ["b", ["z.com", "y.com"]],
      ["a", ["x.com"]],
    ]);
  });

  it("changes nothing, and says so, when the add fails", async () => {
    const put = vi.fn(() => Promise.reject(new Error("forbidden")));
    await expect(moveHost(from, to, "y.com", put)).rejects.toThrow(
      'Could not add y.com to "B": forbidden. Nothing was changed; it is still in "A".',
    );
    expect(put).toHaveBeenCalledTimes(1);
  });

  it("says the host is in both lists when only the removal fails", async () => {
    const put = vi
      .fn()
      .mockResolvedValueOnce({})
      .mockRejectedValueOnce(new Error("conflict"));
    await expect(moveHost(from, to, "y.com", put)).rejects.toThrow(
      /added to "B" but could not be taken out of "A": conflict\. It is in both lists now/,
    );
  });

  it("only takes it out when the new list already has it", async () => {
    const put = vi.fn(() => Promise.resolve({}));
    await moveHost(from, g("b", ["y.com"]), "y.com", put);
    expect(put).toHaveBeenCalledTimes(1);
    expect(put.mock.calls[0]).toEqual([
      expect.objectContaining({ slug: "a", domains: ["x.com"] }),
    ]);
  });
});

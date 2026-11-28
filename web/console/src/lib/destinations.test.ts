import { describe, expect, it, vi } from "vitest";
import {
  SUGGESTED_GROUPS,
  moveHost,
  parseDomains,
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
    const put = vi.fn<(g: DestinationGroupInput) => Promise<unknown>>(
      () => Promise.resolve({}),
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

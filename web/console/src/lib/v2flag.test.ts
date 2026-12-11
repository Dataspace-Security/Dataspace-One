import { beforeEach, describe, expect, it } from "vitest";
import { v2Enabled } from "./v2flag";

const mem = () => {
  const m = new Map<string, string>();
  return {
    getItem: (k: string) => m.get(k) ?? null,
    setItem: (k: string, v: string) => void m.set(k, v),
  };
};

describe("v2Enabled", () => {
  let s: ReturnType<typeof mem>;
  beforeEach(() => (s = mem()));

  it("is on by default", () => {
    expect(v2Enabled("", s)).toBe(true);
  });
  it("turns off from the query and remembers it", () => {
    expect(v2Enabled("?v2=0", s)).toBe(false);
    expect(v2Enabled("", s)).toBe(false);
  });
  it("turns back on from the query and remembers it", () => {
    v2Enabled("?v2=0", s);
    expect(v2Enabled("?v2=1", s)).toBe(true);
    expect(v2Enabled("", s)).toBe(true);
  });
});

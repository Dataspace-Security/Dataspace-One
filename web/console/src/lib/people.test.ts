import { describe, expect, it } from "vitest";
import { displayUser, PSEUDONYM_HINT, userContext } from "./people";

describe("displayUser", () => {
  it("shows a recorded user, shortened from the left, with the full one as the title", () => {
    const d = displayUser("CORP\\a.sharma@alpha-bank.example.co.in", {
      max: 20,
    });
    expect(d.text.startsWith("…")).toBe(true);
    expect(d.text.length).toBe(20);
    expect(d.title).toBe("CORP\\a.sharma@alpha-bank.example.co.in");
    expect(d.pseudonymous).toBe(false);
    expect(d.known).toBe(true);
  });

  it("shows a pseudonym as it is and says what it means", () => {
    const d = displayUser("User 7F3A2C", { pseudonymous: true, max: 4 });
    expect(d.text).toBe("User 7F3A2C");
    expect(d.title).toBe(PSEUDONYM_HINT);
    expect(d.pseudonymous).toBe(true);
  });

  it("says when no user was reported", () => {
    for (const ref of [undefined, null, "", "   "]) {
      const d = displayUser(ref, { pseudonymous: true });
      expect(d.text).toBe("Unknown user");
      expect(d.known).toBe(false);
      expect(d.pseudonymous).toBe(false);
    }
  });

  it("reads the server's flag off a record", () => {
    expect(userContext({ user_pseudonymous: true }).pseudonymous).toBe(true);
    expect(userContext({}).pseudonymous).toBe(false);
    expect(userContext(undefined, 32)).toEqual({
      pseudonymous: false,
      max: 32,
    });
  });
});

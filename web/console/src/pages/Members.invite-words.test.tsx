import { describe, expect, it } from "vitest";
import { inviteSignInWords } from "./Members";

// Govern/Admin live test (low): the invite said "They can sign in with a
// code emailed to them" on a deployment that sends no email.
describe("inviteSignInWords", () => {
  it("promises an emailed code only where the deployment can send one", () => {
    expect(inviteSignInWords(true, false)).toBe(
      "They can sign in with a code emailed to them.",
    );
    expect(inviteSignInWords(true, true)).toBe(
      "They can sign in with a code emailed to them, or through your identity provider.",
    );
    expect(inviteSignInWords(false, true)).toBe(
      "They can sign in through your identity provider.",
    );
    expect(inviteSignInWords(false, false)).toMatch(/does not send email/);
    expect(inviteSignInWords(undefined, false)).not.toMatch(/emailed/);
  });
});

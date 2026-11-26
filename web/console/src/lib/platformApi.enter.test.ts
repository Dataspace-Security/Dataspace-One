import { describe, expect, it } from "vitest";
import { ApiError } from "./api";
import { enterError, SUPPORT_NOT_GRANTED } from "./platformApi";

// The operator console says why an entry was refused when the workspace has
// not granted support access, rather than a generic failure.
describe("entering a workspace", () => {
  it("says the workspace hasn't granted support access", () => {
    const refused = new ApiError(
      403,
      "forbidden",
      "support_access_not_granted",
    );
    expect(enterError(refused)).toBe(SUPPORT_NOT_GRANTED);
    expect(SUPPORT_NOT_GRANTED).toBe(
      "This workspace hasn't granted support access.",
    );
  });

  it("passes any other failure through", () => {
    expect(enterError(new ApiError(409, "support turned off"))).toBe(
      "support turned off",
    );
    expect(enterError("??")).toBe("Could not enter it");
  });
});

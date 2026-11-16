// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { LoadError } from "./ui";

afterEach(cleanup);

describe("LoadError", () => {
  it("says what failed and offers a retry", () => {
    const retry = vi.fn();
    render(<LoadError message="Can't reach the server." onRetry={retry} />);
    expect(screen.getByRole("alert").textContent).toContain(
      "Can't reach the server.",
    );
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(retry).toHaveBeenCalledTimes(1);
  });

  it("says the rows below are from the last good load when there are some", () => {
    render(<LoadError message="Failed." onRetry={() => {}} stale />);
    expect(screen.getByRole("alert").textContent).toContain(
      "last successful load",
    );
  });
});

// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { CodeBlock } from "./code-block";

afterEach(cleanup);

describe("CodeBlock copy failure", () => {
  it("shows why the command could not be made, not just that copying failed", async () => {
    const writeText = vi.fn();
    Object.assign(navigator, { clipboard: { writeText } });
    render(
      <CodeBlock
        code="irm https://example/install.ps1 | iex"
        label="install command"
        onCopy={() =>
          Promise.reject(
            new Error(
              "Enrollment is paused while the account is waiting for a plan.",
            ),
          )
        }
      />,
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Copy install command" }),
    );
    await screen.findByText(
      "Not copied: Enrollment is paused while the account is waiting for a plan.",
    );
    expect(writeText).not.toHaveBeenCalled();
  });
});

// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { COPIED_MS, CodeBlock } from "./code-block";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

function stubClipboard() {
  const writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText },
    configurable: true,
  });
  return writeText;
}

describe("CodeBlock", () => {
  it("copies the code and says Copied for two seconds", async () => {
    vi.useFakeTimers();
    const writeText = stubClipboard();
    render(<CodeBlock code="irm https://example.test/i | iex" />);
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Copy Command" }));
    });
    expect(writeText).toHaveBeenCalledWith("irm https://example.test/i | iex");
    expect(screen.getByText("Copied")).toBeTruthy();
    act(() => {
      vi.advanceTimersByTime(COPIED_MS);
    });
    expect(screen.queryByText("Copied")).toBeNull();
  });

  it("copies what onCopy returns, so the code can be minted on copy", async () => {
    const writeText = stubClipboard();
    const onCopy = vi.fn().mockResolvedValue("dsone1.minted");
    render(<CodeBlock code="dsone1.placeholder" onCopy={onCopy} />);
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Copy Command" }));
    });
    expect(onCopy).toHaveBeenCalledTimes(1);
    expect(writeText).toHaveBeenCalledWith("dsone1.minted");
  });

  it("expands from one line to the whole command", () => {
    render(<CodeBlock code="a very long command" />);
    const toggle = screen.getByRole("button", { name: "Show all of Command" });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(toggle);
    expect(
      screen
        .getByRole("button", { name: "Collapse Command" })
        .getAttribute("aria-expanded"),
    ).toBe("true");
  });
});

describe("CodeBlock, copy refused", () => {
  it("disables copy and says why, without running onCopy", async () => {
    // Radix positions the tooltip with a ResizeObserver jsdom lacks.
    vi.stubGlobal(
      "ResizeObserver",
      class {
        observe() {}
        unobserve() {}
        disconnect() {}
      },
    );
    const onCopy = vi.fn();
    render(
      <CodeBlock
        code="dsone1.…"
        onCopy={onCopy}
        disabledReason="Ask an admin to create an enrolment code"
      />,
    );
    const copy = screen.getByRole("button", { name: "Copy Command" });
    expect((copy as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(copy);
    expect(onCopy).not.toHaveBeenCalled();
    await act(async () => {
      fireEvent.focus(copy.parentElement!);
    });
    expect(
      (await screen.findAllByText("Ask an admin to create an enrolment code"))
        .length,
    ).toBeGreaterThan(0);
    vi.unstubAllGlobals();
  });
});

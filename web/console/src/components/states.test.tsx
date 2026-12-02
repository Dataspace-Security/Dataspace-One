// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { EmptyState } from "./EmptyState";
import { ErrorState } from "./ErrorState";
import { BlockSkeleton } from "./BlockSkeleton";

beforeEach(() => {
  // ErrorState's Retry tooltip (Radix) measures with a ResizeObserver
  // jsdom doesn't have.
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("EmptyState", () => {
  it("the explanation and the next step, with an optional action", () => {
    render(
      <EmptyState
        title="No events yet"
        hint="Policies in Monitor mode create incidents when they match."
        action={<button type="button">Add devices</button>}
      />,
    );
    expect(screen.getByRole("note").getAttribute("aria-label")).toBe(
      "No events yet",
    );
    expect(screen.getByText("Add devices")).toBeTruthy();
  });
});

describe("ErrorState", () => {
  it("Couldn't load {what} + the sky Retry, and the retry fires", () => {
    const retry = vi.fn();
    render(
      <MemoryRouter>
        <ErrorState what="incidents" onRetry={retry} />
      </MemoryRouter>,
    );
    expect(screen.getByRole("alert").getAttribute("aria-label")).toBe(
      "Couldn't load incidents",
    );
    fireEvent.click(screen.getByRole("button", { name: /Retry/ }));
    expect(retry).toHaveBeenCalledTimes(1);
  });

  it("while retrying the button is disabled and says so", () => {
    render(
      <MemoryRouter>
        <ErrorState what="patches" onRetry={() => {}} retrying />
      </MemoryRouter>,
    );
    expect(
      (screen.getByRole("button", { name: /Retrying/ }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
  });
});

describe("BlockSkeleton", () => {
  it("is aria-hidden by default and announces once when labelled", () => {
    render(<BlockSkeleton rows={4} />);
    expect(
      document
        .querySelector('[data-slot="block-skeleton"]')!
        .getAttribute("aria-hidden"),
    ).toBe("true");

    cleanup();
    render(<BlockSkeleton label="Loading devices" />);
    const status = screen.getByRole("status");
    expect(status.textContent).toContain("Loading devices");
  });
});

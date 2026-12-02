// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { PageHeader } from "./PageHeader";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

beforeEach(() => {
  // The fold menu (Radix dropdown) measures with a ResizeObserver jsdom
  // doesn't have.
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});

function viewport(matching: string[]) {
  vi.stubGlobal(
    "matchMedia",
    (query: string) =>
      ({
        matches: matching.includes(query),
        media: query,
        addEventListener: () => {},
        removeEventListener: () => {},
      }) as unknown as MediaQueryList,
  );
}

function header(props: Parameters<typeof PageHeader>[0]) {
  return render(
    <MemoryRouter>
      <PageHeader {...props} />
    </MemoryRouter>,
  );
}

describe("PageHeader", () => {
  it("renders the h1, one-line description and the actions", () => {
    header({
      title: "Policies",
      description: "Detect, block or record sensitive data.",
      actions: <button type="button">New policy</button>,
    });
    expect(
      screen.getByRole("heading", { name: "Policies", level: 1 }),
    ).toBeTruthy();
    expect(
      screen.getByText("Detect, block or record sensitive data."),
    ).toBeTruthy();
    expect(screen.getByRole("button", { name: "New policy" })).toBeTruthy();
  });

  it("shows the tabs slot above the header when provided", () => {
    header({
      title: "Policies",
      tabs: <nav aria-label="Section pages">Incidents · Policies · Events</nav>,
    });
    expect(
      screen.getByRole("navigation", { name: "Section pages" }),
    ).toBeTruthy();
  });

  it("folds the secondary actions into a menu below 640 px", () => {
    viewport(["(max-width: 639.98px)"]);
    header({
      title: "Policies",
      actions: <button type="button">New policy</button>,
      foldActions: <button type="button">Import</button>,
    });
    // The trigger, not the raw buttons, is drawn.
    expect(screen.getByRole("button", { name: "More actions" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Import" })).toBeNull();
    expect(screen.getByRole("button", { name: "New policy" })).toBeTruthy();
  });

  it("shows the secondary actions inline at desktop width", () => {
    header({
      title: "Policies",
      foldActions: <button type="button">Import</button>,
    });
    expect(screen.getByRole("button", { name: "Import" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "More actions" })).toBeNull();
  });
});

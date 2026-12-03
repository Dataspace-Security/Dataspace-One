// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";

const answers: Record<string, unknown> = {};
const calls: { name: string; args: unknown[] }[] = [];
vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  const api = new Proxy(
    {},
    {
      get:
        (_t, name: string) =>
        (...args: unknown[]) => {
          calls.push({ name, args });
          return name in answers
            ? Promise.resolve(answers[name])
            : new Promise(() => {});
        },
    },
  );
  return { ...actual, api, request: () => new Promise(() => {}) };
});

import { Inventory } from "./Inventory";

beforeEach(() => {
  for (const k of Object.keys(answers)) delete answers[k];
  calls.length = 0;
  answers.inventory = [
    {
      label: "RESTRICTED",
      files: 12,
      total_bytes: 2048,
      devices: 3,
      exact_matches: 0,
    },
    {
      label: "CONFIDENTIAL",
      files: 40,
      total_bytes: 4096,
      devices: 5,
      exact_matches: 2,
    },
  ];
  answers.findings = [];
  answers.labels = [{ id: "l1", name: "SECRET", rank: 4 }];
  answers.discoveryExclusions = [];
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

function renderPage(role = "admin") {
  return render(
    <TooltipProvider>
      <MemoryRouter>
        <Inventory session={{ role } as never} onUnauthenticated={() => {}} />
      </MemoryRouter>
    </TooltipProvider>,
  );
}

describe("Data at rest (round-5 layout)", () => {
  it("is laid out like the other Fleet pages: a header, a stat band and a classification switch", async () => {
    renderPage();
    expect(
      screen.getByRole("heading", { level: 1, name: "Data at rest" }),
    ).toBeTruthy();
    expect(await screen.findByText("Restricted files")).toBeTruthy();
    expect(screen.getByText("Confidential files")).toBeTruthy();
    const tabs = screen.getByRole("tablist", { name: "Classification" });
    fireEvent.click(screen.getByRole("tab", { name: /Confidential/ }));
    expect(tabs).toBeTruthy();
    expect(
      calls.filter((c) => c.name === "findings").at(-1)!.args[0],
    ).toMatchObject({
      label: "CONFIDENTIAL",
    });
  });

  it("keeps the label hierarchy out of the data view, one click away in a sheet", async () => {
    renderPage();
    await screen.findByText("Restricted files");
    expect(screen.queryByLabelText("Label name")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /Label hierarchy/ }));
    expect(await screen.findByLabelText("Label name")).toBeTruthy();
    expect(screen.getByText("SECRET")).toBeTruthy();
  });

  it("offers the label hierarchy to admins only", async () => {
    renderPage("analyst");
    await screen.findByText("Restricted files");
    expect(
      screen.queryByRole("button", { name: /Label hierarchy/ }),
    ).toBeNull();
  });
});

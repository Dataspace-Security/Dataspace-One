// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import {
  DataTable,
  type DataTableFacet,
  type DataTableProps,
} from "./DataTable";

type Row = { id: string; name: string; risk: number };
const DATA: Row[] = [
  { id: "r1", name: "Aadhaar scan", risk: 78 },
  { id: "r2", name: "Payroll upload", risk: 41 },
  { id: "r3", name: "USB copy", risk: 12 },
];

const cols: DataTableProps<Row>["columns"] = [
  { id: "name", header: "What happened", accessorKey: "name" },
  { id: "risk", header: "Risk", accessorKey: "risk" },
];

function table(props: Partial<DataTableProps<Row>> = {}) {
  return render(
    <MemoryRouter>
      <DataTable columns={cols} data={DATA} getRowId={(r) => r.id} {...props} />
    </MemoryRouter>,
  );
}

function riskHeader(container: HTMLElement) {
  return Array.from(container.querySelectorAll("th")).find((t) =>
    t.textContent?.includes("Risk"),
  );
}

beforeEach(() => {
  // Radix measures its menus with a ResizeObserver jsdom doesn't have.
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

describe("DataTable", () => {
  it("draws a native table with scoped, aria-sort'd headers", () => {
    const { container } = table();
    const tableEl = container.querySelector("table")!;
    expect(tableEl).not.toBeNull();
    const headers = Array.from(
      tableEl.querySelectorAll("th"),
    ).map((h) => h.textContent);
    expect(headers).toContain("What happened");
    expect(riskHeader(container)?.getAttribute("scope")).toBe("col");
    // A sortable header states its order; unsorted is "none".
    expect(riskHeader(container)?.getAttribute("aria-sort")).toBe("none");
  });

  it("renders every data row", () => {
    table();
    expect(screen.getByText("Aadhaar scan")).not.toBeNull();
    expect(screen.getByText("Payroll upload")).not.toBeNull();
    expect(screen.getByText("USB copy")).not.toBeNull();
  });

  it("sorts on a header click and announces the direction", () => {
    const { container } = table();
    fireEvent.click(within(riskHeader(container)!).getByRole("button"));
    expect(riskHeader(container)?.getAttribute("aria-sort")).toBe(
      "descending",
    );
  });

  it("selects a row and announces 'N of M selected'", () => {
    table({ selectable: true, totalRows: DATA.length });
    fireEvent.click(screen.getByRole("checkbox", { name: "Select row 1" }));
    expect(screen.getByText(/1 of 3 row\(s\) selected/i)).not.toBeNull();
  });

  it("select-all in the header selects the page", () => {
    table({ selectable: true });
    fireEvent.click(screen.getByRole("checkbox", { name: "Select all rows on this page" }));
    expect(screen.getByText(/3 of 3 row\(s\) selected/i)).not.toBeNull();
  });

  it("shows the View column menu (the views family)", () => {
    table();
    expect(screen.getByRole("button", { name: "View" })).not.toBeNull();
  });

  it("a facet with applied values is the solid applied state", () => {
    const facet: DataTableFacet = {
      id: "channel",
      label: "Channel",
      counts: { usb: 12, email: 4 },
      valueLabels: { usb: "USB", email: "Email" },
      appliedValues: ["usb"],
      onToggle: () => {},
      onClear: () => {},
    };
    table({ facets: [facet] });
    const el = document.querySelector('[data-facet="channel"]');
    expect(el?.getAttribute("data-applied")).toBe("true");
    // The applied value shows as a small tinted chip.
    expect(el!.textContent).toContain("USB");
  });

  it("loading: skeleton rows, no data", () => {
    table({ loading: true });
    expect(screen.queryByText("Aadhaar scan")).toBeNull();
    expect(screen.getByRole("status")).not.toBeNull();
  });

  it("error: couldn't load + Retry", () => {
    table({ error: "incidents", onRetry: () => {} });
    expect(screen.getByText("Couldn't load incidents")).not.toBeNull();
    expect(screen.getByRole("button", { name: /Retry/ })).not.toBeNull();
  });

  it("no-permission: the role notice", () => {
    table({ noPermission: "the audit log" });
    expect(
      screen.getByText(/Your role can.t see the audit log/i),
    ).not.toBeNull();
  });

  it("empty: the explanation and next step", () => {
    table({
      data: [],
      emptyTitle: "No events yet",
      emptyHint: "Devices report on join.",
    });
    expect(screen.getByText("No events yet")).not.toBeNull();
    expect(screen.getByText("Devices report on join.")).not.toBeNull();
  });

  it("on the phone with renderRowCard, rows become cards and the table hides", () => {
    viewport(["(max-width: 767.98px)"]);
    table({ renderRowCard: (r) => <div>{r.name} card</div> });
    expect(screen.getByText("Aadhaar scan card")).not.toBeNull();
    expect(document.querySelector("table")).toBeNull();
  });

  it("the pager reports the position, and pages", () => {
    table({ defaultPageSize: 2 });
    expect(screen.getByText("Page 1 of 2")).not.toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Next page" }));
    expect(screen.getByText("Page 2 of 2")).not.toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "First page" }));
    expect(screen.getByText("Page 1 of 2")).not.toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Last page" }));
    expect(screen.getByText("Page 2 of 2")).not.toBeNull();
  });

  it("puts the toolbar above the table's card and the footer below it, as the mockup does", () => {
    table({ defaultPageSize: 2 });
    const root = document.querySelector('[data-slot="data-table"]')!;
    const parts = Array.from(root.children).map((c) => c.getAttribute("data-slot"));
    expect(parts).toEqual(["dt-bar", "dt-wrap", "dt-foot"]);
    expect(root.querySelector('[data-slot="dt-wrap"] table')).not.toBeNull();
  });
});

describe("DataTable footer text", () => {
  it("shows the optional footer text at the footer's left", () => {
    viewport([]);
    table({ footerText: "3 items · 1 overdue" });
    const slot = document.querySelector('[data-slot="dt-footer-text"]');
    expect(slot?.textContent).toBe("3 items · 1 overdue");
  });

  it("leaves the footer as it was when no footer text is given", () => {
    viewport([]);
    table();
    expect(document.querySelector('[data-slot="dt-footer-text"]')).toBeNull();
  });

  it("draws the View menu in the neutral teal intent", () => {
    viewport([]);
    table();
    const view = screen.getByRole("button", { name: /View/ });
    expect(view.className).toContain("bg-intent-neutral");
    expect(view.className).not.toContain("bg-intent-export");
  });
});

describe("onSortedData", () => {
  it("tells the caller the rows in the order the table shows them", async () => {
    const seen: string[][] = [];
    const { container } = table({ onSortedData: (rows) => seen.push(rows.map((r) => r.id)) });
    expect(seen.at(-1)).toEqual(["r1", "r2", "r3"]);
    // Risk, descending (the first click): 78, 41, 12, then reversed.
    fireEvent.click(within(riskHeader(container)!).getByRole("button"));
    expect(riskHeader(container)?.getAttribute("aria-sort")).toBe("descending");
    await waitFor(() => expect(seen.at(-1)).toEqual(["r1", "r2", "r3"]));
    fireEvent.click(within(riskHeader(container)!).getByRole("button"));
    await waitFor(() => expect(seen.at(-1)).toEqual(["r3", "r2", "r1"]));
  });
});

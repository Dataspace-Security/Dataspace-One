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
import * as React from "react";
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
    const headers = Array.from(tableEl.querySelectorAll("th")).map(
      (h) => h.textContent,
    );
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
    expect(riskHeader(container)?.getAttribute("aria-sort")).toBe("descending");
  });

  it("selects a row and announces 'N of M selected'", () => {
    table({ selectable: true, totalRows: DATA.length });
    fireEvent.click(screen.getByRole("checkbox", { name: "Select row 1" }));
    expect(screen.getByText(/1 of 3 row\(s\) selected/i)).not.toBeNull();
  });

  it("select-all in the header selects the page", () => {
    table({ selectable: true });
    fireEvent.click(
      screen.getByRole("checkbox", { name: "Select all rows on this page" }),
    );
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
    const parts = Array.from(root.children).map((c) =>
      c.getAttribute("data-slot"),
    );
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

  it("gives a footer-text function the rows shown and the total", () => {
    viewport([]);
    table({
      defaultPageSize: 2,
      footerText: ({ shown, total }) => `Showing ${shown} of ${total}`,
    });
    const slot = document.querySelector('[data-slot="dt-footer-text"]');
    expect(slot?.textContent).toBe("Showing 2 of 3");
  });

  it("offers an All page size only when asked, and All shows every row", () => {
    viewport([]);
    table({ defaultPageSize: 2 });
    let trigger = screen.getByRole("combobox", { name: "Rows per page" });
    fireEvent.keyDown(trigger, { key: "ArrowDown" });
    expect(screen.getAllByRole("option").map((o) => o.textContent)).toEqual([
      "10",
      "25",
      "50",
    ]);
    cleanup();
    const { container } = table({ defaultPageSize: 2, allPageSize: true });
    trigger = screen.getByRole("combobox", { name: "Rows per page" });
    fireEvent.keyDown(trigger, { key: "ArrowDown" });
    expect(screen.getAllByRole("option").map((o) => o.textContent)).toEqual([
      "10",
      "25",
      "50",
      "All",
    ]);
    expect(container.querySelectorAll("tbody tr").length).toBe(2);
    fireEvent.click(screen.getByRole("option", { name: "All" }));
    expect(container.querySelectorAll("tbody tr").length).toBe(3);
    expect(screen.getByText("Page 1 of 1")).toBeTruthy();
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
    const { container } = table({
      onSortedData: (rows) => seen.push(rows.map((r) => r.id)),
    });
    expect(seen.at(-1)).toEqual(["r1", "r2", "r3"]);
    // Risk, descending (the first click): 78, 41, 12, then reversed.
    fireEvent.click(within(riskHeader(container)!).getByRole("button"));
    expect(riskHeader(container)?.getAttribute("aria-sort")).toBe("descending");
    await waitFor(() => expect(seen.at(-1)).toEqual(["r1", "r2", "r3"]));
    fireEvent.click(within(riskHeader(container)!).getByRole("button"));
    await waitFor(() => expect(seen.at(-1)).toEqual(["r3", "r2", "r1"]));
  });
});

describe("DataTable facets", () => {
  function Faceted({ onClear }: { onClear?: () => void }) {
    const [applied, setApplied] = React.useState<string[]>(["usb"]);
    return (
      <MemoryRouter>
        <DataTable
          columns={cols}
          data={DATA}
          getRowId={(r) => r.id}
          facets={[
            {
              id: "channel",
              label: "Channel",
              counts: { usb: 12, email: 4, print: 1 },
              valueLabels: { usb: "USB", email: "Email", print: "Print" },
              appliedValues: applied,
              onToggle: (v) =>
                setApplied((a) =>
                  a.includes(v) ? a.filter((x) => x !== v) : [...a, v],
                ),
              onClear: () => {
                onClear?.();
                setApplied([]);
              },
            },
          ]}
        />
      </MemoryRouter>
    );
  }

  it("the chip's × is not inside the menu button, and clears without opening the menu", async () => {
    const onClear = vi.fn();
    render(<Faceted onClear={onClear} />);
    const x = screen.getByRole("button", { name: "Clear Channel filter" });
    // Valid HTML: no button inside another button.
    expect(document.querySelector("button button")).toBeNull();
    fireEvent.pointerDown(x, { button: 0, ctrlKey: false });
    fireEvent.click(x);
    expect(onClear).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("menu")).toBeNull();
    await waitFor(() =>
      expect(
        document
          .querySelector('[data-facet="channel"]')
          ?.getAttribute("data-applied"),
      ).toBeNull(),
    );
    expect(
      screen.queryByRole("button", { name: "Clear Channel filter" }),
    ).toBeNull();
    // Focus lands on the facet's own button, not the page.
    expect(document.activeElement?.textContent).toContain("Channel");
    expect(document.activeElement?.tagName).toBe("BUTTON");
  });

  it("stays open while several values are picked", async () => {
    render(<Faceted />);
    const trigger = document.querySelector('[data-facet="channel"] button')!;
    fireEvent.pointerDown(trigger, { button: 0, ctrlKey: false });
    const menu = await screen.findByRole("menu");
    fireEvent.click(
      within(menu).getByRole("menuitemcheckbox", { name: /Email/ }),
    );
    expect(screen.getByRole("menu")).toBe(menu);
    fireEvent.click(
      within(menu).getByRole("menuitemcheckbox", { name: /Print/ }),
    );
    expect(screen.getByRole("menu")).toBe(menu);
    const chip = document.querySelector('[data-facet="channel"]')!;
    expect(chip.textContent).toContain("Email");
    expect(chip.textContent).toContain("Print");
  });
});

describe("DataTable paging when the page count shrinks", () => {
  const many = (n: number): Row[] =>
    Array.from({ length: n }, (_, i) => ({
      id: `r${i}`,
      name: `Row ${i}`,
      risk: i,
    }));

  it("a new page size starts again at the first page", () => {
    viewport([]);
    render(
      <MemoryRouter>
        <DataTable
          columns={cols}
          data={many(31)}
          getRowId={(r) => r.id}
          defaultPageSize={10}
        />
      </MemoryRouter>,
    );
    fireEvent.click(screen.getByRole("button", { name: "Last page" }));
    expect(screen.getByText("Page 4 of 4")).not.toBeNull();
    fireEvent.keyDown(screen.getByRole("combobox", { name: "Rows per page" }), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "25" }));
    expect(screen.getByText("Page 1 of 2")).not.toBeNull();
    expect(screen.getByText("Row 0")).not.toBeNull();
  });

  it("fewer rows (a search) never leave the table past its last page", async () => {
    viewport([]);
    const view = (n: number) => (
      <MemoryRouter>
        <DataTable
          columns={cols}
          data={many(n)}
          getRowId={(r) => r.id}
          defaultPageSize={10}
        />
      </MemoryRouter>
    );
    const shown = () => {
      const [, at, of] = /Page (\d+) of (\d+)/.exec(
        document.body.textContent ?? "",
      )!;
      return { at: Number(at), of: Number(of) };
    };
    const { rerender } = render(view(31));
    fireEvent.click(screen.getByRole("button", { name: "Last page" }));
    expect(shown()).toEqual({ at: 4, of: 4 });
    for (const n of [15, 3]) {
      rerender(view(n));
      await waitFor(() => expect(shown().of).toBe(Math.ceil(n / 10)));
      expect(shown().at).toBeLessThanOrEqual(shown().of);
      // Rows on screen, not an empty page.
      expect(document.querySelectorAll("tbody tr").length).toBeGreaterThan(0);
    }
  });
});

// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      classifiers: vi.fn(),
      fingerprints: vi.fn(),
      deleteFingerprint: vi.fn(),
      uploadFingerprint: vi.fn(),
      datasets: vi.fn(),
      deleteDataset: vi.fn(),
      uploadDataset: vi.fn(),
    },
  };
});

import { api } from "../lib/api";
import { Classifiers } from "./Classifiers";
import { Fingerprints } from "./Fingerprints";
import { Datasets } from "./Datasets";

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const m = api as unknown as Record<string, ReturnType<typeof vi.fn>>;
const admin = {
  user_id: "u",
  tenant_id: "t",
  email: "admin@acme.in",
  role: "admin",
  may_view_evidence: false,
} as never;

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Data types (all)", () => {
  const entries = [
    {
      kind: "detector",
      id: "aadhaar",
      name: "aadhaar",
      summary: "built-in detector",
      status: "built_in",
      used_by: [{ id: "p1", name: "Aadhaar to USB", enabled: true }],
    },
    {
      kind: "custom_detector",
      id: "custom_falcon",
      name: "Falcon",
      status: "changed",
      used_by: [],
    },
  ];

  it("lists every data type with its status, users and an honest dash for matches", async () => {
    m.classifiers!.mockResolvedValue(entries);
    render(
      <MemoryRouter>
        <Classifiers onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const table = (await screen.findAllByRole("table"))[0]!;
    // A built-in by its readable name, never its raw id.
    expect(within(table).getByText("Aadhaar number")).toBeTruthy();
    expect(within(table).queryByText("aadhaar")).toBeNull();
    expect(within(table).getByText("Aadhaar to USB")).toBeTruthy();
    expect(within(table).getByText("Changed")).toBeTruthy();
    expect(within(table).getAllByLabelText("Not reported")).toHaveLength(2);
    // The pending notice still points at publishing.
    expect(
      screen.getByText(/1 classifier has changes devices do not have yet\./),
    ).toBeTruthy();
  });

  it("links each policy under Used by to that policy, not to the list", async () => {
    m.classifiers!.mockResolvedValue(entries);
    render(
      <MemoryRouter>
        <Classifiers onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const links = await screen.findAllByRole("link", { name: "Aadhaar to USB" });
    expect(links.length).toBeGreaterThan(0);
    for (const a of links) expect(a.getAttribute("href")).toBe("/policies?edit=p1");
  });

  it("narrows to unused data types and back with Reset", async () => {
    m.classifiers!.mockResolvedValue(entries);
    render(
      <MemoryRouter>
        <Classifiers onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await screen.findAllByText("Aadhaar to USB");
    fireEvent.click(screen.getByRole("button", { name: /Used by/ }));
    const table = screen.getAllByRole("table")[0]!;
    expect(within(table).queryByText("Aadhaar to USB")).toBeNull();
    expect(within(table).getByText("Falcon")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(within(table).getByText("Aadhaar to USB")).toBeTruthy();
  });

  it("says when nothing matches the search", async () => {
    m.classifiers!.mockResolvedValue(entries);
    render(
      <MemoryRouter>
        <Classifiers onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await screen.findAllByText("Aadhaar to USB");
    fireEvent.change(screen.getByLabelText("Search classifiers"), {
      target: { value: "nothing-like-this" },
    });
    expect(screen.getByText("Nothing matches these filters.")).toBeTruthy();
  });
});

describe("Data types toolbar", () => {
  const entries = [
    {
      kind: "detector",
      id: "abha_number",
      name: "abha_number",
      summary: "built-in detector",
      status: "built_in",
      used_by: [],
    },
    {
      kind: "custom_detector",
      id: "custom_falcon",
      name: "Falcon",
      status: "changed",
      used_by: [],
    },
    {
      kind: "fingerprint",
      id: "memo",
      name: "Merger memo",
      status: "live",
      used_by: [],
    },
  ];
  const mount = async () => {
    m.classifiers!.mockResolvedValue(entries);
    render(
      <MemoryRouter>
        <Classifiers onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    return (await screen.findAllByRole("table"))[0]!;
  };
  const openMenu = async (trigger: HTMLElement) => {
    await act(async () => {
      fireEvent.pointerDown(trigger, { button: 0, pointerType: "mouse" });
    });
  };

  it("finds a built-in by its readable name", async () => {
    const table = await mount();
    fireEvent.change(screen.getByLabelText("Search classifiers"), {
      target: { value: "health id" },
    });
    expect(within(table).getByText("ABHA health ID")).toBeTruthy();
    expect(within(table).queryByText("Falcon")).toBeNull();
  });

  it("narrows by Status, with each status's count, and Reset clears it", async () => {
    const table = await mount();
    await openMenu(screen.getByRole("button", { name: /^Status/ }));
    const changed = await screen.findByRole("menuitemradio", { name: /Changed/ });
    expect(changed.textContent).toContain("1");
    expect(screen.queryByRole("menuitemradio", { name: /Not shipped/ })).toBeNull();
    fireEvent.click(changed);
    await waitFor(() =>
      expect(within(table).queryByText("Merger memo")).toBeNull(),
    );
    expect(within(table).getByText("Falcon")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(within(table).getByText("Merger memo")).toBeTruthy();
  });

  it("hides and shows columns from View", async () => {
    const table = await mount();
    expect(within(table).getByRole("columnheader", { name: "Kind" })).toBeTruthy();
    await openMenu(screen.getByRole("button", { name: "View" }));
    fireEvent.click(
      await screen.findByRole("menuitemcheckbox", { name: "Kind" }),
    );
    await waitFor(() =>
      expect(within(table).queryByRole("columnheader", { name: "Kind" })).toBeNull(),
    );
    expect(within(table).queryByText("Custom detector")).toBeNull();
    fireEvent.click(screen.getByRole("menuitem", { name: "Show all columns" }));
    await waitFor(() =>
      expect(within(table).getByRole("columnheader", { name: "Kind" })).toBeTruthy(),
    );
  });
});

describe("Your documents and Your records", () => {
  it("deletes a fingerprint from its ⋯ only after the confirm", async () => {
    m.fingerprints!.mockResolvedValue([
      {
        id: "f1",
        name: "merger-memo",
        shingles: 1200,
        size_bytes: 4096,
        updated_at: "",
      },
    ]);
    m.deleteFingerprint!.mockResolvedValue(undefined);
    render(
      <MemoryRouter>
        <Fingerprints session={admin} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await screen.findByText("merger-memo");
    fireEvent.click(
      screen.getByRole("button", { name: "Actions for merger-memo" }),
    );
    fireEvent.click(screen.getByRole("menuitem", { name: "Delete…" }));
    const dialog = await screen.findByRole("alertdialog");
    expect(m.deleteFingerprint).not.toHaveBeenCalled();
    await act(async () => {
      fireEvent.click(
        within(dialog).getByRole("button", { name: "Delete fingerprint" }),
      );
    });
    await waitFor(() =>
      expect(m.deleteFingerprint).toHaveBeenCalledWith("merger-memo"),
    );
  });

  it("keeps the upload form for admins only", async () => {
    m.fingerprints!.mockResolvedValue([]);
    render(
      <MemoryRouter>
        <Fingerprints
          session={{ ...(admin as object), role: "analyst" } as never}
          onUnauthenticated={() => {}}
        />
      </MemoryRouter>,
    );
    expect(
      await screen.findByText(
        "Uploading a fingerprint requires an admin role.",
      ),
    ).toBeTruthy();
    expect(screen.queryByLabelText("Name")).toBeNull();
  });

  it("shows how a dataset matches and deletes it after the confirm", async () => {
    m.datasets!.mockResolvedValue([
      {
        id: "d1",
        name: "customers",
        fields: ["name", "pan"],
        records: 1500,
        linked: false,
        size_bytes: 8192,
        updated_at: "",
      },
    ]);
    m.deleteDataset!.mockResolvedValue(undefined);
    render(
      <MemoryRouter>
        <Datasets session={admin} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await screen.findByText("customers");
    expect(screen.getByText("any two values")).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: "Actions for customers" }),
    );
    fireEvent.click(screen.getByRole("menuitem", { name: "Delete…" }));
    const dialog = await screen.findByRole("alertdialog");
    await act(async () => {
      fireEvent.click(
        within(dialog).getByRole("button", { name: "Delete dataset" }),
      );
    });
    await waitFor(() =>
      expect(m.deleteDataset).toHaveBeenCalledWith("customers"),
    );
  });
});

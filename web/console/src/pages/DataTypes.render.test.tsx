// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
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

vi.mock("../lib/api-p6", () => ({
  p6Api: {
    classifierStats: vi.fn(),
    setClassifierEnabled: vi.fn(),
    testClassifiers: vi.fn(),
  },
}));

vi.mock("sonner", () => ({ toast: vi.fn() }));

import { api } from "../lib/api";
import { p6Api } from "../lib/api-p6";
import { Classifiers } from "./Classifiers";
import { Fingerprints } from "./Fingerprints";
import { Datasets } from "./Datasets";

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const m = api as unknown as Record<string, ReturnType<typeof vi.fn>>;
const p6 = p6Api as unknown as Record<string, ReturnType<typeof vi.fn>>;
const stats = {
  range: "7d",
  since: "",
  detectors: [{ id: "aadhaar", matches: 534, events: 12 }],
  total: 534,
  disabled: [],
  catalogue: [
    {
      id: "aadhaar",
      description: "12-digit Indian resident ID, with or without spaces",
      validation: "Verhoeff checksum; rejects numbers starting 0 or 1",
      region: "India",
      sample: "XXXXXXXX0124",
    },
  ],
};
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

beforeEach(() => {
  p6.classifierStats!.mockResolvedValue(stats);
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
    // Matches come from the server's per-detector counts.
    expect(await within(table).findByText("534")).toBeTruthy();
    expect(within(table).getByText("XXXXXXXX0124")).toBeTruthy();
    expect(
      within(table).getByText(
        /Verhoeff checksum; rejects numbers starting 0 or 1/,
      ),
    ).toBeTruthy();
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
    const links = await screen.findAllByRole("link", {
      name: "Aadhaar to USB",
    });
    expect(links.length).toBeGreaterThan(0);
    for (const a of links) expect(a.getAttribute("href")).toBe("/policies/p1");
  });

  it("narrows to unused data types and back with Reset", async () => {
    m.classifiers!.mockResolvedValue(entries);
    render(
      <MemoryRouter>
        <Classifiers onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await screen.findAllByText("Aadhaar to USB");
    fireEvent.click(screen.getByRole("button", { name: /Policy use/ }));
    const table = screen.getAllByRole("table")[0]!;
    expect(within(table).queryByText("Aadhaar to USB")).toBeNull();
    expect(within(table).getByText("Falcon")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(within(table).getByText("Aadhaar to USB")).toBeTruthy();
  });

  it("switches an identifier a policy uses off only after the confirm", async () => {
    m.classifiers!.mockResolvedValue([
      { ...entries[0], enabled: true },
      entries[1],
    ]);
    p6.setClassifierEnabled!.mockResolvedValue({
      id: "aadhaar",
      enabled: false,
      changed: true,
      policies_using: ['"Aadhaar to USB"'],
    });
    render(
      <MemoryRouter>
        <Classifiers session={admin} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const sw = (
      await screen.findAllByRole("switch", { name: "Aadhaar number enabled" })
    )[0]!;
    fireEvent.click(sw);
    expect(p6.setClassifierEnabled).not.toHaveBeenCalled();
    expect(
      screen.getByText("1 policy stops detecting it after the next publish."),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Turn off" }));
    await waitFor(() =>
      expect(p6.setClassifierEnabled).toHaveBeenCalledWith("aadhaar", false),
    );
  });

  it("disables the switches for a role that cannot change them", async () => {
    m.classifiers!.mockResolvedValue([{ ...entries[0], enabled: true }]);
    render(
      <MemoryRouter>
        <Classifiers onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    const sw = (await screen.findAllByRole("switch"))[0]! as HTMLButtonElement;
    expect(sw.disabled).toBe(true);
  });

  it("runs the sample tester and shows the refused card number", async () => {
    m.classifiers!.mockResolvedValue(entries);
    const text = "Aadhaar: 2345 6789 0124 Card 4111 1111 1111 1112";
    p6.testClassifiers!.mockResolvedValue({
      findings: [
        {
          id: "aadhaar",
          start: 9,
          end: 23,
          counted: true,
          reason: "Verhoeff checksum passed",
        },
        {
          id: "payment_card",
          start: 29,
          end: 48,
          counted: false,
          reason: "Failed the Luhn check, not counted",
        },
      ],
      counts: { aadhaar: 1 },
      label: "RESTRICTED",
      detectors_run: 31,
      include_disabled: false,
      disabled: [],
    });
    render(
      <MemoryRouter>
        <Classifiers session={admin} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await screen.findAllByText("Aadhaar to USB");
    fireEvent.change(screen.getByLabelText("Sample text"), {
      target: { value: text },
    });
    fireEvent.click(screen.getByRole("button", { name: "Run test" }));
    await waitFor(() =>
      expect(p6.testClassifiers).toHaveBeenCalledWith(text, false),
    );
    expect(await screen.findByText("1 match")).toBeTruthy();
    expect(screen.getByText("Failed the Luhn check, not counted")).toBeTruthy();
    expect(screen.getByText("×0")).toBeTruthy();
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
    const changed = await screen.findByRole("menuitemradio", {
      name: /Changed/,
    });
    expect(changed.textContent).toContain("1");
    expect(
      screen.queryByRole("menuitemradio", { name: /Not shipped/ }),
    ).toBeNull();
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
    expect(
      within(table).getByRole("columnheader", { name: "Status" }),
    ).toBeTruthy();
    await openMenu(screen.getByRole("button", { name: "View" }));
    fireEvent.click(
      await screen.findByRole("menuitemcheckbox", { name: "Status" }),
    );
    await waitFor(() =>
      expect(
        within(table).queryByRole("columnheader", { name: "Status" }),
      ).toBeNull(),
    );
    expect(within(table).queryByText("Changed")).toBeNull();
    fireEvent.click(screen.getByRole("menuitem", { name: "Show all columns" }));
    await waitFor(() =>
      expect(
        within(table).getByRole("columnheader", { name: "Status" }),
      ).toBeTruthy(),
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

  it("says the name rule beside the field, and asks before replacing a fingerprint of the same name (L7)", async () => {
    m.fingerprints!.mockResolvedValue([
      {
        id: "f1",
        name: "merger-memo",
        shingles: 1200,
        size_bytes: 4096,
        updated_at: "",
      },
    ]);
    m.uploadFingerprint!.mockResolvedValue({
      shingles: 10,
      size_bytes: 2048,
    });
    render(
      <MemoryRouter>
        <Fingerprints session={admin} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    await screen.findByText("merger-memo");
    const name = screen.getByLabelText("Name");
    const file = new File(["board minutes text"], "memo.txt", {
      type: "text/plain",
    });
    fireEvent.change(screen.getByLabelText(/Reference document/), {
      target: { files: [file] },
    });
    fireEvent.change(name, { target: { value: "Merger Memo" } });
    fireEvent.click(screen.getByRole("button", { name: /Index/ }));
    expect(
      await screen.findByText(
        "Use lower-case letters only, for example merger-memo.",
      ),
    ).toBeTruthy();
    expect(m.uploadFingerprint).not.toHaveBeenCalled();

    fireEvent.change(name, { target: { value: "merger-memo" } });
    expect(
      screen.getByText(/already exists; indexing replaces it/),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Index/ }));
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog.textContent).toMatch(/Replace “merger-memo”\?/);
    expect(m.uploadFingerprint).not.toHaveBeenCalled();
    await act(async () => {
      fireEvent.click(
        within(dialog).getByRole("button", { name: "Replace fingerprint" }),
      );
    });
    await waitFor(() =>
      expect(m.uploadFingerprint).toHaveBeenCalledWith("merger-memo", file),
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

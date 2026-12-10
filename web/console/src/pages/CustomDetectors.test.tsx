// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      customDetectorsWithStatus: vi.fn(),
      putCustomDetector: vi.fn(),
      tryCustomDetector: vi.fn(),
      deleteCustomDetector: vi.fn(),
    },
  };
});

import { api, ApiError } from "../lib/api";
import { CustomDetectors } from "./CustomDetectors";

// The D-1 row menu renders a Radix primitive that measures its panel; jsdom
// has no ResizeObserver, so stub it like the sibling page tests do.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const m = api as unknown as {
  customDetectorsWithStatus: ReturnType<typeof vi.fn>;
  putCustomDetector: ReturnType<typeof vi.fn>;
};
const session = {
  user_id: "u",
  tenant_id: "t",
  email: "admin@acme.in",
  role: "admin",
  may_view_evidence: false,
};
const existing = {
  id: "custom_falcon",
  slug: "falcon",
  name: "Falcon",
  keywords: ["Falcon"],
  pattern: "",
  context: [],
  require_context: false,
  label: "",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
};

const allShipping = {
  key_encryption_key: true,
  custom_detectors: true,
  datasets: true,
  fingerprints: true,
};

beforeEach(() => {
  m.customDetectorsWithStatus.mockResolvedValue({
    detectors: [existing],
    contentFeatures: allShipping,
  });
  m.putCustomDetector.mockResolvedValue({ id: "custom_falcon" });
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
  vi.clearAllMocks();
});

async function fillNewDetector(name: string, slug: string) {
  render(<CustomDetectors session={session} onUnauthenticated={() => {}} />);
  await screen.findByText("Falcon", { selector: "td, td *" });
  fireEvent.change(screen.getByLabelText("Name"), { target: { value: name } });
  fireEvent.change(screen.getByLabelText("Id used in policies"), {
    target: { value: slug },
  });
  fireEvent.change(screen.getByLabelText(/^Keywords/), {
    target: { value: "Kestrel" },
  });
}

describe("the detector form", () => {
  it("labels every text field with a <label>, not only a placeholder", async () => {
    render(<CustomDetectors session={session} onUnauthenticated={() => {}} />);
    await screen.findByText("Falcon", { selector: "td, td *" });
    const form = screen.getByLabelText("Name").closest("form")!;
    const fields = Array.from(
      form.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>(
        'input:not([type="checkbox"]):not([type="radio"]), textarea',
      ),
    );
    expect(fields.length).toBeGreaterThan(3);
    for (const f of fields) {
      const text = Array.from(f.labels ?? [])
        .map((l) => l.textContent?.trim())
        .join(" ");
      expect(text, f.id || f.name).not.toBe("");
    }
  });
});

describe("saving a detector whose id is already in use", () => {
  it("refuses a new detector rather than silently replacing the old one", async () => {
    await fillNewDetector("Something else", "falcon");
    fireEvent.click(screen.getByRole("button", { name: /save detector/i }));
    expect(await screen.findByText(/already exists/i)).toBeTruthy();
    expect(m.putCustomDetector).not.toHaveBeenCalled();
  });

  it("saves a detector under a fresh id, as a create the server may refuse (L8)", async () => {
    await fillNewDetector("Kestrel", "kestrel");
    fireEvent.click(screen.getByRole("button", { name: /save detector/i }));
    await waitFor(() => expect(m.putCustomDetector).toHaveBeenCalledTimes(1));
    expect(m.putCustomDetector.mock.calls[0]![0]).toMatchObject({
      slug: "kestrel",
      create: true,
    });
    expect(m.putCustomDetector.mock.calls[0]![0]).not.toHaveProperty(
      "expected_updated_at",
    );
  });

  it("saves an edited detector with the version it was opened at, and reloads on a stale save (L8)", async () => {
    render(<CustomDetectors session={session} onUnauthenticated={() => {}} />);
    await screen.findByText("Falcon", { selector: "td" });
    fireEvent.click(screen.getByRole("button", { name: "Actions for Falcon" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "Edit" }));
    m.putCustomDetector.mockRejectedValue(
      new ApiError(
        409,
        'Someone else changed "Falcon" after you opened it. Nothing was saved; the list has been reloaded, so open it again and make your change.',
        "custom_detector_stale",
      ),
    );
    const reads = m.customDetectorsWithStatus.mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: /save detector/i }));
    await waitFor(() => expect(m.putCustomDetector).toHaveBeenCalledTimes(1));
    expect(m.putCustomDetector.mock.calls[0]![0]).toMatchObject({
      slug: "falcon",
      expected_updated_at: "2026-01-01T00:00:00Z",
    });
    expect(m.putCustomDetector.mock.calls[0]![0]).not.toHaveProperty("create");
    expect(
      await screen.findByText(/Someone else changed "Falcon"/),
    ).toBeTruthy();
    await waitFor(() =>
      expect(m.customDetectorsWithStatus.mock.calls.length).toBeGreaterThan(
        reads,
      ),
    );
  });

  it("shows the custom_ prefix in front of the id, as policies and the list name it (L8)", async () => {
    render(<CustomDetectors session={session} onUnauthenticated={() => {}} />);
    await screen.findByText("Falcon", { selector: "td" });
    const field = screen.getByLabelText("Id used in policies");
    expect(field.previousElementSibling?.textContent).toBe("custom_");
  });
});

describe("what the devices and the server report", () => {
  it("shows a detector the devices rejected, with the count and reason", async () => {
    m.customDetectorsWithStatus.mockResolvedValue({
      detectors: [
        {
          ...existing,
          rejected: {
            devices: 3,
            reason: "unsupported regex feature",
            reported_at: "2026-01-02T00:00:00Z",
          },
        },
      ],
      contentFeatures: allShipping,
    });
    render(<CustomDetectors session={session} onUnauthenticated={() => {}} />);
    expect(
      await screen.findByText(
        "Rejected on 3 devices: unsupported regex feature",
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/Content features inactive/)).toBeNull();
  });

  it("says no rejections were reported when none were", async () => {
    render(<CustomDetectors session={session} onUnauthenticated={() => {}} />);
    expect(await screen.findByText("No rejections reported")).toBeTruthy();
  });

  it("warns that content is inactive when the server has no KEK", async () => {
    m.customDetectorsWithStatus.mockResolvedValue({
      detectors: [existing],
      contentFeatures: {
        key_encryption_key: false,
        custom_detectors: false,
        datasets: false,
        fingerprints: false,
      },
    });
    render(<CustomDetectors session={session} onUnauthenticated={() => {}} />);
    expect(
      await screen.findByText(
        /^Content features inactive: no key encryption key configured\./,
      ),
    ).toBeTruthy();
  });
});

describe("row actions (D-1)", () => {
  it("puts Edit and Delete behind the row's ⋯, and Delete asks in a dialog first", async () => {
    const del = (
      api as unknown as { deleteCustomDetector: ReturnType<typeof vi.fn> }
    ).deleteCustomDetector;
    del.mockResolvedValue(undefined);
    render(<CustomDetectors session={session} onUnauthenticated={() => {}} />);
    const row = (await screen.findByText("Falcon", { selector: "td" })).closest(
      "tr",
    )!;
    // No free-standing Edit or red Delete in the row any more.
    expect(row.querySelectorAll("button")).toHaveLength(1);
    expect(row.querySelector(".bg-destructive")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Actions for Falcon" }));
    const items = screen.getAllByRole("menuitem");
    expect(items.map((i) => i.textContent)).toEqual(["Edit", "Delete…"]);
    expect(items[1]!.getAttribute("data-danger")).toBe("true");

    fireEvent.click(items[1]!);
    expect(del).not.toHaveBeenCalled();
    const dialog = await screen.findByRole("alertdialog");
    expect(dialog.textContent).toContain("Delete “Falcon”?");
    fireEvent.click(screen.getByRole("button", { name: "Delete detector" }));
    await waitFor(() => expect(del).toHaveBeenCalledWith("falcon"));
  });

  it("opens Edit from the menu into the form", async () => {
    render(<CustomDetectors session={session} onUnauthenticated={() => {}} />);
    await screen.findByText("Falcon", { selector: "td" });
    fireEvent.click(screen.getByRole("button", { name: "Actions for Falcon" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "Edit" }));
    expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe(
      "Falcon",
    );
  });
});

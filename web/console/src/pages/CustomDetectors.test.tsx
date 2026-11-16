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
      customDetectors: vi.fn(),
      putCustomDetector: vi.fn(),
      tryCustomDetector: vi.fn(),
      deleteCustomDetector: vi.fn(),
    },
  };
});

import { api } from "../lib/api";
import { CustomDetectors } from "./CustomDetectors";

const m = api as unknown as {
  customDetectors: ReturnType<typeof vi.fn>;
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

beforeEach(() => {
  m.customDetectors.mockResolvedValue([existing]);
  m.putCustomDetector.mockResolvedValue({ id: "custom_falcon" });
});
afterEach(() => {
  cleanup();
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

describe("saving a detector whose id is already in use", () => {
  it("refuses a new detector rather than silently replacing the old one", async () => {
    await fillNewDetector("Something else", "falcon");
    fireEvent.click(screen.getByRole("button", { name: /save detector/i }));
    expect(await screen.findByText(/already exists/i)).toBeTruthy();
    expect(m.putCustomDetector).not.toHaveBeenCalled();
  });

  it("saves a detector under a fresh id", async () => {
    await fillNewDetector("Kestrel", "kestrel");
    fireEvent.click(screen.getByRole("button", { name: /save detector/i }));
    await waitFor(() => expect(m.putCustomDetector).toHaveBeenCalledTimes(1));
  });
});

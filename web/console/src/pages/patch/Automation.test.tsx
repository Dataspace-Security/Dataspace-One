// @vitest-environment jsdom
// Deleting an auto-approve rule can't be undone, so it takes a confirmation
// that names the rule before the DELETE is sent.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";

vi.mock("../../lib/patchLive", async () => {
  const actual = await vi.importActual<typeof import("../../lib/patchLive")>(
    "../../lib/patchLive",
  );
  return {
    ...actual,
    patchLiveApi: {
      ...actual.patchLiveApi,
      rules: vi.fn(),
      deleteRule: vi.fn(),
      reboot: vi.fn(),
      updates: vi.fn(),
      approvalSettings: vi.fn(),
      patchSettings: vi.fn(),
    },
  };
});

import { patchLiveApi } from "../../lib/patchLive";
import { AutomationPanel } from "./Automation";

beforeEach(() => {
  vi.mocked(patchLiveApi.rules).mockResolvedValue([
    {
      id: "r1",
      name: "Critical security",
      enabled: true,
      classifications: ["security"],
      severities: ["critical"],
      kev_only: false,
      delay_hours: 24,
      max_ring: 0,
      max_ring_name: "pilot",
      speed: "standard",
      created_by: "o@example.com",
      created_at: "2026-11-01T00:00:00Z",
    },
  ]);
  vi.mocked(patchLiveApi.deleteRule).mockResolvedValue(undefined as never);
  vi.mocked(patchLiveApi.reboot).mockReturnValue(new Promise(() => {}));
  vi.mocked(patchLiveApi.updates).mockReturnValue(new Promise(() => {}));
  vi.mocked(patchLiveApi.approvalSettings).mockResolvedValue({
    min_approvers: 1,
    separation_of_duties: false,
  });
  vi.mocked(patchLiveApi.patchSettings).mockResolvedValue({
    configured: false,
    unverified_after_hours: 6,
  });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Auto-approve rules", () => {
  it("asks for a second click naming the rule before deleting it", async () => {
    render(<AutomationPanel onChanged={() => {}} />);
    await screen.findByText("Critical security");
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    expect(patchLiveApi.deleteRule).not.toHaveBeenCalled();
    const confirm = screen.getByRole("button", {
      name: "Confirm delete “Critical security”",
    });
    fireEvent.click(confirm);
    await waitFor(() =>
      expect(patchLiveApi.deleteRule).toHaveBeenCalledWith("r1"),
    );
  });
});

// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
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
    api: { policies: vi.fn(), deviceExceptionCode: vi.fn() },
  };
});

import { api } from "../lib/api";
import { OfflineExceptionCode } from "./OfflineExceptionCode";

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Generate offline code", () => {
  it("asks for a policy, a time box and a reason, then shows the code once", async () => {
    vi.mocked(api.policies).mockResolvedValue([
      {
        ID: "p-1",
        TenantID: "t",
        Name: "No PII to Drive",
        Enabled: true,
        Severity: "high",
        EvalOrder: 1,
        CurrentVersion: 1,
      },
    ]);
    vi.mocked(api.deviceExceptionCode).mockResolvedValue({
      code: "ABCD-EFGH-JKMN",
      grant_id: "g-1",
      policy_id: "p-1",
      policy_name: "No PII to Drive",
      duration: "1d",
      expires_at: "2026-11-25T10:00:00Z",
    });
    render(<OfflineExceptionCode deviceId="d-1" />);

    fireEvent.click(screen.getByText("Generate offline code"));
    await waitFor(() =>
      expect(screen.getByLabelText("Policy").textContent).toContain(
        "No PII to Drive",
      ),
    );
    const generate = screen.getByText("Generate") as HTMLButtonElement;
    expect(generate.disabled).toBe(true); // a reason is required
    fireEvent.keyDown(screen.getByLabelText("For how long"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "1 day" }));
    fireEvent.change(
      screen.getByLabelText("Reason (recorded in the audit log)"),
      { target: { value: "laptop offline at the client site" } },
    );
    fireEvent.click(generate);

    await waitFor(() =>
      expect(screen.getByTestId("offline-code").textContent).toBe(
        "ABCD-EFGH-JKMN",
      ),
    );
    expect(api.deviceExceptionCode).toHaveBeenCalledWith("d-1", {
      policy_id: "p-1",
      duration: "1d",
      reason: "laptop offline at the client site",
    });
    fireEvent.click(screen.getByText("Done"));
    expect(screen.queryByTestId("offline-code")).toBeNull();
  });
});

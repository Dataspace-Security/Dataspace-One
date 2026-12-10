// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";

/*
 * The self-service request queue (PRD 40) and the owner's answers on a
 * clean-up link (PRD 39): decisions carry the note; an auditor reads only;
 * the owner can keep a file with a reason or ask security to secure it.
 */

vi.mock("../lib/dlpFollowUp", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/dlpFollowUp")>(
      "../lib/dlpFollowUp",
    );
  return {
    ...actual,
    serviceRequestsApi: {
      queue: vi.fn(),
      decide: vi.fn(),
      settings: vi.fn(),
      putSettings: vi.fn(),
    },
  };
});
vi.mock("../lib/integrations", async () => {
  const actual = await vi.importActual<typeof import("../lib/integrations")>(
    "../lib/integrations",
  );
  return {
    ...actual,
    integrationsApi: {
      cleanupView: vi.fn(),
      cleanupConfirm: vi.fn(),
      cleanupKeep: vi.fn(),
      cleanupAskRemediation: vi.fn(),
    },
  };
});

import { serviceRequestsApi } from "../lib/dlpFollowUp";
import { integrationsApi } from "../lib/integrations";
import { checkA11y, formatIssues } from "../lib/a11y";
import { ServiceRequests, durationWords } from "./ServiceRequests";
import { CleanupConfirm } from "./CleanupConfirm";

const sr = serviceRequestsApi as unknown as Record<
  string,
  ReturnType<typeof vi.fn>
>;
const ig = integrationsApi as unknown as Record<
  string,
  ReturnType<typeof vi.fn>
>;

const req = {
  id: "r1",
  kind: "usb_access",
  requester_email: "User 7F3A2C",
  requester_pseudonymous: true,
  subject: "SanDisk 64 GB",
  justification: "audit evidence for the inspection",
  duration: "7d",
  source_ref: "evt-1",
  language: "mr",
  status: "pending",
  created_at: "2026-12-09T10:00:00Z",
};

beforeEach(() => {
  sr.queue!.mockResolvedValue({ requests: [req] });
  sr.decide!.mockResolvedValue({ ...req, status: "approved" });
  sr.settings!.mockResolvedValue({ show_own_events: true });
  sr.putSettings!.mockResolvedValue({ show_own_events: false });
  ig.cleanupView!.mockResolvedValue({
    hostname: "alpha-laptop",
    path: "C:\\x.xlsx",
    data_types: ["aadhaar"],
    action: "encrypt",
    status: "open",
  });
  ig.cleanupKeep!.mockResolvedValue({
    hostname: "alpha-laptop",
    path: "C:\\x.xlsx",
    data_types: ["aadhaar"],
    action: "encrypt",
    status: "kept",
  });
  ig.cleanupAskRemediation!.mockResolvedValue({
    hostname: "alpha-laptop",
    path: "C:\\x.xlsx",
    data_types: ["aadhaar"],
    action: "encrypt",
    status: "open",
  });
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("durationWords", () => {
  it("says a duration in words", () => {
    expect(durationWords("7d")).toBe("For 7 days");
    expect(durationWords("1d")).toBe("For 1 day");
    expect(durationWords("12h")).toBe("For 12 hours");
    expect(durationWords("permanent")).toBe("Permanently");
  });
});

describe("ServiceRequests", () => {
  it("decides with a note and can hide own events in the portal", async () => {
    let container!: HTMLElement;
    await act(async () => {
      container = render(
        <div lang="en">
          <ServiceRequests canDecide />
        </div>,
      ).container;
    });
    expect(screen.getByText(/Written in Marathi/)).toBeTruthy();
    // Friendly words, not the stored values.
    expect(screen.getByText(/For 7 days/)).toBeTruthy();
    expect(screen.getAllByText("Waiting")).toHaveLength(2);
    expect(screen.queryByText("pending")).toBeNull();
    fireEvent.change(
      screen.getByLabelText("Note to the requester (optional)"),
      { target: { value: "one week" } },
    );
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    });
    expect(sr.decide).toHaveBeenCalledWith("r1", true, "one week");
    await act(async () => {
      fireEvent.click(
        screen.getByRole("button", { name: "Hide own events in the portal" }),
      );
    });
    expect(sr.putSettings).toHaveBeenCalledWith(false);
    const issues = checkA11y(container.firstElementChild!);
    expect(issues, formatIssues(issues)).toEqual([]);
  });

  it("shows what an approval carried out, and why it could not", async () => {
    sr.queue!.mockResolvedValue({
      requests: [
        {
          ...req,
          status: "approved",
          execution: {
            status: "done",
            target_type: "exception_grant",
            target_ids: ["g1"],
            message: "Exception granted on the device for 1 policy.",
            expires_at: "2026-12-16T10:00:00Z",
          },
        },
        {
          ...req,
          id: "r2",
          status: "approved",
          execution: {
            status: "skipped",
            target_ids: [],
            message: "The request named no device.",
          },
        },
      ],
    });
    await act(async () => {
      render(<ServiceRequests canDecide />);
    });
    const rows = screen.getAllByTestId("execution").map((e) => e.textContent);
    expect(rows[0]).toContain("Carried out");
    expect(rows[0]).toContain("Ends");
    expect(rows[1]).toContain("Approved, nothing carried out");
    expect(rows[1]).toContain("named no device");
  });

  it("gives a reader no decision controls", async () => {
    await act(async () => {
      render(<ServiceRequests canDecide={false} />);
    });
    expect(screen.queryByRole("button", { name: "Approve" })).toBeNull();
  });
});

describe("CleanupConfirm owner answers", () => {
  const token = "v1.abc.def";
  it("keeps the file with a reason, or asks security to secure it", async () => {
    window.location.hash = `#${token}`;
    let container!: HTMLElement;
    await act(async () => {
      container = render(
        <div lang="en">
          <CleanupConfirm />
        </div>,
      ).container;
    });
    const keep = screen.getByRole("button", {
      name: "Keep the file, with this reason",
    }) as HTMLButtonElement;
    expect(keep.disabled).toBe(true);
    const issues = checkA11y(container.firstElementChild!);
    expect(issues, formatIssues(issues)).toEqual([]);

    await act(async () => {
      fireEvent.click(
        screen.getByRole("button", {
          name: "Ask the security team to secure it",
        }),
      );
    });
    expect(ig.cleanupAskRemediation).toHaveBeenCalledWith(token);

    fireEvent.change(screen.getByLabelText(/Why you need this file/), {
      target: { value: "needed for the KYC audit" },
    });
    await act(async () => {
      fireEvent.click(keep);
    });
    expect(ig.cleanupKeep).toHaveBeenCalledWith(
      token,
      "needed for the KYC audit",
    );
    expect(screen.getByText(/your reason is recorded/)).toBeTruthy();
  });
});

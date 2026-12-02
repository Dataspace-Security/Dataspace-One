// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return { ...actual, api: { retentionImpact: vi.fn() } };
});

import { api } from "../lib/api";
import {
  impactLine,
  isShortening,
  RetentionShrinkConfirm,
} from "./RetentionShrinkConfirm";

const m = api as unknown as { retentionImpact: ReturnType<typeof vi.fn> };
const stored = {
  event_days: 400,
  evidence_days: 90,
  incident_days: 2555,
  lake_days: 400,
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("isShortening (RET-1)", () => {
  it("is true for any shorter window, including a 400 → 40 typo", () => {
    expect(isShortening(stored, { event_days: 40 })).toBe(true);
    expect(isShortening(stored, { incident_days: 2000 })).toBe(true);
    expect(isShortening(stored, { lake_days: 30 })).toBe(true);
  });
  it("is false for lengthening or an unchanged window", () => {
    expect(isShortening(stored, { event_days: 730 })).toBe(false);
    expect(
      isShortening(stored, { evidence_days: 90, incident_days: 3000 }),
    ).toBe(false);
    expect(isShortening(stored, {})).toBe(false);
  });
  it("does not count a longer event window that leaves evidence alone", () => {
    expect(
      isShortening({ ...stored, event_days: 100 }, { event_days: 120 }),
    ).toBe(false);
  });
});

describe("impactLine", () => {
  const base = {
    field: "event_days" as const,
    from_days: 400,
    to_days: 30,
    shortened: true,
  };
  it("says the server's count, at least when capped, and what the lake can't count", () => {
    expect(impactLine({ ...base, key: "events", rows: 1 })).toBe(
      "About 1 event deleted at the next sweep.",
    );
    expect(
      impactLine({ ...base, key: "events", rows: 1000000, rows_capped: true }),
    ).toBe("At least 10,00,000 events deleted at the next sweep.");
    expect(impactLine({ ...base, key: "evidence", rows: 3 })).toMatch(
      /3 events lose their match evidence/,
    );
    expect(impactLine({ ...base, key: "incidents", rows: 2 })).toMatch(
      /2 resolved incidents deleted/,
    );
    expect(impactLine({ ...base, key: "lake", rows: null })).toMatch(
      /can.t be counted/,
    );
  });
});

describe("RetentionShrinkConfirm", () => {
  it("asks for the longer approval reason when the change is held for a second person", async () => {
    m.retentionImpact.mockResolvedValue({
      classes: [
        {
          key: "events",
          field: "event_days",
          from_days: 400,
          to_days: 40,
          shortened: true,
          rows: 5,
        },
        {
          key: "evidence",
          field: "evidence_days",
          from_days: 90,
          to_days: 40,
          shortened: true,
          rows: 7,
        },
      ],
      clamped: true,
      plan_cap_days: 0,
    });
    const onConfirm = vi.fn(async () => {});
    render(
      <RetentionShrinkConfirm
        open
        change={{ event_days: 40 }}
        labels={{ event_days: "Raw events" }}
        gated
        onCancel={() => {}}
        onConfirm={onConfirm}
      />,
    );
    const dialog = await screen.findByRole("alertdialog");
    expect(await within(dialog).findByText("Raw events")).toBeTruthy();
    expect(
      within(dialog).getByText(/follows the shorter event window/),
    ).toBeTruthy();
    expect(
      within(dialog).getByText(/nothing is deleted until then/),
    ).toBeTruthy();
    const send = within(dialog).getByRole("button", {
      name: "Send for approval",
    }) as HTMLButtonElement;
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "short" },
    });
    expect(send.disabled).toBe(true);
    fireEvent.change(within(dialog).getByLabelText("Reason"), {
      target: { value: "Board asked for it" },
    });
    await act(async () => {
      fireEvent.click(send);
    });
    expect(onConfirm).toHaveBeenCalledWith("Board asked for it");
  });
});

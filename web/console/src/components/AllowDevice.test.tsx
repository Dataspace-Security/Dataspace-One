// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import type { EventRow, SessionInfo } from "../lib/api";
import { AllowDeviceLink } from "./AllowDevice";

const admin = { role: "admin" } as SessionInfo;

const event = (patch: Partial<EventRow> = {}): EventRow =>
  ({
    id: "e1",
    event_id: "e1",
    device_id: "d1",
    occurred_at: "",
    received_at: "",
    channel: "usb",
    operation: "file_copy",
    matches: {},
    verdict: "block",
    enforced: true,
    risk_score: 0,
    destination_kind: "removable",
    destination_detail: "S1",
    ...patch,
  }) as EventRow;

afterEach(cleanup);

function renderLink(e: EventRow, session: SessionInfo = admin) {
  render(
    <MemoryRouter>
      <AllowDeviceLink event={e} session={session} />
    </MemoryRouter>,
  );
}

describe("AllowDeviceLink", () => {
  it('says "Allow this USB device…" and carries the group and deciding policy', () => {
    renderLink(event({ device_group_id: "g1", policy_id: "p1" }));
    const link = screen.getByRole("link", { name: "Allow this USB device…" });
    // The mockups' violet "configure" button, not grey small text.
    expect(link.className).toContain("bg-intent-configure");
    const href = link.getAttribute("href")!;
    expect(href).toContain("allow_serial=S1");
    expect(href).toContain("group=g1");
    expect(href).toContain("policy=p1");
    // The tooltip is a Hint, not a native title.
    expect(link.getAttribute("title")).toBeNull();
    expect(screen.queryByText("Allow this device")).toBeNull();
  });

  it("is not offered to an analyst", () => {
    renderLink(event(), { role: "analyst" } as SessionInfo);
    expect(screen.queryByRole("link")).toBeNull();
  });
});

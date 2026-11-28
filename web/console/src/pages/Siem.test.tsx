// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      siem: vi.fn(),
    },
  };
});

import { api, type SIEMDestination } from "../lib/api";
import { Siem } from "./Siem";

const m = vi.mocked(api);

const session = (role: string) => ({
  user_id: "u-1",
  tenant_id: "t-1",
  email: `${role}@alpha.example`,
  role,
  may_view_evidence: false,
});

const dest = (d: Partial<SIEMDestination> = {}): SIEMDestination => ({
  id: "sd-1",
  name: "splunk-soc",
  kind: "splunk_hec",
  url: "https://splunk.example:8088",
  min_risk: 40,
  enabled: true,
  sent_total: 12,
  created_at: "2026-11-01T00:00:00Z",
  ...d,
});

const page = (role: string) =>
  render(
    <MemoryRouter>
      <Siem session={session(role)} onUnauthenticated={() => {}} />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Siem", () => {
  it("shows a standing error as Failing, with its text, even after a past success", async () => {
    m.siem.mockResolvedValue({
      lagSeconds: 30,
      destinations: [
        dest({
          last_ok_at: "2026-11-27T06:00:00Z",
          last_error: "401 Unauthorized",
          last_error_at: "2026-11-27T08:00:00Z",
        }),
        dest({ id: "sd-2", name: "qradar", kind: "syslog_tls", url: "q:6514", sent_total: 0 }),
      ],
    });
    page("auditor");
    expect(await screen.findByText("Failing")).toBeTruthy();
    expect(screen.queryByText("Delivering")).toBeNull();
    expect(screen.getByText(/401 Unauthorized/)).toBeTruthy();
    expect(screen.getByText("Waiting")).toBeTruthy();
    expect(screen.getByText("nothing sent yet")).toBeTruthy();
  });

  it("offers the form, test and delete to an admin only", async () => {
    m.siem.mockResolvedValue({ lagSeconds: 30, destinations: [dest()] });
    page("analyst");
    expect(await screen.findByText("splunk-soc")).toBeTruthy();
    expect(screen.queryByText("Send test")).toBeNull();
    expect(screen.queryByLabelText("Name")).toBeNull();
    expect(
      screen.getByText("Changing where events are forwarded requires an admin role."),
    ).toBeTruthy();
    cleanup();

    page("admin");
    expect(await screen.findByText("Send test")).toBeTruthy();
    expect(screen.getByText("Delete")).toBeTruthy();
    expect(screen.getByLabelText("Name")).toBeTruthy();
    expect(screen.getByText(/Match evidence is never forwarded/)).toBeTruthy();
  });
});

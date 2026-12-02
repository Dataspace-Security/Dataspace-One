// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      siem: vi.fn(),
      putSIEMDestination: vi.fn(),
      testSIEMDestination: vi.fn(),
    },
  };
});

vi.mock("../lib/api-p9", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p9")>("../lib/api-p9");
  return {
    ...actual,
    p9Api: {
      ...actual.p9Api,
      siemDelivery: vi.fn(async () => ({
        since: new Date().toISOString(),
        hours: [],
        delay_threshold_seconds: 300,
      })),
      siemTestAll: vi.fn(),
    },
  };
});

import { api, type SIEMDestination } from "../lib/api";
import { p9Api } from "../lib/api-p9";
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
        dest({
          id: "sd-2",
          name: "qradar",
          kind: "syslog_tls",
          url: "q:6514",
          sent_total: 0,
        }),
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
      screen.getByText(
        "Changing where events are forwarded requires an admin role.",
      ),
    ).toBeTruthy();
    cleanup();

    page("admin");
    expect(await screen.findByText("Send test")).toBeTruthy();
    expect(screen.getByText("Delete")).toBeTruthy();
    expect(screen.getByLabelText("Name")).toBeTruthy();
    expect(screen.getByText(/Match evidence is never forwarded/)).toBeTruthy();
  });
});

describe("Siem edit and test-all", () => {
  it("opens the form filled from the destination, and saving keeps it switched off", async () => {
    const sentinel = dest({
      id: "sd-3",
      name: "sentinel-eu",
      kind: "sentinel",
      url: "https://dce.example.ingest.monitor.azure.com",
      min_risk: 55,
      enabled: false,
      config: {
        tenant_id: "t-guid",
        client_id: "c-guid",
        dcr_immutable_id: "dcr-123",
        events_stream: "Custom-E",
        incidents_stream: "Custom-I",
      },
    });
    m.siem.mockResolvedValue({ lagSeconds: 30, destinations: [sentinel] });
    m.putSIEMDestination.mockResolvedValue(sentinel);
    page("admin");
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    expect(await screen.findByText("Edit sentinel-eu")).toBeTruthy();
    const name = screen.getByLabelText("Name") as HTMLInputElement;
    expect(name.value).toBe("sentinel-eu");
    expect(name.readOnly).toBe(true);
    expect((screen.getByLabelText("Kind") as HTMLSelectElement).value).toBe(
      "sentinel",
    );
    expect((screen.getByLabelText("URL") as HTMLInputElement).value).toBe(
      "https://dce.example.ingest.monitor.azure.com",
    );
    expect(
      (screen.getByLabelText("Minimum risk") as HTMLInputElement).value,
    ).toBe("55");
    expect(
      (screen.getByLabelText("DCR immutable ID") as HTMLInputElement).value,
    ).toBe("dcr-123");
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));
    await waitFor(() => expect(m.putSIEMDestination).toHaveBeenCalled());
    const sent = m.putSIEMDestination.mock.calls[0]![0];
    expect(sent).toMatchObject({
      name: "sentinel-eu",
      kind: "sentinel",
      min_risk: 55,
      enabled: false,
      config: { tenant_id: "t-guid", dcr_immutable_id: "dcr-123" },
    });
    expect(sent.secret).toBeUndefined();
  });

  it("shows a held save's amber notice inside the form, beside Save (INT-5)", async () => {
    const d = dest();
    m.siem.mockResolvedValue({ lagSeconds: 30, destinations: [d] });
    m.putSIEMDestination.mockResolvedValue({
      approval_id: "ap-1",
      action: "integration.change",
    } as never);
    page("admin");
    fireEvent.click(await screen.findByRole("button", { name: "Edit" }));
    fireEvent.click(
      await screen.findByRole("button", { name: "Save changes" }),
    );
    const notice = await screen.findByText(/waits for a second Owner or Admin/);
    const form = screen
      .getByRole("button", { name: "Save destination" })
      .closest("form")!;
    expect(form.contains(notice)).toBe(true);
    expect(notice.closest("div")!.className).toContain("bg-tone-warning-bg");
  });

  it("names a missing host in plain words, keeping the raw error in the tooltip (INT-4)", async () => {
    const raw =
      "dial tcp: lookup siem.qa.invalid on 127.0.0.53:53: no such host";
    m.siem.mockResolvedValue({
      lagSeconds: 30,
      destinations: [
        dest({ last_error: raw, last_error_at: "2026-11-27T08:00:00Z" }),
      ],
    });
    page("admin");
    const line = await screen.findByText(
      /The host name siem\.qa\.invalid could not be found/,
    );
    expect(line.getAttribute("title")).toContain(raw);
  });

  it("sends a test event to every switched-on destination from the header", async () => {
    m.siem.mockResolvedValue({
      lagSeconds: 30,
      destinations: [
        dest(),
        dest({ id: "sd-2", name: "qradar", kind: "syslog_tls", url: "q:6514" }),
        dest({ id: "sd-4", name: "old", kind: "webhook", enabled: false }),
      ],
    });
    // One server call tests every switched-on destination (GC8 test-all).
    vi.mocked(p9Api.siemTestAll).mockResolvedValue({
      results: [
        { name: "splunk-soc", ok: true },
        { name: "qradar", ok: false, error: "timeout" },
      ],
    });
    page("admin");
    fireEvent.click(
      await screen.findByRole("button", { name: "Send test event" }),
    );
    await waitFor(() => expect(p9Api.siemTestAll).toHaveBeenCalledTimes(1));
    expect(m.testSIEMDestination).not.toHaveBeenCalled();
    expect(await screen.findByText(/delivered to splunk-soc/)).toBeTruthy();
    expect(screen.getByText(/refused by qradar \(timeout\)/)).toBeTruthy();
  });
});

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

/*
 * RP-2: an owner or admin shares an existing pack on demand -- choose an
 * expiry, make the link, copy it, see the live links with their expiry and
 * revoke one -- with no mail relay involved. Readers who cannot share see
 * no Share button.
 */

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      reportPackFrameworks: vi.fn(async () => ({
        frameworks: [{ id: "dpdp", name: "DPDP Act 2023", authority: "MeitY" }],
        cadences: ["monthly"],
        mail_configured: true,
      })),
      reportPacks: vi.fn(),
      reportSchedules: vi.fn(async () => []),
      compliance: vi.fn(async () => {
        throw new Error("not needed");
      }),
    },
  };
});

vi.mock("../lib/api-p8", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p8")>("../lib/api-p8");
  return {
    ...actual,
    reportPackExtrasApi: {
      ...actual.reportPackExtrasApi,
      settings: vi.fn(async () => ({ keep_days: 1095, link_days: 7 })),
      links: vi.fn(),
      revokeLink: vi.fn(),
      shareLink: vi.fn(),
    },
  };
});

import { api, type ReportPack } from "../lib/api";
import { reportPackExtrasApi, type ReportPackLink } from "../lib/api-p8";
import { ReportPacks } from "./ReportPacks";

const pack: ReportPack = {
  id: "pk-1",
  framework_id: "dpdp",
  framework_name: "DPDP Act 2023",
  period_from: "2026-10-01",
  period_to: "2026-10-31",
  generated_at: new Date(Date.now() - 86_400_000).toISOString(),
  generated_by_email: "owner@acme.example",
  trigger: "scheduled",
  summary: {
    total: 10,
    satisfied: 7,
    gaps: 1,
    manual: 2,
    unknown: 0,
  } as ReportPack["summary"],
  size_bytes: 2048,
  sha256: "abcdef0123456789abcdef",
  emailed_to: null,
};

const shared: ReportPackLink = {
  id: "l-9",
  pack_id: "pk-1",
  recipient: "Statutory auditor",
  created_at: new Date().toISOString(),
  expires_at: new Date(Date.now() + 86_400_000).toISOString(),
  downloads: 0,
  kind: "shared",
  created_by_email: "admin@acme.example",
};

const page = (role: string) =>
  render(
    <MemoryRouter>
      <ReportPacks
        session={{
          user_id: "u",
          tenant_id: "t",
          email: `${role}@acme.example`,
          role,
          may_view_evidence: false,
        }}
        onUnauthenticated={() => {}}
      />
    </MemoryRouter>,
  );

beforeEach(() => {
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  } as unknown as typeof ResizeObserver;
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("sharing a report pack on demand", () => {
  it("makes an expiring link, shows it to copy, lists it live and revokes it", async () => {
    vi.mocked(api.reportPacks).mockResolvedValue([pack]);
    vi.mocked(reportPackExtrasApi.links)
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([shared])
      .mockResolvedValue([{ ...shared, revoked_at: new Date().toISOString() }]);
    vi.mocked(reportPackExtrasApi.shareLink).mockResolvedValue({
      link: shared,
      path: "/public/report-packs/tok_abcdefghijklmnopqrstuvwxyz0123456789",
      url: "https://dlp.example.in/public/report-packs/tok_abcdefghijklmnopqrstuvwxyz0123456789",
    });
    vi.mocked(reportPackExtrasApi.revokeLink).mockResolvedValue({
      ...shared,
      revoked_at: new Date().toISOString(),
    });
    const writeText = vi.fn(async () => {});
    Object.assign(navigator, { clipboard: { writeText } });
    page("admin");

    fireEvent.click(
      await screen.findByRole("button", { name: "Share DPDP Act 2023 pack" }),
    );
    const sheet = await screen.findByRole("dialog");
    expect(
      within(sheet).getByText("No link to this pack works right now."),
    ).toBeTruthy();
    fireEvent.click(within(sheet).getByRole("radio", { name: "1 day" }));
    fireEvent.change(within(sheet).getByLabelText(/Who it.s for/), {
      target: { value: "Statutory auditor" },
    });
    await act(async () => {
      fireEvent.click(within(sheet).getByRole("button", { name: /Make link/ }));
    });
    expect(reportPackExtrasApi.shareLink).toHaveBeenCalledWith("pk-1", {
      days: 1,
      label: "Statutory auditor",
    });
    const field = (await within(sheet).findByLabelText(
      "Shared link",
    )) as HTMLInputElement;
    expect(field.value).toBe(
      "https://dlp.example.in/public/report-packs/tok_abcdefghijklmnopqrstuvwxyz0123456789",
    );
    await act(async () => {
      fireEvent.click(within(sheet).getByRole("button", { name: /Copy link/ }));
    });
    expect(writeText).toHaveBeenCalledWith(field.value);

    // The live list re-reads and shows it with its expiry, then revokes it.
    const live = await within(sheet).findByRole("region", {
      name: "Live links",
    });
    expect(await within(live).findByText("Statutory auditor")).toBeTruthy();
    expect(
      within(live).getByText(/shared by admin@acme\.example/),
    ).toBeTruthy();
    expect(within(live).getByText(/^Expires /)).toBeTruthy();
    fireEvent.click(within(live).getByRole("button", { name: "Revoke" }));
    await act(async () => {
      fireEvent.click(
        within(live).getByRole("button", { name: "Confirm revoke" }),
      );
    });
    expect(reportPackExtrasApi.revokeLink).toHaveBeenCalledWith("l-9");
    await waitFor(() =>
      expect(
        within(sheet).getByText("No link to this pack works right now."),
      ).toBeTruthy(),
    );
  });

  it("offers no Share to an auditor", async () => {
    vi.mocked(api.reportPacks).mockResolvedValue([pack]);
    vi.mocked(reportPackExtrasApi.links).mockResolvedValue([]);
    page("auditor");
    // The pack's History row (the frameworks table names it too).
    expect(
      (await screen.findAllByText("DPDP Act 2023", { selector: "div" })).length,
    ).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: /^Share / })).toBeNull();
  });
});

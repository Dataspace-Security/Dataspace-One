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

/*
 * gaps security L4: a report-pack link sent to the wrong person can be
 * revoked from History by an owner or admin; once revoked, the row says so
 * and offers no Revoke.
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

const link: ReportPackLink = {
  id: "l-1",
  pack_id: "pk-1",
  recipient: "wrong@elsewhere.example",
  created_at: new Date(Date.now() - 3_600_000).toISOString(),
  expires_at: new Date(Date.now() + 6 * 86_400_000).toISOString(),
  downloads: 0,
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

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("revoking a report-pack link", () => {
  it("an admin revokes a live link and the row then says it is revoked", async () => {
    vi.mocked(api.reportPacks).mockResolvedValue([pack]);
    vi.mocked(reportPackExtrasApi.links)
      .mockResolvedValueOnce([link])
      .mockResolvedValue([{ ...link, revoked_at: new Date().toISOString() }]);
    vi.mocked(reportPackExtrasApi.revokeLink).mockResolvedValue({
      ...link,
      revoked_at: new Date().toISOString(),
    });
    page("admin");

    const revoke = await screen.findByRole("button", {
      name: "Revoke link for wrong@elsewhere.example",
    });
    fireEvent.click(revoke);
    fireEvent.click(screen.getByRole("button", { name: "Confirm revoke" }));
    await waitFor(() =>
      expect(reportPackExtrasApi.revokeLink).toHaveBeenCalledWith("l-1"),
    );
    expect(await screen.findByText(/· revoked/)).toBeTruthy();
    expect(
      screen.queryByRole("button", { name: /Revoke link for/ }),
    ).toBeNull();
  });

  it("an auditor sees the link but no Revoke", async () => {
    vi.mocked(api.reportPacks).mockResolvedValue([pack]);
    vi.mocked(reportPackExtrasApi.links).mockResolvedValue([link]);
    page("auditor");
    expect(
      await screen.findByText(/Link sent to wrong@elsewhere.example/),
    ).toBeTruthy();
    expect(
      screen.queryByRole("button", { name: /Revoke link for/ }),
    ).toBeNull();
  });
});

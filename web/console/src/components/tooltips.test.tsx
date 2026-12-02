// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

/*
 * The console tooltip rule, on a sample of the controls it covers: each
 * sentence appears on keyboard focus or on hover, through the shared Hint,
 * not a native title a keyboard user never sees.
 */

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: { enforcement: vi.fn(), setEnforcement: vi.fn() },
  };
});

vi.mock("../lib/itOps", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/itOps")>("../lib/itOps");
  return {
    ...actual,
    itOpsApi: { retrievals: vi.fn(), requestRetrieval: vi.fn() },
  };
});

vi.mock("../lib/platformApi", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/platformApi")>(
      "../lib/platformApi",
    );
  return {
    ...actual,
    platformApi: { tenant: vi.fn(), catalogue: vi.fn() },
  };
});

import { api } from "../lib/api";
import { itOpsApi } from "../lib/itOps";
import { platformApi } from "../lib/platformApi";
import type { PlatformTenantDetail } from "../lib/platform";
import {
  EmergencyStopMenu,
  EmergencyStopNotices,
  ENGAGE_HINT,
  RELEASE_HINT,
  useEmergencyStop,
} from "./EmergencyStop";
import { DOWNLOAD_HINT, FileRetrievals, REQUEST_HINT } from "./FileRetrievals";
import { RowMenu } from "./RowMenu";
import {
  SUSPEND_REASON_HINT,
  TenantSheet,
} from "../pages/platform/TenantSheet";

// Radix measures an open tooltip; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

/** Focus the control, as a keyboard user's Tab does. */
async function focus(el: HTMLElement) {
  await act(async () => {
    fireEvent.focus(el);
  });
}

/** Move a mouse over the control, as a pointer user's hover does. */
async function hover(el: HTMLElement) {
  await act(async () => {
    fireEvent.pointerMove(el, { pointerType: "mouse" });
  });
}

/** The Overview hero's emergency stop: its ⋯ menu and the confirm. */
function StopHero() {
  const control = useEmergencyStop({ onUnauthenticated: () => {} });
  return (
    <>
      <EmergencyStopMenu isAdmin control={control} />
      <EmergencyStopNotices isAdmin control={control} />
    </>
  );
}

async function openStopMenu() {
  await act(async () => {
    fireEvent.pointerDown(
      await screen.findByRole("button", { name: "More actions" }),
      { button: 0 },
    );
  });
}

describe("emergency stop", () => {
  it("says what engaging does, on focus, and drops the old native title", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({ disabled: false });
    render(
      <MemoryRouter>
        <StopHero />
      </MemoryRouter>,
    );
    await vi.waitFor(() => expect(api.enforcement).toHaveBeenCalled());
    await openStopMenu();
    const engage = await screen.findByRole("menuitem", {
      name: "Engage emergency stop…",
    });
    expect(engage.getAttribute("title")).toBeNull();
    await focus(engage);
    expect((await screen.findAllByText(ENGAGE_HINT)).length).toBeGreaterThan(0);
  });

  it("says what releasing does, on hover", async () => {
    vi.mocked(api.enforcement).mockResolvedValue({
      disabled: true,
      reason: "bad bundle",
    });
    render(
      <MemoryRouter>
        <StopHero />
      </MemoryRouter>,
    );
    await screen.findByText(
      "Emergency stop engaged: nothing is being blocked.",
    );
    await openStopMenu();
    await hover(
      await screen.findByRole("menuitem", { name: "Release emergency stop" }),
    );
    expect((await screen.findAllByText(RELEASE_HINT)).length).toBeGreaterThan(
      0,
    );
  });
});

describe("file retrieval", () => {
  it("explains the request and the download", async () => {
    vi.mocked(itOpsApi.retrievals).mockResolvedValue({
      capability_enabled: true,
      can_retrieve: true,
      can_download: true,
      notify_employee: false,
      max_mb: 50,
      candidates: [
        {
          event_id: "e-1",
          path: "C:\\Users\\a\\payroll.xlsx",
          device_id: "d-1",
          hostname: "fin-01",
          occurred_at: "2026-11-20T10:00:00Z",
        },
      ],
      retrievals: [
        {
          id: "r-1",
          incident_id: "i-1",
          event_id: "e-2",
          device_id: "d-1",
          hostname: "fin-01",
          path: "C:\\Users\\a\\plan.docx",
          reason: "confirm what left",
          status: "uploaded",
          requested_at: "2026-11-20T10:00:00Z",
          expires_at: "2026-11-27T10:00:00Z",
          employee_notified: false,
        },
      ],
    });
    render(<FileRetrievals incidentId="i-1" resolved={false} />);

    await focus(
      await screen.findByRole("button", { name: "Request the original" }),
    );
    expect((await screen.findAllByText(REQUEST_HINT)).length).toBeGreaterThan(
      0,
    );

    await focus(screen.getByRole("button", { name: "Download" }));
    expect((await screen.findAllByText(DOWNLOAD_HINT)).length).toBeGreaterThan(
      0,
    );
  });
});

describe("legal request, on the platform tenant sheet", () => {
  it("labels the legal_hold reason Legal request and says it does not freeze the data", async () => {
    vi.mocked(platformApi.tenant).mockResolvedValue({
      id: "t-1",
      slug: "acme",
      name: "Acme",
      edition: "dlp",
      region: "ap-south-1",
      created_at: "2026-01-01T00:00:00Z",
      plan: "team",
      cycle: "monthly",
      seat_limit: 50,
      trial_ends_at: null,
      period_ends_at: null,
      suspended: false,
      suspended_at: null,
      suspended_reason: "",
      dunning_state: "",
      data_residency: "",
      users: 3,
      devices: 10,
      negotiated: false,
      custom_prices: null,
      entitlements: {},
      trial_live: false,
      plans: [],
    } satisfies PlatformTenantDetail);
    vi.mocked(platformApi.catalogue).mockResolvedValue({
      features: [],
    } as unknown as Awaited<ReturnType<typeof platformApi.catalogue>>);
    render(
      <TenantSheet
        slug="acme"
        onClose={() => {}}
        onChanged={() => {}}
        onSignedOut={() => {}}
      />,
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "Suspend workspace…" }),
    );
    const reason = screen.getByLabelText(
      "Reason shown to the owners",
    ) as HTMLSelectElement;
    const options = Array.from(reason.options);
    expect(options.map((o) => o.text)).toContain("Legal request");
    expect(options.map((o) => o.text)).not.toContain("Legal hold");
    // The label changed; the stored reason did not.
    expect(options.find((o) => o.text === "Legal request")?.value).toBe(
      "legal_hold",
    );
    await focus(reason);
    expect(
      (await screen.findAllByText(SUSPEND_REASON_HINT)).length,
    ).toBeGreaterThan(0);
    expect(SUSPEND_REASON_HINT).toContain("choosing Legal request does not");
  });
});

describe("row menu", () => {
  it("shows an item's explanation as a tooltip on focus, not a native title", async () => {
    render(
      <table>
        <tbody>
          <tr>
            <RowMenu
              subject="fin-01"
              items={[
                { id: "details", label: "View details" },
                {
                  id: "retire",
                  label: "Retire…",
                  danger: true,
                  title: "Revokes this device's certificates.",
                },
              ]}
              onAction={() => {}}
            />
          </tr>
        </tbody>
      </table>,
    );
    fireEvent.click(screen.getByRole("button", { name: "Actions for fin-01" }));
    const retire = screen.getByRole("menuitem", { name: "Retire…" });
    expect(retire.getAttribute("title")).toBeNull();
    await focus(retire);
    expect(
      (await screen.findAllByText("Revokes this device's certificates."))
        .length,
    ).toBeGreaterThan(0);
  });
});

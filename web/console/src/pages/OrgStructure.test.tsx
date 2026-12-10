// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";

/*
 * Tenant structure (PRD 15): an administrator adds a department under a
 * business unit and assigns devices; the list filter appears only once the
 * workspace has units; branding refuses a colour that is not #rrggbb.
 */

vi.mock("../lib/platformGaps", async (importOriginal) => {
  const real = await importOriginal<typeof import("../lib/platformGaps")>();
  return {
    ...real,
    platformApi: {
      orgUnits: vi.fn(),
      createOrgUnit: vi.fn(),
      deleteOrgUnit: vi.fn(),
      assignDevices: vi.fn(),
      branding: vi.fn(),
      saveBranding: vi.fn(),
      quotas: vi.fn(),
      uploadLogo: vi.fn(),
      removeLogo: vi.fn(),
    },
  };
});
vi.mock("../lib/api", async (importOriginal) => {
  const real = await importOriginal<typeof import("../lib/api")>();
  return { ...real, api: { ...real.api, devices: vi.fn() } };
});

import { api } from "../lib/api";
import { platformApi, orgQuery } from "../lib/platformGaps";
import { OrgStructure } from "./OrgStructure";
import { OrgFilter } from "../components/OrgFilter";
import { BrandingQuotas } from "./BrandingQuotas";

const m = vi.mocked(platformApi);
const admin = {
  user_id: "u",
  tenant_id: "t",
  email: "a@x",
  role: "admin",
  may_view_evidence: false,
};
const units = [
  {
    id: "bu1",
    kind: "business_unit" as const,
    name: "Retail",
    code: "",
    source: "console" as const,
    devices: 0,
    people: 0,
  },
  {
    id: "d1",
    kind: "department" as const,
    name: "Finance",
    code: "FIN",
    parent_id: "bu1",
    source: "directory" as const,
    devices: 1,
    people: 2,
  },
];

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Organisation structure", () => {
  it("adds a department under a business unit and assigns a device", async () => {
    m.orgUnits.mockResolvedValue({ units });
    vi.mocked(api.devices).mockResolvedValue([
      { ID: "dev1", Hostname: "fin-laptop-1", DepartmentID: "d1" } as never,
      { ID: "dev2", Hostname: "fin-laptop-2" } as never,
    ]);
    m.createOrgUnit.mockResolvedValue({
      ...units[1],
      id: "d2",
      name: "Payroll",
    } as never);
    m.assignDevices.mockResolvedValue({ updated: 1 });
    render(<OrgStructure session={admin} onUnauthenticated={vi.fn()} />);

    expect(await screen.findByText(/from the directory/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText("New department name"), {
      target: { value: "Payroll" },
    });
    fireEvent.keyDown(screen.getByLabelText("In business unit"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "Retail" }));
    fireEvent.click(screen.getByRole("button", { name: "Add department" }));
    await screen.findByText("Added Payroll.");
    expect(m.createOrgUnit).toHaveBeenCalledWith({
      kind: "department",
      name: "Payroll",
      code: "",
      parent_id: "bu1",
    });

    fireEvent.click(await screen.findByLabelText(/fin-laptop-2/));
    fireEvent.keyDown(screen.getByLabelText("Assign department"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "Finance" }));
    fireEvent.click(screen.getByRole("button", { name: /Assign 1 selected/ }));
    await screen.findByText("Updated 1 device.");
    expect(m.assignDevices).toHaveBeenCalledWith(["dev2"], {
      department_id: "d1",
    });
  });

  it("removes a unit only on the confirming second click", async () => {
    m.orgUnits.mockResolvedValue({ units });
    vi.mocked(api.devices).mockResolvedValue([]);
    m.deleteOrgUnit.mockResolvedValue(undefined as never);
    render(<OrgStructure session={admin} onUnauthenticated={vi.fn()} />);
    fireEvent.click(
      await screen.findByRole("button", { name: "Remove Finance" }),
    );
    expect(m.deleteOrgUnit).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Confirm remove" }));
    await screen.findByText(/Removed Finance/);
    expect(m.deleteOrgUnit).toHaveBeenCalledWith("d1");
  });

  it("filters lists only once the workspace has units", async () => {
    m.orgUnits.mockResolvedValueOnce({ units: [] });
    const { container } = render(<OrgFilter value={{}} onChange={vi.fn()} />);
    await vi.waitFor(() => expect(m.orgUnits).toHaveBeenCalled());
    expect(container.textContent).toBe("");
    cleanup();

    m.orgUnits.mockResolvedValueOnce({ units });
    const onChange = vi.fn();
    render(<OrgFilter value={{}} onChange={onChange} />);
    fireEvent.keyDown(await screen.findByLabelText("Department"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "Finance" }));
    expect(onChange).toHaveBeenCalledWith({ department_id: "d1" });
    expect(screen.queryByLabelText("Location")).toBeNull();
    expect(orgQuery({ department_id: "d1", location_id: null })).toBe(
      "department_id=d1",
    );
  });
});

describe("Branding and quotas", () => {
  it("refuses a colour that is not #rrggbb and saves a good one", async () => {
    m.branding.mockResolvedValue({
      product_name: "",
      primary_color: "",
      accent_color: "",
      has_logo: false,
    });
    m.quotas.mockResolvedValue({
      quotas: {
        max_devices: 100,
        max_api_calls_per_day: null,
        max_storage_bytes: null,
      },
      use: {
        devices: 12,
        api_calls_today: 40,
        storage_bytes: 2048,
        can_edit: false,
        set_by_platform: true,
      },
    });
    m.saveBranding.mockResolvedValue({
      product_name: "Alpha Shield",
      primary_color: "#0f766e",
      accent_color: "",
      has_logo: false,
    });
    render(<BrandingQuotas session={admin} onUnauthenticated={vi.fn()} />);

    expect(await screen.findByText("100 devices")).toBeTruthy();
    expect(screen.getAllByText("No limit")).toHaveLength(2);
    fireEvent.change(screen.getByLabelText("Product name"), {
      target: { value: "Alpha Shield" },
    });
    fireEvent.change(screen.getByLabelText("Main colour"), {
      target: { value: "teal" },
    });
    expect(screen.getByRole("alert").textContent).toMatch(/#rrggbb/);
    expect(
      (
        screen.getByRole("button", {
          name: "Save branding",
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
    fireEvent.change(screen.getByLabelText("Main colour"), {
      target: { value: "#0f766e" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save branding" }));
    await screen.findByText(/next policy publish/);
    expect(m.saveBranding).toHaveBeenCalledWith({
      product_name: "Alpha Shield",
      primary_color: "#0f766e",
      accent_color: "",
    });
  });
});

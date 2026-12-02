// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import type { TenantDomain } from "../lib/api-p3";

const list = vi.fn();
const setNetBIOS = vi.fn();
vi.mock("../lib/api-p3", async (orig) => {
  const real = await orig<typeof import("../lib/api-p3")>();
  return {
    ...real,
    domainsApi: {
      ...real.domainsApi,
      list: () => list(),
      setNetBIOS: (id: string, n: string) => setNetBIOS(id, n),
    },
  };
});

import { WindowsDomainsCard } from "./WindowsDomains";

const domain = (patch: Partial<TenantDomain>): TenantDomain => ({
  id: "d1",
  domain: "corp.example",
  token: "t",
  created_at: "",
  record_name: "corp.example",
  record_value: "x",
  ...patch,
});

beforeEach(() => {
  list.mockReset();
  setNetBIOS.mockReset();
});
afterEach(cleanup);

describe("WindowsDomainsCard (NEW-H2)", () => {
  it("lists only verified domains and saves an upper-cased mapping", async () => {
    list.mockResolvedValue([
      domain({ verified_at: "2026-11-01T00:00:00Z" }),
      domain({ id: "d2", domain: "pending.example" }),
    ]);
    setNetBIOS.mockResolvedValue(
      domain({ verified_at: "x", netbios_name: "CORP" }),
    );
    render(<WindowsDomainsCard canEdit />);
    const input = await screen.findByLabelText(
      "Windows domain for corp.example",
    );
    expect(screen.queryByText("pending.example")).toBeNull();
    fireEvent.change(input, { target: { value: "corp" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(setNetBIOS).toHaveBeenCalledWith("d1", "CORP"));
    expect((await screen.findByRole("status")).textContent).toContain(
      "CORP\\name now matches name@corp.example",
    );
  });

  it("refuses a name Windows could not have and offers removal of a mapping", async () => {
    list.mockResolvedValue([
      domain({ verified_at: "x", netbios_name: "CORP" }),
    ]);
    render(<WindowsDomainsCard canEdit />);
    const input = await screen.findByLabelText(
      "Windows domain for corp.example",
    );
    fireEvent.change(input, { target: { value: "has space" } });
    expect(screen.getByRole("alert").textContent).toContain(
      "1 to 15 characters",
    );
    expect(
      (screen.getByRole("button", { name: "Save" }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    fireEvent.change(input, { target: { value: "" } });
    expect(
      (
        screen.getByRole("button", {
          name: "Remove mapping",
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(false);
  });

  it("tells a non-admin who maps these, without listing anything", () => {
    render(<WindowsDomainsCard canEdit={false} />);
    expect(
      screen.getByText("An owner or administrator maps these."),
    ).toBeTruthy();
    expect(list).not.toHaveBeenCalled();
  });
});

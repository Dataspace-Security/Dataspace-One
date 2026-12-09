// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../lib/api";
import { AppControl } from "./AppControl";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("AppControl", () => {
  it("lists rules and adds one", async () => {
    vi.spyOn(api, "appRules").mockResolvedValue({
      rules: [{ id: "1", match: "name", value: "anydesk", created_at: "2026-12-09T00:00:00Z" }],
      max: 500,
    });
    const add = vi.spyOn(api, "addAppRule").mockResolvedValue({
      id: "2", match: "path", value: "/opt/x", created_at: "2026-12-09T00:00:00Z",
    });
    render(
      <MemoryRouter>
        <AppControl canEdit onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(await screen.findByText("anydesk")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Match by"), { target: { value: "path" } });
    fireEvent.change(screen.getByLabelText("Value"), { target: { value: "/opt/x" } });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    await waitFor(() => expect(add).toHaveBeenCalledWith({ match: "path", value: "/opt/x", note: "" }));
  });

  it("offers no changes to a non-admin", async () => {
    vi.spyOn(api, "appRules").mockResolvedValue({ rules: [], max: 500 });
    render(
      <MemoryRouter>
        <AppControl canEdit={false} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(await screen.findByText("No applications listed.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Add" })).toBeNull();
  });
});

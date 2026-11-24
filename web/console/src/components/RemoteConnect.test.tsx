// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";

vi.mock("../lib/remote", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/remote")>("../lib/remote");
  return {
    ...actual,
    remoteApi: { ...actual.remoteApi, start: vi.fn(), settings: vi.fn() },
  };
});

import { remoteApi } from "../lib/remote";
import { RemoteConnectAction, RemoteConnectDialog } from "./RemoteConnect";

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Remote connect dialog", () => {
  it("asks why, offers control only to those who may, and opens the session page", async () => {
    vi.mocked(remoteApi.start).mockResolvedValue({
      session: { id: "s-1" } as never,
      grant_token: "tok",
    });
    render(
      <MemoryRouter initialEntries={["/devices"]}>
        <Routes>
          <Route
            path="/devices"
            element={
              <RemoteConnectDialog
                deviceId="d-1"
                hostname="fin-laptop-7"
                can={["view", "control"]}
                unattendedAllowed={false}
                onClose={() => {}}
              />
            }
          />
          <Route path="/remote/:id" element={<p>viewer page</p>} />
        </Routes>
      </MemoryRouter>,
    );
    const ask = screen.getByText("Ask to connect") as HTMLButtonElement;
    expect(ask.disabled).toBe(true);
    expect(screen.queryByText(/Unattended/)).toBeNull();
    expect(screen.queryByText(/Remote shell/)).toBeNull();

    fireEvent.change(screen.getByLabelText("Why are you connecting?"), {
      target: { value: "Outlook will not open since the update" },
    });
    fireEvent.click(screen.getByLabelText(/control of the mouse and keyboard/));
    expect(screen.getByText(/second factor/)).toBeTruthy();
    expect(ask.disabled).toBe(false);
    fireEvent.click(ask);

    await waitFor(() => expect(screen.getByText("viewer page")).toBeTruthy());
    expect(remoteApi.start).toHaveBeenCalledWith({
      device_id: "d-1",
      reason: "Outlook will not open since the update",
      ticket: "",
      capabilities: ["view", "control"],
      unattended: false,
    });
  });

  it("is not offered while remote connect is off", async () => {
    vi.mocked(remoteApi.settings).mockResolvedValue({
      enabled: false,
      unattended_enabled: false,
      recording_enabled: false,
      recording_retention_days: 30,
      available: true,
      turn: false,
      can: [],
      owner: true,
    });
    render(
      <MemoryRouter>
        <RemoteConnectAction deviceId="d-1" hostname="h" />
      </MemoryRouter>,
    );
    await waitFor(() => expect(remoteApi.settings).toHaveBeenCalled());
    expect(screen.queryByText(/Remote/)).toBeNull();
  });
});

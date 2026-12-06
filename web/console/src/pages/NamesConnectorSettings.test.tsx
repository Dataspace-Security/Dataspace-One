// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { NamesConnectorSettings } from "./NamesConnectorSettings";

const connected = {
  connected: true,
  names: ["saved-name"],
  connection: {
    base_url: "https://names.example",
    connected_at: "2026-12-01T10:00:00Z",
    read_count: 1,
  },
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe.each([
  { kind: "vector", path: "/api/v1/vectors" },
  { kind: "saas", path: "/api/v1/saas" },
] as const)("$kind names connector", ({ kind, path }) => {
  it("only disconnects on confirmation and removes names when applied", async () => {
    let active = true;
    const fetch = vi.fn(async (_url: string, init?: RequestInit) => {
      if (init?.method === "DELETE") {
        active = false;
        return Response.json({ connected: false });
      }
      return Response.json(
        active ? connected : { connected: false, names: [] },
      );
    });
    vi.stubGlobal("fetch", fetch);
    render(
      <NamesConnectorSettings
        kind={kind}
        canEdit
        onUnauthenticated={vi.fn()}
      />,
    );
    await screen.findByText("saved-name");

    fireEvent.click(screen.getByRole("button", { name: "Disconnect" }));
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(fetch).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole("button", { name: "Disconnect" }));
    fireEvent.click(screen.getByRole("button", { name: "Disconnect source" }));
    await screen.findByText("Disconnected. Stored names were removed.");
    expect(screen.queryByText("saved-name")).toBeNull();
    expect(fetch).toHaveBeenCalledWith(
      path,
      expect.objectContaining({ method: "DELETE" }),
    );
  });

  it("keeps the existing names while disconnect waits for approval", async () => {
    const fetch = vi.fn(async (_url: string, init?: RequestInit) =>
      init?.method === "DELETE"
        ? Response.json(
            {
              approval_id: "a-1",
              status: "pending",
              message: "Second approver needed",
            },
            { status: 202 },
          )
        : Response.json(connected),
    );
    vi.stubGlobal("fetch", fetch);
    render(
      <NamesConnectorSettings
        kind={kind}
        canEdit
        onUnauthenticated={vi.fn()}
      />,
    );
    await screen.findByText("saved-name");
    fireEvent.click(screen.getByRole("button", { name: "Disconnect" }));
    fireEvent.click(screen.getByRole("button", { name: "Disconnect source" }));
    await screen.findByText("Second approver needed");
    expect(screen.queryByText("saved-name")).not.toBeNull();
  });
});

it("offers retry for a load failure but does not request admin-only data for viewers", async () => {
  const fetch = vi.fn(async () =>
    Response.json({ error: "Could not load connection" }, { status: 500 }),
  );
  vi.stubGlobal("fetch", fetch);
  const onUnauthenticated = vi.fn();
  const view = render(
    <NamesConnectorSettings
      kind="saas"
      canEdit={false}
      onUnauthenticated={onUnauthenticated}
    />,
  );
  expect(screen.queryByRole("button", { name: "Disconnect" })).toBeNull();
  expect(fetch).not.toHaveBeenCalled();

  view.rerender(
    <NamesConnectorSettings
      kind="saas"
      canEdit
      onUnauthenticated={onUnauthenticated}
    />,
  );
  await screen.findByText("Could not load connection");
  fetch.mockResolvedValueOnce(Response.json(connected));
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  await waitFor(() => expect(screen.queryByText("saved-name")).not.toBeNull());
});

// @vitest-environment jsdom
// E-1: the policy editor never loses work silently. A sidebar click, the
// browser's Back, Cancel and "← Policies" ask first while something is
// unsaved; a reload or a closed tab gets the browser's own prompt; and
// Ctrl/Cmd+S saves.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { Link, RouterProvider, createMemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      content: vi.fn(),
      customDetectors: vi.fn(),
      labels: vi.fn(),
      setPolicyStage: vi.fn(),
      deviceGroups: vi.fn(),
    },
    policyApi: {
      simulate: vi.fn(),
      create: vi.fn(),
      update: vi.fn(),
      setEnabled: vi.fn(),
    },
  };
});
vi.mock("../lib/destinations", () => ({
  destinationsApi: { list: vi.fn().mockResolvedValue([]) },
}));
vi.mock("../lib/api-p5", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p5")>("../lib/api-p5");
  return { ...actual, directoryGroups: () => Promise.resolve([]) };
});

import { api, policyApi } from "../lib/api";
import { emptyEditorState } from "../lib/policyForm";
import { PolicyEditor } from "./PolicyEditor";

beforeEach(() => {
  vi.mocked(api.content).mockResolvedValue({
    distributing: { confidence_ceilings: {} },
  } as never);
  vi.mocked(api.customDetectors).mockResolvedValue([]);
  vi.mocked(api.labels).mockResolvedValue([]);
  vi.mocked(api.deviceGroups).mockResolvedValue([]);
  vi.mocked(api.setPolicyStage).mockResolvedValue(undefined as never);
  vi.mocked(policyApi.create).mockResolvedValue({ ID: "new-1" } as never);
  vi.mocked(policyApi.setEnabled).mockResolvedValue(undefined as never);
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function mount() {
  const state = emptyEditorState();
  state.channels = ["usb"];
  const router = createMemoryRouter(
    [
      {
        path: "/policies/new",
        element: (
          <>
            <Link to="/devices">Devices in the sidebar</Link>
            <PolicyEditor
              initial={state}
              onSaved={() => void router.navigate("/policies")}
              onCancel={() => void router.navigate("/policies")}
              back={{
                label: "Policies",
                to: "/policies",
                onBack: () => void router.navigate("/policies"),
              }}
            />
          </>
        ),
      },
      { path: "/policies", element: <p>Policy list</p> },
      { path: "/devices", element: <p>Devices page</p> },
    ],
    { initialEntries: ["/policies", "/policies/new"], initialIndex: 1 },
  );
  render(<RouterProvider router={router} />);
  return router;
}

/** Types a name, which is unsaved work. */
function typeName(name: string) {
  fireEvent.click(screen.getByRole("tab", { name: /Review & save/ }));
  fireEvent.change(screen.getByLabelText("Name"), {
    target: { value: name },
  });
}

describe("leaving the editor with unsaved changes", () => {
  it("leaves at once while nothing has been changed", async () => {
    mount();
    fireEvent.click(
      screen.getByRole("link", { name: "Devices in the sidebar" }),
    );
    expect(await screen.findByText("Devices page")).toBeTruthy();
  });

  it("asks before a sidebar click leaves, and stays when asked to", async () => {
    const router = mount();
    typeName("Customer lists to USB");
    fireEvent.click(
      screen.getByRole("link", { name: "Devices in the sidebar" }),
    );
    const dialog = await screen.findByRole("alertdialog", {
      name: "Leave without saving?",
    });
    expect(dialog.textContent).toContain(
      "Your changes to “Customer lists to USB” are not saved.",
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Stay and keep editing" }),
    );
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(router.state.location.pathname).toBe("/policies/new");
    expect((screen.getByLabelText("Name") as HTMLInputElement).value).toBe(
      "Customer lists to USB",
    );
  });

  it("leaves when confirmed, and asks on the browser's Back too", async () => {
    const router = mount();
    typeName("Customer lists to USB");
    await act(async () => {
      void router.navigate(-1);
    });
    await screen.findByRole("alertdialog", { name: "Leave without saving?" });
    fireEvent.click(
      screen.getByRole("button", { name: "Leave without saving" }),
    );
    expect(await screen.findByText("Policy list")).toBeTruthy();
  });

  it("asks before Cancel and the back link discard the work", async () => {
    mount();
    typeName("Customer lists to USB");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await screen.findByRole("alertdialog", { name: "Leave without saving?" });
    fireEvent.click(
      screen.getByRole("button", { name: "Stay and keep editing" }),
    );
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    fireEvent.click(screen.getByRole("link", { name: "Policies" }));
    await screen.findByRole("alertdialog", { name: "Leave without saving?" });
    fireEvent.click(
      screen.getByRole("button", { name: "Leave without saving" }),
    );
    expect(await screen.findByText("Policy list")).toBeTruthy();
    // Exactly one confirm: the router did not ask again on the way out.
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("asks the browser to confirm a reload or a closed tab", () => {
    mount();
    const before = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(before);
    expect(before.defaultPrevented).toBe(false);
    typeName("Customer lists to USB");
    const after = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(after);
    expect(after.defaultPrevented).toBe(true);
  });
});

describe("Ctrl/Cmd+S", () => {
  it("saves the policy, and the save leaves without asking", async () => {
    mount();
    typeName("Customer lists to USB");
    fireEvent.keyDown(window, { key: "s", ctrlKey: true });
    await waitFor(() => expect(policyApi.create).toHaveBeenCalledTimes(1));
    expect(await screen.findByText("Policy list")).toBeTruthy();
    expect(screen.queryByRole("alertdialog")).toBeNull();
  });

  it("works with ⌘ on a Mac", async () => {
    mount();
    typeName("Customer lists to USB");
    fireEvent.keyDown(window, { key: "S", metaKey: true });
    await waitFor(() => expect(policyApi.create).toHaveBeenCalledTimes(1));
  });
});

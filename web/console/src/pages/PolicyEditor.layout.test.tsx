// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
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
    api: { content: vi.fn(), customDetectors: vi.fn(), setPolicyStage: vi.fn() },
    policyApi: { simulate: vi.fn(), create: vi.fn(), update: vi.fn() },
  };
});
vi.mock("../lib/destinations", () => ({
  destinationsApi: { list: vi.fn().mockResolvedValue([]) },
}));

import { api, policyApi } from "../lib/api";
import { emptyEditorState } from "../lib/policyForm";
import { PolicyEditor } from "./PolicyEditor";

beforeEach(() => {
  vi.mocked(api.content).mockResolvedValue({
    distributing: { confidence_ceilings: {} },
  } as never);
  vi.mocked(api.customDetectors).mockResolvedValue([]);
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function mount() {
  const state = emptyEditorState();
  state.channels = ["usb"];
  return render(
    <MemoryRouter>
      <PolicyEditor initial={state} onSaved={() => {}} onCancel={() => {}} />
    </MemoryRouter>,
  );
}

describe("the editor's five steps", () => {
  it("keeps every field, each on its step", () => {
    mount();
    expect(screen.getAllByRole("tab")).toHaveLength(5);
    expect(screen.getByLabelText("Classification label")).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: /Where it goes/ }));
    expect(screen.getByLabelText("Hostnames")).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: /Who it applies to/ }));
    expect(screen.getByLabelText("Users")).toBeTruthy();
    expect(screen.getByLabelText("Applications")).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: /Review & save/ }));
    expect(screen.getByLabelText("Name")).toBeTruthy();
    expect(screen.getByLabelText("Evaluation order")).toBeTruthy();
    expect(
      screen.getByRole("checkbox", {
        name: "Enabled — included in the next published bundle",
      }),
    ).toBeTruthy();
  });

  it("takes the author to the name when it is missing, and saves nothing", async () => {
    mount();
    fireEvent.click(screen.getByRole("button", { name: /Create policy in/ }));
    await waitFor(() =>
      expect(
        screen.getByRole("tab", { name: /^5\. Review & save/, selected: true }),
      ).toBeTruthy(),
    );
    expect(screen.getByText("Give the policy a name.")).toBeTruthy();
    expect(policyApi.create).not.toHaveBeenCalled();
  });

  it("moves with Next and Back through the steps in order", () => {
    mount();
    fireEvent.click(screen.getByRole("button", { name: /Next: Where it goes/ }));
    expect(
      screen.getByRole("tab", { name: /^2\. Where it goes/, selected: true }),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    expect(
      screen.getByRole("tab", { name: /^1\. What data/, selected: true }),
    ).toBeTruthy();
  });
});

// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { SessionInfo } from "../lib/api";
import { Requests } from "./Requests";

vi.mock("./Approvals", () => ({
  Approvals: ({ embedded }: { embedded?: boolean }) => (
    <p data-testid="approvals-panel">exceptions:{String(!!embedded)}</p>
  ),
}));
vi.mock("./ChangeApprovals", () => ({
  ChangeApprovals: ({ embedded }: { embedded?: boolean }) => (
    <p data-testid="change-approvals-panel">changes:{String(!!embedded)}</p>
  ),
}));
vi.mock("./patch/Approve", () => ({
  ApprovalsPanel: () => <p data-testid="patch-approvals-panel">patches</p>,
}));

const ownerSession: SessionInfo = {
  user_id: "u1",
  email: "owner@acme.test",
  role: "owner",
  tenant_id: "t1",
  may_view_evidence: true,
};

afterEach(cleanup);

describe("Requests unified queue", () => {
  it("renders all three tabs and defaults to Exceptions", () => {
    render(
      <MemoryRouter initialEntries={["/requests"]}>
        <Requests session={ownerSession} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(screen.getByRole("heading", { name: "Requests" })).toBeTruthy();
    expect(
      screen
        .getByRole("tab", { name: "Exceptions" })
        .getAttribute("data-state"),
    ).toBe("active");
    expect(screen.getByRole("tab", { name: "Change approvals" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Patch approvals" })).toBeTruthy();
    expect(screen.getByTestId("approvals-panel").textContent).toBe(
      "exceptions:true",
    );
  });

  it("opens Change approvals and Patch approvals from query tab", () => {
    render(
      <MemoryRouter initialEntries={["/requests?tab=changes"]}>
        <Requests session={ownerSession} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(
      screen
        .getByRole("tab", { name: "Change approvals" })
        .getAttribute("data-state"),
    ).toBe("active");
    expect(screen.getByTestId("change-approvals-panel").textContent).toBe(
      "changes:true",
    );

    cleanup();
    render(
      <MemoryRouter initialEntries={["/requests?tab=patches"]}>
        <Requests session={ownerSession} onUnauthenticated={() => {}} />
      </MemoryRouter>,
    );
    expect(
      screen
        .getByRole("tab", { name: "Patch approvals" })
        .getAttribute("data-state"),
    ).toBe("active");
    expect(screen.getByTestId("patch-approvals-panel").textContent).toBe(
      "patches",
    );
  });
});

// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { ApiError } from "../lib/api";
import { recoverStepUp } from "../lib/stepUp";
import { StepUpPrompt } from "./StepUpPrompt";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";

vi.stubGlobal(
  "fetch",
  vi.fn(() => Promise.reject(new Error("offline"))),
);

afterEach(cleanup);

describe("the step-up prompt", () => {
  it("opens above a dialog that is already open, and its controls work there", async () => {
    render(
      <MemoryRouter>
        <Dialog open>
          <DialogContent>
            <DialogTitle>Get a code</DialogTitle>
            <button type="button">Show code</button>
          </DialogContent>
        </Dialog>
        <StepUpPrompt />
      </MemoryRouter>,
    );
    const refusal = new ApiError(403, "step up", "step_up_required", {
      code: "step_up_required",
      error: "step up",
      factor_fresh: true,
      enrolled: true,
      action: "enforcement.kill_switch",
    });
    let settled: unknown;
    await act(async () => {
      recoverStepUp(refusal, () => Promise.resolve("ok"))?.then(
        (v) => (settled = v),
        (e) => (settled = e),
      );
    });
    const prompt = await screen.findByRole("dialog", { name: /Confirm/ });
    // The dialog underneath is hidden from assistive tech while the prompt
    // is up (Radix's modal stacking), which is itself the point.
    const getCode = screen
      .getByText("Get a code")
      .closest("[role=dialog]") as HTMLElement;
    expect(getCode).toBeTruthy();
    // Portalled after the open dialog, so it stacks above it…
    expect(
      getCode.compareDocumentPosition(prompt) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    // …and it is not inside the other dialog's tree.
    expect(getCode.contains(prompt)).toBe(false);
    // Its Cancel answers the prompt (the refusal goes back to the page).
    await act(async () => {
      fireEvent.click(
        screen.getAllByRole("button", { name: "Cancel" }).at(-1)!,
      );
    });
    await vi.waitFor(() => expect(settled).toBe(refusal));
    expect(screen.queryByRole("dialog", { name: /Confirm/ })).toBeNull();
  });

  it("offers Set up now when the account has no second factor, and it opens the two-step settings", async () => {
    function Where() {
      const l = useLocation();
      return <p data-testid="where">{l.pathname + l.hash}</p>;
    }
    render(
      <MemoryRouter initialEntries={["/settings/security"]}>
        <Routes>
          <Route path="*" element={<Where />} />
        </Routes>
        <StepUpPrompt />
      </MemoryRouter>,
    );
    const refusal = new ApiError(403, "step up", "step_up_required", {
      code: "step_up_required",
      error: "step up",
      factor_fresh: false,
      enrolled: false,
      action: "identity.oidc_update",
    });
    let settled: unknown;
    await act(async () => {
      recoverStepUp(refusal, () => Promise.resolve("ok"))?.then(
        (v) => (settled = v),
        (e) => (settled = e),
      );
    });
    await screen.findByRole("dialog", { name: /Confirm/ });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Set up now" }));
    });
    await vi.waitFor(() => expect(settled).toBe(refusal));
    expect(screen.getByTestId("where").textContent).toBe(
      "/settings/sign-in#two-step",
    );
    expect(screen.queryByRole("dialog", { name: /Confirm/ })).toBeNull();
  });
});

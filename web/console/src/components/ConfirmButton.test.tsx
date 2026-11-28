// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { ConfirmButton } from "./ui";

afterEach(cleanup);

// Regression: Delete on a policy, detector, dataset, fingerprint and
// destination acted on the first click.
describe("ConfirmButton", () => {
  it("does nothing on the first click and acts on the second", () => {
    const onConfirm = vi.fn();
    render(<ConfirmButton label="Delete" onConfirm={onConfirm} />);

    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    expect(onConfirm).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Confirm delete" }));
    expect(onConfirm).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("button", { name: "Delete" })).toBeTruthy();
  });

  it("disarms when focus leaves or Escape is pressed", () => {
    const onConfirm = vi.fn();
    render(<ConfirmButton label="Delete" onConfirm={onConfirm} />);

    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    fireEvent.blur(screen.getByRole("button", { name: "Confirm delete" }));
    expect(screen.getByRole("button", { name: "Delete" })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    fireEvent.keyDown(screen.getByRole("button", { name: "Confirm delete" }), {
      key: "Escape",
    });
    expect(screen.getByRole("button", { name: "Delete" })).toBeTruthy();
    expect(onConfirm).not.toHaveBeenCalled();
  });

  it("draws a danger button in the red tint until armed, then the filled confirm", () => {
    render(<ConfirmButton label="Delete" danger onConfirm={() => {}} />);
    const b = screen.getByRole("button", { name: "Delete" });
    expect(b.getAttribute("data-intent")).toBe("danger");
    expect(b.getAttribute("data-variant")).toBe("outline");
    fireEvent.click(b);
    const armed = screen.getByRole("button", { name: "Confirm delete" });
    expect(armed.getAttribute("data-variant")).toBe("destructive");
    expect(armed.getAttribute("data-intent")).toBeNull();
  });
});

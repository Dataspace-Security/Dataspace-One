// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { RecoveryCodesSection } from "./TwoStep";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("RecoveryCodesSection", () => {
  it("says withdrawn codes must be replaced", () => {
    const onMint = vi.fn();
    render(
      <RecoveryCodesSection
        state={{ unused: 0, revoked: true }}
        minting={false}
        onMint={onMint}
        onDone={() => {}}
      />,
    );
    expect(screen.getByText(/recovery codes were withdrawn/i)).toBeTruthy();
    expect(screen.getByText("No unused codes.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Make new codes" }));
    expect(onMint).toHaveBeenCalledOnce();
  });

  it("counts unused codes without a warning", () => {
    render(
      <RecoveryCodesSection
        state={{ unused: 7, revoked: false }}
        minting={false}
        onMint={() => {}}
        onDone={() => {}}
      />,
    );
    expect(screen.getByText("7 unused codes.")).toBeTruthy();
    expect(screen.queryByText(/withdrawn/i)).toBeNull();
  });

  it("shows new codes once until they are acknowledged", () => {
    const onDone = vi.fn();
    render(
      <RecoveryCodesSection
        state={{ unused: 10, revoked: false }}
        newCodes={["ABCD-EFGH-JKLM-NPQR", "STUV-WXYZ-2345-6789"]}
        minting={false}
        onMint={() => {}}
        onDone={onDone}
      />,
    );
    const list = screen.getByRole("list", { name: "New recovery codes" });
    expect(list.textContent).toContain("ABCD-EFGH-JKLM-NPQR");
    expect(screen.getByText(/will not be shown again/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "I have saved them" }));
    expect(onDone).toHaveBeenCalledOnce();
  });
});

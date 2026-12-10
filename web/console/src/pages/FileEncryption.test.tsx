// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as apiModule from "../lib/api";
import { FileEncryption } from "./FileEncryption";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("FileEncryption", () => {
  it("lists keys and lets an owner rotate", async () => {
    vi.spyOn(apiModule.api, "fileKeys").mockResolvedValue({
      keys: [
        { id: "0123456789", created_at: "2026-12-09T00:00:00Z", current: true },
      ],
    });
    const rotate = vi
      .spyOn(apiModule.api, "rotateFileKey")
      .mockResolvedValue({ id: "x" });
    render(<FileEncryption isOwner onUnauthenticated={() => {}} />);
    expect(await screen.findByText("(current)")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Rotate key" }));
    await waitFor(() => expect(rotate).toHaveBeenCalled());
  });

  it("offers no rotation or recovery to an admin", async () => {
    vi.spyOn(apiModule.api, "fileKeys").mockResolvedValue({ keys: [] });
    render(<FileEncryption isOwner={false} onUnauthenticated={() => {}} />);
    await screen.findByText(/No key yet/);
    expect(screen.queryByRole("button", { name: "Rotate key" })).toBeNull();
    expect(screen.queryByLabelText("Encrypted file")).toBeNull();
  });
});

// @vitest-environment jsdom
// PRD 46: the owner's support bundle button. Nothing can be prepared until
// the consent statement is ticked; the chosen sections are what is sent;
// non-owners and workspaces without the feature see no card.
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import {
  SupportBundleCard,
  supportBundleApi,
  type SupportBundle,
} from "./SupportBundleCard";
import { ApiError } from "../lib/api";

afterEach(cleanup);

function fakeApi(over: Partial<typeof supportBundleApi> = {}) {
  const created: SupportBundle = {
    id: "b1",
    state: "pending",
    sections: ["health", "versions"],
    consent_email: "owner@acme.example",
    created_at: "2026-12-10T10:00:00Z",
    size_bytes: 0,
    sha256: "",
    redactions: 0,
    expires_at: "2026-12-17T10:00:00Z",
  };
  return {
    sections: vi.fn().mockResolvedValue({
      sections: [
        { name: "versions", title: "Versions", contains: "Server version." },
        { name: "health", title: "Health", contains: "Readiness." },
        { name: "logs", title: "Recent logs", contains: "Last lines." },
      ],
      consent_text: "I agree to produce a support bundle.",
      note: "",
    }),
    list: vi.fn().mockResolvedValue([]),
    create: vi.fn().mockResolvedValue(created),
    downloadURL: supportBundleApi.downloadURL,
    ...over,
  };
}

describe("SupportBundleCard", () => {
  it("needs consent, then sends only the chosen sections", async () => {
    const api = fakeApi();
    render(<SupportBundleCard isOwner api={api} />);
    const button = await screen.findByRole("button", {
      name: "Prepare support bundle",
    });
    expect((button as HTMLButtonElement).disabled).toBe(true);

    fireEvent.click(screen.getByLabelText(/Recent logs/));
    fireEvent.click(
      screen.getByLabelText("I agree to produce a support bundle."),
    );
    expect((button as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(button);

    await waitFor(() =>
      expect(api.create).toHaveBeenCalledWith(["versions", "health"], ""),
    );
    expect(await screen.findByText(/Consent recorded/)).toBeTruthy();
    expect(screen.getByText("being prepared…")).toBeTruthy();
  });

  it("is not shown to someone who is not the owner", () => {
    const api = fakeApi();
    const { container } = render(
      <SupportBundleCard isOwner={false} api={api} />,
    );
    expect(container.textContent).toBe("");
    expect(api.sections).not.toHaveBeenCalled();
  });

  it("hides itself when the operator has not offered it", async () => {
    const api = fakeApi({
      sections: vi.fn().mockRejectedValue(new ApiError(404, "not available")),
    });
    const { container } = render(<SupportBundleCard isOwner api={api} />);
    await waitFor(() => expect(api.sections).toHaveBeenCalled());
    expect(container.textContent).toBe("");
  });

  it("offers the download of a ready bundle", async () => {
    const ready: SupportBundle = {
      id: "b9",
      state: "ready",
      sections: ["versions"],
      consent_email: "owner@acme.example",
      created_at: "2026-12-10T10:00:00Z",
      size_bytes: 4096,
      sha256: "abcdef0123456789",
      redactions: 7,
      expires_at: "2026-12-17T10:00:00Z",
    };
    render(
      <SupportBundleCard
        isOwner
        api={fakeApi({ list: vi.fn().mockResolvedValue([ready]) })}
      />,
    );
    const link = await screen.findByRole("link", { name: "Download" });
    expect(link.getAttribute("href")).toBe(
      "/api/v1/support-bundles/b9/download",
    );
    expect(screen.getByText(/7 values removed/)).toBeTruthy();
  });
});

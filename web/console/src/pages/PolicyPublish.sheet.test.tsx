// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      bundlePending: vi.fn(),
      rolloutStatus: vi.fn(),
      publishBundle: vi.fn(),
    },
  };
});

import { api } from "../lib/api";
import { pilotEmptyWarning } from "../lib/stages";
import { ReviewPublishSheet } from "./PolicyPublish";

const scope = {
  name: "All devices",
  contents_recorded: true,
  pending: 2,
};

function ringsWith(pilotDevices: number) {
  return {
    rings: [
      { ring: 0, name: "pilot", devices: pilotDevices, pinned: 0 },
      { ring: 1, name: "canary", devices: 5, pinned: 0 },
    ],
    recent: [],
    enforcement: { disabled: false },
  };
}

function mount() {
  return render(
    <MemoryRouter>
      <ReviewPublishSheet
        groups={[]}
        bundles={[]}
        preview={undefined}
        previewBusy={true}
        previewError={undefined}
        onPreview={() => {}}
        onClose={() => {}}
        onPublished={() => {}}
        onUnauthenticated={() => {}}
      />
    </MemoryRouter>,
  );
}

async function toConfirm() {
  const note = await screen.findByLabelText("Change note (required)");
  fireEvent.change(note, { target: { value: "Tighten the card rule" } });
  fireEvent.click(screen.getByText("Continue to publish"));
}

beforeEach(() => {
  vi.mocked(api.bundlePending).mockResolvedValue({
    scope,
    scopes: [scope],
    changes: [],
    policy_count: 3,
    classifier_count: 0,
    policies: {},
    can_publish: true,
  } as never);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("pilotEmptyWarning", () => {
  it("only warns for an empty pilot ring on a speed that waits", () => {
    const empty = [{ ring: 0, devices: 0 }];
    expect(pilotEmptyWarning(empty, "standard")).toMatch(/0 devices/);
    expect(pilotEmptyWarning(empty, "cautious")).toMatch(/until someone promotes/);
    expect(pilotEmptyWarning(empty, "emergency")).toBeUndefined();
    expect(pilotEmptyWarning([{ ring: 0, devices: 1 }], "standard")).toBeUndefined();
    expect(pilotEmptyWarning(undefined, "standard")).toBeUndefined();
  });
});

describe("ReviewPublishSheet", () => {
  it("says the publish waits at the pilot ring when it has 0 devices", async () => {
    vi.mocked(api.rolloutStatus).mockResolvedValue(ringsWith(0) as never);
    mount();
    await toConfirm();
    expect(
      await screen.findByText(
        /pilot ring has 0 devices \(across all scopes\), so this publish will wait at the pilot ring until someone promotes it/,
      ),
    ).toBeTruthy();
  });

  it("stays quiet when the pilot ring has devices", async () => {
    vi.mocked(api.rolloutStatus).mockResolvedValue(ringsWith(4) as never);
    mount();
    await toConfirm();
    await screen.findByText("Publish v1");
    expect(screen.queryByText(/pilot ring has 0 devices/)).toBeNull();
  });
});

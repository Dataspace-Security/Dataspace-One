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

import { api, type DeviceGroup } from "../lib/api";
import { GroupPicker } from "../components/GroupPicker";
import { ownBundleGroupsWarning } from "../lib/protection";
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

function mount(groups: DeviceGroup[] = []) {
  return render(
    <MemoryRouter>
      <ReviewPublishSheet
        groups={groups}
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

const branch: DeviceGroup = {
  ID: "g-branch",
  TenantID: "t",
  Name: "branch-laptops",
  CreatedAt: "2026-01-01T00:00:00Z",
  own_bundle_version: 7,
};
const kiosks: DeviceGroup = {
  ID: "g-kiosks",
  TenantID: "t",
  Name: "kiosks",
  CreatedAt: "2026-01-01T00:00:00Z",
  own_bundle_version: 4,
};
const office: DeviceGroup = {
  ID: "g-office",
  TenantID: "t",
  Name: "head-office",
  CreatedAt: "2026-01-01T00:00:00Z",
};

function pendingWithOwn(own: { device_group_id: string; name: string; version: number }[]) {
  vi.mocked(api.bundlePending).mockResolvedValue({
    scope,
    scopes: [scope],
    changes: [],
    policy_count: 3,
    classifier_count: 0,
    policies: {},
    can_publish: true,
    own_bundle_groups: own,
  } as never);
}

describe("groups with their own bundle", () => {
  it("words the warning for one group and for several", () => {
    expect(ownBundleGroupsWarning([])).toBeUndefined();
    expect(ownBundleGroupsWarning(undefined)).toBeUndefined();
    expect(
      ownBundleGroupsWarning([{ device_group_id: "a", name: "branch-laptops", version: 7 }]),
    ).toBe("1 group has its own bundle and won't get this: branch-laptops");
    expect(
      ownBundleGroupsWarning([
        { device_group_id: "a", name: "branch-laptops", version: 7 },
        { device_group_id: "b", name: "kiosks", version: 4 },
      ]),
    ).toBe("2 groups have their own bundle and won't get this: branch-laptops, kiosks");
  });

  it("warns on a tenant-wide publish, naming the groups it will not reach", async () => {
    vi.mocked(api.rolloutStatus).mockResolvedValue(ringsWith(4) as never);
    pendingWithOwn([
      { device_group_id: branch.ID, name: branch.Name, version: 7 },
      { device_group_id: kiosks.ID, name: kiosks.Name, version: 4 },
    ]);
    mount([branch, kiosks, office]);
    expect(
      await screen.findByText(
        "2 groups have their own bundle and won't get this: branch-laptops, kiosks",
      ),
    ).toBeTruthy();
  });

  it("says nothing when no group has its own bundle", async () => {
    vi.mocked(api.rolloutStatus).mockResolvedValue(ringsWith(4) as never);
    pendingWithOwn([]);
    mount([office]);
    await screen.findByLabelText("Change note (required)");
    expect(screen.queryByText(/won't get this/)).toBeNull();
  });

  it("drops the warning and notes the group when publishing to that group", async () => {
    vi.mocked(api.rolloutStatus).mockResolvedValue(ringsWith(4) as never);
    pendingWithOwn([{ device_group_id: branch.ID, name: branch.Name, version: 7 }]);
    mount([branch, office]);
    await screen.findByText(/won't get this: branch-laptops/);
    fireEvent.change(screen.getByLabelText("Publish to"), {
      target: { value: branch.ID },
    });
    expect(
      await screen.findByText(
        "Has its own bundle v7: tenant-wide publishes don't reach it",
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/won't get this/)).toBeNull();

    fireEvent.change(screen.getByLabelText("Publish to"), {
      target: { value: office.ID },
    });
    expect(screen.queryByText(/Has its own bundle/)).toBeNull();
  });

  it("notes the group in the group picker, and not a group that runs the tenant-wide bundle", () => {
    const { rerender } = render(
      <GroupPicker groups={[branch, office]} value={branch.ID} onChange={() => {}} canCreate={false} />,
    );
    const note = screen.getByText(
      "Has its own bundle v7: tenant-wide publishes don't reach it",
    );
    expect(note.getAttribute("tabindex")).toBe("0");
    rerender(
      <GroupPicker groups={[branch, office]} value={office.ID} onChange={() => {}} canCreate={false} />,
    );
    expect(screen.queryByText(/Has its own bundle/)).toBeNull();
    rerender(
      <GroupPicker groups={[branch, office]} value="" onChange={() => {}} canCreate={false} />,
    );
    expect(screen.queryByText(/Has its own bundle/)).toBeNull();
  });
});

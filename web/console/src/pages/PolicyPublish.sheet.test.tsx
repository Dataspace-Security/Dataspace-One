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
    expect(pilotEmptyWarning(empty, "cautious")).toMatch(
      /until someone promotes/,
    );
    expect(pilotEmptyWarning(empty, "emergency")).toBeUndefined();
    expect(
      pilotEmptyWarning([{ ring: 0, devices: 1 }], "standard"),
    ).toBeUndefined();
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

function pendingWithOwn(
  own: { device_group_id: string; name: string; version: number }[],
) {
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
      ownBundleGroupsWarning([
        { device_group_id: "a", name: "branch-laptops", version: 7 },
      ]),
    ).toBe("1 group has its own bundle and won't get this: branch-laptops");
    expect(
      ownBundleGroupsWarning([
        { device_group_id: "a", name: "branch-laptops", version: 7 },
        { device_group_id: "b", name: "kiosks", version: 4 },
      ]),
    ).toBe(
      "2 groups have their own bundle and won't get this: branch-laptops, kiosks",
    );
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
    pendingWithOwn([
      { device_group_id: branch.ID, name: branch.Name, version: 7 },
    ]);
    mount([branch, office]);
    await screen.findByText(/won't get this: branch-laptops/);
    fireEvent.keyDown(screen.getByLabelText("Publish to"), {
      key: "ArrowDown",
    });
    fireEvent.click(
      screen.getByRole("option", { name: `Device group: ${branch.Name}` }),
    );
    expect(
      await screen.findByText(
        "Has its own bundle v7: tenant-wide publishes don't reach it",
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/won't get this/)).toBeNull();

    fireEvent.keyDown(screen.getByLabelText("Publish to"), {
      key: "ArrowDown",
    });
    fireEvent.click(
      screen.getByRole("option", { name: `Device group: ${office.Name}` }),
    );
    expect(screen.queryByText(/Has its own bundle/)).toBeNull();
  });

  it("notes the group in the group picker, and not a group that runs the tenant-wide bundle", () => {
    const { rerender } = render(
      <GroupPicker
        groups={[branch, office]}
        value={branch.ID}
        onChange={() => {}}
        canCreate={false}
      />,
    );
    const note = screen.getByText(
      "Has its own bundle v7: tenant-wide publishes don't reach it",
    );
    expect(note.getAttribute("tabindex")).toBe("0");
    rerender(
      <GroupPicker
        groups={[branch, office]}
        value={office.ID}
        onChange={() => {}}
        canCreate={false}
      />,
    );
    expect(screen.queryByText(/Has its own bundle/)).toBeNull();
    rerender(
      <GroupPicker
        groups={[branch, office]}
        value=""
        onChange={() => {}}
        canCreate={false}
      />,
    );
    expect(screen.queryByText(/Has its own bundle/)).toBeNull();
  });
});

describe("an empty publish", () => {
  const warningText =
    "This publish carries 0 enabled policies: devices in scope will stop enforcing and detecting by policy.";

  function pendingWith(policyCount: number) {
    vi.mocked(api.bundlePending).mockResolvedValue({
      scope,
      scopes: [scope],
      changes: [],
      policy_count: policyCount,
      classifier_count: 0,
      policies: {},
      can_publish: true,
      own_bundle_groups: [],
    } as never);
  }

  it("warns, and keeps Publish off until the admin ticks I understand", async () => {
    vi.mocked(api.rolloutStatus).mockResolvedValue(ringsWith(4) as never);
    vi.mocked(api.publishBundle).mockResolvedValue({ version: 1 } as never);
    pendingWith(0);
    mount();
    await toConfirm();

    expect(await screen.findByText(warningText)).toBeTruthy();
    const publish = screen.getByRole("button", {
      name: "Publish v1",
    }) as HTMLButtonElement;
    expect(publish.disabled).toBe(true);

    const tick = screen.getByRole("checkbox", {
      name: "I understand",
    }) as HTMLInputElement;
    fireEvent.click(tick);
    expect(publish.disabled).toBe(false);
    fireEvent.click(publish);
    await vi.waitFor(() => expect(api.publishBundle).toHaveBeenCalled());
    expect(vi.mocked(api.publishBundle).mock.calls[0]).toEqual([
      undefined,
      "Tighten the card rule",
      "standard",
      true,
    ]);
  });

  it("does not carry the tick over a trip back to the review", async () => {
    vi.mocked(api.rolloutStatus).mockResolvedValue(ringsWith(4) as never);
    pendingWith(0);
    mount();
    await toConfirm();
    fireEvent.click(
      await screen.findByRole("checkbox", { name: "I understand" }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Back" }));
    fireEvent.click(screen.getByText("Continue to publish"));
    const tick = (await screen.findByRole("checkbox", {
      name: "I understand",
    })) as HTMLInputElement;
    expect(tick.checked).toBe(false);
    expect(
      (screen.getByRole("button", { name: "Publish v1" }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
  });

  it("asks nothing extra, and sends no allow_empty, when policies ship", async () => {
    vi.mocked(api.rolloutStatus).mockResolvedValue(ringsWith(4) as never);
    vi.mocked(api.publishBundle).mockResolvedValue({ version: 1 } as never);
    pendingWith(3);
    mount();
    await toConfirm();
    const publish = (await screen.findByRole("button", {
      name: "Publish v1",
    })) as HTMLButtonElement;
    expect(screen.queryByText(warningText)).toBeNull();
    expect(screen.queryByRole("checkbox", { name: "I understand" })).toBeNull();
    expect(publish.disabled).toBe(false);
    fireEvent.click(publish);
    await vi.waitFor(() => expect(api.publishBundle).toHaveBeenCalled());
    expect(vi.mocked(api.publishBundle).mock.calls[0]?.[3]).toBe(false);
  });
});

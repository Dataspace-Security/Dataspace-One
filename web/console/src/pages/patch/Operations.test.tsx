// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as apiModule from "../../lib/api";
import { patchOpsApi, type DeadLetter } from "../../lib/patchOps";
import { ruleSummary } from "../../lib/patchLive";
import {
  BlackoutsCard,
  DeadLettersCard,
  EncryptionCard,
  RuleHoldsCard,
  StopsCard,
} from "./Operations";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

Element.prototype.scrollIntoView = vi.fn();

const noop = () => {};

function devices() {
  vi.spyOn(apiModule.api, "devices").mockResolvedValue([
    { ID: "d1", Hostname: "BLR-07" },
  ] as unknown as apiModule.Device[]);
  vi.spyOn(apiModule.api, "deviceGroups").mockResolvedValue([]);
}

describe("StopsCard", () => {
  it("shows the operator's stop and stops one device with a reason", async () => {
    devices();
    vi.spyOn(patchOpsApi, "stops").mockResolvedValue({
      global: true,
      workspace: { halted: false },
      devices: [],
    });
    const halt = vi
      .spyOn(patchOpsApi, "setDeviceHalt")
      .mockResolvedValue(undefined);
    render(<StopsCard isAdmin onUnauthenticated={noop} />);
    expect(
      await screen.findByText(/stopped patch installs in every workspace/),
    ).toBeTruthy();
    const button = screen.getByRole("button", {
      name: "Stop installs on this device",
    });
    await waitFor(() => {
      fireEvent.keyDown(screen.getByLabelText("Device"), {
        key: "ArrowDown",
      });
      expect(screen.getByRole("option", { name: "BLR-07" })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("option", { name: "BLR-07" }));
    expect((button as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/Reason/), {
      target: { value: "investigating a crash" },
    });
    fireEvent.click(button);
    await waitFor(() =>
      expect(halt).toHaveBeenCalledWith("d1", true, "investigating a crash"),
    );
  });
});

describe("BlackoutsCard", () => {
  it("lists blackouts and adds a weekly one", async () => {
    devices();
    vi.spyOn(patchOpsApi, "blackouts").mockResolvedValue({
      blackouts: [
        {
          id: "b1",
          name: "Diwali",
          kind: "holiday",
          calendar: "India",
          timezone: "Asia/Kolkata",
          recurrence: "yearly",
          starts_local: "2026-11-08T00:00",
          ends_local: "2026-11-10T00:00",
          days: [],
          allow_emergency: false,
          created_by: "ada",
          active_now: true,
        },
      ],
    });
    const create = vi
      .spyOn(patchOpsApi, "createBlackout")
      .mockResolvedValue({} as never);
    render(<BlackoutsCard isAdmin onUnauthenticated={noop} />);
    expect(await screen.findByText(/Diwali \(holiday, India\)/)).toBeTruthy();
    expect(screen.getByText("In force")).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", { name: "Add a blackout or holiday" }),
    );
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "Friday afternoons" },
    });
    fireEvent.keyDown(screen.getByLabelText("Repeats"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "Every week" }));
    fireEvent.click(screen.getByLabelText("fri"));
    fireEvent.change(screen.getByLabelText("From"), {
      target: { value: "13:00" },
    });
    fireEvent.change(screen.getByLabelText("Until"), {
      target: { value: "18:00" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(create).toHaveBeenCalledWith(
        expect.objectContaining({
          name: "Friday afternoons",
          recurrence: "weekly",
          days: ["fri"],
          day_start: "13:00",
          day_end: "18:00",
        }),
      ),
    );
  });
});

const letter: DeadLetter = {
  deployment_id: "d-1",
  deployment_name: "Chrome 131",
  package_id: "pkg",
  endpoint_id: "e1",
  hostname: "BLR-07",
  attempts: 1,
  failure_class: "pre_script",
  failure_label: "Pre-install script",
  retryable: false,
  detail: "pre-install script exited 3",
  exit_code: 3,
  dead_lettered_at: "2026-12-10T00:00:00Z",
  scripts: [
    {
      phase: "pre",
      script_id: "s",
      version: 1,
      exit_code: 3,
      output: "service busy",
    },
  ],
};

describe("DeadLettersCard", () => {
  it("explains the failure and acts only with a reason", async () => {
    vi.spyOn(patchOpsApi, "deadLetters").mockResolvedValue({
      dead_letters: [letter],
    });
    vi.spyOn(patchOpsApi, "diagnostics").mockResolvedValue({ diagnostics: [] });
    const act = vi
      .spyOn(patchOpsApi, "deadLetterAction")
      .mockResolvedValue(undefined);
    const diag = vi
      .spyOn(patchOpsApi, "requestDiagnostics")
      .mockResolvedValue({} as never);
    render(<DeadLettersCard isAdmin onUnauthenticated={noop} />);
    expect(await screen.findByText("Pre-install script")).toBeTruthy();
    expect(
      screen.getByText(/pre-install script exited 3: service busy/),
    ).toBeTruthy();
    const retry = screen.getByRole("button", {
      name: "Retry",
    }) as HTMLButtonElement;
    expect(retry.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText(/Reason/), {
      target: { value: "fixed the service" },
    });
    fireEvent.click(retry);
    await waitFor(() =>
      expect(act).toHaveBeenCalledWith("retry", letter, "fixed the service"),
    );
    fireEvent.click(screen.getByRole("button", { name: "Diagnostics" }));
    await waitFor(() =>
      expect(diag).toHaveBeenCalledWith("e1", "d-1", "fixed the service"),
    );
  });

  it("offers no actions to a reader", async () => {
    vi.spyOn(patchOpsApi, "deadLetters").mockResolvedValue({
      dead_letters: [letter],
    });
    vi.spyOn(patchOpsApi, "diagnostics").mockResolvedValue({ diagnostics: [] });
    render(<DeadLettersCard isAdmin={false} onUnauthenticated={noop} />);
    expect(await screen.findByText("Pre-install script")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
  });
});

describe("EncryptionCard", () => {
  const data = {
    policy: { require_encryption: true, remediate_windows: true },
    devices: [
      {
        device_id: "d1",
        hostname: "BLR-07",
        os: "windows",
        encrypted: "off" as const,
        volumes: [],
        escrowed: 1,
        gap: true,
      },
    ],
  };
  it("shows the gap and only an owner may read a recovery key", async () => {
    vi.spyOn(patchOpsApi, "encryption").mockResolvedValue(data);
    vi.spyOn(patchOpsApi, "encryptionRequests").mockResolvedValue({
      requests: [],
    });
    vi.spyOn(patchOpsApi, "escrowedKeys").mockResolvedValue({
      keys: [
        {
          id: "k1",
          kind: "bitlocker",
          volume: "C:",
          protector_id: "{AAA}",
          escrowed_at: "2026-12-10T00:00:00Z",
        },
      ],
    });
    const read = vi.spyOn(patchOpsApi, "readKey").mockResolvedValue({
      id: "k1",
      kind: "bitlocker",
      volume: "C:",
      protector_id: "{AAA}",
      escrowed_at: "",
      secret: "111111-222222",
    });
    const enable = vi
      .spyOn(patchOpsApi, "requestEnable")
      .mockResolvedValue({} as never);
    const { unmount } = render(
      <EncryptionCard isAdmin canReadKeys={false} onUnauthenticated={noop} />,
    );
    expect(await screen.findByText("off (gap)")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Keys" }));
    expect(await screen.findByText(/protector \{AAA\}/)).toBeTruthy();
    expect(
      screen.queryByRole("button", { name: "Show recovery key" }),
    ).toBeNull();
    fireEvent.change(screen.getByLabelText(/Reason/), {
      target: { value: "policy" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Turn BitLocker on" }));
    await waitFor(() => expect(enable).toHaveBeenCalledWith("d1", "policy"));
    unmount();

    render(<EncryptionCard isAdmin canReadKeys onUnauthenticated={noop} />);
    await screen.findByText("off (gap)");
    fireEvent.click(screen.getByRole("button", { name: "Keys" }));
    fireEvent.change(screen.getByLabelText(/Reason/), {
      target: { value: "locked out at boot" },
    });
    fireEvent.click(
      await screen.findByRole("button", { name: "Show recovery key" }),
    );
    await waitFor(() =>
      expect(read).toHaveBeenCalledWith("d1", "k1", "locked out at boot"),
    );
    expect(await screen.findByText("111111-222222")).toBeTruthy();
  });
});

describe("RuleHoldsCard and rule summaries", () => {
  it("holds a product version", async () => {
    vi.spyOn(patchOpsApi, "ruleHolds").mockResolvedValue({ holds: [] });
    const create = vi
      .spyOn(patchOpsApi, "createRuleHold")
      .mockResolvedValue({} as never);
    render(<RuleHoldsCard isAdmin onUnauthenticated={noop} />);
    expect(await screen.findByText("No holds.")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Product"), {
      target: { value: "Chrome" },
    });
    fireEvent.change(screen.getByLabelText("Version (empty: all)"), {
      target: { value: "131.0.1" },
    });
    fireEvent.change(screen.getByLabelText("Why"), {
      target: { value: "crashes on start" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Hold" }));
    await waitFor(() =>
      expect(create).toHaveBeenCalledWith({
        vendor: "",
        product: "Chrome",
        version: "131.0.1",
        reason: "crashes on start",
      }),
    );
  });

  it("says vendor, product and Patch Tuesday in words", () => {
    expect(
      ruleSummary({
        name: "x",
        enabled: true,
        classifications: ["security"],
        severities: [],
        kev_only: false,
        delay_hours: 0,
        max_ring: 0,
        speed: "standard",
        vendors: ["Microsoft"],
        trigger: "patch_tuesday",
        patch_tuesday_offset_days: 2,
        kev_fast_track: true,
      }),
    ).toBe(
      "security updates from Microsoft to the pilot ring 2 days after Patch Tuesday; known-exploited fixes go at once",
    );
  });
});

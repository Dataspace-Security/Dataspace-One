// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../lib/api";
import { DeviceGroups, describeRule } from "./DeviceGroups";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const fields = {
  fields: [
    { name: "os", label: "Operating system" },
    { name: "tag", label: "Tag" },
  ],
};

describe("DeviceGroups", () => {
  it("lists static and dynamic groups with their rule and member count", async () => {
    vi.spyOn(api, "deviceGroups").mockResolvedValue([
      {
        ID: "g1",
        TenantID: "t",
        Name: "lab",
        CreatedAt: "",
        kind: "static",
        member_count: 3,
      },
      {
        ID: "g2",
        TenantID: "t",
        Name: "linux servers",
        CreatedAt: "",
        kind: "dynamic",
        priority: 10,
        member_count: 7,
        rule: {
          match: "all",
          conditions: [
            { field: "os", op: "eq", value: "linux" },
            { field: "tag", op: "eq", value: "server" },
          ],
        },
      },
    ]);
    vi.spyOn(api, "groupFields").mockResolvedValue(fields);
    render(<DeviceGroups canEdit onUnauthenticated={() => {}} />);
    expect(await screen.findByText("linux servers")).toBeTruthy();
    expect(screen.getByText("os is linux and tag is server")).toBeTruthy();
    expect(screen.getByText("7")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Edit rule" })).toHaveLength(
      1,
    );
  });

  it("builds a rule with a live count and creates the group", async () => {
    vi.spyOn(api, "deviceGroups").mockResolvedValue([]);
    vi.spyOn(api, "groupFields").mockResolvedValue(fields);
    const preview = vi.spyOn(api, "previewGroupRule").mockResolvedValue({
      matching: 4,
      pinned: 1,
      sample: ["web-1", "web-2"],
    });
    const create = vi.spyOn(api, "createDynamicGroup").mockResolvedValue({
      ID: "g",
      TenantID: "t",
      Name: "linux",
      CreatedAt: "",
    });
    render(<DeviceGroups canEdit onUnauthenticated={() => {}} />);
    fireEvent.click(
      await screen.findByRole("button", { name: "New dynamic group" }),
    );
    fireEvent.change(screen.getByLabelText("Group name"), {
      target: { value: "linux" },
    });
    fireEvent.change(screen.getByLabelText("Value 1"), {
      target: { value: "linux" },
    });
    await waitFor(() =>
      expect(preview).toHaveBeenCalledWith({
        match: "all",
        conditions: [{ field: "os", op: "eq", value: "linux" }],
      }),
    );
    expect(
      await screen.findByText(/4 devices match now, of which 1 stay/),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Create group" }));
    await waitFor(() =>
      expect(create).toHaveBeenCalledWith(
        "linux",
        {
          match: "all",
          conditions: [{ field: "os", op: "eq", value: "linux" }],
        },
        100,
      ),
    );
  });

  it("offers no editing to a non-admin", async () => {
    vi.spyOn(api, "deviceGroups").mockResolvedValue([]);
    render(<DeviceGroups canEdit={false} onUnauthenticated={() => {}} />);
    await waitFor(() =>
      expect(
        screen.queryByRole("button", { name: "New dynamic group" }),
      ).toBeNull(),
    );
  });

  it("describes any-of rules and exists checks", () => {
    expect(
      describeRule({
        match: "any",
        conditions: [
          { field: "tag", op: "exists", value: "" },
          { field: "os", op: "ne", value: "linux" },
        ],
      }),
    ).toBe("tag is known or os is not linux");
  });
});

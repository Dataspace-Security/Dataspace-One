// @vitest-environment jsdom
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { scriptsApi } from "../lib/scripts";
import { serversApi } from "../lib/servers";
import { Servers } from "./Servers";

Element.prototype.scrollIntoView = vi.fn();

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const cluster = {
  id: "c1",
  name: "erp",
  min_healthy: 1,
  hook_timeout_minutes: 30,
  pre_hook_script_id: "s1",
  health_checks: [
    { type: "db_connect" as const, name: "postgres://db-1:5432" },
  ],
  members: [
    { device_id: "d1", hostname: "app-1", position: 0 },
    { device_id: "d2", hostname: "app-2", position: 1 },
  ],
};

describe("Servers", () => {
  it("shows clusters with their order, checks and hooks", async () => {
    vi.spyOn(serversApi, "clusters").mockResolvedValue({ clusters: [cluster] });
    render(<Servers canEdit onUnauthenticated={() => {}} />);
    expect(await screen.findByText("erp")).toBeTruthy();
    expect(
      screen.getByText(/app-1, app-2\. At least 1 kept in service/),
    ).toBeTruthy();
    expect(
      screen.getByText(/Database answers postgres:\/\/db-1:5432/),
    ).toBeTruthy();
  });

  it("creates a cluster with a health check and a drain hook, never offering high-tier scripts", async () => {
    vi.spyOn(serversApi, "clusters").mockResolvedValue({ clusters: [] });
    vi.spyOn(serversApi, "servers").mockResolvedValue({
      servers: [
        {
          device_id: "d1",
          hostname: "app-1",
          os: "linux",
          os_version: "",
          clusters: [],
          listening: [],
        },
        {
          device_id: "d2",
          hostname: "app-2",
          os: "linux",
          os_version: "",
          clusters: [],
          listening: [],
        },
      ],
    });
    vi.spyOn(scriptsApi, "library").mockResolvedValue({
      scripts: [
        { id: "s1", name: "Drain from HAProxy", current: { tier: "change" } },
        { id: "s2", name: "Reinstall everything", current: { tier: "high" } },
      ],
    } as never);
    const save = vi.spyOn(serversApi, "saveCluster").mockResolvedValue(cluster);
    render(<Servers canEdit onUnauthenticated={() => {}} />);
    fireEvent.click(await screen.findByRole("button", { name: "New cluster" }));
    fireEvent.change(screen.getByLabelText("Cluster name"), {
      target: { value: "erp" },
    });
    fireEvent.click(await screen.findByLabelText("app-1"));
    fireEvent.click(screen.getByLabelText("app-2"));
    fireEvent.click(screen.getByRole("button", { name: "Add check" }));
    fireEvent.keyDown(screen.getByLabelText("Check 1 type"), {
      key: "ArrowDown",
    });
    fireEvent.click(screen.getByRole("option", { name: "Local URL answers" }));
    fireEvent.change(screen.getByLabelText("Check 1 target"), {
      target: { value: "http://localhost/health" },
    });
    fireEvent.keyDown(screen.getByLabelText("Drain hook"), {
      key: "ArrowDown",
    });
    const drainOption = await screen.findByRole("option", {
      name: "Drain from HAProxy",
    });
    expect(
      screen.queryByRole("option", { name: "Reinstall everything" }),
    ).toBeNull();
    fireEvent.click(drainOption);
    fireEvent.click(screen.getByRole("button", { name: "Save cluster" }));
    await waitFor(() =>
      expect(save).toHaveBeenCalledWith(
        {
          name: "erp",
          members: ["d1", "d2"],
          min_healthy: 1,
          health_checks: [{ type: "http_ok", name: "http://localhost/health" }],
          pre_hook_script_id: "s1",
          post_hook_script_id: undefined,
        },
        undefined,
      ),
    );
  });

  it("shows a rolling run's progress per member and retries a paused one", async () => {
    vi.spyOn(serversApi, "clusters").mockResolvedValue({ clusters: [cluster] });
    vi.spyOn(serversApi, "rollingRuns").mockResolvedValue({
      runs: [
        {
          id: "r1",
          cluster_id: "c1",
          cluster_name: "erp",
          package_id: "KB1",
          deployment_id: "dep",
          state: "paused",
          current_index: 1,
          reason: "x",
          created_at: "",
          detail: "app-2: Health checks failed",
        },
      ],
    });
    vi.spyOn(serversApi, "rollingRun").mockResolvedValue({
      id: "r1",
      cluster_id: "c1",
      cluster_name: "erp",
      package_id: "KB1",
      deployment_id: "dep",
      state: "paused",
      current_index: 1,
      reason: "x",
      created_at: "",
      steps: [
        { position: 0, device_id: "d1", hostname: "app-1", state: "done" },
        {
          position: 1,
          device_id: "d2",
          hostname: "app-2",
          state: "failed",
          detail: "Health checks failed after the update: answered 503",
        },
      ],
    });
    const retry = vi
      .spyOn(serversApi, "retryRollingRun")
      .mockResolvedValue({} as never);
    render(<Servers canEdit onUnauthenticated={() => {}} />);
    fireEvent.click(screen.getByRole("tab", { name: "Rolling runs" }));
    fireEvent.click(
      await screen.findByRole("button", { name: /erp · KB1 · Paused/ }),
    );
    expect(
      await screen.findByText("1 of 2 members done. Deployment dep."),
    ).toBeTruthy();
    expect(
      screen.getByText(
        /app-2: Failed — Health checks failed after the update: answered 503/,
      ),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Retry this member" }));
    await waitFor(() => expect(retry).toHaveBeenCalledWith("r1"));
  });

  it("lists observed and declared dependencies", async () => {
    vi.spyOn(serversApi, "clusters").mockResolvedValue({ clusters: [] });
    vi.spyOn(serversApi, "servers").mockResolvedValue({ servers: [] });
    vi.spyOn(serversApi, "dependencies").mockResolvedValue({
      dependencies: [
        {
          from_device: "d1",
          from_hostname: "app-1",
          to_device: "d3",
          to_hostname: "db-1",
          port: 5432,
          source: "observed",
        },
        {
          id: "x",
          from_device: "d2",
          from_hostname: "app-2",
          to_device: "d3",
          to_hostname: "db-1",
          service: "erp db",
          source: "declared",
        },
      ],
    });
    render(<Servers canEdit onUnauthenticated={() => {}} />);
    fireEvent.click(screen.getByRole("tab", { name: "Dependencies" }));
    expect(await screen.findByText("Observed")).toBeTruthy();
    expect(screen.getByText("Declared (erp db)")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Remove" })).toHaveLength(1);
  });
});

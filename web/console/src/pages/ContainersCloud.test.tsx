// @vitest-environment jsdom
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ContainersCloud, total } from "./ContainersCloud";

const answers: Record<string, unknown> = {
  "/api/v1/containers/images": {
    images: [
      {
        ref: "ghcr.io/team/web",
        digest: "sha256:" + "a".repeat(64),
        source: "registry",
        tags: ["2.0"],
        signature: "unsigned",
        summary: {
          critical: 1,
          high: 0,
          medium: 0,
          low: 0,
          unknown: 1,
          kev: 1,
          worst: "critical",
        },
        scanned_at: "2026-12-01T00:00:00Z",
        production_allowed: false,
        reasons: ["no verified signature (unsigned)"],
      },
    ],
  },
  "/api/v1/containers/recommendations": {
    recommendations: [
      {
        image: "ghcr.io/team/web@sha256:a",
        current: "docker.io/library/debian:12.1",
        suggest: "docker.io/library/debian:12.8",
        reason:
          "a newer tag of the same base image has fewer known vulnerabilities",
        fewer: 2,
      },
    ],
  },
  "/api/v1/containers/remediations": {
    remediations: [
      {
        id: "r1",
        ref: "ghcr.io/team/web",
        cve: "CVE-2024-0001",
        status: "rebuild_needed",
        opened_digest: "sha256:" + "a".repeat(64),
      },
    ],
  },
  "/api/v1/k8s/clusters": {
    clusters: [
      {
        id: "c1",
        name: "prod",
        api_url: "https://k8s.example",
        write_enabled: false,
        inventory: {
          version: "v1.29.4",
          nodes: [{ name: "n1", device_id: "d1" }, { name: "n2" }],
          addons: [{ kind: "dns", name: "coredns", version: "v1.11.1" }],
          readiness: {
            ready: false,
            target: "1.30",
            issues: [
              {
                severity: "blocker",
                kind: "skew",
                subject: "n2",
                detail: "kubelet too old",
              },
            ],
          },
        },
      },
    ],
  },
  "/api/v1/cloud/managed": {
    services: [
      {
        provider: "aws",
        resource_id: "arn:x",
        kind: "rds",
        name: "orders",
        region: "ap-south-1",
        data: {
          version: "15.4",
          engine: "postgres",
          pending: [{ action: "system-update", applicable: true }],
        },
      },
    ],
  },
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("ContainersCloud", () => {
  it("shows findings, promotion, advice, rebuilds, readiness and provider updates", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async (url: string) =>
          new Response(
            JSON.stringify(answers[String(url).split("?")[0] ?? ""] ?? {}),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
      ),
    );
    render(<ContainersCloud onUnauthenticated={() => {}} />);
    await waitFor(() =>
      screen.getByText(/2 \(worst critical\), 1 known exploited/),
    );
    screen.getByText("not allowed");
    screen.getByText(
      /move from docker.io\/library\/debian:12.1 to docker.io\/library\/debian:12.8/,
    );
    screen.getByText(/CVE-2024-0001: rebuild needed/);
    screen.getByText(/2 nodes \(1 running the agent\)/);
    screen.getByText(/1 blocker\(s\)/);
    screen.getByText(/pending: system-update/);
  });

  it("counts every severity", () => {
    expect(
      total({ critical: 1, high: 2, medium: 3, low: 4, unknown: 5, kev: 9 }),
    ).toBe(15);
    expect(total(undefined)).toBe(0);
  });
});

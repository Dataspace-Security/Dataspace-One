// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { OfferedTemplates } from "./OfferedTemplates";

const offered = {
  templates: [
    {
      id: "t1",
      partner_id: "p1",
      partner_name: "Acme MSSP",
      kind: "policies",
      name: "Baseline",
      description: "USB and print",
      created_at: "2026-12-01T00:00:00Z",
      latest_version: 2,
      overridable: ["stage"],
      adoptions: 0,
      adopted_version: 1,
    },
  ],
};

const version = {
  version: {
    template_id: "t1",
    version: 2,
    document: {
      kind: "dssone.policies/v1",
      policies: [
        {
          name: "Block USB",
          severity: "high",
          eval_order: 10,
          enabled: true,
          stage: "notify",
        },
      ],
    },
    overridable: ["stage"],
    notes: "tighter",
    published_at: "2026-12-02T00:00:00Z",
    published_by: "admin@acme.example",
  },
  adoption: null,
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("OfferedTemplates", () => {
  it("shows an available upgrade, lets only allowed fields be set, and previews before adopting", async () => {
    const fetch = vi.fn(async (url: string, init?: RequestInit) => {
      if (url.includes("/adopt?mode=plan")) {
        return Response.json({
          version: 2,
          overrides: {},
          dropped: null,
          plan: {
            valid: true,
            summary: { update: 1 },
            changes: [{ name: "Block USB", action: "update" }],
          },
        });
      }
      if (url.endsWith("/api/v1/partner-templates"))
        return Response.json(offered);
      if (init?.method === undefined || init.method === "GET")
        return Response.json(version);
      return Response.json({});
    });
    vi.stubGlobal("fetch", fetch);
    render(<OfferedTemplates canEdit onUnauthenticated={vi.fn()} />);

    await screen.findByText("version 2 available");
    fireEvent.click(screen.getByRole("button", { name: "Review" }));
    await screen.findByLabelText("Block USB stage");
    // Severity is not overridable in this version: shown, not editable.
    expect(screen.queryByLabelText("Block USB severity")).toBeNull();

    const adopt = screen.getByRole("button", {
      name: "Adopt version 2",
    }) as HTMLButtonElement;
    expect(adopt.disabled).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await screen.findByText("Ready to adopt");
    expect(
      (
        screen.getByRole("button", {
          name: "Adopt version 2",
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(false);
  });

  it("offers nothing to change without permission", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) =>
        Response.json(
          url.endsWith("/api/v1/partner-templates") ? offered : version,
        ),
      ),
    );
    render(<OfferedTemplates canEdit={false} onUnauthenticated={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Review" }));
    await screen.findByText("Block USB");
    expect(screen.queryByLabelText("Block USB stage")).toBeNull();
    expect(screen.queryByRole("button", { name: "Preview" })).toBeNull();
  });
});

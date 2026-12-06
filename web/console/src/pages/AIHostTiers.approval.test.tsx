// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { AIHostTiers } from "./AIHostTiers";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it.each(["manual edit", "URL import"])(
  "does not report a pending %s as applied",
  async (operation) => {
    const fetch = vi.fn(async (path: string, init?: RequestInit) => {
      if (init?.method === "PUT" || init?.method === "POST") {
        return Response.json(
          {
            approval_id: "a-1",
            status: "pending",
            message: "Second approver needed",
          },
          { status: 202 },
        );
      }
      if (path === "/api/v1/ai-host-tiers") {
        return Response.json({
          hosts: [{ host: "ai.example", tier: "enterprise" }],
        });
      }
      return Response.json({ enabled: false, hosts: [] });
    });
    vi.stubGlobal("fetch", fetch);
    render(<AIHostTiers canEdit onUnauthenticated={vi.fn()} />);
    const host = (await screen.findByRole("textbox", {
      name: /^Host$/,
    })) as HTMLInputElement;
    if (operation === "URL import") {
      fireEvent.change(screen.getByLabelText("Tier source"), {
        target: { value: "https://tiers.example" },
      });
      const token = screen.getByLabelText("Read token") as HTMLInputElement;
      fireEvent.change(token, { target: { value: "private-token" } });
      fireEvent.click(screen.getByRole("button", { name: "Read tiers" }));
      await screen.findByText("Second approver needed");
      expect(token.value).toBe("");
      expect(screen.queryByText(/Read \S+ hosts/)).toBeNull();
      expect(host.value).toBe("ai.example");
    } else {
      fireEvent.change(host, { target: { value: "new.example" } });
      fireEvent.click(screen.getByRole("button", { name: "Save" }));
      await screen.findByText("Second approver needed");
      expect(host.value).toBe("new.example");
      expect(screen.queryByText("Saved.")).toBeNull();
    }
  },
);

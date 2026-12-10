// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as tm from "../lib/threatModel";
import { splitInline } from "../lib/threatModel";
import { ThreatModelPage } from "./ThreatModel";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("splitInline", () => {
  it("reads code, bold and links, keeping only web addresses", () => {
    expect(
      splitInline("a `x|y` **b** [doc](docs/X.md) [w](https://e.example)"),
    ).toEqual([
      { kind: "text", text: "a " },
      { kind: "code", text: "x|y" },
      { kind: "text", text: " " },
      { kind: "bold", text: "b" },
      { kind: "text", text: " " },
      { kind: "link", text: "doc", href: undefined },
      { kind: "text", text: " " },
      { kind: "link", text: "w", href: "https://e.example" },
    ]);
  });
});

describe("ThreatModelPage", () => {
  it("renders sections, tables and lists, and no markup from the text", async () => {
    vi.spyOn(tm.threatModelApi, "get").mockResolvedValue({
      title: "DSS One platform threat model (PRD 52)",
      blocks: [
        {
          kind: "heading",
          level: 2,
          text: "STRIDE per component",
          id: "stride-per-component",
        },
        {
          kind: "paragraph",
          text: "Signed with `Ed25519`. <img src=x onerror=alert(1)>",
        },
        {
          kind: "table",
          header: ["Threat", "Mitigation", "Residual"],
          rows: [
            ["**Forged updates**", "Signed tickets", "MSI relies on the hash"],
          ],
        },
        { kind: "list", items: ["a new agent command"] },
      ],
    });
    const { container } = render(
      <ThreatModelPage onUnauthenticated={() => {}} />,
    );
    expect(
      await screen.findByRole("heading", {
        name: "DSS One platform threat model (PRD 52)",
      }),
    ).toBeTruthy();
    expect(
      screen
        .getByRole("link", { name: "STRIDE per component" })
        .getAttribute("href"),
    ).toBe("#stride-per-component");
    expect(screen.getByText("Forged updates").tagName).toBe("STRONG");
    expect(screen.getByText("Ed25519").tagName).toBe("CODE");
    expect(screen.getByText("a new agent command")).toBeTruthy();
    expect(container.querySelector("img")).toBeNull();
  });
});

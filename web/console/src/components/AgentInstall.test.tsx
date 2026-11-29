// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { AgentInstall } from "./AgentInstall";
import type { CreatedToken } from "../lib/api";
import { NO_MSI_NOTE } from "../lib/agentInstall";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const code =
  "dsone1.aHR0cHM6Ly9kbHAuYmFuay5leGFtcGxlOjg0NDN8ZHNkbHBfZW50X0FCQzEyMw";
const origin = "https://one.example.com";
const token: CreatedToken = {
  id: "t1",
  token: "dsdlp_ent_ABC123",
  label: "Pilot",
  max_uses: 5,
  expires_at: "2026-12-01T00:00:00Z",
  enrolment_code: code,
  installer_url: origin,
};

function commands(container: HTMLElement): string[] {
  return [
    ...container.querySelectorAll(
      ".agent-install-command [data-slot=code-block] code",
    ),
  ].map((n) => n.textContent ?? "");
}

/** The installer downloads: buttons named after a system. */
function downloadButtons() {
  return screen.queryAllByRole("button", { name: /^(Windows|macOS|Linux)$/ });
}

describe("AgentInstall", () => {
  it("shows three commands, three downloads and the MSI folded away", () => {
    const { container } = render(<AgentInstall token={token} />);

    expect(commands(container)).toHaveLength(3);
    // Every command has its own copy button: three systems and the MSI.
    expect(
      screen.getAllByRole("button", { name: /^Copy .* command$/ }),
    ).toHaveLength(4);
    for (const name of ["Windows", "macOS", "Linux"]) {
      expect(screen.getByRole("button", { name })).toBeTruthy();
    }
    const fleet = container.querySelector("details.agent-install-fleet");
    expect(fleet?.querySelector("summary")?.textContent).toBe(
      "Fleet deployment (Intune / Configuration Manager / Group Policy)",
    );
    expect(fleet?.textContent).toContain("msiexec /i");
    expect(fleet?.hasAttribute("open")).toBe(false);
    // The MSI appears once, and nothing assumes the agent is already there.
    expect(container.textContent!.match(/msiexec/g)).toHaveLength(1);
    expect(container.textContent).not.toMatch(/dssone-agent(\.exe)? install/);
  });

  it("offers the MSI in the fleet disclosure when this server hosts it", () => {
    const { container } = render(<AgentInstall token={token} msiHosted />);
    const fleet = container.querySelector("details.agent-install-fleet");
    expect(fleet?.textContent).toContain("msiexec /i");
    expect(fleet?.querySelector("[role=note]")).toBeNull();
  });

  it("offers no MSI command when this server does not host the MSI", () => {
    const { container } = render(
      <AgentInstall token={token} msiHosted={false} />,
    );
    const fleets = container.querySelectorAll("details.agent-install-fleet");
    expect(fleets).toHaveLength(1);
    const fleet = fleets[0]!;
    expect(fleet.querySelector("summary")?.textContent).toBe(
      "Fleet deployment (Intune / Configuration Manager / Group Policy)",
    );
    // Nothing anywhere that would download the missing MSI.
    expect(container.textContent).not.toContain("msiexec");
    expect(container.textContent).not.toContain("DataspaceOneAgent-x64.msi");
    expect(
      screen.queryByRole("button", { name: "Copy MSI command" }),
    ).toBeNull();
    // The fleet recipes' own note, and the windows.ps1 one-liner run as SYSTEM.
    expect(fleet.querySelector("[role=note]")?.textContent).toBe(NO_MSI_NOTE);
    expect(fleet.textContent).toContain(
      `$env:DSSONE_CODE='${code}'; $env:DSSONE_REQUIRE_SYSTEM='1'; irm ${origin}/install/windows.ps1 | iex`,
    );
    expect(
      screen.getByRole("button", { name: "Copy PowerShell fleet command" }),
    ).toBeTruthy();
    expect(fleet.textContent).toContain("Intune:");
    expect(fleet.textContent).toContain("Configuration Manager / GPO:");
  });

  it("names the device group when there is one", () => {
    render(<AgentInstall token={token} groupName="Finance" />);
    expect(screen.getByText("Finance").tagName).toBe("STRONG");
  });

  it("downloads the installer with the code inside", async () => {
    const blobs: Blob[] = [];
    URL.createObjectURL = vi.fn((b: Blob) => {
      blobs.push(b);
      return "blob:x";
    }) as typeof URL.createObjectURL;
    URL.revokeObjectURL = vi.fn();
    const names: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      names.push(this.download);
    });

    render(<AgentInstall token={token} />);
    fireEvent.click(screen.getByRole("button", { name: "Windows" }));
    fireEvent.click(screen.getByRole("button", { name: "macOS" }));
    fireEvent.click(screen.getByRole("button", { name: "Linux" }));

    expect(names).toEqual([
      "Install-DSS-ONE.cmd",
      "Install-DSS-ONE.zip",
      "install-dss-one.sh",
    ]);
    const texts = await Promise.all(
      blobs.map(async (b) => new TextDecoder().decode(await b.arrayBuffer())),
    );
    for (const t of texts) expect(t).toContain(code);
    expect(blobs[1]!.type).toBe("application/zip");
  });

  it("says why there is nothing to run when there is no enrolment code", () => {
    const { container } = render(
      <AgentInstall
        token={{
          ...token,
          enrolment_code: undefined,
          installer_url: undefined,
        }}
      />,
    );
    expect(commands(container)).toHaveLength(0);
    expect(screen.queryByRole("button")).toBeNull();
    expect(container.textContent).toMatch(/device enrolment is switched on/);
  });

  it("gives the one enrol command when the server hosts no agent", () => {
    const { container } = render(
      <AgentInstall token={{ ...token, installer_url: undefined }} />,
    );
    expect(downloadButtons()).toHaveLength(0);
    expect(container.textContent).toContain(`dssone-agent install ${code}`);
    expect(
      screen.getByRole("button", { name: "Copy Enroll command" }),
    ).toBeTruthy();
  });

  it("offers no downloads and points to the operator when the deployment hosts no agent", () => {
    const { container } = render(
      <AgentInstall
        token={{ ...token, installer_url: undefined }}
        agentDistributionEnabled={false}
      />,
    );
    expect(container.textContent).toContain(
      "Agent downloads are not enabled on this deployment.",
    );
    expect(container.textContent).toContain(
      "Ask the operator to start the server with the agent distribution settings",
    );
    // The listener is a separate setting: the one-line enrol command stays.
    expect(container.textContent).toContain(`dssone-agent install ${code}`);
    // And nothing that would download from an origin that serves no agent.
    expect(container.textContent).not.toContain("install/unix.sh");
    expect(container.textContent).not.toContain("install/windows.ps1");
    expect(downloadButtons()).toHaveLength(0);
    // The quiet card with an orange tile, not a filled banner.
    expect(
      container.querySelector("[data-slot=notice-card] [data-tone=orange]"),
    ).toBeTruthy();
  });

  it("keeps the historical wording when the flag is absent from an older server", () => {
    const { container } = render(
      <AgentInstall token={{ ...token, installer_url: undefined }} />,
    );
    expect(container.textContent).toContain(
      "This server does not host the agent.",
    );
    expect(container.textContent).not.toContain(
      "Agent downloads are not enabled",
    );
  });

  it("still offers downloads and commands when the deployment does host the agent", () => {
    const { container } = render(
      <AgentInstall token={token} agentDistributionEnabled={true} />,
    );
    expect(commands(container)).toHaveLength(3);
    expect(container.textContent).toContain("install/unix.sh");
    expect(container.textContent).not.toContain(
      "Agent downloads are not enabled",
    );
  });
});

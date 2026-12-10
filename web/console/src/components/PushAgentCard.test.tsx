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
import { PushAgentCard } from "./PushAgentCard";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("PushAgentCard", () => {
  it("asks for credentials only after the host key is confirmed, and sends that key", async () => {
    vi.spyOn(api, "agentPushProbe").mockResolvedValue({
      host_key_sha256: "SHA256:abc",
      key_type: "ssh-ed25519",
    });
    const push = vi.spyOn(api, "agentPush").mockResolvedValue({
      exit_code: 0,
      output: "agent installed and running",
    });
    render(<PushAgentCard initialHost="10.0.0.5" />);
    fireEvent.click(screen.getByRole("button", { name: "Check host key" }));
    expect(await screen.findByText(/SHA256:abc/)).toBeTruthy();
    expect(screen.queryByLabelText("Password")).toBeNull();
    fireEvent.click(
      screen.getByRole("checkbox", { name: /This is the machine's key/ }),
    );
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "pw" },
    });
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "new build box" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Install the agent" }));
    await waitFor(() =>
      expect(push).toHaveBeenCalledWith(
        expect.objectContaining({
          host: "10.0.0.5",
          password: "pw",
          host_key_sha256: "SHA256:abc",
          reason: "new build box",
          os: "linux",
        }),
      ),
    );
    expect(await screen.findByText(/Installed/)).toBeTruthy();
    expect((screen.getByLabelText("Password") as HTMLInputElement).value).toBe(
      "",
    );
  });

  it("pushes to Windows with an administrator account", async () => {
    vi.spyOn(api, "agentPushProbe").mockResolvedValue({
      host_key_sha256: "SHA256:win",
      key_type: "ssh-ed25519",
    });
    const push = vi
      .spyOn(api, "agentPush")
      .mockResolvedValue({ exit_code: 0, output: "agent installed" });
    render(<PushAgentCard initialHost="10.0.0.9" />);
    fireEvent.keyDown(screen.getByLabelText("Operating system"), {
      key: "ArrowDown",
    });
    fireEvent.click(
      screen.getByRole("option", { name: "Windows (OpenSSH)" }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Check host key" }));
    await screen.findByText(/SHA256:win/);
    fireEvent.click(
      screen.getByRole("checkbox", { name: /This is the machine's key/ }),
    );
    expect((screen.getByLabelText("User name") as HTMLInputElement).value).toBe(
      "Administrator",
    );
    fireEvent.change(screen.getByLabelText("Password"), {
      target: { value: "pw" },
    });
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "finance laptop" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Install the agent" }));
    await waitFor(() =>
      expect(push).toHaveBeenCalledWith(
        expect.objectContaining({ os: "windows", username: "Administrator" }),
      ),
    );
  });
});

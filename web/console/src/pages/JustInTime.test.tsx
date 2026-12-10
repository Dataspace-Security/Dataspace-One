// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";

Element.prototype.scrollIntoView = vi.fn();

/*
 * Just-in-time access (PRD 16): a member asks with a reason and sees it
 * waiting; a live grant shows how long it has left and can be ended; an
 * auditor is told why there is no form; the sign-in history names the
 * method, the result and whether a second factor followed.
 */

vi.mock("../lib/platformGaps", async (importOriginal) => {
  const real = await importOriginal<typeof import("../lib/platformGaps")>();
  return {
    ...real,
    platformApi: {
      jit: vi.fn(),
      requestJit: vi.fn(),
      revokeJit: vi.fn(),
      signIns: vi.fn(),
      mySignIns: vi.fn(),
    },
  };
});

import { platformApi, remaining } from "../lib/platformGaps";
import { JustInTime } from "./JustInTime";
import { SignInHistory, browserOf } from "./SignInHistory";

const m = vi.mocked(platformApi);
const analyst = {
  user_id: "u1",
  tenant_id: "t",
  email: "a@x",
  role: "analyst",
  may_view_evidence: false,
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const list = (over = {}) => ({
  grants: [],
  pending: [],
  min_minutes: 15,
  max_minutes: 480,
  grantable: [
    { permission: "policy.publish", description: "Publish policies" },
  ],
  ...over,
});

describe("Just-in-time access", () => {
  it("asks for one permission with a reason", async () => {
    m.jit.mockResolvedValue(list());
    m.requestJit.mockResolvedValue({
      queued: true,
      message:
        "Asked. Nothing changes until another owner or administrator approves it under Requests.",
    });
    render(<JustInTime session={analyst} onUnauthenticated={vi.fn()} />);
    const targetTrigger = await screen.findByLabelText("Target");
    await waitFor(() => expect(m.jit).toHaveBeenCalled());
    fireEvent.keyDown(targetTrigger, { key: "ArrowDown" });
    fireEvent.click(
      await screen.findByRole("option", { name: /policy\.publish/ }),
    );
    fireEvent.change(screen.getByLabelText("Minutes"), {
      target: { value: "30" },
    });
    const ask = screen.getByRole("button", {
      name: "Ask for approval",
    }) as HTMLButtonElement;
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "short" },
    });
    expect(ask.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Reason"), {
      target: { value: "publishing the INC-42 hotfix" },
    });
    fireEvent.click(ask);
    await screen.findByText(/Nothing changes until/);
    expect(m.requestJit).toHaveBeenCalledWith({
      kind: "permission",
      target: "policy.publish",
      minutes: 30,
      reason: "publishing the INC-42 hotfix",
    });
  });

  it("shows a live grant's time left and ends it", async () => {
    const expires = new Date(Date.now() + 65 * 60 * 1000).toISOString();
    m.jit.mockResolvedValue(
      list({
        grants: [
          {
            id: "g1",
            user_id: "u1",
            user_email: "a@x",
            kind: "permission",
            target: "policy.publish",
            reason: "hotfix",
            starts_at: new Date().toISOString(),
            expires_at: expires,
            live: true,
            remaining_seconds: 3900,
            permissions: ["policy.publish"],
          },
        ],
      }),
    );
    m.revokeJit.mockResolvedValue({} as never);
    render(<JustInTime session={analyst} onUnauthenticated={vi.fn()} />);
    expect(await screen.findByText(/1 h 0[45] min left/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "End now" }));
    await vi.waitFor(() =>
      expect(m.revokeJit).toHaveBeenCalledWith("g1", "ended from the console"),
    );
  });

  it("tells an auditor why there is nothing to ask for", async () => {
    m.jit.mockResolvedValue(list());
    render(
      <JustInTime
        session={{ ...analyst, role: "auditor" }}
        onUnauthenticated={vi.fn()}
      />,
    );
    expect(
      await screen.findByText(/auditor does not take elevated access/),
    ).toBeTruthy();
    expect(
      screen.queryByRole("button", { name: "Ask for approval" }),
    ).toBeNull();
  });

  it("formats time left", () => {
    expect(remaining(30)).toBe("under a minute");
    expect(remaining(12 * 60)).toBe("12 min");
    expect(remaining(3600 + 5 * 60)).toBe("1 h 05 min");
  });
});

describe("Sign-in history", () => {
  it("lists the workspace's sign-ins with method, result and second factor", async () => {
    m.signIns.mockResolvedValue({
      signins: [
        {
          id: "e1",
          user_id: "u2",
          email: "asha@corp.example",
          method: "ldap",
          result: "success",
          ip: "198.51.100.7",
          user_agent: "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0 Safari/537",
          mfa_method: "totp",
          occurred_at: new Date().toISOString(),
        },
        {
          id: "e2",
          email: "asha@corp.example",
          method: "ldap",
          result: "locked",
          reason: "account locked after repeated failures",
          ip: "198.51.100.7",
          user_agent: "",
          occurred_at: new Date().toISOString(),
        },
      ],
    });
    render(
      <SignInHistory
        session={{ ...analyst, role: "admin" }}
        onUnauthenticated={vi.fn()}
      />,
    );
    expect(await screen.findByText("Yes (totp)")).toBeTruthy();
    expect(screen.getAllByText("Directory (LDAP)")).toHaveLength(2);
    expect(screen.getByText(/Locked out — account locked/)).toBeTruthy();
    expect(screen.getByText("Chrome on Windows")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Failed" }));
    await vi.waitFor(() =>
      expect(m.signIns).toHaveBeenLastCalledWith({
        user_id: undefined,
        result: "failure",
      }),
    );
  });

  it("shows a member only their own", async () => {
    m.mySignIns.mockResolvedValue({ signins: [] });
    render(<SignInHistory session={analyst} onUnauthenticated={vi.fn()} />);
    expect(await screen.findByText("No sign-ins recorded yet.")).toBeTruthy();
    expect(m.signIns).not.toHaveBeenCalled();
  });

  it("names browsers", () => {
    expect(
      browserOf(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit Version/17 Safari/605",
      ),
    ).toBe("Safari on macOS");
    expect(browserOf("")).toBe("—");
  });
});

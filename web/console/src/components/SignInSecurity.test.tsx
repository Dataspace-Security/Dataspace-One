// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/identity", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/identity")>("../lib/identity");
  return {
    ...actual,
    identityApi: {
      securityIdentity: vi.fn(),
      putSecurityIdentity: vi.fn(),
      recoveryCodeStatus: vi.fn(),
      mintRecoveryCode: vi.fn(),
      mfaCoverage: vi.fn(),
      resetUserMfa: vi.fn(),
    },
  };
});
vi.mock("../lib/stepUp", () => ({ stepUpChallenge: vi.fn(() => undefined) }));

import { identityApi, type IdentitySecurity } from "../lib/identity";
import { SignInSecurityCard } from "./SignInSecurity";

const renderCard = (onUnauthenticated: () => void) =>
  render(
    <MemoryRouter>
      <SignInSecurityCard onUnauthenticated={onUnauthenticated} />
    </MemoryRouter>,
  );

const settings: IdentitySecurity = {
  mfa_required: "off",
  accept_idp_mfa: false,
  sso_required: false,
  breakglass_two_person: false,
  breakglass_max_minutes: 120,
  idle_timeout_minutes: 30,
  ip_allowlist: ["192.0.2.0/24"],
  your_ip: "192.0.2.1",
};

const mocked = vi.mocked(identityApi);

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function stub(page: Partial<IdentitySecurity>) {
  mocked.securityIdentity.mockResolvedValue({ ...settings, ...page });
  mocked.recoveryCodeStatus.mockResolvedValue({ set: false });
  mocked.mfaCoverage.mockResolvedValue([]);
}

describe("Sign-in security", () => {
  it("warns that the allow-list is managed against the proxy while the peer is untrusted", async () => {
    stub({ untrusted_forwarded_peer: true });

    renderCard(() => {});
    expect(
      await screen.findByText(/allow-list is being managed/i),
    ).toBeTruthy();
  });

  it("says nothing about a proxy without the flag", async () => {
    stub({ untrusted_forwarded_peer: false });

    renderCard(() => {});
    await screen.findByText(/Two-step verification required for/i);
    expect(screen.queryByText(/allow-list is being managed/i)).toBeNull();
  });

  it("renders the break-glass controls and saves the two settings", async () => {
    stub({ breakglass_two_person: true, breakglass_max_minutes: 45 });
    mocked.putSecurityIdentity.mockResolvedValue(settings as never);

    renderCard(() => {});
    await screen.findByText(/Break-glass needs a second person/i);
    expect(screen.getByLabelText(/Break-glass session limit/i)).toBeTruthy();

    mocked.putSecurityIdentity.mockClear();
    // Save with the loaded values: the two break-glass fields ride the body.
    mocked.putSecurityIdentity.mockImplementation(
      async (input: Record<string, unknown>) => {
        expect(input.breakglass_two_person).toBe(true);
        expect(input.breakglass_max_minutes).toBe(45);
        return settings as never;
      },
    );
    const save = screen.getByRole("button", { name: /Save sign-in security/i });
    await save.click();
    expect(mocked.putSecurityIdentity).toHaveBeenCalled();
  });
});

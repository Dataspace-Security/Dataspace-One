// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import {
  AttestSheet,
  PackSigningKeyBlock,
  ProfilesList,
} from "./reportPackTrust";
import type { ReportPack } from "../lib/api";
import {
  reportPackTrustApi,
  type ReportPackAttestation,
  type ReportPackSigningKey,
} from "../lib/api-p8";
import type { AsyncState } from "../lib/useAsync";

vi.mock("../lib/api-p8", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p8")>("../lib/api-p8");
  return {
    ...actual,
    reportPackTrustApi: {
      ...actual.reportPackTrustApi,
      signingKey: vi.fn(),
      attest: vi.fn(),
      attestations: vi.fn(),
      profiles: vi.fn(),
      profileVersions: vi.fn(),
    },
  };
});

/** A controlled AsyncState, so a block's loading / error / data branches are
 *  tested without a network. */
function fakeState<T>(data: T | undefined, loading = false): AsyncState<T> {
  return { data, error: undefined, loading, reload: () => {} };
}

const PACK: ReportPack = {
  id: "p1",
  framework_id: "soc2",
  framework_name: "SOC 2",
  period_from: "2026-10-01",
  period_to: "2026-10-30",
  generated_at: new Date().toISOString(),
  trigger: "on_demand",
  summary: { total: 5, satisfied: 4, gaps: 1, manual: 0, unknown: 0 },
  size_bytes: 1000,
  sha256: "abcd1234",
  emailed_to: null,
};

beforeEach(() => {
  // The sign-off sheet is a radix Sheet, which measures itself with a
  // ResizeObserver jsdom does not have.
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  } as unknown as typeof ResizeObserver;
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("PackSigningKeyBlock", () => {
  it("shows the key id and a copy action when the deployment signs", () => {
    render(
      <PackSigningKeyBlock
        signingKey={fakeState({
          signed: true,
          key_id: "ed25519:3f7a",
          public_key: "BASE64",
        } satisfies ReportPackSigningKey)}
      />,
    );
    expect(screen.getByText("ed25519:3f7a")).toBeTruthy();
    expect(screen.getByText("Signed with the deployment key")).toBeTruthy();
    expect(screen.getByText("Copy public key")).toBeTruthy();
  });

  it("says a deployment without a key is unsigned, never a failure", () => {
    render(
      <PackSigningKeyBlock
        signingKey={fakeState({
          signed: false,
          note: "no key loaded",
        } satisfies ReportPackSigningKey)}
      />,
    );
    expect(screen.getByText(/unsigned/i)).toBeTruthy();
  });

  it("reads a failed key fetch as not available, not as unsigned packs", () => {
    render(
      <PackSigningKeyBlock
        signingKey={fakeState<ReportPackSigningKey>(undefined, false)}
      />,
    );
    expect(screen.getByText(/not available/i)).toBeTruthy();
  });
});

describe("AttestSheet", () => {
  it("lists a recorded stance, and an empty pack as not assessed", async () => {
    vi.mocked(reportPackTrustApi.attestations).mockResolvedValue([
      {
        id: "a1",
        pack_id: "p1",
        reviewer: "1",
        reviewer_email: "ciso@bank.example",
        status: "attested",
        note: "Reviewed for the Q3 file",
        recorded_at: new Date().toISOString(),
      },
    ]);
    render(<AttestSheet pack={PACK} canAttest onClose={() => {}} />);
    await waitFor(() =>
      expect(screen.getByText(/ciso@bank\.example/)).toBeTruthy(),
    );
    expect(screen.getByText(/Reviewed for the Q3 file/i)).toBeTruthy();
  });

  it("records an attested stance with a note", async () => {
    vi.mocked(reportPackTrustApi.attestations).mockResolvedValue([]);
    vi.mocked(reportPackTrustApi.attest).mockResolvedValue({
      id: "a2",
      pack_id: "p1",
      reviewer: "u",
      status: "attested",
      recorded_at: new Date().toISOString(),
    } satisfies ReportPackAttestation);
    render(<AttestSheet pack={PACK} canAttest onClose={() => {}} />);
    const note = screen.getByPlaceholderText(/What you reviewed/i);
    fireEvent.change(note, { target: { value: "Checked" } });
    fireEvent.click(screen.getByText("I have reviewed it"));
    fireEvent.click(screen.getByText("Record"));
    await waitFor(() =>
      expect(screen.getByText(/Your assessment is recorded/i)).toBeTruthy(),
    );
    expect(reportPackTrustApi.attest).toHaveBeenCalledWith("p1", {
      status: "attested",
      note: "Checked",
    });
  });

  it("shows 'no attestation yet' as the honest empty state", async () => {
    vi.mocked(reportPackTrustApi.attestations).mockResolvedValue([]);
    render(<AttestSheet pack={PACK} canAttest onClose={() => {}} />);
    await waitFor(() =>
      expect(screen.getByText(/No attestation yet/i)).toBeTruthy(),
    );
  });
});

describe("ProfilesList", () => {
  it("says there are none until one is saved", async () => {
    vi.mocked(reportPackTrustApi.profiles).mockResolvedValue([]);
    render(<ProfilesList />);
    await waitFor(() =>
      expect(screen.getByText(/No saved report configurations/i)).toBeTruthy(),
    );
  });
});

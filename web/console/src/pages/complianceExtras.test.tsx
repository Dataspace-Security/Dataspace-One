// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

// gaps-p8, GB9: owners and outside evidence on the Compliance page.

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      ...actual.api,
      compliance: vi.fn(),
      complianceGaps: vi.fn(async () => []),
      complianceHistory: vi.fn(async () => []),
      retention: vi.fn(() => new Promise(() => {})),
      workingHours: vi.fn(() => new Promise(() => {})),
      privilegedUsers: vi.fn(() => new Promise(() => {})),
      users: vi.fn(async () => [
        {
          id: "u-2",
          email: "anita.m@acme.in",
          role: "admin",
          may_view_evidence: false,
          disabled: false,
        },
      ]),
    },
  };
});

vi.mock("../lib/api-p8", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p8")>("../lib/api-p8");
  return {
    ...actual,
    complianceExtrasApi: {
      get: vi.fn(),
      setOwner: vi.fn(async () => ({ owner: null })),
      upload: vi.fn(),
      remove: vi.fn(),
    },
  };
});

import { api, type ComplianceFramework } from "../lib/api";
import { complianceExtrasApi } from "../lib/api-p8";
import { Compliance } from "./Compliance";

const m = vi.mocked(api);
const x = vi.mocked(complianceExtrasApi);

const rbi: ComplianceFramework = {
  id: "rbi-csf",
  name: "RBI Cyber Security Framework",
  authority: "RBI",
  summary: { total: 2, satisfied: 1, gaps: 0, manual: 1, unknown: 0 },
  controls: [
    {
      ref: "Annex I.20",
      title: "Security events are retained",
      requirement: "Keep logs",
      severity: "medium",
      status: "satisfied",
      findings: [
        {
          probe_id: "retention",
          status: "satisfied",
          summary: "Retention 400 days",
          measured_at: new Date().toISOString(),
        },
      ],
    },
    {
      ref: "§2",
      title: "Board-approved cyber security policy",
      requirement: "upload the approved policy document",
      severity: "high",
      status: "manual",
      findings: [],
    },
  ],
};

function setup(withDoc = false) {
  m.compliance.mockResolvedValue({
    frameworks: [rbi],
    totals: rbi.summary,
  } as never);
  x.get.mockResolvedValue({
    owners: [
      {
        framework_id: "rbi-csf",
        control_ref: "Annex I.20",
        owner_id: "u-2",
        owner_email: "anita.m@acme.in",
        assigned_at: new Date().toISOString(),
      },
    ],
    evidence: withDoc
      ? [
          {
            id: "ev-1",
            framework_id: "rbi-csf",
            control_ref: "§2",
            filename: "Board policy.pdf",
            content_type: "application/pdf",
            size_bytes: 2048,
            sha256: "ab".repeat(32),
            uploaded_at: new Date().toISOString(),
            uploaded_by_email: "samiran@acme.in",
          },
        ]
      : [],
    limits: {
      max_bytes: 10 << 20,
      extensions: [
        ".pdf",
        ".png",
        ".jpg",
        ".jpeg",
        ".docx",
        ".xlsx",
        ".txt",
        ".csv",
      ],
    },
  });
}

const page = (role: string) =>
  render(
    <MemoryRouter>
      <Compliance
        session={{
          user_id: "u",
          tenant_id: "t",
          email: `${role}@acme.in`,
          role,
          may_view_evidence: false,
        }}
        onUnauthenticated={() => {}}
      />
    </MemoryRouter>,
  );

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Compliance owners and outside evidence", () => {
  it("shows the owner, and an owner uploads outside evidence within the limits", async () => {
    setup();
    x.upload.mockResolvedValue({ id: "ev-9", filename: "policy.pdf" } as never);
    page("owner");
    expect(
      await screen.findByRole("button", {
        name: /Owner anita\.m@acme\.in, change/,
      }),
    ).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Upload" }));
    const input = (await screen.findByLabelText("File")) as HTMLInputElement;
    // A file type outside the allow-list is refused before anything is sent.
    fireEvent.change(input, {
      target: { files: [new File(["MZ"], "tool.exe")] },
    });
    const send = screen.getAllByRole("button", { name: "Upload" }).at(-1)!;
    fireEvent.click(send);
    expect(await screen.findByRole("alert")).toBeTruthy();
    expect(x.upload).not.toHaveBeenCalled();
    const pdf = new File(["%PDF-1.4"], "policy.pdf", {
      type: "application/pdf",
    });
    fireEvent.change(input, { target: { files: [pdf] } });
    fireEvent.click(screen.getAllByRole("button", { name: "Upload" }).at(-1)!);
    await waitFor(() =>
      expect(x.upload).toHaveBeenCalledWith("rbi-csf", "§2", pdf, ""),
    );
    await waitFor(() => expect(x.get).toHaveBeenCalledTimes(2));
  });

  it("an auditor reads owners and documents but gets no Upload", async () => {
    setup(true);
    page("auditor");
    expect(await screen.findByText("anita.m@acme.in")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Upload" })).toBeNull();
    expect(screen.getByText("Board policy.pdf")).toBeTruthy();
    expect(m.users).not.toHaveBeenCalled();
    fireEvent.click(screen.getAllByRole("button", { name: "View" })[0]!);
    const link = await screen.findByRole("link", {
      name: "Download Board policy.pdf",
    });
    expect(link.getAttribute("href")).toBe("/api/v1/compliance/evidence/ev-1");
    expect(
      screen.queryByRole("button", { name: /Delete Board policy\.pdf/ }),
    ).toBeNull();
  });
});

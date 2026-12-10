// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

Element.prototype.scrollIntoView ??= vi.fn();
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

/*
 * The self-service portal (PRD 40): ask, track, withdraw; deep links from
 * the end-user prompt; the eight languages; and WCAG 2.1 AA by the checker
 * in lib/a11y.ts, in English and in a regional language.
 */

vi.mock("../lib/dlpFollowUp", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/dlpFollowUp")>(
      "../lib/dlpFollowUp",
    );
  return {
    ...actual,
    serviceRequestsApi: { mine: vi.fn(), create: vi.fn(), withdraw: vi.fn() },
  };
});

import { serviceRequestsApi } from "../lib/dlpFollowUp";
import { usePortalLang, TABLES } from "../lib/i18n";
import { checkA11y, formatIssues } from "../lib/a11y";
import { LanguagePicker, MyRequests } from "./MyRequests";

const m = serviceRequestsApi as unknown as Record<
  string,
  ReturnType<typeof vi.fn>
>;

const pending = {
  id: "11111111-1111-4111-8111-111111111111",
  kind: "usb_access",
  requester_email: "vikram.p@alpha.example",
  subject: "SanDisk 64 GB",
  justification: "audit evidence for the inspection",
  language: "en",
  status: "pending",
  created_at: "2026-12-09T10:00:00Z",
};
const decided = {
  ...pending,
  id: "22222222-2222-4222-8222-222222222222",
  status: "approved",
  decision_note: "allowed for a week",
};

async function renderAt(path: string) {
  let view!: ReturnType<typeof render>;
  await act(async () => {
    view = render(
      <MemoryRouter initialEntries={[path]}>
        <LanguagePicker />
        <MyRequests />
      </MemoryRouter>,
    );
  });
  return view;
}

beforeEach(() => {
  usePortalLang.setState({ lang: "en" });
  m.mine!.mockResolvedValue({ requests: [pending, decided] });
  m.create!.mockResolvedValue(pending);
  m.withdraw!.mockResolvedValue({ ...pending, status: "withdrawn" });
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("MyRequests", () => {
  it("files a request in the person's language and lists their own", async () => {
    await renderAt("/my-requests");
    expect(
      screen.getAllByText("SanDisk 64 GB", { selector: "p" }),
    ).toHaveLength(2);
    expect(screen.getByText(/allowed for a week/)).toBeTruthy();

    fireEvent.click(screen.getByLabelText("Software"));
    fireEvent.change(screen.getByLabelText("Which program"), {
      target: { value: "Wireshark" },
    });
    fireEvent.change(screen.getByLabelText("Why do you need it?"), {
      target: { value: "network troubleshooting at the branch" },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Send request" }));
    });
    expect(m.create).toHaveBeenCalledWith(
      expect.objectContaining({
        kind: "software",
        subject: "Wireshark",
        language: "en",
        duration: "",
      }),
    );
    expect(screen.getByText(/Your request was sent/)).toBeTruthy();

    await act(async () => {
      fireEvent.click(
        screen.getByRole("button", { name: "Withdraw: SanDisk 64 GB" }),
      );
    });
    expect(m.withdraw).toHaveBeenCalledWith(pending.id);
  });

  it("fills in what the end-user prompt's deep link carries", async () => {
    await renderAt(
      "/my-requests?kind=dlp_exception&policy=33333333-3333-4333-8333-333333333333&ref=evt-9&device=not-a-uuid",
    );
    expect(
      screen.getByText(/You came here from a message on your device/),
    ).toBeTruthy();
    expect(
      (screen.getByLabelText("An exception to a rule") as HTMLInputElement)
        .checked,
    ).toBe(true);
    fireEvent.change(
      screen.getByLabelText("Which rule, or what you were stopped from doing"),
      {
        target: { value: "upload to drive.google.com" },
      },
    );
    fireEvent.change(screen.getByLabelText("Why do you need it?"), {
      target: { value: "sharing the deck with the auditor" },
    });
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "Send request" }));
    });
    const body = m.create!.mock.calls[0]![0];
    expect(body).toMatchObject({
      kind: "dlp_exception",
      policy_id: "33333333-3333-4333-8333-333333333333",
      source_ref: "evt-9",
    });
    expect(body.device_id).toBeUndefined();
  });

  it("switches language from the picker and keeps the layout direction", async () => {
    await renderAt("/my-requests");
    await act(async () => {
      fireEvent.keyDown(screen.getByLabelText("Language"), {
        key: "ArrowDown",
      });
    });
    await act(async () => {
      fireEvent.click(screen.getByRole("option", { name: "தமிழ்" }));
    });
    const root = screen.getByTestId("my-requests");
    expect(root.getAttribute("lang")).toBe("ta");
    expect(root.getAttribute("dir")).toBe("ltr");
    expect(
      screen.getByRole("button", { name: TABLES.ta!["action.send"] }),
    ).toBeTruthy();
    expect(screen.getByText(TABLES.ta!["status.approved"])).toBeTruthy();
  });

  it.each(["en", "hi", "ta", "bn"])(
    "meets the WCAG checks in %s",
    async (lang) => {
      usePortalLang.setState({ lang });
      const { container } = await renderAt(
        "/my-requests?kind=usb_access&ref=evt-1",
      );
      const root = container.querySelector(
        "[data-testid=my-requests]",
      )!.parentElement!;
      root.setAttribute("lang", lang);
      const issues = checkA11y(root);
      expect(issues, formatIssues(issues)).toEqual([]);
    },
  );
});

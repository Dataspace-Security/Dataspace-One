// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

/*
 * The employee's portal shell (PRD 40): its two pages, the language picker
 * that sets the page's language for assistive technology, and the WCAG
 * checks over the whole shell, header included.
 */

vi.mock("../lib/api-p4", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api-p4")>("../lib/api-p4");
  return {
    ...actual,
    selfServiceApi: {
      mySummary: vi.fn().mockResolvedValue({ organisation: "Alpha Bank" }),
    },
  };
});
vi.mock("../lib/dlpFollowUp", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/dlpFollowUp")>(
      "../lib/dlpFollowUp",
    );
  return {
    ...actual,
    serviceRequestsApi: { mine: vi.fn().mockResolvedValue({ requests: [] }) },
  };
});

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

import { EmployeeShell } from "./EmployeeShell";
import { usePortalLang, TABLES } from "../lib/i18n";
import { checkA11y, formatIssues } from "../lib/a11y";

const session = {
  user_id: "u-1",
  tenant_id: "t-1",
  email: "vikram.p@alpha.example",
  role: "employee",
  may_view_evidence: false,
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
} as any;

afterEach(() => {
  cleanup();
  usePortalLang.setState({ lang: "en" });
});

describe("EmployeeShell", () => {
  it("offers My activity and My requests and follows the chosen language", async () => {
    usePortalLang.setState({ lang: "en" });
    await act(async () => {
      render(
        <MemoryRouter initialEntries={["/my-requests"]}>
          <EmployeeShell session={session} onSignedOut={() => {}} />
        </MemoryRouter>,
      );
    });
    expect(screen.getByRole("link", { name: "My requests" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "My activity" })).toBeTruthy();
    expect(document.documentElement.lang).toBe("en");

    fireEvent.keyDown(screen.getByLabelText("Language"), {
      key: "ArrowDown",
    });
    await act(async () => {
      fireEvent.click(screen.getByRole("option", { name: /ಕನ್ನಡ/ }));
    });
    expect(document.documentElement.lang).toBe("kn");
    expect(
      screen.getByRole("link", { name: TABLES.kn!["nav.requests"] }),
    ).toBeTruthy();

    const issues = checkA11y(document.body);
    expect(issues, formatIssues(issues)).toEqual([]);
  });
});

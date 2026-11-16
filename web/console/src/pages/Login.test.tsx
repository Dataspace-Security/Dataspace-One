// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

vi.mock("../lib/api", async () => {
  const actual =
    await vi.importActual<typeof import("../lib/api")>("../lib/api");
  return {
    ...actual,
    api: {
      authMethods: vi.fn(),
      requestOTP: vi.fn(),
    },
  };
});

import { api } from "../lib/api";
import { Login } from "./Login";

const mocked = api as unknown as {
  authMethods: ReturnType<typeof vi.fn>;
  requestOTP: ReturnType<typeof vi.fn>;
};

describe("the email-code tab", () => {
  beforeEach(() => {
    mocked.authMethods.mockResolvedValue({
      oidc: false,
      email_otp: true,
      dev_token: false,
      signup: false,
    });
    mocked.requestOTP.mockResolvedValue({ sent: true });
  });
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  // Regression: the code step and the address step were two <form>s in the
  // same place, so React reused the DOM. The "Use a different address"
  // button (type=button) became the "Email me a code" button (type=submit)
  // in the middle of its own click, the browser then submitted the form, and
  // a second code was mailed to the address the person was trying to leave --
  // on every click, with no way back to the address field.
  it("goes back to the address without mailing another code", async () => {
    render(
      <MemoryRouter>
        <Login onSignedIn={() => {}} />
      </MemoryRouter>,
    );

    fireEvent.change(await screen.findByLabelText("Organisation"), {
      target: { value: "acme-india" },
    });
    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "meera.admin@acme.in" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Email me a code/ }));
    const codeField = await screen.findByLabelText("6-digit code");
    const codeForm = codeField.closest("form");
    expect(mocked.requestOTP).toHaveBeenCalledTimes(1);

    fireEvent.click(
      screen.getByRole("button", { name: "Use a different address" }),
    );

    await waitFor(() => expect(screen.getByLabelText("Email")).toBeTruthy());
    expect(screen.queryByLabelText("6-digit code")).toBeNull();
    expect(mocked.requestOTP).toHaveBeenCalledTimes(1);
    // The test environment batches the re-render until after the click has
    // finished, so the resubmission itself cannot happen here. What made it
    // possible can be seen, though: the address form must be a new element,
    // not the code form with its buttons retyped under the pointer.
    expect(screen.getByLabelText("Email").closest("form")).not.toBe(codeForm);
    expect(codeForm?.isConnected).toBe(false);
  });
});

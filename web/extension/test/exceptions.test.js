/**
 * "Enter an exception code" on the block panel, and the notice that an
 * exception was approved or declined (exceptions.js).
 *
 * The panel is a closed shadow root in production; renderPanel and
 * showNotices take the mode as an option so these tests can open them and
 * click through.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { flush } from "./setup.js";

const {
  normalizeCode,
  codePayload,
  noticeMessages,
  showNotices,
  checkNotices,
} = globalThis.dlpExceptions;
const { explanationOf, renderPanel } = globalThis.dlpExplain;

const BLOCK = {
  id: 7,
  allow: false,
  reason: "policy_deny",
  policy_name: "No customer data to personal webmail",
  data_types: ["Aadhaar number"],
  exception_token: "0123456789abcdef0123456789abcdef",
};

describe("normalizeCode", () => {
  it("reads a code however it was typed, the way the agent does", () => {
    expect(normalizeCode("abcd-efgh-jkmn")).toBe("ABCD-EFGH-JKMN");
    expect(normalizeCode(" ABCD EFGH JKMN ")).toBe("ABCD-EFGH-JKMN");
    // O is 0, I and L are 1: a code read aloud still works.
    expect(normalizeCode("o1i2-l3ab-cdef")).toBe("0112-13AB-CDEF");
  });

  it("refuses what cannot be a code", () => {
    expect(normalizeCode("")).toBeNull();
    expect(normalizeCode("ABCD-EFGH")).toBeNull();
    expect(normalizeCode("ABCD-EFGH-JKMN-P")).toBeNull();
    expect(normalizeCode("ABCD-EFGH-JKMU")).toBeNull(); // U is not in the alphabet
    expect(normalizeCode("ABCD-EFGH-JK<>")).toBeNull();
  });

  it("builds the request the agent expects", () => {
    expect(codePayload("abcdefghjkmn")).toEqual({
      kind: "exception_code",
      exceptionCode: "ABCD-EFGH-JKMN",
    });
    expect(codePayload("nope")).toBeNull();
  });
});

describe("the code field on the block panel", () => {
  afterEach(() => {
    document.body.innerHTML = "";
  });

  function panel(ask) {
    const host = renderPanel(document, explanationOf(BLOCK), {
      ask,
      shadowMode: "open",
    });
    return host.shadowRoot;
  }

  it("sends a well-formed code and says it was approved", async () => {
    const ask = vi.fn(async () => ({
      allow: true,
      reason: "exception_granted",
      message:
        "Your exception for “No customer data to personal webmail” is approved until 17:45 on Tue 24 Nov.",
    }));
    const root = panel(ask);
    expect(root.getElementById("code-form").hidden).toBe(true);
    root.getElementById("code-open").click();
    expect(root.getElementById("code-form").hidden).toBe(false);

    const input = root.getElementById("code");
    const apply = root.getElementById("code-apply");
    input.value = "abcd-efgh";
    input.dispatchEvent(new Event("input"));
    expect(apply.disabled).toBe(true);
    input.value = "abcd efgh jkmn";
    input.dispatchEvent(new Event("input"));
    expect(apply.disabled).toBe(false);

    root
      .getElementById("code-form")
      .dispatchEvent(new Event("submit", { cancelable: true }));
    await flush(3);

    expect(ask).toHaveBeenCalledWith({
      kind: "exception_code",
      exceptionCode: "ABCD-EFGH-JKMN",
    });
    const msg = root.getElementById("code-msg");
    expect(msg.hidden).toBe(false);
    expect(msg.dataset.ok).toBe("true");
    expect(msg.textContent).toContain("approved until");
    expect(root.getElementById("code-form").hidden).toBe(true);
  });

  it("shows why a code was refused and lets the person try again", async () => {
    const ask = vi.fn(async () => ({
      allow: true,
      reason: "exception_code_refused",
      message: "That code has already been used on this computer.",
    }));
    const root = panel(ask);
    root.getElementById("code-open").click();
    const input = root.getElementById("code");
    input.value = "ABCD-EFGH-JKMN";
    input.dispatchEvent(new Event("input"));
    root
      .getElementById("code-form")
      .dispatchEvent(new Event("submit", { cancelable: true }));
    await flush(3);

    const msg = root.getElementById("code-msg");
    expect(msg.dataset.ok).toBe("false");
    expect(msg.textContent).toBe(
      "That code has already been used on this computer.",
    );
    expect(root.getElementById("code-form").hidden).toBe(false);
    expect(root.getElementById("code-apply").disabled).toBe(false);
  });

  it("is not offered on a panel with nowhere to send it", () => {
    const host = renderPanel(document, explanationOf(BLOCK), {
      shadowMode: "open",
    });
    expect(host.shadowRoot.getElementById("code-open")).toBeNull();
  });
});

describe("the approved or declined notice", () => {
  afterEach(() => {
    document.body.innerHTML = "";
  });

  it("keeps only well-formed notices", () => {
    expect(
      noticeMessages({
        notices: [
          { status: "approved", message: "Approved until 17:45." },
          { status: "denied", message: "Declined: use the share." },
          { status: "approved" },
          null,
        ],
      }),
    ).toEqual([
      { approved: true, text: "Approved until 17:45." },
      { approved: false, text: "Declined: use the share." },
    ]);
    expect(noticeMessages(null)).toEqual([]);
    expect(noticeMessages({ notices: "x" })).toEqual([]);
  });

  it("shows each message as text, and goes away when dismissed", () => {
    const host = showNotices(
      document,
      [
        {
          approved: true,
          text: "Your exception for “P” is approved until 17:45 on Tue 24 Nov.",
        },
        { approved: false, text: "<b>declined</b>" },
      ],
      { shadowMode: "open" },
    );
    const root = host.shadowRoot;
    const items = root.querySelectorAll("p");
    expect(items).toHaveLength(2);
    expect(items[0].textContent).toContain("approved until");
    // Text, never markup: a policy name or a note cannot inject anything.
    expect(items[1].querySelector("b")).toBeNull();
    expect(items[1].textContent).toBe("<b>declined</b>");
    root.getElementById("ok").click();
    expect(document.getElementById("dlp-exception-notice")).toBeNull();
  });

  it("shows nothing when there is nothing to tell", () => {
    expect(showNotices(document, [])).toBeNull();
    expect(document.getElementById("dlp-exception-notice")).toBeNull();
  });

  it("asks from the top frame only, and shows what comes back", async () => {
    const ask = vi.fn(async () => ({
      notices: [{ status: "approved", message: "Approved until 17:45." }],
    }));
    await checkNotices(document, ask);
    expect(ask).toHaveBeenCalledWith({ kind: "notices" });
    expect(document.getElementById("dlp-exception-notice")).not.toBeNull();

    const framed = vi.fn();
    await checkNotices(document, framed, { top: {} });
    expect(framed).not.toHaveBeenCalled();
  });
});

/**
 * The AI-prompt interception, executed against a real DOM.
 *
 * Until this file existed the extension had three features and had never been
 * run: the DOM logic was reviewed, not executed. These drive the actual
 * listeners with actual events and assert on what the page is left looking
 * like, which is the only way to find out whether a capture-phase handler
 * really cancels a submission.
 *
 * What they do not cover is stated in README.md: the justification dialog's own
 * buttons live in a closed shadow root, deliberately, so no test can reach in
 * and click them.
 */

import { beforeAll, beforeEach, afterEach, describe, expect, it } from "vitest";
import {
  deliver,
  flush,
  installSharedChrome,
  resetSent,
  sent,
  setAnswer,
} from "./setup.js";

// Imported once: see the note in setup.js about stacked listeners.
beforeAll(async () => {
  installSharedChrome();
  await import("../content.js");
});

/** load points the agent stub at one answer and clears what was sent. */
async function load(answer) {
  setAnswer(answer);
  resetSent();
  document.body.innerHTML = "";
  // The default assistant list, restored in case a test replaced it.
  deliver({ type: "dlp-assistants", hosts: DEFAULT_HOSTS });
  return { sent, deliver };
}

const DEFAULT_HOSTS = ["chatgpt.com", "chat.openai.com", "claude.ai"];

/** composer builds a chat box of the shape assistants actually use. */
function composer({ contentEditable = false, text = "" } = {}) {
  const el = contentEditable
    ? Object.assign(document.createElement("div"), { contentEditable: "true" })
    : document.createElement("textarea");
  if (contentEditable) {
    el.innerText = text;
    // happy-dom does not derive innerText from children, so isContentEditable
    // has to be asserted for the script's own check to pass.
    Object.defineProperty(el, "isContentEditable", { value: true });
  } else {
    el.value = text;
  }
  document.body.appendChild(el);
  return el;
}

function pressEnter(el, { shift = false } = {}) {
  const event = new KeyboardEvent("keydown", {
    key: "Enter",
    shiftKey: shift,
    bubbles: true,
    cancelable: true,
  });
  el.dispatchEvent(event);
  return event;
}

const LONG = "Summarise this customer: A Sharma, account 50100234567890";

beforeEach(() => {
  Object.defineProperty(window, "location", {
    writable: true,
    value: new URL("https://chatgpt.com/c/abc"),
  });
});

afterEach(() => {
  document.body.innerHTML = "";
});

describe("prompt submission on an AI assistant", () => {
  it("is cancelled while the verdict is pending", async () => {
    const h = await load({ allow: true, reason: "allowed" });
    const box = composer({ text: LONG });

    const event = pressEnter(box);
    expect(event.defaultPrevented).toBe(true);

    // Cleared immediately, before the answer. A composer left populated is one
    // Enter away from racing the verdict and sending anyway.
    expect(box.value).toBe("");

    await flush();
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0].kind).toBe("prompt");
  });

  it("sends the typed text to the agent", async () => {
    const h = await load({ allow: true, reason: "allowed" });
    pressEnter(composer({ text: LONG }));
    await flush();

    const decoded = atob(h.sent[0].content);
    expect(decoded).toContain("A Sharma");
    expect(h.sent[0].targetURL).toContain("chatgpt.com");
  });

  it("puts the text back when the agent permits it", async () => {
    await load({ allow: true, reason: "allowed" });
    const box = composer({ text: LONG });

    pressEnter(box);
    await flush();

    expect(box.value).toBe(LONG);
  });

  it("does not put a refused prompt back", async () => {
    await load({
      allow: false,
      reason: "policy_deny",
      message: "Not permitted.",
    });
    const box = composer({ text: LONG });

    pressEnter(box);
    await flush();

    // Deliberate: restoring it leaves the text one Enter from being sent again,
    // and the user has already been told why.
    expect(box.value).toBe("");
    expect(document.getElementById("dlp-notice")).not.toBeNull();
  });

  it("works on a contenteditable composer", async () => {
    const h = await load({ allow: true, reason: "allowed" });
    const box = composer({ contentEditable: true, text: LONG });

    const event = pressEnter(box);
    await flush();

    expect(event.defaultPrevented).toBe(true);
    expect(h.sent).toHaveLength(1);
    expect(atob(h.sent[0].content)).toContain("A Sharma");
  });

  it("shows a warn message and still lets the prompt through", async () => {
    await load({ allow: true, reason: "warn", message: "Careful with that." });
    const box = composer({ text: LONG });

    pressEnter(box);
    await flush();

    expect(box.value).toBe(LONG);
    const notice = document.getElementById("dlp-notice");
    expect(notice?.textContent).toBe("Careful with that.");
  });

  it("sends the masked text and shows why, on a redact verdict", async () => {
    const masked = "Summarise this customer: A Sharma, account XXXXXXXX7890";
    await load({
      allow: true,
      reason: "redacted",
      redacted_content: btoa(unescape(encodeURIComponent(masked))),
      message: "Sensitive data was masked.",
    });
    const box = composer({ text: LONG });

    pressEnter(box);
    await flush();

    // The masked text is what ends up in the composer and what gets
    // resubmitted, not the original -- the whole point is that the account
    // number never reaches the assistant.
    expect(box.value).toBe(masked);
    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      "Sensitive data was masked.",
    );
  });

  it("does not resend a redact verdict with no redacted_content", async () => {
    // A malformed or truncated response must never be read as "send the
    // original text anyway" -- that would defeat the whole verdict.
    await load({ allow: true, reason: "redacted" });
    const box = composer({ text: LONG });

    pressEnter(box);
    await flush();

    expect(box.value).toBe(LONG);
  });
});

describe("what is deliberately not intercepted", () => {
  it("leaves Shift+Enter alone, because that is a newline", async () => {
    const h = await load({ allow: true });
    const box = composer({ text: LONG });

    const event = pressEnter(box, { shift: true });
    await flush();

    expect(event.defaultPrevented).toBe(false);
    expect(h.sent).toHaveLength(0);
  });

  it("leaves short text alone", async () => {
    const h = await load({ allow: true });
    const box = composer({ text: "hi" });

    const event = pressEnter(box);
    await flush();

    expect(event.defaultPrevented).toBe(false);
    expect(h.sent).toHaveLength(0);
  });

  it("leaves other sites alone", async () => {
    Object.defineProperty(window, "location", {
      writable: true,
      value: new URL("https://intranet.alpha-bank.example/wiki"),
    });
    const h = await load({ allow: true });
    const box = composer({ text: LONG });

    const event = pressEnter(box);
    await flush();

    expect(event.defaultPrevented).toBe(false);
    expect(h.sent).toHaveLength(0);
  });

  it("does not treat a lookalike host as an assistant", async () => {
    Object.defineProperty(window, "location", {
      writable: true,
      value: new URL("https://notchatgpt.com/chat"),
    });
    const h = await load({ allow: true });

    pressEnter(composer({ text: LONG }));
    await flush();

    expect(h.sent).toHaveLength(0);
  });
});

describe("the assistant list from the agent", () => {
  it("starts with the built-in hosts so it works before the first hello", async () => {
    const h = await load({ allow: true });
    pressEnter(composer({ text: LONG }));
    await flush();
    expect(h.sent).toHaveLength(1);
  });

  it("watches a host the agent adds", async () => {
    Object.defineProperty(window, "location", {
      writable: true,
      value: new URL("https://llm.alpha-bank.example/chat"),
    });
    const h = await load({ allow: true });

    // Not watched yet.
    pressEnter(composer({ text: LONG }));
    await flush();
    expect(h.sent).toHaveLength(0);

    h.deliver({ type: "dlp-assistants", hosts: ["llm.alpha-bank.example"] });
    document.body.innerHTML = "";

    pressEnter(composer({ text: LONG }));
    await flush();
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0].kind).toBe("prompt");
  });
});

describe("when the agent cannot answer", () => {
  it("lets the prompt through rather than holding it", async () => {
    // What a disconnected native host looks like from the content script.
    await load(undefined);
    const box = composer({ text: LONG });

    pressEnter(box);
    await flush();

    expect(box.value).toBe(LONG);
  });
});

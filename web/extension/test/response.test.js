/**
 * AI response inspection, executed against a real DOM.
 *
 * The prompt side has a cancellable submit event to hang a verdict off of; the
 * response side has nothing of the kind -- just a page that mutates while an
 * answer streams in. So instead of intercepting an event, these tests grow a
 * real DOM the way a chat transcript would (new nodes, or more text on an
 * existing one) and let the module's own MutationObserver and debounce decide
 * when to call check().
 *
 * Two house quirks worth stating up front, since they shaped how these are
 * written:
 *
 * 1. Fake timers. The debounce is 1200ms and several tests chain two or three
 *    of them. vi.useFakeTimers() plus vi.advanceTimersByTimeAsync() was
 *    checked empirically against this exact shape -- a MutationObserver
 *    callback (itself scheduled as a microtask) setting a setTimeout, whose
 *    callback awaits a chrome.runtime.sendMessage response that resolves via
 *    queueMicrotask -- and it flushes the whole chain correctly. That makes it
 *    both faster and more deterministic than the real-timer flush() used for
 *    the prompt side, so it is used throughout instead.
 *
 * 2. innerText in happy-dom. The contenteditable gap flagged in prompt.test.js
 *    (isContentEditable is not derived) does not extend to innerText itself:
 *    appending a node with textContent or innerText set directly, including a
 *    bare text node, is reflected in document.body.innerText correctly, and a
 *    second sibling added later is joined with a newline. A <textarea>'s own
 *    `value`, however, is not reflected -- which is convenient here, since it
 *    means a composer left in the DOM does not pollute the baseline the way a
 *    real rendered textarea arguably should.
 *
 * One more thing is load-bearing: responseBaseline is module state. resend()
 * arms it; a debounced burst that turns out to be noise (under the
 * 32-character floor) advances it but leaves it armed; and a real capture
 * disarms it back to null the instant it is sent, on purpose -- a watch is
 * good for at most one captured reply, and the next prompt's own resend() is
 * what arms the next one. "No watch has ever been armed" is therefore only
 * reliably true before this file's very first prompt, so that test is placed
 * first rather than relying on another test having left it unarmed.
 */

import {
  beforeAll,
  beforeEach,
  afterEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import {
  deliver,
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

const DEFAULT_HOSTS = ["chatgpt.com", "chat.openai.com", "claude.ai"];
const LONG = "Summarise this customer: A Sharma, account 50100234567890";

/** load points the agent stub at one answer and clears what was sent. */
function load(answer) {
  setAnswer(answer);
  resetSent();
  document.body.innerHTML = "";
  // The default assistant list, restored in case a test replaced it.
  deliver({ type: "dlp-assistants", hosts: DEFAULT_HOSTS });
  return { sent, deliver };
}

/** composer builds a plain chat box, appended to the page. */
function composer(text = LONG) {
  const el = document.createElement("textarea");
  el.value = text;
  document.body.appendChild(el);
  return el;
}

function pressEnter(el) {
  const event = new KeyboardEvent("keydown", {
    key: "Enter",
    bubbles: true,
    cancelable: true,
  });
  el.dispatchEvent(event);
  return event;
}

/** settle advances the fake clock (and, with it, every microtask chained off
 *  a timer in that window) by the given number of milliseconds. */
async function settle(ms = 0) {
  await vi.advanceTimersByTimeAsync(ms);
}

/** sendPrompt drives a full, allowed prompt submission -- the only path that
 *  arms the response watch (resend() calls armResponseWatch() right before
 *  the replay). The agent's answer is restored to `after` once the prompt
 *  itself has been answered, so a later response check is not accidentally
 *  evaluated against the prompt's own verdict. */
async function sendPrompt(after = { allow: true, reason: "allowed" }) {
  setAnswer({ allow: true, reason: "allowed" });
  pressEnter(composer());
  await settle(0);
  setAnswer(after);
}

/** appendText adds a new element carrying the given text to the page, the way
 *  a freshly rendered chat message would, and reports the element so a test
 *  can keep growing it to simulate a reply streaming in. */
function appendText(text) {
  const el = document.createElement("div");
  document.body.appendChild(el);
  el.textContent = text;
  return el;
}

const REPLY =
  "Here is a sufficiently long assistant reply that clears the 32-character floor.";

beforeEach(() => {
  vi.useFakeTimers();
  Object.defineProperty(window, "location", {
    writable: true,
    value: new URL("https://chatgpt.com/c/abc"),
  });
});

afterEach(() => {
  vi.useRealTimers();
  document.body.innerHTML = "";
});

describe("before any prompt has ever been sent", () => {
  // Deliberately the first test in the file: responseBaseline is module
  // state that only ever moves from null once a prompt arms it, and never
  // clears again, so this is the one point at which "never armed" is true.
  it("never calls check() for a response, however long the page grows", async () => {
    const h = load({ allow: true, reason: "allowed" });
    appendText(REPLY);
    await settle(1300);

    expect(h.sent).toHaveLength(0);
  });
});

describe("after a prompt this extension helped send", () => {
  it("reports new text that appears once the page settles", async () => {
    const h = load({ allow: true, reason: "allowed" });
    await sendPrompt();

    appendText(REPLY);
    await settle(1300);

    const responses = h.sent.filter((m) => m.kind === "response");
    expect(responses).toHaveLength(1);
    expect(responses[0].targetURL).toContain("chatgpt.com");
    expect(atob(responses[0].content)).toContain(REPLY);
  });

  it("ignores an addition under the 32-character floor", async () => {
    const h = load({ allow: true, reason: "allowed" });
    await sendPrompt();

    appendText("Thinking..."); // 11 chars, well under the floor
    await settle(1300);

    expect(h.sent.filter((m) => m.kind === "response")).toHaveLength(0);
  });

  it("shows a notice when the response verdict warns", async () => {
    const h = load({ allow: true, reason: "allowed" });
    await sendPrompt({
      allow: true,
      reason: "warn",
      message: "That reply looks risky.",
    });

    appendText(REPLY);
    await settle(1300);

    expect(h.sent.filter((m) => m.kind === "response")).toHaveLength(1);
    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      "That reply looks risky.",
    );
  });

  it("shows a notice when the response verdict is flagged", async () => {
    const h = load({ allow: true, reason: "allowed" });
    await sendPrompt({
      allow: true,
      reason: "flagged",
      message: "This reply was flagged for review.",
    });

    appendText(REPLY);
    await settle(1300);

    expect(h.sent.filter((m) => m.kind === "response")).toHaveLength(1);
    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      "This reply was flagged for review.",
    );
  });

  it("does not show a notice for an allowed response verdict", async () => {
    load({ allow: true, reason: "allowed" });
    await sendPrompt({ allow: true, reason: "allowed" });

    appendText(REPLY);
    await settle(1300);

    expect(document.getElementById("dlp-notice")).toBeNull();
  });

  it("collapses a streamed reply into a single check() call, over the real text", async () => {
    const h = load({ allow: true, reason: "allowed" });
    await sendPrompt();

    // Timed deliberately so that a debounce which fires on every mutation
    // instead of resetting would be caught by more than just the call count.
    // A stray timer left over from the second mutation below (the first that
    // clears the 32-character floor) would fire before the third mutation
    // ever happens, read that as a genuine reply, and disarm the watch --
    // which drops the third mutation on the floor rather than producing a
    // second check() call, since a disarmed watch no-ops on every later
    // mutation. The call count alone would not catch that: only checking
    // that the captured content includes the text from the third mutation
    // does.
    const PART1 = "Thinking"; // under the floor: noise
    const PART2 =
      "Here is the first part of a longer reply that already clears the floor on its own.";
    const PART3 =
      " And here is a second part, streamed in afterwards, that must still be captured.";

    const el = appendText(PART1);
    await settle(600); // well under 1200
    el.textContent = PART2;
    await settle(700); // crosses the 1200ms mark since PART1, not since PART2
    el.textContent = PART2 + PART3;
    await settle(1300); // now let the (properly reset) debounce actually settle

    const responses = h.sent.filter((m) => m.kind === "response");
    expect(responses).toHaveLength(1);
    expect(atob(responses[0].content)).toContain(PART3.trim());
  });

  it("re-arms for a second cycle without re-reporting its own notice banner", async () => {
    const h = load({ allow: true, reason: "allowed" });

    // First cycle: a warn verdict raises a notice banner in the page.
    await sendPrompt({
      allow: true,
      reason: "warn",
      message: "First reply was flagged.",
    });
    appendText("First assistant reply, long enough to clear the floor easily.");
    await settle(1300);

    expect(h.sent.filter((m) => m.kind === "response")).toHaveLength(1);
    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      "First reply was flagged.",
    );

    // Second cycle: another prompt goes out, re-arming the watch. The notice
    // banner from the first cycle is still sitting in the page.
    await sendPrompt({ allow: true, reason: "allowed" });

    // Nothing new has been added yet. If the banner, or anything else
    // already on the page, were misread as a second reply this would already
    // produce a check() call -- it must not.
    await settle(1300);
    expect(h.sent.filter((m) => m.kind === "response")).toHaveLength(1);

    // Now the real second reply appears.
    const SECOND =
      "Second assistant reply, also long enough to clear the floor.";
    appendText(SECOND);
    await settle(1300);

    const responses = h.sent.filter((m) => m.kind === "response");
    expect(responses).toHaveLength(2);
    expect(atob(responses[1].content)).toContain(SECOND);
    // And it must not drag the first cycle's notice text along with it.
    expect(atob(responses[1].content)).not.toContain("First reply was flagged");
  });
});

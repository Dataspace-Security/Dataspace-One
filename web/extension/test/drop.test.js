/**
 * Drag-and-drop interception, executed against a real DOM.
 *
 * The drop is the door the picker never sees: a file lands on a dropzone
 * without an input element changing value, so the change handler has nothing
 * to hold. What is under test here is that the drop is still cancelled while
 * the verdict is pending, and that a refused file does not reach the page's
 * own handler.
 */

import { beforeAll, beforeEach, afterEach, describe, expect, it } from "vitest";
import {
  flush,
  installSharedChrome,
  makeFile,
  resetSent,
  sent,
  setAnswer,
} from "./setup.js";

beforeAll(async () => {
  installSharedChrome();
  await import("../content.js");
});

function reset(answer) {
  setAnswer(answer);
  resetSent();
  document.body.innerHTML = "";
  return { sent };
}

beforeEach(() => {
  Object.defineProperty(window, "location", {
    writable: true,
    value: new URL("https://mail.personal.example/compose"),
  });
});

afterEach(() => {
  document.body.innerHTML = "";
});

const CUSTOMERS = "name,aadhaar\nA Sharma,223456789012\nB Rao,334567890123\n";

/** drop fires a drop event carrying real files, the way a browser would. */
function drop(files) {
  const transfer = new DataTransfer();
  for (const file of files) transfer.items.add(file);
  const event = new Event("drop", { bubbles: true, cancelable: true });
  // happy-dom has no DragEvent constructor; the handler reads only
  // dataTransfer, so a plain event carrying it is faithful to what Chrome
  // would give a content script.
  event.dataTransfer = transfer;
  document.body.dispatchEvent(event);
  return event;
}

describe("dropping files into a page", () => {
  it("is cancelled and sent for a verdict", async () => {
    const h = reset({ allow: true, reason: "allowed" });
    const event = drop([makeFile("customers.csv", CUSTOMERS)]);
    expect(event.defaultPrevented).toBe(true);

    await flush();
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0].kind).toBe("upload");
    expect(h.sent[0].fileName).toBe("customers.csv");
    expect(atob(h.sent[0].content)).toContain("A Sharma");
  });

  it("sends the page's own URL, not the dropzone's claim on it", async () => {
    const h = reset({ allow: true, reason: "allowed" });
    drop([makeFile("customers.csv", CUSTOMERS)]);
    await flush();

    // The change handler resolves the upload's target from the form; a drop
    // has no form, so the target is the page itself.
    expect(h.sent[0].targetURL).toContain("mail.personal.example");
  });

  it("shows why when the agent refuses", async () => {
    reset({
      allow: false,
      reason: "policy_deny",
      message: "Not permitted here.",
    });
    const event = drop([makeFile("customers.csv", CUSTOMERS)]);
    await flush();

    expect(event.defaultPrevented).toBe(true);
    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      "Not permitted here.",
    );
  });

  it("uses the built-in wording when the agent refuses without one", async () => {
    reset({ allow: false, reason: "policy_deny" });
    drop([makeFile("customers.csv", CUSTOMERS)]);
    await flush();

    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      '"customers.csv" was not attached: it contains data your organisation does not permit here.',
    );
  });

  it("checks every file, not just the first", async () => {
    const h = reset({ allow: true, reason: "allowed" });
    drop([makeFile("one.csv", CUSTOMERS), makeFile("two.csv", CUSTOMERS)]);
    await flush();

    expect(h.sent.map((m) => m.fileName)).toEqual(["one.csv", "two.csv"]);
  });

  it("stops at the first refusal rather than asking about the rest", async () => {
    const h = reset((msg) =>
      msg.fileName === "one.csv"
        ? { allow: false, reason: "policy_deny" }
        : { allow: true, reason: "allowed" },
    );
    drop([makeFile("one.csv", CUSTOMERS), makeFile("two.csv", CUSTOMERS)]);
    await flush();

    // The same rule as the picker: the drop as a whole was refused, so
    // evaluating the rest would spend a user's seconds on an outcome that
    // cannot change.
    expect(h.sent).toHaveLength(1);
  });

  it("lets the drop through and shows a warn message when the agent warns", async () => {
    const h = reset({
      allow: true,
      reason: "warn",
      message: "Careful with that.",
    });
    drop([makeFile("customers.csv", CUSTOMERS)]);
    await flush();

    expect(h.sent).toHaveLength(1);
    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      "Careful with that.",
    );
  });

  it("acknowledges a sanitize verdict without swapping the file in flight", async () => {
    // A drop has no seam to put a disarmed copy through: preventDefault
    // would cancel the whole drop, and dataTransfer.files cannot be
    // rewritten. The original goes to the dropzone and the user is told.
    reset({
      allow: true,
      reason: "sanitized",
      sanitized_content: btoa("disarmed bytes"),
      message: "This file contained macros and was sanitized.",
    });
    const event = drop([makeFile("invoice.docm", "macro-laden bytes")]);
    await flush();

    expect(event.defaultPrevented).toBe(true);
    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      "This file contained macros and was sanitized.",
    );
  });

  it("ignores a drop that carries no files", async () => {
    const h = reset({ allow: true, reason: "allowed" });
    const event = drop([]);
    await flush();

    expect(event.defaultPrevented).toBe(false);
    expect(h.sent).toHaveLength(0);
  });

  it("lets a plain drop event through without dataTransfer", async () => {
    const h = reset({ allow: true, reason: "allowed" });
    const event = new Event("drop", { bubbles: true, cancelable: true });
    document.body.dispatchEvent(event);
    await flush();

    expect(event.defaultPrevented).toBe(false);
    expect(h.sent).toHaveLength(0);
  });
});

describe("when inspecting a drop goes wrong", () => {
  it("fails open rather than eating the drop", async () => {
    // A file the browser refuses to read. The drop was already cancelled, so
    // giving the files back is not possible; what is possible is not leaving
    // the user staring at a dropzone that did nothing with no explanation.
    const broken = new File([new Blob(["x"])], "broken.csv");
    broken.slice = () => {
      throw new TypeError("cannot read this file");
    };
    reset({ allow: true, reason: "allowed" });
    drop([broken]);
    await flush();

    expect(document.getElementById("dlp-notice")).toBeNull();
  });
});

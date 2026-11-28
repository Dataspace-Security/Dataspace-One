/**
 * Drag-and-drop interception, executed against a real DOM.
 *
 * A drop is the one channel with no seam to hold and restore through: the
 * picker can be emptied and refilled, a drop cannot -- dataTransfer.files is
 * read-only. So the handler holds every file drop synchronously (preventDefault
 * is cancellable only before the first await), asks, and then, for an allowed
 * drop, replays it as a fresh drop on the same target so the page's own
 * handler receives the files. A blocked drop is never replayed, and the
 * panel says why the drop did nothing. A drop with no files is not a file
 * channel and is left alone.
 */

import { beforeAll, beforeEach, afterEach, describe, expect, it } from "vitest";
import {
  flush,
  installSharedChrome,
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

// Unique lastModified per file so the content script's verdict cache -- keyed
// by name + size + lastModified -- never sees two tests as the same file.
// Without this, the module-level cache would let one test's verdict bleed
// into the next and make the suite order-dependent.
let tick = 1;
function file(name, text) {
  return new File([new Blob([text])], name, {
    type: "text/csv",
    lastModified: 1000 + tick++,
  });
}

/** A page's own dropzone: records whatever files a drop that reaches it carries. */
function zone() {
  const el = document.createElement("div");
  el.id = "dropzone";
  const received = [];
  el.addEventListener("drop", (e) => {
    received.push(e.dataTransfer ? Array.from(e.dataTransfer.files) : []);
  });
  document.body.appendChild(el);
  return { el, received };
}

/**
 * drop fires a drop event carrying real files on a target, the way a browser
 * would. Default target is body; pass a zone's element to land it on a
 * dropzone.
 */
function drop(files, target) {
  const transfer = new DataTransfer();
  for (const file of files) transfer.items.add(file);
  const event = new Event("drop", { bubbles: true, cancelable: true });
  // happy-dom has no DragEvent constructor; the handler reads only
  // dataTransfer, so a plain event carrying it is faithful to what Chrome
  // would give a content script.
  event.dataTransfer = transfer;
  (target || document.body).dispatchEvent(event);
  return event;
}

describe("dropping files into a page", () => {
  it("lets an allowed drop land in the dropzone", async () => {
    const h = reset({ allow: true, reason: "allowed" });
    const { el, received } = zone();
    const event = drop([file("customers.csv", CUSTOMERS)], el);
    await flush();

    // Held, then replayed: the page's own handler gets the files.
    expect(event.defaultPrevented).toBe(true);
    expect(received).toHaveLength(1);
    expect(received[0].map((f) => f.name)).toEqual(["customers.csv"]);
    expect(h.sent[0].kind).toBe("upload");
    expect(h.sent[0].fileName).toBe("customers.csv");
  });

  it("keeps a blocked drop out of the dropzone and explains why", async () => {
    reset({
      allow: false,
      reason: "policy_deny",
      message: "Not permitted here.",
    });
    const { el, received } = zone();
    const event = drop([file("customers.csv", CUSTOMERS)], el);
    await flush();

    // Cancelled, never replayed: the zone's handler must not fire.
    expect(event.defaultPrevented).toBe(true);
    expect(received).toHaveLength(0);
    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      "Not permitted here.",
    );
  });

  it("leaves a drop that carries no files alone", async () => {
    const h = reset({ allow: true, reason: "allowed" });
    const { el, received } = zone();
    const event = drop([], el);
    await flush();

    // Not a file drop: nothing is held or cancelled, so the page's handler
    // sees it exactly as it would with the extension absent.
    expect(event.defaultPrevented).toBe(false);
    expect(h.sent).toHaveLength(0);
    expect(received).toHaveLength(1);
    expect(received[0]).toHaveLength(0);
  });

  it("sends the page's own URL, not the dropzone's claim on it", async () => {
    const h = reset({ allow: true, reason: "allowed" });
    drop([file("customers.csv", CUSTOMERS)]);
    await flush();

    // The change handler resolves the upload's target from the form; a drop
    // has no form, so the target is the page itself.
    expect(h.sent[0].targetURL).toContain("mail.personal.example");
  });

  it("uses the built-in wording when the agent refuses without one", async () => {
    reset({ allow: false, reason: "policy_deny" });
    drop([file("customers.csv", CUSTOMERS)]);
    await flush();

    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      '"customers.csv" was not attached: it contains data your organisation does not permit here.',
    );
  });

  it("checks every file, not just the first", async () => {
    const h = reset({ allow: true, reason: "allowed" });
    drop([file("one.csv", CUSTOMERS), file("two.csv", CUSTOMERS)]);
    await flush();

    expect(h.sent.map((m) => m.fileName)).toEqual(["one.csv", "two.csv"]);
  });

  it("stops at the first refusal rather than asking about the rest", async () => {
    const h = reset((msg) =>
      msg.fileName === "one.csv"
        ? { allow: false, reason: "policy_deny" }
        : { allow: true, reason: "allowed" },
    );
    drop([file("one.csv", CUSTOMERS), file("two.csv", CUSTOMERS)]);
    await flush();

    // The same rule as the picker: the drop as a whole was refused, so
    // evaluating the rest would spend a user's seconds on an outcome that
    // cannot change.
    expect(h.sent).toHaveLength(1);
  });

  it("lets a warned drop land and shows the warn message", async () => {
    const h = reset({
      allow: true,
      reason: "warn",
      message: "Careful with that.",
    });
    const { el, received } = zone();
    drop([file("customers.csv", CUSTOMERS)], el);
    await flush();

    // A warn is still an allow: the drop is replayed and the zone gets it,
    // with the warning surfaced alongside.
    expect(h.sent).toHaveLength(1);
    expect(received).toHaveLength(1);
    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      "Careful with that.",
    );
  });

  it("lets a sanitized drop through in its original form with the notice", async () => {
    // A drop has no seam to swap a disarmed copy into: the replay carries the
    // files the user dragged, and they cannot be replaced. The original goes
    // to the dropzone and the user is told.
    reset({
      allow: true,
      reason: "sanitized",
      sanitized_content: btoa("disarmed bytes"),
      message: "This file contained macros and was sanitized.",
    });
    const { el, received } = zone();
    const event = drop([file("invoice.docm", "macro-laden bytes")], el);
    await flush();

    // It still lands -- the held drop is replayed -- and what lands is the
    // original bytes, not the disarmed copy.
    expect(event.defaultPrevented).toBe(true);
    expect(received).toHaveLength(1);
    expect(received[0][0].name).toBe("invoice.docm");
    expect(await received[0][0].text()).toBe("macro-laden bytes");
    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      "This file contained macros and was sanitized.",
    );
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

describe("when the same file is dropped again", () => {
  it("reuses a recent verdict instead of asking the agent twice", async () => {
    const h = reset({ allow: true, reason: "allowed" });
    const { el, received } = zone();
    const same = file("customers.csv", CUSTOMERS);

    drop([same], el);
    await flush();
    const first = h.sent.length;

    // Same name, size and lastModified: the verdict is already known, so the
    // second drop is served from the cache with no new round trip.
    drop([same], el);
    await flush();

    expect(first).toBeGreaterThan(0);
    expect(h.sent.length).toBe(first);
    expect(received).toHaveLength(2);
  });
});

describe("when inspecting a drop goes wrong", () => {
  it("fails open and still lands the drop", async () => {
    // A file the browser refuses to read. Inspection throws, so the channel
    // fails open the same way it always has -- but the drop is not eaten: it
    // is replayed and the page's handler receives the file.
    const broken = new File([new Blob(["x"])], "broken.csv");
    broken.slice = () => {
      throw new TypeError("cannot read this file");
    };
    const { el, received } = zone();
    reset({ allow: true, reason: "allowed" });
    drop([broken], el);
    await flush();

    expect(document.getElementById("dlp-notice")).toBeNull();
    expect(received).toHaveLength(1);
    expect(received[0][0].name).toBe("broken.csv");
  });
});

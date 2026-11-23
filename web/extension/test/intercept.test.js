/**
 * Paste and file-input interception, executed against a real DOM.
 *
 * These two shipped before the prompt channel and had never been run either.
 * The file-input path is the weaker of the two here: it assigns `input.files`
 * from a DataTransfer, and the test environment has neither, so both are
 * shimmed in setup.js. That shim is named there rather than hidden, because a
 * green run on it is not evidence that Chrome accepts the assignment.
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
  // The paste path falls back to this when execCommand is unavailable, which it
  // is here; happy-dom has no editing commands.
  document.execCommand = () => false;
});

afterEach(() => {
  document.body.innerHTML = "";
});

const CUSTOMERS = "name,aadhaar\nA Sharma,223456789012\nB Rao,334567890123\n";

/** paste dispatches a paste carrying text, as a browser would. */
function paste(target, text) {
  const event = new Event("paste", { bubbles: true, cancelable: true });
  event.clipboardData = {
    getData: (kind) => (kind === "text/plain" ? text : ""),
  };
  target.dispatchEvent(event);
  return event;
}

describe("paste into a page", () => {
  it("is cancelled and sent for a verdict", async () => {
    const h = reset({ allow: true, reason: "allowed" });
    const box = document.createElement("textarea");
    document.body.appendChild(box);

    const event = paste(box, CUSTOMERS);
    expect(event.defaultPrevented).toBe(true);

    await flush();
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0].kind).toBe("paste");
    expect(atob(h.sent[0].content)).toContain("A Sharma");
  });

  it("does not insert text the agent refused", async () => {
    reset({
      allow: false,
      reason: "policy_deny",
      message: "Not permitted here.",
    });
    const box = document.createElement("textarea");
    document.body.appendChild(box);

    paste(box, CUSTOMERS);
    await flush();

    expect(box.value).toBe("");
    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      "Not permitted here.",
    );
  });

  it("asks for a reason, with the policy's choices, before inserting anything", async () => {
    // The dialog's controls live in a closed shadow root on purpose (see
    // README.md), so this asserts what is observable from the page: the
    // prompt opened, the paste was held, and nothing was answered yet.
    reset({
      allow: false,
      reason: "justify",
      message: "Customer data needs a reason.",
      reasons: ["Business need, approved by manager", "Other (explain)"],
    });
    const box = document.createElement("textarea");
    document.body.appendChild(box);

    paste(box, CUSTOMERS);
    await flush();

    expect(document.getElementById("dlp-justify")).not.toBeNull();
    expect(box.value).toBe("");
    expect(sent).toHaveLength(1);
    document.getElementById("dlp-justify")?.remove();
  });

  it("inserts text the agent permitted", async () => {
    reset({ allow: true, reason: "allowed" });
    const box = document.createElement("textarea");
    document.body.appendChild(box);

    paste(box, CUSTOMERS);
    await flush();

    expect(box.value).toContain("A Sharma");
  });

  it("inserts the masked text on a redact verdict, not the original", async () => {
    const masked = "name,aadhaar\nA Sharma,XXXXXXXX9012\nB Rao,XXXXXXXX0123\n";
    reset({
      allow: true,
      reason: "redacted",
      redacted_content: btoa(unescape(encodeURIComponent(masked))),
      message: "Sensitive data was masked.",
    });
    const box = document.createElement("textarea");
    document.body.appendChild(box);

    paste(box, CUSTOMERS);
    await flush();

    expect(box.value).toBe(masked);
    expect(box.value).not.toContain("223456789012");
    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      "Sensitive data was masked.",
    );
  });

  it("ignores a short paste", async () => {
    const h = reset({ allow: true });
    const box = document.createElement("textarea");
    document.body.appendChild(box);

    const event = paste(box, "yes");
    await flush();

    expect(event.defaultPrevented).toBe(false);
    expect(h.sent).toHaveLength(0);
  });

  it("ignores a paste into something that is not editable", async () => {
    const h = reset({ allow: true });
    const div = document.createElement("div");
    document.body.appendChild(div);

    paste(div, CUSTOMERS);
    await flush();

    expect(h.sent).toHaveLength(0);
  });
});

describe("choosing a file for upload", () => {
  /** pick simulates the user choosing files in a picker. */
  function pick(files) {
    const input = document.createElement("input");
    input.type = "file";
    document.body.appendChild(input);
    // happy-dom's input.files is read-only, so it is defined per element here.
    let current = files;
    Object.defineProperty(input, "files", {
      configurable: true,
      get: () => current,
      set: (next) => {
        current = next;
      },
    });
    // A browser empties the file list when value is set to "". happy-dom does
    // not, and without this the "input is left empty" assertion would pass or
    // fail on the shim rather than on the extension.
    Object.defineProperty(input, "value", {
      configurable: true,
      get: () => "",
      set: (v) => {
        if (v === "") current = [];
      },
    });
    input.dispatchEvent(new Event("change", { bubbles: true }));
    return input;
  }

  it("sends the chosen file for a verdict", async () => {
    const h = reset({ allow: true, reason: "allowed" });
    pick([makeFile("customers.csv", CUSTOMERS)]);
    await flush();

    expect(h.sent).toHaveLength(1);
    expect(h.sent[0].kind).toBe("upload");
    expect(h.sent[0].fileName).toBe("customers.csv");
    expect(atob(h.sent[0].content)).toContain("A Sharma");
  });

  it("leaves the input empty when the agent refuses", async () => {
    reset({ allow: false, reason: "policy_deny" });
    const input = pick([makeFile("customers.csv", CUSTOMERS)]);
    await flush();

    expect(input.files.length ?? input.files._files?.length ?? 0).toBe(0);
    expect(document.getElementById("dlp-notice")).not.toBeNull();
  });

  it("checks every file, not just the first", async () => {
    const h = reset({ allow: true, reason: "allowed" });
    pick([makeFile("one.csv", CUSTOMERS), makeFile("two.csv", CUSTOMERS)]);
    await flush();

    expect(h.sent).toHaveLength(2);
    expect(h.sent.map((m) => m.fileName)).toEqual(["one.csv", "two.csv"]);
  });

  it("stops at the first refusal rather than attaching the rest", async () => {
    const h = reset((msg) =>
      msg.fileName === "one.csv"
        ? { allow: false, reason: "policy_deny" }
        : { allow: true, reason: "allowed" },
    );
    pick([makeFile("one.csv", CUSTOMERS), makeFile("two.csv", CUSTOMERS)]);
    await flush();

    // The second file is never asked about: the attachment as a whole is
    // refused, so evaluating the rest would spend a user's seconds on an
    // outcome that cannot change.
    expect(h.sent).toHaveLength(1);
  });

  it("attaches the disarmed file on a sanitize verdict, not the original", async () => {
    const disarmed = "disarmed docx bytes, macro stripped";
    reset({
      allow: true,
      reason: "sanitized",
      sanitized_content: btoa(disarmed),
      message: "This file contained macros and was sanitized.",
    });
    const input = pick([makeFile("invoice.docm", "macro-laden docx bytes")]);
    await flush();

    expect(input.files.length).toBe(1);
    const attached = input.files[0];
    expect(attached.name).toBe("invoice.docm");
    expect(await attached.text()).toBe(disarmed);
    expect(document.getElementById("dlp-notice")?.textContent).toBe(
      "This file contained macros and was sanitized.",
    );
  });

  it("attaches the original file when the agent finds nothing to sanitize", async () => {
    reset({ allow: true, reason: "allowed" });
    const input = pick([makeFile("notes.docx", CUSTOMERS)]);
    await flush();

    expect(input.files.length).toBe(1);
    expect(await input.files[0].text()).toBe(CUSTOMERS);
  });
});

describe("when inspecting the selection goes wrong", () => {
  it("gives the user their attachment back rather than eating it", async () => {
    // A file the browser refuses to read. Before the loop was guarded this threw
    // as an unhandled rejection: the files had already been taken out of the
    // input, so the picker was left silently empty and the user had no idea why.
    const broken = new File([new Blob(["x"])], "broken.csv");
    broken.slice = () => {
      throw new TypeError("cannot read this file");
    };

    reset({ allow: true, reason: "allowed" });
    const input = document.createElement("input");
    input.type = "file";
    document.body.appendChild(input);
    let current = [broken];
    Object.defineProperty(input, "files", {
      configurable: true,
      get: () => current,
      set: (next) => {
        current = next;
      },
    });
    Object.defineProperty(input, "value", {
      configurable: true,
      get: () => "",
      set: (v) => {
        if (v === "") current = [];
      },
    });

    input.dispatchEvent(new Event("change", { bubbles: true }));
    await flush();

    expect(current.length).toBe(1);
    expect(current[0].name).toBe("broken.csv");
  });
});

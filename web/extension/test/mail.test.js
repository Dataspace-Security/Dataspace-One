/**
 * The webmail channel (mail.js), against a real DOM shaped like the Gmail and
 * Outlook compose windows. The markup here is a reduction of what the
 * providers render, not a copy; a green run says the logic holds for that
 * shape, not that the live pages still have it.
 */

import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import { flush } from "./setup.js";

const mail = globalThis.dlpMail;

function gmailCompose({ to = [], cc = [], subject = "", body = "" } = {}) {
  document.body.innerHTML = `
    <div role="dialog" class="compose">
      <div aria-label="From">me@bank.example</div>
      <div aria-label="To recipients">
        ${to.map((a) => `<span email="${a}" data-hovercard-id="${a}">${a.split("@")[0]}</span>`).join("")}
        <input aria-label="To recipients" value="" />
      </div>
      <div aria-label="Cc recipients">
        ${cc.map((a) => `<span email="${a}">${a}</span>`).join("")}
      </div>
      <input name="subjectbox" value="${subject}" />
      <div aria-label="Message Body" contenteditable="true" role="textbox">${body}</div>
      <input type="file" id="attach" />
      <div role="button" aria-label="Send ‪(Ctrl-Enter)‬" id="send">Send</div>
      <div role="button" aria-label="Schedule send" id="later">v</div>
    </div>`;
  const bodyEl = document.querySelector('[aria-label="Message Body"]');
  // happy-dom does not derive innerText from children.
  Object.defineProperty(bodyEl, "innerText", { value: body });
  return document.querySelector(".compose");
}

function outlookCompose({ to = [] } = {}) {
  document.body.innerHTML = `
    <div class="ms-compose">
      <div aria-label="To">
        ${to.map((a) => `<span title="${a}">Person</span>`).join("")}
      </div>
      <input aria-label="Add a subject" value="Q3" />
      <div aria-label="Message body" contenteditable="true" role="textbox">Hello</div>
      <button aria-label="Send" id="send">Send</button>
    </div>`;
  return document.querySelector(".ms-compose");
}

describe("reading the compose window", () => {
  it("keeps only the domains of Gmail's recipients", () => {
    gmailCompose({
      to: ["a.sharma@partner.example", "b@bank.example"],
      cc: ["x@gmail.com"],
    });
    const got = mail.recipientDomains(
      document.getElementById("send"),
      document,
    );
    expect(got.sort()).toEqual(
      ["bank.example", "gmail.com", "partner.example"].sort(),
    );
    for (const d of got) expect(d).not.toContain("@");
  });

  it("reads Outlook's recipient wells", () => {
    outlookCompose({ to: ["Ravi <ravi@vendor.example>"] });
    expect(
      mail.recipientDomains(document.getElementById("send"), document),
    ).toEqual(["vendor.example"]);
  });

  it("does not count the sender as a recipient", () => {
    gmailCompose({ to: ["a@partner.example"] });
    expect(
      mail.recipientDomains(document.getElementById("send"), document),
    ).toEqual(["partner.example"]);
  });

  it("reads the subject and body", () => {
    gmailCompose({ subject: "Customer list", body: "PAN ABCPE1234F" });
    expect(mail.messageText(document.getElementById("send"), document)).toBe(
      "Customer list\n\nPAN ABCPE1234F",
    );
  });

  it("knows Send from Schedule send", () => {
    gmailCompose();
    expect(mail.sendControl(document.getElementById("send"))).not.toBeNull();
    expect(mail.sendControl(document.getElementById("later"))).toBeNull();
  });
});

describe("reclassify", () => {
  it("turns an upload on a webmail page into an attachment with recipients", () => {
    gmailCompose({ to: ["a@partner.example"] });
    const got = mail.reclassify(
      { kind: "upload", fileName: "x.csv" },
      document,
      new URL("https://mail.google.com/mail/u/0/"),
      document.getElementById("attach"),
    );
    expect(got.kind).toBe("mail_attach");
    expect(got.recipientDomains).toEqual(["partner.example"]);
    expect(got.fileName).toBe("x.csv");
  });

  it("leaves every other page, and every other kind, alone", () => {
    gmailCompose({ to: ["a@partner.example"] });
    const upload = { kind: "upload" };
    expect(
      mail.reclassify(upload, document, new URL("https://drive.example/")),
    ).toBe(upload);
    const paste = { kind: "paste" };
    expect(
      mail.reclassify(paste, document, new URL("https://mail.google.com/")),
    ).toBe(paste);
  });
});

describe("holding Send", () => {
  let asked;
  let answer;
  let pageSaw;

  beforeAll(() => {
    mail.install(document, new URL("https://mail.google.com/mail/u/0/"), {
      check: async (payload) => {
        asked.push(payload);
        return answer;
      },
      resolve: async (a) => a,
      tell: () => {},
    });
    // The page's own handler, registered after ours, in the bubble phase.
    document.addEventListener("click", (e) => {
      if (e.target instanceof Element && e.target.id === "send")
        pageSaw.push(e.type);
    });
  });

  beforeEach(() => {
    asked = [];
    pageSaw = [];
  });

  it("asks the agent and sends when allowed", async () => {
    answer = { allow: true, reason: "allowed" };
    gmailCompose({ to: ["a@partner.example"], subject: "S", body: "B" });
    document.getElementById("send").click();
    expect(pageSaw).toEqual([]); // held while the agent decides
    await flush();
    expect(asked).toHaveLength(1);
    expect(asked[0].kind).toBe("mail_send");
    expect(asked[0].recipientDomains).toEqual(["partner.example"]);
    expect(decodeURIComponent(escape(atob(asked[0].content)))).toBe("S\n\nB");
    expect(pageSaw).toEqual(["click"]); // replayed
  });

  it("does not send when refused", async () => {
    answer = { allow: false, reason: "policy_deny" };
    gmailCompose({ to: ["a@gmail.com"], body: "PAN ABCPE1234F" });
    document.getElementById("send").click();
    await flush();
    expect(asked).toHaveLength(1);
    expect(pageSaw).toEqual([]);
  });

  it("holds Ctrl+Enter in the compose body", async () => {
    answer = { allow: false, reason: "policy_deny" };
    gmailCompose({ to: ["a@gmail.com"], body: "x" });
    const body = document.querySelector('[aria-label="Message Body"]');
    const ev = new KeyboardEvent("keydown", {
      key: "Enter",
      ctrlKey: true,
      bubbles: true,
      cancelable: true,
    });
    body.dispatchEvent(ev);
    expect(ev.defaultPrevented).toBe(true);
    await flush();
    expect(asked[0].kind).toBe("mail_send");
  });
});

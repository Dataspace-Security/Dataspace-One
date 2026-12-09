/**
 * Every block explains itself and offers a request (explain.js), and the
 * content script uses it.
 *
 * The panel is built in a closed shadow root in production, so a page can
 * neither restyle it nor read the reason typed into it. renderPanel takes the
 * shadow mode as an option, and these tests open it to click through the
 * request flow; content.js only ever uses the closed default, which is why
 * the content-script tests below assert on what was sent and that a panel
 * exists, not on its insides.
 */

import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import {
  flush,
  installSharedChrome,
  resetSent,
  sent,
  setAnswer,
} from "./setup.js";

const { explanationOf, exceptionPayload, renderPanel, validReason } =
  globalThis.dlpExplain;

const BLOCK = {
  id: 7,
  allow: false,
  reason: "policy_deny",
  message: "Customer data stays inside the bank.",
  policy_name: "No customer data to personal webmail",
  data_types: ["Aadhaar number", "PAN"],
  instead: "Use the approved file share",
  exception_token: "0123456789abcdef0123456789abcdef",
};

describe("explanationOf", () => {
  it("says why, what instead, and offers the request", () => {
    const m = explanationOf(BLOCK, "fallback");
    expect(m.title).toBe("Stopped by your organisation's policy");
    expect(m.why).toBe(
      "This contains Aadhaar number and PAN, which “No customer data to personal webmail” does not allow here.",
    );
    expect(m.message).toBe("Customer data stays inside the bank.");
    expect(m.instead).toBe("Use the approved file share");
    expect(m.token).toBe(BLOCK.exception_token);
    expect(m.persistent).toBe(true);
    expect(m.tool).toBeNull();
  });

  it("offers the approved AI tool, and only an https one", () => {
    const m = explanationOf({
      ...BLOCK,
      approved_tool_url: "https://ai.bank.example/chat",
      approved_tool_name: "ai.bank.example",
    });
    expect(m.tool).toEqual({
      url: "https://ai.bank.example/chat",
      name: "ai.bank.example",
    });
    expect(
      explanationOf({ ...BLOCK, approved_tool_url: "javascript:alert(1)" })
        .tool,
    ).toBeNull();
  });

  it("is null for an answer with nothing to explain, so the plain notice shows", () => {
    expect(
      explanationOf({ allow: false, reason: "policy_deny", message: "No." }),
    ).toBeNull();
    expect(explanationOf(null)).toBeNull();
  });

  it("names the outcome", () => {
    expect(explanationOf({ ...BLOCK, reason: "warn" }).title).toBe(
      "Check before you continue",
    );
    expect(explanationOf({ ...BLOCK, reason: "redacted" }).title).toBe(
      "Sensitive data was masked",
    );
  });
});

describe("exceptionPayload", () => {
  it("needs a token, a real reason and one of the offered time boxes", () => {
    expect(exceptionPayload("tok", "  quarterly audit upload  ", "1d")).toEqual(
      {
        kind: "exception",
        exceptionToken: "tok",
        reason: "quarterly audit upload",
        duration: "1d",
      },
    );
    expect(exceptionPayload("", "quarterly audit upload", "1d")).toBeNull();
    expect(exceptionPayload("tok", "pls", "1d")).toBeNull();
    expect(exceptionPayload("tok", "quarterly audit upload", "1y")).toBeNull();
    expect(validReason("x".repeat(1001))).toBe(false);
  });
});

describe("renderPanel", () => {
  afterEach(() => {
    document.body.innerHTML = "";
  });

  it("files a request with the reason and time box, then says what happens next", async () => {
    const ask = vi.fn(async () => ({
      message: "Your request has been sent to your administrator.",
    }));
    const host = renderPanel(document, explanationOf(BLOCK), {
      ask,
      shadowMode: "open",
    });
    const root = host.shadowRoot;

    expect(root.getElementById("w").textContent).toContain(
      "Aadhaar number and PAN",
    );
    expect(root.getElementById("i").textContent).toBe(
      "Instead: Use the approved file share",
    );
    expect(root.getElementById("form").hidden).toBe(true);

    root.getElementById("ask").click();
    expect(root.getElementById("form").hidden).toBe(false);

    const send = root.getElementById("send");
    const reason = root.getElementById("reason");
    reason.value = "short";
    reason.dispatchEvent(new Event("input"));
    expect(send.disabled).toBe(true);

    reason.value = "Sending the reconciliation to the auditor";
    reason.dispatchEvent(new Event("input"));
    expect(send.disabled).toBe(false);
    root.querySelector('input[value="1w"]').checked = true;

    root
      .getElementById("form")
      .dispatchEvent(new Event("submit", { cancelable: true }));
    await flush(3);

    expect(ask).toHaveBeenCalledWith({
      kind: "exception",
      exceptionToken: BLOCK.exception_token,
      reason: "Sending the reconciliation to the auditor",
      duration: "1w",
    });
    expect(root.getElementById("status").textContent).toBe(
      "Your request has been sent to your administrator.",
    );
    // One request per prompt.
    expect(root.getElementById("ask").hidden).toBe(true);
  });

  it("offers no request without a token", () => {
    const host = renderPanel(
      document,
      explanationOf({ ...BLOCK, exception_token: "" }),
      { ask: async () => ({}), shadowMode: "open" },
    );
    expect(host.shadowRoot.getElementById("ask").hidden).toBe(true);
  });

  it("shows the workspace's own product name and colour, and only safe ones", () => {
    const host = renderPanel(
      document,
      explanationOf({
        ...BLOCK,
        notice_url: "https://console.bank.example/notice/bank",
        product_name: "Bank Shield",
        brand_color: "#0F766E",
      }),
      { shadowMode: "open" },
    );
    const root = host.shadowRoot;
    expect(root.getElementById("brand").textContent).toBe("Bank Shield");
    expect(root.getElementById("notice").textContent).toBe(
      "What Bank Shield records on this device",
    );
    expect(root.querySelector(".card").style.borderLeftColor).not.toBe("");

    const plain = renderPanel(
      document,
      explanationOf({
        ...BLOCK,
        product_name: "<b>x</b>".repeat(20),
        brand_color: "red;background:url(x)",
      }),
      { shadowMode: "open" },
    );
    expect(plain.shadowRoot.getElementById("brand").hidden).toBe(true);
    expect(plain.shadowRoot.getElementById("notice").textContent).toBe(
      "What DSS ONE records on this device",
    );
  });

  it("links the employee notice, and only a safe one", () => {
    const host = renderPanel(
      document,
      explanationOf({
        ...BLOCK,
        notice_url: "https://console.bank.example/notice/bank",
      }),
      { shadowMode: "open" },
    );
    const a = host.shadowRoot.getElementById("notice");
    expect(a.hidden).toBe(false);
    expect(a.textContent).toBe("What DSS ONE records on this device");
    expect(a.getAttribute("href")).toBe(
      "https://console.bank.example/notice/bank",
    );
    expect(a.getAttribute("target")).toBe("_blank");
    expect(a.getAttribute("rel")).toContain("noopener");
    expect(a.getAttribute("rel")).toContain("noreferrer");

    for (const bad of [
      "javascript:alert(1)",
      "data:text/html,hi",
      "http://console.bank.example/notice/bank",
      "https://user:pw@console.bank.example/notice/bank",
      "",
      undefined,
    ]) {
      const h = renderPanel(
        document,
        explanationOf({ ...BLOCK, notice_url: bad }),
        { shadowMode: "open" },
      );
      const link = h.shadowRoot.getElementById("notice");
      expect(link.hidden).toBe(true);
      expect(link.getAttribute("href")).toBeNull();
    }
    expect(
      explanationOf({
        ...BLOCK,
        notice_url: "http://localhost:8080/notice/bank",
      }).notice,
    ).toBe("http://localhost:8080/notice/bank");
  });

  it("links the approved tool", () => {
    const host = renderPanel(
      document,
      explanationOf({
        ...BLOCK,
        approved_tool_url: "https://ai.bank.example/",
        approved_tool_name: "ai.bank.example",
      }),
      { shadowMode: "open" },
    );
    const a = host.shadowRoot.getElementById("tool");
    expect(a.textContent).toBe("Use ai.bank.example instead");
    expect(a.getAttribute("href")).toBe("https://ai.bank.example/");
    expect(a.getAttribute("rel")).toContain("noopener");
  });
});

describe("the content script", () => {
  beforeAll(async () => {
    installSharedChrome();
    await import("../content.js");
  });

  beforeEach(() => {
    resetSent();
    document.body.innerHTML = "";
    document.execCommand = () => false;
  });

  afterEach(() => {
    document.body.innerHTML = "";
  });

  function paste(target, text) {
    const event = new Event("paste", { bubbles: true, cancelable: true });
    event.clipboardData = { getData: (k) => (k === "text/plain" ? text : "") };
    target.dispatchEvent(event);
  }

  it("shows the explaining panel for a block that carries a policy", async () => {
    Object.defineProperty(window, "location", {
      writable: true,
      value: new URL("https://mail.personal.example/compose"),
    });
    setAnswer(BLOCK);
    const box = document.createElement("textarea");
    document.body.appendChild(box);
    paste(box, "name,aadhaar\nA Sharma,223456789012\n");
    await flush();

    const panel = document.getElementById("dlp-notice");
    expect(panel).not.toBeNull();
    // The panel's insides are in a closed shadow root; the page sees none of it.
    expect(panel.shadowRoot).toBeNull();
    expect(panel.textContent).toBe("");
    expect(box.value).toBe("");
  });

  it("tells the agent which kind of account Gmail is signed in with, as a domain only", async () => {
    Object.defineProperty(window, "location", {
      writable: true,
      value: new URL("https://mail.google.com/mail/u/0/#inbox"),
    });
    document.title = "Inbox (2) - priya@bank.example - Gmail";
    setAnswer({ allow: true, reason: "allowed" });
    const box = document.createElement("textarea");
    document.body.appendChild(box);
    paste(box, "name,aadhaar\nA Sharma,223456789012\n");
    await flush();

    expect(sent).toHaveLength(1);
    expect(sent[0].accountDomain).toBe("bank.example");
    expect(JSON.stringify(sent[0])).not.toContain("priya");
    document.title = "";
  });

  it("sends no account hint on a site it cannot read", async () => {
    Object.defineProperty(window, "location", {
      writable: true,
      value: new URL("https://www.dropbox.com/home"),
    });
    setAnswer({ allow: true, reason: "allowed" });
    const box = document.createElement("textarea");
    document.body.appendChild(box);
    paste(box, "name,aadhaar\nA Sharma,223456789012\n");
    await flush();

    expect(sent).toHaveLength(1);
    expect(sent[0].accountDomain).toBeUndefined();
    expect(sent[0].accountConsumer).toBeUndefined();
  });
});

describe("translated messages and the policy link (GA24)", () => {
  const { translatedMessage } = globalThis.dlpExplain;
  const t = { hi: "यह अपलोड रोका गया।", "pt-br": "Bloqueado." };

  it("picks the exact tag, then the base language", () => {
    expect(translatedMessage(t, ["hi-IN"])).toBe(t.hi);
    expect(translatedMessage(t, ["pt-BR"])).toBe("Bloqueado.");
  });

  it("falls back to the English message when nothing fits", () => {
    expect(translatedMessage(t, ["fr-FR"])).toBeNull();
    expect(translatedMessage(t, ["en-US", "hi"])).toBeNull();
    expect(translatedMessage(undefined, ["hi"])).toBeNull();
  });

  it("carries only an https policy link", () => {
    const ok = explanationOf({
      ...BLOCK,
      policy_link: "https://acme.example/dh",
    });
    expect(ok.policyLink).toBe("https://acme.example/dh");
    const bad = explanationOf({ ...BLOCK, policy_link: "javascript:alert(1)" });
    expect(bad.policyLink).toBe("");
  });
});

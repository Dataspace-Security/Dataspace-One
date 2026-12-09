/**
 * "Report as false positive" and the coaching note on the block/warn panel
 * (report.js), through the panel explain.js renders.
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

const { explanationOf, renderPanel } = globalThis.dlpExplain;
const { extrasOf, reportPayload, preferredLang, MAX_COMMENT } =
  globalThis.dlpReport;

const NOTE = {
  topic: "aadhaar-pan",
  en: {
    title: "Aadhaar, PAN and other ID numbers",
    text: "Share them only through approved systems.",
  },
  hi: {
    title: "आधार, पैन और अन्य पहचान संख्या",
    text: "इन्हें केवल स्वीकृत सिस्टम से साझा करें।",
  },
};

const BLOCK = {
  id: 7,
  allow: false,
  reason: "policy_deny",
  policy_name: "No customer data to personal webmail",
  data_types: ["Aadhaar number"],
  report_token: "fedcba9876543210fedcba9876543210",
  coaching: [NOTE],
};

function open(answer, opts = {}) {
  const host = renderPanel(document, explanationOf(answer), {
    shadowMode: "open",
    ...opts,
  });
  return host.shadowRoot;
}

describe("extrasOf", () => {
  it("reads the report token and well-formed notes only", () => {
    const x = extrasOf({
      ...BLOCK,
      coaching: [NOTE, { topic: "half", en: NOTE.en }, "junk"],
    });
    expect(x.reportToken).toBe(BLOCK.report_token);
    expect(x.coaching).toEqual([NOTE]);
  });

  it("is null for an answer from an agent that sends neither", () => {
    expect(extrasOf({ policy_name: "x" })).toBeNull();
    expect(extrasOf(null)).toBeNull();
  });
});

describe("reportPayload", () => {
  it("needs a token and keeps the comment optional and bounded", () => {
    expect(reportPayload("", "x")).toBeNull();
    expect(reportPayload("t", "  ")).toEqual({
      kind: "false_positive",
      reportToken: "t",
      comment: "",
    });
    expect(reportPayload("t", "क".repeat(MAX_COMMENT))).not.toBeNull();
    expect(reportPayload("t", "क".repeat(MAX_COMMENT + 1))).toBeNull();
  });

  it("starts in Hindi for a Hindi browser", () => {
    expect(preferredLang({ language: "hi-IN" })).toBe("hi");
    expect(preferredLang({ language: "en-IN" })).toBe("en");
    expect(preferredLang(undefined)).toBe("en");
  });
});

describe("the panel", () => {
  afterEach(() => {
    document.body.innerHTML = "";
  });

  it("reports the event with one click and an optional comment", async () => {
    const report = vi.fn(async () => ({
      reason: "reported",
      message:
        "Thanks. Your administrator will see that you think this was a mistake.",
    }));
    const root = open(BLOCK, { report });

    const button = root.getElementById("dlp-fp");
    expect(button.textContent).toBe("Report as false positive");
    expect(root.getElementById("dlp-fp-form").hidden).toBe(true);
    button.click();
    expect(root.getElementById("dlp-fp-form").hidden).toBe(false);

    root.getElementById("dlp-fp-comment").value =
      "  These are dummy numbers from a test sheet  ";
    root
      .getElementById("dlp-fp-form")
      .dispatchEvent(new Event("submit", { cancelable: true }));
    await flush(3);

    expect(report).toHaveBeenCalledWith({
      kind: "false_positive",
      reportToken: BLOCK.report_token,
      comment: "These are dummy numbers from a test sheet",
    });
    const status = root.getElementById("dlp-fp-status");
    expect(status.hidden).toBe(false);
    expect(status.textContent).toContain("Your administrator will see");
    // One message, one report.
    expect(root.getElementById("dlp-fp").hidden).toBe(true);
  });

  it("can be sent again when the report never reached the agent", async () => {
    const report = vi.fn(async () => {
      throw new Error("disconnected");
    });
    const root = open(BLOCK, { report });
    root.getElementById("dlp-fp").click();
    root
      .getElementById("dlp-fp-form")
      .dispatchEvent(new Event("submit", { cancelable: true }));
    await flush(3);
    expect(root.getElementById("dlp-fp-status").textContent).toContain(
      "could not be sent",
    );
    expect(root.getElementById("dlp-fp").hidden).toBe(false);
  });

  it("offers no report without a token", () => {
    const root = open(
      { ...BLOCK, report_token: "" },
      { report: async () => ({}) },
    );
    expect(root.getElementById("dlp-fp")).toBeNull();
    // The coaching note still shows.
    expect(root.getElementById("dlp-learn")).not.toBeNull();
  });

  it("links the coaching note and switches between English and Hindi", () => {
    const root = open(BLOCK, { report: async () => ({}) });
    const learn = root.getElementById("dlp-learn");
    const notes = root.getElementById("dlp-notes");
    expect(learn.textContent).toBe("Why this matters");
    expect(notes.hidden).toBe(true);

    learn.click();
    expect(notes.hidden).toBe(false);
    expect(learn.getAttribute("aria-expanded")).toBe("true");
    expect(notes.textContent).toContain(NOTE.en.text);

    root.querySelector('button[data-lang="hi"]').click();
    expect(notes.textContent).toContain(NOTE.hi.text);
    expect(notes.querySelector("p").lang).toBe("hi");
    expect(learn.textContent).toBe("छिपाएँ");
  });

  it("writes the agent's text as text, never as markup", () => {
    const root = open({
      ...BLOCK,
      coaching: [
        {
          ...NOTE,
          en: { title: "<img src=x onerror=alert(1)>", text: "<b>bold</b>" },
        },
      ],
    });
    root.getElementById("dlp-learn").click();
    const notes = root.getElementById("dlp-notes");
    expect(notes.querySelector("img")).toBeNull();
    expect(notes.querySelector("b")).toBeNull();
    expect(notes.textContent).toContain("<b>bold</b>");
  });

  it("stays until dismissed when it offers a report", () => {
    expect(explanationOf(BLOCK).persistent).toBe(true);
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

  it("shows the panel for a block that offers a report, in a closed root", async () => {
    Object.defineProperty(window, "location", {
      writable: true,
      value: new URL("https://mail.personal.example/compose"),
    });
    setAnswer(BLOCK);
    const box = document.createElement("textarea");
    document.body.appendChild(box);
    const event = new Event("paste", { bubbles: true, cancelable: true });
    event.clipboardData = {
      getData: (k) =>
        k === "text/plain" ? "name,aadhaar\nA Sharma,223456789012\n" : "",
    };
    box.dispatchEvent(event);
    await flush();

    const panel = document.getElementById("dlp-notice");
    expect(panel).not.toBeNull();
    expect(panel.shadowRoot).toBeNull();
    // Nothing about the report or the note reaches the page.
    expect(document.body.textContent).not.toContain("false positive");
    expect(sent.some((m) => m.kind === "paste")).toBe(true);
  });
});

describe("the prompt meets the WCAG checks (PRD 40)", () => {
  it("passes the console's checker with every part shown", async () => {
    // The console's checker (web/console/src/lib/a11y.ts), run over the
    // panel's shadow root: labels, names, roles, references, language.
    const { checkA11y, formatIssues } =
      await import("../../console/src/lib/a11y.ts");
    const root = open(
      {
        ...BLOCK,
        report_token: "tok",
        notice_url: "https://dss.example/notice/alpha",
        policy_name: "USB rule",
        exception_token: "x",
      },
      { report: async () => ({}), ask: async () => ({}) },
    );
    root.getElementById("dlp-learn").click();
    const card = root.querySelector(".card");
    const issues = checkA11y(card);
    expect(issues, formatIssues(issues)).toEqual([]);
  });
});

describe("self-service portal deep link (PRD 40)", () => {
  const { portalLink } = globalThis.dlpExplain;

  it("points at the portal on the notice's console, with the rule's name only", () => {
    const link = portalLink(
      "https://dss.example/notice/alpha",
      "Customer data to personal cloud",
    );
    const u = new URL(link);
    expect(u.origin).toBe("https://dss.example");
    expect(u.pathname).toBe("/my-requests");
    expect(u.searchParams.get("kind")).toBe("dlp_exception");
    expect(u.searchParams.get("subject")).toBe(
      "Customer data to personal cloud",
    );
    expect([...u.searchParams.keys()].sort()).toEqual(["kind", "subject"]);
  });

  it("offers no link without a notice it would trust", () => {
    expect(portalLink("", "x")).toBe("");
    expect(portalLink("javascript:alert(1)", "x")).toBe("");
    expect(portalLink("http://evil.example/notice/a", "x")).toBe("");
  });

  it("shows the link on the panel when the answer carries a notice", () => {
    const root = open({
      ...BLOCK,
      notice_url: "https://dss.example/notice/alpha",
      policy_name: "USB rule",
    });
    const a = root.getElementById("portal");
    expect(a.hidden).toBe(false);
    expect(a.href).toContain("/my-requests?kind=dlp_exception");
    const none = open({ ...BLOCK, notice_url: "" });
    expect(none.getElementById("portal").hidden).toBe(true);
  });
});

describe("regional languages (PRD 40)", () => {
  const TA = {
    title: "ஆதார், பான்",
    text: "அங்கீகரிக்கப்பட்ட அமைப்புகள் வழியாக மட்டுமே பகிருங்கள்.",
  };
  const MR = { title: "आधार, पॅन", text: "फक्त मंजूर प्रणालींमधून शेअर करा." };

  it("picks the first browser language a note is in, by base tag", () => {
    expect(preferredLang({ languages: ["ta-IN", "en-GB"] })).toBe("ta");
    expect(preferredLang({ languages: ["fr-FR", "mr-IN"] })).toBe("mr");
    expect(preferredLang({ languages: ["fr-FR"], language: "fr" })).toBe("en");
    expect(preferredLang({ language: "ta" }, ["en", "hi"])).toBe("en");
  });

  it("offers a regional language only when every note has it", () => {
    const { languagesOf, textOf } = globalThis.dlpReport;
    const both = { ...NOTE, i18n: { ta: TA, mr: MR } };
    const onlyTa = { ...NOTE, topic: "usb", i18n: { ta: TA } };
    expect(languagesOf([both, onlyTa]).map(([c]) => c)).toEqual([
      "en",
      "hi",
      "ta",
    ]);
    expect(textOf(onlyTa, "mr")).toBe(NOTE.en);

    const root = open(
      { ...BLOCK, coaching: [both] },
      { report: async () => ({}) },
    );
    const tamil = root.querySelector('button[data-lang="ta"]');
    expect(tamil).not.toBeNull();
    expect(tamil.lang).toBe("ta");
    tamil.click();
    const notes = root.getElementById("dlp-notes");
    expect(notes.textContent).toContain(TA.text);
    expect(notes.querySelector("p").lang).toBe("ta");
    expect(notes.dir).toBe("ltr");
    expect(root.getElementById("dlp-learn").textContent).toBe("மறை");
    // An older agent's note (en and hi only) still offers two.
    const old = open(BLOCK, { report: async () => ({}) });
    expect(old.querySelectorAll(".langs button").length).toBe(2);
  });
});

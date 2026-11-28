// The add-in's pure logic, run with Node's own test runner:
//
//   node --test web/outlook-addin/test/launchevent.test.js
//
// Office.js is stood in for with the smallest object the handler reads; a
// green run says the logic holds, not that a real Outlook calls it this way.

const test = require("node:test");
const assert = require("node:assert/strict");

const DSSONE = require("../launchevent.js");

test("only domains leave Outlook", () => {
  assert.equal(DSSONE.domainOf("Asha.Rao@Partner.Example"), "partner.example");
  assert.equal(DSSONE.domainOf("not an address"), "");
  assert.deepEqual(
    DSSONE.recipientDomains([
      [{ emailAddress: "a@x.example" }, { emailAddress: "b@X.example" }],
      [{ emailAddress: "c@gmail.com" }],
      undefined,
    ]),
    ["x.example", "gmail.com"],
  );
});

test("a reason for one message does not cover another", () => {
  const a = {
    subject: "S",
    body: "B",
    recipients: ["x.example"],
    attachments: [],
  };
  const b = { ...a, recipients: ["y.example"] };
  assert.equal(DSSONE.fingerprint(a), DSSONE.fingerprint({ ...a }));
  assert.notEqual(DSSONE.fingerprint(a), DSSONE.fingerprint(b));
});

test("what Outlook is told for each verdict", () => {
  const full = { canOpenPane: true, sendModeOverride: "promptUser" };
  const old = { canOpenPane: false, sendModeOverride: null };

  assert.deepEqual(DSSONE.completion({ allow: true, verdict: "allow" }, full), {
    allowEvent: true,
  });
  // No answer at all is an allow: fail open.
  assert.deepEqual(DSSONE.completion(null, full), { allowEvent: true });

  const block = DSSONE.completion(
    {
      allow: false,
      verdict: "block",
      message: "No PAN to outside recipients.",
    },
    full,
  );
  assert.equal(block.allowEvent, false);
  assert.match(block.errorMessage, /No PAN/);
  assert.equal(block.commandId, undefined);

  const justify = DSSONE.completion(
    { allow: false, verdict: "justify", message: "Why?" },
    full,
  );
  assert.equal(justify.allowEvent, false);
  assert.equal(justify.commandId, "msgComposeOpenPaneButton");
  assert.equal(justify.cancelLabel, "Give a reason");
  // A client without Mailbox 1.14 cannot open the pane: a plain hold.
  assert.equal(
    DSSONE.completion({ allow: false, verdict: "justify" }, old).commandId,
    undefined,
  );

  const warn = DSSONE.completion(
    { allow: true, verdict: "warn", message: "Careful." },
    full,
  );
  assert.equal(warn.allowEvent, false);
  assert.equal(warn.sendModeOverride, "promptUser");
  // Without sendModeOverride a warning cannot offer "Send anyway": send.
  assert.deepEqual(
    DSSONE.completion({ allow: true, verdict: "warn", message: "x" }, old),
    { allowEvent: true },
  );

  const long = DSSONE.completion(
    { allow: false, verdict: "block", message: "x".repeat(900) },
    full,
  );
  assert.ok(long.errorMessage.length <= 500);
});

function stubOffice({ answer, fail = false, justified = null } = {}) {
  const session = { "dssone-justified": justified };
  const ok = (value) => (cb) => cb({ status: "succeeded", value });
  global.Office = {
    CoercionType: { Text: "text" },
    MailboxEnums: { SendModeOverride: { PromptUser: "promptUser" } },
    context: {
      requirements: { isSetSupported: () => true },
      mailbox: {
        userProfile: { emailAddress: "asha@bank.example" },
        item: {
          subject: { getAsync: ok("Q3 list") },
          body: { getAsync: (_t, cb) => ok("PAN ABCPE1234F")(cb) },
          to: { getAsync: ok([{ emailAddress: "ravi@partner.example" }]) },
          cc: { getAsync: ok([]) },
          bcc: { getAsync: ok([]) },
          getAttachmentsAsync: ok([
            {
              id: "1",
              name: "big.zip",
              size: 50 * 1024 * 1024,
              attachmentType: "file",
            },
          ]),
          sessionData: {
            getAsync: (k, cb) =>
              cb({ status: "succeeded", value: session[k] ?? null }),
            setAsync: (k, v, cb) => {
              session[k] = v;
              cb({ status: "succeeded" });
            },
          },
        },
      },
    },
  };
  global.DSSONE_CONFIG = {
    token: "dsdlp_mail_TEST",
    origin: "https://one.example",
  };
  const posted = [];
  global.fetch = async (url, init) => {
    posted.push({ url, init });
    if (fail) throw new Error("offline");
    return { ok: true, json: async () => answer };
  };
  return { posted, session };
}

function send() {
  return new Promise((resolve) => DSSONE.onMessageSend({ completed: resolve }));
}

test("on send: posts domains only, and holds a block", async () => {
  const { posted } = stubOffice({
    answer: { allow: false, verdict: "block", message: "No." },
  });
  const c = await send();
  assert.equal(c.allowEvent, false);
  assert.equal(posted.length, 1);
  assert.equal(posted[0].url, "https://one.example/api/v1/mail/check");
  assert.equal(posted[0].init.headers.Authorization, "Bearer dsdlp_mail_TEST");
  const body = JSON.parse(posted[0].init.body);
  assert.deepEqual(body.recipients, ["partner.example"]);
  assert.equal(body.mailbox, "asha@bank.example");
  assert.ok(!JSON.stringify(body).includes("ravi@"), "an address left Outlook");
  // Too large to send: the name travels, the content does not.
  assert.deepEqual(body.attachments, [
    { name: "big.zip", size: 50 * 1024 * 1024 },
  ]);
});

test("on send: the server unreachable lets the message go", async () => {
  stubOffice({ fail: true });
  assert.deepEqual(await send(), { allowEvent: true });
});

test("on send: a justify is remembered for the pane, and a reason given there lets it go", async () => {
  const { session, posted } = stubOffice({
    answer: {
      allow: false,
      verdict: "justify",
      message: "Why?",
      reasons: ["Client asked"],
    },
  });
  const c = await send();
  assert.equal(c.allowEvent, false);
  const last = JSON.parse(session["dssone-last"]);
  assert.deepEqual(last.reasons, ["Client asked"]);

  // The pane records the reason against this exact message...
  session["dssone-justified"] = last.print;
  // ...and the next Send goes without asking the server again.
  const again = await send();
  assert.deepEqual(again, { allowEvent: true });
  assert.equal(posted.length, 1);
});

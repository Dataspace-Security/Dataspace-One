/**
 * Service worker: the only part of the extension that talks to the agent.
 *
 * Content scripts cannot use native messaging, and should not be able to: they
 * run in the page's tab and a compromised page is exactly what this feature
 * exists to defend against. Everything from a content script arrives here as a
 * message and is re-shaped before it goes anywhere near the host.
 *
 * MV3 service workers are killed when idle and restarted on the next event, so
 * nothing here may assume it has been alive since the browser started. The port
 * is reconnected lazily and the hello is re-sent on every wake, which is also
 * what keeps the agent's "extension is alive" signal fresh.
 */

const HOST = "com.dataspace.dlp";

// Longer than the agent's own 3s budget plus the relay's overhead. Whichever
// side gives up first decides the outcome, and the agent giving up first means
// the answer is a recorded decision rather than our guess.
const ASK_TIMEOUT_MS = 8000;

// How often to re-announce ourselves. The agent reports the extension as
// missing after four hours without one, so this is frequent enough that a
// browser left open overnight never looks disabled.
const HELLO_INTERVAL_MINUTES = 30;

// How often a page load may ask the agent whether there is news about the
// person's exception requests (exceptions.js). Every page load in every tab
// would otherwise be a round trip to the agent for an answer that is almost
// always "nothing".
const NOTICE_INTERVAL_MS = 20 * 1000;
let lastNoticeAsk = 0;

let port = null;
let nextId = 1;
const pending = new Map();

// DLP-4: a check allowed because the agent could not be reached left no trace
// anywhere -- the agent never saw it. Each one is queued here as a minimal
// record (kind, page host, time; never content or a file name) and sent as one
// "missed" report the next time the agent answers. Capped, newest kept, so a
// browser left without an agent for a week holds a few kilobytes, not a log.
const MISSED_KEY = "dlpMissed";
const MISSED_MAX = 50;
let flushingMissed = false;

/** unreachable is the allow ask() gives when the agent did not answer. */
function unreachable(id) {
  return { id, allow: true, reason: "unavailable", unreachable: true };
}

/**
 * agentAnswered is whether an answer came from a working agent. The native
 * host answers "unavailable" itself when it cannot reach the agent, so that
 * reason counts as unanswered too -- which also covers the agent's own
 * "too busy to decide", a fail-open just the same.
 */
function agentAnswered(answer) {
  return !!answer && !answer.unreachable && answer.reason !== "unavailable";
}

async function noteMissed(kind, pageURL) {
  let host = "";
  try {
    host = new URL(pageURL).hostname;
  } catch {
    // no page URL: the record still counts
  }
  try {
    const v = await chrome.storage.local.get(MISSED_KEY);
    const queue = (v && Array.isArray(v[MISSED_KEY]) ? v[MISSED_KEY] : [])
      .concat({ kind, host, at: Date.now() })
      .slice(-MISSED_MAX);
    await chrome.storage.local.set({ [MISSED_KEY]: queue });
  } catch (e) {
    console.warn("dlp: could not queue a missed check", e);
  }
}

/** flushMissed sends the queued records once the agent is answering again. */
async function flushMissed() {
  if (flushingMissed) return;
  flushingMissed = true;
  try {
    const v = await chrome.storage.local.get(MISSED_KEY);
    const queue = v && Array.isArray(v[MISSED_KEY]) ? v[MISSED_KEY] : [];
    if (!queue.length) return;
    const answer = await ask({ kind: "missed", missed: queue });
    if (agentAnswered(answer)) {
      // Only what was sent: a check missed while this was in flight stays.
      const now = await chrome.storage.local.get(MISSED_KEY);
      const rest = (
        now && Array.isArray(now[MISSED_KEY]) ? now[MISSED_KEY] : []
      ).slice(queue.length);
      await chrome.storage.local.set({ [MISSED_KEY]: rest });
    }
  } catch (e) {
    console.warn("dlp: could not report missed checks", e);
  } finally {
    flushingMissed = false;
  }
}

function connect() {
  if (port) return port;

  port = chrome.runtime.connectNative(HOST);

  port.onMessage.addListener((msg) => {
    const waiter = pending.get(msg.id);
    if (!waiter) return;
    pending.delete(msg.id);
    waiter.resolve(msg);
  });

  port.onDisconnect.addListener(() => {
    // The host exits when the agent is upgraded or uninstalled. Everything in
    // flight resolves to an allow: a browser that stopped accepting uploads
    // because a service restarted is not a trade-off anyone accepts.
    const err = chrome.runtime.lastError;
    console.warn("dlp: native host disconnected", err && err.message);
    port = null;
    for (const [id, waiter] of pending) {
      pending.delete(id);
      waiter.resolve(unreachable(id));
    }
  });

  return port;
}

/**
 * ask sends one request and resolves with the agent's answer.
 *
 * Never rejects. Every caller is standing between a user and something they
 * just clicked, so the failure of this function has to be an allow rather than
 * an exception that a caller might forget to catch.
 */
function ask(request, fixedId) {
  return new Promise((resolve) => {
    let p;
    try {
      p = connect();
    } catch (e) {
      console.warn("dlp: cannot reach the agent", e);
      resolve(unreachable(undefined));
      return;
    }

    // A follow-up -- an answered justification prompt -- must carry the id the
    // agent already refused, or it reads as a fresh upload it has never seen and
    // is rejected. Everything else gets a new one.
    const id = fixedId || nextId++;
    const timer = setTimeout(() => {
      if (pending.delete(id)) {
        console.warn("dlp: the agent did not answer in time");
        resolve(unreachable(id));
      }
    }, ASK_TIMEOUT_MS);

    pending.set(id, {
      resolve: (msg) => {
        clearTimeout(timer);
        resolve(msg);
      },
    });

    try {
      p.postMessage({ ...request, id });
    } catch (e) {
      clearTimeout(timer);
      pending.delete(id);
      console.warn("dlp: could not send to the agent", e);
      resolve(unreachable(id));
    }
  });
}

function browserName() {
  const ua = navigator.userAgent;
  if (ua.includes("Edg/")) return "edge";
  if (ua.includes("Firefox/")) return "firefox";
  return "chrome";
}

async function hello() {
  const answer = await ask({
    kind: "hello",
    browser: browserName(),
    extension_version: chrome.runtime.getManifest().version,
  });
  if (agentAnswered(answer)) flushMissed();

  // The agent's list is authoritative. Broadcasting it to every open tab means
  // a newly sanctioned assistant is watched without a store review and without
  // waiting for the user to reload.
  if (
    answer &&
    Array.isArray(answer.assistant_hosts) &&
    answer.assistant_hosts.length
  ) {
    assistantHosts = answer.assistant_hosts;
    await chrome.storage.local.set({ assistantHosts });
    broadcastAssistants(assistantHosts);
  }
}

// Held so a service worker restarted mid-session does not fall back to the
// built-in list until the next hello.
let assistantHosts = [];

chrome.storage.local.get("assistantHosts").then((v) => {
  if (v && Array.isArray(v.assistantHosts) && v.assistantHosts.length) {
    assistantHosts = v.assistantHosts;
    broadcastAssistants(assistantHosts);
  }
});

async function broadcastAssistants(hosts) {
  let tabs = [];
  try {
    tabs = await chrome.tabs.query({});
  } catch {
    return; // no tabs permission; the next page load picks it up from storage
  }
  for (const tab of tabs) {
    // A tab with no content script rejects this, which is ordinary and not
    // worth logging once per tab on every browser start.
    chrome.tabs
      .sendMessage(tab.id, { type: "dlp-assistants", hosts })
      .catch(() => {});
  }
}

chrome.runtime.onStartup.addListener(hello);
chrome.runtime.onInstalled.addListener(() => {
  hello();
  chrome.alarms.create("dlp-hello", {
    periodInMinutes: HELLO_INTERVAL_MINUTES,
  });
});
chrome.alarms &&
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm.name === "dlp-hello") hello();
  });

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || msg.type !== "dlp-check") return false;

  // The page URL is taken from the sender, never from the message. A content
  // script in a compromised page could claim to be anywhere; sender.url is the
  // browser's own account of where it is running.
  const pageURL = (sender && sender.url) || "";

  if (msg.kind === "notices") {
    const now = Date.now();
    if (now - lastNoticeAsk < NOTICE_INTERVAL_MS) {
      sendResponse({ allow: true, reason: "notices", notices: [] });
      return false;
    }
    lastNoticeAsk = now;
  }

  const kind = msg.kind || "upload";
  ask(
    {
      kind,
      page_url: pageURL,
      target_url: msg.targetURL || "",
      file_name: msg.fileName || "",
      file_size: msg.fileSize || 0,
      content: msg.content || "",
      truncated: !!msg.truncated,
      justification: msg.justification || "",
      declined: !!msg.declined,
      // What the page showed about the signed-in account: a domain, or that
      // the site only hosts personal accounts. Never an address (account.js).
      account_domain: msg.accountDomain || "",
      account_consumer: !!msg.accountConsumer,
      // An exception request: the token the agent offered, and the person's
      // reason and time box (explain.js).
      exception_token: msg.exceptionToken || "",
      reason: msg.reason || "",
      duration: msg.duration || "",
      // A "Report as false positive": the token the agent offered, and the
      // person's optional comment (report.js).
      report_token: msg.reportToken || "",
      comment: msg.comment || "",
      // An offline exception code typed into the block panel (exceptions.js).
      exception_code: msg.exceptionCode || "",
      // The domains a webmail message is addressed to, never the addresses
      // (mail.js). Capped here as well as in the agent.
      recipient_domains: Array.isArray(msg.recipientDomains)
        ? msg.recipientDomains
            .filter((d) => typeof d === "string" && d.length <= 253)
            .slice(0, 50)
        : [],
      browser: browserName(),
      extension_version: chrome.runtime.getManifest().version,
    },
    msg.id,
  ).then((answer) => {
    // DLP-4: a content check the agent never saw is queued as evidence; a
    // real answer means the agent is back, so anything queued goes now.
    if (!agentAnswered(answer)) {
      if (kind !== "notices") noteMissed(kind, pageURL);
    } else {
      flushMissed();
    }
    sendResponse(answer);
  });

  return true; // the response is asynchronous
});

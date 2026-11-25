/**
 * Content script: catches data on its way into a page.
 *
 * Two interceptions, and both have the same awkward shape. The events that can
 * be cancelled -- paste, submit, change -- are cancellable only *synchronously*,
 * and the verdict is asynchronous. So each handler stops the event immediately,
 * asks, and then replays it if the answer was allow. That ordering is not an
 * optimisation; the reverse -- let it through and ask afterwards -- would mean
 * the data has already left by the time we know it should not have.
 *
 * MV3 has no blocking webRequest, which is why this is done in the DOM rather
 * than at the network layer. ADR-0005 chose the extension knowing that.
 */

// How much of a file to send for inspection. The agent caps it too; this keeps
// a 2 GB video from being read into the page's memory to find that out.
const MAX_CONTENT_BYTES = 512 * 1024;

const NOTICE_ID = "dlp-notice";

/** decodeRedacted reverses the btoa(unescape(encodeURIComponent(...))) used
 *  to send content, so answer.redacted_content comes back as the same text
 *  the agent masked, not a mangled multi-byte string. */
function decodeRedacted(base64) {
  return decodeURIComponent(escape(atob(base64)));
}

/** decodeSanitizedBytes reverses toBase64, for a disarmed file's raw bytes.
 *  Unlike decodeRedacted, which is for text, this must not run the result
 *  through decodeURIComponent -- a disarmed .docm is binary, not UTF-8, and
 *  that call throws (or worse, silently corrupts) on bytes that are not a
 *  valid encoded string. */
function decodeSanitizedBytes(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

// Kinds of check that move data to the page's site, and so may carry what
// the page shows about the account signed in to it (account.js).
const ACCOUNT_KINDS = ["upload", "paste", "prompt"];

/** withAccount adds the account hints for the page, when there are any.
 *  Only the domain, never the address; see account.js. */
function withAccount(payload) {
  try {
    const acct = globalThis.dlpAccount;
    if (!acct || !ACCOUNT_KINDS.includes(payload.kind)) return payload;
    const account = acct.readPageAccount(document, location);
    return {
      ...payload,
      ...acct.accountHints(account, payload.targetURL, location.hostname),
    };
  } catch (e) {
    return payload;
  }
}

/** check asks the service worker and resolves to the agent's answer. */
function check(payload) {
  payload = withAccount(payload);
  // On a webmail page an attachment is the email channel (mail.js).
  if (globalThis.dlpMail)
    payload = globalThis.dlpMail.reclassify(payload, document, location);
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendMessage({ type: "dlp-check", ...payload }, (resp) => {
        // A disconnected worker sets lastError; reading it prevents a console
        // error and the outcome is an allow either way.
        void chrome.runtime.lastError;
        resolve(resp || { allow: true, reason: "unavailable" });
      });
    } catch (e) {
      resolve({ allow: true, reason: "unavailable" });
    }
  });
}

/** toBase64 encodes bytes without blowing the stack on a large file. */
function toBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

async function readPrefix(file) {
  const slice = file.slice(0, MAX_CONTENT_BYTES);
  const buffer = await slice.arrayBuffer();
  return {
    content: toBase64(buffer),
    truncated: file.size > MAX_CONTENT_BYTES,
  };
}

/**
 * notice tells the user why something did not happen.
 *
 * Without it a blocked upload is a page that silently did nothing, which
 * generates a support ticket every time and teaches people the tool is broken
 * rather than that the data is restricted.
 */
function notice(message) {
  document.getElementById(NOTICE_ID)?.remove();

  const el = document.createElement("div");
  el.id = NOTICE_ID;
  el.textContent = message;
  Object.assign(el.style, {
    position: "fixed",
    zIndex: "2147483647",
    top: "16px",
    right: "16px",
    maxWidth: "360px",
    padding: "12px 14px",
    borderRadius: "8px",
    background: "#7f1d1d",
    color: "#fff",
    font: "13px/1.45 system-ui, -apple-system, Segoe UI, sans-serif",
    boxShadow: "0 6px 24px rgba(0,0,0,.28)",
  });
  (document.body || document.documentElement).appendChild(el);
  setTimeout(() => el.remove(), 8000);
}

/**
 * tell shows the agent's answer: the explaining panel when the answer
 * carries a policy to explain or an exception to offer (explain.js), the
 * plain notice otherwise -- which is every answer from an agent that
 * predates explanations, so nothing changes for one.
 */
function tell(answer, fallback) {
  const explain = globalThis.dlpExplain;
  const model = explain && explain.explanationOf(answer, fallback);
  if (!model) {
    notice((answer && answer.message) || fallback);
    return;
  }
  explain.renderPanel(document, model, {
    ask: (payload) => check(payload),
    report: (payload) => check(payload),
  });
}

// --- File inputs ------------------------------------------------------------

// Inputs whose files have been cleared pending a verdict, so the change handler
// does not re-examine its own restoration.
const restoring = new WeakSet();

/**
 * reattach puts the held files back on the input.
 *
 * The `restoring` guard stops the synthetic change event being read as a fresh
 * selection and evaluated a second time.
 */
function reattach(input, files) {
  restoring.add(input);
  try {
    input.files = files;
    input.dispatchEvent(new Event("change", { bubbles: true }));
  } finally {
    restoring.delete(input);
  }
}

document.addEventListener(
  "change",
  async (event) => {
    const input = event.target;
    if (!(input instanceof HTMLInputElement) || input.type !== "file") return;
    if (restoring.has(input)) return;
    if (!input.files || input.files.length === 0) return;

    const files = Array.from(input.files);

    // Cleared first, asked second. A form that submits on change would
    // otherwise be posting the file while we were still deciding.
    const held = new DataTransfer();
    input.value = "";

    const form = input.form;
    const target = form ? form.action || location.href : location.href;

    let blocked = null;
    try {
      for (const file of files) {
        const { content, truncated } = await readPrefix(file);
        const answer = await resolve(
          await check({
            kind: "upload",
            targetURL: target,
            fileName: file.name,
            fileSize: file.size,
            content,
            truncated,
          }),
        );
        if (answer.reason === "warn" && (answer.message || answer.policy_name))
          tell(answer, answer.message);
        if (!answer.allow) {
          blocked = { file, answer };
          break;
        }

        // Sanitized: the agent found embedded macros and stripped them rather
        // than refusing the upload outright. What gets attached is the
        // disarmed file, not the one the user picked -- the whole point is
        // that the macro never reaches the destination, not that the user is
        // told about it. Same shape as the paste handler's redacted branch.
        let outgoing = file;
        if (answer.reason === "sanitized" && answer.sanitized_content) {
          outgoing = new File(
            [decodeSanitizedBytes(answer.sanitized_content)],
            file.name,
            { type: file.type, lastModified: file.lastModified },
          );
          notice(
            answer.message ||
              "This file contained macros and was sanitized before it was attached.",
          );
        }
        held.items.add(outgoing);
      }
    } catch (e) {
      // Anything unexpected in here -- a browser API refusing a value, a file
      // that cannot be read -- must give the user their attachment back. The
      // files were taken out of the input before we started, so a throw that
      // escaped would leave the picker silently empty and the user with no idea
      // why. That is worse than letting an uninspected file through: this
      // channel fails open like every other one.
      console.warn("dlp: could not inspect the selection", e);
      reattach(input, files);
      return;
    }

    if (blocked) {
      tell(
        blocked.answer,
        `"${blocked.file.name}" was not attached: it contains data your organisation does not permit here.`,
      );
      return; // the input stays empty
    }

    reattach(input, held.files);
  },
  true, // capture, so a page's own handler does not get there first
);

// --- Drag-and-drop ----------------------------------------------------------

// The picker and the dropzone reach the same files by different doors. Unlike
// the picker, a drop cannot be emptied and refilled around a verdict, so the
// drop is held instead: preventDefault runs synchronously -- it is cancellable
// only before the first await -- so the page's default landing of the files
// cannot happen before the verdict. An allowed drop is then re-dispatched onto
// the same target as a fresh drop carrying the same files, which is what the
// page's own handler receives; a blocked one is never re-dispatched, and the
// panel explains why the drop did nothing.

// Verdicts of files this page has already asked about, keyed by file
// identity. A user who drops the same file twice -- rejected once, then
// dragged from disk again -- should not wait on the agent twice. The key is
// name + size + lastModified: cheap to build, honest about a re-edited
// file, no hashing. A cap keeps a page that drops many files from pinning
// verdicts in memory; the TTL covers the window in which the user's file on
// disk can change underneath the key without the key noticing.
const VERDICT_CACHE = new Map();
const VERDICT_CACHE_MAX = 64;
const VERDICT_CACHE_TTL = 60_000;

function recordVerdict(file, answer) {
  const key = `${file.name}\u0000${file.size}\u0000${file.lastModified}`;
  VERDICT_CACHE.set(key, {
    allow: !!answer.allow,
    reason: answer.reason || "allowed",
    message: answer.message || null,
    policy_name: answer.policy_name || null,
    at: Date.now(),
  });
  if (VERDICT_CACHE.size > VERDICT_CACHE_MAX)
    VERDICT_CACHE.delete(VERDICT_CACHE.keys().next().value);
}

function cachedVerdict(file) {
  const v = VERDICT_CACHE.get(
    `${file.name}\u0000${file.size}\u0000${file.lastModified}`,
  );
  return v && Date.now() - v.at < VERDICT_CACHE_TTL ? v : undefined;
}

document.addEventListener(
  "drop",
  async (event) => {
    if (event.__dlpDrop) return; // our own replay, below
    const transfer = event.dataTransfer;
    if (!transfer || !transfer.files || transfer.files.length === 0) {
      // A text or link drag, not a file drop: not this channel's concern, and
      // cancelling it would break the page's own paste-from-drag.
      return;
    }

    const files = Array.from(transfer.files);
    const target =
      event.target instanceof Element ? event.target : document.body;

    event.preventDefault();
    event.stopPropagation();

    let blocked = null;
    try {
      for (const file of files) {
        const cached = cachedVerdict(file);
        const answer = cached
          ? {
              allow: cached.allow,
              reason: cached.reason,
              message: cached.message,
              policy_name: cached.policy_name,
            }
          : await resolve(
              await check({
                kind: "upload",
                targetURL: location.href,
                fileName: file.name,
                fileSize: file.size,
                content: (await readPrefix(file)).content,
                truncated: file.size > MAX_CONTENT_BYTES,
              }),
            );
        // Record it, so a second drop of the same file in this window does
        // not wait on the agent again. "unavailable" is a fail-open, not a
        // verdict, and caching it would let a flapping worker make every
        // re-drop land uninspected.
        if (answer.reason !== "unavailable") recordVerdict(file, answer);

        if (answer.reason === "warn" && (answer.message || answer.policy_name))
          tell(answer, answer.message);
        if (!answer.allow) {
          blocked = { file, answer };
          break;
        }

        // Sanitized: the agent found macros and answered with a disarmed
        // copy. The change handler above can attach that copy in place of
        // the user's file because it owns the input; a drop event has no
        // such seam -- the replay below carries the files the user dragged,
        // and they cannot be swapped for a disarmed copy. The original goes
        // through and the user is told.
        if (answer.reason === "sanitized") {
          notice(
            answer.message ||
              `"${file.name}" was dropped in its original form: your organisation's policy disarmed a copy of it, but a file in flight cannot be replaced.`,
          );
        }
      }
    } catch (e) {
      // Fail open, as the change handler does: a broken inspection must not
      // be the reason a legitimate drop suddenly does nothing.
      console.warn("dlp: could not inspect the dropped files", e);
    }

    if (blocked) {
      tell(
        blocked.answer,
        `"${blocked.file.name}" was not attached: it contains data your organisation does not permit here.`,
      );
      return; // the drop stays held: the page never receives these files
    }

    replayDrop(files, target);
  },
  true, // capture, so a page's own handler does not get there first
);

/**
 * replayDrop hands an allowed drop to the page the way a browser would.
 *
 * The original event was already held above -- preventDefault cancels only
 * before the first await, so by now the drop cannot land on its own. What
 * lands is a fresh drop on the same element, carrying the same files, that
 * a page's listener processes exactly as an unintercepted drop. The replay
 * is marked __dlpDrop so this listener does not hold it again; it is
 * dispatched on the original target whether or not that element is still
 * in the document, which is where the page's listener still sits.
 */
function replayDrop(files, target) {
  const held = new DataTransfer();
  for (const file of files) held.items.add(file);

  // dataTransfer is agent-set in a real browser: the DragEvent
  // constructor's init dict has no dataTransfer member, so the files must
  // be attached to the event instance itself -- that is what a page's
  // handler reads. Use the DragEvent constructor where the host has it,
  // so a listener's `event instanceof DragEvent` check sees the right
  // thing.
  let evt;
  try {
    evt =
      typeof DragEvent === "function"
        ? new DragEvent("drop", {
            bubbles: true,
            cancelable: true,
            composed: true,
          })
        : new Event("drop", { bubbles: true, cancelable: true });
  } catch (e) {
    evt = new Event("drop", { bubbles: true, cancelable: true });
  }
  try {
    Object.defineProperty(evt, "dataTransfer", {
      value: held,
      configurable: true,
    });
  } catch (e2) {
    try {
      evt.dataTransfer = held;
    } catch (e3) {
      // No seam to hand the files over: leave the drop held rather than
      // replay an empty one.
      return;
    }
  }
  evt.__dlpDrop = true;
  target.dispatchEvent(evt);
}

// --- Paste ------------------------------------------------------------------

document.addEventListener(
  "paste",
  async (event) => {
    const text =
      event.clipboardData && event.clipboardData.getData("text/plain");
    if (!text) return;

    // Nothing short enough to be a password or a URL is worth a round trip, and
    // inspecting every keystroke-sized paste would make the browser feel slow.
    if (text.length < 32) return;

    const target = event.target;
    const editable =
      target instanceof HTMLInputElement ||
      target instanceof HTMLTextAreaElement ||
      (target instanceof HTMLElement && target.isContentEditable);
    if (!editable) return;

    event.preventDefault();
    event.stopPropagation();

    const answer = await resolve(
      await check({
        kind: "paste",
        targetURL: location.href,
        content: btoa(
          unescape(encodeURIComponent(text.slice(0, MAX_CONTENT_BYTES))),
        ),
        truncated: text.length > MAX_CONTENT_BYTES,
      }),
    );
    if (answer.reason === "warn" && (answer.message || answer.policy_name))
      tell(answer, answer.message);

    // Redacted: the agent found something and masked it rather than refusing
    // the paste outright. What goes into the page is the masked text, not
    // what the user copied -- the whole point is that the sensitive part
    // never reaches the destination, not that the user is told about it.
    let outgoing = text;
    if (answer.reason === "redacted" && answer.redacted_content) {
      outgoing = decodeRedacted(answer.redacted_content);
      tell(
        answer,
        "Sensitive data in this paste was masked before it was inserted.",
      );
    } else if (!answer.allow) {
      tell(
        answer,
        "That text was not pasted: it contains data your organisation does not permit here.",
      );
      return;
    }

    // Allowed, so put it where it was going. document.execCommand is deprecated
    // and is still the only thing that inserts text into an arbitrary editable
    // element while keeping the page's own undo stack intact.
    if (!document.execCommand("insertText", false, outgoing)) {
      if (
        target instanceof HTMLInputElement ||
        target instanceof HTMLTextAreaElement
      ) {
        const start = target.selectionStart ?? target.value.length;
        const end = target.selectionEnd ?? start;
        target.value =
          target.value.slice(0, start) + outgoing + target.value.slice(end);
        target.selectionStart = target.selectionEnd = start + outgoing.length;
        target.dispatchEvent(new Event("input", { bubbles: true }));
      }
    }
  },
  true,
);

// --- Prompts ----------------------------------------------------------------

/**
 * Asks the user for a business reason and resolves to it, or null if they
 * declined.
 *
 * A modal built here rather than window.prompt, because window.prompt is
 * blocked in sandboxed frames, suppressed after repeated use, and looks like a
 * phishing attempt. This is the moment the product asks somebody to account for
 * what they are doing; it should not look improvised.
 *
 * `answer.reasons` are the choices the policy author listed, if any. They are offered
 * as a list above the free-text box; picking one is enough on its own, except
 * an "Other" choice, which needs the box filled in. With no list the prompt is
 * the free-text one it has always been. Whatever is chosen travels back as one
 * plain justification string (justificationText), so the agent and the event
 * record need nothing new.
 */
function askForJustification(message, answer) {
  const reasons = answer && answer.reasons;
  const choices = Array.isArray(reasons)
    ? reasons.filter((r) => typeof r === "string" && r.trim()).slice(0, 8)
    : [];
  return new Promise((resolve) => {
    document.getElementById("dlp-justify")?.remove();

    const host = document.createElement("div");
    host.id = "dlp-justify";
    // A shadow root so the page's own stylesheet cannot restyle the dialog into
    // something misleading, and so ours cannot leak into the page.
    const root = host.attachShadow({ mode: "closed" });
    Object.assign(host.style, {
      position: "fixed",
      inset: "0",
      zIndex: "2147483647",
    });

    root.innerHTML = `
      <style>
        .backdrop { position:fixed; inset:0; background:rgba(15,23,42,.55);
          display:flex; align-items:center; justify-content:center;
          font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }
        .card { background:#fff; color:#0f172a; width:min(460px,92vw);
          border-radius:10px; padding:20px; box-shadow:0 20px 60px rgba(0,0,0,.35); }
        h2 { margin:0 0 8px; font-size:15px; }
        p { margin:0 0 14px; color:#475569; }
        fieldset { border:0; margin:0 0 10px; padding:0; }
        label.choice { display:flex; gap:8px; align-items:flex-start; padding:4px 0;
          cursor:pointer; }
        textarea { width:100%; min-height:84px; padding:8px; border:1px solid #cbd5e1;
          border-radius:6px; font:inherit; resize:vertical; box-sizing:border-box; }
        .row { display:flex; gap:8px; justify-content:flex-end; margin-top:14px; }
        button { font:inherit; padding:7px 14px; border-radius:6px; cursor:pointer;
          border:1px solid #cbd5e1; background:#fff; }
        button.primary { background:#1d4ed8; border-color:#1d4ed8; color:#fff; }
        button:disabled { opacity:.5; cursor:not-allowed; }
      </style>
      <div class="backdrop">
        <div class="card" role="dialog" aria-modal="true" aria-labelledby="t">
          <h2 id="t">A business reason is required</h2>
          <p id="m"></p>
          <p id="x" hidden></p>
          <fieldset id="c" aria-label="Choose a reason"></fieldset>
          <textarea id="r" placeholder="Why do you need to send this?"
                    maxlength="2000" aria-label="Business reason"></textarea>
          <div class="row">
            <button id="exc" hidden>Ask for an exception</button>
            <button id="cancel">Cancel upload</button>
            <button id="ok" class="primary" disabled>Send with this reason</button>
          </div>
        </div>
      </div>`;

    root.getElementById("m").textContent = message;

    // Why, and what to do instead, when the agent said; and the way to ask
    // for an exception rather than justify this every time. Asking opens
    // the request panel beside this dialog and leaves the question here
    // unanswered: an exception request is not a reason for this upload.
    const explain = globalThis.dlpExplain;
    const model = explain && explain.explanationOf(answer, message);
    if (model) {
      const x = root.getElementById("x");
      x.textContent = model.instead
        ? model.why + " Instead: " + model.instead
        : model.why;
      x.hidden = false;
      if (model.token) {
        const exc = root.getElementById("exc");
        exc.hidden = false;
        exc.addEventListener("click", () =>
          explain.renderPanel(
            document,
            { ...model, title: "Ask for an exception" },
            { ask: (payload) => check(payload) },
          ),
        );
      }
    }
    const reason = root.getElementById("r");
    const ok = root.getElementById("ok");
    const list = root.getElementById("c");
    let chosen = "";

    if (choices.length === 0) {
      list.remove();
    } else {
      reason.placeholder = "Add detail (optional unless you chose Other)";
      choices.forEach((text, i) => {
        const label = document.createElement("label");
        label.className = "choice";
        const radio = document.createElement("input");
        radio.type = "radio";
        radio.name = "dlp-reason";
        radio.value = String(i);
        radio.addEventListener("change", () => {
          chosen = text;
          update();
        });
        const span = document.createElement("span");
        // textContent, never innerHTML: the reason is the policy author's text.
        span.textContent = text;
        label.append(radio, span);
        list.appendChild(label);
      });
    }

    // A blank box is not a justification. Requiring something typed is what
    // separates this from a click-through nobody reads -- unless the author
    // listed the reasons, where choosing one is the answer.
    const update = () => {
      ok.disabled = justificationText(chosen, reason.value) === null;
    };
    reason.addEventListener("input", update);

    const finish = (value) => {
      host.remove();
      resolve(value);
    };
    root.getElementById("cancel").addEventListener("click", () => finish(null));
    ok.addEventListener("click", () => {
      const text = justificationText(chosen, reason.value);
      if (text !== null) finish(text);
    });

    (document.body || document.documentElement).appendChild(host);
    reason.focus();
  });
}

/**
 * The justification a prompt's answer sends, or null while it is not one yet.
 *
 * - No choice: at least 8 typed characters, as the free-text prompt always
 *   required.
 * - A listed reason: the reason itself, with any typed detail after a colon.
 * - An "Other" reason: needs the typed explanation, at least 8 characters.
 */
function justificationText(choice, typed) {
  const detail = (typed || "").trim();
  if (!choice) return detail.length >= 8 ? detail : null;
  if (/^other\b/i.test(choice.trim()) && detail.length < 8) return null;
  return detail ? `${choice}: ${detail}` : choice;
}

/**
 * resolve turns a first answer into a final one.
 *
 * A justify verdict comes back refused with a question. This asks it, sends the
 * outcome on the same request id, and returns whatever the agent then says.
 * Anything else passes straight through.
 */
async function resolve(answer) {
  if (!answer || answer.reason !== "justify") return answer;

  const reason = await askForJustification(
    answer.message || "Your organisation requires a business reason.",
    answer,
  );
  return check(
    reason === null
      ? { id: answer.id, declined: true }
      : { id: answer.id, justification: reason },
  );
}

// --- AI assistants ----------------------------------------------------------

/**
 * Prompt interception.
 *
 * The paste handler above already catches a customer list pasted into a chat
 * box. This exists because most of what worries a bank is *typed*: somebody
 * describing an account in their own words, one sentence at a time, never
 * touching the clipboard. A paste handler never sees any of it.
 *
 * The interception point is submission, not keystrokes. Watching input events
 * would mean evaluating on every character — a round trip per keypress, and a
 * decision made on half a sentence. Submission is the last moment the text is
 * still ours, and the first moment it is complete.
 */

// Replaced by the agent's authoritative list on the first hello. The built-in
// copy is what makes the extension work before it has ever spoken to the agent.
let assistantHosts = [
  "chatgpt.com",
  "chat.openai.com",
  "claude.ai",
  "gemini.google.com",
  "bard.google.com",
  "copilot.microsoft.com",
  "m365.cloud.microsoft",
  "perplexity.ai",
  "poe.com",
  "huggingface.co",
  "mistral.ai",
  "deepseek.com",
  "x.ai",
  "grok.com",
];

chrome.runtime.onMessage.addListener((msg) => {
  if (msg && msg.type === "dlp-assistants" && Array.isArray(msg.hosts)) {
    assistantHosts = msg.hosts;
  }
});

/** onAssistant matches the host on a label boundary, not a bare suffix. */
function onAssistant() {
  const host = location.hostname.toLowerCase();
  return assistantHosts.some(
    (h) => host === h.toLowerCase() || host.endsWith("." + h.toLowerCase()),
  );
}

/** composerText reads whatever the user has typed into a chat composer. */
function composerText(el) {
  if (!el) return "";
  if (el instanceof HTMLTextAreaElement || el instanceof HTMLInputElement) {
    return el.value;
  }
  if (el instanceof HTMLElement && el.isContentEditable) {
    return el.innerText;
  }
  return "";
}

/** clearComposer empties it, so a refused prompt does not sit there waiting for
 *  a second Enter that would race the verdict. */
function clearComposer(el) {
  if (el instanceof HTMLTextAreaElement || el instanceof HTMLInputElement) {
    el.value = "";
    el.dispatchEvent(new Event("input", { bubbles: true }));
  } else if (el instanceof HTMLElement && el.isContentEditable) {
    el.innerText = "";
    el.dispatchEvent(new Event("input", { bubbles: true }));
  }
}

/** restoreComposer puts the text back so an allowed prompt can be re-sent. */
function restoreComposer(el, text) {
  if (el instanceof HTMLTextAreaElement || el instanceof HTMLInputElement) {
    el.value = text;
    el.dispatchEvent(new Event("input", { bubbles: true }));
  } else if (el instanceof HTMLElement && el.isContentEditable) {
    el.innerText = text;
    el.dispatchEvent(new Event("input", { bubbles: true }));
  }
}

// Prompts already cleared for sending, so the replayed submission is not
// intercepted a second time.
const cleared = new WeakSet();

async function interceptSubmission(event, composer) {
  const text = composerText(composer);
  if (text.trim().length < 16) return false;
  if (cleared.has(composer)) {
    cleared.delete(composer);
    return false;
  }

  event.preventDefault();
  event.stopPropagation();

  // Held out of the box while we decide. A composer left populated invites a
  // second Enter that would race the verdict and send the text anyway.
  clearComposer(composer);

  const answer = await resolve(
    await check({
      kind: "prompt",
      targetURL: location.href,
      content: btoa(
        unescape(encodeURIComponent(text.slice(0, MAX_CONTENT_BYTES))),
      ),
      truncated: text.length > MAX_CONTENT_BYTES,
    }),
  );

  if (answer.reason === "warn" && (answer.message || answer.policy_name))
    tell(answer, answer.message);

  // Redacted: the agent found something in the prompt and masked it rather
  // than refusing it outright. The masked text is what gets sent -- the
  // point of this verdict is that the sensitive part never reaches the
  // assistant, not that the prompt is blocked and the user told why.
  if (answer.reason === "redacted" && answer.redacted_content) {
    tell(
      answer,
      "Sensitive data in this prompt was masked before it was sent.",
    );
    resend(composer, decodeRedacted(answer.redacted_content), event);
    return true;
  }

  if (!answer.allow) {
    tell(
      answer,
      "That prompt was not sent: it contains data your organisation does not permit in an AI assistant.",
    );
    // Deliberately not restored. A refused prompt left in the box is one Enter
    // away from being sent again, and the user has been told why.
    return true;
  }

  resend(composer, text, event);
  return true;
}

/** resend puts text back in the composer and replays the submission the way
 *  the page expects, rather than by calling its internals. Shared by the
 *  allowed and redacted outcomes: both end in the same replay, over
 *  different text. */
function resend(composer, text, event) {
  restoreComposer(composer, text);
  cleared.add(composer);
  // Taken right before the replay, not after: the baseline has to predate
  // both the user's own message re-rendering and the first token of the
  // reply, or that text would be read as already having been inspected.
  armResponseWatch();
  if (event.type === "keydown") {
    composer.dispatchEvent(
      new KeyboardEvent("keydown", {
        key: "Enter",
        bubbles: true,
        cancelable: true,
      }),
    );
  } else if (event.target instanceof HTMLElement) {
    event.target.click();
  }
}

document.addEventListener(
  "keydown",
  (event) => {
    if (!onAssistant()) return;
    // Enter sends; Shift+Enter is a newline in every assistant worth naming.
    if (event.key !== "Enter" || event.shiftKey || event.isComposing) return;

    const composer = event.target;
    if (!composerText(composer)) return;
    void interceptSubmission(event, composer);
  },
  true,
);

document.addEventListener(
  "click",
  (event) => {
    if (!onAssistant()) return;

    const button =
      event.target instanceof Element ? event.target.closest("button") : null;
    if (!button) return;

    // A send button is not reliably labelled, so this looks for a composer that
    // has something in it near the button rather than trusting a selector that
    // changes with every redesign.
    const form = button.closest("form") || document;
    const composer = form.querySelector(
      'textarea, [contenteditable="true"], [contenteditable=""]',
    );
    if (!composer || !composerText(composer)) return;

    void interceptSubmission(event, composer);
  },
  true,
);

// --- AI responses -----------------------------------------------------------

/**
 * Response inspection.
 *
 * Unlike a prompt, a reply has no synchronous, cancellable moment: there is no
 * submit event for a streamed answer, and by the time any DOM exists to read,
 * it is already on the user's screen. So this cannot hold anything back the
 * way interceptSubmission does -- it watches the page settle after a prompt
 * this file already helped send, and reports what showed up. The server side
 * can still flag or warn on it; it can no longer be withheld.
 */

// Non-null while a watch is armed, holding the page's visible text as of the
// most recent thing this file has already accounted for -- either the
// moment a prompt went back out, or the moment a reply was last actually
// captured. Advanced on every settled burst that turns out to be noise (a
// timestamp tick, a sidebar reorder), so the watch rides through those
// without re-arming; set back to null once a real capture is sent. Perpetual
// re-arming was tried first and reverted: a watch that stays armed for the
// rest of the conversation keeps diffing against whatever the page happens
// to do next -- a route change to an unrelated existing conversation, a
// sidebar update minutes later -- and reports that unrelated text as though
// it were a reply to a prompt that was answered and done with long ago. One
// armed watch is good for at most one captured reply; the next prompt's own
// resend() call is what arms the next one.
let responseBaseline = null;

// Debounce handle for the pending capture, reset on every mutation so a
// streamed reply is read once it stops changing rather than once per token.
let responseCaptureTimer = null;

/**
 * armResponseWatch records where the page's text stood the moment a prompt
 * went back out, so the next settled burst of mutations has something to be
 * diffed against.
 *
 * Called from resend(), the one place the allowed and the redacted outcomes
 * converge on actually replaying the submission -- the only point a reply
 * becomes possible at all, whichever of the two outcomes got the text there.
 */
function armResponseWatch() {
  if (!onAssistant()) return;
  responseBaseline = document.body ? document.body.innerText : "";
}

/**
 * handleResponseMutation re-arms the debounce on every mutation while a watch
 * is armed (responseBaseline set).
 *
 * A streamed reply can mutate the DOM dozens of times a second; capturing on
 * each one would be a round trip per token, against a sentence that is not
 * yet finished. Resetting the timer on every mutation instead waits for the
 * page to actually stop changing.
 */
function handleResponseMutation() {
  if (responseBaseline === null || !onAssistant()) return;
  clearTimeout(responseCaptureTimer);
  responseCaptureTimer = setTimeout(captureResponse, 1200);
}

/**
 * captureResponse diffs the page's current text against the baseline taken
 * when the prompt went out, and reports whatever text is new.
 *
 * The diff is a plain longest-common-prefix over innerText, not anything
 * aware of the page's own DOM structure. Every assistant renders a reply with
 * different markup -- a structural diff would need a special case per site,
 * where a baseline/current text diff is the one thing that holds across all
 * of them.
 */
async function captureResponse() {
  if (responseBaseline === null || !onAssistant()) return;

  // Errors caught broadly and silently, same as every other handler in this
  // file: inspecting a reply after it has already rendered is never load
  // -bearing for the page, so a disconnected native host -- or a stray
  // encoding error from diffing arbitrary page text -- must not surface.
  try {
    const baseline = responseBaseline;
    const current = document.body ? document.body.innerText : "";

    let prefixLength = 0;
    const max = Math.min(baseline.length, current.length);
    while (
      prefixLength < max &&
      baseline[prefixLength] === current[prefixLength]
    ) {
      prefixLength++;
    }
    const added = current.slice(prefixLength);

    // Mirrors the paste handler's own 32-character floor above: a
    // "Regenerate" button appearing or a timestamp ticking over is DOM noise,
    // not a reply, and a round trip for every such tick would make the page
    // feel slow for nothing. Advance the baseline past it and stay armed --
    // the real reply has not arrived yet.
    if (added.trim().length < 32) {
      responseBaseline = current;
      return;
    }

    // A real capture: disarm rather than advance. Advancing here (the same
    // way the noise branch above does) is what would let this watch run
    // indefinitely -- every later, unrelated mutation on the host (a route
    // change, a sidebar update, minutes on) would keep diffing against
    // whatever this capture just saw and reporting it as though it were
    // still answering this same prompt. The next resend() is what arms the
    // next one.
    responseBaseline = null;

    const answer = await check({
      kind: "response",
      targetURL: location.href,
      content: btoa(
        unescape(encodeURIComponent(added.slice(0, MAX_CONTENT_BYTES))),
      ),
      truncated: added.length > MAX_CONTENT_BYTES,
    });

    if (
      (answer.reason === "warn" || answer.reason === "flagged") &&
      answer.message
    ) {
      notice(answer.message);
    }
  } catch (e) {
    // Fail open; see the comment above this function.
  }
}

// Installed once, like the listeners above. Falls back to the document
// element the same way `notice` does, because this file loads at
// document_start and document.body is not guaranteed to exist yet -- the
// observer still catches everything once body is attached beneath it.
new MutationObserver(handleResponseMutation).observe(
  document.body || document.documentElement,
  { childList: true, subtree: true, characterData: true },
);

// The outcome of the person's exception requests -- approved until when, or
// declined and why -- once, on the next page they open (exceptions.js).
globalThis.dlpExceptions?.checkNotices(document, (payload) => check(payload));

// Send in Gmail and Outlook on the web is held until the agent answers
// (mail.js), with the same prompts an upload gets.
globalThis.dlpMail?.install(document, location, { check, resolve, tell });

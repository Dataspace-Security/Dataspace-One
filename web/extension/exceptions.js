/**
 * Approved exceptions, as the person sees them.
 *
 * Two small things, kept apart from explain.js so each can change on its own:
 *
 *   - "Enter an exception code" on the block panel. When the device cannot
 *     reach the organisation, an administrator can read the person a
 *     one-time code. The agent checks it offline -- the code is bound to
 *     this computer, one policy and an expiry -- and, if it is good, lifts
 *     that policy here until then. This file only collects the typing; it
 *     decides nothing.
 *
 *   - "Your exception for <policy> is approved until <time>" (or "declined,
 *     and why"), shown once on the next page the person opens after the
 *     decision. The agent holds these; this asks for them on page load, at
 *     most every NOTICE_INTERVAL in the service worker, top frame only.
 *
 * Like the explanation panel, the code field lives in the panel's closed
 * shadow root, so the page cannot read what is typed into it.
 *
 * A classic script: see account.js for why.
 */
(function () {
  const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  const CODE_LENGTH = 12;

  /**
   * normalizeCode reads what a person typed as a code: case folded,
   * separators dropped, and O read as 0, I and L as 1 -- the same rules the
   * agent applies (internal/exceptioncode). Returns the code grouped
   * XXXX-XXXX-XXXX, or null when it cannot be one.
   */
  function normalizeCode(typed) {
    let out = "";
    for (const ch of String(typed || "").toUpperCase()) {
      if (ch === "-" || ch === " " || ch === "\t") continue;
      let c = ch;
      if (c === "O") c = "0";
      if (c === "I" || c === "L") c = "1";
      if (!ALPHABET.includes(c)) return null;
      out += c;
    }
    if (out.length !== CODE_LENGTH) return null;
    return out.match(/.{4}/g).join("-");
  }

  /** codePayload is the check an "Apply" click sends, or null. */
  function codePayload(typed) {
    const code = normalizeCode(typed);
    return code ? { kind: "exception_code", exceptionCode: code } : null;
  }

  /**
   * attachCodeEntry adds "Enter an exception code" to a panel already built
   * in root. ask(payload) sends it to the agent and resolves to its answer.
   */
  function attachCodeEntry(root, { ask } = {}) {
    const card = root && root.querySelector(".card");
    if (!card || typeof ask !== "function") return null;

    const style = root.ownerDocument.createElement("style");
    style.textContent = `
      .code { margin-top:8px; border-top:1px solid #e2e8f0; padding-top:8px; }
      .code button.link { border:0; padding:0; background:none; color:#1d4ed8;
        font:inherit; cursor:pointer; text-decoration:underline; }
      .code form { display:flex; gap:6px; margin-top:6px; }
      .code input { flex:1; min-width:0; padding:5px 6px; border:1px solid #cbd5e1;
        border-radius:6px; font:13px/1.4 ui-monospace,monospace; letter-spacing:.06em;
        text-transform:uppercase; }
      .code .msg { margin:6px 0 0; }
      .code .msg[data-ok="true"] { color:#166534; }`;
    root.appendChild(style);

    const box = root.ownerDocument.createElement("div");
    box.className = "code";
    box.innerHTML = `
      <button class="link" type="button" id="code-open">Enter an exception code</button>
      <form id="code-form" hidden>
        <input id="code" autocomplete="off" spellcheck="false" maxlength="20"
          placeholder="XXXX-XXXX-XXXX" aria-label="Exception code">
        <button id="code-apply" type="submit" disabled>Apply</button>
      </form>
      <p id="code-msg" class="msg" role="status" hidden></p>`;
    card.appendChild(box);

    const $ = (id) => root.getElementById(id);
    const form = $("code-form");
    const input = $("code");
    const apply = $("code-apply");
    const msg = $("code-msg");

    $("code-open").addEventListener("click", () => {
      $("code-open").hidden = true;
      form.hidden = false;
      input.focus();
    });
    input.addEventListener("input", () => {
      apply.disabled = !normalizeCode(input.value);
    });
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const payload = codePayload(input.value);
      if (!payload) return;
      apply.disabled = true;
      let answer = null;
      try {
        answer = await ask(payload);
      } catch (e) {
        answer = null;
      }
      const ok = !!answer && answer.reason === "exception_granted";
      msg.hidden = false;
      msg.dataset.ok = String(ok);
      msg.textContent =
        (answer && answer.message) ||
        "The code could not be checked just now. Try again in a moment.";
      if (ok) {
        form.hidden = true;
      } else {
        apply.disabled = !normalizeCode(input.value);
      }
    });
    return box;
  }

  /**
   * noticeMessages picks the messages out of the agent's answer to a
   * notices request, ignoring anything malformed.
   */
  function noticeMessages(answer) {
    if (!answer || !Array.isArray(answer.notices)) return [];
    return answer.notices
      .filter((n) => n && typeof n.message === "string" && n.message)
      .map((n) => ({ approved: n.status === "approved", text: n.message }));
  }

  /** showNotices puts a small, dismissable note in the corner. */
  function showNotices(
    doc,
    messages,
    { shadowMode = "closed", id = "dlp-exception-notice" } = {},
  ) {
    if (!messages.length) return null;
    doc.getElementById(id)?.remove();
    const host = doc.createElement("div");
    host.id = id;
    Object.assign(host.style, {
      position: "fixed",
      zIndex: "2147483647",
      bottom: "16px",
      right: "16px",
    });
    const root = host.attachShadow({ mode: shadowMode });
    root.innerHTML = `
      <style>
        .card { width:min(360px,92vw); box-sizing:border-box; padding:12px 14px;
          border-radius:10px; background:#fff; color:#0f172a;
          box-shadow:0 10px 32px rgba(0,0,0,.28);
          font:13px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }
        p { margin:0 0 6px; padding-left:8px; border-left:3px solid #b91c1c; }
        p[data-ok="true"] { border-left-color:#16a34a; }
        button { font:inherit; padding:4px 10px; border-radius:6px; cursor:pointer;
          border:1px solid #cbd5e1; background:#fff; float:right; }
      </style>
      <div class="card" role="status"><div id="list"></div>
        <button id="ok" type="button">OK</button><div style="clear:both"></div></div>`;
    const list = root.getElementById("list");
    for (const m of messages) {
      const p = doc.createElement("p");
      p.dataset.ok = String(m.approved);
      p.textContent = m.text;
      list.appendChild(p);
    }
    const timer = setTimeout(() => host.remove(), 15000);
    root.getElementById("ok").addEventListener("click", () => {
      clearTimeout(timer);
      host.remove();
    });
    (doc.body || doc.documentElement).appendChild(host);
    return host;
  }

  /**
   * checkNotices asks, once per page and from the top frame only, whether
   * there is anything to tell the person, and shows it.
   */
  async function checkNotices(doc, ask, win = globalThis) {
    try {
      if (win.top !== win || typeof ask !== "function") return;
    } catch (e) {
      return; // a cross-origin parent: not the top frame
    }
    if (doc.readyState === "loading") {
      await new Promise((resolve) =>
        doc.addEventListener("DOMContentLoaded", resolve, { once: true }),
      );
    }
    let answer = null;
    try {
      answer = await ask({ kind: "notices" });
    } catch (e) {
      return;
    }
    showNotices(doc, noticeMessages(answer));
  }

  globalThis.dlpExceptions = {
    attachCodeEntry,
    checkNotices,
    codePayload,
    normalizeCode,
    noticeMessages,
    showNotices,
  };
})();

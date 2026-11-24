/**
 * Webmail: the email channel in Gmail and Outlook on the web.
 *
 * content.js already holds every file picked or dropped into a page and asks
 * the agent about it. On a webmail page that file is an attachment to a
 * message, and the question a policy asks of it is a different one -- not
 * "may this go to mail.google.com" but "may this go to these recipients".
 * So, on a webmail host, two things change:
 *
 * - an attachment's check is the `mail_attach` kind and carries the
 *   recipient domains the compose window shows at that moment (reclassify);
 * - pressing Send (the button or Ctrl/Cmd+Enter) is held, the subject and
 *   body are checked as `mail_send` with the recipient domains, and the send
 *   is replayed only if the answer allows it (install).
 *
 * Recipients are cut to their domains here, in the page's content script,
 * and only the domains leave it: "external recipient" rules need nothing
 * more, and an address is personal data the product has no reason to hold.
 * The agent cuts them to domains again on arrival and believes the email
 * channel only from a page on a webmail host (the browser, not the page,
 * says which page the message came from).
 *
 * Reading the compose window is reading the page's own markup, which the
 * mail provider can change at any time. When nothing can be read the
 * recipients are empty and the message reads as going somewhere unknown --
 * external -- rather than nowhere. Not yet tested against the live Gmail or
 * Outlook pages; see docs/features/02-data-channels.md.
 *
 * A classic script, like account.js: it attaches one object to the content
 * script's own global scope, which the page cannot see.
 */
(function () {
  const WEBMAIL_HOSTS = [
    "mail.google.com",
    "outlook.office.com",
    "outlook.office365.com",
    "outlook.cloud.microsoft",
    "outlook.live.com",
  ];

  // How much of a message body is sent for inspection; the agent caps it too.
  const MAX_BODY_CHARS = 512 * 1024;
  const MAX_RECIPIENT_DOMAINS = 50;

  const ADDRESS =
    /[A-Za-z0-9._%+'-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})/g;

  function isWebmail(hostname) {
    return WEBMAIL_HOSTS.includes(String(hostname || "").toLowerCase());
  }

  /** domainsIn returns the domains of every address in the strings, once
   *  each, lower-cased. Only the domain is kept from each match. */
  function domainsIn(strings) {
    const out = [];
    for (const s of strings) {
      if (!s) continue;
      ADDRESS.lastIndex = 0;
      let m;
      while ((m = ADDRESS.exec(String(s))) !== null) {
        const d = m[1].toLowerCase();
        if (!out.includes(d)) out.push(d);
        if (out.length >= MAX_RECIPIENT_DOMAINS) return out;
      }
    }
    return out;
  }

  // A field or row that holds recipients: Gmail labels its rows "To
  // recipients", "Cc recipients"; Outlook its wells "To", "Cc", "Bcc".
  const RECIPIENT_AREA =
    '[aria-label^="To" i], [aria-label^="Cc" i], [aria-label^="Bcc" i], ' +
    'input[name="to"], input[name="cc"], input[name="bcc"], textarea[name="to"]';

  /** recipientStrings collects what a compose root shows about its
   *  recipients: chip attributes, field values and text. Gmail's chips carry
   *  the address in an `email` attribute or data-hovercard-id; Outlook's in a
   *  title or the chip's text. */
  function recipientStrings(root) {
    const strings = [];
    const areas = Array.from(root.querySelectorAll(RECIPIENT_AREA));
    const read = (el) => {
      for (const attr of ["email", "data-hovercard-id", "title"]) {
        const v = el.getAttribute && el.getAttribute(attr);
        if (v) strings.push(v);
      }
      if ("value" in el && typeof el.value === "string") strings.push(el.value);
    };
    for (const area of areas) {
      read(area);
      area
        .querySelectorAll("[email], [data-hovercard-id], [title], input")
        .forEach(read);
      strings.push(area.textContent || "");
    }
    if (areas.length === 0) {
      // Gmail's chips, where the row could not be found by its label.
      root.querySelectorAll("[email]").forEach(read);
    }
    return strings;
  }

  /** composeRoot is the nearest ancestor of el that holds a recipient field
   *  -- the compose window el belongs to -- or the document when there is
   *  none (a full-page compose). */
  function composeRoot(el, doc) {
    let node = el instanceof Element ? el : null;
    while (node && node !== doc.body && node !== doc.documentElement) {
      if (node.querySelector && node.querySelector(RECIPIENT_AREA)) return node;
      node = node.parentElement;
    }
    return doc;
  }

  /** recipientDomains reads the recipient domains of the compose window el
   *  is in. */
  function recipientDomains(el, doc) {
    return domainsIn(recipientStrings(composeRoot(el, doc)));
  }

  const BODY =
    '[aria-label="Message Body" i], [aria-label="Message body" i], ' +
    '[contenteditable="true"][role="textbox"], [contenteditable=""][role="textbox"]';
  const SUBJECT =
    'input[name="subjectbox"], input[aria-label*="subject" i], input[placeholder*="subject" i]';

  /** messageText is the subject and body of the compose window el is in. */
  function messageText(el, doc) {
    const root = composeRoot(el, doc);
    const subject = root.querySelector(SUBJECT);
    const body = root.querySelector(BODY);
    const parts = [];
    if (subject && subject.value) parts.push(subject.value);
    if (body) parts.push(body.innerText || body.textContent || "");
    return parts.join("\n\n");
  }

  /** sendControl is the Send button an event landed on, if it did. */
  function sendControl(target) {
    if (!(target instanceof Element)) return null;
    const el = target.closest('button, [role="button"]');
    if (!el) return null;
    const label = (
      el.getAttribute("aria-label") ||
      el.getAttribute("data-tooltip") ||
      el.getAttribute("title") ||
      el.textContent ||
      ""
    ).trim();
    // "Send", "Send (Ctrl-Enter)", "Send ‪(Ctrl-Enter)‬". Not "Send later",
    // "Schedule send" or a menu of send options.
    return /^send\b(?!\s*later)/i.test(label) &&
      !/options|schedule/i.test(label)
      ? el
      : null;
  }

  function encode(text) {
    return btoa(unescape(encodeURIComponent(text)));
  }

  /**
   * reclassify turns an upload check on a webmail page into an attachment
   * check, with the recipient domains the compose window shows. Anything
   * else passes through. Called by content.js's check().
   */
  function reclassify(payload, doc, loc, target) {
    if (!payload || payload.kind !== "upload" || !isWebmail(loc.hostname))
      return payload;
    const active = target || doc.activeElement;
    return {
      ...payload,
      kind: "mail_attach",
      recipientDomains: recipientDomains(active, doc),
    };
  }

  /**
   * install holds Send on a webmail page until the agent has answered.
   *
   * `api` is content.js's own check/resolve/tell, so a justify prompt, a
   * warning and a block read exactly as they do for an upload.
   */
  function install(doc, loc, api) {
    if (!isWebmail(loc.hostname)) return;

    // Send controls already cleared, so the replayed events go through.
    const cleared = new WeakSet();
    let inFlight = false;

    async function hold(event, control) {
      event.preventDefault();
      event.stopPropagation();
      event.stopImmediatePropagation();
      if (inFlight) return;
      inFlight = true;
      try {
        const text = messageText(control, doc);
        const answer = await api.resolve(
          await api.check({
            kind: "mail_send",
            targetURL: loc.href,
            content: encode(text.slice(0, MAX_BODY_CHARS)),
            truncated: text.length > MAX_BODY_CHARS,
            recipientDomains: recipientDomains(control, doc),
          }),
        );
        if (answer.reason === "warn" && (answer.message || answer.policy_name))
          api.tell(answer, answer.message);
        if (!answer.allow) {
          api.tell(
            answer,
            "This message was not sent: it contains data your organisation does not permit to these recipients.",
          );
          return;
        }
        replay(event, control);
      } catch (e) {
        // Fail open, as every other channel does: a broken check must not be
        // the reason mail stops sending.
        replay(event, control);
      } finally {
        inFlight = false;
      }
    }

    function replay(event, control) {
      cleared.add(control);
      if (event.type === "keydown") {
        const target = event.target instanceof Element ? event.target : control;
        target.dispatchEvent(
          new KeyboardEvent("keydown", {
            key: "Enter",
            ctrlKey: event.ctrlKey,
            metaKey: event.metaKey,
            bubbles: true,
            cancelable: true,
          }),
        );
        cleared.delete(control);
        return;
      }
      // Some mail pages act on the press rather than the click; replay all
      // three, in order, as one gesture.
      for (const type of ["mousedown", "mouseup", "click"]) {
        control.dispatchEvent(
          new MouseEvent(type, {
            bubbles: true,
            cancelable: true,
            view: window,
          }),
        );
      }
      cleared.delete(control);
    }

    // The press is held as well as the click, so a page that sends on
    // mousedown or mouseup does not send while the click is being checked.
    for (const type of ["mousedown", "mouseup"]) {
      doc.addEventListener(
        type,
        (event) => {
          const control = sendControl(event.target);
          if (!control || cleared.has(control)) return;
          event.preventDefault();
          event.stopPropagation();
          event.stopImmediatePropagation();
        },
        true,
      );
    }

    doc.addEventListener(
      "click",
      (event) => {
        const control = sendControl(event.target);
        if (!control || cleared.has(control)) return;
        void hold(event, control);
      },
      true,
    );

    doc.addEventListener(
      "keydown",
      (event) => {
        if (event.key !== "Enter" || !(event.ctrlKey || event.metaKey)) return;
        const target = event.target;
        if (!(target instanceof Element)) return;
        // Ctrl+Enter sends only from inside a compose window.
        const root = composeRoot(target, doc);
        if (root === doc && !target.closest(BODY)) return;
        const control = root === doc ? target : root;
        if (cleared.has(control)) return;
        void hold(event, control);
      },
      true,
    );
  }

  globalThis.dlpMail = {
    isWebmail,
    domainsIn,
    recipientDomains,
    messageText,
    sendControl,
    reclassify,
    install,
  };
})();

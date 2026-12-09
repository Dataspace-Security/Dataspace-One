/**
 * "Report as false positive" and the coaching note, on the block/warn panel.
 *
 * Kept apart from explain.js, which owns the panel itself: this file adds
 * two things to it when the agent's answer carries them.
 *
 *  - report_token: one click, an optional comment, and the agent marks the
 *    event that stopped the person "reported by the employee as a false
 *    positive". The token names the event; the extension never does.
 *  - coaching: one or two short notes, in English and Hindi, on why this
 *    kind of data or this kind of destination matters and what to do
 *    instead. The text arrives in the answer (the agent fills in the
 *    tenant's own wording), so reading a note makes no request to anyone:
 *    nobody learns who read what.
 *
 * Everything the agent sent is written with textContent, never as markup.
 *
 * A classic script: see account.js for why.
 */
(function () {
  const MAX_COMMENT = 500;
  const LABELS = {
    en: { learn: "Why this matters", hide: "Hide" },
    hi: { learn: "यह क्यों ज़रूरी है", hide: "छिपाएँ" },
    // PRD 40: the regional languages a newer agent sends under note.i18n.
    mr: { learn: "हे का महत्त्वाचे आहे", hide: "लपवा" },
    ta: { learn: "இது ஏன் முக்கியம்", hide: "மறை" },
    te: { learn: "ఇది ఎందుకు ముఖ్యం", hide: "దాచు" },
    bn: { learn: "এটি কেন জরুরি", hide: "লুকান" },
    kn: { learn: "ಇದು ಏಕೆ ಮುಖ್ಯ", hide: "ಮರೆಮಾಡಿ" },
    gu: { learn: "આ કેમ જરૂરી છે", hide: "છુપાવો" },
  };
  // Each language in its own script, in the order the buttons are shown.
  const LANG_NAMES = [
    ["en", "English"],
    ["hi", "हिन्दी"],
    ["mr", "मराठी"],
    ["ta", "தமிழ்"],
    ["te", "తెలుగు"],
    ["bn", "বাংলা"],
    ["kn", "ಕನ್ನಡ"],
    ["gu", "ગુજરાતી"],
  ];
  // Right-to-left languages: none ships yet, but a note in one is laid out
  // right to left (dir="rtl") the day one does.
  const RTL = new Set(["ar", "he", "fa", "ur"]);

  /** textOf is a note in lang: en and hi are fields, the rest under i18n. */
  function textOf(note, lang) {
    if (lang === "en" || lang === "hi") return note[lang];
    const t = note.i18n && note.i18n[lang];
    return validText(t) ? t : note.en;
  }

  /** languagesOf is the languages every note of a message is available in. */
  function languagesOf(coaching) {
    return LANG_NAMES.filter(
      ([code]) =>
        code === "en" ||
        code === "hi" ||
        coaching.every((n) => n.i18n && validText(n.i18n[code])),
    );
  }

  function validText(t) {
    return (
      t &&
      typeof t.title === "string" &&
      typeof t.text === "string" &&
      t.text.trim() !== ""
    );
  }

  /** validNote keeps a note only if both languages are there. */
  function validNote(n) {
    return (
      n && typeof n.topic === "string" && validText(n.en) && validText(n.hi)
    );
  }

  /**
   * extrasOf reads what this file adds from an agent answer, or null when
   * the answer carries neither (an older agent, coaching switched off and
   * nothing recorded).
   */
  function extrasOf(answer) {
    if (!answer) return null;
    const reportToken =
      typeof answer.report_token === "string" ? answer.report_token : "";
    const coaching = Array.isArray(answer.coaching)
      ? answer.coaching.filter(validNote).slice(0, 2)
      : [];
    if (!reportToken && coaching.length === 0) return null;
    return { reportToken, coaching };
  }

  /**
   * reportPayload is the check a "Send report" click sends, or null when
   * there is nothing to report or the comment is too long.
   */
  function reportPayload(token, comment) {
    if (!token) return null;
    const c = String(comment || "").trim();
    if ([...c].length > MAX_COMMENT) return null;
    return { kind: "false_positive", reportToken: token, comment: c };
  }

  /**
   * preferredLang is the first of the browser's languages a note can be
   * shown in -- the exact tag's base language ("mr-IN" -> "mr") -- or
   * English: the same fallback chain the agent and the portal use.
   */
  function preferredLang(nav, available) {
    const codes = available || LANG_NAMES.map(([c]) => c);
    const wanted = [];
    if (nav && Array.isArray(nav.languages)) wanted.push(...nav.languages);
    if (nav && nav.language) wanted.push(nav.language);
    for (const raw of wanted) {
      const base = String(raw || "")
        .toLowerCase()
        .split("-")[0];
      if (codes.includes(base)) return base;
    }
    return "en";
  }

  /**
   * attach adds the coaching link and the report button to a rendered
   * panel's shadow root. report(payload) sends the report and resolves to
   * the agent's answer. Returns the element it added, or null.
   */
  function attach(root, extras, { report, lang } = {}) {
    if (!root || !extras) return null;
    const card = root.querySelector(".card");
    if (!card) return null;
    const doc = card.ownerDocument;

    const style = doc.createElement("style");
    style.textContent = `
      .dlp-extra { margin-top:8px; border-top:1px solid #e2e8f0; padding-top:8px; }
      .dlp-extra .linkish { background:none; border:0; padding:0; color:#1d4ed8;
        font-weight:600; cursor:pointer; text-decoration:underline; }
      .dlp-extra .langs { margin-left:8px; }
      .dlp-extra .langs button { padding:1px 6px; font-size:12px; }
      .dlp-extra .langs button[aria-pressed="true"] { background:#e0e7ff; border-color:#1d4ed8; }
      .dlp-extra .note { margin:6px 0 0; }
      .dlp-extra .note strong { display:block; color:#0f172a; }
      .dlp-extra .fp { margin-top:8px; }
    `;
    root.appendChild(style);

    const wrap = doc.createElement("div");
    wrap.className = "dlp-extra";
    const offered =
      extras.coaching && extras.coaching.length
        ? languagesOf(extras.coaching)
        : LANG_NAMES.slice(0, 2);
    let current = offered.some(([c]) => c === lang) ? lang : "en";

    if (extras.coaching && extras.coaching.length) {
      const learn = doc.createElement("button");
      learn.type = "button";
      learn.className = "linkish";
      learn.id = "dlp-learn";
      learn.setAttribute("aria-expanded", "false");
      learn.setAttribute("aria-controls", "dlp-notes");

      const langs = doc.createElement("span");
      langs.className = "langs";
      langs.setAttribute("role", "group");
      langs.setAttribute("aria-label", "Language / भाषा");
      const langButtons = offered.map(([code, name]) => {
        const b = doc.createElement("button");
        b.type = "button";
        b.dataset.lang = code;
        b.textContent = name;
        b.lang = code;
        langs.appendChild(b);
        return b;
      });

      const notes = doc.createElement("div");
      notes.id = "dlp-notes";
      notes.hidden = true;

      const render = () => {
        learn.textContent = notes.hidden
          ? LABELS[current].learn
          : LABELS[current].hide;
        learn.lang = current;
        notes.dir = RTL.has(current) ? "rtl" : "ltr";
        langButtons.forEach((b) =>
          b.setAttribute("aria-pressed", String(b.dataset.lang === current)),
        );
        notes.replaceChildren(
          ...extras.coaching.map((n) => {
            const t = textOf(n, current);
            const p = doc.createElement("p");
            p.className = "note";
            p.lang = current;
            p.dataset.topic = n.topic;
            const title = doc.createElement("strong");
            title.textContent = t.title;
            p.appendChild(title);
            p.appendChild(doc.createTextNode(t.text));
            return p;
          }),
        );
      };
      learn.addEventListener("click", () => {
        notes.hidden = !notes.hidden;
        learn.setAttribute("aria-expanded", String(!notes.hidden));
        render();
      });
      langButtons.forEach((b) =>
        b.addEventListener("click", () => {
          current = b.dataset.lang;
          notes.hidden = false;
          learn.setAttribute("aria-expanded", "true");
          render();
        }),
      );
      render();
      wrap.append(learn, langs, notes);
    }

    if (extras.reportToken && typeof report === "function") {
      const box = doc.createElement("div");
      box.className = "fp";
      const open = doc.createElement("button");
      open.type = "button";
      open.className = "linkish";
      open.id = "dlp-fp";
      open.textContent = "Report as false positive";

      const form = doc.createElement("form");
      form.id = "dlp-fp-form";
      form.hidden = true;
      const comment = doc.createElement("textarea");
      comment.id = "dlp-fp-comment";
      comment.maxLength = MAX_COMMENT;
      comment.setAttribute("aria-label", "What did it get wrong? (optional)");
      comment.placeholder = "What did it get wrong? (optional)";
      const row = doc.createElement("div");
      row.className = "row";
      const cancel = doc.createElement("button");
      cancel.type = "button";
      cancel.textContent = "Cancel";
      const send = doc.createElement("button");
      send.type = "submit";
      send.className = "primary";
      send.id = "dlp-fp-send";
      send.textContent = "Send report";
      row.append(cancel, send);
      form.append(comment, row);

      const status = doc.createElement("p");
      status.id = "dlp-fp-status";
      status.className = "status";
      status.setAttribute("role", "status");
      status.hidden = true;

      open.addEventListener("click", () => {
        open.hidden = true;
        form.hidden = false;
        comment.focus();
      });
      cancel.addEventListener("click", () => {
        form.hidden = true;
        open.hidden = false;
      });
      form.addEventListener("submit", async (event) => {
        event.preventDefault();
        const payload = reportPayload(extras.reportToken, comment.value);
        if (!payload) return;
        send.disabled = true;
        let answer;
        try {
          answer = await report(payload);
        } catch (e) {
          answer = null;
        }
        form.hidden = true;
        status.hidden = false;
        status.textContent =
          (answer && answer.message) ||
          "Your report could not be sent just now. Try again in a few minutes.";
        // Sent, or refused for good (the offer expired): either way this
        // message has no second report in it. A report that never reached
        // the agent may be tried again.
        if (!answer) {
          open.hidden = false;
          send.disabled = false;
        }
      });
      box.append(open, form, status);
      wrap.appendChild(box);
    }

    if (!wrap.childNodes.length) return null;
    card.appendChild(wrap);
    return wrap;
  }

  globalThis.dlpReport = {
    MAX_COMMENT,
    attach,
    extrasOf,
    languagesOf,
    preferredLang,
    textOf,
    reportPayload,
  };
})();

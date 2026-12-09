/**
 * Every block explains itself and offers a request.
 *
 * When the agent stops, warns about, masks, or asks a reason for something,
 * its answer can carry what the person needs to understand it: the policy's
 * name, the kinds of data it was about in plain words, the administrator's
 * "do this instead" line, the organisation's approved AI tool, and an
 * exception token. This file turns that into a panel with three things on
 * it -- why, what to do instead, and "Ask for an exception" (one click, a
 * reason, and an hour / a day / a week).
 *
 * Asking files a request in the console's Exception requests queue. Nothing
 * changes until an approver says yes; then the agent lifts the policy for
 * the time granted and the person is told (exceptions.js), which is also
 * where the panel's "Enter an exception code" field comes from.
 *
 * The panel lives in a closed shadow root in production, like the
 * justification dialog, so the page can neither restyle it nor read the
 * reason typed into it. renderPanel takes the shadow mode as an option only
 * so the test suite can open it and click through; content.js never passes
 * anything but the default.
 *
 * A classic script: see account.js for why.
 */
(function () {
  const DURATIONS = [
    { value: "1h", label: "1 hour" },
    { value: "1d", label: "1 day" },
    { value: "1w", label: "1 week" },
  ];
  const MIN_REASON = 8;
  const MAX_REASON = 1000;

  /** joinTypes reads ["A", "B", "C"] as "A, B and C". */
  function joinTypes(types) {
    if (types.length <= 1) return types.join("");
    return types.slice(0, -1).join(", ") + " and " + types[types.length - 1];
  }

  /**
   * explanationOf turns an agent answer into what the panel shows, or null
   * when the answer carries nothing to explain (an older agent, an allow, a
   * kill switch) -- the caller then shows its plain notice as before.
   */
  function explanationOf(answer, fallbackMessage) {
    if (!answer || (!answer.policy_name && !answer.exception_token)) {
      return null;
    }
    const types = Array.isArray(answer.data_types)
      ? answer.data_types.filter((t) => typeof t === "string" && t)
      : [];
    let title;
    switch (answer.reason) {
      case "warn":
        title = "Check before you continue";
        break;
      case "redacted":
        title = "Sensitive data was masked";
        break;
      case "justify":
        title = "A business reason is required";
        break;
      case "approval_pending":
        title = "This needs approval";
        break;
      default:
        title = "Stopped by your organisation's policy";
    }
    const policy = answer.policy_name || "a data-protection policy";
    const why = types.length
      ? `This contains ${joinTypes(types)}, which “${policy}” does not allow here.`
      : `“${policy}” does not allow this here.`;
    let tool = null;
    if (
      typeof answer.approved_tool_url === "string" &&
      answer.approved_tool_url.startsWith("https://")
    ) {
      tool = {
        url: answer.approved_tool_url,
        name: answer.approved_tool_name || answer.approved_tool_url,
      };
    }
    return {
      title,
      why,
      messageLang:
        (pickTranslation(answer.translations, browserLanguages()) || {}).tag ||
        "",
      message:
        translatedMessage(answer.translations, browserLanguages()) ||
        answer.message ||
        fallbackMessage ||
        "",
      // The organisation's data-handling policy, when the policy names one.
      policyLink: noticeLink(answer.policy_link),
      instead: answer.instead || "",
      tool,
      // The tenant's published employee notice, when there is one.
      notice: noticeLink(answer.notice_url),
      // The workspace's own product name and colour (PRD 15), when set.
      brand: brandOf(answer),
      // PRD 40: the self-service portal, on the same console as the notice.
      portal: portalLink(answer.notice_url, answer.policy_name),
      token: answer.exception_token || "",
      persistent: !!answer.exception_token || !!answer.report_token,
      // "Report as false positive" and the coaching note (report.js).
      extras: globalThis.dlpReport
        ? globalThis.dlpReport.extrasOf(answer)
        : null,
    };
  }

  /**
   * brandOf keeps the workspace's product name only as plain text (it is
   * only ever set with textContent) of at most 60 characters, and its
   * colour only as #rrggbb, which is then safe to put in a style. The agent
   * checks both too; a page-visible panel checks again, whoever sent them.
   */
  function brandOf(answer) {
    const name =
      typeof answer.product_name === "string" &&
      answer.product_name.trim() &&
      answer.product_name.trim().length <= 60
        ? answer.product_name.trim()
        : "";
    const color =
      typeof answer.brand_color === "string" &&
      /^#[0-9a-fA-F]{6}$/.test(answer.brand_color)
        ? answer.brand_color
        : "";
    return { name, color };
  }

  /**
   * noticeLink keeps the tenant's "What DSS ONE records on this device"
   * link only if it is https (or http to this machine, for a development
   * control plane). The agent checks it too; a page must never be handed a
   * javascript: or data: link to render, whoever sent it.
   */
  function noticeLink(raw) {
    if (typeof raw !== "string" || !raw) return "";
    let u;
    try {
      u = new URL(raw);
    } catch (e) {
      return "";
    }
    if (u.username || u.password) return "";
    if (u.protocol === "https:") return u.href;
    if (
      u.protocol === "http:" &&
      ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)
    ) {
      return u.href;
    }
    return "";
  }

  /**
   * portalLink is the self-service portal's request page on the console that
   * publishes the employee notice (PRD 40), filled in with what the prompt
   * knows: an exception to the rule that stopped the person, named by the
   * policy's name. The link carries no event, user or content -- only the
   * rule's name, which the person was just shown. Empty without a notice
   * URL that noticeLink accepts.
   */
  function portalLink(noticeRaw, policyName) {
    const notice = noticeLink(noticeRaw);
    if (!notice) return "";
    const u = new URL("/my-requests", new URL(notice).origin);
    u.searchParams.set("kind", "dlp_exception");
    if (typeof policyName === "string" && policyName.trim()) {
      u.searchParams.set("subject", policyName.trim().slice(0, 200));
    }
    return u.href;
  }

  /**
   * translatedMessage picks the administrator's own translation of the
   * policy message for the first of the browser's languages that has one:
   * an exact tag ("pt-BR"), then its base language ("pt"). Null when none
   * fits, so the English message shows. Never machine-translated.
   */
  function translatedMessage(translations, languages) {
    const picked = pickTranslation(translations, languages);
    return picked ? picked.text : null;
  }

  /** pickTranslation is translatedMessage with the tag it chose, so the
   *  message can carry its own lang attribute (WCAG 3.1.2). */
  function pickTranslation(translations, languages) {
    if (!translations || typeof translations !== "object") return null;
    const byTag = {};
    for (const [tag, text] of Object.entries(translations)) {
      if (typeof text === "string" && text.trim())
        byTag[tag.toLowerCase()] = text;
    }
    for (const raw of languages || []) {
      if (typeof raw !== "string" || !raw) continue;
      const tag = raw.toLowerCase();
      if (byTag[tag]) return { tag, text: byTag[tag] };
      const base = tag.split("-")[0];
      if (base === "en") return null;
      if (byTag[base]) return { tag: base, text: byTag[base] };
    }
    return null;
  }

  function browserLanguages() {
    const nav = globalThis.navigator;
    if (!nav) return [];
    if (Array.isArray(nav.languages) && nav.languages.length)
      return nav.languages;
    return nav.language ? [nav.language] : [];
  }

  /** validReason is what the Send button waits for. */
  function validReason(reason) {
    const r = String(reason || "").trim();
    return r.length >= MIN_REASON && r.length <= MAX_REASON;
  }

  /**
   * exceptionPayload is the check a "Send request" click sends, or null if
   * the reason or the time box is not acceptable yet.
   */
  function exceptionPayload(token, reason, duration) {
    if (!token || !validReason(reason)) return null;
    if (!DURATIONS.some((d) => d.value === duration)) return null;
    return {
      kind: "exception",
      exceptionToken: token,
      reason: String(reason).trim(),
      duration,
    };
  }

  /**
   * renderPanel builds the panel and attaches it to the document, replacing
   * any notice already showing. ask(reason, duration) files the request and
   * resolves to the agent's answer. Returns the host element.
   */
  function renderPanel(
    doc,
    model,
    { ask, report, shadowMode = "closed", id = "dlp-notice" } = {},
  ) {
    doc.getElementById(id)?.remove();

    const host = doc.createElement("div");
    host.id = id;
    Object.assign(host.style, {
      position: "fixed",
      zIndex: "2147483647",
      top: "16px",
      right: "16px",
    });
    const root = host.attachShadow({ mode: shadowMode });
    root.innerHTML = `
      <style>
        .card { width:min(380px,92vw); box-sizing:border-box; padding:14px 16px;
          border-radius:10px; background:#fff; color:#0f172a;
          border-left:4px solid #b91c1c; box-shadow:0 10px 32px rgba(0,0,0,.28);
          font:13px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }
        h2 { margin:0 0 6px; font-size:14px; }
        .brand { margin:0 0 2px; font-size:11px; font-weight:600; color:#475569;
          text-transform:uppercase; letter-spacing:.04em; }
        p { margin:0 0 8px; color:#334155; }
        .instead { font-weight:600; color:#0f172a; }
        a.tool { display:inline-block; margin:0 0 8px; color:#1d4ed8; font-weight:600; }
        a.notice { display:inline-block; margin:8px 0 0; color:#475569; font-size:12px; }
        .row { display:flex; gap:8px; justify-content:flex-end; flex-wrap:wrap; }
        button { font:inherit; padding:6px 12px; border-radius:6px; cursor:pointer;
          border:1px solid #cbd5e1; background:#fff; color:#0f172a; }
        button.primary { background:#1d4ed8; border-color:#1d4ed8; color:#fff; }
        button:disabled { opacity:.5; cursor:not-allowed; }
        form { margin-top:8px; }
        textarea { width:100%; min-height:64px; box-sizing:border-box; padding:6px;
          border:1px solid #cbd5e1; border-radius:6px; font:inherit; resize:vertical; }
        fieldset { border:0; padding:0; margin:8px 0; display:flex; gap:12px; }
        .status { margin-top:8px; color:#0f172a; }
        [hidden] { display:none !important; }
      </style>
      <div class="card" lang="en" role="alertdialog" aria-labelledby="t" aria-describedby="w">
        <p id="brand" class="brand"></p>
        <h2 id="t"></h2>
        <p id="w"></p>
        <p id="m"></p>
        <p id="i" class="instead"></p>
        <a id="tool" class="tool" target="_blank" rel="noopener noreferrer"></a>
        <a id="policy" class="notice" target="_blank" rel="noopener noreferrer">Read the data-handling policy</a>
        <div class="row" id="actions">
          <button id="ask" type="button">Ask for an exception</button>
          <button id="close" type="button">Dismiss</button>
        </div>
        <form id="form" hidden>
          <textarea id="reason" maxlength="${MAX_REASON}"
            aria-label="Why do you need an exception?"
            placeholder="Why do you need an exception?"></textarea>
          <fieldset aria-label="For how long?">
            ${DURATIONS.map(
              (d, i) =>
                `<label><input type="radio" name="duration" value="${d.value}"${
                  i === 0 ? " checked" : ""
                }> ${d.label}</label>`,
            ).join("")}
          </fieldset>
          <div class="row">
            <button id="cancel" type="button">Cancel</button>
            <button id="send" type="submit" class="primary" disabled>Send request</button>
          </div>
        </form>
        <p id="status" class="status" role="status" hidden></p>
        <a id="portal" class="notice" target="_blank" rel="noopener noreferrer">Ask for access in the self-service portal</a>
        <a id="notice" class="notice" target="_blank" rel="noopener noreferrer">What DSS ONE records on this device</a>
      </div>`;

    const $ = (sel) => root.getElementById(sel);
    $("t").textContent = model.title;
    $("w").textContent = model.why;
    if (model.message && model.message !== model.why) {
      $("m").textContent = model.message;
      if (model.messageLang) $("m").lang = model.messageLang;
    } else {
      $("m").hidden = true;
    }
    if (model.instead) {
      $("i").textContent = "Instead: " + model.instead;
    } else {
      $("i").hidden = true;
    }
    if (model.tool) {
      $("tool").textContent = `Use ${model.tool.name} instead`;
      $("tool").href = model.tool.url;
    } else {
      $("tool").hidden = true;
    }
    if (model.policyLink) {
      $("policy").href = model.policyLink;
    } else {
      $("policy").hidden = true;
    }
    if (model.notice) {
      $("notice").href = model.notice;
    } else {
      $("notice").hidden = true;
    }
    const brand = model.brand || {};
    if (brand.name) {
      $("notice").textContent = `What ${brand.name} records on this device`;
      $("t").setAttribute("data-brand", brand.name);
      $("brand").textContent = brand.name;
    } else {
      $("brand").hidden = true;
    }
    if (brand.color) {
      root.querySelector(".card").style.borderLeftColor = brand.color;
    }
    if (model.portal) {
      $("portal").href = model.portal;
    } else {
      $("portal").hidden = true;
    }
    if (!model.token || typeof ask !== "function") $("ask").hidden = true;

    let timer = null;
    const close = () => {
      clearTimeout(timer);
      host.remove();
    };
    // A panel with nothing to do goes away on its own; one that offers a
    // request stays until the person dismisses it.
    if (!model.persistent) timer = setTimeout(close, 12000);

    const form = $("form");
    const reason = $("reason");
    const send = $("send");
    const status = $("status");
    const duration = () =>
      root.querySelector('input[name="duration"]:checked')?.value || "1h";

    $("close").addEventListener("click", close);
    $("ask").addEventListener("click", () => {
      $("actions").hidden = true;
      form.hidden = false;
      reason.focus();
    });
    $("cancel").addEventListener("click", () => {
      form.hidden = true;
      $("actions").hidden = false;
    });
    reason.addEventListener("input", () => {
      send.disabled = !validReason(reason.value);
    });
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const payload = exceptionPayload(model.token, reason.value, duration());
      if (!payload) return;
      send.disabled = true;
      let answer;
      try {
        answer = await ask(payload);
      } catch (e) {
        answer = null;
      }
      form.hidden = true;
      $("ask").hidden = true;
      $("actions").hidden = false;
      status.hidden = false;
      status.textContent =
        (answer && answer.message) ||
        "Your request could not be sent just now. Try again in a few minutes.";
      clearTimeout(timer);
      timer = setTimeout(close, 12000);
    });

    if (globalThis.dlpReport && model.extras) {
      globalThis.dlpReport.attach(root, model.extras, {
        report,
        lang: globalThis.dlpReport.preferredLang(globalThis.navigator),
      });
    }
    // "Enter an exception code", for a device that cannot reach the
    // organisation (exceptions.js). Its own file, so it changes on its own.
    globalThis.dlpExceptions?.attachCodeEntry(root, { ask });

    (doc.body || doc.documentElement).appendChild(host);
    return host;
  }

  globalThis.dlpExplain = {
    DURATIONS,
    explanationOf,
    exceptionPayload,
    noticeLink,
    portalLink,
    renderPanel,
    translatedMessage,
    validReason,
  };
})();

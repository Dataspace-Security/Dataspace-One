/*
 * DSS ONE for Outlook: the on-send check (Smart Alerts, OnMessageSend).
 *
 * Outlook calls onMessageSendHandler when the person presses Send. It reads
 * the message -- subject, body as text, recipients cut to their domains, and
 * the attachments it can (files up to MAX_ATTACHMENT_BYTES) -- posts it to
 * the DSS ONE server's POST /api/v1/mail/check, and answers Outlook:
 *
 *   allow    the message goes.
 *   warn     Outlook shows the policy's message with "Send anyway".
 *   justify  the message is held; "Give a reason" opens the task pane
 *            (taskpane.html), where the reason is sent and the message may
 *            then be sent.
 *   block    the message is held, with the policy's message.
 *
 * Anything that goes wrong -- the server unreachable, a timeout, an answer
 * that does not parse -- lets the message go. A mail outage caused by the
 * DLP product is not a trade anyone accepts; the same stance the browser
 * extension and the agent take.
 *
 * One file, with no imports, because classic Outlook on Windows loads it on
 * its own in a JavaScript-only runtime (the manifest's Override). The server
 * puts the tenant's add-in token in front of it when it serves it
 * (DSSONE_CONFIG); see internal/server/api/mail_addin.go.
 *
 * Not yet tested against a real Outlook client.
 */

/* global Office, DSSONE_CONFIG */

var DSSONE = (function () {
  var MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024;
  var MAX_ATTACHMENTS = 10;
  var MAX_BODY_CHARS = 2 * 1024 * 1024;
  var TIMEOUT_MS = 20000;
  var JUSTIFIED_KEY = "dssone-justified";
  var LAST_KEY = "dssone-last";

  var ADDRESS = /@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\s*$/;

  /** domainOf returns the domain of one address, lower-cased, or "". Only
   *  the domain ever leaves Outlook. */
  function domainOf(address) {
    var m = ADDRESS.exec(String(address || "").trim());
    return m ? m[1].toLowerCase() : "";
  }

  /** recipientDomains turns Outlook's EmailAddressDetails lists into the
   *  distinct domains. */
  function recipientDomains(lists) {
    var out = [];
    for (var i = 0; i < lists.length; i++) {
      var list = lists[i] || [];
      for (var j = 0; j < list.length; j++) {
        var d = domainOf(list[j] && list[j].emailAddress);
        if (d && out.indexOf(d) < 0) out.push(d);
      }
    }
    return out.slice(0, 50);
  }

  /** fingerprint is a short hash of what would be sent, so a reason given
   *  for one message does not carry over to a different one. FNV-1a: the
   *  JavaScript-only runtime has no crypto.subtle to rely on. */
  function fingerprint(req) {
    var s =
      req.subject +
      "\u0000" +
      req.body +
      "\u0000" +
      req.recipients.join(",") +
      "\u0000" +
      req.attachments
        .map(function (a) {
          return a.name + ":" + (a.size || 0);
        })
        .join(",");
    var h = 0x811c9dc5;
    for (var i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = (h + ((h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24))) >>> 0;
    }
    return ("0000000" + h.toString(16)).slice(-8) + ":" + s.length;
  }

  /** completion is what onMessageSend answers Outlook for a server answer.
   *  `api` says which Mailbox features this client has. */
  function completion(answer, api) {
    if (!answer || answer.allow) {
      if (
        answer &&
        answer.verdict === "warn" &&
        answer.message &&
        api.sendModeOverride
      ) {
        // Warn: the person sees why, and "Send anyway".
        return {
          allowEvent: false,
          errorMessage: clip(explain(answer), 500),
          sendModeOverride: api.sendModeOverride,
        };
      }
      return { allowEvent: true };
    }
    var c = { allowEvent: false, errorMessage: clip(explain(answer), 500) };
    if (answer.verdict === "justify" && api.canOpenPane) {
      c.cancelLabel = "Give a reason";
      c.commandId = "msgComposeOpenPaneButton";
    }
    return c;
  }

  /** explain is the line the person reads: the policy's message, then what
   *  to do instead when the administrator said. */
  function explain(answer) {
    var parts = [
      answer.message ||
        "This message was stopped by your organisation's data-protection policy.",
    ];
    if (answer.data_types && answer.data_types.length)
      parts.push("It contains: " + answer.data_types.join(", ") + ".");
    if (answer.instead) parts.push("Instead: " + answer.instead);
    if (answer.verdict === "justify")
      parts.push("Choose Give a reason to send it with a business reason.");
    return parts.join(" ");
  }

  function clip(s, n) {
    s = String(s || "");
    return s.length <= n ? s : s.slice(0, n - 1) + "…";
  }

  function config() {
    var c = typeof DSSONE_CONFIG !== "undefined" ? DSSONE_CONFIG : {};
    return { token: c.token || "", origin: c.origin || "" };
  }

  /** post sends a check to the server and resolves to its answer, or
   *  rejects; the caller fails open. */
  function post(req) {
    var cfg = config();
    if (!cfg.token || !cfg.origin)
      return Promise.reject(new Error("not configured"));
    var timer;
    var timeout = new Promise(function (_, reject) {
      timer = setTimeout(function () {
        reject(new Error("timeout"));
      }, TIMEOUT_MS);
    });
    var call = fetch(cfg.origin + "/api/v1/mail/check", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer " + cfg.token,
      },
      body: JSON.stringify(req),
    }).then(function (r) {
      if (!r.ok) throw new Error("server answered " + r.status);
      return r.json();
    });
    return Promise.race([call, timeout]).then(
      function (answer) {
        clearTimeout(timer);
        return answer;
      },
      function (err) {
        clearTimeout(timer);
        throw err;
      },
    );
  }

  // --- Reading the message through Office.js -------------------------------

  function async(fn) {
    return new Promise(function (resolve, reject) {
      fn(function (result) {
        if (result && result.status === "failed")
          reject(result.error || new Error("failed"));
        else resolve(result ? result.value : undefined);
      });
    });
  }

  function readMessage(item, mailbox) {
    var subject = async(function (cb) {
      item.subject.getAsync(cb);
    });
    var body = async(function (cb) {
      item.body.getAsync(Office.CoercionType.Text, cb);
    });
    var recipients = Promise.all(
      ["to", "cc", "bcc"].map(function (f) {
        return item[f]
          ? async(function (cb) {
              item[f].getAsync(cb);
            }).catch(function () {
              return [];
            })
          : Promise.resolve([]);
      }),
    );
    var attachments = item.getAttachmentsAsync
      ? async(function (cb) {
          item.getAttachmentsAsync(cb);
        })
          .then(function (list) {
            return readAttachments(item, list || []);
          })
          .catch(function () {
            return [];
          })
      : Promise.resolve([]);
    return Promise.all([subject, body, recipients, attachments]).then(
      function (v) {
        return {
          mailbox: mailbox,
          subject: v[0] || "",
          body: String(v[1] || "").slice(0, MAX_BODY_CHARS),
          recipients: recipientDomains(v[2]),
          attachments: v[3],
        };
      },
    );
  }

  function readAttachments(item, list) {
    var files = list.slice(0, MAX_ATTACHMENTS);
    return Promise.all(
      files.map(function (a) {
        var meta = { name: a.name || "", size: a.size || 0 };
        var isFile = !a.attachmentType || a.attachmentType === "file";
        if (
          !isFile ||
          a.isInline ||
          (a.size || 0) > MAX_ATTACHMENT_BYTES ||
          !item.getAttachmentContentAsync
        )
          return Promise.resolve(meta);
        return async(function (cb) {
          item.getAttachmentContentAsync(a.id, cb);
        })
          .then(function (c) {
            if (c && c.format === "base64") meta.content = c.content;
            return meta;
          })
          .catch(function () {
            return meta;
          });
      }),
    );
  }

  function session(item, key) {
    if (!item.sessionData) return Promise.resolve(null);
    return async(function (cb) {
      item.sessionData.getAsync(key, cb);
    }).catch(function () {
      return null;
    });
  }

  function remember(item, key, value) {
    if (!item.sessionData) return Promise.resolve();
    return async(function (cb) {
      item.sessionData.setAsync(key, value, cb);
    }).catch(function () {});
  }

  function apiOf() {
    var req = Office.context.requirements;
    var has114 = !!(
      req &&
      req.isSetSupported &&
      req.isSetSupported("Mailbox", "1.14")
    );
    return {
      canOpenPane: has114,
      sendModeOverride:
        has114 && Office.MailboxEnums && Office.MailboxEnums.SendModeOverride
          ? Office.MailboxEnums.SendModeOverride.PromptUser
          : null,
    };
  }

  /** onMessageSend is the Smart Alerts handler. */
  function onMessageSend(event) {
    var done = false;
    function finish(c) {
      if (done) return;
      done = true;
      event.completed(c);
    }
    try {
      var item = Office.context.mailbox.item;
      var mailbox = Office.context.mailbox.userProfile.emailAddress;
      readMessage(item, mailbox)
        .then(function (req) {
          var print = fingerprint(req);
          return session(item, JUSTIFIED_KEY).then(function (justified) {
            // A reason was given for exactly this message in the task pane,
            // and recorded there. Send it without asking again.
            if (justified === print) return { allow: true, verdict: "allow" };
            return post(req).then(function (answer) {
              if (answer && answer.verdict === "justify") {
                return remember(
                  item,
                  LAST_KEY,
                  JSON.stringify({
                    print: print,
                    message: answer.message || "",
                    reasons: answer.reasons || [],
                    policy_name: answer.policy_name || "",
                    instead: answer.instead || "",
                  }),
                ).then(function () {
                  return answer;
                });
              }
              return answer;
            });
          });
        })
        .then(function (answer) {
          finish(completion(answer, apiOf()));
        })
        .catch(function () {
          finish({ allowEvent: true });
        });
    } catch (e) {
      finish({ allowEvent: true });
    }
  }

  return {
    domainOf: domainOf,
    recipientDomains: recipientDomains,
    fingerprint: fingerprint,
    completion: completion,
    explain: explain,
    post: post,
    readMessage: readMessage,
    session: session,
    remember: remember,
    onMessageSend: onMessageSend,
    JUSTIFIED_KEY: JUSTIFIED_KEY,
    LAST_KEY: LAST_KEY,
  };
})();

function onMessageSendHandler(event) {
  DSSONE.onMessageSend(event);
}

if (
  typeof Office !== "undefined" &&
  Office.actions &&
  Office.actions.associate
) {
  Office.actions.associate("onMessageSendHandler", onMessageSendHandler);
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = DSSONE;
}

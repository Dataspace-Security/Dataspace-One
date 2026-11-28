/*
 * The task pane's "send anyway with a reason".
 *
 * The on-send handler (launchevent.js) left what the server said about this
 * message in the item's sessionData. This shows it, takes the person's
 * reason, and posts the same message again with the reason: the server
 * records the event with it and answers allow. The pane then notes, on this
 * message only, that a reason was given for exactly this content, and the
 * next press of Send goes through without asking again. Change the message
 * and it is checked afresh.
 *
 * Not yet tested against a real Outlook client.
 */

/* global Office, DSSONE */

(function () {
  function justification(choice, typed) {
    var detail = String(typed || "").trim();
    if (!choice) return detail.length >= 8 ? detail : null;
    if (/^other\b/i.test(choice.trim()) && detail.length < 8) return null;
    return detail ? choice + ": " + detail : choice;
  }

  function el(id) {
    return document.getElementById(id);
  }

  function show(last) {
    el("title").textContent = last.policy_name
      ? "Held by: " + last.policy_name
      : "A business reason is required";
    el("why").textContent =
      last.message ||
      "Your organisation requires a business reason before this message is sent.";
    if (last.instead) {
      el("instead").textContent = "Instead: " + last.instead;
      el("instead").hidden = false;
    }
    var chosen = "";
    var choices = el("choices");
    (last.reasons || []).slice(0, 8).forEach(function (text, i) {
      var label = document.createElement("label");
      label.className = "choice";
      var radio = document.createElement("input");
      radio.type = "radio";
      radio.name = "reason";
      radio.value = String(i);
      radio.addEventListener("change", function () {
        chosen = text;
        update();
      });
      var span = document.createElement("span");
      span.textContent = text; // the policy author's text, never markup
      label.appendChild(radio);
      label.appendChild(span);
      choices.appendChild(label);
    });
    if (!choices.childNodes.length) choices.remove();

    function update() {
      el("send").disabled = justification(chosen, el("reason").value) === null;
    }
    el("reason").addEventListener("input", update);
    el("form").hidden = false;

    el("form").addEventListener("submit", function (e) {
      e.preventDefault();
      var reason = justification(chosen, el("reason").value);
      if (reason === null) return;
      el("send").disabled = true;
      el("status").textContent = "Recording your reason…";
      submit(reason);
    });
  }

  function submit(reason) {
    var item = Office.context.mailbox.item;
    var mailbox = Office.context.mailbox.userProfile.emailAddress;
    DSSONE.readMessage(item, mailbox)
      .then(function (req) {
        req.justification = reason;
        var print = DSSONE.fingerprint({
          subject: req.subject,
          body: req.body,
          recipients: req.recipients,
          attachments: req.attachments,
        });
        return DSSONE.post(req).then(function (answer) {
          if (!answer || !answer.allow) {
            el("status").textContent =
              (answer && answer.message) ||
              "This message still cannot be sent.";
            return;
          }
          return DSSONE.remember(item, DSSONE.JUSTIFIED_KEY, print).then(
            function () {
              el("status").textContent =
                "Reason recorded. Press Send again to send this message.";
            },
          );
        });
      })
      .catch(function () {
        el("status").textContent =
          "DSS ONE could not be reached. Press Send again; the message will not be held.";
      });
  }

  Office.onReady(function () {
    var item = Office.context.mailbox && Office.context.mailbox.item;
    if (!item) return;
    DSSONE.session(item, DSSONE.LAST_KEY).then(function (raw) {
      if (!raw) return;
      try {
        show(JSON.parse(raw));
      } catch (e) {
        /* nothing held for this message */
      }
    });
  });
})();

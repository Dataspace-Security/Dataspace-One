/**
 * Which kind of account is signed in to the page: the account half of the
 * destination.account policy condition.
 *
 * The extension reports what the site itself shows and nothing more: the
 * email *domain* of the signed-in account (never the address), or that the
 * site only hosts personal accounts at all. The agent compares the domain
 * with the tenant's corporate domains; the extension is never told them.
 * Anything this cannot read reliably is reported as nothing, which is an
 * unknown account, and an unknown account matches no account rule.
 *
 * Per site, what works:
 *
 * - Gmail, Google Drive, Docs, Sheets, Slides: the Google account button in
 *   the page header links to accounts.google.com/SignOutOptions and its
 *   aria-label carries the signed-in address ("Google Account: Name
 *   (name@company.com)"). Gmail's tab title also carries it ("Inbox - name@
 *   company.com - Gmail"). Both are the page's own markup, not an API, so a
 *   Google redesign can break them; when they are missing the account is
 *   unknown.
 *   Not used: the X-GoogleApps-Allowed-Domains header. That is a network
 *   control that stops personal accounts signing in to Google at all; it
 *   needs a proxy or declarativeNetRequest header rewriting and says nothing
 *   about which account a page has, so it is a different feature.
 * - OneDrive personal and Outlook.com (onedrive.live.com, outlook.live.com,
 *   photos.onedrive.com): these hosts only ever serve personal Microsoft
 *   accounts, so they are personal whatever the address.
 * - OneDrive for Business and SharePoint ({tenant}-my.sharepoint.com,
 *   {tenant}.sharepoint.com): the Microsoft 365 tenant is in the host. It is
 *   reported as {tenant}.onmicrosoft.com, the tenant's own initial domain,
 *   so an administrator lists that among the corporate domains.
 * - Outlook on the web for work and Microsoft 365 (outlook.office.com,
 *   outlook.office365.com, outlook.cloud.microsoft, www.office.com,
 *   m365.cloud.microsoft): the account manager's own element
 *   (#mectrl_currentAccount_secondary), which Microsoft renders from the
 *   session that is actually signed in. When the page does not show it, the
 *   account is unknown.
 *   Never the URL. login_hint, upn and username are query parameters anyone
 *   can put on a link: they are a suggestion to the sign-in page about which
 *   account to offer, not a record of which one signed in. Read first, they
 *   let a personal Microsoft 365 session pass as a corporate one by visiting
 *   outlook.office.com/?login_hint=someone@corp.example -- and an account
 *   rule that allows corporate accounts would then wave its data through.
 * - Every other site: unknown.
 *
 * A classic script, not a module: Chrome loads content scripts as scripts,
 * so this attaches one object to the content script's own global scope,
 * which the page cannot see (content scripts run in an isolated world).
 */
(function () {
  const GOOGLE_HOSTS = [
    "mail.google.com",
    "drive.google.com",
    "docs.google.com",
    "sheets.google.com",
    "slides.google.com",
  ];
  const MICROSOFT_CONSUMER_HOSTS = [
    "outlook.live.com",
    "onedrive.live.com",
    "photos.onedrive.com",
  ];
  const MICROSOFT_WORK_HOSTS = [
    "outlook.office.com",
    "outlook.office365.com",
    "outlook.cloud.microsoft",
    "www.office.com",
    "m365.cloud.microsoft",
  ];
  // A SharePoint tenant name is letters and digits; "-my" marks OneDrive.
  const SHAREPOINT = /^([a-z0-9]+)(?:-my)?\.sharepoint\.com$/;

  /** domainOfEmail returns the domain of the first address in s, or "". */
  function domainOfEmail(s) {
    const m =
      /[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})/.exec(
        s || "",
      );
    return m ? m[1].toLowerCase() : "";
  }

  /**
   * accountFromPage decides from what a page shows. Pure: the DOM is read by
   * readPageAccount and passed in, so this can be tested per site.
   *
   * Returns {domain} or {consumer: true} or {} for unknown.
   */
  function accountFromPage(page) {
    const host = String(page.hostname || "").toLowerCase();

    if (GOOGLE_HOSTS.includes(host)) {
      for (const label of page.googleAccountLabels || []) {
        const domain = domainOfEmail(label);
        if (domain) return { domain };
      }
      if (host === "mail.google.com") {
        const m = / - ([^\s]+@[^\s]+) - Gmail$/.exec(page.title || "");
        const domain = m ? domainOfEmail(m[1]) : "";
        if (domain) return { domain };
      }
      return {};
    }

    if (MICROSOFT_CONSUMER_HOSTS.includes(host)) return { consumer: true };

    const sp = SHAREPOINT.exec(host);
    if (sp) return { domain: sp[1] + ".onmicrosoft.com" };

    if (MICROSOFT_WORK_HOSTS.includes(host)) {
      // The signed-in account as the page renders it, or unknown. Nothing in
      // the URL is read: see the note above on login_hint.
      const domain = domainOfEmail(page.microsoftAccountText || "");
      if (domain) return { domain };
      return {};
    }

    return {};
  }

  /** watched reports whether a host is one this file knows how to read. */
  function watched(hostname) {
    const host = String(hostname || "").toLowerCase();
    return (
      GOOGLE_HOSTS.includes(host) ||
      MICROSOFT_CONSUMER_HOSTS.includes(host) ||
      MICROSOFT_WORK_HOSTS.includes(host) ||
      SHAREPOINT.test(host)
    );
  }

  /** readPageAccount gathers what accountFromPage needs from this document. */
  function readPageAccount(doc, loc) {
    if (!watched(loc.hostname)) return {};
    const labels = [];
    doc
      .querySelectorAll('a[href*="accounts.google.com/SignOutOptions"]')
      .forEach((a) => labels.push(a.getAttribute("aria-label") || ""));
    const ms = doc.getElementById("mectrl_currentAccount_secondary");
    // The host decides which reader applies; nothing else of the URL is
    // passed on, so no query parameter can name the account.
    return accountFromPage({
      hostname: loc.hostname,
      title: doc.title,
      googleAccountLabels: labels,
      microsoftAccountText: ms ? ms.textContent : "",
    });
  }

  /**
   * accountHints turns an account into the two fields a check carries, and
   * only when the data is going to the page's own site: an upload widget
   * that posts to some other host is not going to the account this page is
   * signed in to.
   */
  function accountHints(account, targetURL, pageHost) {
    let targetHost = "";
    try {
      targetHost = new URL(targetURL).hostname.toLowerCase();
    } catch (e) {
      return {};
    }
    if (targetHost !== String(pageHost || "").toLowerCase()) return {};
    const out = {};
    if (account && account.domain) out.accountDomain = account.domain;
    if (account && account.consumer) out.accountConsumer = true;
    return out;
  }

  globalThis.dlpAccount = {
    accountFromPage,
    accountHints,
    domainOfEmail,
    readPageAccount,
    watched,
  };
})();

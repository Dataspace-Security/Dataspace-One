/**
 * Account detection per site (account.js), from what each page shows.
 *
 * These run against the decision function with the page's own markup
 * described as data, which is what can be asserted here. Whether Gmail,
 * Drive and Outlook still render that markup is a property of those sites
 * on the day, not of this code; see the per-site notes in account.js.
 */

import { describe, expect, it } from "vitest";

const { accountFromPage, accountHints, domainOfEmail, readPageAccount } =
  globalThis.dlpAccount;

describe("accountFromPage", () => {
  it("reads the Google account button on Gmail and Drive", () => {
    for (const hostname of [
      "mail.google.com",
      "drive.google.com",
      "docs.google.com",
    ]) {
      expect(
        accountFromPage({
          hostname,
          googleAccountLabels: [
            "Google Account: Priya Rao  (priya.rao@Bank.Example)",
          ],
        }),
      ).toEqual({ domain: "bank.example" });
    }
  });

  it("falls back to Gmail's tab title", () => {
    expect(
      accountFromPage({
        hostname: "mail.google.com",
        title: "Inbox (3) - someone@gmail.com - Gmail",
      }),
    ).toEqual({ domain: "gmail.com" });
  });

  it("does not read a title on Drive, where it carries no account", () => {
    expect(
      accountFromPage({
        hostname: "drive.google.com",
        title: "x@y.example - Google Drive",
      }),
    ).toEqual({});
  });

  it("is unknown on Google when the page shows nothing", () => {
    expect(
      accountFromPage({ hostname: "mail.google.com", title: "Gmail" }),
    ).toEqual({});
  });

  it("calls the consumer Microsoft hosts personal", () => {
    for (const hostname of [
      "outlook.live.com",
      "onedrive.live.com",
      "photos.onedrive.com",
    ]) {
      expect(accountFromPage({ hostname })).toEqual({ consumer: true });
    }
  });

  it("names the Microsoft 365 tenant from a SharePoint or OneDrive host", () => {
    expect(accountFromPage({ hostname: "bankcorp-my.sharepoint.com" })).toEqual(
      {
        domain: "bankcorp.onmicrosoft.com",
      },
    );
    expect(accountFromPage({ hostname: "bankcorp.sharepoint.com" })).toEqual({
      domain: "bankcorp.onmicrosoft.com",
    });
  });

  it("reads Outlook on the web from the account manager", () => {
    expect(
      accountFromPage({
        hostname: "outlook.office.com",
        microsoftAccountText: "priya@partner.example",
      }),
    ).toEqual({ domain: "partner.example" });
  });

  it("ignores a URL hint, even when it disagrees with the page", () => {
    // A personal session reached through a corporate-looking link: the page
    // shows the account that is signed in, and that is what counts.
    for (const search of [
      "?login_hint=priya%40bank.example",
      "?upn=priya%40bank.example",
      "?username=priya%40bank.example",
    ]) {
      expect(
        accountFromPage({
          hostname: "outlook.office.com",
          search,
          microsoftAccountText: "priya.personal@outlook.com",
        }),
      ).toEqual({ domain: "outlook.com" });
    }
  });

  it("is unknown, not the URL hint, when the page shows no account", () => {
    for (const hostname of [
      "outlook.office.com",
      "outlook.office365.com",
      "outlook.cloud.microsoft",
      "www.office.com",
      "m365.cloud.microsoft",
    ]) {
      expect(
        accountFromPage({
          hostname,
          search: "?login_hint=priya%40bank.example",
        }),
      ).toEqual({});
      expect(accountFromPage({ hostname })).toEqual({});
    }
  });

  it("is unknown everywhere else", () => {
    expect(
      accountFromPage({
        hostname: "www.dropbox.com",
        googleAccountLabels: ["x@bank.example"],
        microsoftAccountText: "x@bank.example",
      }),
    ).toEqual({});
  });
});

describe("accountHints", () => {
  it("sends the domain only when the data goes to the page's own site", () => {
    const account = { domain: "bank.example" };
    expect(
      accountHints(
        account,
        "https://mail.google.com/upload",
        "mail.google.com",
      ),
    ).toEqual({
      accountDomain: "bank.example",
    });
    expect(
      accountHints(
        account,
        "https://storage.other.example/",
        "mail.google.com",
      ),
    ).toEqual({});
    expect(
      accountHints(
        { consumer: true },
        "https://outlook.live.com/x",
        "outlook.live.com",
      ),
    ).toEqual({
      accountConsumer: true,
    });
    expect(accountHints(account, "not a url", "mail.google.com")).toEqual({});
  });
});

describe("domainOfEmail", () => {
  it("returns a domain and never the address", () => {
    expect(domainOfEmail("Name (first.last+tag@Sub.Bank.Example)")).toBe(
      "sub.bank.example",
    );
    expect(domainOfEmail("no address here")).toBe("");
  });
});

describe("readPageAccount", () => {
  it("reads the account button from the document", () => {
    document.body.innerHTML = `<header>
      <a href="https://accounts.google.com/SignOutOptions?hl=en"
         aria-label="Google Account: Priya Rao (priya@bank.example)"></a></header>`;
    expect(
      readPageAccount(document, { hostname: "drive.google.com", search: "" }),
    ).toEqual({ domain: "bank.example" });
    // Not a watched host: the document is not even looked at.
    expect(
      readPageAccount(document, { hostname: "example.com", search: "" }),
    ).toEqual({});
    document.body.innerHTML = "";
  });

  it("takes the Microsoft account from the page, never the location's query", () => {
    const loc = {
      hostname: "outlook.office.com",
      search: "?login_hint=priya%40bank.example",
    };
    document.body.innerHTML = `<div id="mectrl_currentAccount_secondary">priya.personal@outlook.com</div>`;
    expect(readPageAccount(document, loc)).toEqual({ domain: "outlook.com" });
    document.body.innerHTML = "";
    expect(readPageAccount(document, loc)).toEqual({});
  });
});

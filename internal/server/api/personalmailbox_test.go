package api

import "testing"

// The one list of consumer mailbox providers, tested as addresses: every
// provider the sign-up form must refuse, in the spellings people use, and
// the company domains that merely resemble one and must get through.
// The sign-up page keeps a copy of these lists and checks the same addresses
// (web/console/src/lib/signup.test.ts); change one, change both.
func TestIsPersonalMailbox(t *testing.T) {
	refused := []string{
		"a@gmail.com", "a@GMAIL.COM", "a@googlemail.com", "a@mail.gmail.com",
		"a@yahoo.com", "a@yahoo.co.in", "a@Yahoo.co.uk", "a@yahoo.fr", "a@mail.yahoo.com",
		"a@ymail.com", "a@rocketmail.com",
		"a@outlook.com", "a@outlook.in", "a@outlook.co.uk", "a@outlook.de",
		"a@hotmail.com", "a@hotmail.co.uk", "a@hotmail.fr",
		"a@live.com", "a@live.in", "a@live.co.uk", "a@msn.com",
		"a@icloud.com", "a@me.com", "a@mac.com",
		"a@proton.me", "a@protonmail.com", "a@protonmail.ch", "a@pm.me",
		"a@aol.com",
		"a@gmx.de", "a@gmx.com", "a@gmx.net", "a@gmx.co.uk",
		"a@mail.com",
		"a@yandex.ru", "a@yandex.com",
		"a@zoho.com", "a@fastmail.com", "a@hey.com",
		"a@tutanota.com", "a@tuta.io",
		"a@mail.ru", "a@qq.com", "a@163.com", "a@126.com", "a@rediffmail.com",
		"a@gmail.com.",
	}
	for _, email := range refused {
		if !isPersonalMailbox(email) {
			t.Errorf("%s was not refused", email)
		}
	}

	allowed := []string{
		"ceo@acme.in", "ceo@acme.co.in", "ceo@acme.co.uk", "ceo@acme.example",
		"it@outlook.acme.com",   // a company's own Outlook host
		"it@mail.acme.com",      // the company's mail host, not mail.com
		"it@gmail.acme.com",     // a subdomain named after a provider
		"it@yahoo-inc.example",  // a different registrable domain
		"it@mail.example.ru",    // example.ru, not mail.ru
		"it@protonmail.example", // the brand as a label of someone else's domain
		"it@me.acme.com",
		"it@live.acme.co.uk",
		"it@acme.gmx",  // a company TLD, not gmx.<tld>
		"nobody",       // no domain at all
		"it@localhost", // one label
		"it@co.uk",     // a public suffix with nothing registered under it
		"it@qq.com.cn", // qq.com.cn is registered under China's com.cn, and is not qq.com
	}
	for _, email := range allowed {
		if isPersonalMailbox(email) {
			t.Errorf("%s was refused as a personal mailbox", email)
		}
	}
}

func TestRegistrableDomain(t *testing.T) {
	cases := map[string]string{
		"acme.com":              "acme.com",
		"mail.acme.com":         "acme.com",
		"Mail.Acme.COM.":        "acme.com",
		"acme.co.uk":            "acme.co.uk",
		"mail.acme.co.uk":       "acme.co.uk",
		"acme.com.au":           "acme.com.au",
		"a.b.acme.ne.jp":        "acme.ne.jp",
		"co.uk":                 "co.uk",
		"localhost":             "localhost",
		"outlook.acme.com":      "acme.com",
		"yahoo.co.in":           "yahoo.co.in",
		"corp.example.software": "example.software", // "software" is not a two-letter country code
	}
	for host, want := range cases {
		if got := registrableDomain(host); got != want {
			t.Errorf("registrableDomain(%q) = %q, want %q", host, got, want)
		}
	}
}

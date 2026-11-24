package browser_test

import (
	"context"
	"encoding/base64"
	"reflect"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/browser"
	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

func mailRequest(kind, page string) browser.Request {
	return browser.Request{
		ID: 9, Kind: kind, PageURL: page, TargetURL: page,
		FileName:         "customers.csv",
		Content:          base64.StdEncoding.EncodeToString([]byte("name,pan\nA,ABCDE1234F\n")),
		RecipientDomains: []string{"Partner.Example", "someone@gmail.com", "not a domain"},
		Browser:          "chrome",
	}
}

// An attachment or a sent message on a webmail page is the email channel,
// carrying the recipients' domains -- and only their domains.
func TestWebmailAttachmentsAndSendsAreTheEmailChannel(t *testing.T) {
	for _, c := range []struct {
		kind, op string
	}{
		{browser.KindMailAttach, collector.OpAttach},
		{browser.KindMailSend, collector.OpSend},
	} {
		for _, page := range []string{
			"https://mail.google.com/mail/u/0/#inbox?compose=new",
			"https://outlook.office.com/mail/deeplink/compose",
			"https://outlook.live.com/mail/0/",
		} {
			d := &stubDecider{result: browser.Result{Verdict: policy.Log}}
			newServer(d).Handle(context.Background(), mailRequest(c.kind, page))
			obs, ok := d.last()
			if !ok {
				t.Fatalf("%s on %s: nothing evaluated", c.kind, page)
			}
			if obs.Channel != collector.ChannelEmail || obs.Operation != c.op {
				t.Errorf("%s on %s: got %s/%s", c.kind, page, obs.Channel, obs.Operation)
			}
			want := []string{"partner.example", "gmail.com"}
			if !reflect.DeepEqual(obs.Destination.Recipients, want) {
				t.Errorf("recipients = %v, want %v", obs.Destination.Recipients, want)
			}
		}
	}
}

// Anywhere else a mail kind is what it would have been without the mail
// script: a page cannot move its own uploads off browser_upload by naming a
// different kind.
func TestAMailKindOffWebmailStaysABrowserUpload(t *testing.T) {
	for kind, op := range map[string]string{
		browser.KindMailAttach: collector.OpUpload,
		browser.KindMailSend:   collector.OpPasteOut,
	} {
		d := &stubDecider{result: browser.Result{Verdict: policy.Log}}
		newServer(d).Handle(context.Background(), mailRequest(kind, "https://mail.evil.example/"))
		obs, _ := d.last()
		if obs.Channel != collector.ChannelBrowserUpload || obs.Operation != op {
			t.Errorf("%s off webmail: got %s/%s", kind, obs.Channel, obs.Operation)
		}
		if len(obs.Destination.Recipients) != 0 {
			t.Errorf("%s off webmail carried recipients %v", kind, obs.Destination.Recipients)
		}
	}
}

func TestABlockedSendIsRefused(t *testing.T) {
	d := blockingDecider()
	resp := newServer(d).Handle(context.Background(), mailRequest(browser.KindMailSend, "https://mail.google.com/mail/u/0/"))
	if resp.Allow || resp.Reason != browser.ReasonPolicyDeny {
		t.Errorf("got allow=%v reason=%s", resp.Allow, resp.Reason)
	}
}

func TestACodePushIsTheCodePushChannelToTheRemoteHost(t *testing.T) {
	d := &stubDecider{result: browser.Result{Verdict: policy.Log}}
	newServer(d).Handle(context.Background(), browser.Request{
		ID: 3, Kind: browser.KindCodePush,
		RemoteURL: "https://user:secret@GitHub.com/acme/app.git",
		FileName:  "refs/heads/main",
		Content:   base64.StdEncoding.EncodeToString([]byte("+AKIAIOSFODNN7EXAMPLE\n")),
	})
	obs, ok := d.last()
	if !ok {
		t.Fatal("nothing evaluated")
	}
	if obs.Channel != collector.ChannelCodePush || obs.Operation != collector.OpPush {
		t.Errorf("got %s/%s", obs.Channel, obs.Operation)
	}
	if obs.Destination.Kind != "external" || obs.Destination.Domain != "github.com" {
		t.Errorf("destination = %+v", obs.Destination)
	}
	if obs.Destination.Path != "https://github.com/acme/app.git" {
		t.Errorf("the recorded remote kept its credentials: %q", obs.Destination.Path)
	}
}

func TestAnEmptyCodePushIsNotAnObservation(t *testing.T) {
	d := &stubDecider{result: browser.Result{Verdict: policy.Block, Applied: true}}
	resp := newServer(d).Handle(context.Background(), browser.Request{ID: 4, Kind: browser.KindCodePush, RemoteURL: "git@github.com:a/b.git"})
	if !resp.Allow || d.count() != 0 {
		t.Errorf("an empty push was evaluated or refused: %+v", resp)
	}
}

func TestRemoteHost(t *testing.T) {
	for remote, want := range map[string]string{
		"https://github.com/acme/app.git":         "github.com",
		"https://user:tok@git.bank.example/x.git": "git.bank.example",
		"ssh://git@gitlab.example:2222/team/x":    "gitlab.example",
		"git://git.kernel.org/pub/x.git":          "git.kernel.org",
		"git@github.com:acme/app.git":             "github.com",
		"bitbucket.org:team/x.git":                "bitbucket.org",
		"/srv/git/x.git":                          "",
		"../sibling":                              "",
		`C:\repos\x`:                              "",
		"C:/repos/x":                              "",
		"file:///srv/git/x.git":                   "",
		"./a:b":                                   "",
		"":                                        "",
	} {
		if got := browser.RemoteHost(remote); got != want {
			t.Errorf("RemoteHost(%q) = %q, want %q", remote, got, want)
		}
	}
}

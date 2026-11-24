package browser

import (
	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// WebmailHosts are the pages whose attachments and sent messages are the
// email channel rather than a browser upload: Gmail and Outlook on the web,
// work and personal. Matched exactly against the host of the tab the
// extension is running in, which the extension's service worker takes from
// the browser itself (sender.url), not from the page.
var WebmailHosts = map[string]bool{
	"mail.google.com":         true,
	"outlook.office.com":      true,
	"outlook.office365.com":   true,
	"outlook.cloud.microsoft": true,
	"outlook.live.com":        true,
}

// mailChannel decides the channel and operation of a KindMailAttach or
// KindMailSend request.
//
// The email channel only from a webmail page. Anything else is read as what
// the extension would have called it without mail.js -- an attachment is an
// upload, a sent body a paste -- so a page that names a mail kind elsewhere
// changes nothing about how its traffic is judged. The protocol stays
// additive: no message moves an operation off the channel a policy was
// written for.
func mailChannel(req Request) (channel, op string) {
	onWebmail := WebmailHosts[hostOf(req.PageURL)]
	switch {
	case req.Kind == KindMailAttach && onWebmail:
		return collector.ChannelEmail, collector.OpAttach
	case req.Kind == KindMailSend && onWebmail:
		return collector.ChannelEmail, collector.OpSend
	case req.Kind == KindMailAttach:
		return collector.ChannelBrowserUpload, collector.OpUpload
	default:
		return collector.ChannelBrowserUpload, collector.OpPasteOut
	}
}

// recipientsOf carries the recipient domains on the email channel only, cut
// to domains again here whatever the extension sent.
func recipientsOf(channel string, req Request) []string {
	if channel != collector.ChannelEmail {
		return nil
	}
	return policy.NormaliseRecipientDomains(req.RecipientDomains)
}

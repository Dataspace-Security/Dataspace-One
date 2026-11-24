package browser

import (
	"net/url"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
)

// codePushObservation turns a pre-push hook's request into an observation on
// the code_push channel: the outgoing diff as content, the remote's host as
// the destination.
//
// A remote with no host -- a path on this machine or a mounted share -- is
// an "internal" destination: the code has not left the machine through git.
// Anything with a host is "external"; whether that host is the
// organisation's own Git server is what a destination.domains rule says.
func codePushObservation(req Request, content []byte, now time.Time) (collector.Observation, bool) {
	if len(content) == 0 {
		return collector.Observation{}, false
	}
	host := RemoteHost(req.RemoteURL)
	kind := "external"
	if host == "" {
		kind = "internal"
	}
	return collector.Observation{
		Channel:    collector.ChannelCodePush,
		Operation:  collector.OpPush,
		OccurredAt: now.UTC(),
		Actor:      collector.Actor{Process: "git"},
		Object: collector.Object{
			// What was pushed, in the words of the hook: "refs/heads/main".
			// Never a path on disk.
			Path: clip(req.FileName, 512),
			Size: int64(len(content)),
		},
		Destination: collector.Destination{
			Kind:   kind,
			Domain: host,
			Path:   redactRemote(req.RemoteURL),
		},
		Inline: content,
	}, true
}

// RemoteHost is the host a git remote URL points at, lower-cased, or "" for
// a local path. It reads the three forms git accepts: a URL
// (https://host/x.git, ssh://user@host:22/x.git, git://host/x), scp-style
// (user@host:path/x.git, host:x.git), and a local path (/srv/x.git,
// ../x, C:\repos\x, file:///srv/x).
func RemoteHost(remote string) string {
	r := strings.TrimSpace(remote)
	if r == "" {
		return ""
	}
	if i := strings.Index(r, "://"); i > 0 {
		u, err := url.Parse(r)
		if err != nil || strings.EqualFold(u.Scheme, "file") {
			return ""
		}
		return strings.ToLower(u.Hostname())
	}
	// A Windows drive path ("C:\x" or "C:/x") looks scp-style to a naive
	// reader; git itself treats a single letter before the colon as a drive.
	if len(r) >= 2 && r[1] == ':' && isLetter(r[0]) {
		return ""
	}
	colon := strings.IndexByte(r, ':')
	slash := strings.IndexAny(r, `/\`)
	if colon <= 0 || (slash >= 0 && slash < colon) {
		// No colon, or a slash before it: a path.
		return ""
	}
	host := r[:colon]
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		host = host[at+1:]
	}
	return strings.ToLower(host)
}

// redactRemote drops any credentials a remote URL carries
// (https://user:token@host/x.git) before it is recorded anywhere.
func redactRemote(remote string) string {
	r := strings.TrimSpace(remote)
	if i := strings.Index(r, "://"); i > 0 {
		if u, err := url.Parse(r); err == nil {
			u.User = nil
			u.Host = strings.ToLower(u.Host)
			u.RawQuery, u.Fragment = "", ""
			return clip(u.String(), 512)
		}
		return ""
	}
	if at := strings.IndexByte(r, '@'); at >= 0 {
		if colon := strings.IndexByte(r, ':'); colon > at {
			// scp-style: the user part is a login name, not a secret, but
			// there is no reason to keep it.
			r = r[at+1:]
		}
	}
	return clip(r, 512)
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// whatIs names what a request was, for a message the policy author did not
// write.
func whatIs(kind string) string {
	switch kind {
	case KindCodePush:
		return "This push"
	case KindMailSend:
		return "This message"
	case KindMailAttach:
		return "This attachment"
	}
	return "This upload"
}

package githook

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent/browser"
)

// The pre-push check, run by the hook as `dssone-browser-host git-pre-push
// <remote-name> <remote-url>` with git's ref lines on standard input.
//
// Exit status is the whole interface: 0 lets the push go, 1 refuses it.
// Every failure -- no agent, a git command that fails, an answer that does
// not parse -- is 0. The person sees why on standard error.

// MaxDiffBytes is how much of the outgoing diff is sent: the browser
// channel's own content limit. A larger push is checked on its first part
// and says so.
const MaxDiffBytes = browser.MaxContentBytes

// ReasonEnv is where a person who is asked for a business reason and has no
// terminal to type it into (a GUI client, an IDE) puts it, then pushes again.
const ReasonEnv = "DSSONE_PUSH_REASON"

const zeroSHA = "0000000000000000000000000000000000000000"

// RefUpdate is one line git gives pre-push.
type RefUpdate struct {
	LocalRef, LocalSHA, RemoteRef, RemoteSHA string
}

// ParseRefUpdates reads pre-push's standard input.
func ParseRefUpdates(r io.Reader) []RefUpdate {
	var out []RefUpdate
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 4 {
			continue
		}
		out = append(out, RefUpdate{f[0], f[1], f[2], f[3]})
	}
	return out
}

// Git runs one git command in the repository being pushed from.
type Git func(args ...string) (string, error)

// SystemGit is the git on PATH, in the current directory (git runs hooks at
// the top of the work tree).
func SystemGit(args ...string) (string, error) {
	out, err := exec.Command("git", args...).Output() // #nosec G204 -- git with arguments the hook builds from git's own input
	return string(out), err
}

// OutgoingDiff is the added lines of every commit the push would publish,
// with each file's header, capped at MaxDiffBytes. Removed lines are left
// out: deleting a secret is not leaking one.
func OutgoingDiff(git Git, remoteName string, updates []RefUpdate) (text string, truncated bool, refs []string) {
	var b strings.Builder
	for _, u := range updates {
		if u.LocalSHA == "" || isZero(u.LocalSHA) {
			continue // a delete publishes nothing
		}
		refs = append(refs, u.RemoteRef)
		args := []string{"log", "-p", "--no-color", "--no-ext-diff", "--no-textconv", "--format=commit %H"}
		if !isZero(u.RemoteSHA) && objectExists(git, u.RemoteSHA) {
			args = append(args, u.RemoteSHA+".."+u.LocalSHA)
		} else if remoteName != "" && !strings.Contains(remoteName, "/") && !strings.Contains(remoteName, ":") {
			// A new branch, or one the remote has but this clone does not:
			// what is not already on the remote's tracking refs.
			args = append(args, u.LocalSHA, "--not", "--remotes="+remoteName)
		} else {
			args = append(args, u.LocalSHA, "--not", "--remotes")
		}
		out, err := git(args...)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			keep := strings.HasPrefix(line, "diff --git ") || strings.HasPrefix(line, "commit ") ||
				(strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++ "))
			if !keep {
				continue
			}
			if b.Len()+len(line)+1 > MaxDiffBytes {
				return b.String(), true, refs
			}
			b.WriteString(strings.TrimPrefix(line, "+"))
			b.WriteByte('\n')
		}
	}
	return b.String(), false, refs
}

func objectExists(git Git, sha string) bool {
	_, err := git("cat-file", "-e", sha+"^{commit}")
	return err == nil
}

func isZero(sha string) bool { return strings.Trim(sha, "0") == "" }

// Ask sends one request to the agent and returns its answer.
type Ask func(browser.Request) (browser.Response, error)

// PrePush is the whole check. reason is how a justify prompt gets its
// answer: the environment, then a terminal; "" when neither has one.
func PrePush(remoteName, remoteURL string, stdin io.Reader, stderr io.Writer, git Git, ask Ask, reason func(prompt string) string) int {
	updates := ParseRefUpdates(stdin)
	diff, truncated, refs := OutgoingDiff(git, remoteName, updates)
	if strings.TrimSpace(diff) == "" {
		return 0
	}

	req := browser.Request{
		ID:        requestID(),
		Kind:      browser.KindCodePush,
		RemoteURL: remoteURL,
		FileName:  strings.Join(refs, ", "),
		Content:   base64.StdEncoding.EncodeToString([]byte(diff)),
		Truncated: truncated,
	}
	resp, err := ask(req)
	if err != nil {
		// No agent, or it did not answer: the push goes ahead.
		return 0
	}

	switch {
	case resp.Reason == browser.ReasonJustify:
		say(stderr, resp, "Your organisation requires a business reason before this code is pushed.")
		why := ""
		if reason != nil {
			why = strings.TrimSpace(reason("Business reason for this push: "))
		}
		if len(why) < 8 {
			fmt.Fprintf(stderr, "DSS ONE: push not sent. Give a reason (at least 8 characters) and push again, "+
				"for example:\n  %s=\"Releasing the fix the client asked for\" git push\n", ReasonEnv)
			return 1
		}
		follow, err := ask(browser.Request{ID: req.ID, Kind: browser.KindCodePush, Justification: why})
		if err != nil {
			return 0
		}
		if !follow.Allow {
			say(stderr, follow, "The push was not allowed.")
			return 1
		}
		fmt.Fprintln(stderr, "DSS ONE: reason recorded; pushing.")
		return 0
	case !resp.Allow:
		say(stderr, resp, "This push contains data your organisation does not permit to leave this way.")
		return 1
	case resp.Reason == browser.ReasonWarn:
		say(stderr, resp, "This push contains sensitive data. Your organisation permits it and has recorded it.")
	}
	return 0
}

// say prints the agent's answer the way the browser's panel shows it: the
// message, the policy, the kinds of data, and what to do instead.
func say(w io.Writer, resp browser.Response, fallback string) {
	msg := resp.Message
	if strings.TrimSpace(msg) == "" {
		msg = fallback
	}
	fmt.Fprintf(w, "DSS ONE: %s\n", msg)
	if resp.PolicyName != "" {
		fmt.Fprintf(w, "  Policy: %s\n", resp.PolicyName)
	}
	if len(resp.DataTypes) > 0 {
		fmt.Fprintf(w, "  Found: %s\n", strings.Join(resp.DataTypes, ", "))
	}
	if resp.Instead != "" {
		fmt.Fprintf(w, "  Instead: %s\n", resp.Instead)
	}
}

// requestID is random: the agent keys a held justify prompt on it, and the
// extension's own ids count up from 1.
func requestID() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return binary.LittleEndian.Uint64(b[:]) >> 1
}

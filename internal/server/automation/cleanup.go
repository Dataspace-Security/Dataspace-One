package automation

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Clean-up tasks: a file discovery found, turned into a request to the
// person it belongs to.
//
// # Whose file it is
//
// The account name in the file's home directory when there is one
// (C:\Users\priya\..., /home/priya/...): that is the owner of the file far
// more surely than whoever used the machine last. Otherwise the user the
// device's own events most often name. Either is then matched to a console
// account the way the triage escalation matches an incident's user
// (store.AccountForUserRef): an address to an address, a logon name to
// exactly one address's local part, and anything ambiguous to nobody.
//
// # The owner's link
//
// The owner usually has no console account, so the email carries a link
// that needs none: the tenant, the task and an expiry, signed with a key
// that is the tenant's own (random, sealed at rest under the deployment
// key) and mixed with the task's nonce, which is replaced every time a link
// is sent -- so only the newest link works. The token travels in the URL
// fragment, which a browser never sends to a server, so it does not land in
// an access log or a Referer header; the page posts it back in a body.

// LinkTTL is how long an owner's link works.
const LinkTTL = 14 * 24 * time.Hour

const linkVersion = "v1"

// ErrBadLink is a link that is malformed, forged, superseded or expired.
// One error for all four: the person holding it can do nothing different
// about any of them, and telling them apart helps only someone guessing.
var ErrBadLink = errors.New("this link is not valid; it may have expired or been replaced by a newer one")

func (s *Service) linkKey(ctx context.Context, tenantID uuid.UUID) ([]byte, error) {
	if s.sealer == nil {
		return nil, errors.New("clean-up links need a key encryption key; none is configured")
	}
	sealed, err := s.db.CleanupLinkKey(ctx, tenantID, func() ([]byte, error) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		return s.sealer.Seal(ctx, key)
	})
	if err != nil {
		return nil, err
	}
	key, err := s.sealer.Open(ctx, sealed)
	if err != nil {
		return nil, fmt.Errorf("open the clean-up link key: %w", err)
	}
	return key, nil
}

func linkMAC(key []byte, payload, nonce []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("dssone:cleanup-link:" + linkVersion + ":"))
	m.Write(payload)
	m.Write(nonce)
	return m.Sum(nil)
}

// SignLink makes the owner's token for a task as it stands (its current
// nonce), valid until expires.
func (s *Service) SignLink(ctx context.Context, t store.CleanupTask, expires time.Time) (string, error) {
	key, err := s.linkKey(ctx, t.TenantID)
	if err != nil {
		return "", err
	}
	payload := make([]byte, 40)
	copy(payload[0:16], t.TenantID[:])
	copy(payload[16:32], t.ID[:])
	binary.BigEndian.PutUint64(payload[32:], uint64(expires.Unix()))
	enc := base64.RawURLEncoding
	return linkVersion + "." + enc.EncodeToString(payload) + "." + enc.EncodeToString(linkMAC(key, payload, t.LinkNonce)), nil
}

// VerifyLink reads an owner's token and returns its task.
func (s *Service) VerifyLink(ctx context.Context, token string) (store.CleanupTask, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] != linkVersion {
		return store.CleanupTask{}, ErrBadLink
	}
	enc := base64.RawURLEncoding
	payload, err1 := enc.DecodeString(parts[1])
	mac, err2 := enc.DecodeString(parts[2])
	if err1 != nil || err2 != nil || len(payload) != 40 || len(mac) != sha256.Size {
		return store.CleanupTask{}, ErrBadLink
	}
	tenantID, _ := uuid.FromBytes(payload[0:16])
	taskID, _ := uuid.FromBytes(payload[16:32])
	expires := time.Unix(int64(binary.BigEndian.Uint64(payload[32:])), 0)
	if tenantID == uuid.Nil || s.now().After(expires) {
		return store.CleanupTask{}, ErrBadLink
	}
	task, err := s.db.GetCleanupTask(ctx, tenantID, taskID)
	if err != nil {
		return store.CleanupTask{}, ErrBadLink
	}
	key, err := s.linkKey(ctx, tenantID)
	if err != nil {
		return store.CleanupTask{}, err
	}
	if !hmac.Equal(mac, linkMAC(key, payload, task.LinkNonce)) {
		return store.CleanupTask{}, ErrBadLink
	}
	return task, nil
}

// profileDir finds the account in a home-directory path.
var profileDir = regexp.MustCompile(`(?i)(?:^|[\\/])(?:users|home)[\\/]([^\\/]+)[\\/]`)

// sharedProfiles are home directories that belong to nobody in particular.
var sharedProfiles = map[string]bool{"public": true, "default": true, "all users": true, "default user": true, "shared": true}

// OwnerRefFor is who a file belongs to, as a user reference: the home
// directory's account, or the device's most frequent user.
func (s *Service) OwnerRefFor(ctx context.Context, tenantID uuid.UUID, f store.Finding) (string, error) {
	if m := profileDir.FindStringSubmatch(f.Path); m != nil && !sharedProfiles[strings.ToLower(m[1])] {
		return m[1], nil
	}
	return s.db.DeviceUserRef(ctx, tenantID, f.DeviceID)
}

// actionText is the suggested action as the owner reads it.
func actionText(a string) string {
	switch a {
	case store.CleanupDelete:
		return "Delete it, if you no longer need it."
	case store.CleanupMove:
		return "Move it to the approved store your security team uses for this kind of data, and delete the local copy."
	case store.CleanupEncrypt:
		return "Encrypt it (for example with your organisation's approved encryption tool or a password-protected archive)."
	}
	return a
}

// CleanupEmail is the owner's email. It names the file and the kinds of
// data found in it -- the owner's own file, which they can open -- and
// never anything found in it.
func CleanupEmail(t store.CleanupTask, link string, expires time.Time) (subject, body string) {
	host := t.Hostname
	if host == "" {
		host = "one of your devices"
	}
	subject = "Action needed: a file on " + host + " holds sensitive data"
	kinds := "sensitive data"
	if len(t.DataTypes) > 0 {
		kinds = strings.Join(t.DataTypes, ", ")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "A data-protection scan found sensitive data in a file on a device you use.\n\n")
	fmt.Fprintf(&b, "Device: %s\n", host)
	fmt.Fprintf(&b, "File: %s\n", t.Path)
	fmt.Fprintf(&b, "What it holds: %s (the kinds of data only; nothing from the file is in this email)\n", kinds)
	fmt.Fprintf(&b, "What to do: %s\n\n", actionText(t.Action))
	if link != "" {
		fmt.Fprintf(&b, "When you have dealt with it, confirm here. No sign-in is needed, and the link works until %s:\n%s\n\n",
			expires.UTC().Format("2 January 2006"), link)
	}
	b.WriteString("If the file is needed where it is, tell your security team rather than ignoring this message.\n\n")
	b.WriteString("This is an automated notice from DSS ONE. DSS ONE records policy events, not people.")
	return subject, b.String()
}

// SendCleanupLink emails a task's owner a fresh link, retiring any earlier
// one. The outcome is recorded on the task either way.
func (s *Service) SendCleanupLink(ctx context.Context, t store.CleanupTask) (store.CleanupTask, error) {
	fail := func(reason string) (store.CleanupTask, error) {
		_ = s.db.RecordCleanupNotified(ctx, t.TenantID, t.ID, reason)
		t.NotifyError = reason
		return t, errors.New(reason)
	}
	if t.Status != store.CleanupOpen {
		return t, errors.New("the task is no longer open")
	}
	if t.OwnerEmail == "" {
		return fail("No account matches this file's owner, so there is nobody to email.")
	}
	if s.mail == nil {
		return fail("Email is not configured on this server.")
	}
	if s.baseURL == "" {
		return fail("The console's public address is not set, so the email could not carry a link.")
	}
	fresh, err := s.db.RotateCleanupLinkNonce(ctx, t.TenantID, t.ID)
	if err != nil {
		return t, err
	}
	expires := s.now().Add(LinkTTL)
	token, err := s.SignLink(ctx, fresh, expires)
	if err != nil {
		return fail(err.Error())
	}
	subject, body := CleanupEmail(fresh, s.baseURL+"/cleanup#"+token, expires)
	if err := s.mail.Send(ctx, fresh.OwnerEmail, subject, body); err != nil {
		return fail("The email could not be sent: " + err.Error())
	}
	if err := s.db.RecordCleanupNotified(ctx, t.TenantID, t.ID, ""); err != nil {
		return fresh, err
	}
	now := s.now()
	fresh.NotifiedAt, fresh.NotifyError = &now, ""
	return fresh, nil
}

// CreateCleanupTask opens a task for a finding, matches its owner and, when
// asked and possible, emails them. created is false for a file that
// already had an open task (returned as it stands).
func (s *Service) CreateCleanupTask(ctx context.Context, tenantID uuid.UUID, f store.Finding, action string, by *uuid.UUID, notifyOwner bool) (store.CleanupTask, bool, error) {
	ref, err := s.OwnerRefFor(ctx, tenantID, f)
	if err != nil {
		return store.CleanupTask{}, false, err
	}
	email := ""
	if ref != "" {
		if acct, err := s.db.AccountForUserRef(ctx, tenantID, ref); err == nil {
			email = acct.SubjectEmail
		} else if !errors.Is(err, store.ErrSubjectUnknown) {
			return store.CleanupTask{}, false, err
		}
	}
	t, created, err := s.db.CreateCleanupTask(ctx, tenantID, f, action, ref, email, by)
	if err != nil || !created {
		return t, created, err
	}
	if notifyOwner {
		// A send failure is on the task for the console to show; the task
		// itself was made.
		if sent, err := s.SendCleanupLink(ctx, t); err == nil {
			t = sent
		} else {
			t.NotifyError = err.Error()
		}
	}
	return t, true, nil
}

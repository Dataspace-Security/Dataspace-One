package siem_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/siem"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func event(path string) store.Event {
	incident := uuid.New()
	return store.Event{
		ID:         uuid.New(),
		EventID:    "01a08f00-0000-7000-8000-000000000001",
		DeviceID:   uuid.New(),
		IncidentID: &incident,
		OccurredAt: time.Date(2026, 3, 14, 9, 12, 0, 0, time.UTC),
		Channel:    "usb",
		Operation:  "file_copy",
		ActorUser:  `BANK\priya`,
		ObjectPath: path,
		Label:      "RESTRICTED",
		Matches:    json.RawMessage(`{"aadhaar":{"count":412,"confidence":0.95},"pan":{"count":3,"confidence":0.5}}`),
		Verdict:    "block",
		Enforced:   true,
		RiskScore:  88,
	}
}

// --- CEF formatting -------------------------------------------------------

// TestPipesInAPathDoNotShiftTheHeader. CEF's header is pipe-delimited and a file
// name can contain a pipe. Unescaped, every subsequent header field shifts by
// one and the receiver reads the severity out of the wrong position -- which
// looks like working output right up until someone trusts it.
func TestPipesInAPathDoNotShiftTheHeader(t *testing.T) {
	line := siem.FormatCEF(`host|name`, event(`C:\a|b.csv`))

	fields, rest := splitCEFHeader(t, line)

	// Vendor, product, device host, signature, name, severity -- in that order,
	// each where a receiver expects it. A pipe that shifted the header would
	// land the severity in the name field and still look like valid output.
	if fields[1] != "Dataspace" || fields[2] != "DLP" {
		t.Errorf("vendor/product = %q/%q", fields[1], fields[2])
	}
	if fields[3] != `host\|name` {
		t.Errorf("device host = %q, want the pipe escaped in place", fields[3])
	}
	if fields[4] != "dlp:usb:block" {
		t.Errorf("signature = %q", fields[4])
	}
	if fields[6] != "10" {
		t.Errorf("severity = %q, want 10 — the header shifted", fields[6])
	}
	if !strings.HasPrefix(rest, "rt=") {
		t.Errorf("extensions start with %q, want the first key", firstWord(rest))
	}
}

// splitCEFHeader returns the seven header fields and the extension string.
//
// A pipe inside an extension value is legal CEF and is not escaped -- the
// header is already consumed by the time a parser reaches it -- so this splits
// on the first seven unescaped pipes and stops, exactly as a receiver does.
func splitCEFHeader(t *testing.T, line string) ([7]string, string) {
	t.Helper()

	var fields [7]string
	field, start := 0, 0
	for i := 0; i < len(line); i++ {
		if line[i] != '|' || (i > 0 && line[i-1] == '\\') {
			continue
		}
		fields[field] = line[start:i]
		field++
		start = i + 1
		if field == 7 {
			return fields, line[start:]
		}
	}
	t.Fatalf("found only %d header fields in:\n%s", field, line)
	return fields, ""
}

func firstWord(s string) string {
	if i := strings.IndexByte(s, ' '); i >= 0 {
		return s[:i]
	}
	return s
}

// TestEqualsInAValueDoesNotStartANewKey. An unescaped `=` in an extension value
// is read as the start of the next key, so a path containing one silently
// swallows the rest of the line.
func TestEqualsInAValueDoesNotStartANewKey(t *testing.T) {
	line := siem.FormatCEF("host", event(`C:\reports\q3=final.csv`))

	if !strings.Contains(line, `q3\=final.csv`) {
		t.Fatalf("the equals sign was not escaped:\n%s", line)
	}
	// The fields after fname must still be present and parseable.
	for _, key := range []string{"dsLabel=", "dsRiskScore=", "dsChannel="} {
		if !strings.Contains(line, key) {
			t.Errorf("%s is missing; the line was truncated by the unescaped value:\n%s", key, line)
		}
	}
}

func TestNewlinesNeverBreakTheFrame(t *testing.T) {
	line := siem.FormatCEF("host", event("C:\\a\nb\r.csv"))
	if strings.ContainsAny(line, "\n\r") {
		t.Errorf("a raw newline survived into the CEF line:\n%q", line)
	}
	if !strings.Contains(line, `\n`) {
		t.Errorf("the newline was dropped rather than escaped:\n%s", line)
	}
}

func TestSeverityTracksRisk(t *testing.T) {
	for _, tc := range []struct{ score, want int }{
		{0, 1}, {10, 3}, {30, 3}, {31, 5}, {60, 5}, {61, 8}, {80, 8}, {81, 10}, {90, 10},
	} {
		if got := siem.Severity(tc.score); got != tc.want {
			t.Errorf("Severity(%d) = %d, want %d", tc.score, got, tc.want)
		}
	}
}

// TestDetectorsAreCountsNotValues. The same rule as everywhere else: what was
// found and how much of it, never what it was.
func TestDetectorsAreCountsNotValues(t *testing.T) {
	line := siem.FormatCEF("host", event(`C:\customers.csv`))

	if !strings.Contains(line, "dsDetectors=aadhaar\\=412 pan\\=3") {
		t.Errorf("detector counts are missing or wrongly escaped:\n%s", line)
	}
	// Nothing that looks like an identifier.
	for _, leak := range []string{"XXXX", "redacted", "evidence"} {
		if strings.Contains(strings.ToLower(line), strings.ToLower(leak)) {
			t.Errorf("the CEF line mentions %q:\n%s", leak, line)
		}
	}
}

// TestPrintStampIsChannelScoped: dsPrintStamped is only on print events, and
// false means the page was not stamped — never invent true from job observation.
func TestPrintStampIsChannelScoped(t *testing.T) {
	usb := event(`C:\customers.csv`)
	if line := siem.FormatCEF("host", usb); strings.Contains(line, "dsPrintStamped=") {
		t.Errorf("USB CEF must not carry dsPrintStamped:\n%s", line)
	}
	printEv := event("Quarterly.pdf")
	printEv.Channel = "print"
	printEv.Operation = "print"
	printEv.PrintStamped = false
	line := siem.FormatCEF("host", printEv)
	if !strings.Contains(line, "dsPrintStamped=false") {
		t.Errorf("unstamped print missing dsPrintStamped=false:\n%s", line)
	}
	printEv.PrintStamped = true
	line = siem.FormatCEF("host", printEv)
	if !strings.Contains(line, "dsPrintStamped=true") {
		t.Errorf("stamped print missing dsPrintStamped=true:\n%s", line)
	}
}

// TestAnUnverifiedMailboxNeverShowsAsTheUser: an Outlook add-in event that
// only names a claimed mailbox has no user at all, and the feed must not fold
// the claimed address into suser where a SOC would read it as who sent the
// message. It travels as its own key instead.
func TestAnUnverifiedMailboxNeverShowsAsTheUser(t *testing.T) {
	e := event(`C:\customers.csv`)
	e.ActorUser = "" // an add-in event: the claimed mailbox was moved off the user
	e.UnverifiedMailbox = "josef.k@example.com"

	line := siem.FormatCEF("host", e)

	if strings.Contains(line, "suser=") {
		t.Errorf("the claimed mailbox leaked into the user field:\n%s", line)
	}
	if !strings.Contains(line, `dsUnverifiedMailbox=josef.k@example.com`) {
		t.Errorf("the claimed mailbox is missing its own key:\n%s", line)
	}
}

// TestTheUnverifiedMailboxKeyIsAbsentWhenThereIsNone: nothing is claimed on an
// ordinary event, and an empty key would be the feed asserting a claim there
// is not.
func TestTheUnverifiedMailboxKeyIsAbsentWhenThereIsNone(t *testing.T) {
	line := siem.FormatCEF("host", event(`C:\customers.csv`))
	if strings.Contains(line, "dsUnverifiedMailbox") {
		t.Errorf("the key is present on an event with no claim:\n%s", line)
	}
}

// TestTheSameEventRendersIdentically. A SIEM deduplicates a retried delivery by
// comparing lines; map iteration order leaking into the output would defeat it.
func TestTheSameEventRendersIdentically(t *testing.T) {
	e := event(`C:\customers.csv`)
	first := siem.FormatCEF("host", e)
	for i := 0; i < 50; i++ {
		if got := siem.FormatCEF("host", e); got != first {
			t.Fatalf("rendering is not deterministic:\n %s\n %s", first, got)
		}
	}
}

// --- The SSRF guard -------------------------------------------------------

// TestTheMetadataServiceIsNeverReachable, under either policy. It is a
// cloud-credential oracle wherever it appears.
func TestTheMetadataServiceIsNeverReachable(t *testing.T) {
	for _, reach := range []siem.Reach{siem.ReachPublic, siem.ReachPrivate} {
		for _, addr := range []string{"169.254.169.254", "fe80::1", "0.0.0.0", "224.0.0.1"} {
			ip := netip.MustParseAddr(addr)
			if err := reach.Blocked(ip); err == nil {
				t.Errorf("reach %d allows %s", reach, addr)
			}
		}
	}
}

// TestPrivateAddressesFollowTheDeployment. A tenant's SOC is on a private
// network in the customer-hosted edition and is our own infrastructure in the
// multi-tenant one.
func TestPrivateAddressesFollowTheDeployment(t *testing.T) {
	private := []string{"10.0.0.5", "192.168.1.20", "172.16.4.4", "fd00::1"}

	for _, addr := range private {
		ip := netip.MustParseAddr(addr)
		if err := siem.ReachPublic.Blocked(ip); err == nil {
			t.Errorf("the multi-tenant policy allows %s", addr)
		}
		if err := siem.ReachPrivate.Blocked(ip); err != nil {
			t.Errorf("the customer-hosted policy refuses %s: %v", addr, err)
		}
	}

	// A public address is fine under both.
	for _, reach := range []siem.Reach{siem.ReachPublic, siem.ReachPrivate} {
		if err := reach.Blocked(netip.MustParseAddr("93.184.216.34")); err != nil {
			t.Errorf("reach %d refuses a public address: %v", reach, err)
		}
	}
}

// TestIPv4MappedAddressesAreUnwrapped. `::ffff:10.0.0.1` is not private by the
// IPv6 rules and is entirely private once unwrapped -- the classic way past a
// guard that checks the wrong form.
func TestIPv4MappedAddressesAreUnwrapped(t *testing.T) {
	if err := siem.ReachPublic.Blocked(netip.MustParseAddr("::ffff:10.0.0.1")); err == nil {
		t.Error("an IPv4-mapped private address was allowed")
	}
	if err := siem.ReachPublic.Blocked(netip.MustParseAddr("::ffff:169.254.169.254")); err == nil {
		t.Error("an IPv4-mapped metadata address was allowed")
	}
}

func TestReservedRangesAreBlocked(t *testing.T) {
	for _, addr := range []string{"100.64.0.1", "192.0.0.1", "240.0.0.1", "224.0.0.1"} {
		if err := siem.ReachPublic.Blocked(netip.MustParseAddr(addr)); err == nil {
			t.Errorf("%s was allowed", addr)
		}
	}
}

// TestTheGuardRunsAtConnectTime is the property that makes it more than
// decoration.
//
// Checking the resolved address before dialling is a DNS rebinding hole: the
// name resolves publicly for the check and to loopback a millisecond later for
// the connection. The check lives in the dialer's Control hook, on the address
// actually being connected to.
func TestTheGuardRunsAtConnectTime(t *testing.T) {
	// A TLS server on loopback, dialled by its literal address: whatever a name
	// would have resolved to, this is what the socket connects to. TLS so the
	// https requirement is satisfied and the only thing left to fail is the
	// address check itself.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink, err := siem.NewSink(siem.Destination{
		Kind: siem.KindWebhook, URL: srv.URL, Reach: siem.ReachPublic,
	})
	if err != nil {
		t.Fatal(err)
	}
	// httptest listens on loopback, which the multi-tenant policy refuses -- and
	// refuses at the socket, not by inspecting the URL first.
	err = sink.Send(context.Background(), "host", []store.Event{event(`C:\a.csv`)})
	if err == nil {
		t.Fatal("a delivery to loopback succeeded")
	}
	if !strings.Contains(err.Error(), "loopback") {
		t.Errorf("err = %v, want it to name the reason", err)
	}
}

func TestPlaintextWebhooksAreRefusedOnTheHostedService(t *testing.T) {
	_, err := siem.NewSink(siem.Destination{
		Kind: siem.KindWebhook, URL: "http://soc.bank.example/ingest", Reach: siem.ReachPublic,
	})
	if err == nil {
		t.Error("a plaintext webhook was accepted on the multi-tenant policy")
	}

	// Inside a customer's own network it is their call.
	if _, err := siem.NewSink(siem.Destination{
		Kind: siem.KindWebhook, URL: "http://soc.internal/ingest", Reach: siem.ReachPrivate,
	}); err != nil {
		t.Errorf("a plaintext webhook was refused on the customer-hosted policy: %v", err)
	}
}

// --- Webhook delivery -----------------------------------------------------

func TestWebhookDeliveryIsSigned(t *testing.T) {
	secret := []byte("a-shared-secret")

	type received struct {
		body      []byte
		signature string
		timestamp string
	}
	got := make(chan received, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- received{
			body:      body,
			signature: r.Header.Get("X-Dataspace-Signature"),
			timestamp: r.Header.Get("X-Dataspace-Timestamp"),
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	// The test server is on loopback, so this needs a reach that permits it;
	// the guard has its own test above.
	sink := webhookTo(t, srv.URL, secret)
	if err := sink.Send(context.Background(), "edge-01", []store.Event{event(`C:\a.csv`)}); err != nil {
		t.Fatalf("send: %v", err)
	}

	r := <-got
	if r.timestamp == "" || r.signature == "" {
		t.Fatal("the delivery carried no signature")
	}

	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(r.timestamp))
	mac.Write([]byte{'.'})
	mac.Write(r.body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if r.signature != want {
		t.Errorf("signature = %s, want %s", r.signature, want)
	}

	// The timestamp is inside the signed material, so a captured delivery
	// cannot be replayed with a fresh one.
	tampered := hmac.New(sha256.New, secret)
	tampered.Write([]byte("9999999999"))
	tampered.Write([]byte{'.'})
	tampered.Write(r.body)
	if r.signature == "sha256="+hex.EncodeToString(tampered.Sum(nil)) {
		t.Error("the signature does not cover the timestamp")
	}
}

func TestWebhookCarriesNoEvidence(t *testing.T) {
	got := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink := webhookTo(t, srv.URL, nil)
	if err := sink.Send(context.Background(), "edge-01", []store.Event{event(`C:\a.csv`)}); err != nil {
		t.Fatal(err)
	}

	body := strings.ToLower(string(<-got))
	if strings.Contains(body, "evidence") {
		t.Errorf("the webhook payload mentions evidence:\n%s", body)
	}
}

// TestAFailingReceiverIsAnError, not a silent success. A SIEM feed that drops
// events when the far end answers 500 is worse than no feed, because the SOC
// believes it has coverage.
func TestAFailingReceiverIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	sink := webhookTo(t, srv.URL, nil)
	if err := sink.Send(context.Background(), "edge-01", []store.Event{event(`C:\a.csv`)}); err == nil {
		t.Error("a 500 from the receiver was treated as success")
	}
}

// TestRedirectsAreNotFollowed. A redirect is a second URL the tenant never
// configured and the guard would have to re-check.
func TestRedirectsAreNotFollowed(t *testing.T) {
	var reached bool
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusOK)
	}))
	defer final.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	sink := webhookTo(t, redirector.URL, nil)
	err := sink.Send(context.Background(), "edge-01", []store.Event{event(`C:\a.csv`)})
	if reached {
		t.Error("the redirect was followed to a URL the tenant did not configure")
	}
	if err == nil {
		t.Error("the redirect was reported as a successful delivery")
	}
}

// TestMinRiskFiltersTheFeed. A SOC that receives every allowed file read stops
// reading the feed, and then the alerts that matter go with it.
func TestMinRiskFiltersTheFeed(t *testing.T) {
	low := event(`C:\a.csv`)
	low.RiskScore = 10
	high := event(`C:\b.csv`)
	high.RiskScore = 90

	d := siem.Destination{MinRisk: 70}
	got := d.Filter([]store.Event{low, high})
	if len(got) != 1 || got[0].RiskScore != 90 {
		t.Errorf("filter kept %d events, want only the high-risk one", len(got))
	}

	// Zero means everything.
	if got := (siem.Destination{}).Filter([]store.Event{low, high}); len(got) != 2 {
		t.Errorf("an unset threshold dropped events")
	}
}

// --- Syslog framing -------------------------------------------------------

// TestSyslogUsesOctetCounting. A CEF extension value can contain an escaped
// newline; a receiver splitting on newlines would cut the message in half and
// drop the remainder as garbage.
func TestSyslogUsesOctetCounting(t *testing.T) {
	ln, addr := listen(t)
	defer ln.Close()

	lines := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf, _ := io.ReadAll(io.LimitReader(conn, 8<<10))
		lines <- string(buf)
	}()

	sink, err := siem.NewSink(siem.Destination{
		Kind: siem.KindSyslogTCP, URL: addr, Reach: siem.ReachPrivate,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Send(context.Background(), "edge-01", []store.Event{event("C:\\a\nb.csv")}); err != nil {
		t.Fatalf("send: %v", err)
	}

	frame := <-lines
	prefix, rest, ok := strings.Cut(frame, " ")
	if !ok {
		t.Fatalf("no octet count in %q", frame)
	}
	n, err := strconv.Atoi(prefix)
	if err != nil {
		t.Fatalf("octet count %q is not a number", prefix)
	}
	if n != len(rest) {
		t.Errorf("octet count says %d, message is %d bytes", n, len(rest))
	}
	if !strings.HasPrefix(rest, "<") {
		t.Errorf("the frame does not start with a syslog priority: %q", rest)
	}
	if !strings.Contains(rest, "CEF:0|Dataspace|DLP|") {
		t.Errorf("the frame does not carry a CEF message: %q", rest)
	}
}

// TestLoopbackFollowsTheDeployment, for the same reason private addresses do.
func TestLoopbackFollowsTheDeployment(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "::1"} {
		ip := netip.MustParseAddr(addr)
		if err := siem.ReachPublic.Blocked(ip); err == nil {
			t.Errorf("the multi-tenant policy allows %s", addr)
		}
		if err := siem.ReachPrivate.Blocked(ip); err != nil {
			t.Errorf("the customer-hosted policy refuses %s: %v", addr, err)
		}
	}
}

// --- Helpers --------------------------------------------------------------

// webhookTo builds a sink pointed at a test server. ReachPrivate, because
// httptest listens on loopback; the guard has its own tests above.
func webhookTo(t *testing.T, url string, secret []byte) siem.Sink {
	t.Helper()
	sink, err := siem.NewSink(siem.Destination{
		Kind: siem.KindWebhook, URL: url, Secret: secret, Reach: siem.ReachPrivate,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	return sink
}

func listen(t *testing.T) (net.Listener, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln, ln.Addr().String()
}

// --- Destination ----------------------------------------------------------
//
// A DLP feed that reports an exfiltration without naming the exit is a feed a
// SOC has to leave the console to act on. This one carried no destination at
// all until the store learned to return the columns.

func TestTheDestinationReachesTheFeed(t *testing.T) {
	e := event(`C:\customers.csv`)
	e.DestinationKind = "removable"
	e.DestinationDetail = "4C530001120207115172"
	e.DestinationVID = "0781"
	e.DestinationPID = "5583"

	line := siem.FormatCEF("host", e)

	for _, want := range []string{
		"dsDestination=removable",
		"dsDestinationDetail=4C530001120207115172",
		"dsUsbVendor=0781",
		"dsUsbProduct=5583",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("%s is missing:\n%s", want, line)
		}
	}
}

// The vendor is sent even when the device reported no serial, because for those
// devices it is the only identity the event has. Dropping it would leave the
// SOC with "a removable device".
func TestAVendorIsForwardedWithoutASerial(t *testing.T) {
	e := event(`C:\customers.csv`)
	e.DestinationKind = "removable"
	e.DestinationVID = "0781"
	e.DestinationPID = "5583"

	line := siem.FormatCEF("host", e)

	if !strings.Contains(line, "dsUsbVendor=0781") {
		t.Errorf("the vendor was dropped along with the absent serial:\n%s", line)
	}
	if strings.Contains(line, "dsDestinationDetail=") {
		t.Errorf("an empty detail was emitted as a key:\n%s", line)
	}
}

// dhost is CEF's own key for the destination host, so a SOC's existing egress
// rules match this feed with no bespoke parsing. It is keyed off the kind rather
// than sniffing the string: a serial can look like a hostname, and putting one
// into dhost would feed a USB serial to every rule that reads that field as a
// network peer.
func TestOnlyANetworkDestinationBecomesDhost(t *testing.T) {
	for kind, wantHost := range map[string]bool{
		"personal":  true,
		"external":  true,
		"removable": false,
		"share":     false,
		"printer":   false,
		"internal":  false,
	} {
		e := event(`C:\customers.csv`)
		e.DestinationKind = kind
		e.DestinationDetail = "mail.google.com"

		line := siem.FormatCEF("host", e)
		got := strings.Contains(line, "dhost=mail.google.com")
		if got != wantHost {
			t.Errorf("kind %q: dhost present = %v, want %v:\n%s", kind, got, wantHost, line)
		}
		// Either way the value still reaches the SIEM.
		if !strings.Contains(line, "dsDestinationDetail=mail.google.com") {
			t.Errorf("kind %q: the detail itself was dropped:\n%s", kind, line)
		}
	}
}

// An unknown kind is not guessed at. A destination vocabulary added later must
// not silently start populating a network field.
func TestAnUnknownKindDoesNotBecomeDhost(t *testing.T) {
	e := event(`C:\customers.csv`)
	e.DestinationKind = "bluetooth"
	e.DestinationDetail = "phone.local"

	line := siem.FormatCEF("host", e)
	if strings.Contains(line, "dhost=") {
		t.Errorf("an unrecognised kind was treated as a network peer:\n%s", line)
	}
}

// The JSON webhook carries the destination too. It marshals store.Event
// directly, so this follows from the struct tags rather than from any code in
// the sink -- which is exactly why it is worth one assertion: a field renamed
// or marked "-" would take it away silently.
func TestTheWebhookCarriesTheDestination(t *testing.T) {
	got := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	e := event(`C:\a.csv`)
	e.DestinationKind = "removable"
	e.DestinationDetail = "4C530001120207115172"
	e.DestinationVID = "0781"
	e.DestinationPID = "5583"

	sink := webhookTo(t, srv.URL, nil)
	if err := sink.Send(context.Background(), "edge-01", []store.Event{e}); err != nil {
		t.Fatal(err)
	}

	body := string(<-got)
	for _, want := range []string{
		`"destination_kind":"removable"`,
		`"destination_detail":"4C530001120207115172"`,
		`"destination_vid":"0781"`,
		`"destination_pid":"5583"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("%s is missing from the webhook payload:\n%s", want, body)
		}
	}
}

// An add-in event that only claims a mailbox reaches the webhook with the
// mailbox under its own key and no actor_user at all: folding it into the
// user is the forgery the 0129 change closed.
func TestTheWebhookCarriesTheUnverifiedMailboxBesideNoUser(t *testing.T) {
	got := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	e := event(`C:\customers.csv`)
	e.Channel = "email"
	e.ActorUser = ""
	e.UnverifiedMailbox = "josef.k@example.com"

	sink := webhookTo(t, srv.URL, nil)
	if err := sink.Send(context.Background(), "edge-01", []store.Event{e}); err != nil {
		t.Fatal(err)
	}

	body := string(<-got)
	if !strings.Contains(body, `"unverified_mailbox":"josef.k@example.com"`) {
		t.Errorf("the mailbox is missing from the webhook payload:\n%s", body)
	}
	if strings.Contains(body, `"actor_user"`) {
		t.Errorf("an empty actor_user was emitted or the mailbox folded into it:\n%s", body)
	}
}

// --- Splunk HTTP Event Collector ---------------------------------------------

// Splunk's HEC takes one JSON object per event on /services/collector/event,
// authorised by "Splunk <token>". A SOC configures a URL and a token and the
// events land with their own timestamps, host and sourcetype.
func TestSplunkHECDelivery(t *testing.T) {
	type received struct {
		path, auth string
		body       []byte
	}
	got := make(chan received, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- received{path: r.URL.Path, auth: r.Header.Get("Authorization"), body: body}
		w.Write([]byte(`{"text":"Success","code":0}`))
	}))
	defer srv.Close()

	sink, err := siem.NewSink(siem.Destination{
		Kind: siem.KindSplunkHEC, URL: srv.URL, Secret: []byte("hec-token-123"), Reach: siem.ReachPrivate,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Send(context.Background(), "edge-01", []store.Event{event(`C:\a.csv`), event(`C:\b.csv`)}); err != nil {
		t.Fatalf("send: %v", err)
	}
	r := <-got
	if r.path != "/services/collector/event" {
		t.Errorf("path = %q, want the HEC event endpoint appended to a bare URL", r.path)
	}
	if r.auth != "Splunk hec-token-123" {
		t.Errorf("Authorization = %q", r.auth)
	}
	lines := strings.Split(strings.TrimSpace(string(r.body)), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines, want one JSON object per event:\n%s", len(lines), r.body)
	}
	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("line is not JSON: %v", err)
	}
	if first["sourcetype"] != "dataspace:dlp:event" || first["host"] != "edge-01" || first["time"] == nil {
		t.Errorf("envelope = %v", first)
	}
	ev, _ := first["event"].(map[string]any)
	if ev["object_path"] != `C:\a.csv` {
		t.Errorf("event = %v", ev)
	}
	if strings.Contains(string(r.body), "evidence") {
		t.Error("the HEC payload carries evidence")
	}
}

func TestSplunkHECNeedsATokenAndReportsRefusals(t *testing.T) {
	if _, err := siem.NewSink(siem.Destination{Kind: siem.KindSplunkHEC, URL: "https://splunk.bank.example:8088", Reach: siem.ReachPublic}); err == nil {
		t.Error("a HEC destination without a token was accepted")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"text":"Invalid token","code":4}`))
	}))
	defer srv.Close()
	sink, err := siem.NewSink(siem.Destination{Kind: siem.KindSplunkHEC, URL: srv.URL + "/services/collector/event", Secret: []byte("bad"), Reach: siem.ReachPrivate})
	if err != nil {
		t.Fatal(err)
	}
	err = sink.Send(context.Background(), "h", []store.Event{event(`C:\a.csv`)})
	if err == nil || !strings.Contains(err.Error(), "Invalid token") {
		t.Errorf("err = %v, want Splunk's own reason", err)
	}
}

func TestLogScaleHECUsesBearerAndTheIngestPath(t *testing.T) {
	got := make(chan struct {
		path, auth string
		body       []byte
	}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- struct {
			path, auth string
			body       []byte
		}{r.URL.Path, r.Header.Get("Authorization"), body}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if _, err := siem.NewSink(siem.Destination{Kind: siem.KindLogScaleHEC, URL: "https://cloud.humio.com", Reach: siem.ReachPublic}); err == nil {
		t.Fatal("a LogScale destination without a token was accepted")
	}
	sink, err := siem.NewSink(siem.Destination{
		Kind: siem.KindLogScaleHEC, URL: srv.URL, Secret: []byte("ingest-token"), Reach: siem.ReachPrivate,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Send(context.Background(), "edge-01", []store.Event{event(`C:\a.csv`)}); err != nil {
		t.Fatal(err)
	}
	r := <-got
	if r.path != "/api/v1/ingest/hec" {
		t.Fatalf("path = %q", r.path)
	}
	if r.auth != "Bearer ingest-token" {
		t.Fatalf("Authorization = %q", r.auth)
	}
	var first map[string]any
	if err := json.Unmarshal(bytes.Split(bytes.TrimSpace(r.body), []byte("\n"))[0], &first); err != nil {
		t.Fatal(err)
	}
	if first["sourcetype"] != "dataspace:dlp:event" || first["host"] != "edge-01" {
		t.Fatalf("envelope = %v", first)
	}
}

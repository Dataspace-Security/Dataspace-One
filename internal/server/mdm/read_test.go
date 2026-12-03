package mdm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOnlyThePostureReadsAreAccepted(t *testing.T) {
	if _, err := JamfReadURL("https://jamf.example"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"http://jamf.example",
		"https://user:pw@jamf.example",
		"https://jamf.example/JSSResource/computercommands/command/EraseDevice",
	} {
		if _, err := JamfReadURL(bad); err == nil {
			t.Fatalf("%s was accepted as a Jamf server", bad)
		}
	}
	if err := ReadOnlyURL("https://jamf.example/JSSResource/computercommands/command/EraseDevice"); err == nil {
		t.Fatal("a wipe address was accepted")
	}
	if err := ReadOnlyURL(IntuneReadURL()); err != nil {
		t.Fatal(err)
	}
}

func TestIntuneAndJamfParseOnlyWhatTheySent(t *testing.T) {
	enc := true
	got, err := ParseIntune([]byte(`{"value":[{"deviceName":"LAPTOP","complianceState":"compliant","isEncrypted":true,"osVersion":"10.0.22631"},{"deviceName":""}]}`))
	if err != nil || len(got) != 1 || got[0].State != "compliant" || got[0].Encrypted == nil || *got[0].Encrypted != enc || got[0].OSVersion != "10.0.22631" {
		t.Fatalf("%+v %v", got, err)
	}
	jamf, err := ParseJamf([]byte(`{"results":[{"general":{"name":"mac","userApprovedMdm":true,"supervised":true},"operatingSystem":{"version":"14.1"}}]}`))
	if err != nil || len(jamf) != 1 || jamf[0].State != "user-approved MDM, supervised" || jamf[0].Encrypted != nil {
		t.Fatalf("%+v %v", jamf, err)
	}
	if got := Line("intune", false, "", "", nil, false, false); got != "MDM is not connected." {
		t.Fatal(got)
	}
	if got := Line("jamf", true, jamf[0].State, jamf[0].OSVersion, nil, true, true); got != "Jamf reports user-approved MDM, supervised. OS 14.1." {
		t.Fatal(got)
	}
}

func TestTheClientOnlyGets(t *testing.T) {
	var method string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"value":[]}`))
	}))
	defer srv.Close()
	// The test server is not a posture address, so Get refuses before dialing.
	c := &Client{HTTP: srv.Client()}
	if _, err := c.Get(context.Background(), srv.URL+"/deviceManagement/wipe", "token"); err == nil {
		t.Fatal("a non-posture address was fetched")
	}
	if method != "" {
		t.Fatalf("method %s was sent", method)
	}
}

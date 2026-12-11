package cloud

import (
	"context"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSCCMConfigValidation(t *testing.T) {
	ok := Config{SCCMURL: "https://sms01.corp.example.com/AdminService", SCCMUser: `CORP\svc-dss`}
	if err := ok.Validate(KindSCCM); err != nil {
		t.Fatal(err)
	}
	if err := (Config{SCCMURL: "https://sms01.corp.example.com", SCCMUser: "svc@corp"}).Validate(KindSCCM); err != nil {
		t.Fatalf("a bare host means its AdminService: %v", err)
	}
	for _, bad := range []Config{
		{SCCMURL: "http://sms01/AdminService", SCCMUser: "a"},              // not TLS: the password would cross in clear
		{SCCMURL: "https://u:p@sms01/AdminService", SCCMUser: "a"},         // credentials in the URL
		{SCCMURL: "https://sms01/other", SCCMUser: "a"},                    // not the administration service
		{SCCMURL: "https://sms01/AdminService"},                            // no account
		{SCCMURL: "https://sms01/AdminService", SCCMUser: "a", CAPEM: "x"}, // not a certificate
	} {
		if err := bad.Validate(KindSCCM); err == nil {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

func TestSCCMReadsSystemsWithWindowsAuthAndSkipsObsolete(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok {
			// The administration service challenges; this one offers Basic
			// so the test needs no NTLM server (the negotiator's NTLM half
			// is the library's).
			w.Header().Set("WWW-Authenticate", `Basic realm="AdminService"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if user != `CORP\svc-dss` || pass != "pw" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/AdminService/wmi/SMS_R_System" {
			t.Errorf("path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("$skiptoken") == "" {
			fmt.Fprintf(w, `{"value":[
				{"ResourceId":16777220,"Name":"FIN-LT-042","OperatingSystemNameandVersion":"Microsoft Windows NT Workstation 10.0",
				 "IPAddresses":["fe80::1","10.1.2.3"],"MACAddresses":["00:11:22:33:44:55"],"ADSiteName":"Mumbai","Obsolete":0},
				{"ResourceId":16777221,"Name":"OLD-PC","Obsolete":1}],
				"@odata.nextLink":"%s/AdminService/wmi/SMS_R_System?$skiptoken=2"}`, srv.URL)
			return
		}
		fmt.Fprint(w, `{"value":[{"ResourceId":16777222,"Name":"SRV-DB-1","OperatingSystemNameandVersion":"Microsoft Windows NT Server 10.0","Decommissioned":0}],
			"@odata.nextLink":"https://evil.example/AdminService/wmi/SMS_R_System"}`)
	}))
	defer srv.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	cfg := Config{SCCMURL: srv.URL + "/AdminService", SCCMUser: `CORP\svc-dss`, CAPEM: ca}

	_, err := (&Reader{sccmBasic: true}).Read(context.Background(), KindSCCM, cfg, []byte("pw"))
	if err == nil || !strings.Contains(err.Error(), "another host") {
		t.Fatalf("a next page on another host must stop the read: %v", err)
	}
}

func TestSCCMReadSinglePage(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); !ok {
			w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, `{"value":[
			{"ResourceId":1,"Name":"FIN-LT-042","OperatingSystemNameandVersion":"Microsoft Windows NT Workstation 10.0",
			 "IPAddresses":["fe80::1","10.1.2.3"],"MACAddresses":["00:11:22:33:44:55"],"ADSiteName":"Mumbai"},
			{"ResourceId":2,"Name":"OLD-PC","Obsolete":1},
			{"ResourceId":3,"Name":"SRV-DB-1","OperatingSystemNameandVersion":"Microsoft Windows NT Server 10.0"}]}`)
	}))
	defer srv.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	got, err := (&Reader{sccmBasic: true}).Read(context.Background(), KindSCCM,
		Config{SCCMURL: srv.URL, SCCMUser: "svc@corp", CAPEM: ca}, []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("obsolete records are left out: %+v", got)
	}
	if a := got[0]; a.SourceRef != "sccm:1" || a.OS != "Windows 10.0" || a.IPAddress != "10.1.2.3" || a.MACAddress != "00:11:22:33:44:55" || a.Location != "Mumbai" {
		t.Fatalf("first = %+v", a)
	}
	if got[1].OS != "Windows Server 10.0" {
		t.Fatalf("server OS = %q", got[1].OS)
	}

	// Without the CA, the server's certificate is not trusted: no read.
	if _, err := (&Reader{}).Read(context.Background(), KindSCCM,
		Config{SCCMURL: srv.URL, SCCMUser: "svc@corp"}, []byte("pw")); err == nil {
		t.Fatal("an untrusted certificate must fail the read")
	}
}

// A server that offers only Basic never receives the password: the read
// answers NTLM or Negotiate challenges and nothing else (GO-2026-5543).
func TestSCCMDoesNotAnswerABasicOnlyChallenge(t *testing.T) {
	var sawPassword bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pass, ok := r.BasicAuth(); ok && pass != "" {
			sawPassword = true
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="AdminService"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	_, err := (&Reader{}).Read(context.Background(), KindSCCM,
		Config{SCCMURL: srv.URL + "/AdminService", SCCMUser: `CORP\svc-dss`, CAPEM: ca}, []byte("pw"))
	if err == nil {
		t.Fatal("a Basic-only server must not authenticate the read")
	}
	if sawPassword {
		t.Fatal("the password was sent to a server that offered only Basic")
	}
}

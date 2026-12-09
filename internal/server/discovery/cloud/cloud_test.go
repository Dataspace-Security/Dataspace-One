package cloud

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	dirID    = "11111111-2222-3333-4444-555555555555"
	clientID = "66666666-7777-8888-9999-000000000000"
	subID    = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
)

func tokenHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"access_token":"tok","token_type":"Bearer","expires_in":3600}`)
}

func authed(t *testing.T, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer tok" {
		t.Errorf("%s without the token: %q", r.URL.Path, r.Header.Get("Authorization"))
	}
}

func TestEntraDevicesPageAndSkipDisabled(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			if !strings.Contains(r.URL.Path, dirID) {
				t.Errorf("token path %s", r.URL.Path)
			}
			tokenHandler(w, r)
		case r.URL.Path == "/v1.0/devices" && r.URL.Query().Get("$skiptoken") == "":
			authed(t, r)
			fmt.Fprintf(w, `{"value":[{"id":"d1","displayName":"FIN-LT-1","operatingSystem":"Windows","operatingSystemVersion":"10.0.22631","accountEnabled":true},
				{"id":"d2","displayName":"OLD-1","accountEnabled":false}],"@odata.nextLink":"%s/v1.0/devices?$skiptoken=x"}`, srv.URL)
		case r.URL.Path == "/v1.0/devices":
			fmt.Fprint(w, `{"value":[{"id":"d3","displayName":"MAC-7","operatingSystem":"MacMDM"}],"@odata.nextLink":"https://evil.example/next"}`)
		default:
			t.Errorf("unexpected %s", r.URL)
		}
	}))
	defer srv.Close()
	rd := &Reader{base: map[string]string{"login": srv.URL, "graph": srv.URL}}
	got, err := rd.Read(context.Background(), KindEntra, Config{DirectoryID: dirID, ClientID: clientID}, []byte("s3cret"))
	if err != nil || len(got) != 2 || got[0].Hostname != "FIN-LT-1" || got[0].OS != "Windows 10.0.22631" || got[1].SourceRef != "d3" {
		t.Fatalf("entra: %+v %v", got, err)
	}
}

func TestAzureListsSubscriptionsThenVMs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/token"):
			tokenHandler(w, r)
		case r.URL.Path == "/subscriptions":
			authed(t, r)
			fmt.Fprintf(w, `{"value":[{"subscriptionId":"%s"},{"subscriptionId":"not-a-guid"}]}`, subID)
		case r.URL.Path == "/subscriptions/"+subID+"/providers/Microsoft.Compute/virtualMachines":
			fmt.Fprint(w, `{"value":[{"id":"/SUBS/X/vm1","name":"vm1","location":"centralindia","tags":{"Department":"Payments"},
				"properties":{"osProfile":{"computerName":"pay-app-01"},"storageProfile":{"osDisk":{"osType":"Linux"}}}}]}`)
		default:
			t.Errorf("unexpected %s", r.URL)
		}
	}))
	defer srv.Close()
	rd := &Reader{base: map[string]string{"login": srv.URL, "arm": srv.URL}}
	got, err := rd.Read(context.Background(), KindAzure, Config{DirectoryID: dirID, ClientID: clientID}, []byte("s"))
	if err != nil || len(got) != 1 || got[0].Hostname != "pay-app-01" || got[0].Department != "Payments" ||
		got[0].Location != "centralindia" || got[0].SourceRef != "/subs/x/vm1" {
		t.Fatalf("azure: %+v %v", got, err)
	}
}

func TestAWSSignsPagesAndSkipsTerminated(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEKEY0001/") ||
			!strings.Contains(auth, "/ap-south-1/ec2/aws4_request") || r.Header.Get("X-Amz-Date") == "" {
			t.Errorf("unsigned or wrongly scoped: %q", auth)
		}
		if r.URL.Query().Get("Action") != "DescribeInstances" {
			t.Errorf("action %s", r.URL.RawQuery)
		}
		if r.URL.Query().Get("NextToken") == "" {
			fmt.Fprint(w, `<DescribeInstancesResponse><reservationSet><item><instancesSet>
				<item><instanceId>i-1</instanceId><instanceState><name>running</name></instanceState>
				<privateDnsName>ip-10-0-0-1.ec2.internal</privateDnsName><privateIpAddress>10.0.0.1</privateIpAddress>
				<platformDetails>Linux/UNIX</platformDetails><tagSet><item><key>Name</key><value>api-1</value></item>
				<item><key>CostCenter</key><value>Platform</value></item></tagSet></item>
				<item><instanceId>i-2</instanceId><instanceState><name>terminated</name></instanceState></item>
				</instancesSet></item></reservationSet><nextToken>page2</nextToken></DescribeInstancesResponse>`)
			return
		}
		fmt.Fprint(w, `<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-3</instanceId>
			<instanceState><name>stopped</name></instanceState><privateDnsName>ip-10-0-0-3.ec2.internal</privateDnsName>
			</item></instancesSet></item></reservationSet></DescribeInstancesResponse>`)
	}))
	defer srv.Close()
	rd := &Reader{base: map[string]string{"ec2": srv.URL}, now: func() time.Time { return time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC) }}
	got, err := rd.Read(context.Background(), KindAWS, Config{AccessKeyID: "AKIAEXAMPLEKEY0001", Regions: []string{"ap-south-1"}}, []byte("secret"))
	if err != nil || calls != 2 || len(got) != 2 || got[0].Hostname != "api-1" || got[0].Department != "Platform" ||
		got[0].Location != "ap-south-1" || got[1].Hostname != "ip-10-0-0-3.ec2.internal" {
		t.Fatalf("aws: %+v calls %d %v", got, calls, err)
	}
}

// The signature for a fixed request is stable: a change to the canonical
// form shows up here before AWS rejects every read.
func TestSignV4IsDeterministic(t *testing.T) {
	sign := func() string {
		req, _ := http.NewRequest(http.MethodGet, "https://ec2.us-east-1.amazonaws.com/?Action=DescribeRegions&Version=2016-11-15", nil)
		signV4(req, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "ec2",
			time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
		return req.Header.Get("Authorization")
	}
	a := sign()
	if a != sign() || !strings.Contains(a, "Credential=AKIDEXAMPLE/20150830/us-east-1/ec2/aws4_request") ||
		!strings.Contains(a, "SignedHeaders=host;x-amz-date") {
		t.Fatalf("signature: %s", a)
	}
}

func TestGCPServiceAccountAndInstances(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	cred, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "reader@p.iam.gserviceaccount.com",
		"private_key": pemKey, "private_key_id": "k1"})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			if r.ParseForm() != nil || r.Form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
				t.Errorf("token request %v", r.Form)
			}
			tokenHandler(w, r)
		case r.URL.Path == "/compute/v1/projects/prod-123456/aggregated/instances":
			authed(t, r)
			fmt.Fprint(w, `{"items":{"zones/asia-south1-a":{"instances":[{"id":"9","name":"web-1","zone":"projects/p/zones/asia-south1-a",
				"status":"RUNNING","labels":{"team":"web"},"networkInterfaces":[{"networkIP":"10.1.0.9"}],
				"disks":[{"boot":true,"licenses":[".../windows-server-2022"]}]}]}}}`)
		default:
			t.Errorf("unexpected %s", r.URL)
		}
	}))
	defer srv.Close()
	rd := &Reader{base: map[string]string{"oauth2": srv.URL, "compute": srv.URL}}
	got, err := rd.Read(context.Background(), KindGCP, Config{Projects: []string{"prod-123456"}}, cred)
	if err != nil || len(got) != 1 || got[0].Hostname != "web-1" || got[0].Location != "asia-south1" ||
		got[0].OS != "Windows Server" || got[0].Department != "web" || got[0].IPAddress != "10.1.0.9" {
		t.Fatalf("gcp: %+v %v", got, err)
	}
	if _, err := rd.Read(context.Background(), KindGCP, Config{Projects: []string{"prod-123456"}}, []byte(`{"type":"user"}`)); err == nil {
		t.Fatal("a non-service-account credential was accepted")
	}
}

func TestConfigValidation(t *testing.T) {
	for kind, bad := range map[string]Config{
		KindEntra: {DirectoryID: "x", ClientID: clientID},
		KindAzure: {DirectoryID: dirID, ClientID: clientID, Subscriptions: []string{"nope"}},
		KindAWS:   {AccessKeyID: "AKIA", Regions: []string{"us-east-1"}},
		KindGCP:   {},
	} {
		if bad.Validate(kind) == nil {
			t.Errorf("%s accepted %+v", kind, bad)
		}
	}
	if (Config{}).Validate("ldap") == nil {
		t.Error("unknown kind accepted")
	}
}

func TestEntraGroupsReadsTransitiveMembers(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/token"):
			tokenHandler(w, r)
		case r.URL.Path == "/v1.0/groups":
			if !strings.Contains(r.URL.Query().Get("$filter"), "startswith(displayName,'DLP-')") {
				t.Errorf("prefix filter missing: %s", r.URL.RawQuery)
			}
			fmt.Fprint(w, `{"value":[{"id":"g1","displayName":"DLP-Finance"}]}`)
		case r.URL.Path == "/v1.0/groups/g1/transitiveMembers/microsoft.graph.user" && r.URL.Query().Get("$skiptoken") == "":
			fmt.Fprintf(w, `{"value":[{"mail":"Asha@Corp.example"},{"userPrincipalName":"ravi@corp.example"}],"@odata.nextLink":"%s/v1.0/groups/g1/transitiveMembers/microsoft.graph.user?$skiptoken=2"}`, srv.URL)
		case r.URL.Path == "/v1.0/groups/g1/transitiveMembers/microsoft.graph.user":
			fmt.Fprint(w, `{"value":[{"mail":"nested@corp.example"}]}`)
		default:
			t.Errorf("unexpected %s", r.URL)
		}
	}))
	defer srv.Close()
	rd := &Reader{base: map[string]string{"login": srv.URL, "graph": srv.URL}}
	groups, err := rd.ReadGroups(context.Background(), KindEntra,
		Config{DirectoryID: dirID, ClientID: clientID, SyncGroups: true, GroupPrefix: "DLP-"}, []byte("s"))
	if err != nil || len(groups) != 1 || groups[0].Name != "DLP-Finance" ||
		strings.Join(groups[0].Members, ",") != "asha@corp.example,ravi@corp.example,nested@corp.example" {
		t.Fatalf("groups %+v %v", groups, err)
	}
}

// LDAP: the bind password never crosses the network in clear, and the
// department comes from the computer's nearest OU.
func TestLDAPConfigAndOU(t *testing.T) {
	base := Config{BaseDN: "DC=corp,DC=example", BindDN: "CN=svc-dlp,OU=Service,DC=corp,DC=example"}
	plain := base
	plain.LDAPURL = "ldap://dc1.corp.example:389"
	if plain.Validate(KindLDAP) == nil {
		t.Fatal("ldap:// without StartTLS accepted")
	}
	plain.StartTLS = true
	if err := plain.Validate(KindLDAP); err != nil {
		t.Fatalf("ldap:// with StartTLS: %v", err)
	}
	tls := base
	tls.LDAPURL = "ldaps://dc1.corp.example:636"
	if err := tls.Validate(KindLDAP); err != nil {
		t.Fatalf("ldaps: %v", err)
	}
	tls.CAPEM = "not a certificate"
	if tls.Validate(KindLDAP) == nil {
		t.Fatal("bad CA accepted")
	}
	for _, bad := range []string{"https://dc1", "ldaps://", "ldaps://user:pw@dc1:636", "ldaps://dc1:636/DC=x"} {
		c := base
		c.LDAPURL = bad
		if c.Validate(KindLDAP) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if got := firstOU("CN=FIN-LT-1,OU=Finance,OU=Workstations,DC=corp,DC=example"); got != "Finance" {
		t.Fatalf("first OU = %q", got)
	}
	if firstOU("CN=X,DC=corp") != "" {
		t.Fatal("an OU out of nothing")
	}
}

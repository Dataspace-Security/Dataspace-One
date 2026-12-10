package cloud

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestManagedAWSReadsRDSPendingMaintenanceAndEKS(t *testing.T) {
	const arn = "arn:aws:rds:ap-south-1:111122223333:db:orders"
	var applied string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEKEY0001/") {
			t.Errorf("unsigned: %q", auth)
		}
		switch {
		case r.URL.Path == "/" && r.URL.Query().Get("Action") == "DescribeDBInstances":
			if !strings.Contains(auth, "/ap-south-1/rds/aws4_request") {
				t.Errorf("rds scope: %s", auth)
			}
			fmt.Fprintf(w, `<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances><DBInstance>
				<DBInstanceIdentifier>orders</DBInstanceIdentifier><DBInstanceArn>%s</DBInstanceArn><Engine>postgres</Engine>
				<EngineVersion>15.4</EngineVersion><AutoMinorVersionUpgrade>false</AutoMinorVersionUpgrade></DBInstance></DBInstances>
				</DescribeDBInstancesResult></DescribeDBInstancesResponse>`, arn)
		case r.URL.Path == "/" && r.URL.Query().Get("Action") == "DescribePendingMaintenanceActions":
			fmt.Fprintf(w, `<DescribePendingMaintenanceActionsResponse><DescribePendingMaintenanceActionsResult><PendingMaintenanceActions>
				<ResourcePendingMaintenanceActions><ResourceIdentifier>%s</ResourceIdentifier><PendingMaintenanceActionDetails>
				<PendingMaintenanceAction><Action>system-update</Action><Description>New Operating System update is available</Description>
				<AutoAppliedAfterDate>2027-01-15T00:00:00Z</AutoAppliedAfterDate></PendingMaintenanceAction></PendingMaintenanceActionDetails>
				</ResourcePendingMaintenanceActions></PendingMaintenanceActions></DescribePendingMaintenanceActionsResult>
				</DescribePendingMaintenanceActionsResponse>`, arn)
		case r.URL.Path == "/" && r.URL.Query().Get("Action") == "ApplyPendingMaintenanceAction":
			applied = r.URL.Query().Get("ApplyAction") + "/" + r.URL.Query().Get("OptInType") + "/" + r.URL.Query().Get("ResourceIdentifier")
			fmt.Fprint(w, `<ApplyPendingMaintenanceActionResponse/>`)
		case r.URL.Path == "/clusters":
			if !strings.Contains(auth, "/ap-south-1/eks/aws4_request") {
				t.Errorf("eks scope: %s", auth)
			}
			fmt.Fprint(w, `{"clusters":["prod"]}`)
		case r.URL.Path == "/clusters/prod":
			fmt.Fprint(w, `{"cluster":{"name":"prod","arn":"arn:aws:eks:ap-south-1:1:cluster/prod","version":"1.29","platformVersion":"eks.7"}}`)
		default:
			t.Errorf("unexpected %s", r.URL)
		}
	}))
	defer srv.Close()
	rd := &Reader{base: map[string]string{"rds": srv.URL, "eks": srv.URL}, now: func() time.Time { return time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC) }}
	cfg := Config{AccessKeyID: "AKIAEXAMPLEKEY0001", Regions: []string{"ap-south-1"}}
	got, err := rd.ReadManaged(context.Background(), KindAWS, cfg, []byte("secret"))
	if err != nil || len(got) != 2 {
		t.Fatalf("managed aws: %+v %v", got, err)
	}
	eks, rds := got[0], got[1]
	if eks.Kind != ManagedEKS || eks.Version != "1.29" || rds.Kind != ManagedRDS || rds.Version != "15.4" ||
		len(rds.Pending) != 1 || rds.Pending[0].Action != "system-update" || !rds.Pending[0].Applicable || rds.Pending[0].AutoAppliedAfter == nil {
		t.Fatalf("services: %+v", got)
	}
	if err := rd.ApplyMaintenance(context.Background(), KindAWS, cfg, []byte("secret"), rds, "system-update"); err != nil {
		t.Fatal(err)
	}
	if applied != "system-update/immediate/"+arn {
		t.Fatalf("applied %q", applied)
	}
	if err := rd.ApplyMaintenance(context.Background(), KindAWS, cfg, []byte("secret"), eks, "x"); err == nil {
		t.Fatal("an EKS upgrade was started from here")
	}
}

func TestManagedAzureReadsAKSUpgradesAndSQL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			tokenHandler(w, r)
		case strings.HasSuffix(r.URL.Path, "/providers/Microsoft.ContainerService/managedClusters"):
			authed(t, r)
			fmt.Fprintf(w, `{"value":[{"id":"/subscriptions/%s/resourceGroups/rg/providers/Microsoft.ContainerService/managedClusters/aks1",
				"name":"aks1","location":"centralindia","properties":{"kubernetesVersion":"1.28.5"}}]}`, subID)
		case strings.HasSuffix(r.URL.Path, "/upgradeProfiles/default"):
			fmt.Fprint(w, `{"properties":{"controlPlaneProfile":{"upgrades":[{"kubernetesVersion":"1.29.2"}]}}}`)
		case strings.HasSuffix(r.URL.Path, "/providers/Microsoft.Sql/servers"):
			fmt.Fprint(w, `{"value":[{"id":"/x/sql1","name":"sql1","location":"centralindia","properties":{"version":"12.0"}}]}`)
		default:
			t.Errorf("unexpected %s", r.URL)
		}
	}))
	defer srv.Close()
	rd := &Reader{base: map[string]string{"login": srv.URL, "arm": srv.URL}}
	got, err := rd.ReadManaged(context.Background(), KindAzure, Config{DirectoryID: dirID, ClientID: clientID, Subscriptions: []string{subID}}, []byte("s"))
	if err != nil || len(got) != 2 || got[0].Kind != ManagedAKS || got[0].Available[0] != "1.29.2" || len(got[0].Pending) != 1 ||
		got[1].Kind != ManagedAzureSQL || got[1].Version != "12.0" {
		t.Fatalf("azure: %+v %v", got, err)
	}
}

func TestManagedGCPReadsCloudSQLMaintenanceAndGKE(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	cred, _ := json.Marshal(map[string]string{"type": "service_account", "client_email": "r@p.iam.gserviceaccount.com",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "private_key_id": "k1"})
	var rescheduled string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			tokenHandler(w, r)
		case r.URL.Path == "/v1/projects/prod-123456/instances":
			authed(t, r)
			fmt.Fprint(w, `{"items":[{"name":"pg1","region":"asia-south1","databaseVersion":"POSTGRES_15","maintenanceVersion":"POSTGRES_15_4.R20230830",
				"availableMaintenanceVersions":["POSTGRES_15_5.R20240130"],"scheduledMaintenance":{"startTime":"2027-01-02T03:00:00Z","canReschedule":true}}]}`)
		case r.URL.Path == "/v1/projects/prod-123456/locations/-/clusters":
			fmt.Fprint(w, `{"clusters":[{"name":"gke1","location":"asia-south1","currentMasterVersion":"1.29.1-gke.1","currentNodeVersion":"1.28.9-gke.2",
				"releaseChannel":{"channel":"REGULAR"}}]}`)
		case r.URL.Path == "/v1/projects/prod-123456/instances/pg1/rescheduleMaintenance" && r.Method == http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			rescheduled = string(b)
			fmt.Fprint(w, `{"name":"op1"}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
		}
	}))
	defer srv.Close()
	rd := &Reader{base: map[string]string{"oauth2": srv.URL, "sqladmin": srv.URL, "container": srv.URL}}
	cfg := Config{Projects: []string{"prod-123456"}}
	got, err := rd.ReadManaged(context.Background(), KindGCP, cfg, cred)
	if err != nil || len(got) != 2 || got[0].Kind != ManagedCloudSQL || got[0].Pending[0].ScheduledFor == nil ||
		!got[0].Pending[0].Applicable || got[1].Kind != ManagedGKE || !strings.Contains(got[1].Note, "1.28.9") {
		t.Fatalf("gcp: %+v %v", got, err)
	}
	if err := rd.ApplyMaintenance(context.Background(), KindGCP, cfg, cred, got[0], "scheduled-maintenance"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rescheduled, "IMMEDIATE") {
		t.Fatalf("reschedule body %q", rescheduled)
	}
}

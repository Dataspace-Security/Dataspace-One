package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Synced groups appear with SCIM's, expand to their members for a policy,
// keep their id across a rename, and go when the directory stops naming them.
func TestSyncedGroupsExpandAndFollowTheDirectory(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "dirsync")
	if _, _, err := testDB.ReplaceSyncedGroups(ctx, tenant.ID, "entra", []store.SyncedGroup{
		{ExternalID: "g1", Name: "Finance", Members: []string{"asha@corp.example", "ravi@corp.example"}},
		{ExternalID: "g2", Name: "Legal", Members: []string{"li@corp.example"}},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	groups, err := testDB.ListDirectoryGroups(ctx, tenant.ID)
	if err != nil || len(groups) != 2 || groups[0].Name != "Finance" || groups[0].Members != 2 {
		t.Fatalf("groups %+v %v", groups, err)
	}
	finance := groups[0].ID.String()
	members, err := testDB.DirectoryGroupMembers(ctx, tenant.ID, []string{finance})
	if err != nil || len(members[finance]) != 2 {
		t.Fatalf("members %v %v", members, err)
	}
	exist, _ := testDB.DirectoryGroupsExist(ctx, tenant.ID, []string{finance})
	if !exist[finance] {
		t.Fatal("a synced group does not exist for policy validation")
	}

	// Renamed, and Legal gone from the directory.
	if _, _, err := testDB.ReplaceSyncedGroups(ctx, tenant.ID, "entra", []store.SyncedGroup{
		{ExternalID: "g1", Name: "Finance & Treasury", Members: []string{"asha@corp.example"}},
	}, time.Now()); err != nil {
		t.Fatal(err)
	}
	groups, _ = testDB.ListDirectoryGroups(ctx, tenant.ID)
	if len(groups) != 1 || groups[0].ID.String() != finance || groups[0].Name != "Finance & Treasury" || groups[0].Members != 1 {
		t.Fatalf("after the second sync %+v", groups)
	}
}

package store_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// Every KEK-sealed column must be in the rekey list (sealed.go): a column the
// list misses stays on the old key after a rotation and becomes unreadable
// once that key is retired. This runs every list query against the migrated
// schema (a renamed column or table fails here, not during a rotation) and
// checks that each bytea column named like a sealed value is covered.
func TestEverySealedColumnIsRekeyed(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	if _, err := env.DB.AllSealedValues(ctx); err != nil {
		t.Fatalf("a rekey list query does not match the schema: %v", err)
	}

	rows, err := env.AdminConn(t).Query(ctx, `
		select table_name, column_name from information_schema.columns
		where table_schema = 'public' and data_type = 'bytea'
		  and (column_name like '%sealed%' or column_name = 'private_key' or column_name = 'private')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	src := sealedSource(t)
	for rows.Next() {
		var table, column string
		if err := rows.Scan(&table, &column); err != nil {
			t.Fatal(err)
		}
		if notKEKSealed[table+"."+column] {
			continue
		}
		if !strings.Contains(src, "from "+table) || !strings.Contains(src, column) {
			t.Errorf("%s.%s looks KEK-sealed but is not in sealedColumns (sealed.go)", table, column)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

// notKEKSealed are bytea columns whose names suggest sealing but which are not
// sealed under the deployment key (each says why where it is written).
var notKEKSealed = map[string]bool{}

func sealedSource(t *testing.T) string {
	t.Helper()
	raw, err := readFile("sealed.go")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func readFile(name string) (string, error) {
	b, err := os.ReadFile(name)
	return string(b), err
}

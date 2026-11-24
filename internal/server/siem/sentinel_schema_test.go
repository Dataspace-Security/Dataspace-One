package siem

import (
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// The tables and the DCR an administrator deploys (deploy/sentinel/) must
// declare exactly the columns the sink sends. A column the sink sends and
// the DCR does not declare is silently dropped by Azure; one the DCR
// declares and the sink never sends is an empty column an analyst writes a
// rule against.
func TestShippedSentinelSchemaMatchesTheRows(t *testing.T) {
	read := func(name string, v any) {
		t.Helper()
		raw, err := os.ReadFile("../../../deploy/sentinel/" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := json.Unmarshal(raw, v); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
	}
	var tables map[string]struct {
		Properties struct {
			Schema struct {
				Columns []column `json:"columns"`
			} `json:"schema"`
		} `json:"properties"`
	}
	read("tables.json", &tables)
	var dcr struct {
		Properties struct {
			StreamDeclarations map[string]struct {
				Columns []column `json:"columns"`
			} `json:"streamDeclarations"`
			DataFlows []struct {
				Streams      []string `json:"streams"`
				OutputStream string   `json:"outputStream"`
			} `json:"dataFlows"`
		} `json:"properties"`
	}
	read("dcr.json", &dcr)

	for _, tc := range []struct {
		table, stream string
		row           any
	}{
		{"DSSOneEvents_CL", SentinelEventsStream, sentinelEvent{}},
		{"DSSOneIncidents_CL", SentinelIncidentsStream, sentinelIncident{}},
	} {
		want := jsonFields(tc.row)
		table := tables[tc.table].Properties.Schema.Columns
		if got := names(table); !reflect.DeepEqual(got, want) {
			t.Errorf("%s columns = %v, want %v", tc.table, got, want)
		}
		decl := dcr.Properties.StreamDeclarations[tc.stream].Columns
		if !reflect.DeepEqual(decl, table) {
			t.Errorf("%s: the DCR's stream declaration differs from the table", tc.stream)
		}
		flowed := false
		for _, f := range dcr.Properties.DataFlows {
			if len(f.Streams) == 1 && f.Streams[0] == tc.stream && f.OutputStream == tc.stream {
				flowed = true
			}
		}
		if !flowed {
			t.Errorf("%s has no data flow to its table", tc.stream)
		}
	}
}

func jsonFields(v any) []string {
	var out []string
	rt := reflect.TypeOf(v)
	for i := 0; i < rt.NumField(); i++ {
		name := strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

type column struct{ Name, Type string }

func names(cols []column) []string {
	var out []string
	for _, c := range cols {
		out = append(out, c.Name)
	}
	sort.Strings(out)
	return out
}

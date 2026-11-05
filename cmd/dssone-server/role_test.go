package main

import "testing"

func TestParseRole(t *testing.T) {
	cases := []struct {
		in            string
		want          role
		wantErr       bool
		servesConsole bool
		runsIngest    bool
	}{
		{in: "api", want: roleAPI, servesConsole: true, runsIngest: false},
		{in: "ingest", want: roleIngest, servesConsole: false, runsIngest: true},
		{in: "combined", want: roleCombined, servesConsole: true, runsIngest: true},
		{in: "worker", wantErr: true},
		{in: "", wantErr: true},
		{in: "API", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			got, err := parseRole(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseRole(%q) = %q, want error", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseRole(%q) unexpected error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("parseRole(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if got.ServesConsole() != tc.servesConsole {
				t.Errorf("%q.ServesConsole() = %v, want %v", got, got.ServesConsole(), tc.servesConsole)
			}
			if got.RunsIngest() != tc.runsIngest {
				t.Errorf("%q.RunsIngest() = %v, want %v", got, got.RunsIngest(), tc.runsIngest)
			}
		})
	}
}

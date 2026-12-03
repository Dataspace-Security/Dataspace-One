package aitier_test

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/aitier"
)

func TestTheTierReadIsAHostList(t *testing.T) {
	got, err := aitier.ReadURL("https://tiers.example")
	if err != nil || got != "https://tiers.example/v1/ai-host-tiers?limit=40" {
		t.Fatalf("url = %s (%v)", got, err)
	}
	if _, err := aitier.ReadURL("https://tiers.example/admin"); err == nil {
		t.Fatal("a path was accepted")
	}
	if err := aitier.Allow("https://tiers.example/v1/ai-host-tiers/admin?limit=40"); err == nil {
		t.Fatal("an admin URL was allowed")
	}
	rows, err := aitier.ParseTiers([]byte(`{"hosts":[{"host":"ChatGPT.com","tier":"consumer"}],"contract":"secret"}`))
	if err != nil || len(rows) != 1 || rows[0].Host != "chatgpt.com" || rows[0].Tier != "consumer" {
		t.Fatalf("rows = %+v err %v", rows, err)
	}
	if _, err := aitier.ParseTiers([]byte(`{"hosts":[]}`)); err == nil {
		t.Fatal("an empty list was accepted")
	}
	big := `{"hosts":[` + strings.Repeat(`{"host":"a.com","tier":"consumer"},`, 40) + `{"host":"b.com","tier":"consumer"}]}`
	if _, err := aitier.ParseTiers([]byte(big)); err == nil {
		t.Fatal("more than 40 hosts were accepted")
	}
}

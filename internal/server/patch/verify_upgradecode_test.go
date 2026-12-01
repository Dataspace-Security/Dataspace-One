package patch

import "testing"

func TestMSIUpgradeCodeMatchesWhenProductCodeChanged(t *testing.T) {
	p := Package{Kind: "msi", ProductCode: "{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}", UpgradeCode: "{C1DFDF69-5945-32F2-A35E-EE94C99C7CF4}", Version: "2.0"}
	installed := InventoryItem{
		Kind: "product", ID: "{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}",
		Version: "2.0", UpgradeCode: "{c1dfdf69-5945-32f2-a35e-ee94c99c7cf4}",
	}
	ok, why, _ := presentOn([]InventoryItem{installed}, OSFacts{}, p, nil)
	if !ok {
		t.Fatal("same UpgradeCode should count as the installed product")
	}
	if why == "" {
		t.Fatal("expected an evidence reason")
	}
	older := installed
	older.Version = "1.0"
	if ok, _, _ := presentOn([]InventoryItem{older}, OSFacts{}, p, nil); ok {
		t.Fatal("an older copy of the same UpgradeCode is still needed")
	}
	noCode := installed
	noCode.UpgradeCode = ""
	if ok, _, _ := presentOn([]InventoryItem{noCode}, OSFacts{}, p, nil); ok {
		t.Fatal("without an UpgradeCode the new ProductCode must not match")
	}
}

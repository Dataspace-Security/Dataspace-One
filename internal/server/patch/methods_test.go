package patch

import "testing"

func TestEveryCatalogueRowNamesItsMethods(t *testing.T) {
	driver, ok := catalogueMethods(Package{Kind: "driver", Title: "Wi-Fi driver"})
	if !ok || driver.Verify == "" || driver.Recovery != "none" || driver.Deploy == "" {
		t.Fatalf("driver methods = %+v ok=%v", driver, ok)
	}
	app, ok := catalogueMethods(Package{Kind: "msi", Title: "Weekly report tool", Severity: "low"})
	if !ok || app.Verify == "" || app.Recovery == "none" {
		t.Fatalf("an ordinary installer needs a check and a vendor uninstall: %+v", app)
	}
	js, ok := catalogueMethods(Package{Kind: "msi", Title: "JavaScript helper"})
	if !ok || js.Discovery == "" || js.Verify == "" {
		t.Fatal("a name that merely contains java was left without a check")
	}
	cfg, ok := catalogueMethods(Package{Kind: "configuration", Title: "Disable SMBv1", Severity: "low"})
	if !ok || cfg.Verify != "" || cfg.Recovery != "none" || cfg.Deploy == "" {
		t.Fatalf("configuration = %+v", cfg)
	}
	if got := deriveClassification(Package{Kind: "configuration", Title: "Disable SMBv1"}); got != ClassConfiguration {
		t.Fatalf("classification = %q", got)
	}
	bios, ok := catalogueMethods(Package{Kind: "firmware", Title: "System BIOS 1.4"})
	if !ok || bios.Verify != "" {
		t.Fatal("BIOS was given a check")
	}
	if err := refuseCatalogue(Package{Kind: "firmware", Title: "GPU firmware", Severity: "low"}); err == nil {
		t.Fatal("GPU firmware was allowed through approval")
	}
	if err := refuseCatalogue(Package{Kind: "configuration", Title: "Disable SMBv1", Severity: "critical"}); err == nil {
		t.Fatal("a critical configuration change was approved with no check")
	}
	if err := refuseCatalogue(Package{Kind: "configuration", Title: "Disable SMBv1", Severity: "low"}); err != nil {
		t.Fatal(err)
	}
	if err := refuseCatalogue(Package{Kind: "msi", Title: "Weekly report tool", Severity: "critical"}); err != nil {
		t.Fatal(err)
	}
	if err := refuseCatalogue(Package{Kind: "driver", Title: "Wi-Fi driver", Severity: "low"}); err != nil {
		t.Fatal(err)
	}
}

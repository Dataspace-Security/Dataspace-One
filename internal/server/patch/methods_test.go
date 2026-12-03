package patch

import "testing"

func TestDriverAndRuntimeRowsNameTheirMethods(t *testing.T) {
	driver, ok := catalogueMethods(Package{Kind: "driver", Title: "Wi-Fi driver", Driver: nil})
	if !ok || driver.Verify == "" || driver.Recovery != "none" || driver.Deploy == "" || driver.Discovery == "" {
		t.Fatalf("driver methods = %+v ok=%v", driver, ok)
	}
	runtime, ok := catalogueMethods(Package{Kind: "msi", Title: "Microsoft .NET Runtime 8.0", PackageName: "dotnet-runtime-8"})
	if !ok || runtime.Verify == "" || runtime.Recovery != "none" {
		t.Fatalf("runtime methods = %+v ok=%v", runtime, ok)
	}
	if _, ok := catalogueMethods(Package{Kind: "msi", Title: "JavaScript helper"}); ok {
		t.Fatal("a name that merely contains java was treated as a Java runtime")
	}
	if _, ok := catalogueMethods(Package{Kind: "msi", Title: "Weekly report tool"}); ok {
		t.Fatal("an ordinary application was given a driver or runtime row")
	}
	if _, ok := catalogueMethods(Package{Kind: "firmware", Title: "System BIOS 1.4"}); ok {
		t.Fatal("a BIOS package was given a catalogue row")
	}
	if err := refuseCatalogue(Package{Kind: "firmware", Title: "GPU firmware"}); err == nil {
		t.Fatal("GPU firmware was allowed through approval")
	}
	if err := refuseCatalogue(Package{Kind: "driver", Title: "Wi-Fi driver"}); err != nil {
		t.Fatal(err)
	}
}

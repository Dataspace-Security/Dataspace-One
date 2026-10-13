package detection

import "testing"

func TestIBANValid(t *testing.T) {
	for _, ok := range []string{
		"GB82WEST12345698765432",
		"GB82 WEST 1234 5698 7654 32",
		"DE89370400440532013000",
		"FR1420041010050500013M02606",
		"AE070331234567890123456",
	} {
		if !IBANValid(ok) {
			t.Errorf("IBANValid(%q) = false, want true", ok)
		}
	}
	for _, bad := range []string{
		"GB82WEST12345698765431", // one digit off: mod-97 fails
		"GB82WEST1234569876543",  // wrong length for GB
		"ZZ82WEST12345698765432", // no such country
		"GB00",
	} {
		if IBANValid(bad) {
			t.Errorf("IBANValid(%q) = true, want false", bad)
		}
	}
}

func TestNPIValid(t *testing.T) {
	if !NPIValid("1234567893") {
		t.Error("the CMS example NPI 1234567893 should validate")
	}
	if NPIValid("1234567890") {
		t.Error("1234567890 has the wrong check digit")
	}
	if NPIValid("923456789") || NPIValid("3234567893") {
		t.Error("an NPI is ten digits beginning 1 or 2")
	}
}

func TestDEAValid(t *testing.T) {
	if !DEAValid("AB1234563") {
		t.Error("AB1234563 should validate")
	}
	if DEAValid("AB1234564") {
		t.Error("AB1234564 has the wrong check digit")
	}
	if DEAValid("ZB1234563") {
		t.Error("Z is not a DEA registrant type")
	}
}

func TestSSNValid(t *testing.T) {
	if !SSNValid("234-56-7890") {
		t.Error("234-56-7890 should validate")
	}
	for _, bad := range []string{"000-12-3456", "666-12-3456", "912-34-5678", "234-00-5678", "234-56-0000"} {
		if SSNValid(bad) {
			t.Errorf("SSNValid(%q) = true; that range is never issued", bad)
		}
	}
}

func TestIndianDrivingLicenceValid(t *testing.T) {
	for _, ok := range []string{"MH1220110012345", "MH-12-2011-0012345", "KA 05 2019 0001234"} {
		if !DrivingLicenceINValid(ok) {
			t.Errorf("DrivingLicenceINValid(%q) = false", ok)
		}
	}
	if DrivingLicenceINValid("ZZ1220110012345") {
		t.Error("ZZ is not a state or union territory code")
	}
	if DrivingLicenceINValid("MH1218110012345") {
		t.Error("1811 is not a plausible year of issue")
	}
}

func TestSWIFTValid(t *testing.T) {
	for _, ok := range []string{"HDFCINBB", "SBININBB104", "DEUTDEFF", "CHASUS33XXX"} {
		if !SWIFTValid(ok) {
			t.Errorf("SWIFTValid(%q) = false", ok)
		}
	}
	for _, bad := range []string{"PASSWORD", "HDFCZZBB", "HDFCIN"} {
		if SWIFTValid(bad) {
			t.Errorf("SWIFTValid(%q) = true", bad)
		}
	}
}

//go:build windows

package main

import (
	"reflect"
	"testing"
)

func TestPublishedDriverNamesAreRead(t *testing.T) {
	out := []byte("Microsoft PnP Utility\r\n\r\nPublished Name:     oem12.inf\r\nOriginal Name:      dssonefilter.inf\r\nProvider Name:      DSS ONE\r\n\r\n" +
		"Published Name:     oem3.inf\r\nOriginal Name:      netrtx.inf\r\n\r\nPublished Name:     oem40.inf\r\nOriginal Name:      DSSONEFILTER.INF\r\n")
	if got := publishedNames(out, "dssonefilter.inf"); !reflect.DeepEqual(got, []string{"oem12.inf", "oem40.inf"}) {
		t.Fatalf("got %q", got)
	}
}

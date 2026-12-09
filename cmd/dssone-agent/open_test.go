package main

import (
	"reflect"
	"testing"
)

func TestLaunchDoesNotSwallowTheFileName(t *testing.T) {
	got := reorderFlags([]string{"-launch", "/home/p/report.pdf.dssenc"})
	want := []string{"-launch", "/home/p/report.pdf.dssenc"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
	got = reorderFlags([]string{"a.dssenc", "-o", "out.pdf", "-launch"})
	want = []string{"-o", "out.pdf", "-launch", "a.dssenc"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
}

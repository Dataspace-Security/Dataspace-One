package extract

import (
	"fmt"
	"strings"
	"testing"
)

// A CMap with thousands of full ranges stops at maxCMapEntries.
func TestCMapEntriesAreBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("beginbfrange\n")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&b, "<%06X> <%06X> <0041>\n", i<<16, i<<16+0xFFFF)
	}
	b.WriteString("endbfrange\n")
	if cm := parseCMap([]byte(b.String())); len(cm.m) > maxCMapEntries {
		t.Fatalf("cmap holds %d entries, limit %d", len(cm.m), maxCMapEntries)
	}
}

// Image sides so large their product wraps are refused before use.
func TestHugeImageSidesAreRefused(t *testing.T) {
	obj := pdfObject{
		dict:   []byte("<< /Filter /FlateDecode /Width 4294967297 /Height 4294967296 /ColorSpace /DeviceGray /BitsPerComponent 8 >>"),
		stream: []byte("x"),
	}
	if _, ok := imageOf(obj, 1<<20); ok {
		t.Fatal("an image with wrapping dimensions was accepted")
	}
	obj.dict = []byte("<< /Filter /CCITTFaxDecode /Width 99999999 /Height 10 >>")
	if _, ok := imageOf(obj, 1<<20); ok {
		t.Fatal("a fax image wider than any page was accepted")
	}
}

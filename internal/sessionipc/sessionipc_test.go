package sessionipc

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestMessagesRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	c := NewConn(&buf)
	big := strings.Repeat("x", 200<<10) // longer than one bufio read
	for _, m := range []Message{
		{Type: TypeCopy, Seq: 7, Text: "PAN ABCPS1234K\nline two", Foreground: "chatgpt.exe"},
		{Type: TypeVerdict, Seq: 7, Block: true, Notice: "Card numbers may not be copied."},
		{Type: TypeCopy, Seq: 8, Text: big},
	} {
		if err := c.Write(m); err != nil {
			t.Fatal(err)
		}
		got, err := c.Read()
		if err != nil {
			t.Fatal(err)
		}
		if got != m {
			t.Fatalf("got %+v", got.Type)
		}
	}
}

func TestOversizeLinesAreRefused(t *testing.T) {
	c := NewConn(bytes.NewBufferString(strings.Repeat("a", MaxMessage+10) + "\n"))
	if _, err := c.Read(); err != ErrTooLarge {
		t.Fatalf("err = %v", err)
	}
}

func TestClipKeepsRunes(t *testing.T) {
	s := strings.Repeat("é", MaxText) // 2 bytes each
	got := Clip(s)
	if len(got) > MaxText || !utf8.ValidString(got) {
		t.Fatalf("len %d valid %v", len(got), utf8.ValidString(got))
	}
}

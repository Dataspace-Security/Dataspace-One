package extract

import "testing"

func TestDisguisedHead(t *testing.T) {
	cases := []struct {
		ext  string
		head []byte
		want bool
	}{
		{".jpg", []byte("name,aadhaar\nA Sharma,1234 5678 9012\n"), true},
		{".png", append([]byte("PK\x03\x04"), make([]byte, 40)...), true},
		{".mp4", []byte("%PDF-1.7\n"), true},
		{".exe", []byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1rest"), true},
		{".msi", []byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1rest"), false},
		{".jpg", []byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, 'J', 'F', 'I', 'F'}, false},
		{".exe", []byte("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff"), false},
		{".mp3", []byte("ID3\x04\x00\x00\x00\x00\x01\x02\x03\x00\x00\x00\x05"), false},
		{".jpg", nil, false},
	}
	for _, c := range cases {
		if got := DisguisedHead(c.ext, c.head); got != c.want {
			t.Errorf("DisguisedHead(%s, %q) = %v, want %v", c.ext, c.head, got, c.want)
		}
	}
}

func TestLooksLikeTextForTheDeepRead(t *testing.T) {
	latin1 := []byte("name;city\nJos\xe9;M\xfcnchen\n")
	if !LooksLikeText(latin1) {
		t.Fatal("Windows-1252 text is text")
	}
	bin := make([]byte, 4096)
	for i := range bin {
		bin[i] = byte(i * 7)
	}
	if LooksLikeText(bin) || LooksLikeText(nil) {
		t.Fatal("binary or empty read as text")
	}
}

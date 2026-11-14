package verdict

import (
	"errors"
	"testing"
)

type fakeLstater struct {
	info dirInfo
	err  error
}

func (f fakeLstater) LstatDir(string) (dirInfo, error) { return f.info, f.err }

func TestCheckSocketDir(t *testing.T) {
	cases := map[string]struct {
		fs      fakeLstater
		wantErr bool
	}{
		"root dir":     {fakeLstater{info: dirInfo{IsDir: true}}, false},
		"symlink":      {fakeLstater{info: dirInfo{IsDir: true, IsSymlink: true}}, true},
		"not a dir":    {fakeLstater{info: dirInfo{}}, true},
		"user owned":   {fakeLstater{info: dirInfo{IsDir: true, UID: 501}}, true},
		"lstat failed": {fakeLstater{err: errors.New("boom")}, true},
	}
	for name, c := range cases {
		err := checkSocketDir(c.fs, "/var/run/dssone")
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", name, err, c.wantErr)
		}
		if err != nil && !errors.Is(err, ErrUnsafeSocketDir) {
			t.Errorf("%s: error does not wrap ErrUnsafeSocketDir: %v", name, err)
		}
	}
}

func TestPeerAllowed(t *testing.T) {
	if !peerAllowed(0) {
		t.Error("root must be allowed")
	}
	if peerAllowed(501) {
		t.Error("non-root must be refused")
	}
}

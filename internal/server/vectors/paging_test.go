package vectors_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/vectors"
)

// N14: the read follows "next" past the first hundred names, on the same
// path, and a cursor cannot widen what is read.
func TestReadAllFollowsPages(t *testing.T) {
	var paths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.RequestURI())
		switch r.URL.Query().Get("cursor") {
		case "":
			names := ""
			for i := 0; i < 100; i++ {
				names += fmt.Sprintf(`"idx-%03d",`, i)
			}
			fmt.Fprintf(w, `{"names":[%s"idx-last"],"next":"p2"}`, names)
		case "p2":
			fmt.Fprint(w, `{"names":["idx-200"]}`)
		default:
			http.Error(w, "no", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	first, err := vectors.ReadURL(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	names, err := (&vectors.Client{HTTP: srv.Client()}).ReadAll(context.Background(), first, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 102 {
		t.Fatalf("read %d names", len(names))
	}
	if len(paths) != 2 || paths[1] != "/v1/vector-indexes?cursor=p2&limit=100" {
		t.Fatalf("requests: %v", paths)
	}

	for _, bad := range []string{
		srv.URL + "/v1/vector-indexes?limit=100&cursor=a&cursor=b",
		srv.URL + "/v1/vector-indexes?limit=100&cursor=a&x=1",
		srv.URL + "/v1/vector-indexes?limit=1000&cursor=a",
		srv.URL + "/v1/vector-indexes?limit=100&cursor=",
		srv.URL + "/v1/vector-indexes/query?limit=100&cursor=a",
	} {
		if vectors.Allow(bad) == nil {
			t.Errorf("allowed %s", bad)
		}
	}
}

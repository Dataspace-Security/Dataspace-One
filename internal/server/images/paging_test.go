package images_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/images"
)

// N14: a registry catalogue pages by "last", a pod list by "continue".
func TestReadAllPagesRegistryAndCluster(t *testing.T) {
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.RequestURI())
		q := r.URL.Query()
		switch r.URL.Path {
		case "/v2/_catalog":
			if q.Get("last") == "" {
				repos := make([]string, 100)
				for i := range repos {
					repos[i] = fmt.Sprintf(`"repo-%03d"`, i)
				}
				fmt.Fprintf(w, `{"repositories":[%s]}`, strings.Join(repos, ","))
				return
			}
			if q.Get("last") == "zeta" {
				fmt.Fprint(w, `{"repositories":null}`)
				return
			}
			fmt.Fprint(w, `{"repositories":["zeta"]}`)
		case "/api/v1/pods":
			if q.Get("continue") == "" {
				fmt.Fprint(w, `{"metadata":{"continue":"tok2"},"items":[{"spec":{"containers":[{"image":"a:1"}]}}]}`)
				return
			}
			fmt.Fprint(w, `{"metadata":{},"items":[{"spec":{"containers":[{"image":"b:2"}],"initContainers":[{"image":"a:1"}]}}]}`)
		}
	}))
	defer srv.Close()
	c := &images.Client{HTTP: srv.Client()}

	first, _ := images.ReadURL("registry", srv.URL)
	got, err := c.ReadAll(context.Background(), "registry", first, "tok")
	if err != nil || len(got) != 101 {
		t.Fatalf("registry: %d %v", len(got), err)
	}
	if seen[1] != "/v2/_catalog?last=repo-099&n=100" {
		t.Fatalf("registry second page: %v", seen)
	}

	seen = nil
	first, _ = images.ReadURL("kubernetes", srv.URL)
	got, err = c.ReadAll(context.Background(), "kubernetes", first, "tok")
	if err != nil || strings.Join(got, ",") != "a:1,b:2" {
		t.Fatalf("pods: %v %v", got, err)
	}
	if seen[1] != "/api/v1/pods?continue=tok2&limit=100" {
		t.Fatalf("pods second page: %v", seen)
	}
	if images.Allow(srv.URL+"/api/v1/pods?limit=100&continue=x&fieldSelector=y") == nil {
		t.Fatal("extra parameter allowed")
	}
}

package namepage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestCollectFollowsPagesToTheEnd(t *testing.T) {
	pages := map[string]struct {
		names []string
		next  string
	}{
		"":   {[]string{"a", "b", " a ", ""}, "p2"},
		"p2": {[]string{"c", "bad\nname"}, "p3"},
		"p3": {[]string{"d"}, ""},
	}
	got, err := Collect(context.Background(), func(_ context.Context, c string) ([]string, string, error) {
		p := pages[c]
		return p.names, p.next, nil
	})
	if err != nil || strings.Join(got, ",") != "a,b,c,d" {
		t.Fatalf("got %v %v", got, err)
	}
}

func TestCollectStopsAtTheBounds(t *testing.T) {
	calls := 0
	got, err := Collect(context.Background(), func(_ context.Context, c string) ([]string, string, error) {
		calls++
		names := make([]string, PageSize)
		for i := range names {
			names[i] = fmt.Sprintf("n%d-%d", calls, i)
		}
		return names, fmt.Sprintf("c%d", calls), nil
	})
	if err != nil || len(got) != MaxNames || calls != MaxNames/PageSize {
		t.Fatalf("len %d calls %d err %v", len(got), calls, err)
	}

	// A remote that repeats its cursor is refused, not followed for ever.
	_, err = Collect(context.Background(), func(context.Context, string) ([]string, string, error) {
		return []string{"x"}, "same", nil
	})
	if !errors.Is(err, ErrLoop) {
		t.Fatalf("loop: %v", err)
	}

	// A failed page fails the read: a partial list must not replace the whole.
	_, err = Collect(context.Background(), func(_ context.Context, c string) ([]string, string, error) {
		if c == "p2" {
			return nil, "", errors.New("boom")
		}
		return []string{"a"}, "p2", nil
	})
	if err == nil {
		t.Fatal("partial read accepted")
	}

	if CleanCursor("has space") || CleanCursor("") || CleanCursor(strings.Repeat("x", MaxCursor+1)) || !CleanCursor("eyJ2IjoibWV0YS5rOHMuaW8vdjEifQ==") {
		t.Fatal("cursor check")
	}
}

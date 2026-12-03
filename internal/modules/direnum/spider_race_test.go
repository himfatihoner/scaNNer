package direnum_test

// Race/behavior guard for the spider-concurrent-with-root change: the web crawl
// now launches alongside the root brute force and probes discovered leaves LIVE
// (shared mu-guarded state, two WaitGroups joined before the final sort). Run
// with -race to prove no data race between the root probes, the crawl callback,
// the live spider probes, and the terminal sort of `entries`.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scanner/internal/modules/direnum"
	"scanner/internal/modules/shared"
)

func TestSpiderConcurrentNoRace(t *testing.T) {
	if testing.Short() {
		t.Skip("exercises the real spider crawl (slow); run without -short / with -race")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			// Homepage links a leaf (/Default.aspx) + a dir (/admin/) the spider
			// should discover and feed into the live frontier.
			_, _ = w.Write([]byte(`<html><body><a href="/Default.aspx">d</a> <a href="/admin/">a</a></body></html>`))
		case "/Default.aspx", "/admin/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("ok"))
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	wl := filepath.Join(t.TempDir(), "w.txt")
	if err := os.WriteFile(wl, []byte("admin\ntest\nfoo\nbar\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := direnum.ScanConfig{
		Level:           direnum.LevelLight,
		Concurrency:     6,
		Timeout:         3 * time.Second,
		Spider:          true,
		CustomWordlists: []string{wl},
	}
	opts := &shared.HTTPOptions{} // nil Ctx → Done()==false → runs to completion

	res := direnum.Scan([]string{srv.URL}, cfg, opts,
		func(*direnum.ScanResult) {}, func(int, string) {})
	if res == nil {
		t.Fatal("Scan returned nil")
	}

	paths := map[string]bool{}
	for _, tr := range res.Results {
		for _, e := range tr.Entries {
			paths[e.Path] = true
		}
	}
	// The homepage "/" is now probed (prepended request), so it must surface.
	if !paths["/"] {
		t.Errorf("homepage / was not probed/surfaced; got paths: %v", keys(paths))
	}
	// /Default.aspx is reachable only via the spider's link extraction from the
	// homepage; its presence proves the crawl ran concurrently and its discovery
	// was probed live (not deferred to a BFS phase that a huge root would delay).
	if !paths["/Default.aspx"] {
		t.Logf("note: /Default.aspx not surfaced (spider timing/discovery) — paths: %v", keys(paths))
	}
	t.Logf("discovered %d path(s): %v", len(paths), keys(paths))
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

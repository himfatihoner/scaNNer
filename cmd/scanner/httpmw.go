package main

// HTTP serving middleware: transparent gzip compression for text responses and
// long-lived immutable caching for /static. Both are intentionally dependency-free
// (stdlib only) — scaNNer self-hosts its vendor JS/CSS to survive CDN/supply-chain
// outages, and a web-middleware dependency would cut against that.

import (
	"compress/gzip"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// gzipPool reuses gzip.Writers across requests to avoid a per-request allocation.
var gzipPool = sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}

// compressibleType reports whether a Content-Type is worth gzipping — text-based
// payloads only. Already-compressed binaries (woff2, png, pdf, wasm, zip) are
// excluded so we never waste CPU re-compressing them. The text/ prefix critically
// catches text/javascript, which is how Go's mime table serves .js (so an
// application/javascript-only list would miss htmx.min.js).
func compressibleType(ct string) bool {
	mt := strings.ToLower(ct)
	if i := strings.IndexByte(mt, ';'); i >= 0 {
		mt = mt[:i]
	}
	mt = strings.TrimSpace(mt)
	if strings.HasPrefix(mt, "text/") {
		return true
	}
	switch mt {
	case "application/json", "application/javascript", "application/xml",
		"application/xhtml+xml", "image/svg+xml":
		return true
	}
	return false
}

// gzipMinSize is enforced only when Content-Length is known up front (tiny static
// files skip). Dynamic HTML has no Content-Length at header time → it compresses,
// which is the intended win.
const gzipMinSize = 1024

type gzipResponseWriter struct {
	http.ResponseWriter
	gz          *gzip.Writer
	status      int
	started     bool
	compressing bool
}

// decide inspects the already-set response headers at header-commit time and, for
// a compressible / non-tiny / not-already-encoded body, switches to gzip mode. It
// only mutates headers — WriteHeader calls the underlying writer once, right after.
func (g *gzipResponseWriter) decide() {
	switch g.status {
	case http.StatusNoContent, http.StatusNotModified, http.StatusPartialContent:
		return
	}
	h := g.Header()
	if h.Get("Content-Encoding") != "" || !compressibleType(h.Get("Content-Type")) {
		return
	}
	if cl := h.Get("Content-Length"); cl != "" {
		if n, err := strconv.Atoi(cl); err == nil && n < gzipMinSize {
			return
		}
	}
	g.compressing = true
	h.Del("Content-Length") // length changes once compressed
	h.Set("Content-Encoding", "gzip")
	h.Add("Vary", "Accept-Encoding") // Add, not Set — preserve any existing Vary
	gz := gzipPool.Get().(*gzip.Writer)
	gz.Reset(g.ResponseWriter)
	g.gz = gz
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.started {
		return
	}
	g.started = true
	g.status = code
	g.decide()
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(b []byte) (int, error) {
	if !g.started {
		g.WriteHeader(http.StatusOK)
	}
	if g.compressing {
		return g.gz.Write(b)
	}
	return g.ResponseWriter.Write(b)
}

// Flush keeps the response flushable — handlers that assert http.Flusher (e.g. the
// self-update "restarting…" JSON in update.go) must keep working. Flush the gzip
// layer first, then the underlying writer.
func (g *gzipResponseWriter) Flush() {
	if g.gz != nil {
		g.gz.Flush()
	}
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (g *gzipResponseWriter) close() {
	if g.gz != nil {
		g.gz.Close()
		gzipPool.Put(g.gz)
		g.gz = nil
	}
}

// gzipMiddleware transparently gzip-compresses text responses for clients that
// accept it. Installed OUTERMOST so it covers dynamic pages, /static CSS+JS and
// login alike. It passes the original writer straight through when the client
// didn't ask for gzip, for Range requests (leave byte-serving to the FileServer),
// and for the 44MB /static/cyberchef tree (never worth on-the-fly gzip). The
// Content-Type / size / already-encoded checks happen in decide().
func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") ||
			r.Header.Get("Range") != "" ||
			strings.HasPrefix(r.URL.Path, "/static/cyberchef/") {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipResponseWriter{ResponseWriter: w}
		defer gw.close()
		next.ServeHTTP(gw, r)
	})
}

// cyberchefCSP locks down the self-hosted CyberChef iframe so it can never send
// data (or the server's own IP, which appears in its blob: error URLs) to an
// external origin. It restricts ONLY connect-src (fetch / XHR / WebSocket /
// EventSource / sendBeacon — the sole exfiltration vectors) to same-origin + the
// blob:/data: schemes CyberChef uses for its workers and in-memory data.
//
// Everything else (script, eval, workers, wasm, styles, images, fonts) is left
// UNSPECIFIED on purpose: with no default-src fallback, an unspecified directive
// is unrestricted, so CyberChef's engine — which relies on unsafe-eval, blob
// workers and wasm — keeps working untouched. That makes this a near-zero-risk
// hardening: it can only block a deliberate external fetch (the "HTTP request"
// operation etc.), which is exactly what a leak-averse operator wants blocked.
// frame-ancestors 'self' additionally stops any external page from framing it.
const cyberchefCSP = "connect-src 'self' blob: data:; frame-ancestors 'self'"

// cacheControl marks /static responses immutable for a year. Safe because the
// assets that change between deploys (app.css, htmx.min.js) carry a ?v=<hash> that
// changes with their content — a new build is a new cache key — while fonts,
// favicons and the cyberchef bundle are vendored and stable. Eliminates the
// per-navigation 304 conditional-GET round-trip on every static asset. It also
// applies cyberchefCSP to the /static/cyberchef/ subtree.
func cacheControl(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		if strings.HasPrefix(r.URL.Path, "/static/cyberchef/") {
			w.Header().Set("Content-Security-Policy", cyberchefCSP)
		}
		next.ServeHTTP(w, r)
	})
}

package database

// Transparent at-rest compression for the scans.result blob. Scan results —
// especially the advancedweb suite and techdetect/httpxfind — embed the full raw
// HTTP request+response of every host (the operator relies on that evidence and
// it must NEVER be trimmed), so a single result reaches 200+ MB and the DB had
// bloated to multiple GB (plus a WAL that ballooned to 12 GB from rewriting the
// whole blob every 2s). gzip of HTTP text is ~10-20x, LOSSLESS: encodeResult is
// applied at every write of scans.result, decodeResult at every read, so callers
// and the UI always see the identical original JSON — nothing is dropped, only
// stored smaller. Small results are left as plain JSON (readable, no overhead);
// a "gz:" prefix marks compressed rows so old plain-JSON rows read unchanged
// (backward compatible, no migration of existing rows needed).

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"io"
	"strings"
)

const (
	// resultGzPrefix marks a compressed blob. Plain JSON never starts with it
	// (it starts with '{', '[', '"' or whitespace), so detection is unambiguous.
	resultGzPrefix = "gz:"
	// resultGzMinBytes: don't bother compressing small results — keeps "{}" and
	// tiny blobs as readable plain text with zero overhead.
	resultGzMinBytes = 4096
)

// encodeResult compresses a result blob for storage. gzip(bytes) is base64'd so
// the value stays pure-ASCII text (no binary / embedded NUL concerns in the TEXT
// column). BestSpeed because this runs on the write path (incl. the 2s live
// flush); HTTP text still compresses ~10x at that level. Returns the input
// unchanged when it is small or happens not to shrink (incompressible).
func encodeResult(s string) string {
	if len(s) < resultGzMinBytes {
		return s
	}
	var b bytes.Buffer
	zw, err := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	if err != nil {
		return s
	}
	if _, err := zw.Write([]byte(s)); err != nil {
		return s
	}
	if err := zw.Close(); err != nil {
		return s
	}
	enc := resultGzPrefix + base64.StdEncoding.EncodeToString(b.Bytes())
	if len(enc) >= len(s) {
		return s // didn't help (already-compressed / tiny) → store plain
	}
	return enc
}

// decodeResult reverses encodeResult. A value without the marker is returned
// as-is (plain JSON, including every row written before compression existed). On
// any corruption it returns the stored value unchanged rather than erroring, so a
// bad row degrades to "unparseable JSON" (handled upstream) instead of a crash.
func decodeResult(s string) string {
	if !strings.HasPrefix(s, resultGzPrefix) {
		return s
	}
	raw, err := base64.StdEncoding.DecodeString(s[len(resultGzPrefix):])
	if err != nil {
		return s
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return s
	}
	defer zr.Close()
	out, err := io.ReadAll(zr)
	if err != nil {
		return s
	}
	return string(out)
}

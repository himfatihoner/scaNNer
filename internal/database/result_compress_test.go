package database

import (
	"encoding/json"
	"strings"
	"testing"
)

// Big, realistic result > resultGzMinBytes with repetitive HTTP text (what the
// httpxfind / advancedweb blobs actually look like).
func bigResult() string {
	return `{"services":[` + strings.Repeat(
		`{"url":"https://example.test/","raw_response":"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n\r\n<html><body>hello world</body></html>","response_body":"<html><body>hello world</body></html>"},`,
		3000) + `{"last":true}]}`
}

func TestResultCompressRoundTrip(t *testing.T) {
	big := bigResult()
	enc := encodeResult(big)
	if !strings.HasPrefix(enc, resultGzPrefix) {
		t.Fatalf("big result was not compressed (missing %q marker)", resultGzPrefix)
	}
	if len(enc) >= len(big) {
		t.Fatalf("compressed size %d not smaller than raw %d", len(enc), len(big))
	}
	// LOSSLESS: decode must return the byte-for-byte original.
	if got := decodeResult(enc); got != big {
		t.Fatalf("round-trip mismatch: decoded %d bytes != original %d", len(got), len(big))
	}
	// Still valid JSON after the round-trip.
	var v map[string]json.RawMessage
	if err := json.Unmarshal([]byte(decodeResult(enc)), &v); err != nil {
		t.Fatalf("decoded result is not valid JSON: %v", err)
	}
	t.Logf("raw=%d bytes, stored=%d bytes (%.1fx smaller)", len(big), len(enc), float64(len(big))/float64(len(enc)))
}

func TestResultCompressSmallStaysPlain(t *testing.T) {
	for _, s := range []string{"", "{}", `{"a":1}`, `[]`, `"x"`} {
		if got := encodeResult(s); got != s {
			t.Errorf("small result %q should stay plain, got %q", s, got)
		}
		if got := decodeResult(s); got != s {
			t.Errorf("plain %q should decode to itself, got %q", s, got)
		}
	}
}

func TestResultDecodeBackwardCompat(t *testing.T) {
	// A pre-compression row: large plain JSON with no marker must read unchanged
	// (existing DBs are not migrated; old rows stay plain and still work).
	plain := `{"services":[` + strings.Repeat(`{"x":"y"},`, 2000) + `{"z":1}]}`
	if got := decodeResult(plain); got != plain {
		t.Fatalf("plain (old-row) result must decode to itself unchanged")
	}
}

func TestResultDecodeCorruptGraceful(t *testing.T) {
	// Marker present but body unusable → return as-is, never panic.
	for _, bad := range []string{
		resultGzPrefix + "not-valid-base64-!!!",
		resultGzPrefix + "aGVsbG8=", // valid base64, not gzip
		resultGzPrefix,              // marker only
	} {
		if got := decodeResult(bad); got != bad {
			t.Errorf("corrupt value %q should return as-is, got %q", bad, got)
		}
	}
}

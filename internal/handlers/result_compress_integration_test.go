package handlers

// End-to-end proof of at-rest result compression over a REAL migrated SQLite DB:
// the result_raw_bytes migration applied + SELECT * still works, FinalizeScan
// compresses on write, GetScan decompresses losslessly on read, length(result) is
// small on disk, and ScanResultSizes reports the uncompressed (parse) size.

import (
	"strings"
	"testing"

	"scanner/internal/models"
)

func TestResultStoredCompressedLossless(t *testing.T) {
	_, db, ws := newSchedTestHandler(t)
	s, err := db.CreateScan(ws.ID, "httpxfind", "{}", 1)
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	// A big, compressible blob like a real httpxfind/advancedweb result (the raw
	// request+response the operator relies on — stored, never trimmed).
	big := `{"services":[` + strings.Repeat(
		`{"raw_response":"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n\r\n<html><body>hello world</body></html>","response_body":"<html><body>hello world</body></html>"},`,
		4000) + `{"z":1}]}`

	// FinalizeScan is the uncapped final-write path — what stores advancedweb's
	// 200 MB result.
	db.FinalizeScan(s.ID, big, "done", models.ScanDone)

	// 1) LOSSLESS: GetScan returns the byte-for-byte original.
	full, err := db.GetScan(s.ID)
	if err != nil {
		t.Fatalf("GetScan: %v", err)
	}
	if full.Result != big {
		t.Fatalf("GetScan result not byte-identical: got %d bytes, want %d", len(full.Result), len(big))
	}

	// 2) On disk it is actually compressed (length(result) << raw).
	var onDisk int
	if err := db.Get(&onDisk, `SELECT length(result) FROM scans WHERE id = ?`, s.ID); err != nil {
		t.Fatalf("length(result): %v", err)
	}
	if onDisk >= len(big) {
		t.Fatalf("result not compressed on disk: stored %d >= raw %d", onDisk, len(big))
	}

	// 3) ScanResultSizes reports the UNCOMPRESSED size (the asset-page parse budget
	// must see parse cost, not on-disk cost).
	if got := db.ScanResultSizes([]string{s.ID})[s.ID]; got != int64(len(big)) {
		t.Fatalf("ScanResultSizes = %d, want uncompressed %d", got, len(big))
	}

	t.Logf("raw=%d on-disk=%d (%.1fx smaller)", len(big), onDisk, float64(len(big))/float64(onDisk))
}

// A small result must be stored as readable plain JSON (no marker, no overhead)
// and still read back correctly.
func TestSmallResultStaysPlainInDB(t *testing.T) {
	_, db, ws := newSchedTestHandler(t)
	s, err := db.CreateScan(ws.ID, "corsscan", "{}", 1)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	small := `{"findings":[{"url":"https://a.test","issue":"x"}]}`
	db.FinalizeScan(s.ID, small, "done", models.ScanDone)

	var stored string
	if err := db.Get(&stored, `SELECT result FROM scans WHERE id = ?`, s.ID); err != nil {
		t.Fatalf("select result: %v", err)
	}
	if stored != small {
		t.Fatalf("small result should be stored verbatim plain, got %q", stored)
	}
	full, err := db.GetScan(s.ID)
	if err != nil || full.Result != small {
		t.Fatalf("GetScan small result mismatch: %v / %q", err, full.Result)
	}
}

// RecompressResults is the one-time reclaim for a DB that predates compression:
// it must losslessly rewrite existing uncompressed rows, set result_raw_bytes,
// and be idempotent.
func TestRecompressResultsLossless(t *testing.T) {
	_, db, ws := newSchedTestHandler(t)
	s, err := db.CreateScan(ws.ID, "advancedweb", "{}", 1)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	big := `{"stages":[` + strings.Repeat(
		`{"raw_response":"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n<html><body>x</body></html>"},`,
		5000) + `{"z":1}]}`

	// Plant it the way a pre-compression DB holds it: plain, raw_bytes unset.
	if _, err := db.Exec(`UPDATE scans SET result = ?, result_raw_bytes = 0 WHERE id = ?`, big, s.ID); err != nil {
		t.Fatalf("plant: %v", err)
	}

	n, freed, err := db.RecompressResults()
	if err != nil {
		t.Fatalf("recompress: %v", err)
	}
	if n != 1 {
		t.Fatalf("expected 1 row compressed, got %d", n)
	}
	if freed <= 0 {
		t.Fatalf("expected freed > 0, got %d", freed)
	}

	// LOSSLESS: the logical result is byte-identical.
	full, err := db.GetScan(s.ID)
	if err != nil || full.Result != big {
		t.Fatalf("recompress not lossless: %v", err)
	}
	// Compressed on disk + raw-size recorded.
	var onDisk int
	db.Get(&onDisk, `SELECT length(result) FROM scans WHERE id = ?`, s.ID)
	if onDisk >= len(big) {
		t.Fatalf("not compressed on disk after recompress: %d >= %d", onDisk, len(big))
	}
	if got := db.ScanResultSizes([]string{s.ID})[s.ID]; got != int64(len(big)) {
		t.Fatalf("ScanResultSizes = %d, want uncompressed %d", got, len(big))
	}
	// Idempotent: a second pass finds nothing left to compress.
	if n2, _, _ := db.RecompressResults(); n2 != 0 {
		t.Fatalf("second pass should compress 0 rows, got %d", n2)
	}
	t.Logf("reclaim: raw=%d on-disk=%d freed=%d", len(big), onDisk, freed)
}

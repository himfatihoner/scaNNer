package handlers

import (
	"strings"
	"testing"

	"scanner/internal/models"
)

func TestErroredScanAlwaysHasReason(t *testing.T) {
	_, db, ws := newSchedTestHandler(t)

	s1, _ := db.CreateScan(ws.ID, "nuclei", "{}", 1)
	db.MarkScanError(s1.ID, "") // empty → must get a fallback reason
	f1, _ := db.GetScan(s1.ID)
	if f1.Status != models.ScanError {
		t.Fatalf("status = %q, want error", f1.Status)
	}
	if strings.TrimSpace(f1.ProgressMsg) == "" {
		t.Fatal("MarkScanError(\"\") left a BLANK message — zero-explanation error")
	}

	s2, _ := db.CreateScan(ws.ID, "nuclei", "{}", 1)
	db.FinalizeScan(s2.ID, "{}", "", models.ScanError) // error + empty msg
	f2, _ := db.GetScan(s2.ID)
	if strings.TrimSpace(f2.ProgressMsg) == "" {
		t.Fatal("FinalizeScan(error, blank) left a BLANK message")
	}

	// A DONE scan with an empty msg is legitimately fine (not forced).
	s3, _ := db.CreateScan(ws.ID, "nuclei", "{}", 1)
	db.FinalizeScan(s3.ID, "{}", "", models.ScanDone)
	f3, _ := db.GetScan(s3.ID)
	if f3.Status != models.ScanDone {
		t.Fatalf("done scan status = %q", f3.Status)
	}
}

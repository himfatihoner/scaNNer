package handlers

import (
	"fmt"
	"strings"
	"testing"
)

func TestConsoleLogCollapsesStatusFlood(t *testing.T) {
	_, db, ws := newSchedTestHandler(t)
	s, _ := db.CreateScan(ws.ID, "nuclei", "{}", 1)
	// 20 status ticks that change ONLY in numbers → must collapse to 1 line.
	for i := 1; i <= 20; i++ {
		db.UpdateScanProgress(s.ID, i, fmt.Sprintf("nuclei · scanning a.com, b.com · %d/20 done", i))
	}
	db.UpdateScanProgress(s.ID, 20, "$ nuclei -target a.com")        // command: always kept
	db.UpdateScanProgress(s.ID, 20, "nuclei · done · 3 finding(s)") // new shape: kept
	full, _ := db.GetScan(s.ID)
	lines := strings.Split(strings.TrimSpace(full.ConsoleLog), "\n")
	if len(lines) > 5 {
		t.Fatalf("console flooded: %d lines (expected ~3):\n%s", len(lines), full.ConsoleLog)
	}
	if !strings.Contains(full.ConsoleLog, "$ nuclei -target a.com") {
		t.Fatal("command crumb was dropped")
	}
	if !strings.Contains(full.ConsoleLog, "done · 3 finding") {
		t.Fatal("milestone line was dropped")
	}
	// A different host set must NOT be collapsed into the first.
	db.UpdateScanProgress(s.ID, 20, "nuclei · scanning x.com, y.com · 1/20 done")
	full2, _ := db.GetScan(s.ID)
	if !strings.Contains(full2.ConsoleLog, "x.com") {
		t.Fatal("a genuinely different status line (new hosts) was wrongly collapsed")
	}
	t.Logf("collapsed console (%d lines):\n%s", len(lines), full.ConsoleLog)
}

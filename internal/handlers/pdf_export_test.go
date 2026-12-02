package handlers

// Tests for the two PDF export fixes:
//   1. toCP1252 must turn non-printable control bytes (common in a captured raw
//      request/response) into dots, not tofu boxes — while keeping \n and \t.
//   2. the bulk-report severity pie (drawPie) + its CVSS score bands.

import (
	"strings"
	"testing"

	"github.com/go-pdf/fpdf"
)

func TestToCP1252StripsControlBytes(t *testing.T) {
	// NUL, BEL, ESC, DEL → '.', a lone CR dropped, \n kept, and a TAB becomes the
	// visible "»" marker (0xBB) so the reader can tell a tab was there (not a box).
	got := toCP1252("a\x00b\x07c\x1bd\x7fe\tf\ng\rh")
	want := "a.b.c.d.e\xbbf\ngh" // \t→», \r dropped (g,h join)
	if got != want {
		t.Errorf("toCP1252 control handling:\n got %q\nwant %q", got, want)
	}
	// A tab on its own must render as the marker, not a box.
	if toCP1252("\t") != "\xbb" {
		t.Errorf("tab should become the » marker, got %q", toCP1252("\t"))
	}
	// Printable ASCII + Latin-1 + a mapped CP1252 char must still pass through.
	if out := toCP1252("Hello, world! café"); !strings.Contains(out, "Hello, world!") {
		t.Errorf("toCP1252 mangled printable text: %q", out)
	}
}

func TestDrawPieAndCVSSRange(t *testing.T) {
	for rank, want := range map[int]string{
		4: "CVSS 9.0–10.0", 3: "CVSS 7.0–8.9", 2: "CVSS 4.0–6.9", 1: "CVSS 0.1–3.9", 0: "CVSS 0.0",
	} {
		if got := cvssRangeLabel(rank); got != want {
			t.Errorf("cvssRangeLabel(%d) = %q, want %q", rank, got, want)
		}
	}
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.AddPage()
	drawPie(pdf, 100, 100, 20, []pieSlice{{Value: 3, R: 220, G: 38, B: 38}, {Value: 1, R: 234, G: 179, B: 8}})
	drawPie(pdf, 100, 150, 20, []pieSlice{{Value: 5, R: 0, G: 0, B: 0}}) // single 100% slice → full disc
	drawPie(pdf, 100, 200, 20, nil)                                      // empty → no-op, must not panic/err
	if err := pdf.Error(); err != nil {
		t.Fatalf("drawPie produced an fpdf error: %v", err)
	}
}

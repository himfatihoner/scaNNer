package handlers

// Tests for the UI-driven optimization feature:
//   - computeOptimalTuning: ports/fin are near-max constants, conntrack/tw_buckets
//     scale with RAM and clamp to [floor, ceil];
//   - the Settings "Optimization" card renders with both actions + the gates.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"scanner/internal/sysmon"
)

func TestComputeOptimalTuning(t *testing.T) {
	cases := []struct {
		ramMB  int64
		wantCT int
	}{
		{0, conntrackFloor},     // unknown RAM → floor
		{1024, conntrackFloor},  // 1 GiB * 64 = 65536 < floor → floor
		{8192, 8192 * 64},       // 8 GiB → 524288
		{65536, conntrackCeil},  // 64 GiB * 64 = 4194304 = ceil
		{131072, conntrackCeil}, // 128 GiB * 64 = 8388608 → capped at ceil
	}
	for _, c := range cases {
		rec := computeOptimalTuning(sysmon.Limits{}, sysmon.MemStat{TotalBytes: c.ramMB << 20})
		if rec.PortLo != 10000 || rec.PortHi != 65535 || rec.FinTimeout != 15 || rec.TWReuse != 1 {
			t.Errorf("ram=%dMB: ports/fin/tw = %d-%d/%d/%d, want 10000-65535/15/1",
				c.ramMB, rec.PortLo, rec.PortHi, rec.FinTimeout, rec.TWReuse)
		}
		if rec.ConntrackMax != c.wantCT || rec.TWBuckets != c.wantCT {
			t.Errorf("ram=%dMB: conntrack/tw = %d/%d, want %d", c.ramMB, rec.ConntrackMax, rec.TWBuckets, c.wantCT)
		}
	}
	// Monotonic in RAM within the clamp band.
	a := computeOptimalTuning(sysmon.Limits{}, sysmon.MemStat{TotalBytes: 8192 << 20})
	b := computeOptimalTuning(sysmon.Limits{}, sysmon.MemStat{TotalBytes: 16384 << 20})
	if b.ConntrackMax <= a.ConntrackMax {
		t.Errorf("conntrack should grow with RAM: 8GiB=%d 16GiB=%d", a.ConntrackMax, b.ConntrackMax)
	}
	// Falls back to Limits.MemTotalBytes when MemStat is empty.
	if got := computeOptimalTuning(sysmon.Limits{MemTotalBytes: 8192 << 20}, sysmon.MemStat{}).ConntrackMax; got != 8192*64 {
		t.Errorf("fallback to Limits RAM: conntrack = %d, want %d", got, 8192*64)
	}
}

func TestSettingsOptimizationCard(t *testing.T) {
	h, _, ws := newSchedTestHandler(t)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/settings", nil)
	req.AddCookie(&http.Cookie{Name: activeWSCookie, Value: ws.ID})
	h.Settings(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /settings: HTTP %d", rec.Code)
	}
	body := rec.Body.String()

	for _, want := range []string{
		"/settings/optimize/run", // fast re-optimize endpoint
		"__reoptPoll",            // the poll loop
		"/monitor/calibrate",     // deep calibration reuses the harness
		"Fast re-optimize",       // section label
		"Deep calibration",       // section label
		`id="reoptBtn"`,          // the button
		"at least 3 targets",     // the deep-calibration gate (0 targets in a fresh ws)
	} {
		if !strings.Contains(body, want) {
			t.Errorf("Settings page missing %q", want)
		}
	}
	// A fresh test box has no scanner-tune helper → the card renders disabled.
	if !strings.Contains(body, `id="reoptBtn"`) || !strings.Contains(body, "disabled") {
		t.Error("re-optimize button should render disabled when the helper is unavailable")
	}
}

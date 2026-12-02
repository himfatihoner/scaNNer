package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"scanner/internal/models"
)

func TestMemReserveClampAndDefault(t *testing.T) {
	// Out-of-range (incl. unset/0) resets to the built-in default.
	for _, in := range []float64{0, 0.04, 0.6, -1, 1.5} {
		SetMemReserve(in)
		if got := currentMemReserve(); got != defaultMemReserve {
			t.Errorf("SetMemReserve(%v) → %v, want default %v", in, got, defaultMemReserve)
		}
	}
	// Valid reserves are kept verbatim.
	for _, in := range []float64{0.05, 0.15, 0.30, 0.50} {
		SetMemReserve(in)
		if got := currentMemReserve(); got != in {
			t.Errorf("SetMemReserve(%v) → %v, want %v", in, got, in)
		}
	}
	SetMemReserve(defaultMemReserve) // restore for any later governor-dependent test
}

func TestMemGovTiers(t *testing.T) {
	hard, soft, clear := memGovTiers(0.15)
	if hard != 0.15 {
		t.Errorf("hard = %v, want 0.15 (abort AT the reserve)", hard)
	}
	if !(hard < soft && soft < clear) {
		t.Errorf("tiers must strictly increase: hard=%v soft=%v clear=%v", hard, soft, clear)
	}
	// A reserve BELOW the OOM floor is floored there — lowering the reserve never
	// weakens OOM safety (the abort still fires with ~12% free).
	if h, _, _ := memGovTiers(0.05); h != memGovOOMFloor {
		t.Errorf("hard for a 5%% reserve = %v, want the OOM floor %v", h, memGovOOMFloor)
	}
}

func TestEffectiveMemReservePercentDefault(t *testing.T) {
	if got := (models.AppSettings{MemReservePercent: 0}).EffectiveMemReservePercent(); got != 15 {
		t.Errorf("unset reserve → %d, want default 15", got)
	}
	if got := (models.AppSettings{MemReservePercent: 99}).EffectiveMemReservePercent(); got != 15 {
		t.Errorf("out-of-range reserve → %d, want default 15", got)
	}
	if got := (models.AppSettings{MemReservePercent: 25}).EffectiveMemReservePercent(); got != 25 {
		t.Errorf("valid reserve → %d, want 25", got)
	}
}

func TestSettingsShowsMemReserveField(t *testing.T) {
	h, _, ws := newSchedTestHandler(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/settings", nil)
	req.AddCookie(&http.Cookie{Name: activeWSCookie, Value: ws.ID})
	h.Settings(rec, req)
	if rec.Code != 200 {
		t.Fatalf("GET /settings: HTTP %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{`name="mem_reserve_percent"`, "App Memory Reserve"} {
		if !strings.Contains(body, want) {
			t.Errorf("Settings page missing %q", want)
		}
	}
}

package handlers

// Safety guarantee for the net-tier calibration wiring: an UN-calibrated network
// module keeps the operator's conservative "Network Max Concurrent" default (no
// behavior change); only a calibration sweep (forced) or a persisted measured
// profile makes capacity.Recommend take over.

import (
	"testing"

	"scanner/internal/capacity"
)

func TestNetTierConcurrencyStaysSafeUntilCalibrated(t *testing.T) {
	h, _, _ := newSchedTestHandler(t)
	s := h.db.GetSettings()
	def := s.EffectiveNetworkMaxConcurrent()
	if def <= 0 {
		t.Fatalf("expected a positive network default, got %d", def)
	}

	capacity.ClearForced()
	// Un-calibrated (not forced, not measured) → EXACTLY the operator default.
	if got := h.netTierConcurrency("portservice", s); got != def {
		t.Errorf("un-calibrated portservice = %d, want operator default %d (must be unchanged)", got, def)
	}
	if got := h.netTierConcurrency("hostdiscovery", s); got != def {
		t.Errorf("un-calibrated hostdiscovery = %d, want operator default %d", got, def)
	}

	// While a calibration sweep pins the level, it follows the swept value.
	capacity.SetForced("portservice", 9)
	defer capacity.SetForced("portservice", 0)
	if got := h.netTierConcurrency("portservice", s); got != 9 {
		t.Errorf("forced portservice = %d, want the swept 9", got)
	}
	// A different net module not being swept stays on the safe default.
	if got := h.netTierConcurrency("hostdiscovery", s); got != def {
		t.Errorf("hostdiscovery during a portservice sweep = %d, want %d (unaffected)", got, def)
	}
}

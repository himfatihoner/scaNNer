package handlers

// Regression tests for three fixes:
//   1. calibration self-launch: every calibSpecs module has an in-process Run
//      handler, and launchForProfiling returns a scan id (not the HTTPS "400")
//   2. vuln-rescan / internal scans: origin!='user' rows are hidden from the
//      operator-facing listers but still reachable by id
//   3. advancedweb partial-save trim: completed stages' heavy Result is dropped,
//      the running stage's is kept, labels/status preserved, original untouched

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"scanner/internal/modules/advancedweb"
)

func TestGetScanMetaOmitsResultBlob(t *testing.T) {
	_, db, ws := newSchedTestHandler(t)
	s, err := db.CreateScan(ws.ID, "corsscan", "{}", 3)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	big := `{"x":"` + strings.Repeat("A", 100000) + `"}`
	db.UpdateScanResult(s.ID, big) // scan is pending → the write applies

	full, err := db.GetScan(s.ID)
	if err != nil || full.Result == "" {
		t.Fatalf("GetScan should still carry the result blob: %v", err)
	}
	meta, err := db.GetScanMeta(s.ID)
	if err != nil {
		t.Fatalf("GetScanMeta: %v", err)
	}
	// The whole point of the UI-lag fix: the ~2s status poll must NOT load the
	// (up to 200MB) result blob on every tick.
	if meta.Result != "" {
		t.Error("GetScanMeta must NOT load the result blob (that was the UI-lag cause)")
	}
	// …but it must still carry everything writeScanStatus renders.
	if meta.Status != full.Status || meta.ProgressTotal != full.ProgressTotal {
		t.Error("GetScanMeta must carry status + progress for the live status poll")
	}
}

func TestCalibRunHandlersCoverCalibSpecs(t *testing.T) {
	for mod := range calibSpecs {
		if calibRunHandlers[mod] == nil {
			t.Errorf("calibSpecs has %q but calibRunHandlers has no in-process Run handler for it", mod)
		}
	}
}

func TestLaunchForProfilingInProcess(t *testing.T) {
	h, _, ws := newSchedTestHandler(t)
	spec, ok := calibSpecs["corsscan"]
	if !ok {
		t.Skip("corsscan not in calibSpecs")
	}
	// In-process launch must create a scan and hand back its id — the whole point
	// of the fix (the old http:// self-POST hit the HTTPS listener → 400, no id).
	id, err := h.launchForProfiling(ws.ID, "corsscan", spec, []string{"http://127.0.0.1:9"})
	if err != nil {
		t.Fatalf("launchForProfiling: %v (the in-process launch must not fail like the old HTTPS 400)", err)
	}
	if id == "" {
		t.Fatal("launchForProfiling returned an empty scan id")
	}
	if s, e := h.db.GetScan(id); e != nil || s == nil {
		t.Errorf("the launched scan row should exist: %v", e)
	}
	// Tear down the async scan goroutine (bogus target fails instantly anyway).
	h.scanMgr.Cancel(id)
	h.db.DeleteScan(id)
}

func TestScanOriginHiddenFromListers(t *testing.T) {
	_, db, ws := newSchedTestHandler(t)

	userScan, err := db.CreateScan(ws.ID, "corsscan", "{}", 1)
	if err != nil {
		t.Fatalf("create user scan: %v", err)
	}
	rescan, err := db.CreateScan(ws.ID, "corsscan", "{}", 1)
	if err != nil {
		t.Fatalf("create rescan: %v", err)
	}
	if err := db.SetScanOrigin(rescan.ID, "rescan"); err != nil {
		t.Fatalf("SetScanOrigin: %v", err)
	}

	// Operator listers must show the user scan and hide the rescan.
	for _, lister := range []struct {
		name string
		lite bool
	}{{"ListScans", false}, {"ListScansLite", true}} {
		var ids map[string]bool
		if lister.lite {
			rows, _ := db.ListScansLite(ws.ID, "")
			ids = map[string]bool{}
			for _, s := range rows {
				ids[s.ID] = true
			}
		} else {
			rows, _ := db.ListScans(ws.ID, "")
			ids = map[string]bool{}
			for _, s := range rows {
				ids[s.ID] = true
			}
		}
		if !ids[userScan.ID] {
			t.Errorf("%s should include the user scan", lister.name)
		}
		if ids[rescan.ID] {
			t.Errorf("%s must NOT include the origin='rescan' scan (it litters the scan history)", lister.name)
		}
	}
	// …but reconcile/teardown must still reach it by id.
	if s, err := db.GetScan(rescan.ID); err != nil || s == nil {
		t.Errorf("GetScan must still find the rescan by id (reconcile needs it): %v", err)
	}
}

func TestTrimSuiteSnapshotForSave(t *testing.T) {
	r := &advancedweb.ScanResult{
		Stages: map[advancedweb.Stage]*advancedweb.StageResult{
			"nuclei":   {Status: advancedweb.StatusRunning, Message: "running", Result: json.RawMessage(`{"findings":"heavy-running"}`)},
			"cvematch": {Status: advancedweb.StatusDone, Message: "125 matches", Result: json.RawMessage(`{"matches":"heavy-done"}`)},
		},
	}
	out := trimSuiteSnapshotForSave(r)
	if out.Stages["nuclei"].Result == nil {
		t.Error("the RUNNING stage must keep its Result (so live findings still stream)")
	}
	if out.Stages["cvematch"].Result != nil {
		t.Error("a COMPLETED stage's heavy Result must be dropped to stay under the save cap")
	}
	if out.Stages["cvematch"].Message != "125 matches" || out.Stages["cvematch"].Status != advancedweb.StatusDone {
		t.Error("the completed stage must keep its Status/Message so the timeline advances")
	}
	// The original must be untouched (we marshal the full blob at finalize).
	if r.Stages["cvematch"].Result == nil {
		t.Error("trim must NOT mutate the original snapshot")
	}
}

// compile-time: the calib handler map values match the http.HandlerFunc shape.
var _ = func() func(*Handler, http.ResponseWriter, *http.Request) { return calibRunHandlers["corsscan"] }

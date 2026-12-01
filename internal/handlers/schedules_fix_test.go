package handlers

// Regression tests for the scheduled-scan fixes:
//   A) editing a PAUSED schedule must not silently re-enable it (ScheduleCreate
//      reused for edit hardcoded Enabled:true and never restored existing.Enabled);
//   B) deleting is workspace-scoped and reports rows affected (no silent dead button);
//   C) ResetWorkspace must also clear scheduled_scans (else they keep firing into a
//      freshly-cleared workspace and "reappear from nowhere" after an update/restart).

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"scanner/internal/database"
	"scanner/internal/models"
	"scanner/internal/modules"
)

func newSchedTestHandler(t *testing.T) (*Handler, *database.DB, *models.Workspace) {
	t.Helper()
	db, err := database.New(t.TempDir() + "/t.db")
	if err != nil {
		t.Fatalf("db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	ws, err := db.CreateWorkspace("t", "")
	if err != nil {
		t.Fatalf("workspace: %v", err)
	}
	h, err := New(modules.NewRegistry(), db, "../../web/templates")
	if err != nil {
		t.Fatalf("handler: %v", err)
	}
	return h, db, ws
}

func TestScheduleEditKeepsPaused(t *testing.T) {
	h, db, ws := newSchedTestHandler(t)
	s := &models.ScheduledScan{
		ID: "sched-pause-1", WorkspaceID: ws.ID, Module: "portservice", Config: "{}",
		Kind: models.ScheduleRecurring, RecurKind: models.RecurInterval, IntervalSeconds: 6 * 3600,
		Enabled: true,
	}
	if err := db.CreateScheduledScan(s); err != nil {
		t.Fatalf("create: %v", err)
	}
	db.SetScheduleEnabled(s.ID, false, nil) // operator pauses it

	// Edit → Save (ScheduleCreate with id set). Must keep it paused.
	form := url.Values{}
	form.Set("id", s.ID)
	form.Set("module", "portservice")
	form.Set("config", "{}")
	form.Set("label", "edited")
	form.Set("kind", models.ScheduleRecurring)
	form.Set("recur_kind", models.RecurInterval)
	form.Set("interval_n", "6")
	form.Set("interval_unit", "hours")
	req := httptest.NewRequest("POST", "/schedules/create", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: activeWSCookie, Value: ws.ID})
	h.ScheduleCreate(httptest.NewRecorder(), req)

	got, err := db.GetScheduledScan(s.ID)
	if err != nil {
		t.Fatalf("get after edit: %v", err)
	}
	if got.Enabled {
		t.Error("REGRESSION: editing a PAUSED schedule silently re-enabled it")
	}
	if got.Label != "edited" {
		t.Errorf("edit should still persist other fields; label=%q want %q", got.Label, "edited")
	}
}

func TestDeleteScheduledScanWorkspaceScoped(t *testing.T) {
	_, db, ws := newSchedTestHandler(t)
	s := &models.ScheduledScan{ID: "sched-del-1", WorkspaceID: ws.ID, Module: "portservice", Config: "{}", Kind: models.ScheduleOnce, Enabled: true}
	if err := db.CreateScheduledScan(s); err != nil {
		t.Fatalf("create: %v", err)
	}
	// Wrong workspace → 0 rows, row survives.
	if n, err := db.DeleteScheduledScan(s.ID, "some-other-ws"); err != nil || n != 0 {
		t.Fatalf("wrong-ws delete: n=%d err=%v (want 0,nil)", n, err)
	}
	if _, err := db.GetScheduledScan(s.ID); err != nil {
		t.Fatal("schedule must survive a wrong-workspace delete")
	}
	// Matching workspace → 1 row, gone.
	if n, err := db.DeleteScheduledScan(s.ID, ws.ID); err != nil || n != 1 {
		t.Fatalf("scoped delete: n=%d err=%v (want 1,nil)", n, err)
	}
	if _, err := db.GetScheduledScan(s.ID); err == nil {
		t.Error("schedule must be gone after a matching-workspace delete")
	}
}

func TestScheduleDeleteHandlerRemovesIt(t *testing.T) {
	h, db, ws := newSchedTestHandler(t)
	s := &models.ScheduledScan{ID: "sched-h-del", WorkspaceID: ws.ID, Module: "portservice", Config: "{}", Kind: models.ScheduleOnce, Enabled: true}
	if err := db.CreateScheduledScan(s); err != nil {
		t.Fatalf("create: %v", err)
	}
	form := url.Values{}
	form.Set("id", s.ID)
	req := httptest.NewRequest("POST", "/schedules/delete", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: activeWSCookie, Value: ws.ID})
	rec := httptest.NewRecorder()
	h.ScheduleDelete(rec, req)
	// Success redirects to /schedules (not ?error=delete_failed).
	if loc := rec.Header().Get("Location"); loc != "/schedules" {
		t.Errorf("delete redirect = %q, want /schedules (no error)", loc)
	}
	if _, err := db.GetScheduledScan(s.ID); err == nil {
		t.Error("schedule should be gone after ScheduleDelete")
	}
}

func TestResetWorkspaceClearsSchedules(t *testing.T) {
	_, db, ws := newSchedTestHandler(t)
	s := &models.ScheduledScan{ID: "sched-reset-1", WorkspaceID: ws.ID, Module: "portservice", Config: "{}", Kind: models.ScheduleOnce, Enabled: true}
	if err := db.CreateScheduledScan(s); err != nil {
		t.Fatalf("create: %v", err)
	}
	db.ResetWorkspace(ws.ID)
	if _, err := db.GetScheduledScan(s.ID); err == nil {
		t.Error("ResetWorkspace must also clear scheduled_scans")
	}
}

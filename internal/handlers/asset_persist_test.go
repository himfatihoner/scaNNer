package handlers

import (
	"testing"
	"time"

	"scanner/internal/models"
)

func TestAssetSearchIndexPersistsAcrossRestart(t *testing.T) {
	h, db, ws := newSchedTestHandler(t)
	s, err := db.CreateScan(ws.ID, "httpxfind", "{}", 1)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	db.FinalizeScan(s.ID, `{"services":[{"url":"https://a.test","status_code":200}]}`, "done", models.ScanDone)

	lite, _ := db.ListScansLite(ws.ID, "")
	h.getAssetSearchBlob(ws.ID, lite) // kicks the background build

	deadline := time.Now().Add(10 * time.Second)
	for !h.assetSearchReady(ws.ID, lite) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if !h.assetSearchReady(ws.ID, lite) {
		t.Fatal("index never became ready")
	}

	// Persisted to the DB with the current fingerprint?
	fp, data, ok := db.LoadAssetSearchCache(ws.ID)
	if !ok || data == "" {
		t.Fatal("index was NOT persisted to asset_search_cache")
	}
	if want := assetSearchFingerprint(lite); fp != want {
		t.Fatalf("persisted fp %q != current %q", fp, want)
	}

	// Simulate a process restart: wipe the in-memory cache.
	assetSearchMu.Lock()
	delete(assetSearchCache, ws.ID)
	assetSearchMu.Unlock()

	// Must hydrate from disk SYNCHRONOUSLY (not kick an async re-parse) → ready
	// immediately after the call returns.
	h.getAssetSearchBlob(ws.ID, lite)
	if !h.assetSearchReady(ws.ID, lite) {
		t.Fatal("after restart the index did NOT hydrate from disk — would re-parse every result")
	}
	t.Log("hydrated from disk after restart — no re-parse")
}

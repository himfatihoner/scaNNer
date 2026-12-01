package handlers

// Verifies the /info page was split into a full page (layout + #infoContent) and
// an "info_inner" fragment served on ?partial=1 — so the build-poller does a
// gentle CONTENT swap instead of the old 5s full-page location.reload() loop.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInfoPagePartialSplit(t *testing.T) {
	h, _, ws := newSchedTestHandler(t)

	full := httptest.NewRecorder()
	freq := httptest.NewRequest("GET", "/info", nil)
	freq.AddCookie(&http.Cookie{Name: activeWSCookie, Value: ws.ID})
	h.Info(full, freq)
	if full.Code != 200 {
		t.Fatalf("full /info: HTTP %d", full.Code)
	}
	fb := full.Body.String()
	if !strings.Contains(fb, "</head>") {
		t.Error("full page must include the layout <head>")
	}
	if !strings.Contains(fb, `id="infoContent"`) {
		t.Error("full page must have the #infoContent swap container")
	}
	if !strings.Contains(fb, `id="infoState"`) {
		t.Error("full page must include the info_inner fragment")
	}
	if !strings.Contains(fb, "function poll") {
		t.Error("full page must carry the content-swap poller")
	}
	if strings.Contains(fb, "location.reload") {
		t.Error("the old full-page reload loop must be gone")
	}

	part := httptest.NewRecorder()
	preq := httptest.NewRequest("GET", "/info?partial=1", nil)
	preq.AddCookie(&http.Cookie{Name: activeWSCookie, Value: ws.ID})
	h.Info(part, preq)
	if part.Code != 200 {
		t.Fatalf("partial /info: HTTP %d", part.Code)
	}
	pb := part.Body.String()
	if strings.Contains(pb, "</head>") {
		t.Error("partial must NOT include the layout")
	}
	if !strings.Contains(pb, `id="infoState"`) {
		t.Error("partial must be the info_inner fragment")
	}
	if strings.Contains(pb, "function poll") {
		t.Error("partial must not re-carry the poller (it lives in page_info, so a swap can't re-arm it)")
	}
}

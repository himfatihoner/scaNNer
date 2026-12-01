package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"scanner/internal/capacity"
	scannet "scanner/internal/network"
	"scanner/internal/sysmon"
)

// reoptState tracks the singleton "Fast re-optimize" job: re-detect the
// machine's resources, re-apply the optimal sysctl tuning (via the NOPASSWD
// scanner-tune helper), and recompute per-module concurrency. Unlike the
// calibration harness (CalibrateStart) this sends NO scan traffic and finishes
// in seconds — it is bounded by the single 15s scanner-tune call. The Settings
// UI polls /settings/optimize/status for the before/after result.
type reoptState struct {
	mu sync.Mutex

	running    bool
	startedAt  time.Time
	finishedAt time.Time
	err        string

	before, after sysmon.Limits
	applied       netTuneRec
	recos         []reoptReco
	ipForwardWarn string
	webCap        int
	webCapWarn    string
}

// reoptReco is one module's recommended concurrency before vs after the re-tune.
type reoptReco struct {
	Module   string `json:"module"`
	Before   int    `json:"before"`
	After    int    `json:"after"`
	Measured bool   `json:"measured"`
	Wired    bool   `json:"wired"`
}

var reopt = &reoptState{}

// optimizableModules is the representative set surfaced in the re-optimize
// result table — a spread of the resource classes whose auto-concurrency
// actually moves with the machine's limits.
func optimizableModules() []string {
	return []string{"spider", "direnum", "httpxfind", "secheaders", "corsscan",
		"openredirect", "httpmethods", "wafdetect", "sslscan", "techdetect", "nuclei"}
}

// webCappedModule reports whether a module's runtime concurrency flows through
// applyHTTPTuning (and so is subject to the web_max_concurrent upper cap).
// techdetect/nuclei read capacity.Recommend directly and bypass that cap.
func webCappedModule(m string) bool {
	switch m {
	case "techdetect", "nuclei":
		return false
	}
	return capacityWired(m)
}

// OptimizeRun starts a Fast re-optimize in the background. POST only; 409 if one
// is already running; 400 if the scanner-tune helper isn't installed.
func (h *Handler) OptimizeRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !netTuneAvailable() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "helper_unavailable",
			"message": "The scanner-tune helper is not installed — run scripts/install.sh."})
		return
	}
	reopt.mu.Lock()
	if reopt.running {
		reopt.mu.Unlock()
		http.Error(w, "re-optimize already in progress", http.StatusConflict)
		return
	}
	reopt.running = true
	reopt.startedAt = time.Now()
	reopt.finishedAt = time.Time{}
	reopt.err = ""
	reopt.recos = nil
	reopt.ipForwardWarn = ""
	reopt.webCapWarn = ""
	reopt.mu.Unlock()

	go h.runReoptimize()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"started": true})
}

func (h *Handler) runReoptimize() {
	defer func() {
		reopt.mu.Lock()
		reopt.running = false
		reopt.finishedAt = time.Now()
		reopt.mu.Unlock()
	}()

	before := sysmon.ReadLimits()
	mem := sysmon.ReadMemory()
	if before.MemTotalBytes == 0 && mem.TotalBytes > 0 {
		before.MemTotalBytes = mem.TotalBytes
	}
	rec := computeOptimalTuning(before, mem)

	// Snapshot the per-module recommendations under the OLD limits first.
	beforeRec := map[string]int{}
	for _, m := range optimizableModules() {
		beforeRec[m] = capacity.Recommend(m, before)
	}

	if err := h.applyTuning(rec); err != nil {
		reopt.mu.Lock()
		reopt.err = err.Error()
		reopt.before, reopt.after, reopt.applied = before, before, rec
		reopt.mu.Unlock()
		return
	}

	// Recompute is otherwise automatic (every scan launch re-reads ReadLimits);
	// re-assert the CPU budget defensively so a settings value is honored.
	s := h.db.GetSettings()
	capacity.SetCPUBudget(float64(s.EffectiveMaxCPUPercent()) / 100)

	after := sysmon.ReadLimits()
	if after.MemTotalBytes == 0 && mem.TotalBytes > 0 {
		after.MemTotalBytes = mem.TotalBytes
	}

	recos := make([]reoptReco, 0, len(optimizableModules()))
	for _, m := range optimizableModules() {
		recos = append(recos, reoptReco{
			Module:   m,
			Before:   beforeRec[m],
			After:    capacity.Recommend(m, after),
			Measured: capacity.Measured(m),
			Wired:    capacityWired(m),
		})
	}

	// web_max_concurrent clamp diagnostic: the default 30 silently caps the
	// socket_light default (64) and direnum's hundreds at runtime. Surface it so
	// the operator knows a perfect re-optimize is still being clamped.
	webCap := s.EffectiveWebMaxConcurrent()
	affected, maxAfter := 0, 0
	for _, rc := range recos {
		if webCappedModule(rc.Module) && webCap > 0 && rc.After > webCap {
			affected++
			if rc.After > maxAfter {
				maxAfter = rc.After
			}
		}
	}
	webWarn := ""
	if affected > 0 {
		webWarn = fmt.Sprintf("Web Max Concurrent = %d is capping the machine-aware value (up to %d) for %d web module(s). Clear that field (0 = no cap) or raise it to use the full per-module default.", webCap, maxAfter, affected)
	}

	warn := h.ipForwardWarning()

	reopt.mu.Lock()
	reopt.before, reopt.after, reopt.applied = before, after, rec
	reopt.recos = recos
	reopt.ipForwardWarn = warn
	reopt.webCap = webCap
	reopt.webCapWarn = webWarn
	reopt.mu.Unlock()
}

// ipForwardWarning returns a non-empty message when the killswitch is in play
// but net.ipv4.ip_forward is not 1 — the symptom of an OLD scanner-tune helper
// that dropped the invariant on rewrite. ip_forward is world-readable.
func (h *Handler) ipForwardWarning() string {
	s := h.db.GetSettings()
	if strings.TrimSpace(s.NetworkInterface) == "" && !scannet.IsActive() {
		return "" // killswitch not configured → forwarding doesn't matter
	}
	b, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if v := strings.TrimSpace(string(b)); v != "1" {
		return "net.ipv4.ip_forward is not 1 after the re-tune — the installed scanner-tune helper is an old version that drops it. Redeploy scripts/scanner-tune (via scripts/install.sh); the killswitch namespace egress needs it after a reboot."
	}
	return ""
}

// OptimizeStatus is polled by the Settings UI to render the re-optimize result.
func (h *Handler) OptimizeStatus(w http.ResponseWriter, r *http.Request) {
	reopt.mu.Lock()
	defer reopt.mu.Unlock()
	resp := map[string]any{
		"running":         reopt.running,
		"error":           reopt.err,
		"applied":         reopt.applied,
		"recos":           reopt.recos,
		"ip_forward_warn": reopt.ipForwardWarn,
		"web_cap":         reopt.webCap,
		"web_cap_warn":    reopt.webCapWarn,
		"before":          limitsView(reopt.before),
		"after":           limitsView(reopt.after),
	}
	if !reopt.startedAt.IsZero() {
		resp["started_at"] = reopt.startedAt.Format(time.RFC3339)
		if !reopt.finishedAt.IsZero() {
			resp["finished_at"] = reopt.finishedAt.Format(time.RFC3339)
			resp["duration_sec"] = int(reopt.finishedAt.Sub(reopt.startedAt).Seconds())
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// limitsView is the JSON shape of a Limits snapshot for the before/after panel.
func limitsView(l sysmon.Limits) map[string]any {
	return map[string]any{
		"port_lo":       l.PortRangeLo,
		"port_hi":       l.PortRangeHi,
		"usable_ports":  l.UsablePorts(),
		"fin_timeout":   l.FinTimeout,
		"tw_reuse":      l.TWReuse,
		"conntrack_max": l.ConntrackMax,
		"nofile":        l.NoFile,
		"cores":         l.Cores,
		"mem_total_mb":  l.MemTotalMB(),
	}
}

// optimizeData builds the Settings "Optimization" card context: helper
// availability and whether deep calibration is eligible (active workspace with
// ≥3 targets). available is passed in so netTuneAvailable() isn't probed twice
// per Settings render.
func (h *Handler) optimizeData(r *http.Request, available bool) map[string]any {
	n := 0
	if ws := h.activeWorkspace(r); ws != nil {
		n = len(h.calibTargets(ws.ID))
	}
	return map[string]any{
		"Available":    available,
		"CalibTargets": n,
		"CalibReady":   n >= 3,
	}
}

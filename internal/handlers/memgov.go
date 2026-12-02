package handlers

// Memory governor — the scanner's self-preservation against the kernel
// OOM-killer. A wide scan (e.g. an all-port httpx over ~1800 hosts) can balloon
// resident memory until the kernel SIGKILLs the process; on restart the still-
// "running" scan row gets the generic MarkOrphanedScans "server restarted"
// message, hiding the true cause. This monitor samples system memory every
// second and acts BEFORE that happens, leaving a clear memory-specific reason
// on the aborted scan instead.

import (
	"fmt"
	"log"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"sync/atomic"
	"time"

	"scanner/internal/sysmon"
)

const (
	// 500ms (was 1s): a wide sweep can grow the resident set by GBs/sec, so a
	// 1s tick sometimes read "still OK" and the kernel OOM-killer fired before
	// the next sample — leaving the misleading orphan "server restarted" instead
	// of a clean governed abort. Sampling twice as often gives the governor a
	// real chance to abort BEFORE the kernel does.
	memGovInterval = 500 * time.Millisecond

	// The three tiers are derived from the configurable APP MEMORY RESERVE (the
	// share of RAM always kept free for the web UI + OS, SetMemReserve):
	//   - HARD  = reserve        → abort running scans; they were about to eat
	//                              into the app's reserve (last-resort protection).
	//   - SOFT  = reserve+margin → reclaim OS memory + HOLD new scans so they never
	//                              cross into the reserve in the first place.
	//   - CLEAR = reserve+margin → hysteresis; pressure clears only well above.
	// So "scans can't starve the app": the reserve is admission-controlled, not
	// just defended at the OOM edge. Default reserve 15% ≈ the old 0.12/0.18 tiers.
	memGovSoftMargin  = 0.06
	memGovClearMargin = 0.16
	defaultMemReserve = 0.15 // keep 15% of RAM free for the app unless the operator changes it
	// Hard OOM-safety floor for the abort line: even a very low app reserve aborts
	// with this much RAM free, so the governor still beats the kernel OOM-killer.
	memGovOOMFloor = 0.12
)

// memReserve is the app-memory-reserve fraction (0.05..0.50), read on every
// governor tick. An atomic so SetMemReserve can update it live from Settings.
var memReserve atomic.Value // float64

// SetMemReserve installs the app-memory reserve (fraction of RAM kept free for
// the UI/OS). Out-of-range resets to the default. Raising it protects the app
// more aggressively (scans held/aborted sooner); lowering it lets scans use more.
func SetMemReserve(frac float64) {
	if frac < 0.05 || frac > 0.50 {
		frac = defaultMemReserve
	}
	memReserve.Store(frac)
}

func currentMemReserve() float64 {
	if v, ok := memReserve.Load().(float64); ok && v >= 0.05 && v <= 0.50 {
		return v
	}
	return defaultMemReserve
}

// memGovTiers derives the three governor thresholds (as MemAvailable fractions)
// from the app reserve: HARD abort at the reserve, SOFT reclaim+hold a margin
// above it, CLEAR (hysteresis) further above. The abort line is floored at
// memGovOOMFloor so lowering the reserve can protect the app LESS but never
// weakens OOM safety — a tiny reserve still aborts with the old ~12%-free
// headroom before the kernel OOM-killer can fire between 500ms ticks.
func memGovTiers(reserve float64) (hard, soft, clear float64) {
	hard = reserve
	if hard < memGovOOMFloor {
		hard = memGovOOMFloor
	}
	soft = hard + memGovSoftMargin
	clear = hard + memGovClearMargin
	return
}

// memPressure is set while the governor sees low memory; dispatchQueuedScans
// consults it so no NEW scan is launched into a memory-starved box.
var memPressure atomic.Bool

// MemoryPressure reports whether the governor currently sees low available RAM
// (available dropped into reserve+margin), so new scans must wait.
func MemoryPressure() bool { return memPressure.Load() }

// StartMemoryGovernor launches the memory self-preservation loop. Two tiers,
// both keyed off MemAvailable (the kernel's own allocatable-without-swap
// estimate — the best OOM predictor, and it also covers off-heap growth from
// scan subprocesses that GOMEMLIMIT can't see):
//
//   - SOFT (avail < reserve+margin): force-reclaim OS memory (GC + FreeOSMemory)
//     and raise memPressure so the queue holds NEW scans — the app's reserve is
//     admission-controlled, so scans are stopped BEFORE they reach it.
//   - HARD (avail < reserve): abort every RUNNING scan with a clear memory reason
//     (last-resort protection of the reserve), so the operator sees the real
//     cause, not "server restarted".
//
// The reserve is configurable (SetMemReserve / Settings → App memory reserve).
func (h *Handler) StartMemoryGovernor() {
	if sysmon.ReadMemory().TotalBytes <= 0 {
		return // non-Linux / unreadable — nothing to govern
	}
	go func() {
		tick := time.NewTicker(memGovInterval)
		defer tick.Stop()
		soft := false
		for range tick.C {
			m := sysmon.ReadMemory()
			if m.TotalBytes <= 0 {
				continue
			}
			avail := m.AvailFrac()
			pct := int(avail * 100)
			reserve := currentMemReserve()
			hardAvail, softAvail, clearAvail := memGovTiers(reserve)

			switch {
			case avail < hardAvail:
				// Critical — abort running scans before the kernel does it for us.
				// Attach a self-diagnosing breakdown so a repeat failure tells us
				// WHAT ballooned without needing a profiler or logs on the box:
				//   - high Go-heap MB  → in-process buffers/results (GOMEMLIMIT's job)
				//   - RSS ≫ heap       → off-heap: goroutine stacks, cgo/DNS OS threads,
				//                         socket buffers — which GOMEMLIMIT can't bound
				//   - huge goroutine/thread counts → a concurrency/leak problem
				// runFullMode's terminal "done" progress is guarded by !opts.Done(),
				// so this reason survives in progress_msg instead of being overwritten.
				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				ngo := runtime.NumGoroutine()
				nthr := pprof.Lookup("threadcreate").Count()
				reason := fmt.Sprintf("Scan aborted — the server was almost out of memory (%d%% RAM free; RSS %d MB, Go heap %d MB, %d goroutines, %d OS threads). Narrow the scope: fewer hosts, a smaller port range, or a lower \"Max concurrent\". [If RSS ≫ Go heap the growth is off-heap: sockets / DNS threads / goroutine stacks.]",
					pct, m.RSSBytes>>20, ms.HeapInuse>>20, ngo, nthr)
				if ids := h.scanMgr.CancelAll(reason); len(ids) > 0 {
					log.Printf("⚠ MEMORY CRITICAL: %d%% free — aborted %d scan(s); RSS %dMB heap %dMB goroutines %d threads %d",
						pct, len(ids), m.RSSBytes>>20, ms.HeapInuse>>20, ngo, nthr)
					for _, id := range ids {
						h.db.MarkScanError(id, reason)
					}
				}
				runtime.GC()
				debug.FreeOSMemory()
				memPressure.Store(true)
				soft = true

			case avail < softAvail:
				if !soft {
					log.Printf("⚠ MEMORY LOW: %d%% RAM free (app reserve %d%%) — reclaiming and holding new scans", pct, int(reserve*100))
				}
				runtime.GC()
				debug.FreeOSMemory()
				memPressure.Store(true)
				soft = true

			default:
				if soft && avail > clearAvail {
					log.Printf("MEMORY: %d%% RAM free — pressure cleared", pct)
					memPressure.Store(false)
					soft = false
				}
			}
		}
	}()
}

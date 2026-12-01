package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"scanner/internal/sysmon"
)

// The install script drops the sudoers-allowlisted helper here (root:root 0755).
const scannerTunePath = "/usr/local/sbin/scanner-tune"

// netTuneRec is the recommended sysctl target set surfaced in the Settings
// "Network Tuning" panel and applied by "Fast re-optimize". The ephemeral-port
// knobs are near-max constants; conntrack_max/tw_buckets are derived from RAM.
type netTuneRec struct {
	PortLo       int `json:"port_lo"`
	PortHi       int `json:"port_hi"`
	FinTimeout   int `json:"fin_timeout"`
	TWReuse      int `json:"tw_reuse"`
	ConntrackMax int `json:"conntrack_max"`
	TWBuckets    int `json:"tw_buckets"`
}

// Conntrack/tw-buckets sizing from RAM: ~64 tracked connections per MB, floored
// at the historical install default and capped so a huge box can't request an
// absurd table. All outputs stay inside scanner-tune's validation ranges.
const (
	conntrackPerMB = 64
	conntrackFloor = 262144
	conntrackCeil  = 4194304
)

// computeOptimalTuning derives the optimal sysctl target set for THIS machine:
// a near-max ephemeral-port range + short fin_timeout (fixed, already optimal),
// and RAM-scaled conntrack_max/tw_buckets. Replaces the old hard-coded set so
// re-optimize and install-time tuning agree and adapt to a resource upgrade.
func computeOptimalTuning(l sysmon.Limits, m sysmon.MemStat) netTuneRec {
	rec := netTuneRec{PortLo: 10000, PortHi: 65535, FinTimeout: 15, TWReuse: 1, ConntrackMax: conntrackFloor, TWBuckets: conntrackFloor}
	totalMB := m.TotalBytes >> 20
	if totalMB <= 0 {
		totalMB = l.MemTotalBytes >> 20
	}
	if totalMB > 0 {
		ct := int(totalMB) * conntrackPerMB
		if ct < conntrackFloor {
			ct = conntrackFloor
		}
		if ct > conntrackCeil {
			ct = conntrackCeil
		}
		rec.ConntrackMax = ct
		rec.TWBuckets = ct
	}
	return rec
}

func recommendedTuning() netTuneRec {
	return computeOptimalTuning(sysmon.ReadLimits(), sysmon.ReadMemory())
}

// applyTuning pushes a full tuning set through the sudoers-allowlisted
// scanner-tune helper (all six keys, so the result is deterministic — unlike
// SettingsNetworkTune which preserves blanks). Used by "Fast re-optimize".
func (h *Handler) applyTuning(rec netTuneRec) error {
	args := []string{
		scannerTunePath,
		"port_lo=" + strconv.Itoa(rec.PortLo),
		"port_hi=" + strconv.Itoa(rec.PortHi),
		"fin_timeout=" + strconv.Itoa(rec.FinTimeout),
		"tw_reuse=" + strconv.Itoa(rec.TWReuse),
		"conntrack_max=" + strconv.Itoa(rec.ConntrackMax),
		"tw_buckets=" + strconv.Itoa(rec.TWBuckets),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "sudo", append([]string{"-n"}, args...)...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return errors.New(msg)
	}
	return nil
}

// netTuneAvailable reports whether the helper is installed AND sudo can invoke
// it without a password (i.e. the install script's sudoers drop-in is present).
func netTuneAvailable() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Probe by actually RUNNING the helper's no-op `--check` mode via sudo -n.
	// This exercises the exact NOPASSWD run-path the Apply button uses, so it is
	// true iff Apply will work. Do NOT use `sudo -n -l <path>`: listing a rule
	// requires authentication even when running the command does not, so from
	// the service's TTY-less, credential-cache-less context it returns a false
	// "not installed" (while an interactive shell with cached sudo creds passes).
	return exec.CommandContext(ctx, "sudo", "-n", scannerTunePath, "--check").Run() == nil
}

// SettingsNetworkTune applies operator-edited sysctl network-tuning values via
// the sudoers-allowlisted scanner-tune helper, then redirects back to Settings.
// Per-module capacity recommendations recompute automatically on the next scan
// launch (capacity.Recommend reads live sysmon.Limits each call), so no explicit
// recompute step is needed.
func (h *Handler) SettingsNetworkTune(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	args := []string{scannerTunePath}
	for _, k := range []string{"port_lo", "port_hi", "fin_timeout", "tw_reuse", "conntrack_max", "tw_buckets"} {
		v := strings.TrimSpace(r.FormValue(k))
		if v == "" {
			continue
		}
		if _, err := strconv.Atoi(v); err != nil { // client-side numeric guard; helper re-validates
			continue
		}
		args = append(args, k+"="+v)
	}
	if len(args) == 1 {
		http.Redirect(w, r, "/settings?error=nettune_no_values#nettune", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	// Local privileged helper (not scan traffic) → direct exec, not shared.Command.
	out, err := exec.CommandContext(ctx, "sudo", append([]string{"-n"}, args...)...).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		if len(msg) > 200 {
			msg = msg[:200]
		}
		http.Redirect(w, r, "/settings?error=nettune_failed&msg="+url.QueryEscape(msg)+"#nettune", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/settings?success=nettune_applied#nettune", http.StatusSeeOther)
}

// netTuneData builds the template context for the Settings "Network Tuning"
// panel: current live limits, the recommended targets, helper availability, and
// the apply-result flash from the redirect.
func netTuneData(r *http.Request) map[string]any {
	l := sysmon.ReadLimits()
	m := map[string]any{
		"Current":   l,
		"Rec":       recommendedTuning(),
		"Available": netTuneAvailable(),
		"Tuned":     l.UsablePorts() >= 50000 && l.FinTimeout <= 30,
	}
	if r.URL.Query().Get("success") == "nettune_applied" {
		m["OK"] = true
	}
	if e := r.URL.Query().Get("error"); strings.HasPrefix(e, "nettune") {
		msg := r.URL.Query().Get("msg")
		if msg == "" {
			msg = e
		}
		m["Err"] = msg
	}
	return m
}

package handlers

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"scanner/internal/capacity"
	"scanner/internal/database"
	"scanner/internal/i18n"
	"scanner/internal/models"
	"scanner/internal/modules"
	"scanner/internal/modules/shared"
	scannet "scanner/internal/network"
	"scanner/internal/sysmon"
)

const activeWSCookie = "scanner_active_ws"

// langCookie holds the per-visitor UI language ("en" | "tr"). It is the
// per-request source of truth (read in baseData/render); for logged-in users it
// is kept in sync with the account's stored preference.
const langCookie = "scanner_lang"

// Handler holds dependencies for HTTP handlers
type Handler struct {
	registry *modules.Registry
	db       *database.DB
	// templates is parsed ONCE PER LANGUAGE ("en","tr"), each tree carrying a
	// FuncMap whose text-emitting funcs (T/Thtml/Tn, vulnReport, …) are bound to
	// that language. render() picks the tree by the request's Lang, so a
	// {{T "…"}} inside any partial localizes correctly with no .Lang threading.
	templates     map[string]*template.Template
	scanMgr       *ScanManager
	secureCookies bool // Secure flag on the session cookie (true when serving HTTPS)
}

// ScanMgr exposes the manager so external bootstrap code (cmd/scanner)
// can wire the killswitch monitor's CancelAll callback without poking
// at unexported state.
func (h *Handler) ScanMgr() *ScanManager { return h.scanMgr }

// formErrorMsg maps a ?error=<code> query param to its English message (the
// i18n msgid). Returns "" for unknown/empty codes; the friendlyFormError
// FuncMap wrapper handles those and runs the result through i18n.T.
func formErrorMsg(code string) string {
	switch code {
	case "no_urls", "no_targets", "no_target", "no_hosts", "no_domains":
		return "No targets were submitted. Enter at least one target before launching the scan."
	case "no_ports":
		return "Custom Ports mode needs a valid port list or range (e.g. 80,443,8000-8100)."
	case "no_queries":
		return "No search queries were submitted."
	case "no_tokens":
		return "No JWT tokens were submitted."
	case "no_token":
		return "A required API token is missing. Set it in Settings before launching this scan."
	case "no_serper_key":
		return "A Serper.dev API key is required for this module. Add it in Settings → API Keys before launching."
	case "no_subdomains":
		return "No subdomains were submitted."
	case "no_seed", "no_seeds":
		return "No seed URL was submitted."
	case "no_login":
		return "Login URL is required."
	case "no_creds", "no_credentials":
		return "Credentials are required (username/password or hash)."
	case "no_users":
		return "Username list is empty. Provide either a single username or a username list."
	case "no_passes":
		return "Password list is empty. Provide at least one candidate password."
	case "bad_protocol":
		return "Selected protocol is not supported. Choose SSH, FTP, RDP, SMB, MSSQL, MySQL, PostgreSQL, VNC, LDAP, or Telnet."
	case "no_dc", "no_domain":
		return "Domain Controller or domain name is required."
	case "spray_needs_threshold":
		return "Password Spray is enabled but no lockout threshold was provided. Enter a lockout threshold (or disable Password Spray) before launching."
	case "no_probe_selected":
		return "Select at least one probe type (cache poisoning and/or HTTP smuggling) before launching."
	case "v3_missing_auth":
		return "SNMPv3 auth level requires an Auth Password of at least 8 characters. Fill it in (or switch to noAuthNoPriv) before launching."
	case "v3_missing_priv":
		return "SNMPv3 authPriv requires a Priv Password of at least 8 characters. Fill it in (or drop to authNoPriv) before launching."
	case "db_error":
		return "The scan could not be saved to the database. Check the server logs."
	case "invalid_url", "bad_url":
		return "One or more URLs were malformed. Use the http(s):// prefix."
	case "invalid_target", "bad_target", "unsafe_target":
		return "One or more targets were rejected — each must be a valid URL, IP, or domain with no shell or flag characters."
	case "invalid_method":
		return "HTTP method value is not one of GET/POST/BOTH."
	case "method_not_allowed":
		return "Run endpoint requires POST."
	case "tool_missing":
		return "An external tool required by this module is not installed. Check the startup banner."
	case "too_many_tasks":
		return "Too many scan tasks (targets × ports) — reduce target count or port range."
	case "too_many_urls":
		return "Too many target URLs submitted. Limit is 500 per scan — split the list across multiple runs."
	case "too_many_ports":
		return "Port range too large — narrow the range (max 1024 ports per scan)."
	case "too_many_targets":
		return "Target list is too large — reduce the number of entries or narrow each CIDR (aggregate cap is 65 536 hosts and 256 lines)."
	case "cidr_too_large":
		return "One of the supplied CIDRs is wider than /16. Split it into /16-or-narrower blocks before launching."
	case "bad_ports":
		return "Custom / Range port spec is malformed — use comma-separated ports or a hyphen range (e.g. 80,443 or 1-1024)."
	case "httpx_custom_ports_required":
		return "Custom HTTPX port spec is required when HTTPX mode is set to Custom. Enter a comma-separated list (e.g. 80,443,8080-8090)."
	case "httpx_custom_ports_invalid":
		return "Custom HTTPX port spec could not be parsed — use comma-separated ports or ranges (e.g. 80,443,8080-8090)."
	case "no_stages":
		return "At least one suite stage must be enabled before launching the scan."
	case "no_mask":
		return "Select at least one character class for every mask position before launching."
	case "too_many_charsets":
		return "This mask needs more than 4 distinct multi-class/custom character sets, which hashcat can't support (it has only -1..-4). Simplify so at most 4 positions use a multi-class or custom set — single-class and all-four (?a) positions are free."
	case "bad_mask_len":
		return "Mask length must be between 1 and 16 (and min ≤ max for a range)."
	case "no_substring":
		return "Enter the known substring (the consecutive characters you already know) for the known-substring attack."
	case "bad_sub_range":
		return "Total password length must be 1–16, at least as long as the known substring, and min ≤ max."
	case "sub_range_wide":
		return "That length range generates too many masks (over 128 positions). Narrow the length range or the known substring."
	case "no_hashes":
		return "Paste at least one hash (or upload a hash file) before launching."
	case "no_wordlist":
		return "Select or upload a wordlist for the dictionary attack."
	}
	return ""
}

// New creates a new Handler
// ConfigKV is one display row of a scan's launch configuration, pre-formatted
// for the default-collapsed "Scan configuration" panel (scan_actions.html).
type ConfigKV struct {
	Label string
	Value string
}

// sensitiveConfigKey reports whether a config key's value should be redacted in
// the UI. Most credential fields are already blanked before persisting (e.g.
// smbenum clears Password), but this is defense in depth so a secret that ever
// slips into a stored config never renders on the results page.
func sensitiveConfigKey(k string) bool {
	k = strings.ToLower(k)
	for _, s := range []string{"password", "passwd", "secret", "token", "api_key", "apikey", "serper"} {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

// prettyConfigLabel turns a snake/kebab config key into a human label:
// "max_depth" -> "Max depth", "smart-scan" -> "Smart scan".
func prettyConfigLabel(k string) string {
	s := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(k, "_", " "), "-", " "))
	if s == "" {
		return k
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// capConfigList joins list items with ", " but bounds the output to ~20 items /
// ~300 chars, appending "+N more" so a 500-entry target/url list stays
// glanceable in the collapsed panel.
func capConfigList(parts []string) string {
	const maxItems, maxChars = 20, 300
	shown, extra := parts, 0
	if len(parts) > maxItems {
		shown = parts[:maxItems]
		extra = len(parts) - maxItems
	}
	s := strings.Join(shown, ", ")
	if len(s) > maxChars {
		s = s[:maxChars] + "…"
	}
	if extra > 0 {
		s += fmt.Sprintf(" +%d more", extra)
	}
	return s
}

// formatConfigValue renders one decoded JSON config value as a compact string.
// Scalars print inline; arrays join (capped); objects fall back to compact JSON.
func formatConfigValue(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case bool:
		if t {
			return "true"
		}
		return "false"
	case float64:
		// JSON numbers decode to float64; print whole numbers without ".0".
		if t == math.Trunc(t) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case []interface{}:
		parts := make([]string, 0, len(t))
		for _, e := range t {
			parts = append(parts, formatConfigValue(e))
		}
		return capConfigList(parts)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Sprintf("%v", v)
		}
		return string(b)
	}
}

// scanConfigRows parses a scan's persisted launch-config JSON into sorted,
// prettified, secret-redacted rows for the "Scan configuration" results panel.
// Returns nil for empty/unparseable config so the panel hides itself. The
// config shape varies per module, so this treats it as arbitrary JSON and drops
// noise (null / empty string / empty array), keeping false/0 (meaningful knobs).
func scanConfigRows(configJSON string) []ConfigKV {
	configJSON = strings.TrimSpace(configJSON)
	if configJSON == "" || configJSON == "{}" {
		return nil
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(configJSON), &m); err != nil || len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]ConfigKV, 0, len(keys))
	for _, k := range keys {
		v := m[k]
		switch t := v.(type) {
		case nil:
			continue
		case string:
			if strings.TrimSpace(t) == "" {
				continue
			}
		case []interface{}:
			if len(t) == 0 {
				continue
			}
		}
		val := formatConfigValue(v)
		if sensitiveConfigKey(k) {
			val = "••••"
		}
		rows = append(rows, ConfigKV{Label: prettyConfigLabel(k), Value: val})
	}
	if len(rows) == 0 {
		return nil
	}
	return rows
}

// computeAssetVersion returns a short cache-busting token for the static assets
// whose URLs carry ?v= — a 12-hex prefix of sha256(app.css bytes + htmx.min.js
// bytes). Computed once at startup, so any rebuild of those files (or a restart /
// self-update re-exec) yields a new token and the browser re-fetches, while
// /static stays immutable-cacheable. Unreadable (broken install) → a per-restart
// time token so URLs still bust rather than pinning a stale cache forever.
func computeAssetVersion(staticDir string) string {
	h := sha256.New()
	read := false
	for _, f := range []string{"css/app.css", "js/htmx.min.js"} {
		if b, err := os.ReadFile(filepath.Join(staticDir, f)); err == nil {
			h.Write(b)
			read = true
		}
	}
	if !read {
		return strconv.FormatInt(time.Now().Unix(), 36)
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

func New(registry *modules.Registry, db *database.DB, templateDir string) (*Handler, error) {
	// Translation catalogs live in web/i18n (sibling of the templates dir).
	i18n.Load(filepath.Join(filepath.Dir(templateDir), "i18n"))
	// Cache-busting token for the ?v= on /static CSS+JS URLs (see computeAssetVersion).
	assetVer := computeAssetVersion(filepath.Join(filepath.Dir(templateDir), "static"))
	// buildFuncMap produces one FuncMap per language. Text-emitting funcs are
	// bound to `lang`; language-neutral funcs are identical across languages.
	buildFuncMap := func(lang string) template.FuncMap {
		return template.FuncMap{
			// T/Thtml/Tn are the translation entry points for templates. The
			// msgid IS the English source string (gettext-style); English renders
			// it verbatim, other languages look it up in web/i18n/<lang>.json.
			"T":     func(msgid string, args ...interface{}) string { return i18n.T(lang, msgid, args...) },
			"Thtml": func(msgid string, args ...interface{}) template.HTML { return i18n.Thtml(lang, msgid, args...) },
			// Tn's count is interface{} (not int) on purpose: templates call it as
			// {{Tn .SomeCount ...}}, and a shared partial embedded with a dict that
			// omits that key would pass nil to an int param — which html/template
			// rejects as "expected int", ABORTING the whole page render. Coercing
			// here (nil → 0) makes a missing count render "0 …" instead of crashing
			// every stage after it (the Advanced-Web suite regression).
			"Tn": func(n interface{}, singular, plural string, args ...interface{}) string {
				return i18n.Tn(lang, tmplInt(n), singular, plural, args...)
			},
			"targetTypeLabel":   func(t models.TargetType) string { return i18n.T(lang, models.TargetTypeLabel(t)) },
			"moduleDisplayName": func(m string) string { return i18n.T(lang, models.ModuleDisplayName(m)) },
			"isVulnEmitter":     modules.IsVulnEmitter,
			// icon renders an inline SVG (Lucide) by name; see internal/handlers/icons.go.
			"icon": renderIcon,
			// assetVer is the cache-busting token for /static CSS+JS ?v= URLs. Same
			// value for every language (captured from the startup-computed assetVer);
			// available in login.html too (which renders without the full baseData).
			"assetVer":   func() string { return assetVer },
			"userLocked": func(u models.User) bool { n := time.Now(); return u.LoginLocked(n) || u.TwoFactorLocked(n) },
			// assetKey is the bare, scheme-stripped host used as the /assets/<key>
			// path — linking with a raw "https://host" would put "://" in the URL
			// path, which net/http path-cleans into a broken "/assets/https:/host".
			"assetKey": normalizeAsset,
			// browseURL turns a target's stored value into a browsable absolute
			// URL for the Targets list, so a bare subdomain / IP / FQDN renders as
			// a clickable link (https:// prefixed) instead of inert text; a value
			// that already carries a scheme is used verbatim.
			"browseURL": func(val string) string {
				v := strings.TrimSpace(val)
				if v == "" {
					return "#"
				}
				low := strings.ToLower(v)
				if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
					return v
				}
				return "https://" + v
			},
			// vulnID computes the stable report ID for a finding so the same ID
			// shows on the Vulnerabilities page and the per-asset findings.
			"vulnID": vulnID,
			// vulnReport resolves a vuln into the localized report the export also
			// produces (translated title/description, KB narrative, cleaned CVE,
			// nmap/openssl PoC) for the Vulnerabilities-page detail drawer. Bound to
			// the active language so the drawer matches the rest of the UI.
			"vulnReport": func(v GlobalVuln) VulnReport { return buildVulnReport(v, lang) },
			// moduleIcon looks up the icon (emoji) from the registry so scans
			// list / dashboards stay in sync as new modules are added. Falls
			// back to "🧩" for unknown modules.
			"moduleIcon": func(name string) template.HTML {
				icon := "package"
				if m, ok := registry.Get(name); ok {
					icon = m.Icon()
				}
				return renderIcon(icon, "w-4 h-4 text-dark-300")
			},
			"divf": func(a, b float64) float64 {
				if b == 0 {
					return 0
				}
				return a / b
			},
			"mulf": func(a, b float64) float64 { return a * b },
			"intf": func(a int) float64 { return float64(a) },
			"list": func(args ...interface{}) []interface{} { return args },
			"add":  func(a, b int) int { return a + b },
			// scanPct is the progress percentage clamped to [0,100] so a module
			// that momentarily emits progress_done > progress_total (e.g. a chained
			// second phase with its own counter) never renders a bar past 100%.
			"scanVulnCounts": func(scanID string) VulnCountPair { return scanVulnCountsFrom(db, scanID) },
			"scanPct": func(done, total int) int {
				if total <= 0 {
					return 0
				}
				if done > total {
					done = total
				}
				if done < 0 {
					done = 0
				}
				return done * 100 / total
			},
			// Severity macros need case-normalize before comparison so a
			// module emitting "critical" matches one emitting "CRITICAL".
			"upper": strings.ToUpper,
			"lower": strings.ToLower,
			"scanTargetCount": func(s models.Scan) int {
				// ProgressTotal often conflates "targets × probes" or, in
				// the suite's case, "stages" — neither is the same as
				// "how many hosts the user asked to scan". Parse the
				// per-module Config JSON for the canonical target fields
				// (target / targets / urls / domains) and fall back to
				// ProgressTotal only when nothing recognisable is there.
				if s.Config == "" || s.Config == "{}" {
					return s.ProgressTotal
				}
				var cfg struct {
					Target  string   `json:"target"`
					Targets []string `json:"targets"`
					URLs    []string `json:"urls"`
					Domains []string `json:"domains"`
					Hosts   []string `json:"hosts"`
					Hashes  []string `json:"hashes"` // hashcat: the count that matters is the hash lines
				}
				if err := json.Unmarshal([]byte(s.Config), &cfg); err != nil {
					return s.ProgressTotal
				}
				// Plural slices take priority — when a handler writes
				// BOTH (advancedweb sets cfg.Target = rawTargets[0] as a
				// legacy alias for older JSON consumers) the multi-target
				// count is the one the user cares about. The previous
				// version short-circuited on a non-empty .Target and
				// surfaced "1 target" for scans launched against a 396-
				// entry target list — fixed by checking the slices first.
				if n := len(cfg.Targets); n > 0 {
					return n
				}
				if n := len(cfg.URLs); n > 0 {
					return n
				}
				if n := len(cfg.Domains); n > 0 {
					return n
				}
				if n := len(cfg.Hosts); n > 0 {
					return n
				}
				// hashcat is host-less — its "targets" are the hash lines being
				// cracked. (ProgressTotal stays 100 for the percent-based bar; this
				// only fixes the Scans-list count.)
				if n := len(cfg.Hashes); n > 0 {
					return n
				}
				if cfg.Target != "" {
					return 1
				}
				return s.ProgressTotal
			},
			// scanConfigRows parses a scan's persisted launch config into
			// sorted, prettified, secret-redacted rows for the default-collapsed
			// "Scan configuration" panel shown on every module's results page.
			"scanConfigRows": scanConfigRows,
			"dict": func(values ...interface{}) (map[string]interface{}, error) {
				// Build a map from alternating key/value args. Used by the
				// advancedweb suite results template to pass synthetic data
				// shapes into each module's `_results_inner` template.
				if len(values)%2 != 0 {
					return nil, fmt.Errorf("dict requires an even number of args")
				}
				m := make(map[string]interface{}, len(values)/2)
				for i := 0; i < len(values); i += 2 {
					k, ok := values[i].(string)
					if !ok {
						return nil, fmt.Errorf("dict key #%d is not a string", i/2)
					}
					m[k] = values[i+1]
				}
				return m, nil
			},
			"subInt": func(a, b int) int { return a - b },
			// httpStatusText returns the IANA-registered reason phrase
			// for a numeric status code ("OK", "Not Found", ...). Used by
			// the HTTPX result panel header to render "404 Not Found"
			// next to the status pill. Falls back to "" for codes the
			// stdlib doesn't know (custom server values), which the
			// template handles by emitting just the number.
			"httpStatusText": func(code int) string { return http.StatusText(code) },
			// friendlyFormError maps a ?error=<code> query param to a
			// user-readable explanation rendered by the form_error template
			// partial. Codes are emitted by module run-handlers when a
			// submission is rejected (no targets, db write failed, missing
			// token, etc). Unknown codes pass through verbatim so the
			// operator at least sees the raw token. Audit ER fix.
			"friendlyFormError": func(code string) string {
				if code == "" {
					return ""
				}
				if en := formErrorMsg(code); en != "" {
					return i18n.T(lang, en)
				}
				return i18n.T(lang, "Submission rejected: %s", code)
			},
			"scanResultsURL": func(scan models.Scan) string {
				switch scan.Module {
				case "sslscan":
					return "/modules/sslscan/results/" + scan.ID
				case "httpxfind":
					return "/modules/httpxfind/results/" + scan.ID
				case "httpmethods":
					return "/modules/httpmethods/results/" + scan.ID
				case "wafdetect":
					return "/modules/wafdetect/results/" + scan.ID
				case "wpscan":
					return "/modules/wpscan/results/" + scan.ID
				case "dnsenum":
					return "/modules/dnsenum/results/" + scan.ID
				case "techdetect":
					return "/modules/techdetect/results/" + scan.ID
				case "spider":
					return "/modules/spider/results/" + scan.ID
				case "direnum":
					return "/modules/direnum/results/" + scan.ID
				case "secheaders":
					return "/modules/secheaders/results/" + scan.ID
				case "nuclei":
					return "/modules/nuclei/results/" + scan.ID
				case "hostdiscovery":
					return "/modules/hostdiscovery/results/" + scan.ID
				case "portservice":
					return "/modules/portservice/results/" + scan.ID
				case "smbenum":
					return "/modules/smbenum/results/" + scan.ID
				case "brutef":
					return "/modules/brutef/results/" + scan.ID
				case "hashcat":
					return "/modules/hashcat/results/" + scan.ID
				case "whoisinfo":
					return "/modules/whoisinfo/results/" + scan.ID
				case "emailharvest":
					return "/modules/emailharvest/results/" + scan.ID
				case "leakscan":
					return "/modules/leakscan/results/" + scan.ID
				case "metacollector":
					return "/modules/metacollector/results/" + scan.ID
				case "snmpenum":
					return "/modules/snmpenum/results/" + scan.ID
				case "jwt":
					return "/modules/jwt/results/" + scan.ID
				case "paramdisc":
					return "/modules/paramdisc/results/" + scan.ID
				case "concurtest":
					return "/modules/concurtest/results/" + scan.ID
				case "advancedweb":
					return "/modules/advanced-web/results/" + scan.ID
				case "corsscan":
					return "/modules/corsscan/results/" + scan.ID
				case "openredirect":
					return "/modules/openredirect/results/" + scan.ID
				case "cvematch":
					return "/modules/cvematch/results/" + scan.ID
				case "authtest":
					return "/modules/authtest/results/" + scan.ID
				case "assetdisc":
					return "/modules/assetdisc/results/" + scan.ID
				case "oob":
					return "/modules/oob/results/" + scan.ID
				case "sstiscan":
					return "/modules/sstiscan/results/" + scan.ID
				case "cachepoison":
					return "/modules/cachepoison/results/" + scan.ID
				default:
					return "/scans"
				}
			},
			"deref": func(t *time.Time) time.Time {
				if t == nil {
					return time.Time{}
				}
				return *t
			},
			"pageHeading": func(page string) string {
				// Drop the "_results" suffix for module result pages so the header
				// reads "Host Discovery" instead of "hostdiscovery_results".
				module := strings.TrimSuffix(page, "_results")
				if name := models.ModuleDisplayName(module); name != module {
					tn := i18n.T(lang, name)
					if module != page {
						return i18n.T(lang, "%s — Results", tn)
					}
					return tn
				}
				switch page {
				case "dashboard":
					return i18n.T(lang, "Dashboard")
				case "modules":
					return i18n.T(lang, "Modules")
				case "scans":
					return i18n.T(lang, "Scans")
				case "targets":
					return i18n.T(lang, "Targets")
				case "assets":
					return i18n.T(lang, "Assets")
				case "asset_detail":
					return i18n.T(lang, "Asset Detail")
				case "settings":
					return i18n.T(lang, "Settings")
				}
				// Fallback: prettify "snake_case" → "Snake Case"
				parts := strings.Split(page, "_")
				for i, p := range parts {
					if p == "" {
						continue
					}
					parts[i] = strings.ToUpper(p[:1]) + p[1:]
				}
				return strings.Join(parts, " ")
			},
			"hasVulnHint": func(s string) bool {
				ls := strings.ToLower(s)
				return strings.Contains(ls, "vulnerable") || strings.Contains(ls, "cve-") ||
					strings.Contains(ls, "state: vulnerable")
			},
			"ipToNum": func(ip string) int64 {
				// Map an IPv4 string to a sortable 32-bit number. Returns 0 for
				// non-IPv4 input so hostnames sort before any real IP.
				parts := strings.Split(ip, ".")
				if len(parts) != 4 {
					return 0
				}
				var v int64
				for _, p := range parts {
					n := 0
					if _, err := fmt.Sscanf(p, "%d", &n); err != nil || n < 0 || n > 255 {
						return 0
					}
					v = v*256 + int64(n)
				}
				return v
			},
			"formatDuration": func(d time.Duration) string {
				if d < time.Second {
					return "< 1s"
				}
				s := int(d.Seconds())
				if s < 60 {
					return fmt.Sprintf("%ds", s)
				}
				m := s / 60
				s = s % 60
				return fmt.Sprintf("%dm %ds", m, s)
			},
		}
	}
	// Dual-parse: one template tree per language, each with its language-bound
	// FuncMap. The trees are read-only after parse, so concurrent
	// ExecuteTemplate across requests is safe.
	templates := map[string]*template.Template{}
	for _, lang := range i18n.Langs() {
		t, err := template.New("").Funcs(buildFuncMap(lang)).ParseGlob(filepath.Join(templateDir, "*.html"))
		if err != nil {
			return nil, err
		}
		// Warm-up: run one no-data partial through each tree so contextual
		// escaping is precomputed before serving traffic (and any escaping error
		// in that partial surfaces at boot, not under a live request).
		if err := t.ExecuteTemplate(io.Discard, "info_icon", ""); err != nil {
			log.Printf("i18n: warm-up render for %q failed (non-fatal): %v", lang, err)
		}
		templates[lang] = t
	}
	h := &Handler{
		registry:  registry,
		db:        db,
		templates: templates,
		scanMgr:   NewScanManager(),
	}
	// Periodic orphan reaper. MarkOrphanedScans only runs at startup;
	// across an 18+ hour uptime, any goroutine that died silently leaves
	// its scans row stuck as 'running' forever. Every 5 minutes we
	// snapshot the live set from ScanManager and ask the DB to error
	// out any 'running' row not in that set AND older than 10 minutes
	// (a floor to avoid racing the brand-new MarkRunning → Register
	// window). See db.ReapOrphanedScans for the SQL.
	go h.runOrphanReaper()
	return h, nil
}

// runOrphanReaper is the in-uptime janitor for stuck "running" rows.
// Spawned once by handlers.New; runs until the process exits. The 5-
// minute tick + 10-minute minimum-age combination means a freshly
// dispatched scan has at least 10 minutes to wire up its ScanMgr
// registration before it's eligible for reaping, and a dead goroutine
// is recovered within at most 15 minutes (one tick after the floor).
func (h *Handler) runOrphanReaper() {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for range t.C {
		ids := h.scanMgr.ActiveIDs()
		n, err := h.db.ReapOrphanedScans(ids, 10*time.Minute)
		if err != nil {
			log.Printf("orphan reaper: %v", err)
			continue
		}
		if n > 0 {
			log.Printf("orphan reaper: reaped %d stale running scan(s)", n)
		}
	}
}

// activeWorkspace resolves the workspace the current request operates in. It is
// user-aware and access-enforcing: for a non-admin it can only ever resolve to a
// workspace they hold a grant in (see effectiveWorkspace). This MUST match what
// the auth middleware authorized against — a handler using the raw cookie
// instead would let a non-admin forge scanner_active_ws to an inaccessible
// workspace and operate there. All handlers go through here.
func (h *Handler) activeWorkspace(r *http.Request) *models.Workspace {
	return h.effectiveWorkspace(r, h.currentUser(r))
}

// baseData builds the common template data every page needs
func (h *Handler) baseData(r *http.Request, title, page string) map[string]interface{} {
	user := h.currentUser(r)
	ws := h.effectiveWorkspace(r, user)
	workspaces, _ := h.db.ListWorkspaces()
	// Non-admins only ever see workspaces they hold a grant in (both in the
	// switcher and everywhere .Workspaces is rendered).
	if user != nil && !user.IsAdmin() {
		accessible, _ := h.db.UserWorkspaceIDs(user.ID)
		filtered := workspaces[:0]
		for _, wsStat := range workspaces {
			if accessible[wsStat.ID] {
				filtered = append(filtered, wsStat)
			}
		}
		workspaces = filtered
	}
	// Killswitch state for the sidebar status chip — surfaced on every
	// page so the operator can see at a glance whether scan traffic is
	// pinned to the chosen interface. `KillswitchActive` is the live
	// atomic-bool the runtime monitor maintains; `KillswitchInterface`
	// is the iface name the user pinned in Settings (shown as a tooltip
	// + chip subtitle).
	settings := h.db.GetSettings()
	data := map[string]interface{}{
		"Title":               title,
		"Page":                page,
		"ActiveWorkspace":     ws,
		"Workspaces":          workspaces,
		"KillswitchActive":    scannet.IsActive(),
		"KillswitchInterface": settings.NetworkInterface,
		"CurrentUser":         user,
		"IsAdmin":             user != nil && user.IsAdmin(),
		"Lang":                h.lang(r),
	}
	// Audit ER fix: surface ?error=<code> query params to the form_error
	// template partial so the user actually sees why their submit was
	// rejected. Codes are mapped to friendly messages via the
	// friendlyFormError FuncMap helper.
	if e := r.URL.Query().Get("error"); e != "" {
		data["FormError"] = e
	}
	// Derive module name from page and attach its info if available
	modName := strings.TrimSuffix(page, "_results")
	if info, ok := modules.Infos[modName]; ok {
		data["ModuleInfo"] = info
	}
	// On a module's launch form (not *_results), surface the capacity-recommended
	// per-module concurrency as the http_tuning "max_concurrent" placeholder, so
	// "blank = inherit" visibly means "inherit the smart, machine-aware default",
	// plus a small badge (module_info.html) showing whether that value is
	// empirically calibrated or a conservative default awaiting calibration.
	if page == modName && capacity.IsModule(page) {
		rec := capacity.Recommend(page, sysmon.ReadLimits())
		data["TuneConcHint"] = fmt.Sprintf("auto: %d", rec)
		data["CapModule"] = true
		data["CapMeasured"] = capacity.Measured(page)
		data["CapRecommended"] = rec
		data["CapWired"] = capacityWired(page) // false = uses a conservative default, not the formula
	}
	return data
}

// capacityWired reports whether a module's runtime concurrency actually comes
// from capacity.Recommend (web tier + techdetect + nuclei). The network-tier
// host scanners (portservice/hostdiscovery/smbenum/brutef) still use the
// conservative EffectiveNetworkMaxConcurrent path — deferred until calibrated —
// so the badge tells them apart.
func capacityWired(module string) bool {
	switch module {
	case "portservice", "hostdiscovery", "smbenum", "brutef", "snmpenum", "whoisinfo",
		"dnsenum", "cvematch", "jwt", "oob", "leakscan", "metacollector", "assetdisc", "concurtest", "adpentest", "wpscan":
		return false
	default:
		return true
	}
}

// netTierConcurrency resolves the parallel-host fan-out for an nmap network-tier
// module (portservice, hostdiscovery). SAFE calibration wiring: it returns the
// operator's conservative "Network Max Concurrent" default UNCHANGED until the
// module has actually been CALIBRATED — only then (capacity.Measured), or while
// the calibration harness is pinning a sweep level (capacity.IsForced), does the
// measured, box-specific value from capacity.Recommend take over. So an
// un-calibrated box behaves exactly as before; calibration can only raise it to a
// level that was empirically measured safe (the sweep stops at the resource knee).
func (h *Handler) netTierConcurrency(module string, settings models.AppSettings) int {
	if capacity.IsForced(module) || capacity.Measured(module) {
		return capacity.Recommend(module, sysmon.ReadLimits())
	}
	return settings.EffectiveNetworkMaxConcurrent()
}

// SwitchWorkspace sets the active workspace cookie
func (h *Handler) SwitchWorkspace(w http.ResponseWriter, r *http.Request) {
	wsID := r.FormValue("workspace_id")
	if wsID == "" {
		wsID = database.DefaultWorkspaceID
	}
	if !h.db.WorkspaceExists(wsID) {
		wsID = database.DefaultWorkspaceID
	}
	// Non-admins may only switch into a workspace they hold a grant in.
	if user := h.currentUser(r); user != nil && !user.IsAdmin() {
		if accessible, _ := h.db.UserWorkspaceIDs(user.ID); !accessible[wsID] {
			ref := r.Header.Get("Referer")
			if ref == "" {
				ref = "/"
			}
			http.Redirect(w, r, ref, http.StatusSeeOther)
			return
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     activeWSCookie,
		Value:    wsID,
		Path:     "/",
		MaxAge:   365 * 24 * 3600,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	ref := r.Header.Get("Referer")
	if ref == "" {
		ref = "/"
	}
	http.Redirect(w, r, ref, http.StatusSeeOther)
}

// applyUserLanguageCookie syncs the language cookie to a user's stored
// preference at login, so their choice follows them to a new browser/device.
func (h *Handler) applyUserLanguageCookie(w http.ResponseWriter, user *models.User) {
	if user == nil {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     langCookie,
		Value:    i18n.Normalize(user.Language),
		Path:     "/",
		MaxAge:   365 * 24 * 3600,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// SwitchLanguage sets the UI language cookie ("en" | "tr") and, for a logged-in
// user, persists the choice on the account so it follows them across devices.
// Mirrors SwitchWorkspace: same-origin POST, redirect back to the referring page
// so it reloads in the chosen language. Reachable pre-login (authExempt) so the
// login page selector works.
func (h *Handler) SwitchLanguage(w http.ResponseWriter, r *http.Request) {
	lang := i18n.Normalize(r.FormValue("lang"))
	http.SetCookie(w, &http.Cookie{
		Name:     langCookie,
		Value:    lang,
		Path:     "/",
		MaxAge:   365 * 24 * 3600,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	if user := h.currentUser(r); user != nil {
		h.db.SetUserLanguage(user.ID, lang)
	}
	ref := r.Header.Get("Referer")
	if ref == "" {
		ref = "/"
	}
	http.Redirect(w, r, ref, http.StatusSeeOther)
}

// --- Page handlers ---

// DashboardChartsAPI returns the same chart payload as the embedded JSON on
// the dashboard, but as a standalone JSON response. The dashboard polls this
// endpoint every 30s so the Traffic Activity cumulative line, Scans/Vulns/
// Assets chart, and Network Connections widget update without a full page
// reload — previously the cumulative number appeared "stuck" because the
// page only computed it at initial render.
func (h *Handler) DashboardChartsAPI(w http.ResponseWriter, r *http.Request) {
	ws := h.activeWorkspace(r)
	// Lite — chart aggregation reads SeverityCount / OpenConnectionsCount
	// directly off the row, not from Result. The full BLOB never has to
	// leave SQLite for this endpoint.
	allScans, _ := h.db.ListScansLite(ws.ID, "")
	vulns, _ := h.getVulnIndex(ws.ID, allScans)
	chart := buildDashboardCharts(allScans, vulns, r.URL.Query().Get("range"))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(chart)
}

func (h *Handler) Dashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data := h.baseData(r, "scaNNer", "dashboard")
	ws := data["ActiveWorkspace"].(*models.Workspace)
	total, ipv4, domain, fqdn, _ := h.db.GetTargetCounts(ws.ID)
	data["Categories"] = h.registry.Categories()
	data["Modules"] = h.registry.List()
	data["TotalCount"] = total
	data["IPv4Count"] = ipv4
	data["DomainCount"] = domain
	data["FQDNCount"] = fqdn

	// Recent scans for the activity feed (capped at 6 for layout) AND
	// the workspace-wide counters. "Total Scans" + "Active" used to be
	// computed from the trimmed-to-6 list — so a workspace with 50
	// scans would show "6". Fix: count from the full list, then trim
	// only the slice we hand to the feed.
	// Lite — chart aggregation now reads denormalised SeverityCount /
	// OpenConnectionsCount columns; we never need the Result blob.
	allScansForCounts, _ := h.db.ListScansLite(ws.ID, "")
	totalScanCount := len(allScansForCounts)
	activeCount := 0
	for _, s := range allScansForCounts {
		if s.Status == models.ScanRunning {
			activeCount++
		}
	}
	recentScans := allScansForCounts
	if len(recentScans) > 6 {
		recentScans = recentScans[:6]
	}
	data["RecentScans"] = recentScans
	data["TotalScanCount"] = totalScanCount
	data["ActiveScanCount"] = activeCount

	// Per-scan target list for the activity feed. We surface up to the first
	// 3 targets so the user sees what each scan is hitting at a glance.
	scanTargets := map[string][]string{}
	scanExtra := map[string]int{}
	for _, s := range recentScans {
		raw := extractAssetsFromConfig(s.Config)
		if len(raw) > 3 {
			scanExtra[s.ID] = len(raw) - 3
			raw = raw[:3]
		}
		scanTargets[s.ID] = raw
	}
	data["ScanTargets"] = scanTargets
	data["ScanExtra"] = scanExtra

	// Recent Assets — top 8 most-recently-scanned across all modules.
	// Reuses the scan slice fetched above (one DB round-trip total) instead
	// of letting aggregateAssets re-issue its own ListScans. Asset
	// aggregation only consumes Config/Status/CreatedAt/Module, so the
	// full ListScans payload (which we need anyway for chart vuln counts)
	// satisfies the aggregator without any extra fetch.
	allAssets := h.aggregateAssetsFromScans(ws.ID, allScansForCounts)
	if len(allAssets) > 8 {
		allAssets = allAssets[:8]
	}
	data["RecentAssets"] = allAssets

	// Dashboard charts: last-7-days scan activity + status mix + per-module mix.
	// We reuse the full scan list fetched above for accurate buckets
	// (one DB round-trip instead of two).
	dashVulns, _ := h.getVulnIndex(ws.ID, allScansForCounts)
	// Common trend-chart window (default 4h). The selector reloads with ?range=
	// so every chart — lines, status donut, module bars — re-renders for it.
	rangeKey := r.URL.Query().Get("range")
	validRange := false
	for _, k := range dashRanges {
		if k == rangeKey {
			validRange = true
			break
		}
	}
	if !validRange {
		rangeKey = "4h"
	}
	chart := buildDashboardCharts(allScansForCounts, dashVulns, rangeKey)
	chartJSON, _ := json.Marshal(chart)
	data["ChartJSON"] = template.JS(chartJSON)
	data["ChartHasData"] = len(allScansForCounts) > 0
	data["ChartRange"] = rangeKey
	data["ChartRanges"] = dashRanges

	h.render(w, "layout", data)
}

// dashboardCharts is the JSON-friendly shape consumed by the dashboard's
// inline chart drawer. Day labels are oldest→newest.
type dashboardCharts struct {
	Days []string `json:"days"` // "May 04"

	// Status mix donut + module bars (kept from the previous design)
	StatusTotal map[string]int `json:"status_total"`
	ModuleMix   []moduleSlice  `json:"module_mix"`

	// Traffic Activity — total HTTP probes processed per day. Approximated by
	// summing each scan's progress_done across its bucket day. This roughly
	// tracks bandwidth/throughput we generated.
	DailyRequests []int `json:"daily_requests"`

	// Scans · Vulnerabilities · Assets — three lines on the same chart.
	DailyScans  []int `json:"daily_scans"`  // scans created on this day
	DailyVulns  []int `json:"daily_vulns"`  // critical+high+medium findings discovered
	DailyAssets []int `json:"daily_assets"` // unique new assets that first appeared on this day

	// Cumulative request count over the 7-day window — drawn as a separate
	// rising line so the total HTTP volume trend is obvious.
	DailyRequestsCumul []int `json:"daily_requests_cumul"`

	// First-detected vulnerabilities per day, split by severity. Each series is
	// the count of DISTINCT (deduped) findings whose FirstSeen falls on that day —
	// sourced from the workspace vuln index, so a recurring finding is counted
	// only on the day it was first seen, not every scan day.
	DailyCrit []int `json:"daily_crit"`
	DailyHigh []int `json:"daily_high"`
	DailyMed  []int `json:"daily_med"`
	DailyLow  []int `json:"daily_low"`
}

type moduleSlice struct {
	Module      string `json:"module"`       // slug (e.g. "httpmethods")
	DisplayName string `json:"display_name"` // human label (e.g. "HTTP Method Tester")
	Count       int    `json:"count"`
}

// dashRanges is the common selectable window set for every trend chart (the
// Dashboard page + /dashboard/charts.json both resolve a key through it).
var dashRanges = []string{"4h", "12h", "24h", "7d", "30d", "all"}

// dashRangeParams maps a range key to (window duration, bucket count). Sub-day
// ranges bucket finely with time-of-day labels; multi-day ranges bucket by day.
// "all" spans from the earliest scan to now. Unknown keys fall back to 4h.
func dashRangeParams(key string, scans []models.Scan, now time.Time) (time.Duration, int) {
	switch key {
	case "12h":
		return 12 * time.Hour, 24
	case "24h":
		return 24 * time.Hour, 24
	case "7d":
		return 7 * 24 * time.Hour, 7
	case "30d":
		return 30 * 24 * time.Hour, 30
	case "all":
		earliest := now
		for _, s := range scans {
			if !s.CreatedAt.IsZero() && s.CreatedAt.Before(earliest) {
				earliest = s.CreatedAt
			}
		}
		dur := now.Sub(earliest)
		if dur < time.Hour {
			dur = time.Hour
		}
		dur += dur / 20 // small margin so the first scan isn't on the very edge
		return dur, 30
	default: // "4h"
		return 4 * time.Hour, 24
	}
}

func buildDashboardCharts(scans []models.Scan, vulns []GlobalVuln, rangeKey string) dashboardCharts {
	// Rolling window of a fixed DURATION (not calendar days), so bucketing is
	// DST-agnostic — the old calendar-day scheme needed UTC to avoid ±1-day
	// drift; duration math has no day boundaries to drift. Labels format in the
	// server's local time (what the operator sees elsewhere, e.g. scheduled scans):
	// time-of-day for sub-day ranges, date for multi-day. Every series + the
	// status/module mix respect the selected window ("each chart, same range").
	now := time.Now()
	dur, nb := dashRangeParams(rangeKey, scans, now)
	bucketDur := dur / time.Duration(nb)
	if bucketDur <= 0 {
		bucketDur = time.Hour
	}
	start := now.Add(-dur)
	labelFmt := "Jan 02"
	if bucketDur < 24*time.Hour {
		labelFmt = "15:04"
	}

	out := dashboardCharts{
		Days:               make([]string, nb),
		DailyRequests:      make([]int, nb),
		DailyScans:         make([]int, nb),
		DailyVulns:         make([]int, nb),
		DailyAssets:        make([]int, nb),
		DailyRequestsCumul: make([]int, nb),
		DailyCrit:          make([]int, nb),
		DailyHigh:          make([]int, nb),
		DailyMed:           make([]int, nb),
		DailyLow:           make([]int, nb),
		StatusTotal:        map[string]int{},
	}
	for i := 0; i < nb; i++ {
		out.Days[i] = start.Add(time.Duration(i) * bucketDur).Format(labelFmt)
	}
	idxFor := func(t time.Time) int {
		i := int(t.Sub(start) / bucketDur) // Sub() is absolute-time, so TZ of t/start is irrelevant
		if i < 0 || i >= nb {
			return -1
		}
		return i
	}

	// Sort scans chronologically so "first time we saw asset X" attribution
	// goes to the right bucket.
	chrono := append([]models.Scan(nil), scans...)
	sort.Slice(chrono, func(i, j int) bool { return chrono[i].CreatedAt.Before(chrono[j].CreatedAt) })

	moduleCounts := map[string]int{}
	assetFirstSeen := map[string]int{} // assetKey → bucket index (chronological order ensures correctness)

	for _, s := range chrono {
		idx := idxFor(s.CreatedAt)
		if idx < 0 {
			continue // outside the selected window — status/module mix now respect the range too
		}
		out.StatusTotal[string(s.Status)]++
		moduleCounts[s.Module]++
		out.DailyScans[idx]++
		out.DailyRequests[idx] += s.ProgressDone
		// Vulnerabilities discovered in this scan. Reads the denormalised column
		// kept in sync by UpdateScanResult so we never parse the Result blob here.
		out.DailyVulns[idx] += s.SeverityCount
		for _, raw := range extractAssetsFromConfig(s.Config) {
			key := normalizeAsset(raw)
			if key == "" {
				continue
			}
			if _, exists := assetFirstSeen[key]; !exists {
				assetFirstSeen[key] = idx
				out.DailyAssets[idx]++
			}
		}
	}

	// First-detected vulnerabilities per severity, bucketed by FirstSeen so each
	// unique deduped finding counts once, on its discovery bucket.
	for _, v := range vulns {
		if v.FirstSeen.IsZero() {
			continue
		}
		idx := idxFor(v.FirstSeen)
		if idx < 0 {
			continue
		}
		switch v.SevRank {
		case 4:
			out.DailyCrit[idx]++
		case 3:
			out.DailyHigh[idx]++
		case 2:
			out.DailyMed[idx]++
		case 1:
			out.DailyLow[idx]++
		}
	}

	// Cumulative requests across the window
	running := 0
	for i := 0; i < nb; i++ {
		running += out.DailyRequests[i]
		out.DailyRequestsCumul[i] = running
	}

	// Top 6 modules — emit both slug + display name so the dashboard chart
	// can show friendly labels without relying on a JS-side translation table.
	for m, c := range moduleCounts {
		out.ModuleMix = append(out.ModuleMix, moduleSlice{
			Module:      m,
			DisplayName: models.ModuleDisplayName(m),
			Count:       c,
		})
	}
	sort.Slice(out.ModuleMix, func(i, j int) bool { return out.ModuleMix[i].Count > out.ModuleMix[j].Count })
	if len(out.ModuleMix) > 6 {
		out.ModuleMix = out.ModuleMix[:6]
	}
	return out
}

// TargetGroup buckets targets in a workspace by their TargetList. Used by
// every module form's target picker so users can tick a list to select
// all of its hosts at once. The first group is always "No list" members;
// the rest follow the lists' creation order.
type TargetGroup struct {
	ID      string          // "" = no-list bucket
	Name    string          // "No list" or the list's name
	Targets []models.Target // members of this bucket (all schemes)
	// Scheme-split views of Targets, so the picker can separate URL targets
	// added as http:// vs https:// (the scheme lives in the Value prefix —
	// the same host under both schemes is two distinct target rows). Other
	// holds schemeless targets (ipv4 / domain / fqdn).
	HTTPS []models.Target
	HTTP  []models.Target
	Other []models.Target
}

// splitByScheme partitions a group's members into https:// , http:// and
// everything-else buckets by inspecting the Value prefix. Members are sorted
// alphabetically (case-insensitive) first so each bucket — and the "N hedef"
// listing — comes out in a predictable order.
func splitByScheme(g *TargetGroup) {
	sort.SliceStable(g.Targets, func(i, j int) bool {
		return strings.ToLower(g.Targets[i].Value) < strings.ToLower(g.Targets[j].Value)
	})
	for _, t := range g.Targets {
		switch {
		case strings.HasPrefix(t.Value, "https://"):
			g.HTTPS = append(g.HTTPS, t)
		case strings.HasPrefix(t.Value, "http://"):
			g.HTTP = append(g.HTTP, t)
		default:
			g.Other = append(g.Other, t)
		}
	}
}

// promoteWebServiceTargets upserts each discovered HTTP/HTTPS service URL as a
// selectable workspace target (models.TargetURL) under the shared "HTTP services
// (discovered)" list, so the service appears in the target picker of EVERY
// module form — splitByScheme files scheme-prefixed values into the HTTPS/HTTP
// buckets with no template change. It is module-agnostic: the HTTP Service
// Finder, the Advanced Host Scanner (port scan) and the Advanced Web Suite all
// funnel their discoveries through here. URLs are canonicalised so the same
// service found by different scans dedupes to one picker entry, and
// CreateTargetMulti is upsert-safe so re-runs never duplicate rows.
func (h *Handler) promoteWebServiceTargets(wsID string, urls []string, note string) {
	if wsID == "" || len(urls) == 0 {
		return
	}
	// Generic catch-all so a service whose host isn't an existing target still
	// lands somewhere pickable.
	genericList := h.ensureTargetList(wsID, "HTTP services (discovered)")

	// Inherit list membership from the originating host: if a discovered
	// service's host already exists as a workspace target in some list(s) — e.g.
	// the operator's own "example list" that was fed to the scan — file the
	// discovered http(s):// URL under those SAME list(s) too, so it shows up
	// grouped under "example list" in every module's target picker, not only
	// under the generic "HTTP services (discovered)" bucket.
	hostToLists := map[string]map[string]bool{}
	if targets, err := h.db.ListTargets(wsID, ""); err == nil {
		membership := h.db.TargetListMembership(wsID)
		for _, t := range targets {
			cats := membership[t.ID]
			if len(cats) == 0 {
				continue
			}
			hk := targetHostKey(t.Value)
			if hk == "" {
				continue
			}
			if hostToLists[hk] == nil {
				hostToLists[hk] = map[string]bool{}
			}
			for _, c := range cats {
				hostToLists[hk][c.ID] = true
			}
		}
	}

	seen := map[string]bool{}
	for _, u := range urls {
		val := canonicalWebServiceURL(u)
		if val == "" || seen[val] {
			continue
		}
		seen[val] = true
		listSet := map[string]bool{}
		if genericList != "" {
			listSet[genericList] = true
		}
		for lid := range hostToLists[targetHostKey(val)] {
			listSet[lid] = true
		}
		listIDs := make([]string, 0, len(listSet))
		for lid := range listSet {
			listIDs = append(listIDs, lid)
		}
		h.db.CreateTargetMulti(wsID, val, models.TargetURL, note, listIDs)
	}
}

// targetHostKey reduces any target value (bare host, IP, or
// scheme://host:port/path) to a comparable lowercase host key, so a discovered
// service URL can be matched back to the workspace target it originated from
// regardless of scheme, port, userinfo or path.
func targetHostKey(value string) string {
	s := strings.ToLower(strings.TrimSpace(value))
	if s == "" {
		return ""
	}
	if i := strings.Index(s, "://"); i != -1 {
		s = s[i+3:]
	}
	if i := strings.Index(s, "@"); i != -1 {
		s = s[i+1:]
	}
	if i := strings.IndexAny(s, "/?#"); i != -1 {
		s = s[:i]
	}
	// IPv6 literal: [::1]:443 → ::1
	if strings.HasPrefix(s, "[") {
		if j := strings.Index(s, "]"); j != -1 {
			return s[1:j]
		}
		return strings.TrimPrefix(s, "[")
	}
	// Strip a trailing :port only when there's a single colon (a bare IPv6
	// address has several and must be left intact) and the suffix is all digits.
	if c := strings.LastIndex(s, ":"); c != -1 && strings.Count(s, ":") == 1 {
		if port := s[c+1:]; port != "" {
			allDigit := true
			for _, r := range port {
				if r < '0' || r > '9' {
					allDigit = false
					break
				}
			}
			if allDigit {
				s = s[:c]
			}
		}
	}
	return s
}

// canonicalWebServiceURL normalises a scheme://host[:port] string so the same
// service dedupes regardless of which scan discovered it: it trims a trailing
// slash and drops the default port (:443 for https, :80 for http), matching the
// HTTP Service Finder's own formatting (httpxfind's scanner omits default ports).
func canonicalWebServiceURL(u string) string {
	u = strings.TrimSpace(u)
	u = strings.TrimSuffix(u, "/")
	switch {
	case strings.HasPrefix(u, "https://") && strings.HasSuffix(u, ":443"):
		u = strings.TrimSuffix(u, ":443")
	case strings.HasPrefix(u, "http://") && strings.HasSuffix(u, ":80"):
		u = strings.TrimSuffix(u, ":80")
	}
	return u
}

// groupTargetsByList returns every target in the workspace grouped by its
// category (TargetList). Empty groups are filtered out so the form only
// renders buckets with members.
//
// Grouping is by the many-to-many category membership (the target_list_members
// join table, via TargetListMembership) — the SAME source the Targets page and
// the "Manage categories" modal write to. The earlier version bucketed by the
// legacy single `targets.list_id` column, which SetTargetLists never touches,
// so re-categorizing a target never showed up in the module picker (the
// reported bug). A target in several categories now appears under each; a
// target in none falls into "No list".
func (h *Handler) groupTargetsByList(workspaceID string) []TargetGroup {
	targets, _ := h.db.ListTargets(workspaceID, "")
	lists, _ := h.db.ListTargetLists(workspaceID)
	membership := h.db.TargetListMembership(workspaceID) // targetID -> []TargetList

	byList := map[string][]models.Target{} // listID ("" = uncategorized) -> members
	for _, t := range targets {
		cats := membership[t.ID]
		if len(cats) == 0 {
			byList[""] = append(byList[""], t)
			continue
		}
		for _, c := range cats {
			byList[c.ID] = append(byList[c.ID], t)
		}
	}
	out := []TargetGroup{}
	if uncat := byList[""]; len(uncat) > 0 {
		g := TargetGroup{ID: "", Name: "No list", Targets: uncat}
		splitByScheme(&g)
		out = append(out, g)
	}
	for _, l := range lists {
		if members, ok := byList[l.ID]; ok && len(members) > 0 {
			g := TargetGroup{ID: l.ID, Name: l.Name, Targets: members}
			splitByScheme(&g)
			out = append(out, g)
		}
	}
	return out
}

func (h *Handler) Targets(w http.ResponseWriter, r *http.Request) {
	data := h.baseData(r, "Targets - scaNNer", "targets")
	ws := data["ActiveWorkspace"].(*models.Workspace)
	filterType := r.URL.Query().Get("type")
	filterList := r.URL.Query().Get("list")
	// Always load every target. Type + list filters are applied client-side
	// so the active list/tab can change without a full reload.
	targets, _ := h.db.ListTargets(ws.ID, "")
	// Attach each target's categories (many-to-many) for chip rendering +
	// client-side category filtering.
	membership := h.db.TargetListMembership(ws.ID)
	for i := range targets {
		targets[i].Categories = membership[targets[i].ID]
	}
	lists, _ := h.db.ListTargetLists(ws.ID)
	listCounts := h.db.CountTargetsPerList(ws.ID)
	listNames := map[string]string{}
	for _, l := range lists {
		listNames[l.ID] = l.Name
	}
	total, ipv4, domain, fqdn, _ := h.db.GetTargetCounts(ws.ID)
	data["Targets"] = targets
	data["TargetLists"] = lists
	data["TargetListCounts"] = listCounts
	data["TargetListNames"] = listNames
	data["NoListCount"] = listCounts[""]
	// Grouped view (by list + http/https, alphabetically sorted) for the
	// "New Target List" modal's existing-targets picker, so the operator can
	// file whole categories / all-https / all-http in one click.
	data["WSTargetGroups"] = h.groupTargetsByList(ws.ID)
	// keep alias for any template still referring to the old name during transition
	data["UncategorizedCount"] = listCounts[""]
	data["FilterType"] = filterType
	data["FilterList"] = filterList
	data["TotalCount"] = total
	data["IPv4Count"] = ipv4
	data["DomainCount"] = domain
	data["FQDNCount"] = fqdn
	h.render(w, "layout", data)
}

func (h *Handler) Modules(w http.ResponseWriter, r *http.Request) {
	data := h.baseData(r, "Modules - scaNNer", "modules")
	user := h.currentUser(r)
	mods := h.registry.List()
	cats := h.registry.Categories()
	canAdvWeb := true
	// Non-admins only see modules they hold a grant for in the active workspace.
	if user != nil && !user.IsAdmin() {
		ws := data["ActiveWorkspace"].(*models.Workspace)
		allowed, _ := h.db.UserModulesInWorkspace(user.ID, ws.ID)
		mods = filterModuleInfos(mods, allowed)
		filteredCats := map[string][]modules.ModuleInfo{}
		for cat, list := range cats {
			if f := filterModuleInfos(list, allowed); len(f) > 0 {
				filteredCats[cat] = f
			}
		}
		cats = filteredCats
		canAdvWeb = allowed["advancedweb"]
	}
	// The Advanced Web suite is presented as the hero card at the top of the
	// page, so drop it from the regular module grid to avoid showing it twice.
	mods = excludeModule(mods, "advancedweb")
	for cat, list := range cats {
		if f := excludeModule(list, "advancedweb"); len(f) > 0 {
			cats[cat] = f
		} else {
			delete(cats, cat)
		}
	}
	data["Categories"] = cats
	data["Modules"] = mods
	data["CanAdvancedWeb"] = canAdvWeb
	h.render(w, "layout", data)
}

// excludeModule returns the list without the named module.
func excludeModule(in []modules.ModuleInfo, name string) []modules.ModuleInfo {
	out := in[:0:0]
	for _, m := range in {
		if m.Name != name {
			out = append(out, m)
		}
	}
	return out
}

// filterModuleInfos keeps only the modules present in the allowed set.
func filterModuleInfos(in []modules.ModuleInfo, allowed map[string]bool) []modules.ModuleInfo {
	out := in[:0:0]
	for _, m := range in {
		if allowed[m.Name] {
			out = append(out, m)
		}
	}
	return out
}

func (h *Handler) Scans(w http.ResponseWriter, r *http.Request) {
	// A just-launched scan must appear the instant the operator navigates Back
	// here; no-store stops the browser serving a stale /scans history snapshot
	// (complements the bfcache pageshow-reload in scans.html).
	w.Header().Set("Cache-Control", "no-store")
	data := h.baseData(r, "Scans - scaNNer", "scans")
	ws := data["ActiveWorkspace"].(*models.Workspace)
	scans, _ := h.db.ListScansLite(ws.ID, "")
	hasRunning := false
	for _, s := range scans {
		if s.Status == models.ScanRunning || s.Status == models.ScanPending {
			hasRunning = true
			break
		}
	}
	data["Scans"] = scans
	data["ArchivedCount"] = h.db.CountArchivedScans(ws.ID)
	data["HasRunning"] = hasRunning
	data["IsArchive"] = false
	h.renderResults(w, r, "scans_inner", data)
}

// ScansArchive renders the archive view — same page key, same template, but
// loaded from ListArchivedScansLite and with IsArchive=true so the toolbar
// can switch labels (Unarchive instead of Archive, etc.).
func (h *Handler) ScansArchive(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store") // keep Back/Forward fresh (see Scans)
	data := h.baseData(r, "Scans (Archive) - scaNNer", "scans")
	ws := data["ActiveWorkspace"].(*models.Workspace)
	scans, _ := h.db.ListArchivedScansLite(ws.ID)
	data["Scans"] = scans
	data["ArchivedCount"] = len(scans)
	data["HasRunning"] = false
	data["IsArchive"] = true
	h.renderResults(w, r, "scans_inner", data)
}

func (h *Handler) Settings(w http.ResponseWriter, r *http.Request) {
	data := h.baseData(r, "Settings - scaNNer", "settings")
	data["Settings"] = h.db.GetSettings()
	data["DefaultUserAgents"] = models.DefaultUserAgents // for the UA list editor's "reset to recommended"
	data["HasRunning"] = h.db.HasRunningScans()
	// SMTP test result (from the /settings/smtp-test redirect).
	data["SMTPResult"] = r.URL.Query().Get("smtp_result")
	data["SMTPOK"] = r.URL.Query().Get("smtp_ok")
	// Network interface list for the killswitch dropdown. Non-loopback
	// interfaces only; user shouldn't be encouraged to pick `lo`.
	// Errors are non-fatal — empty list just hides the picker.
	if ifaces, err := scannet.ListInterfaces(); err == nil {
		visible := make([]scannet.InterfaceInfo, 0, len(ifaces))
		for _, i := range ifaces {
			if i.Loopback {
				continue
			}
			visible = append(visible, i)
		}
		data["NetworkInterfaces"] = visible
	}
	// Killswitch diagnostic data for the UI. Two distinct error
	// channels are surfaced because they need different remediations:
	//   - PrivilegeError = "iptables -t nat -S POSTROUTING" itself
	//     failed (most often "(must be root)") → the operator has a
	//     setcap/sudo decision to make.
	//   - SetupError    = privilege probe passed but the actual
	//     namespace + veth + iptables wiring failed during startup
	//     (Kali xtables.lock, missing nf_tables module, iface dropped
	//     between the probe and Setup, etc.) → operator needs to fix
	//     state on the host, not capability bits.
	if err := scannet.RequiresPrivilege(); err != nil {
		data["KillswitchPrivilegeError"] = err.Error()
	}
	if msg := scannet.LastSetupError(); msg != "" {
		data["KillswitchSetupError"] = msg
		// An interface-state failure (down / no IPv4 / renamed / gone) is a
		// host-state problem the operator fixes by bringing the interface up
		// (e.g. reconnecting the VPN) — not a privilege problem. Flag it so the
		// UI shows that instead of the sudo/installer capability guidance.
		data["KillswitchSetupErrorIface"] = scannet.IsInterfaceStateError(msg)
	}
	data["KillswitchActive"] = scannet.IsActive()
	// Housekeeping panel — top-10 largest scan rows so the operator
	// can prune the actual offenders. Failures are non-fatal.
	if largest, err := h.db.ListLargestScans(10); err == nil {
		data["LargestScans"] = largest
	}
	// VACUUM result flash from /settings/vacuum redirect.
	data["VacuumResult"] = r.URL.Query().Get("vacuum")
	// Re-compress result flash from /settings/recompress redirect.
	data["RecompressResult"] = r.URL.Query().Get("recompress")
	data["RecompressFreedMB"] = r.URL.Query().Get("freedmb")
	// Network Tuning panel: current sysctls vs recommended + helper availability.
	nt := netTuneData(r)
	data["NetTune"] = nt
	// Optimization panel (Fast re-optimize + Deep calibration). Reuse the helper
	// availability netTuneData already probed so we don't run sudo twice.
	avail, _ := nt["Available"].(bool)
	data["Optimize"] = h.optimizeData(r, avail)
	// Server Clock panel (TOTP time / NTP offset).
	data["NTP"] = ntpData()
	h.render(w, "layout", data)
}

// SettingsVacuum is the manual housekeeping button. POST-only; runs
// WAL checkpoint + VACUUM; redirects back to /settings with a flash
// query param so the page can show the result. Blocking and slow on a
// large DB — there's an explicit confirmation in the UI.
func (h *Handler) SettingsVacuum(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	if err := h.db.VacuumNow(); err != nil {
		http.Redirect(w, r, "/settings?vacuum=error", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/settings?vacuum=done", http.StatusSeeOther)
}

// SettingsRecompress is the lossless shrink button: it rewrites historical scans
// whose result is still stored uncompressed as gzip blobs (nothing is deleted or
// trimmed — the JSON is byte-identical after a decode). POST-only; redirects back
// with a flash reporting how many rows it compressed and roughly how much space
// VACUUM can now reclaim. Freed pages are returned to the OS only by a subsequent
// VACUUM, so the flash points the operator there next.
func (h *Handler) SettingsRecompress(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	n, freed, err := h.db.RecompressResults()
	if err != nil {
		http.Redirect(w, r, "/settings?recompress=error", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, fmt.Sprintf("/settings?recompress=%d&freedmb=%d", n, freed/(1024*1024)), http.StatusSeeOther)
}

// SettingsSave handles POST to save settings
func (h *Handler) SettingsSave(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	// Block save if scans are running
	if h.db.HasRunningScans() {
		http.Redirect(w, r, "/settings?error=scans_running", http.StatusSeeOther)
		return
	}

	// Helper that parses a numeric form field into the given pointer with
	// optional clamping. Empty / unparsable input leaves the value at its
	// zero-default (which the Effective*() helpers fall back from).
	pi := func(name string, lo, hi int) int {
		v := 0
		fmt.Sscanf(r.FormValue(name), "%d", &v)
		if hi > 0 && v > hi {
			v = hi
		}
		if v < lo {
			v = lo
		}
		return v
	}

	// Web tier
	webTimeout := pi("web_timeout", 1, 600)
	webConc := pi("web_max_concurrent", 1, 999)
	webRate := pi("web_rate_limit", 0, 10000)

	// Network tier
	netTimeout := pi("network_timeout", 1, 1800)
	netConc := pi("network_max_concurrent", 1, 32)
	netRate := pi("network_rate_limit", 0, 1000000)
	bruteThreads := pi("brute_threads", 1, 256)
	maxCPU := pi("max_cpu_percent", 10, 100)
	memReserve := pi("mem_reserve_percent", 5, 50)

	// Legacy globals — keep them in sync with the web tier so older code
	// paths that still read MaxConcurrent / RateLimit / DefaultTimeout
	// directly behave identically to the web settings.
	timeout := webTimeout
	if timeout == 0 {
		timeout = 30
	}
	conc := webConc
	if conc == 0 {
		conc = 30
	}
	rateLimit := webRate

	proxyURL := strings.TrimSpace(r.FormValue("proxy_url"))
	useProxy := r.FormValue("use_proxy") == "on"
	useBurp := r.FormValue("burp_proxy") == "on"
	if useBurp {
		proxyURL = "http://127.0.0.1:8080"
		useProxy = true
	}
	burpSuccessOnly := r.FormValue("burp_success_only") == "on"
	// Replaying findings is meaningless without a proxy URL — clamp here
	// so a stale "on" flag from before the proxy was disabled doesn't
	// linger in saved settings.
	if !useProxy || proxyURL == "" {
		burpSuccessOnly = false
	}

	// User-agent pool (textarea, one per line) — this IS the list + manual-add
	// UI. Trim, drop blanks, dedupe preserving order. Empty falls back to the
	// seeded real-browser defaults (never the retired scaNNer/1.0 fingerprint).
	var userAgents []string
	seenUA := map[string]bool{}
	for _, line := range strings.Split(r.FormValue("user_agents"), "\n") {
		ua := strings.TrimSpace(line)
		if ua == "" || seenUA[ua] {
			continue
		}
		seenUA[ua] = true
		userAgents = append(userAgents, ua)
	}
	if len(userAgents) == 0 {
		userAgents = append([]string(nil), models.DefaultUserAgents...)
	}
	// Serper.dev API key pool (Google Metadata Collector) — one key per line,
	// trimmed, blanks dropped, deduped preserving order.
	var serperKeys []string
	seenSerper := map[string]bool{}
	for _, line := range strings.Split(r.FormValue("serper_api_keys"), "\n") {
		k := strings.TrimSpace(line)
		if k == "" || seenSerper[k] {
			continue
		}
		seenSerper[k] = true
		serperKeys = append(serperKeys, k)
	}
	uaMode := "rotate"
	if r.FormValue("ua_mode") == "fixed" {
		uaMode = "fixed"
	}
	userAgent := userAgents[0] // fixed-mode / tool-flag active UA = first entry

	exportFmt := r.FormValue("default_export_fmt")

	// Outbound network interface (killswitch). Empty value = default
	// mode (no binding). Non-empty must resolve to a real, UP interface
	// with a primary IPv4 — otherwise reject the save so the user
	// can't end up with a configured iface that doesn't actually bind.
	ifaceName := strings.TrimSpace(r.FormValue("network_interface"))
	ifaceIP := ""
	if ifaceName != "" {
		ip, err := scannet.ResolvePrimaryIPv4(ifaceName)
		if err != nil {
			http.Redirect(w, r, "/settings?error=iface_invalid&detail="+url.QueryEscape(err.Error()), http.StatusSeeOther)
			return
		}
		ifaceIP = ip
	}

	// Killswitch scope (scan_only default). Only all_traffic is honoured as an
	// explicit opt-in; anything else normalises to scan_only.
	killswitchScope := "scan_only"
	if r.FormValue("killswitch_scope") == "all_traffic" {
		killswitchScope = "all_traffic"
	}

	// VPN watchdog (auto-reconnect + resume on tunnel drop). Checkbox absent =
	// unchecked = off; the value is always persisted so the default-on only
	// applies until the first save.
	vpnAutoReconnect := r.FormValue("vpn_auto_reconnect") == "on"
	vpnConnection := strings.TrimSpace(r.FormValue("vpn_connection"))
	vpnInterface := strings.TrimSpace(r.FormValue("vpn_interface"))
	vpnReconnectAfter := pi("vpn_reconnect_after_sec", 5, 3600)
	webPreflight := r.FormValue("web_reachability_preflight") == "on"
	webPreflightTimeout := pi("web_preflight_timeout", 1, 60)

	// Keep the stored SMTP password when the field is submitted blank (the form
	// never renders the saved secret, so blank means "unchanged") — but ONLY
	// while a username is present. With no username there is no authentication,
	// so a blank password means "clear it". That's how you convert a previously
	// authenticated config to a no-auth relay: empty the Username field and the
	// stored password is dropped too (rather than lingering, unused).
	smtpUser := strings.TrimSpace(r.FormValue("smtp_user"))
	// The form never renders the saved password (secrecy), so a blank field
	// ALWAYS means "unchanged" — keep the stored one. This is unconditional so
	// saving any other setting can never wipe the password. To actually remove
	// it, the operator ticks the explicit "clear saved password" box.
	smtpPass := r.FormValue("smtp_password")
	if smtpPass == "" && r.FormValue("smtp_password_clear") != "on" {
		smtpPass = h.db.GetSettings().SMTPPassword
	}

	updCadence := "daily"
	if r.FormValue("update_cadence") == "weekly" {
		updCadence = "weekly"
	}
	updTime := strings.TrimSpace(r.FormValue("update_time"))
	if _, _, err := parseHHMM(updTime); err != nil {
		updTime = "03:00"
	}
	s := models.AppSettings{
		DefaultTimeout:           timeout,
		MaxConcurrent:            conc,
		RateLimit:                rateLimit,
		WebTimeout:               webTimeout,
		WebMaxConcurrent:         webConc,
		WebRateLimit:             webRate,
		WebReachabilityPreflight: webPreflight,
		WebPreflightTimeout:      webPreflightTimeout,
		NetworkTimeout:           netTimeout,
		NetworkMaxConcurrent:     netConc,
		NetworkRateLimit:         netRate,
		BruteThreads:             bruteThreads,
		MaxCPUPercent:            maxCPU,
		MemReservePercent:        memReserve,
		ProxyURL:                 proxyURL,
		UseProxy:                 useProxy,
		BurpSuccessOnly:          burpSuccessOnly,
		UserAgent:                userAgent,
		UserAgents:               userAgents,
		UAMode:                   uaMode,
		DefaultExportFmt:         exportFmt,
		WPScanAPIKey:             strings.TrimSpace(r.FormValue("wpscan_api_key")),
		HIBPAPIKey:               strings.TrimSpace(r.FormValue("hibp_api_key")),
		GitHubToken:              strings.TrimSpace(r.FormValue("github_token")),
		ShodanAPIKey:             strings.TrimSpace(r.FormValue("shodan_api_key")),
		CensysID:                 strings.TrimSpace(r.FormValue("censys_id")),
		CensysSecret:             strings.TrimSpace(r.FormValue("censys_secret")),
		VirusTotalAPIKey:         strings.TrimSpace(r.FormValue("virustotal_api_key")),
		SerperAPIKeys:            serperKeys,
		NetworkInterface:         ifaceName,
		NetworkInterfaceIP:       ifaceIP,
		KillswitchScope:          killswitchScope,
		VPNAutoReconnect:         vpnAutoReconnect,
		VPNConnection:            vpnConnection,
		VPNInterface:             vpnInterface,
		VPNReconnectAfterSec:     vpnReconnectAfter,
		SMTPHost:                 strings.TrimSpace(r.FormValue("smtp_host")),
		SMTPPort:                 pi("smtp_port", 0, 65535),
		SMTPUser:                 smtpUser,
		SMTPFrom:                 strings.TrimSpace(r.FormValue("smtp_from")),
		SMTPTLSMode:              smtpTLSMode(r.FormValue("smtp_tls_mode")),
		SMTPPassword:             smtpPass,
		TwoFactorAvailable:       r.FormValue("two_factor_available") == "on",
		NTPServer:                strings.TrimSpace(r.FormValue("ntp_server")),
		UpdateAutoEnabled:        r.FormValue("update_auto_enabled") == "on",
		UpdateCadence:            updCadence,
		UpdateWeekday:            pi("update_weekday", 0, 6),
		UpdateTime:               updTime,
		UpdateCVEEnabled:         r.FormValue("update_cve_enabled") == "on",
		UpdateNucleiEnabled:      r.FormValue("update_nuclei_enabled") == "on",
		UpdateWpscanEnabled:      r.FormValue("update_wpscan_enabled") == "on",
	}
	h.db.SaveSettings(s)
	// Recompute the auto-update next-run so a changed cadence/time takes effect now.
	h.reseedUpdateNextRun()
	// Re-measure the TOTP clock offset against the (possibly new) NTP server.
	// Async — an unreachable server must not block saving the rest of settings.
	go h.refreshNTP()
	// Apply the CPU budget to the capacity governor immediately (no restart).
	capacity.SetCPUBudget(float64(s.EffectiveMaxCPUPercent()) / 100)
	// Apply the app-memory reserve to the memory governor immediately (no restart).
	SetMemReserve(float64(s.EffectiveMemReservePercent()) / 100)

	// Rebuild the killswitch namespace + monitor to match the new
	// settings value. Order matters: tear down the old one first so the
	// veth name doesn't collide, then Setup with the new iface (which
	// also re-arms the runtime monitor inside Setup → StartMonitor flow).
	//
	// Errors are logged but don't roll back the settings save — the
	// user explicitly asked for this iface and may need to fix
	// privileges or restore the interface manually.
	wasMonitoring := scannet.IsMonitoring()
	_ = scannet.Teardown()
	if s.NetworkInterface != "" {
		// Record the scope BEFORE Setup so the OUTPUT rules match the choice;
		// the monitor's self-heal Setup(iface) reads the same package value.
		scannet.SetKillswitchScope(s.KillswitchScope)
		if err := scannet.RequiresPrivilege(); err != nil {
			log.Printf("⚠ Killswitch unavailable: %v", err)
			h.recordNetEvent(models.NetworkEvent{
				EventType: models.NetEvtKillswitchArmFailed, Severity: models.NetSevCritical,
				Interface: s.NetworkInterface, Detail: "killswitch unavailable: " + err.Error(),
			})
		} else if err := scannet.Setup(s.NetworkInterface); err != nil {
			log.Printf("⚠ Killswitch setup failed: %v", err)
			h.recordNetEvent(models.NetworkEvent{
				EventType: models.NetEvtKillswitchArmFailed, Severity: models.NetSevCritical,
				Interface: s.NetworkInterface, Detail: "killswitch setup failed: " + err.Error(),
			})
		} else {
			scannet.StartMonitor(
				s.NetworkInterface,
				s.NetworkInterfaceIP,
				h.scanMgr.CancelAll,
				h.db.MarkScanError,
				func(ipv4 string) { // auto-re-arm rebind: point Go-side dialers at the new lease
					if ip := net.ParseIP(ipv4); ip != nil {
						shared.SetGlobalLocalAddr(&net.TCPAddr{IP: ip})
					}
				},
				h.RecordKillswitchEvent,
			)
			if !wasMonitoring { // off → on transition only (re-saving stays quiet)
				h.recordNetEvent(models.NetworkEvent{
					EventType: models.NetEvtKillswitchArmed, Severity: models.NetSevInfo,
					Interface: s.NetworkInterface,
					Detail:    "killswitch armed on " + s.NetworkInterface,
				})
			}
		}
		// Bind every Go-side dialer — including the always-on connectivity
		// probe — to the freshly resolved interface IP so the change takes
		// effect immediately, whether or not the namespace armed.
		// s.NetworkInterfaceIP was just re-resolved above, so it's current.
		if ip := net.ParseIP(s.NetworkInterfaceIP); ip != nil {
			shared.SetGlobalLocalAddr(&net.TCPAddr{IP: ip})
		}
	} else {
		// Switching back to default mode — stop the runtime monitor AND clear
		// the process-wide Go-side binding. Without the clear, the connectivity
		// probe (and every inline dialer) keeps sourcing from the now-unpinned
		// interface's possibly-stale IP: every dial fails and the header shows a
		// false "Offline" until the next restart, even though Settings reads
		// "Default". This was the actual cause of a "Default but Offline" report.
		scannet.StartMonitor("", "", h.scanMgr.CancelAll, h.db.MarkScanError, nil, nil)
		shared.SetGlobalLocalAddr(nil)
		if wasMonitoring { // on → off transition only
			h.recordNetEvent(models.NetworkEvent{
				EventType: models.NetEvtKillswitchDisarmed, Severity: models.NetSevInfo,
				Detail: "killswitch disarmed — returned to default routing",
			})
		}
	}

	http.Redirect(w, r, "/settings?success=saved", http.StatusSeeOther)
}

// SettingsAPI returns current settings as JSON (for scan lock checks)
func (h *Handler) SettingsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"settings":    h.db.GetSettings(),
		"has_running": h.db.HasRunningScans(),
	})
}

// PreflightInterfaceCheck is the killswitch's pre-scan health gate.
// Returns nil if either default mode is in effect (no killswitch) or
// the pinned interface is still UP and still carrying the expected
// IPv4. Returns a wrapped error otherwise — handler should redirect
// the user with ?error=iface_down and NOT create a scan record.
func (h *Handler) PreflightInterfaceCheck() error {
	s := h.db.GetSettings()
	return scannet.CheckInterfaceUp(s.NetworkInterface, s.NetworkInterfaceIP)
}

// BuildHTTPOptions creates HTTPOptions from current settings + per-scan form data
// BuildHTTPOptionsFromSettings builds the same shared.HTTPOptions that
// BuildHTTPOptions would produce, but reads only from Settings — no
// per-request fields. Used by Restart paths where there is no Request
// context. Audit fix: many scan_control.go restart cases passed nil
// opts, which meant a re-run silently dropped proxy / UA / killswitch
// binding even though those Settings hadn't changed.
func (h *Handler) BuildHTTPOptionsFromSettings() *shared.HTTPOptions {
	return h.BuildHTTPOptions(nil)
}

func (h *Handler) BuildHTTPOptions(r *http.Request) *shared.HTTPOptions {
	settings := h.db.GetSettings()
	var opts *shared.HTTPOptions
	if r != nil {
		opts = shared.ParseHTTPOptions(r)
	}
	if opts == nil {
		opts = &shared.HTTPOptions{}
	}
	// User-agent pool + selection mode from Settings (replaces the single
	// scaNNer/1.0 fingerprint). A per-scan UA from the run form wins as a fixed
	// override; otherwise the pool + UAMode drive selection (rotate = random per
	// request/invocation, fixed = the first/selected UA).
	opts.UserAgents = settings.EffectiveUserAgents()
	if opts.UserAgent != "" {
		opts.RotateUA = false // explicit per-scan UA: present exactly it
	} else {
		opts.RotateUA = settings.UAMode != "fixed"
		opts.UserAgent = settings.UserAgent
	}
	// Publish a concrete picked UA process-wide for paths that don't thread opts
	// through — most importantly nmap NSE (shared.RunNmap injects http.useragent).
	shared.SetGlobalUserAgent(opts.PickUserAgent())
	if settings.UseProxy && settings.ProxyURL != "" {
		opts.ProxyURL = settings.ProxyURL
		opts.BurpSuccessOnly = settings.BurpSuccessOnly
	}
	opts.Timeout = time.Duration(settings.EffectiveWebTimeout()) * time.Second
	// Reachability preflight — web modules skip TLS-dead targets when enabled.
	opts.PreflightEnabled = settings.WebReachabilityPreflight
	opts.PreflightTimeout = time.Duration(settings.EffectiveWebPreflightTimeout()) * time.Second

	// Wire the outbound-binding killswitch. When the user has pinned
	// a network interface in Settings, every dialer + subprocess in
	// the scan pipeline must source its traffic from this IP. nil
	// LocalAddr = default mode (no binding), which is the safe
	// fallback if NetworkInterfaceIP somehow ends up unparseable.
	//
	// Also installs the value into shared.SetGlobalLocalAddr so the
	// 20+ inline net.Dialer sites across modules that don't thread
	// opts through can still pick it up via BoundDialer's fallback
	// path. This way a settings change propagates to every dialer
	// without each module needing a signature update.
	if settings.NetworkInterface != "" && settings.NetworkInterfaceIP != "" {
		// Re-resolve the pinned interface's CURRENT primary IPv4 at every scan
		// launch. A VPN reconnect hands out a NEW lease, so the IP saved in
		// Settings goes stale; binding host-process dials (BoundDialer) to a
		// dead source IP makes every reachability probe fail "Unreachable" while
		// the netns subprocess path still works. Prefer the live IP; fall back to
		// the saved one only if the interface can't be resolved right now.
		ipStr := settings.NetworkInterfaceIP
		if live, err := scannet.ResolvePrimaryIPv4(settings.NetworkInterface); err == nil && live != "" {
			ipStr = live
		}
		if ip := net.ParseIP(ipStr); ip != nil {
			opts.NetworkInterface = settings.NetworkInterface
			opts.LocalAddr = &net.TCPAddr{IP: ip}
			shared.SetGlobalLocalAddr(opts.LocalAddr)
		}
	} else {
		shared.SetGlobalLocalAddr(nil)
	}
	return opts
}

// BeginScan registers a scan with the manager and attaches the cancellation context
// + warning callback to opts. It also records the opts pointer on the
// ScanManager so FinishScan / Cancel can flush its transport idle pools
// at scan-end without modules having to remember to do it themselves.
func (h *Handler) BeginScan(scanID string, opts *shared.HTTPOptions) *shared.HTTPOptions {
	ctx := h.scanMgr.Register(scanID)
	if opts == nil {
		opts = &shared.HTTPOptions{}
	}
	opts.Ctx = ctx
	opts.OnWarning = func(msg string) {
		h.scanMgr.SetWarning(scanID, msg)
	}
	h.scanMgr.RegisterOpts(scanID, opts)
	// Proxy-reachability preflight. A common support confusion: the user
	// has an upstream proxy (Burp) enabled in Settings but the proxy
	// isn't running, so confirmed-hit replays (ReplayHit) silently fail
	// and the operator concludes "the scan is full of connection errors /
	// broken". Probe the proxy once at scan start with a short localhost
	// dial and surface a single clear warning if it's down, instead of
	// leaving the failures silent. Uses a plain dialer (NOT BoundDialer):
	// a localhost proxy must not be reached through the killswitch's
	// pinned outbound interface.
	if px := strings.TrimSpace(opts.ProxyURL); px != "" {
		if u, err := url.Parse(px); err == nil && u.Host != "" {
			addr := u.Host
			if u.Port() == "" {
				if u.Scheme == "https" {
					addr = u.Host + ":443"
				} else {
					addr = u.Host + ":8080"
				}
			}
			if c, derr := net.DialTimeout("tcp", addr, 1500*time.Millisecond); derr != nil {
				opts.OnWarning(fmt.Sprintf("Proxy %s is enabled in Settings but unreachable — confirmed-hit replays to Burp will not arrive. Start Burp/the proxy, or turn off the proxy in Settings.", px))
			} else {
				c.Close()
			}
		}
	}
	return opts
}

// FinishScan marks a scan done (unless cancelled) and releases its context.
// Uses an atomic conditional UPDATE (audit B34) so a cancel that fires
// concurrently with the scan-completion goroutine doesn't get overwritten.
// Previously this Read→Write sequence was TOCTOU-racy and would flip a
// freshly-cancelled scan back to done.
func (h *Handler) FinishScan(scanID string) {
	// Drop the console-dedup state for this scan (bounded map hygiene).
	h.db.ClearConsoleDedup(scanID)
	// If the connectivity monitor paused this scan, stamp 'paused' (preserving
	// the partial result for resume) instead of finalizing it as done/error.
	if h.scanMgr.WasPaused(scanID) {
		msg := h.scanMgr.Warning(scanID)
		if msg == "" {
			msg = "Paused — connectivity lost; will resume automatically when the internet is back."
		}
		h.db.MarkScanPaused(scanID, msg)
	} else {
		h.db.MarkDoneUnlessCancelled(scanID)
	}
	// Drop any resume-base stash for this scan (set when it was a resumed run).
	// If it re-paused, the DB result already holds the merged old+new, so the
	// next resume re-derives a fresh base from the row.
	h.db.ClearResumeBase(scanID)
	h.scanMgr.Unregister(scanID)
	// This scan just freed its workspace — wake the sequential-scan scheduler
	// so any scan queued behind it starts within ~1s instead of on the next tick.
	kickScanQueue()
	// Also wake the update scheduler: a tool/DB update that was deferred because
	// this scan was using that tool can now run (per-tool scan-wait drained).
	kickUpdateQueue()
	// Extract + cache this scan's vulnerabilities off the request path so the
	// /vulnerabilities index build never has to walk this (possibly huge) result
	// blob on page load. Best-effort; safe to skip on failure.
	go h.warmScanVulnCache(scanID)
	// If this scan was a vulnerability rescan, reconcile: archive any verified
	// finding the fresh run no longer reports (no-op for normal scans).
	go h.reconcileRescan(scanID)
}

// --- Workspace CRUD ---

func (h *Handler) WorkspaceCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	desc := strings.TrimSpace(r.FormValue("description"))
	if name == "" {
		http.Redirect(w, r, "/settings?error=name_required", http.StatusSeeOther)
		return
	}
	_, err := h.db.CreateWorkspace(name, desc)
	if err != nil {
		http.Redirect(w, r, "/settings?error=create_failed", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/settings?success=workspace_created", http.StatusSeeOther)
}

func (h *Handler) WorkspaceDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	id := r.FormValue("id")
	if id == database.DefaultWorkspaceID {
		http.Redirect(w, r, "/settings?error=cannot_delete_default", http.StatusSeeOther)
		return
	}
	if id != "" {
		h.db.DeleteWorkspace(id)
		if c, err := r.Cookie(activeWSCookie); err == nil && c.Value == id {
			http.SetCookie(w, &http.Cookie{
				Name:     activeWSCookie,
				Value:    database.DefaultWorkspaceID,
				Path:     "/",
				MaxAge:   365 * 24 * 3600,
				HttpOnly: true,
				SameSite: http.SameSiteLaxMode,
			})
		}
	}
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

// WorkspaceReset wipes all per-workspace data (scans, targets, target
// lists) for the active workspace WITHOUT deleting the workspace itself.
// Global state — settings, API keys, CVE DB cache — is preserved.
// Destructive; requires POST + confirm form field.
func (h *Handler) WorkspaceReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	ws := h.activeWorkspace(r)
	if ws == nil {
		http.Redirect(w, r, "/settings?error=no_workspace", http.StatusSeeOther)
		return
	}
	// Hard-confirm checkbox required.
	if r.FormValue("confirm") != "yes" {
		http.Redirect(w, r, "/settings?error=reset_not_confirmed", http.StatusSeeOther)
		return
	}
	scanCount, targetCount, listCount := h.db.ResetWorkspace(ws.ID)
	http.Redirect(w, r,
		"/settings?success=workspace_reset&scans="+strconv.Itoa(scanCount)+
			"&targets="+strconv.Itoa(targetCount)+"&lists="+strconv.Itoa(listCount),
		http.StatusSeeOther)
}

// --- Target CRUD ---

// TargetAdd handles adding a single target
func (h *Handler) TargetAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ws := h.activeWorkspace(r)
	value := strings.TrimSpace(r.FormValue("value"))
	targetType := models.TargetType(r.FormValue("type"))
	note := strings.TrimSpace(r.FormValue("note"))
	listIDs := h.resolveListIDs(r, ws.ID)

	if value == "" {
		http.Redirect(w, r, "/targets?error=value_required", http.StatusSeeOther)
		return
	}

	// If IPv4 type and value is a CIDR or hyphen-range, expand to per-IP rows.
	if targetType == models.TargetIPv4 && (strings.Contains(value, "/") || isIPv4Range(value)) {
		var added, skipped, invalid int
		if strings.Contains(value, "/") {
			added, skipped, invalid = h.expandAndAddCIDR(ws.ID, value, note, listIDs)
		} else {
			added, skipped, invalid = h.expandAndAddIPSpec(ws.ID, value, note, listIDs)
		}
		http.Redirect(w, r, fmt.Sprintf("/targets?success=bulk_added&added=%d&skipped=%d&invalid=%d", added, skipped, invalid), http.StatusSeeOther)
		return
	}

	if !validateTarget(value, targetType) {
		http.Redirect(w, r, "/targets?error=invalid_target", http.StatusSeeOther)
		return
	}
	// If the target already exists, don't reject it as a duplicate when this
	// submission carries categor(ies) — apply them to the existing target
	// (a target can belong to several categories) instead of dropping it.
	if h.db.TargetExists(ws.ID, value) {
		if len(listIDs) > 0 {
			h.db.CreateTargetMulti(ws.ID, value, targetType, note, listIDs)
			http.Redirect(w, r, "/targets?success=recategorized", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/targets?error=duplicate", http.StatusSeeOther)
		return
	}

	h.db.CreateTargetMulti(ws.ID, value, targetType, note, listIDs)
	http.Redirect(w, r, "/targets?success=target_added", http.StatusSeeOther)
}

// TargetListCreate handles POST /targets/lists/create — adds a new named
// bucket within the active workspace.
func (h *Handler) TargetListCreate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ws := h.activeWorkspace(r)
	name := strings.TrimSpace(r.FormValue("name"))
	desc := strings.TrimSpace(r.FormValue("description"))
	if name == "" {
		http.Redirect(w, r, "/targets?error=list_name_required", http.StatusSeeOther)
		return
	}
	tl, err := h.db.CreateTargetList(ws.ID, name, desc)
	if err != nil || tl == nil {
		http.Redirect(w, r, "/targets?error=list_create_failed", http.StatusSeeOther)
		return
	}
	// A category can be created around EXISTING targets: any checked
	// `target_ids` are filed under the new list right away (the operator's
	// stated goal — categorize targets already in the system, not just add
	// brand-new ones). Each is validated to belong to the workspace.
	if ids := h.validateWorkspaceTargetIDs(r.Form["target_ids"], ws.ID); len(ids) > 0 {
		h.db.AddTargetsToList(tl.ID, ids)
	}
	http.Redirect(w, r, "/targets?list="+tl.ID+"&success=list_created", http.StatusSeeOther)
}

// validateWorkspaceTargetIDs filters a set of target IDs down to those that
// actually belong to the workspace (guards the membership endpoints against
// cross-workspace IDs submitted via a crafted/stale form).
func (h *Handler) validateWorkspaceTargetIDs(ids []string, workspaceID string) []string {
	var out []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if t, err := h.db.GetTarget(id); err == nil && t != nil && t.WorkspaceID == workspaceID {
			out = append(out, id)
		}
	}
	return out
}

// TargetListAddTargets handles POST /targets/lists/add — files EXISTING
// targets under an existing category. This is the "add already-present
// targets to this list" flow.
func (h *Handler) TargetListAddTargets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.ParseForm()
	ws := h.activeWorkspace(r)
	listID := strings.TrimSpace(r.FormValue("list_id"))
	tl, err := h.db.GetTargetList(listID)
	if err != nil || tl == nil || tl.WorkspaceID != ws.ID {
		http.Redirect(w, r, "/targets?error=list_not_found", http.StatusSeeOther)
		return
	}
	ids := h.validateWorkspaceTargetIDs(r.Form["target_ids"], ws.ID)
	if len(ids) > 0 {
		h.db.AddTargetsToList(listID, ids)
	}
	http.Redirect(w, r, "/targets?list="+listID+"&success=targets_categorized", http.StatusSeeOther)
}

// TargetSetCategories handles POST /targets/categories — replaces the full
// set of categories a single target belongs to (per-target category editor).
// A target may be filed under several; an empty set leaves it uncategorized.
func (h *Handler) TargetSetCategories(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.ParseForm()
	ws := h.activeWorkspace(r)
	targetID := strings.TrimSpace(r.FormValue("target_id"))
	t, err := h.db.GetTarget(targetID)
	if err != nil || t == nil || t.WorkspaceID != ws.ID {
		http.Redirect(w, r, "/targets?error=target_not_found", http.StatusSeeOther)
		return
	}
	// Validate each chosen list belongs to the workspace, plus allow an
	// inline-new category (new_list_name) created on the spot.
	var listIDs []string
	seen := map[string]bool{}
	if name := strings.TrimSpace(r.FormValue("new_list_name")); name != "" {
		if tl, e := h.db.CreateTargetList(ws.ID, name, ""); e == nil && tl != nil {
			listIDs = append(listIDs, tl.ID)
			seen[tl.ID] = true
		}
	}
	for _, id := range r.Form["list_ids"] {
		if seen[id] {
			continue
		}
		if tl, e := h.db.GetTargetList(id); e == nil && tl != nil && tl.WorkspaceID == ws.ID {
			listIDs = append(listIDs, id)
			seen[id] = true
		}
	}
	h.db.SetTargetLists(targetID, listIDs)
	http.Redirect(w, r, "/targets?success=categories_updated", http.StatusSeeOther)
}

// TargetListDelete handles POST /targets/lists/delete — drops the list and
// resets every member's list_id to NULL (members are not deleted).
func (h *Handler) TargetListDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ws := h.activeWorkspace(r)
	id := strings.TrimSpace(r.FormValue("id"))
	if id == "" {
		http.Redirect(w, r, "/targets", http.StatusSeeOther)
		return
	}
	tl, err := h.db.GetTargetList(id)
	if err != nil || tl == nil || tl.WorkspaceID != ws.ID {
		http.Redirect(w, r, "/targets?error=list_not_found", http.StatusSeeOther)
		return
	}
	h.db.DeleteTargetList(id)
	http.Redirect(w, r, "/targets?success=list_deleted", http.StatusSeeOther)
}

// resolveListID picks the list_id for an add/bulk-import request. The form
// can either pick an existing list (`list_id=<uuid>`) or create a new one
// inline (`list_id=__new__` + `new_list_name=<text>`). Returns "" for the
// uncategorized bucket. The list is verified to belong to the workspace.
// resolveListIDs is the many-to-many version: it reads every checked
// `list_ids` value (a target may be filed under several categories) plus an
// optional inline-new list (`list_id=__new__` + `new_list_name`). Each is
// validated to belong to the workspace. Returns a de-duplicated slice; empty
// = uncategorized.
func (h *Handler) resolveListIDs(r *http.Request, workspaceID string) []string {
	r.ParseForm() // idempotent; ensures r.Form["list_ids"] is populated
	seen := map[string]bool{}
	var out []string
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			return
		}
		seen[id] = true
		out = append(out, id)
	}
	// Inline-new list (from the "＋ new category" field on the add form).
	if strings.TrimSpace(r.FormValue("list_id")) == "__new__" || strings.TrimSpace(r.FormValue("new_list_name")) != "" {
		if name := strings.TrimSpace(r.FormValue("new_list_name")); name != "" {
			if tl, err := h.db.CreateTargetList(workspaceID, name, strings.TrimSpace(r.FormValue("new_list_description"))); err == nil && tl != nil {
				add(tl.ID)
			}
		}
	}
	// Existing categories: checkboxes named list_ids. Also accept a single
	// legacy list_id value (non-sentinel) for back-compat.
	for _, id := range r.Form["list_ids"] {
		if tl, err := h.db.GetTargetList(id); err == nil && tl != nil && tl.WorkspaceID == workspaceID {
			add(id)
		}
	}
	if single := strings.TrimSpace(r.FormValue("list_id")); single != "" && single != "__new__" {
		if tl, err := h.db.GetTargetList(single); err == nil && tl != nil && tl.WorkspaceID == workspaceID {
			add(single)
		}
	}
	return out
}

func (h *Handler) resolveListID(r *http.Request, workspaceID string) string {
	listID := strings.TrimSpace(r.FormValue("list_id"))
	if listID == "__new__" {
		name := strings.TrimSpace(r.FormValue("new_list_name"))
		if name == "" {
			return ""
		}
		desc := strings.TrimSpace(r.FormValue("new_list_description"))
		tl, err := h.db.CreateTargetList(workspaceID, name, desc)
		if err != nil || tl == nil {
			return ""
		}
		return tl.ID
	}
	if listID == "" {
		return ""
	}
	tl, err := h.db.GetTargetList(listID)
	if err != nil || tl == nil || tl.WorkspaceID != workspaceID {
		return ""
	}
	return listID
}

// TargetBulkAdd handles bulk target import (textarea or file upload)
func (h *Handler) TargetBulkAdd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ws := h.activeWorkspace(r)
	r.ParseMultipartForm(10 << 20) // 10MB max — also fills r.PostForm for resolveListIDs
	note := strings.TrimSpace(r.FormValue("note"))
	listIDs := h.resolveListIDs(r, ws.ID)

	// Two input streams:
	//   - hostsField: free-form IPs / CIDRs / hyphen-ranges / domains / FQDNs.
	//                 Each line is classified by shared.ClassifyInput; no
	//                 type radio. CIDR/range entries expand to per-IP rows.
	//   - urlsField:  URLs with explicit scheme. Each non-empty, non-# line
	//                 is added as TargetURL verbatim (no expansion — the
	//                 path is meaningful and must survive).
	// File upload falls into the hosts stream (operators don't typically
	// paste URL lists from files).
	hostLines := []string{}
	file, _, err := r.FormFile("file")
	if err == nil {
		defer file.Close()
		hostLines = readLines(file)
	} else {
		hostLines = parseTargetLines(r.FormValue("targets"))
	}
	urlLines := parseTargetLines(r.FormValue("urls"))

	if len(hostLines) == 0 && len(urlLines) == 0 {
		http.Redirect(w, r, "/targets?error=no_targets", http.StatusSeeOther)
		return
	}

	added, skipped, invalid, recat := 0, 0, 0, 0

	// --- Hosts stream: auto-classify per line ---
	for _, line := range hostLines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// CIDR / hyphen-range: only valid for IPs. Try to expand.
		if strings.Contains(line, "/") || isIPv4Range(line) {
			if strings.Contains(line, "/") {
				if _, _, err := net.ParseCIDR(line); err == nil {
					a, s, i := h.expandAndAddCIDR(ws.ID, line, note, listIDs)
					added += a
					skipped += s
					invalid += i
					continue
				}
			} else if isIPv4Range(line) {
				a, s, i := h.expandAndAddIPSpec(ws.ID, line, note, listIDs)
				added += a
				skipped += s
				invalid += i
				continue
			}
			// Not a valid CIDR — fall through to classifier (might be
			// a hostname with a slash, which we reject below anyway).
		}

		// Single-token: let shared.ClassifyInput decide ipv4 / domain / fqdn.
		// A URL pasted into the hosts box gets re-routed to the URL type
		// rather than rejected, so the user isn't punished for putting
		// it in the wrong field.
		c, cerr := shared.ClassifyInput(line)
		if cerr != nil {
			invalid++
			continue
		}
		t := models.TargetType("")
		switch c.Kind {
		case shared.KindIP:
			t = models.TargetIPv4
		case shared.KindURL:
			t = models.TargetURL
		case shared.KindDomain:
			// shared.ClassifyInput collapses domain / FQDN into one kind.
			// Use the same heuristic the form used to: 3+ labels → FQDN.
			if strings.Count(line, ".") >= 2 {
				t = models.TargetFQDN
			} else {
				t = models.TargetDomain
			}
		default:
			invalid++
			continue
		}
		exists := h.db.TargetExists(ws.ID, line)
		if _, err := h.db.CreateTargetMulti(ws.ID, line, t, note, listIDs); err != nil {
			skipped++
		} else if !exists {
			added++
		} else if len(listIDs) > 0 {
			// Already in the workspace, but this upload carried categor(ies)
			// it wasn't in yet — apply them WITHOUT dropping its existing
			// ones (a target can belong to several categories at once).
			recat++
		} else {
			skipped++
		}
	}

	// --- URL stream: each line is a TargetURL (scheme required by classifier) ---
	for _, line := range urlLines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Tolerant: if user pasted a bare host into the URLs field,
		// prepend http:// so it still validates as a URL kind.
		if !strings.Contains(line, "://") {
			line = "http://" + line
		}
		c, cerr := shared.ClassifyInput(line)
		if cerr != nil || c.Kind != shared.KindURL {
			invalid++
			continue
		}
		exists := h.db.TargetExists(ws.ID, line)
		if _, err := h.db.CreateTargetMulti(ws.ID, line, models.TargetURL, note, listIDs); err != nil {
			skipped++
		} else if !exists {
			added++
		} else if len(listIDs) > 0 {
			recat++
		} else {
			skipped++
		}
	}

	http.Redirect(w, r, fmt.Sprintf("/targets?success=bulk_added&added=%d&skipped=%d&invalid=%d&recat=%d", added, skipped, invalid, recat), http.StatusSeeOther)
}

func (h *Handler) TargetDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := r.FormValue("id")
	if id != "" {
		h.db.DeleteTarget(id)
	}
	http.Redirect(w, r, "/targets", http.StatusSeeOther)
}

// --- IPv4 range / CIDR expansion ---

// isIPv4Range returns true when the input looks like a hyphen-range:
//
//	192.168.1.10-50              (last-octet shorthand)
//	10.0.0.1-10.0.0.50           (full IP-to-IP range)
//
// Detection is purely syntactic — final validity is decided by the expander.
func isIPv4Range(s string) bool {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "-") || strings.Contains(s, "/") {
		return false
	}
	dash := strings.LastIndex(s, "-")
	if dash <= 0 {
		return false
	}
	left := s[:dash]
	octets := strings.Split(left, ".")
	if len(octets) != 4 {
		return false
	}
	for _, o := range octets {
		if o == "" {
			return false
		}
		for _, r := range o {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

// expandAndAddIPSpec accepts either a CIDR (192.168.1.0/24) or a hyphen
// range (192.168.1.10-50 or 10.0.0.1-10.0.0.50) and adds each resulting
// host IP as a target. Wraps shared.ExpandTargets so we get the same
// expansion semantics the scanners use.
func (h *Handler) expandAndAddIPSpec(wsID, spec, note string, listIDs []string) (added, skipped, invalid int) {
	ips := shared.ExpandTargets([]string{spec}, 65536)
	if len(ips) == 0 || (len(ips) == 1 && ips[0] == spec) {
		// Expander returned the input unchanged → it's not a recognized
		// CIDR/range; treat as invalid here.
		return 0, 0, 1
	}
	for _, ip := range ips {
		exists := h.db.TargetExists(wsID, ip)
		// Always upsert so an already-present IP still gains any new categories
		// from this upload (a target can belong to several categories at once)
		// instead of being silently dropped.
		if _, err := h.db.CreateTargetMulti(wsID, ip, models.TargetIPv4, note, listIDs); err != nil {
			skipped++
		} else if exists {
			skipped++
		} else {
			added++
		}
	}
	return
}

// expandAndAddCIDR parses a CIDR block and adds each host IP as a target.
// Returns (added, skipped, invalid) counts. listID may be "" for the
// uncategorized bucket.
func (h *Handler) expandAndAddCIDR(wsID, cidr, note string, listIDs []string) (added, skipped, invalid int) {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return 0, 0, 1
	}

	// Safety: don't expand blocks larger than /16 (65536 hosts)
	ones, bits := ipNet.Mask.Size()
	if bits != 32 || ones < 16 {
		return 0, 0, 1
	}

	hostCount := int(math.Pow(2, float64(bits-ones)))

	// Convert network IP to uint32 for iteration
	ip := ipNet.IP.To4()
	start := binary.BigEndian.Uint32(ip)

	for i := 0; i < hostCount; i++ {
		current := start + uint32(i)
		ipBytes := make(net.IP, 4)
		binary.BigEndian.PutUint32(ipBytes, current)
		ipStr := ipBytes.String()

		// Skip network and broadcast for /31+ blocks
		if hostCount > 2 {
			if i == 0 || i == hostCount-1 {
				continue
			}
		}

		exists := h.db.TargetExists(wsID, ipStr)
		// Always upsert so an already-present IP still gains any new categories
		// from this upload instead of being silently dropped.
		_, err := h.db.CreateTargetMulti(wsID, ipStr, models.TargetIPv4, note, listIDs)
		if err != nil {
			skipped++
		} else if exists {
			skipped++
		} else {
			added++
		}
	}
	return
}

// --- Helpers ---

// parseTargetLines splits input text by newlines, commas, or semicolons
func parseTargetLines(text string) []string {
	// Normalize separators to newlines
	text = strings.ReplaceAll(text, ",", "\n")
	text = strings.ReplaceAll(text, ";", "\n")
	text = strings.ReplaceAll(text, "\r\n", "\n")

	var result []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			result = append(result, line)
		}
	}
	return result
}

// readLines reads lines from an io.Reader (file upload)
func readLines(r io.Reader) []string {
	var lines []string
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			// Also handle comma-separated values in file
			for _, part := range strings.Split(line, ",") {
				part = strings.TrimSpace(part)
				if part != "" {
					lines = append(lines, part)
				}
			}
		}
	}
	return lines
}

// --- Validation ---

func validateTarget(value string, t models.TargetType) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	switch t {
	case models.TargetIPv4:
		// Accept a single IP, a CIDR, or a hyphen-range (192.168.1.10-50
		// or 10.0.0.1-10.0.0.50). CIDR/range get expanded by the caller.
		if strings.Contains(value, "/") {
			if _, _, err := net.ParseCIDR(value); err == nil {
				return true
			}
			return false
		}
		if isIPv4Range(value) {
			ips := shared.ExpandTargets([]string{value}, 65536)
			return len(ips) > 0 && (len(ips) > 1 || ips[0] != value)
		}
		ip := net.ParseIP(value)
		return ip != nil && ip.To4() != nil
	case models.TargetDomain, models.TargetFQDN:
		// Accept any hostname-shaped input — at least one dot, no spaces /
		// slashes / scheme. The previous "exactly 2 / at least 3 dots" rule
		// rejected legitimate inputs like sub.example.com under the wrong
		// type. We trust the user to pick the label that makes sense to
		// them and only reject obviously malformed text here.
		if strings.ContainsAny(value, " \t/?#") {
			return false
		}
		if !strings.Contains(value, ".") {
			return false
		}
		for _, p := range strings.Split(value, ".") {
			if p == "" {
				return false
			}
		}
		return true
	default:
		return false
	}
}

// lang returns the request's UI language ("en" | "tr"), read from the
// scanner_lang cookie and normalized. Defaults to English.
func (h *Handler) lang(r *http.Request) string {
	if r != nil {
		if c, err := r.Cookie(langCookie); err == nil {
			return i18n.Normalize(c.Value)
		}
	}
	return i18n.LangEN
}

// langFromData extracts a "Lang" value from a data map (set by baseData / the
// auth pages), defaulting to English. Used by render() so the ~90 map-based call
// sites need no signature change.
// tmplInt coerces a template value to int for the Tn pluralizer, treating a
// nil/absent dict key (or an unexpected type) as 0 so a shared partial embedded
// without its count renders "0 …" instead of aborting the page with "expected int".
func tmplInt(v interface{}) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case int32:
		return int(n)
	case float64:
		return int(n)
	default:
		return 0
	}
}

func (h *Handler) langFromData(data interface{}) string {
	if m, ok := data.(map[string]interface{}); ok {
		if l, ok := m["Lang"].(string); ok {
			return i18n.Normalize(l)
		}
	}
	return i18n.LangEN
}

// render executes a template from the language tree indicated by data["Lang"].
func (h *Handler) render(w http.ResponseWriter, name string, data interface{}) {
	h.renderLang(w, h.langFromData(data), name, data)
}

// renderLang executes a template from a specific language tree. Use this when
// the data is not a Lang-carrying map (e.g. the vuln detail drawer passes a
// struct) — pass h.lang(r) explicitly.
func (h *Handler) renderLang(w http.ResponseWriter, lang, name string, data interface{}) {
	tmpl := h.templates[i18n.Normalize(lang)]
	if tmpl == nil {
		tmpl = h.templates[i18n.LangEN]
	}
	// Render into a buffer first: a mid-template execution error (e.g. a shared
	// partial referencing a key an embedder omitted) must produce a clean 500,
	// not a half-written page truncated at the crash with an error string
	// appended — which is exactly what silently hid later Advanced-Web stages.
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, "Template error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = buf.WriteTo(w)
}

// renderResults handles the partial vs. full-page split for /modules/<x>/results/<id>.
// When the request carries ?partial=1, only the named inner template is rendered so
// the live-update JS can swap just the results section without reloading the page.
func (h *Handler) renderResults(w http.ResponseWriter, r *http.Request, innerTemplate string, data interface{}) {
	if r.URL.Query().Get("partial") == "1" {
		h.render(w, innerTemplate, data)
		return
	}
	h.render(w, "layout", data)
}

// writeScanStatus writes the standard scan-progress JSON used by scan_progress.html,
// including any sticky warning the ScanManager has tracked for this scan.
//
// Adds two safety nets the UI relies on for an honest progress bar:
//
//  1. Clamping — done is capped at total so the percent never exceeds
//     100% (some scanners over-count when a target yields multiple
//     probes).
//  2. Indeterminate flag — when total is 0 (modules that don't know
//     their denominator upfront), we tell the UI to render a spinner
//     instead of "0% forever". The UI honors `indeterminate=true` even
//     when done > 0 (e.g. a scanner emitting "queries sent" with no
//     upfront count).
//
// markToolError marks a scan failed with a human-readable reason, translating
// the raw tool error (stderr / exec error / result Error field) via
// shared.ExplainToolError so the results-page error banner explains the
// failure and what to do. Modules call this when they detect a HARD failure
// (tool missing, non-zero exit, or every target errored with zero results);
// partial failures should stay 'done' with a warning instead.
func (h *Handler) markToolError(scanID, rawErr string) {
	h.db.MarkScanError(scanID, shared.ExplainToolError(rawErr))
}

// markHardFailure flips a finished scan to 'error' with a translated reason
// IFF every attempted unit failed — a hard failure (tool missing, all targets
// unreachable), not a legitimately empty result (a clean host, no CVEs, no
// dangling CNAME). unitErrors holds the non-empty per-unit error strings;
// totalUnits is how many units (targets/urls/domains) were attempted. It
// prefers an error the catalog recognizes so the banner shows the most
// actionable one. Call it AFTER the final UpdateScanResult and ONLY when the
// scan wasn't cancelled (ctx.Err()==nil); MarkScanError additionally refuses
// to override a 'cancelled' row. Returns true if it marked an error.
func (h *Handler) markHardFailure(scanID string, unitErrors []string, totalUnits int) bool {
	if totalUnits <= 0 || len(unitErrors) < totalUnits {
		return false
	}
	reason := unitErrors[0]
	for _, e := range unitErrors {
		if _, ok := shared.TranslateToolError(e); ok {
			reason = e
			break
		}
	}
	h.markToolError(scanID, reason)
	return true
}

// progressLogTail caps how many trailing console-log lines the live status poll
// ships to the browser. The console_log column can reach its 200 KB cap (tens of
// thousands of lines) on a 100M-scale sweep, and re-rendering all of them every
// poll froze the page. Showing the tail keeps the live view responsive.
const progressLogTail = 12

func lastLogLines(lines []string, n int) string {
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func (h *Handler) writeScanStatus(w http.ResponseWriter, scan *models.Scan) {
	done := scan.ProgressDone
	total := scan.ProgressTotal
	indeterminate := total <= 0
	pct := 0
	if total > 0 {
		if done > total {
			done = total
		}
		pct = (done * 100) / total
	}
	// When the scan is finished, the bar should sit at 100% regardless
	// of whether the scanner emitted a final progress() call. Some
	// modules return before flushing the last "done = total" tick.
	if scan.Status == models.ScanDone && !indeterminate {
		pct = 100
		done = total
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":        scan.Status,
		"done":          done,
		"total":         total,
		"percent":       pct,
		"indeterminate": indeterminate,
		"message":       scan.ProgressMsg,
		// Console log: only the LAST progressLogTail lines. The full column can
		// hit the 200 KB cap (tens of thousands of lines) on a 100M-scale sweep,
		// and re-rendering all of them every poll froze the page. logLines still
		// reports the true total so the UI shows "(N)". The full history remains
		// in the DB / leakwatch-style tooling.
		"log":      lastLogLines(scan.ConsoleLines(), progressLogTail),
		"logLines": len(scan.ConsoleLines()),
		"warning":  h.scanMgr.Warning(scan.ID),
	})
}
